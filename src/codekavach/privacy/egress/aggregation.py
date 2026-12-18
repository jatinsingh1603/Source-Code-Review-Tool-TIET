"""Exposure budgets: how much of the repository has each provider been shown (E26-01).

Owning epic: E26.

``ExposureAccount`` keeps, per provider and per scan, what was disclosed in three units: the
distinct files, the distinct functions and methods (``symbol``) and the union of line intervals.
Every file and symbol is stored only as a key, ``HMAC-SHA256(key, f"{unit}:{path}:{symbol}")``
truncated to 16 bytes, so the stored account holds no path, no name and no literal. In a scan the
key comes from the vault's project salt (``key_from_salt``), which never reaches the account file,
its ``repr`` or a log line; without a vault (tests, ad-hoc use) the account makes a random pepper
of its own and keeps it in the file. The consequence of keying is deliberate: the account can say
*how much* a provider has seen but not *which* files, and the answer to that question is the
egress ledger, which the client already holds.

Units and denominators. ``Denominators`` are taken from the file inventory: files with a
detected language, functions and methods in their symbol tables, and lines. Vendored, generated
and minified files are excluded from both the denominator and, because the slicer never sends
them, the numerator, so a bundled library does not flatter the figure; the attestation says so.
``privacy.egress.aggregation_unit`` (default ``symbol``) picks the unit a budget is measured in.

Budgets. ``AggregationBudget`` holds three ceilings, each in percent of the chosen unit: the
budget of ``privacy.egress.aggregation_budget_pct``, measured over the window that
``privacy.egress.aggregation_scope`` names (``scan``: this scan; ``engagement``: every scan the
account has kept); the per-provider budget of ``privacy.egress.provider_budget_pct[provider]``,
over the same window; and the engagement budget of ``privacy.egress.lifetime_budget_pct``
(``aggregation_budget_pct`` when unset), always over the engagement. ``would_exceed`` answers
before a slice is prepared, so a slice that would pass any ceiling is refused (fail closed)
instead of being disclosed and then noticed.

Persistence. One file per project below the state directory, schema version 2, mode 0600,
replaced atomically. Each scan's record carries the day it was made; with
``privacy.egress.exposure_retention_days`` set, records older than that many days are pruned
when the account is opened (a record of today is never pruned). Recording is a set union, so a
scan that is interrupted and resumed under the same scan id adds nothing twice. A missing file is
a fresh account. A file that exists but cannot be read or parsed fails closed (I4): the account
is ``exhausted``, ``would_exceed`` answers True for every slice while any ceiling is below 100
percent, and ``save`` leaves the file as it is for the operator to inspect and remove, because
treating a tampered account as empty would permit exactly the disclosure it exists to bound. A
schema-1 file (line intervals under a stored pepper) is read as it is; its keys do not match the
vault-keyed ones, so its exposure is counted again rather than merged, which errs towards refusal.

Not delivered here (research notes only): slice-shape uniqueness, cover traffic and the adaptive
local attacker, under ``docs/research/notes/``.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from codekavach.core.models import CodeSlice
from codekavach.privacy.slicing.metrics import IntervalSet

if TYPE_CHECKING:
    from codekavach.core.pipeline.salt import ScanSalt

Scope = Literal["scan", "engagement"]
ACCOUNT_FILE: Final = "exposure.json"
SCHEMA_VERSION: Final = 2
PEPPER_BYTES: Final = 32
KEY_BYTES: Final = 16
EXCLUDED_KINDS: Final = ("vendored", "generated", "minified")
_PERCENT: Final = 100.0
_KEY_LABEL: Final = b"codekavach/exposure-account/v2"


class ExposureUnit(StrEnum):
    """What an exposure figure counts."""

    FILE = "file"
    SYMBOL = "symbol"
    LINE = "line"


@dataclass(frozen=True, slots=True)
class Denominators:
    """The inventory a percentage is taken of: excluded files are in none of the three."""

    files: int = 1
    symbols: int = 1
    lines: int = 1

    def of(self, unit: ExposureUnit) -> int:
        """The denominator of ``unit``, at least 1."""
        if unit is ExposureUnit.FILE:
            return max(self.files, 1)
        if unit is ExposureUnit.SYMBOL:
            return max(self.symbols, 1)
        return max(self.lines, 1)


@dataclass(frozen=True, slots=True)
class ExposureSnapshot:
    """Distinct files, symbols and lines disclosed to one provider within a scope."""

    provider_id: str
    scope: Scope
    files: int
    lines: int
    repo_lines: int
    symbols: int = 0
    unit: ExposureUnit = ExposureUnit.LINE
    denominators: Denominators = field(default_factory=Denominators)

    def count(self, unit: ExposureUnit | None = None) -> int:
        """The disclosed count in ``unit`` (the snapshot's own unit by default)."""
        chosen = unit or self.unit
        if chosen is ExposureUnit.FILE:
            return self.files
        if chosen is ExposureUnit.SYMBOL:
            return self.symbols
        return self.lines

    def pct_of(self, unit: ExposureUnit) -> float:
        """Disclosed ``unit`` as a percentage of its denominator."""
        if unit is ExposureUnit.LINE:
            return self.lines / max(self.repo_lines, 1) * _PERCENT
        return self.count(unit) / self.denominators.of(unit) * _PERCENT

    @property
    def pct(self) -> float:
        """The snapshot's unit as a percentage of the inventory."""
        return self.pct_of(self.unit)


@dataclass(frozen=True, slots=True)
class AggregationBudget:
    """Ceilings in percent of the account's unit; 100 means no ceiling."""

    scan_pct: float = 100.0
    engagement_pct: float = 100.0
    provider_pct: float = 100.0
    scope: Scope = "scan"

    @property
    def active(self) -> bool:
        """True when any ceiling is below 100 percent."""
        return min(self.scan_pct, self.engagement_pct, self.provider_pct) < _PERCENT

    def ceilings(self) -> tuple[tuple[Scope, float], ...]:
        """Each active ceiling with the window it is measured over."""
        pairs: tuple[tuple[Scope, float], ...] = (
            (self.scope, self.scan_pct),
            (self.scope, self.provider_pct),
            ("engagement", self.engagement_pct),
        )
        return tuple((scope, pct) for scope, pct in pairs if pct < _PERCENT)


def key_from_salt(salt: ScanSalt) -> bytes:
    """The account's keying secret, derived from the vault's project salt; never stored."""
    return hmac.new(salt.reveal(), _KEY_LABEL, hashlib.sha256).digest()


@dataclass(slots=True)
class _Scan:
    day: str
    files: dict[str, IntervalSet] = field(default_factory=dict)
    symbols: set[str] = field(default_factory=set)


SymbolRef = tuple[str, str]
"""A disclosed function or method as ``(path, qualified name)``; only its key is kept."""


class ExposureAccount:
    """Per-provider, per-scan exposure of one repository, path-free on disk."""

    def __init__(
        self,
        repo_lines: int,
        *,
        path: Path | None = None,
        key: bytes | None = None,
        unit: ExposureUnit | str = ExposureUnit.LINE,
        denominators: Denominators | None = None,
        retention_days: int | None = None,
        today: dt.date | None = None,
    ) -> None:
        self._repo_lines = max(repo_lines, 1)
        self._path = path
        self._keyed_by_vault = key is not None
        self._secret = key if key is not None else secrets.token_bytes(PEPPER_BYTES)
        self._unit = ExposureUnit(unit)
        self._denominators = denominators or Denominators(lines=self._repo_lines)
        self._today = (today or dt.datetime.now(tz=dt.UTC).date()).isoformat()
        self._retention = retention_days
        # provider -> scan -> record
        self._data: dict[str, dict[str, _Scan]] = {}
        self._exhausted = False
        if path is not None and path.exists():
            self._load(path)

    def __repr__(self) -> str:
        return f"ExposureAccount(unit={self._unit.value}, exhausted={self._exhausted})"

    @property
    def exhausted(self) -> bool:
        """True when the stored account could not be read: every budgeted slice is refused."""
        return self._exhausted

    @property
    def unit(self) -> ExposureUnit:
        """The unit budgets are measured in."""
        return self._unit

    @property
    def denominators(self) -> Denominators:
        """The inventory the percentages are taken of."""
        return self._denominators

    # ---- persistence -------------------------------------------------------------------

    def _load(self, path: Path) -> None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            version = raw.get("schema_version", 1)
            if version == 1:
                self._load_v1(raw)
            elif version == SCHEMA_VERSION:
                self._load_v2(raw)
            else:
                raise ValueError("unknown exposure schema version")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._data = {}
            self._exhausted = True  # unreadable or corrupt: budget exhausted, never empty
            return
        self._prune()

    def _adopt_pepper(self, raw: Mapping[str, object]) -> None:
        """Key new entries with the file's own pepper when no vault key was given."""
        pepper = bytes.fromhex(str(raw["pepper"]))
        if not self._keyed_by_vault:
            self._secret = pepper

    def _load_v1(self, raw: Mapping[str, object]) -> None:
        self._adopt_pepper(raw)
        data = raw["data"]
        if not isinstance(data, dict):
            raise TypeError("data")
        for provider, scans in data.items():
            for scan, files in scans.items():
                record = self._scan(str(provider), str(scan), day=self._today)
                for key, spans in files.items():
                    for start, end in spans:
                        record.files.setdefault(str(key), IntervalSet()).add(int(start), int(end))

    def _load_v2(self, raw: Mapping[str, object]) -> None:
        if raw.get("keyed_by") == "pepper":
            self._adopt_pepper(raw)
        data = raw["data"]
        if not isinstance(data, dict):
            raise TypeError("data")
        for provider, scans in data.items():
            for scan, body in scans.items():
                day = dt.date.fromisoformat(str(body["day"])).isoformat()
                record = self._scan(str(provider), str(scan), day=day)
                for key, spans in body["files"].items():
                    for start, end in spans:
                        record.files.setdefault(str(key), IntervalSet()).add(int(start), int(end))
                record.symbols.update(str(key) for key in body["symbols"])

    def _prune(self) -> None:
        if self._retention is None:
            return
        cutoff = dt.date.fromisoformat(self._today) - dt.timedelta(days=self._retention)
        for scans in self._data.values():
            for scan in [s for s, r in scans.items() if dt.date.fromisoformat(r.day) < cutoff]:
                del scans[scan]

    def save(self) -> None:
        """Write the account atomically with mode 0600; a no-op without a path."""
        if self._path is None or self._exhausted:
            return
        body: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "keyed_by": "vault" if self._keyed_by_vault else "pepper",
            "data": {
                provider: {
                    scan: {
                        "day": record.day,
                        "files": {
                            key: [list(i) for i in ivs.intervals()]
                            for key, ivs in sorted(record.files.items())
                        },
                        "symbols": sorted(record.symbols),
                    }
                    for scan, record in sorted(scans.items())
                }
                for provider, scans in sorted(self._data.items())
            },
        }
        if not self._keyed_by_vault:
            body["pepper"] = self._secret.hex()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_name(f".{self._path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(body, handle)
        tmp.replace(self._path)

    # ---- recording and reading ---------------------------------------------------------

    def _key(self, unit: ExposureUnit, path: str, symbol: str = "") -> str:
        text = f"{unit.value}:{path}:{symbol}".encode()
        return hmac.new(self._secret, text, hashlib.sha256).digest()[:KEY_BYTES].hex()

    def _scan(self, provider_id: str, scan_id: str, *, day: str | None = None) -> _Scan:
        scans = self._data.setdefault(provider_id, {})
        record = scans.get(scan_id)
        if record is None:
            record = scans[scan_id] = _Scan(day=day or self._today)
        return record

    def record(
        self,
        scan_id: str,
        provider_id: str,
        slice_: CodeSlice,
        symbols: Iterable[SymbolRef] = (),
    ) -> None:
        """Add ``slice_`` and the functions it shows to the account of ``provider_id``."""
        record = self._scan(provider_id, scan_id)
        for segment in slice_.segments:
            key = self._key(ExposureUnit.FILE, segment.path)
            record.files.setdefault(key, IntervalSet()).add(
                segment.region.start_line, segment.region.end_line
            )
        record.symbols.update(self._key(ExposureUnit.SYMBOL, p, name) for p, name in symbols)

    def _union(
        self, provider_id: str, scan_id: str | None
    ) -> tuple[dict[str, IntervalSet], set[str]]:
        merged: dict[str, IntervalSet] = {}
        symbols: set[str] = set()
        for name, record in self._data.get(provider_id, {}).items():
            if scan_id is not None and name != scan_id:
                continue
            symbols |= record.symbols
            for key, ivs in record.files.items():
                target = merged.setdefault(key, IntervalSet())
                for start, end in ivs.intervals():
                    target.add(start, end)
        return merged, symbols

    def snapshot(
        self, provider_id: str, *, scope: Scope, scan_id: str | None = None
    ) -> ExposureSnapshot:
        """Distinct files, symbols and lines for ``provider_id``; ``scope="scan"`` needs a scan."""
        if scope == "scan" and scan_id is None:
            raise ValueError("a scan-scoped snapshot needs a scan id")
        merged, symbols = self._union(provider_id, scan_id if scope == "scan" else None)
        return ExposureSnapshot(
            provider_id=provider_id,
            scope=scope,
            files=len(merged),
            lines=sum(ivs.total for ivs in merged.values()),
            repo_lines=self._repo_lines,
            symbols=len(symbols),
            unit=self._unit,
            denominators=self._denominators,
        )

    def would_reach_pct(
        self,
        scan_id: str,
        provider_id: str,
        slice_: CodeSlice,
        scope: Scope,
        symbols: Iterable[SymbolRef] = (),
    ) -> float:
        """The percentage, in the account's unit, after ``slice_`` would be added."""
        merged, known_symbols = self._union(provider_id, scan_id if scope == "scan" else None)
        if self._unit is ExposureUnit.SYMBOL:
            keys = {self._key(ExposureUnit.SYMBOL, p, n) for p, n in symbols}
            count = len(known_symbols | keys)
            return count / self._denominators.of(ExposureUnit.SYMBOL) * _PERCENT
        if self._unit is ExposureUnit.FILE:
            keys = {self._key(ExposureUnit.FILE, s.path) for s in slice_.segments}
            return len(set(merged) | keys) / self._denominators.of(ExposureUnit.FILE) * _PERCENT
        extra = 0
        for segment in slice_.segments:
            known = merged.get(self._key(ExposureUnit.FILE, segment.path))
            start, end = segment.region.start_line, segment.region.end_line
            extra += (end - start + 1) - (known.covered(start, end) if known else 0)
        lines = sum(ivs.total for ivs in merged.values()) + extra
        return lines / self._repo_lines * _PERCENT

    def would_exceed(
        self,
        budget: AggregationBudget,
        scan_id: str,
        provider_id: str,
        slice_: CodeSlice,
        symbols: Iterable[SymbolRef] = (),
    ) -> bool:
        """True when disclosing ``slice_`` would pass a ceiling of ``budget``.

        Always True for an ``exhausted`` account while any ceiling is below 100 percent.
        """
        if self._exhausted and budget.active:
            return True
        shown = tuple(symbols)
        reached: dict[Scope, float] = {}
        for scope, ceiling in budget.ceilings():
            if scope not in reached:
                reached[scope] = self.would_reach_pct(scan_id, provider_id, slice_, scope, shown)
            if reached[scope] > ceiling:
                return True
        return False

    def attestation_rows(self, provider_id: str, scan_id: str) -> tuple[tuple[str, str], ...]:
        """The exposure figures the run summary and the privacy attestation print; no paths."""
        scan = self.snapshot(provider_id, scope="scan", scan_id=scan_id)
        whole = self.snapshot(provider_id, scope="engagement")
        d = self._denominators
        return (
            ("exposure_unit", self._unit.value),
            ("exposure_scan_pct", f"{scan.pct:.2f}"),
            ("exposure_engagement_pct", f"{whole.pct:.2f}"),
            ("exposure_files", f"{scan.files}/{d.files}"),
            ("exposure_symbols", f"{scan.symbols}/{d.symbols}"),
            ("exposure_lines", f"{scan.lines}/{d.lines}"),
            ("exposure_excludes", ", ".join(EXCLUDED_KINDS) + " files"),
        )
