"""Exploitation signals, the CVSS fallback chain and local CVSS recomputation (E19-02).

Owning epic: E19.

Every number carries its source, snapshot date and a confidence note (:class:`Provenance`). The
snapshots are plain files in the mirror directory: ``kev.json`` (CISA Known Exploited
Vulnerabilities) and ``epss.csv.gz`` / ``epss.csv`` (FIRST EPSS), written by ``codekavach sca
update``; and, placed there by the operator, ``cvss/nvd.json``, ``cvss/cna.json`` and
``cvss/vulnrichment.json`` (each ``{"snapshot_date": ..., "vectors": {CVE: vector}}``). With no
snapshot a signal is reported as unavailable, never as zero.

CVSS fallback chain: since April 2026 the national vulnerability database enriches only a
prioritised subset, so the vector is taken from the first step that has one: NVD, then the
CNA-supplied score, then CISA Vulnrichment, then the advisory itself (the GitHub Advisory
Database for a ``GHSA`` record). The step that produced the vector is recorded. The base score is
always recomputed here from the vector; a score printed in a source is never trusted.

Signal priority (``docs/research/INSIGHTS.md`` section 8.3): Known Exploited first, then EPSS,
then CVSS; :func:`priority_key` orders findings that way.

Public exploits come from a local Exploit-DB / SearchSploit ``files_exploits.csv`` the operator
points ``sca.exploit_index`` at. That index is GPL-2.0, so it is never vendored; only its metadata
columns are read, and no exploit file is opened, read into the process or executed.
"""

import csv
import gzip
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31_score(vector: str) -> float | None:
    """The CVSS v3.x base score of ``vector``, or None when it is not a valid v3 vector."""
    if not vector.startswith(("CVSS:3.1/", "CVSS:3.0/")):
        return None
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["C"][m["I"]]) * (1 - _W["C"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + expl) if changed else impact + expl
    return _roundup(min(raw, 10.0))


_V4_BASE: dict[str, frozenset[str]] = {
    "AV": frozenset("NALP"),
    "AC": frozenset("LH"),
    "AT": frozenset("NP"),
    "PR": frozenset("NLH"),
    "UI": frozenset("NPA"),
    "VC": frozenset("HLN"),
    "VI": frozenset("HLN"),
    "VA": frozenset("HLN"),
    "SC": frozenset("HLN"),
    "SI": frozenset("HLN"),
    "SA": frozenset("HLN"),
}


def cvss4_valid(vector: str) -> bool:
    """Whether ``vector`` is a well-formed CVSS v4.0 vector with all eleven base metrics.

    The v4 score is not recomputed here: it is defined by a 270-entry macro-vector lookup that this
    project does not transcribe from memory (a wrong table would be worse than none). The validated
    vector is recorded as ``sca.cvss4_vector`` so the report states it, and the severity word still
    comes from the advisory. A later change can add the table without touching callers.
    """
    if not vector.startswith("CVSS:4.0/"):
        return False
    try:
        metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])
    except ValueError:
        return False
    return all(metrics.get(k) in allowed for k, allowed in _V4_BASE.items())


UNAVAILABLE: Final = "none"
CVSS_CHAIN: Final = ("nvd", "cna", "vulnrichment")
_CVE: Final = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_VECTOR: Final = re.compile(r"^CVSS:3\.[01](/[A-Z]{1,3}:[A-Z])+$")
MAX_SNAPSHOT_BYTES: Final = 256 * 1024 * 1024
MAX_EXPLOIT_IDS: Final = 5


@dataclass(frozen=True)
class Provenance:
    """Where one enrichment value came from."""

    source: str
    snapshot_date: str
    confidence_note: str

    def render(self) -> str:
        """The ``sca.<signal>.provenance`` property value."""
        text = (
            f"source={self.source}; snapshot_date={self.snapshot_date}; "
            f"confidence_note={self.confidence_note}"
        )
        return text[:480]


@dataclass(frozen=True)
class Signals:
    """Exploitation data for one CVE, with provenance."""

    kev: bool | None  # None: no KEV snapshot
    kev_date_added: str | None
    epss: float | None
    epss_percentile: float | None
    kev_snapshot: str | None
    epss_snapshot: str | None


class Enricher:
    """Reads the KEV and EPSS snapshots under ``directory`` once."""

    def __init__(self, directory: Path) -> None:
        self.kev: dict[str, str] = {}
        self.kev_snapshot: str | None = None
        self.epss: dict[str, tuple[float, float]] = {}
        self.epss_snapshot: str | None = None
        self._load_kev(directory / "kev.json")
        self._load_epss(directory)

    def _load_kev(self, path: Path) -> None:
        if not path.is_file():
            return
        try:
            data = json.loads(path.read_text("utf-8"))
        except (ValueError, OSError):
            return
        self.kev_snapshot = str(data.get("dateReleased", ""))[:10] or "unknown"
        self.kev = {v["cveID"]: v.get("dateAdded", "") for v in data.get("vulnerabilities", [])}

    def _load_epss(self, directory: Path) -> None:
        for name in ("epss.csv.gz", "epss.csv"):
            path = directory / name
            if not path.is_file():
                continue
            opener = gzip.open if name.endswith(".gz") else open
            try:
                with opener(path, "rt", encoding="utf-8") as handle:
                    first = handle.readline()
                    if first.startswith("#"):
                        for part in first.lstrip("#").split(","):
                            if part.startswith("score_date:"):
                                self.epss_snapshot = part.split(":", 1)[1].strip()[:10]
                        header = handle.readline()
                    else:
                        header = first
                    del header
                    for row in csv.reader(handle):
                        if len(row) >= 3 and row[0].startswith("CVE-"):
                            self.epss[row[0]] = (float(row[1]), float(row[2]))
            except (OSError, ValueError):
                self.epss = {}
            return

    def kev_provenance(self) -> Provenance:
        """Provenance of the known-exploited flag."""
        if self.kev_snapshot is None:
            return Provenance("cisa-kev", UNAVAILABLE, "no KEV snapshot installed; unavailable")
        return Provenance("cisa-kev", self.kev_snapshot, "catalogue membership on that date")

    def epss_provenance(self) -> Provenance:
        """Provenance of the exploitation probability."""
        if self.epss_snapshot is None and not self.epss:
            return Provenance("first-epss", UNAVAILABLE, "no EPSS snapshot installed; unavailable")
        return Provenance(
            "first-epss", self.epss_snapshot or "unknown", "30-day probability as of that date"
        )

    def signals(self, cve: str | None) -> Signals:
        """Signals for ``cve`` (None values mean a missing snapshot or an unscored CVE)."""
        if cve is None:
            return Signals(None, None, None, None, self.kev_snapshot, self.epss_snapshot)
        kev = (cve in self.kev) if self.kev_snapshot else None
        score = self.epss.get(cve)
        return Signals(
            kev,
            self.kev.get(cve) or None,
            score[0] if score else None,
            score[1] if score else None,
            self.kev_snapshot,
            self.epss_snapshot,
        )


@dataclass(frozen=True)
class CvssChoice:
    """The vector chosen by the fallback chain, its recomputed score and the step that gave it."""

    vector: str | None
    score: float | None
    step: str
    provenance: Provenance


def _advisory_source(advisory_id: str, aliases: tuple[str, ...]) -> str:
    if advisory_id.startswith("GHSA-") or any(a.startswith("GHSA-") for a in aliases):
        return "ghsa"
    return "advisory"


class CvssChain:
    """Vector lookups for NVD, the CNA and Vulnrichment, read once from ``<directory>/cvss``."""

    def __init__(self, directory: Path) -> None:
        self.tables: dict[str, tuple[str, dict[str, str]]] = {}
        for step in CVSS_CHAIN:
            loaded = _load_vectors(directory / "cvss" / f"{step}.json")
            if loaded is not None:
                self.tables[step] = loaded

    def choose(
        self,
        cve: str | None,
        advisory_vector: str | None,
        advisory_id: str,
        aliases: tuple[str, ...] = (),
        advisory_snapshot: str | None = None,
    ) -> CvssChoice:
        """The first step of the chain with a valid vector; the advisory's own vector last."""
        missing: list[str] = []
        for step in CVSS_CHAIN:
            table = self.tables.get(step)
            if table is None:
                missing.append(f"{step} snapshot absent")
                continue
            date, vectors = table
            vector = vectors.get(cve) if cve else None
            if vector and (score := cvss31_score(vector)) is not None:
                note = "score recomputed locally from the vector"
                if missing:
                    note += f"; fallback after: {', '.join(missing)}"
                return CvssChoice(vector, score, step, Provenance(step, date, note))
            missing.append(f"no {step} entry")
        step = _advisory_source(advisory_id, aliases)
        snapshot = advisory_snapshot or UNAVAILABLE
        if advisory_vector and (score := cvss31_score(advisory_vector)) is not None:
            note = "score recomputed locally from the advisory's vector"
            if missing:
                note += f"; fallback after: {', '.join(missing)}"
            return CvssChoice(advisory_vector, score, step, Provenance(step, snapshot, note))
        note = "no CVSS v3 vector in any source; severity from the advisory's severity word"
        return CvssChoice(None, None, UNAVAILABLE, Provenance(step, snapshot, note))


def _load_vectors(path: Path) -> tuple[str, dict[str, str]] | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_SNAPSHOT_BYTES:
            return None
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("vectors"), dict):
        return None
    date = str(data.get("snapshot_date") or "unknown")[:10]
    vectors = {
        str(k): str(v)
        for k, v in data["vectors"].items()
        if _CVE.match(str(k)) and isinstance(v, str) and _VECTOR.match(v)
    }
    return date, vectors


@dataclass(frozen=True)
class Exploit:
    """Metadata of one Exploit-DB entry (never its code)."""

    edb_id: str
    kind: str
    platform: str
    date_published: str
    verified: bool


class ExploitIndex:
    """CVE to public-exploit metadata, from an operator-supplied ``files_exploits.csv``.

    Only the ``id``, ``type``, ``platform``, ``date_published``, ``verified`` and ``codes`` columns
    are read. The ``file`` column, which names the exploit source, is ignored, and nothing under
    the index directory other than the CSV is opened.
    """

    def __init__(self, path: Path | None) -> None:
        self.by_cve: dict[str, list[Exploit]] = {}
        self.snapshot: str | None = None
        self.path = path
        if path is None:
            return
        csv_path = path / "files_exploits.csv" if path.is_dir() else path
        try:
            if not csv_path.is_file() or csv_path.stat().st_size > MAX_SNAPSHOT_BYTES:
                return
            with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                rows = csv.DictReader(handle)
                latest = ""
                for row in rows:
                    edb = str(row.get("id") or "").strip()
                    if not edb.isdigit():
                        continue
                    published = str(row.get("date_published") or "")[:10]
                    latest = max(latest, published)
                    exploit = Exploit(
                        edb,
                        str(row.get("type") or "")[:20],
                        str(row.get("platform") or "")[:30],
                        published,
                        str(row.get("verified") or "").strip() == "1",
                    )
                    for code in re.split(r"[;,\s]+", str(row.get("codes") or "")):
                        if _CVE.match(code):
                            self.by_cve.setdefault(code, []).append(exploit)
        except (OSError, csv.Error):
            self.by_cve = {}
            return
        self.snapshot = latest or "unknown"

    def exploits(self, cve: str | None) -> list[Exploit]:
        """Public exploits recorded for ``cve``."""
        return list(self.by_cve.get(cve, [])) if cve else []


def priority_key(kev: bool, epss: float | None, score: float | None) -> tuple[int, float, float]:
    """Sort key, highest priority first when sorted ascending: KEV, then EPSS, then CVSS."""
    return (0 if kev else 1, -(epss if epss is not None else -1.0), -(score or 0.0))
