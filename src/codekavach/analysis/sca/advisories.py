"""Advisory mirror loading and version-range matching (E19-01, E19-02).

The mirror is a directory of OSV snapshots (``<ecosystem>.zip`` of ``<id>.json`` files, as
published by osv.dev) refreshed only by ``codekavach sca update``. A small seed shipped with the
package covers the packages planted in the sample project, so a scan works on a fresh install.
``match`` evaluates the OSV ``affected`` ranges (``introduced``, ``fixed``, ``last_affected``)
per ecosystem with the comparison rules of ``versions.py``.
"""

import json
import os
import re
import zipfile
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import platformdirs

from codekavach.analysis.sca.enrich import cvss31_score
from codekavach.analysis.sca.model import Dependency
from codekavach.analysis.sca.versions import compare, parseable

SEVERITY_WORDS = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}
_CWE = re.compile(r"CWE-(\d+)")


def default_mirror_dir() -> Path:
    """``CODEKAVACH_SCA_MIRROR`` when set, else ``<user data dir>/codekavach/sca``."""
    override = os.environ.get("CODEKAVACH_SCA_MIRROR")
    if override:
        return Path(override)
    return Path(platformdirs.user_data_path("codekavach", appauthor=False)) / "sca"


def normalise_name(ecosystem: str, name: str) -> str:
    """The lookup form of a package name."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in {"npm", "RubyGems", "Packagist", "NuGet"} else name


@dataclass(frozen=True)
class AdvisoryMatch:
    """One advisory affecting one component."""

    dependency: Dependency
    advisory_id: str
    aliases: tuple[str, ...]
    summary: str
    severity: str
    cwe: tuple[int, ...]
    fixed: tuple[str, ...]
    references: tuple[str, ...]
    cvss_vector: str | None = None
    source: str = "codekavach-native"
    modified: str = ""
    sources: tuple[str, ...] = ("codekavach-native",)
    symbols: tuple[str, ...] = ()
    cvss4_vector: str | None = None
    cvss_source: str = ""
    cvss_snapshot: str = ""
    severity_basis: str = "advisory-severity-word"
    cvss_score: float | None = None
    published_score: float | None = None

    @property
    def cve(self) -> str | None:
        """The first CVE alias, when there is one."""
        return next((a for a in (self.advisory_id, *self.aliases) if a.startswith("CVE-")), None)


@dataclass
class Mirror:
    """Advisories indexed by ecosystem and normalised package name."""

    index: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)
    snapshot_date: str | None = None

    def add(self, record: dict[str, Any]) -> None:
        """Index one OSV record under every package it affects."""
        for affected in record.get("affected", []):
            package = affected.get("package") or {}
            eco, name = package.get("ecosystem", ""), package.get("name", "")
            eco = eco.split(":")[0]
            if eco and name:
                bucket = self.index.setdefault((eco, normalise_name(eco, name)), [])
                bucket[:] = [r for r in bucket if r.get("id") != record.get("id")]
                bucket.append(record)

    @property
    def size(self) -> int:
        """Number of distinct advisories."""
        return len({r["id"] for bucket in self.index.values() for r in bucket})


def load_seed() -> list[dict[str, Any]]:
    """The advisories bundled with the package."""
    text = (resources.files("codekavach.analysis.sca") / "data" / "seed_advisories.json").read_text(
        "utf-8"
    )
    return list(json.loads(text)["advisories"])


def load_mirror(
    directory: Path | None = None, wanted: set[tuple[str, str]] | None = None
) -> Mirror:
    """The seed plus every OSV zip under ``directory``; ``wanted`` limits what is indexed."""
    mirror = Mirror()
    for record in load_seed():
        mirror.add(record)
    mirror.sources.append("seed")
    directory = directory or default_mirror_dir()
    osv = directory / "osv"
    if osv.is_dir():
        for archive in sorted(osv.glob("*.zip")):
            try:
                with zipfile.ZipFile(archive) as zf:
                    for member in zf.namelist():
                        if not member.endswith(".json"):
                            continue
                        raw = zf.read(member)
                        if wanted is not None and not _mentions(raw, wanted):
                            continue
                        try:
                            mirror.add(json.loads(raw))
                        except ValueError:
                            continue
                mirror.sources.append(archive.stem)
            except (zipfile.BadZipFile, OSError):
                continue
    stamp = directory / "snapshot.json"
    if stamp.is_file():
        try:
            mirror.snapshot_date = json.loads(stamp.read_text("utf-8")).get("date")
        except (ValueError, OSError):
            pass
    return mirror


def _mentions(raw: bytes, wanted: set[tuple[str, str]]) -> bool:
    # PyPI treats `-`, `_` and `.` alike, so both sides are folded the same way.
    fold = str.maketrans("_.", "--")
    text = raw.decode("utf-8", "replace").lower().translate(fold)
    return any(name.lower().translate(fold) in text for _, name in wanted)


AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
UNKNOWN = "unknown"


def evaluate(ecosystem: str, version: str, affected: dict[str, Any]) -> tuple[str, list[str], str]:
    """``(status, fixed versions, reason)`` of ``version`` against one OSV ``affected`` entry.

    ``status`` is ``affected``, ``not_affected`` or ``unknown``. An exact listing in ``versions``
    always decides. Otherwise the ranges are evaluated with the ecosystem's ordering; a version
    that does not parse in its ecosystem, or an entry whose only ranges are version-control
    (``GIT``) commit ranges with no enumerated versions, gives ``unknown`` with the reason: it is
    neither reported as affected nor dropped without trace.
    """
    fixed: list[str] = []
    listed = affected.get("versions") or []
    if version in listed:
        hit = True
    else:
        hit = False
    ranges = [r for r in affected.get("ranges", []) or [] if isinstance(r, dict)]
    ordered = [r for r in ranges if r.get("type") != "GIT"]
    for rng in ordered:
        for event in rng.get("events", []) or []:
            if isinstance(event, dict) and "fixed" in event:
                fixed.append(str(event["fixed"]))
    if hit:
        return AFFECTED, fixed, "version listed in the advisory"
    if ordered and not parseable(ecosystem, version):
        return UNKNOWN, fixed, f"version does not parse under {ecosystem} rules"
    if not ordered and ranges and not listed:
        return UNKNOWN, fixed, "only commit ranges, no enumerated versions"
    for rng in ordered:
        introduced: str | None = None
        for event in rng.get("events", []) or []:
            if not isinstance(event, dict):
                continue
            if "introduced" in event:
                introduced = str(event["introduced"])
            elif "fixed" in event:
                if _in(ecosystem, version, introduced, str(event["fixed"]), False):
                    hit = True
                introduced = None
            elif "last_affected" in event:
                if _in(ecosystem, version, introduced, str(event["last_affected"]), True):
                    hit = True
                introduced = None
        if introduced is not None and _in(ecosystem, version, introduced, None, False):
            hit = True
    return (AFFECTED if hit else NOT_AFFECTED), fixed, ""


def _affected(ecosystem: str, version: str, affected: dict[str, Any]) -> tuple[bool, list[str]]:
    """Whether ``version`` is affected, and the fixed versions listed for this entry."""
    status, fixed, _ = evaluate(ecosystem, version, affected)
    return status == AFFECTED, fixed


@dataclass(frozen=True)
class UnknownMatch:
    """An advisory that could not be evaluated for a component, with the reason."""

    purl: str
    advisory_id: str
    reason: str


def _in(eco: str, version: str, start: str | None, end: str | None, inclusive: bool) -> bool:
    if start not in (None, "0") and compare(eco, version, start) < 0:
        return False
    if end is None:
        return True
    cmp = compare(eco, version, end)
    return cmp <= 0 if inclusive else cmp < 0


def severity_band(score: float) -> str:
    """The CVSS v3.1 qualitative rating of a base score."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _severity_word(record: dict[str, Any]) -> str:
    word = str((record.get("database_specific") or {}).get("severity", "")).upper()
    return SEVERITY_WORDS.get(word, "medium")


def _published_score(record: dict[str, Any]) -> float | None:
    """A numeric score printed in the advisory, kept only to show it is not the one used."""
    specific = record.get("database_specific") or {}
    for value in (specific.get("cvss_score"), (specific.get("cvss") or {}).get("score")):
        if isinstance(value, int | float) and not isinstance(value, bool) and 0 <= value <= 10:
            return float(value)
    return None


def _severity(record: dict[str, Any]) -> tuple[str, str, float | None]:
    """``(severity, its basis, recomputed score)``: the local CVSS v3 score when a vector parses."""
    vector = _cvss_vector(record)
    score = cvss31_score(vector) if vector else None
    if score is not None:
        return severity_band(score), "cvss31-recomputed", score
    return _severity_word(record), "advisory-severity-word", None


def _cvss_vector(record: dict[str, Any], prefix: str = "CVSS:3") -> str | None:
    for entry in record.get("severity", []) or []:
        score = str(entry.get("score", ""))
        if score.startswith(prefix):
            return score
    return None


def _symbols(record: dict[str, Any], name: str, ecosystem: str) -> tuple[str, ...]:
    """Advisory-named symbols: OSV ``ecosystem_specific`` imports and ``affected_functions``."""
    found: list[str] = []
    for affected in record.get("affected", []):
        if normalise_name(ecosystem, (affected.get("package") or {}).get("name", "")) != (
            normalise_name(ecosystem, name)
        ):
            continue
        specific = affected.get("ecosystem_specific") or {}
        found.extend(str(f) for f in specific.get("affected_functions", []) or [])
        for entry in specific.get("imports", []) or []:
            found.extend(str(s) for s in entry.get("symbols", []) or [])
    return tuple(dict.fromkeys(f.rsplit(".", 1)[-1] for f in found))


def match(
    dependencies: tuple[Dependency, ...] | list[Dependency],
    mirror: Mirror,
    unknown: list[UnknownMatch] | None = None,
) -> list[AdvisoryMatch]:
    """Every advisory of ``mirror`` that affects a pinned component of ``dependencies``.

    Advisories that could not be evaluated (see :func:`evaluate`) are appended to ``unknown``
    when a list is given; they never become matches. Severity comes from the CVSS v3 score
    recomputed from the advisory's vector, and from its severity word only when it has none.
    """
    found: dict[tuple[str, str, str], AdvisoryMatch] = {}
    for dep in dependencies:
        if not dep.version or dep.is_internal:
            continue
        records = mirror.index.get((dep.ecosystem, normalise_name(dep.ecosystem, dep.name)), [])
        for record in records:
            if record.get("withdrawn"):
                # OSV keeps a withdrawn advisory with this timestamp: it was published in error.
                continue
            fixed_all: list[str] = []
            hit = False
            reasons: list[str] = []
            for affected in record.get("affected", []):
                package = affected.get("package") or {}
                if normalise_name(dep.ecosystem, package.get("name", "")) != normalise_name(
                    dep.ecosystem, dep.name
                ):
                    continue
                status, fixed, reason = evaluate(dep.ecosystem, dep.version, affected)
                hit = hit or status == AFFECTED
                if status == UNKNOWN:
                    reasons.append(reason)
                fixed_all.extend(fixed)
            if not hit:
                if reasons and unknown is not None:
                    unknown.append(UnknownMatch(dep.purl, str(record["id"]), reasons[0]))
                continue
            severity, basis, score = _severity(record)
            cwes = tuple(
                int(m[1])
                for c in (record.get("database_specific") or {}).get("cwe_ids", [])
                if (m := _CWE.match(str(c)))
            )
            refs = tuple(str(r.get("url")) for r in record.get("references", []) if r.get("url"))
            # the fixed versions on the same major line first: the smallest that is above ours
            newer = sorted(
                {f for f in fixed_all if compare(dep.ecosystem, f, dep.version) > 0},
                key=lambda v: _sortable(dep.ecosystem, v),
            )
            found[(dep.purl, dep.resolved_from, record["id"])] = AdvisoryMatch(
                dependency=dep,
                advisory_id=record["id"],
                aliases=tuple(record.get("aliases", [])),
                summary=str(record.get("summary") or record.get("details", ""))[:300],
                severity=severity,
                cwe=cwes,
                fixed=tuple(newer),
                references=refs[:6],
                cvss_vector=_cvss_vector(record),
                cvss4_vector=_cvss_vector(record, "CVSS:4.0/"),
                symbols=_symbols(record, dep.name, dep.ecosystem),
                modified=str(record.get("modified", "")),
                severity_basis=basis,
                cvss_score=score,
                published_score=_published_score(record),
            )
    return sorted(found.values(), key=lambda m: (m.dependency.purl, m.advisory_id))


def _sortable(ecosystem: str, version: str) -> Any:
    from codekavach.analysis.sca.versions import sort_key  # noqa: PLC0415

    return sort_key(ecosystem)(version)
