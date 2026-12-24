"""A neutral view of a finding for the GitHub integration, with masking.

Owning epic: E34.

The integration accepts a ``Finding`` model, its JSON dump, or the server's finding dictionary and
turns each into a ``FindingView``. Only metadata and a masked snippet survive: nothing from the
vault is ever read, and secret-looking tokens in a snippet are replaced before it is stored.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

SEVERITIES: Final = ("info", "low", "medium", "high", "critical")
_SECRET: Final = re.compile(
    r"(?i)(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}"
    r"|sk-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
_ASSIGNED: Final = re.compile(
    r"""(?ix)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|auth)\b(\s*[:=]\s*)
        (["']?)([^\s"',;)]{4,})(\3)"""
)
MAX_SNIPPET_LINES: Final = 12


def mask_text(text: str) -> str:
    """Replace secret-like values in ``text`` with a placeholder."""
    text = _SECRET.sub("[REDACTED]", text)
    return _ASSIGNED.sub(lambda m: f"{m[1]}{m[2]}{m[3]}[REDACTED]{m[5]}", text)


@dataclass(frozen=True)
class FindingView:
    """What the GitHub features need to know about one finding."""

    fingerprint: str
    id: str
    title: str
    severity: str
    confidence: str = ""
    status: str = "open"
    cwe: tuple[str, ...] = ()
    owasp: tuple[str, ...] = ()
    rule_id: str = ""
    description: str = ""
    remediation: str = ""
    path: str = ""
    start_line: int = 1
    end_line: int = 1
    snippet: tuple[tuple[int, str], ...] = field(default=())
    references: tuple[str, ...] = ()
    impact: str = ""
    engine: str = ""
    model_contributed: bool = False
    llm_dismissed: bool = False
    function: str = ""
    asvs: tuple[str, ...] = ()
    cvss: str = ""
    earlier_fingerprints: tuple[str, ...] = ()
    change: str = ""
    mode: str = ""  # what a gate rule or a team decision says it does; empty: its severity decides

    @property
    def is_open(self) -> bool:
        """Open and confirmed findings are reported; the rest are resolved."""
        return self.status in ("open", "confirmed")

    @property
    def counts(self) -> bool:
        """Whether it can fail a check: open, and not in the base of the change before it."""
        return self.is_open and self.change != "existing"

    @property
    def announced(self) -> bool:
        """Whether GitHub may be told of it: a monitored finding is in the reports only."""
        return self.is_open and self.mode != "monitor"

    def fails(self, fail_on: str) -> bool:
        """Whether it fails the gate: by its mode, else by its severity."""
        if not self.counts:
            return False
        if self.mode:
            return self.mode == "block"
        return fail_on != "none" and self.rank >= SEVERITIES.index(fail_on)

    @property
    def rank(self) -> int:
        """Severity as a number, higher is worse."""
        return SEVERITIES.index(self.severity) if self.severity in SEVERITIES else 0


def _dump(item: Any) -> Mapping[str, Any]:
    if isinstance(item, Mapping):
        return item
    dump = getattr(item, "model_dump", None)
    if callable(dump):
        data: Mapping[str, Any] = dump(mode="json")
        return data
    raise TypeError(f"cannot read a finding from {type(item).__name__}")


def _ref_ids(items: Iterable[Any] | None) -> tuple[str, ...]:
    out = [str(r.get("id", "")) if isinstance(r, Mapping) else str(r) for r in items or ()]
    return tuple(x for x in out if x)


def _without_mock_text(data: Mapping[str, Any]) -> Mapping[str, Any]:
    """``data`` with the offline mock provider's fixed impact and remediation replaced.

    An issue shows the weakness library's text instead, as the reports and the dashboard do.
    """
    reviews = (data.get("provenance") or {}).get("llm_reviews") or ()
    if not reviews or any(r.get("provider") != "mock" for r in reviews):
        return data
    from codekavach.report.model.library import lookup  # noqa: PLC0415 - loads the library

    entry = lookup(tuple(int(c) for c in data.get("cwe") or () if str(c).isdigit()))
    advice = f"{entry.short_term}\n\n{entry.long_term}"
    return {**data, "impact": entry.impact, "remediation": advice}


def _review(data: Mapping[str, Any]) -> Mapping[str, Any]:
    """The model review the finding rests on; the offline mock provider is not a model."""
    reviews = (data.get("provenance") or {}).get("llm_reviews") or ()
    kept = [r for r in reviews if isinstance(r, Mapping) and r.get("provider") != "mock"]
    return kept[-1] if kept else {}


def _cvss(data: Mapping[str, Any]) -> str:
    """The CVSS vector with its score, from a stored finding or from a ``cvss`` entry."""
    given = data.get("cvss")
    if given and not isinstance(given, Mapping):
        return str(given)
    pairs = [
        (data.get(f"{version}_vector"), data.get(f"{version}_score"))
        for version in ("cvss4", "cvss31")
    ]
    if isinstance(given, Mapping):
        pairs.insert(0, (given.get("vector"), given.get("score")))
    vector, score = next((pair for pair in pairs if pair[0]), ("", None))
    return f"{vector} ({score})" if vector and score is not None else str(vector)


def _asvs(data: Mapping[str, Any]) -> tuple[str, ...]:
    """The ASVS requirements; a stored finding keeps them among its taxonomy references."""
    rows = [r for r in data.get("taxonomy") or () if isinstance(r, Mapping)]
    return _ref_ids(data.get("asvs") or [r for r in rows if r.get("scheme") == "owasp-asvs"])


def _impact(value: object) -> str:
    """The words of an impact: the model's own field also holds its level on the risk matrix."""
    if isinstance(value, Mapping):
        value = value.get("narrative")
    return str(value or "")


def _snippet(data: Mapping[str, Any], start: int, end: int) -> tuple[tuple[int, str], ...]:
    evidence = data.get("evidence")
    lines: list[tuple[int, str]] = []
    if isinstance(evidence, Mapping) and isinstance(evidence.get("snippet"), str):
        lines = [(start + i, t) for i, t in enumerate(evidence["snippet"].splitlines())]
    elif isinstance(evidence, list) and evidence and isinstance(evidence[0], Mapping):
        lines = [
            (int(x["number"]), str(x.get("text", ""))) for x in evidence[0].get("lines", ()) or ()
        ]
    keep = [(n, t) for n, t in lines if start - 2 <= n <= end + 2] or lines
    return tuple((n, mask_text(t)) for n, t in keep[:MAX_SNIPPET_LINES])


def normalize(item: Any) -> FindingView:
    """Build a ``FindingView`` from a model or a dictionary."""
    data = _without_mock_text(_dump(item))
    locations = data.get("locations") or []
    loc: Mapping[str, Any] = locations[0] if locations else {}
    start = int(loc.get("start_line") or 1)
    end = int(loc.get("end_line") or start)
    llm = data.get("llm") or data.get("llm_verdict") or {}
    prov = data.get("provenance") or {}
    engines = prov.get("engines") or []
    rule = data.get("rule_id") or (engines[0].get("rule_id") if engines else "") or ""
    fingerprint = str(data.get("fingerprint") or data.get("id") or "")
    if not fingerprint:
        raise ValueError("a finding needs a fingerprint or an id")
    refs = data.get("references") or []
    verdict = str(llm.get("verdict") or "").lower() if isinstance(llm, Mapping) else ""
    review = _review(data)
    return FindingView(
        fingerprint=fingerprint,
        id=str(data.get("id") or fingerprint),
        title=mask_text(str(data.get("title") or "Finding"))[:200],
        severity=str(data.get("severity") or "info").lower(),
        confidence=str(data.get("confidence") or ""),
        status=str(data.get("status") or "open").lower(),
        cwe=tuple(f"CWE-{c}" if str(c).isdigit() else str(c) for c in data.get("cwe") or ()),
        owasp=_ref_ids(data.get("owasp")),
        rule_id=str(rule),
        description=mask_text(str(data.get("description") or llm.get("reasoning") or ""))[:3000],
        remediation=mask_text(str(data.get("remediation") or llm.get("remediation") or ""))[:3000],
        path=str(loc.get("path") or ""),
        start_line=start,
        end_line=end,
        snippet=_snippet(data, start, end),
        references=tuple(
            str(r.get("url") or r.get("id") or "") if isinstance(r, Mapping) else str(r)
            for r in refs
        ),
        impact=mask_text(_impact(data.get("impact")) or _impact(llm.get("impact")))[:3000],
        engine=str(engines[0].get("engine") or engines[0].get("engine_id") or "")
        if engines
        else "",
        model_contributed=bool(llm or review),
        llm_dismissed=verdict in ("false_positive", "dismissed", "not_vulnerable")
        or review.get("is_vulnerable") is False,
        function=str(loc.get("function") or loc.get("symbol") or ""),
        asvs=_asvs(data),
        cvss=_cvss(data),
        earlier_fingerprints=tuple(str(fp) for fp in data.get("earlier_fingerprints") or ()),
        change=str(data.get("change") or ""),
        mode=str((data.get("gate") or {}).get("mode") or ""),
    )


def normalize_all(findings: Iterable[Any]) -> list[FindingView]:
    """Normalise a collection, dropping duplicate fingerprints (first one wins)."""
    seen: dict[str, FindingView] = {}
    for item in findings:
        view = normalize(item)
        seen.setdefault(view.fingerprint, view)
    return list(seen.values())


def scan_findings(scan: Any) -> list[Any]:
    """The raw findings of a scan object, a ``{"findings": [...]}`` dictionary or a list."""
    if isinstance(scan, Mapping):
        return list(scan.get("findings") or [])
    if isinstance(scan, (list, tuple)):
        return list(scan)
    return list(getattr(scan, "findings", ()) or ())
