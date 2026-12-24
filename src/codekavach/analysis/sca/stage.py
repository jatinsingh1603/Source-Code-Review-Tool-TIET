"""``AnalyseScaStage``: inventory, SBOM and vulnerable-dependency candidates (E19-01, E19-02).

Reads manifests and lock files from the scanned tree, publishes the ``dependencies`` and ``sbom``
artefacts and one candidate per vulnerable component (all of its advisories listed, the worst
severity first) as this stage's part of ``candidates.raw``. It makes no network call: advisories
come from the local mirror (``codekavach sca update``) plus the seed bundled with the package.

A candidate carries ``engine="codekavach-sca"``, ``rule_id="sca.vulnerable-dependency"``, CWE-1395
(and the advisory CWEs) and the properties ``sca.package``, ``sca.version``, ``sca.ecosystem``,
``sca.advisory``, ``sca.advisories``, ``sca.aliases``, ``sca.cve``, ``sca.fixed``,
``sca.reachability``, ``sca.kev``, ``sca.epss``, ``sca.exploits`` and ``sca.sources``. Every
enrichment value has a ``sca.<signal>.provenance`` property (``cvss``, ``kev``, ``epss``,
``exploit``) naming its source, snapshot date and a confidence note; ``engine_severity`` comes
from the CVSS v3 score recomputed locally from the vector the fallback chain chose
(``sca.severity_basis``). The reachability hint lowers or raises confidence and orders findings
(with Known Exploited, then EPSS, then CVSS) but never removes a candidate.

Owning epic: E19.
"""

import os
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

from codekavach.analysis.sca import keys as sca_keys
from codekavach.analysis.sca.adapters import ADAPTERS, MatcherUnavailable
from codekavach.analysis.sca.advisories import (
    AdvisoryMatch,
    Mirror,
    UnknownMatch,
    default_mirror_dir,
    load_mirror,
    match,
    normalise_name,
    severity_band,
)
from codekavach.analysis.sca.enrich import (
    CvssChain,
    CvssChoice,
    Enricher,
    ExploitIndex,
    cvss4_valid,
    priority_key,
)
from codekavach.analysis.sca.manifests import build_graph, is_manifest_path
from codekavach.analysis.sca.mirror import mirror_status
from codekavach.analysis.sca.model import DependencyGraph
from codekavach.analysis.sca.online import OnlineLookupError, lookup
from codekavach.analysis.sca.reach import ReachIndex
from codekavach.analysis.sca.reachability import CALLED, IMPORTED, UNREACHABLE, classify
from codekavach.analysis.sca.reconcile import agreement_bonus, reconcile
from codekavach.analysis.sca.sbom import to_cyclonedx
from codekavach.analysis.sca.versions import parseable, sort_key
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, Confidence, Language, Location, Severity
from codekavach.core.models.enums import CandidateKind
from codekavach.core.models.fingerprint import FingerprintParts, fingerprint_fields, snippet_hash
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import StageCategory
from codekavach.ingest.encoding import read_source_text
from codekavach.ingest.models import SourceFile
from codekavach.parsing.callgraph import CallGraph

SCA_ENGINE: Final = "codekavach-sca"
RULE_ID: Final = "sca.vulnerable-dependency"
ONLINE: Final = "osv-online"
MAX_MANIFEST_BYTES: Final = 5 * 1024 * 1024
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_STEP_UP = {
    Confidence.LOW: Confidence.MEDIUM,
    Confidence.MEDIUM: Confidence.HIGH,
    Confidence.HIGH: Confidence.HIGH,
}
_LOG = get_logger("codekavach.analysis.sca.stage")
# Ordering within the same KEV status: a called symbol first, then imported, unknown, unreachable.
_REACH_ORDER: Final = {CALLED: 0, IMPORTED: 1, "unknown": 2, UNREACHABLE: 3}


def read_manifests(root: Path, paths: list[str]) -> dict[str, str]:
    """Texts of the manifest files among ``paths`` (relative to ``root``)."""
    texts: dict[str, str] = {}
    for path in paths:
        if not is_manifest_path(path):
            continue
        file = root / path
        try:
            if file.stat().st_size <= MAX_MANIFEST_BYTES:
                texts[path] = read_source_text(file)
        except OSError:
            continue
    return texts


def run_adapters(
    ctx: RunContext, graph: DependencyGraph, directory: Path
) -> list[list[AdvisoryMatch]]:
    """Rows from the optional matchers named by ``CODEKAVACH_SCA_ADAPTERS``.

    ``auto`` (the default) runs those whose executable is installed (Trivy additionally needs its
    pinned digest); ``none`` runs no third-party matcher; a comma list names them. An absent or
    failing matcher is skipped and recorded, never fatal.
    """
    wanted = os.environ.get("CODEKAVACH_SCA_ADAPTERS", "auto").strip().lower()
    if wanted == "none":
        return []
    names = list(ADAPTERS) if wanted in {"auto", ""} else [n.strip() for n in wanted.split(",")]
    rows: list[list[AdvisoryMatch]] = []
    for name in names:
        runner = ADAPTERS.get(name)
        if runner is None:
            continue
        try:
            rows.append(runner(ctx.source_root, graph.dependencies, directory))
        except MatcherUnavailable as error:
            _LOG.info("sca_matcher_skipped", matcher=name, reason=str(error)[:120])
    return rows


def _online_rows(ctx: RunContext, graph: DependencyGraph) -> list[list[AdvisoryMatch]]:
    """Matches from the optional OSV online lookup (``sca.online_lookup``, off by default).

    Only :func:`codekavach.analysis.sca.online.public_components` reach the network, through the
    allow-listed transport; ``sca.offline``, the air-gapped profile and ``--offline`` refuse it.
    The records are matched with the native range evaluation, so the online path never decides
    a version range differently from the mirror. A failure degrades to the offline result.
    """
    sca = ctx.config.sca
    if not sca.online_lookup or sca.offline or ctx.config.profile == "airgapped":
        return []
    try:
        records = lookup(graph.dependencies)
    except OnlineLookupError as error:
        _LOG.warning("sca_online_lookup_failed", reason=str(error)[:120])
        return []
    online = Mirror()
    for record in records:
        online.add(record)
    rows = [
        replace(m, source=ONLINE, sources=(ONLINE,))
        for m in match(tuple(d for d in graph.dependencies if not d.is_internal), online)
    ]
    return [rows]


def _fmt_pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _message(
    first: AdvisoryMatch, matches: list[AdvisoryMatch], reach_note: str, signal_note: str
) -> str:
    dep = first.dependency
    cves = [m.cve or m.advisory_id for m in matches]
    head = f"Vulnerable dependency: {dep.name} {dep.version} ({', '.join(cves[:3])}{'...' if len(cves) > 3 else ''})"
    lines = [head]
    for m in matches[:6]:
        fixed = f" Fixed in {', '.join(m.fixed[:2])}." if m.fixed else ""
        lines.append(f"- {m.advisory_id} ({m.cve or 'no CVE'}), {m.severity}: {m.summary}.{fixed}")
    fixes = [m.fixed[0] for m in matches if m.fixed]
    if fixes:
        newest = max(fixes, key=sort_key(dep.ecosystem))
        lines.append(
            f"Remediation: upgrade {dep.name} to {newest} or later (resolves all listed advisories)."
        )
    lines.append(reach_note)
    lines.append(signal_note)
    return "\n".join(lines)[:2000]


def build_candidates(  # noqa: PLR0915
    matches: list[AdvisoryMatch],
    reach: ReachIndex,
    enricher: Enricher,
    sources: list[str],
    graph: CallGraph | None = None,
    chain: CvssChain | None = None,
    exploits: ExploitIndex | None = None,
    snapshot: str | None = None,
) -> list[Candidate]:
    """One candidate per vulnerable component, highest exploitation priority first."""
    chain = chain or CvssChain(Path("/nonexistent"))
    exploits = exploits or ExploitIndex(None)
    choices: dict[int, CvssChoice] = {}
    rescored: list[AdvisoryMatch] = []
    for m in matches:
        choice = chain.choose(m.cve, m.cvss_vector, m.advisory_id, m.aliases, snapshot)
        if choice.score is not None:
            m = replace(
                m,
                cvss_vector=choice.vector,
                cvss_score=choice.score,
                severity=severity_band(choice.score),
                severity_basis=f"cvss31-recomputed:{choice.step}",
                cvss_source=choice.step,
                cvss_snapshot=choice.provenance.snapshot_date,
            )
        choices[id(m)] = choice
        rescored.append(m)
    matches = rescored
    grouped: dict[tuple[str, str], list[AdvisoryMatch]] = {}
    for m in matches:
        grouped.setdefault((m.dependency.purl, m.dependency.resolved_from), []).append(m)
    built: list[tuple[list[AdvisoryMatch], Location, str]] = []
    for group in grouped.values():
        group.sort(key=lambda m: (-_RANK[m.severity], m.advisory_id))
        dep = group[0].dependency
        built.append(
            (
                group,
                Location(
                    path=dep.resolved_from, start_line=dep.line, end_line=dep.line, symbol=dep.name
                ),
                dep.purl,
            )
        )
    parts = [
        FingerprintParts(
            engine=SCA_ENGINE,
            rule_id=RULE_ID,
            path=location.path,
            symbol=None,
            snippet_hash=snippet_hash([purl.rsplit("@", 1)[0]]),
            start_line=location.start_line,
        )
        for _, location, purl in built
    ]
    out: list[tuple[tuple[int, int, float, float], Candidate]] = []
    for (group, location, _), identity in zip(built, fingerprint_fields(parts), strict=True):
        first = group[0]
        dep = first.dependency
        symbols = tuple(dict.fromkeys(x for m in group for x in m.symbols))
        verdict = classify(dep, reach.reach(dep), symbols, graph)
        if verdict.status == CALLED:
            reach_note = f"Reachability: an advisory-named symbol is called ({verdict.evidence})."
            confidence = Confidence.HIGH
        elif verdict.status == IMPORTED:
            where = f" ({verdict.evidence})" if verdict.evidence else ""
            reach_note = f"Reachability: the package is imported{where}; basis: {verdict.basis}."
            confidence = Confidence.HIGH
        elif verdict.status == UNREACHABLE:
            reach_note = "Reachability: no import of the package was found in the scanned code; it may be a transitive or unused dependency."
            confidence = Confidence.LOW
        else:
            reach_note = "Reachability: unknown for this ecosystem."
            confidence = Confidence.MEDIUM
        if any(agreement_bonus(m) for m in group):
            confidence = _STEP_UP[confidence]
        cves = list(dict.fromkeys(m.cve for m in group if m.cve))
        signals = [enricher.signals(c) for c in cves]
        kev_hits = [c for c, s in zip(cves, signals, strict=True) if s.kev]
        epss_max = max((s.epss for s in signals if s.epss is not None), default=None)
        if enricher.kev_snapshot is None and enricher.epss_snapshot is None:
            signal_note = "Exploitation data: no KEV or EPSS snapshot installed (run `codekavach sca update`)."
        else:
            kev_text = f"KEV: {', '.join(kev_hits)} listed" if kev_hits else "KEV: none listed"
            epss_text = (
                f"EPSS max {_fmt_pct(epss_max)}" if epss_max is not None else "EPSS: no score"
            )
            signal_note = f"Exploitation data: {kev_text}; {epss_text} (KEV {enricher.kev_snapshot}, EPSS {enricher.epss_snapshot})."
        severity = Severity(group[0].severity)
        cwe = tuple(dict.fromkeys((1395, *[c for m in group for c in m.cwe])))
        props: list[tuple[str, str]] = [
            ("sca.package", dep.name),
            ("sca.version", dep.version),
            ("sca.ecosystem", dep.ecosystem),
            ("sca.advisory", first.advisory_id),
            ("sca.advisories", ",".join(m.advisory_id for m in group)[:480]),
            ("sca.reachability", verdict.status),
            ("sca.reachability_basis", verdict.basis),
            ("sca.matchers", ",".join(dict.fromkeys(x for m in group for x in m.sources))),
            ("sca.sources", ",".join(sources)[:200] or "seed"),
        ]
        if cves:
            props.append(("sca.cve", ",".join(cves)[:480]))
        fixed = [m.fixed[0] for m in group if m.fixed]
        if fixed:
            props.append(("sca.fixed", max(fixed, key=sort_key(dep.ecosystem))))
        if kev_hits:
            props.append(("sca.kev", ",".join(kev_hits)[:200]))
        if epss_max is not None:
            props.append(("sca.epss", f"{epss_max:.5f}"))
        aliases = tuple(dict.fromkeys(a for m in group for a in m.aliases))
        if aliases:
            props.append(("sca.aliases", ",".join(aliases)[:480]))
        choice = choices[id(first)]
        props.append(("sca.severity_basis", first.severity_basis))
        if first.cvss_score is not None and first.cvss_vector:
            props.append(("cvss31_score", f"{first.cvss_score:.1f}"))
            props.append(("sca.cvss_vector", first.cvss_vector))
        if first.published_score is not None:
            props.append(("sca.published_score", f"{first.published_score:.1f}"))
        props.append(("sca.cvss.provenance", choice.provenance.render()))
        props.append(("sca.kev.provenance", enricher.kev_provenance().render()))
        props.append(("sca.epss.provenance", enricher.epss_provenance().render()))
        found = [e for c in cves for e in exploits.exploits(c)]
        if found:
            ids = ",".join(dict.fromkeys(f"EDB-{e.edb_id}" for e in found))
            props.append(("sca.exploits", ids[:200]))
        if exploits.snapshot is None:
            exploit_prov = "source=exploit-db; snapshot_date=none; confidence_note=no index configured (sca.exploit_index); unavailable"
        else:
            exploit_prov = (
                f"source=exploit-db; snapshot_date={exploits.snapshot}; confidence_note="
                "metadata only, latest entry date; listed exploits are not verified here"
            )
        props.append(("sca.exploit.provenance", exploit_prov))
        vector4 = next((m.cvss4_vector for m in group if m.cvss4_vector), None)
        if vector4 and cvss4_valid(vector4):
            props.append(("sca.cvss4_vector", vector4))
        rank = priority_key(bool(kev_hits), epss_max, first.cvss_score)
        out.append(
            (
                (rank[0], _REACH_ORDER.get(verdict.status, 3), rank[1], rank[2]),
                Candidate.create(
                    rule_id=RULE_ID,
                    engine=SCA_ENGINE,
                    cwe=cwe,
                    locations=(location,),
                    engine_severity=severity,
                    engine_confidence=confidence,
                    **identity,
                    kind=CandidateKind.DEPENDENCY,
                    language=Language.UNKNOWN,
                    message=_message(first, group, reach_note, signal_note),
                    properties=tuple(props),
                ),
            )
        )
    out.sort(key=lambda item: item[0])
    return [candidate for _, candidate in out]


def _with_exploitability(
    sbom: dict[str, Any], candidates: list[Candidate], graph: DependencyGraph
) -> dict[str, Any]:
    """``sbom`` with one statement per advisory, carrying the same reachability hint as the report.

    The state is always ``in_triage``: an import or call-graph hint is not evidence enough to say
    that a component is, or is not, exploitable.
    """
    refs = {(d.ecosystem, d.name, d.version): d.purl for d in graph.dependencies}
    statements: list[dict[str, Any]] = []
    for candidate in candidates:
        props = dict(candidate.properties)
        ref = refs.get((props["sca.ecosystem"], props["sca.package"], props["sca.version"]))
        if ref is None:
            continue
        detail = f"reachability: {props['sca.reachability']} ({props['sca.reachability_basis']})"
        statements.extend(
            {
                "id": advisory,
                "affects": [{"ref": ref}],
                "analysis": {"state": "in_triage", "detail": detail},
            }
            for advisory in props["sca.advisories"].split(",")
        )
    return {**sbom, "vulnerabilities": statements}


class AnalyseScaStage:
    """Dependency inventory, SBOM and advisory matching, entirely offline (E19)."""

    name = "analyse-sca"
    version = "2"
    requires = frozenset({keys.FILES})
    optional_requires = frozenset({keys.SYMBOLS, keys.CALL_GRAPH})
    provides = frozenset({keys.CANDIDATES_RAW, sca_keys.DEPENDENCIES, sca_keys.SBOM})
    category = StageCategory.ANALYSE
    # The advisory mirror changes while the code does not: a cached result would hide new advisories.
    cacheable = False

    def run(self, ctx: RunContext) -> None:
        """Publish the inventory, the SBOM and this stage's part of ``candidates.raw``."""
        files = ctx.artefacts.get_list(keys.FILES, SourceFile)
        root = ctx.source_root
        enabled = ctx.config.sca.enabled and ctx.config.engines.native.sca
        texts = read_manifests(root, [f.path for f in files]) if enabled else {}
        graph, failed = build_graph(
            texts, ctx.config.sca.internal_scopes, ctx.config.sca.public_registries
        )
        skipped = sum(dep.is_internal for dep in graph.dependencies)
        if skipped:
            _LOG.warning("sca_internal_not_matched", components=skipped)
        for path in failed:
            ctx.fail_item(f"manifest:{path[:60]}", "sca_manifest_unparseable")
        ctx.artefacts.put(sca_keys.DEPENDENCIES, graph)
        project = root.name or "application"
        sbom = to_cyclonedx(graph, project)
        call_graph = (
            ctx.artefacts.get(keys.CALL_GRAPH, CallGraph)
            if ctx.artefacts.has(keys.CALL_GRAPH)
            else None
        )
        candidates = self._match(ctx, graph, files, call_graph)
        ctx.artefacts.put(sca_keys.SBOM, _with_exploitability(sbom, candidates, graph))
        ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, candidates)

    @staticmethod
    def _match(
        ctx: RunContext,
        graph: DependencyGraph,
        files: list[SourceFile],
        call_graph: CallGraph | None = None,
    ) -> list[Candidate]:
        if not graph.dependencies:
            return []
        for dep in graph.dependencies:
            if dep.version and not parseable(dep.ecosystem, dep.version):
                ctx.fail_item(f"version:{dep.purl[:60]}", "sca_version_unparseable")
        directory = default_mirror_dir()
        stale = [
            row.source
            for row in mirror_status(directory, ctx.config.sca.mirror_max_age_days)
            if row.stale
        ]
        if stale:
            _LOG.warning("sca_mirror_stale", sources=len(stale))
        wanted = {(d.ecosystem, normalise_name(d.ecosystem, d.name)) for d in graph.dependencies}
        mirror = load_mirror(directory, wanted)
        unknown: list[UnknownMatch] = []
        matches = reconcile(
            match(graph.dependencies, mirror, unknown),
            *run_adapters(ctx, graph, directory),
            *_online_rows(ctx, graph),
        )
        for row in unknown:
            ctx.fail_item(f"advisory:{row.advisory_id[:40]}:{row.purl[:40]}", "sca_range_unknown")
        floor = _RANK[ctx.config.sca.min_severity]
        matches = [m for m in matches if _RANK[m.severity] >= floor]
        if not matches:
            return []
        reach = ReachIndex()
        for file in files:
            if ctx.config.sca.reachability and file.language.value in {
                "python",
                "javascript",
                "typescript",
            }:
                try:
                    text = read_source_text(ctx.source_root / file.path)
                except OSError:
                    continue
                reach.add_file(file.path, file.language.value, text)
        index = ctx.config.sca.exploit_index.strip()
        return build_candidates(
            matches,
            reach,
            Enricher(directory),
            mirror.sources,
            call_graph,
            CvssChain(directory),
            ExploitIndex(Path(index).expanduser() if index else None),
            mirror.snapshot_date,
        )
