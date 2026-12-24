"""Build the report document from a stored scan, its findings and the ledger.

Owning epic: E13. MVP; extended by E30, which adds the full audit report structure.

``build_report_document`` is the seam ``codekavach report``, the self-test and the server call. It
is deterministic and model-free: given the same scan, findings, settings and ledger summary it
produces the same document (apart from ``generated_at``). ``summarise_ledger`` gathers the figures
of the privacy attestation from the ledger and the scan's stored artefacts; it reads counts,
hashes and settings, and counts placeholder tokens in the sanitised payloads when the ledger key is
available, never keeping any payload text.
"""

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from codekavach import __version__
from codekavach.config import Settings
from codekavach.config.provider_terms import recipient_of, recorded_provider, recorded_tier
from codekavach.core.coverage import coverage_notes, without_rules_notes
from codekavach.core.log import get_logger
from codekavach.core.models.access import AccessMap, AskedRoutes
from codekavach.core.models.base import KavachModel
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.change import AggregateDecisions, ChangeSet
from codekavach.core.models.disclosure import DisclosureRows, PayloadStub
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.enums import EgressOutcome, Severity, TrustTier
from codekavach.core.models.finding import Finding
from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.core.models.scan import Scan
from codekavach.core.models.summary import EgressTotals, ScanSummary
from codekavach.core.models.timeutil import utc_now
from codekavach.core.notices import MOCK_FALLBACK, NOT_REVIEWED, Notice, is_coverage_notice
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.base import ArtefactError
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.usage import read_notices, reused_rows
from codekavach.privacy.chain import check_chain
from codekavach.privacy.egress.assistant_answers import open_answers
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.levels import plan_for
from codekavach.privacy.policy.records import PolicyDecisionRow
from codekavach.report.model.access import AccessView, access_limit
from codekavach.report.model.compliance import editions_of
from codekavach.report.model.control import (
    Classification,
    DistributionEntry,
    DocumentControl,
    SignOff,
    VersionEntry,
)
from codekavach.report.model.decisions import ChangeView, SettledView
from codekavach.report.model.document import (
    OFFLINE_NOTICE,
    SECTION_ORDER,
    PrivacyAttestation,
    ReportDocument,
    ReportProfile,
    ReportProfileError,
    ZeroLeak,
    compute_content_hash,
)
from codekavach.report.model.finding_view import (
    DiscoveryView,
    FindingView,
    discoveries_dropped,
)
from codekavach.report.model.ids import ReportIdScheme, assign_report_ids
from codekavach.report.model.method import (
    Methodology,
    RatingMethod,
    ToolRecord,
    default_privacy_levels,
    default_rating_method,
    default_steps,
)
from codekavach.report.model.scope import (
    GENERAL_COVERAGE,
    Coverage,
    EngagementScope,
    Limitation,
    Target,
    not_reviewed_label,
)
from codekavach.report.narrative import AggregatedFacts, build_roadmap, executive_summary
from codekavach.report.narrative.llm import ModelSummary, apply_model_summary
from codekavach.report.narrative.maturity import build_maturity
from codekavach.risk.posture import compute_posture, weights_from_settings
from codekavach.risk.taxonomy.loader import Editions, load_knowledge_base

_log = get_logger(__name__)
DEFAULT_TITLE = "Secure Source Code Review"
_PLACEHOLDER = re.compile(PLACEHOLDER_PATTERN)
_KIND_NAMES = {"SECRET": "secret", "PII": "pii", "TERM": "term"}


@dataclass(frozen=True)
class LedgerSummary:
    """The ledger and artefact figures of one scan that the attestation prints."""

    head_hash: str | None = None
    entries: int = 0
    by_outcome: tuple[tuple[str, int], ...] = ()
    disclosure: tuple[tuple[str, str], ...] = ()
    not_reviewed: tuple[tuple[str, int], ...] = ()
    zero_leak: ZeroLeak = field(default_factory=ZeroLeak)
    chain_ok: bool | None = None
    chain_detail: str | None = None
    chain_guarantee: str | None = None
    assistant_answers: str = ""
    requests_sent: int = 0
    requests_blocked: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    placeholders_by_type: tuple[tuple[str, int], ...] = ()
    placeholders_counted: bool = False
    files: tuple[tuple[str, str, int], ...] = ()
    provider: str | None = None
    model: str | None = None
    policy_hashes: tuple[str, ...] = ()
    levels_by_provider: tuple[tuple[str, str], ...] = ()
    recipients: tuple[tuple[str, str], ...] = ()
    comments_retained: bool = False
    level_groups: tuple[tuple[str, str, int], ...] = ()
    never_send: int = 0
    discovery: DiscoveryResults = field(default_factory=DiscoveryResults)
    access: AccessMap = field(default_factory=AccessMap)
    change: ChangeSet = field(default_factory=ChangeSet)
    decisions: AggregateDecisions = field(default_factory=AggregateDecisions)
    notices: tuple[Notice, ...] = ()  # what the scan recorded about its model review


def _group_of(path: str) -> str:
    """The glob of the top-level directory of ``path``; a file at the root is not named."""
    head, sep, _ = path.partition("/")
    return f"{head}/**" if sep else "(project root)"


def _policy_groups(store: OnDiskArtefactStore) -> tuple[tuple[tuple[str, str, int], ...], int]:
    """Candidates per (top-level directory, level), and the never-sent count (E25-03).

    One row per group, never per file: the attestation is forwarded to regulators and must not
    carry the repository tree.
    """
    if not store.has(keys.POLICY_DECISIONS) or not store.has(keys.CANDIDATES):
        return (), 0
    asked = list(store.get_list(keys.CANDIDATES, Candidate))
    if store.has(keys.DISCOVERY_PLAN):  # functions no rule flagged, sent under the same policy
        asked += store.get_list(keys.DISCOVERY_PLAN, Candidate)
    paths = {
        str(candidate.id): candidate.locations[0].path for candidate in asked if candidate.locations
    }
    if store.has(keys.AUTHZ_ASKED):  # routers asked about in stand-ins
        for table in store.get_list(keys.AUTHZ_ASKED, AskedRoutes):
            paths[str(table.candidate_id)] = table.files[0]
    groups: Counter[tuple[str, str]] = Counter()
    never_send = 0
    for row in store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow):
        if row.block_code in {"policy_never_send", "protected_content"}:
            never_send += 1
            continue
        path = paths.get(str(row.candidate_id))
        if path is not None and not row.withheld:
            groups[(_group_of(path), row.level.value)] += 1
    rows = tuple((group, level, count) for (group, level), count in sorted(groups.items()))
    return rows, never_send


def _policy_figures(
    records: Sequence[Any],
) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...], bool]:
    """Distinct policy hashes, (provider, level) per sent request, and whether comments went."""
    hashes = {record.policy_hash for record in records if record.policy_hash is not None}
    sent = [record for record in records if record.outcome is EgressOutcome.SENT]
    levels = {(str(record.provider), record.level.value) for record in sent}
    comments = any(plan_for(record.level).comments_retained for record in sent)
    return tuple(sorted(hashes)), tuple(sorted(levels)), comments


def _recipients(records: Sequence[Any], settings: Settings) -> tuple[tuple[str, str], ...]:
    """What each provider was asked, and whether that left the client's network.

    Empty for one provider: the figures of the scan are its figures.
    """
    asked: dict[str, Counter[str]] = {}
    for record in records:
        seen = asked.setdefault(str(record.provider), Counter())
        if record.outcome is EgressOutcome.SENT and record.ref_seq is None:
            seen["requests"] += 1
            seen["tokens"] += record.token_counts.prompt
    if len(asked) < 2:
        return ()
    return tuple(
        (
            name,
            f"{seen['requests']} requests, {seen['tokens']:,} prompt tokens; "
            + (
                "stayed on the client's network"
                if recorded_tier(name, settings) is TrustTier.LOCAL
                else "sent outside the client's network"
            ),
        )
        for name, seen in asked.items()
    )


def _exact_labels(state_dir: Path, scan_id: str) -> dict[str, dict[str, str]]:
    """By payload hash, the detector type of each placeholder whose label names a class only."""
    found: dict[str, dict[str, str]] = {}
    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(state_dir), scan_id)
        for key in (keys.PAYLOAD_INDEX, keys.EXPANDED_INDEX):
            if store.has(key):
                for stub in store.get_list(key, PayloadStub):
                    found.setdefault(stub.payload_hash, {}).update(stub.detected)
    except Exception:  # noqa: BLE001 - without the index the labels themselves are counted
        _log.info("report_payload_index_unreadable")
    return found


def _placeholder_counts(
    reader: Any, records: Sequence[Any], exact: Mapping[str, Mapping[str, str]]
) -> tuple[tuple[str, int], ...] | None:
    """Placeholder tokens by type across the scan's payloads, or None when unreadable."""
    counts: Counter[str] = Counter()
    seen: set[str] = set()
    try:
        for record in records:
            if record.payload_hash in seen:
                continue
            seen.add(record.payload_hash)
            text = reader.payload_text(record.payload_hash)
            if text is None:
                continue
            for match in _PLACEHOLDER.finditer(text.expose()):
                kind = _KIND_NAMES.get(match.group(1), match.group(1).lower())
                types = exact.get(record.payload_hash, {})
                counts[f"{kind}:{types.get(match.group(), match.group(2))}"] += 1
    except Exception:  # noqa: BLE001 - payloads need the ledger key; counts are optional
        _log.info("report_payload_counts_unavailable")
        return None
    return tuple(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])))


def _files(store: OnDiskArtefactStore) -> tuple[tuple[str, str, int], ...]:
    if not store.has(keys.FILES):
        return ()
    raw = store.get_json(keys.FILES)
    if not isinstance(raw, list):
        return ()
    rows: list[tuple[str, str, int]] = []
    for item in raw:
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            lines = item.get("line_count")
            rows.append(
                (
                    str(item["path"]),
                    str(item.get("language", "unknown")),
                    int(lines) if isinstance(lines, int) else 0,
                )
            )
    return tuple(sorted(rows))


def _disclosure(store: OnDiskArtefactStore) -> tuple[tuple[str, str], ...]:
    """The disclosure figures of a scan, with its context rounds counted when the review ran."""
    for key in (keys.DISCLOSED, keys.DISCLOSURE):
        if store.has(key):
            return store.get(key, DisclosureRows).rows
    return ()


def _stored[T: KavachModel](store: OnDiskArtefactStore, key: str, model: type[T]) -> T:
    """The artefact ``key``, or an empty one when the scan has none."""
    return store.get(key, model) if store.has(key) else model()


def stored_decisions(state_dir: Path, scan_id: str) -> tuple[ChangeSet, AggregateDecisions]:
    """What a stored scan was compared with, and what its suppressions and baseline did.

    Empty when the scan has neither, or when its artefacts were removed since.
    """
    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(state_dir), scan_id)
        return (
            _stored(store, keys.CHANGE_SET, ChangeSet),
            _stored(store, keys.DECISIONS, AggregateDecisions),
        )
    except ArtefactError:
        return ChangeSet(), AggregateDecisions()


def _told(state_dir: Path, scan_id: str, settings: Settings) -> str:
    """What the MCP server told coding assistants about the scan, in words; empty for nothing."""
    answers = open_answers(state_dir, settings)
    if not answers.exists:
        return ""
    if not (report := answers.verify()).ok:
        return f"FAILED: the record does not verify, {report.detail}"
    totals = answers.totals(scan_id)
    return totals.sentence if totals.answers else ""


def summarise_ledger(
    state_dir: Path, scan_id: str, settings: Settings, *, zero_leak: ZeroLeak | None = None
) -> LedgerSummary:
    """The ledger head, counts, chain verification, disclosure figures and failure counts."""
    head: str | None = None
    entries = 0
    outcomes: Counter[str] = Counter()
    sent = blocked = prompt = completion = 0
    placeholders: tuple[tuple[str, int], ...] | None = None
    endpoints: Counter[tuple[str, str]] = Counter()
    policy: tuple[tuple[str, ...], tuple[tuple[str, str], ...], bool] = ((), (), False)
    recipients: tuple[tuple[str, str], ...] = ()
    chain = check_chain(StateLayout(state_dir), (scan_id,), settings)
    try:
        reader = open_reader(state_dir, settings=settings)
        records = list(reader.records(scan_id))
        for record in records:
            head, entries = record.entry_hash, entries + 1
            endpoints[(str(record.provider), str(record.model))] += 1
            outcomes[record.outcome.value] += 1
            if record.block_code is not None:
                blocked += 1
            elif record.ref_seq is None:
                sent += 1
                # A response record repeats its request's prompt count; count each request once.
                prompt += record.token_counts.prompt
            completion += record.token_counts.completion or 0
        placeholders = _placeholder_counts(reader, records, _exact_labels(state_dir, scan_id))
        policy = _policy_figures(records)
        recipients = _recipients(records, settings)
    except Exception:  # noqa: BLE001 - a scan that sent nothing has no ledger to read
        _log.info("report_ledger_unreadable")
    disclosure: tuple[tuple[str, str], ...] = ()
    failures: Counter[str] = Counter()
    files: tuple[tuple[str, str, int], ...] = ()
    groups: tuple[tuple[str, str, int], ...] = ()
    never_send = 0
    discovery = DiscoveryResults()
    access = AccessMap()
    change, decisions = ChangeSet(), AggregateDecisions()
    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(state_dir), scan_id)
        groups, never_send = _policy_groups(store)
        disclosure = _disclosure(store)
        if store.has(keys.ITEM_FAILURES):
            raw = store.get_json(keys.ITEM_FAILURES)
            if isinstance(raw, list):
                failures.update(
                    str(item.get("error_code", "unknown")) for item in raw if isinstance(item, dict)
                )
        files = _files(store)
        discovery = _stored(store, keys.DISCOVERY, DiscoveryResults)
        access = _stored(store, keys.AUTHZ_MAP, AccessMap)
        change = _stored(store, keys.CHANGE_SET, ChangeSet)
        decisions = _stored(store, keys.DECISIONS, AggregateDecisions)
    except Exception:  # noqa: BLE001 - the report is still useful without these figures
        _log.info("report_artefacts_unreadable")
    return LedgerSummary(
        head_hash=head,
        entries=entries,
        by_outcome=tuple(sorted(outcomes.items())),
        disclosure=disclosure + reused_rows(state_dir, scan_id),
        not_reviewed=tuple(sorted(failures.items())),
        zero_leak=zero_leak or ZeroLeak(),
        chain_ok=chain.ok,
        chain_detail=chain.detail,
        chain_guarantee=chain.guarantee,
        assistant_answers=_told(state_dir, scan_id, settings),
        requests_sent=sent,
        requests_blocked=blocked,
        tokens_prompt=prompt,
        tokens_completion=completion,
        placeholders_by_type=placeholders or (),
        placeholders_counted=placeholders is not None,
        files=files,
        provider=endpoints.most_common(1)[0][0][0] if endpoints else None,
        model=endpoints.most_common(1)[0][0][1] if endpoints else None,
        policy_hashes=policy[0],
        levels_by_provider=policy[1],
        recipients=recipients,
        comments_retained=policy[2],
        level_groups=groups,
        never_send=never_send,
        discovery=discovery,
        access=access,
        change=change,
        decisions=decisions,
        notices=read_notices(state_dir, scan_id),
    )


def _attestation(
    scan: Scan, settings: Settings | None, ledger: LedgerSummary | None
) -> PrivacyAttestation:
    summary = ledger or LedgerSummary()
    default_level = str(scan.privacy_level.value)
    levels: tuple[tuple[str, str], ...] = ()
    retention = "not set"
    local = True
    notice: str | None = None
    if settings is not None:
        # The level stays the scan's own: the settings may have changed since the scan ran.
        privacy = settings.privacy
        levels = tuple(
            (rule.pattern, "never_send" if rule.never_send else str(rule.level))
            for rule in privacy.paths
        )
        days = privacy.vault.retention_days
        retention = f"{days} days" if days is not None else "kept until the vault is destroyed"
        if scan.provider is not None:
            provider = recorded_provider(scan.provider, settings)
            local = provider is not None and not provider.is_remote  # not known here: not local
            if provider is not None and provider.kind.value in {"mock", "replay"}:
                notice = OFFLINE_NOTICE.format(kind=provider.kind.value)
    elif scan.provider in {"mock", "replay"}:
        notice = OFFLINE_NOTICE.format(kind=scan.provider)
    if scan.provider is not None and scan.provider not in {"mock", "replay"} and settings is None:
        local = False
    stated: tuple[tuple[str, str], ...] = ()
    if settings is not None and settings.privacy.literals.security_vocabulary_keeplist:
        # E26-02: the one literal setting that increases disclosure is stated, never implied.
        stated = (
            (
                "Security vocabulary kept in clear",
                "on: admin, owner, tenant, role, user, guest, read, write and delete appear "
                "verbatim inside enumeration strings",
            ),
        )
    return PrivacyAttestation(
        default_level=default_level,
        levels=levels,
        provider=scan.provider,
        model=scan.model,
        provider_is_local=local,
        provider_terms=recipient_of(scan.provider, settings)
        if settings is not None and scan.provider
        else None,
        offline_notice=notice,
        disclosure=summary.disclosure + stated,
        ledger_head_hash=summary.head_hash,
        ledger_entries=summary.entries,
        entries_by_outcome=summary.by_outcome,
        zero_leak=summary.zero_leak,
        retention=retention,
        chain_ok=summary.chain_ok,
        chain_detail=summary.chain_detail,
        chain_guarantee=summary.chain_guarantee,
        assistant_answers=summary.assistant_answers,
        requests_sent=summary.requests_sent,
        requests_blocked=summary.requests_blocked,
        tokens_prompt=summary.tokens_prompt,
        tokens_completion=summary.tokens_completion,
        placeholders_by_type=summary.placeholders_by_type,
        placeholders_counted=summary.placeholders_counted,
        policy_hash=summary.policy_hashes[0] if len(summary.policy_hashes) == 1 else None,
        policy_hashes_seen=len(summary.policy_hashes),
        levels_by_path_group=summary.level_groups,
        levels_by_provider=summary.levels_by_provider,
        recipients=summary.recipients,
        never_send_paths=summary.never_send,
        comments_retained=summary.comments_retained,
    )


def _revision_statement(scan: Scan) -> str:
    """Which version of the code the report is about, as far as the scan could tell."""
    if scan.git_commit is None:
        return (
            "The code reviewed is the copy supplied for the scan; no version-control revision "
            "was recorded for it."
        )
    if scan.git_dirty is None:
        return (
            "The code reviewed was read from a working tree at the commit above; whether it held "
            "uncommitted changes is not known."
        )
    if scan.git_dirty:
        return (
            "The code reviewed is the commit above with uncommitted changes, so the commit alone "
            "does not reproduce it."
        )
    return "The code reviewed is the version identified by the commit above."


NO_TABLES: Final = (
    "The tables of weaknesses and standards could not be read for this scan or this report. "
    "Findings may lack their OWASP category and their mapping to the clauses of a framework, and "
    "their severity rests on general defaults instead of the vectors of their weakness family. A "
    "clause without findings is no statement about it."
)


def _described(
    views: tuple[FindingView, ...], min_rank: int
) -> tuple[tuple[FindingView, ...], tuple[str, ...]]:
    """The findings that get an entry, and the sentence about those below the minimum severity."""
    counts = Counter(view.severity for view in views if view.severity_rank < min_rank)
    if not counts:
        return views, ()
    number = sum(counts.values())
    listed = ", ".join(
        f"{counts[each.value]} {each.value}" for each in Severity if counts[each.value]
    )
    are = "is" if number == 1 else "are"
    said = (
        f"{number} finding{'' if number == 1 else 's'} ({listed}) {are} counted in this report but "
        f"{are} not described in it, because the severity is below reporting.min_severity."
    )
    return tuple(view for view in views if view.severity_rank >= min_rank), (said,)


def _limitations(
    scan: Scan,
    settings: Settings | None,
    ledger: LedgerSummary | None,
    summary: ScanSummary | None = None,
    findings: Sequence[Finding] = (),
    *,
    counted_only: Sequence[str] = (),
) -> tuple[Limitation, ...]:
    items = [
        Limitation(
            id="L-1",
            kind="technique",
            statement="Static analysis only: the application was not executed, so runtime "
            "configuration, deployed infrastructure and third-party services were not tested.",
        ),
        Limitation(
            id=GENERAL_COVERAGE,
            kind="coverage",
            statement="Rule and taint coverage is limited to the languages and frameworks the "
            "rule packs model; business-logic flaws that do not match a rule may be missed.",
        ),
        Limitation(
            id="L-3",
            kind="model",
            statement="Model-assisted assessments are probabilistic and advisory. They lower or "
            "raise confidence but never remove a deterministic finding from this report.",
        ),
        Limitation(
            id="L-4",
            kind="dependencies",
            statement="Known-vulnerable third-party components are reported only where an "
            "engine for dependency analysis was enabled for the run.",
        ),
    ]
    notices = ledger.notices if ledger else ()
    fell_back = any(notice.code == MOCK_FALLBACK for notice in notices)  # says the same, with why
    if scan.provider in {None, "mock", "replay"} and not fell_back:
        items.append(
            Limitation(
                id="L-5",
                kind="model",
                statement="No live language model was used in this run; model verdicts, where "
                "shown, come from the offline provider.",
            )
        )
    items.extend(
        Limitation(
            id=f"L-{number}",
            kind="coverage" if is_coverage_notice(notice) else "model",
            statement=notice.message,
        )
        for number, notice in enumerate(notices, len(items) + 1)
    )
    unread = access_limit(scan.languages)
    if unread is not None and (settings is None or settings.engines.native.authz):
        items.append(Limitation(id=f"L-{len(items) + 1}", kind="coverage", statement=unread))
    if ledger and ledger.not_reviewed:
        failed = "; ".join(
            f"{not_reviewed_label(code)} ({count})" for code, count in ledger.not_reviewed
        )
        items.append(
            Limitation(
                id=f"L-{len(items) + 1}",
                kind="coverage",
                statement=f"Some candidates were not reviewed by the model: {failed}. They are "
                "still reported with their deterministic rating.",
            )
        )
    if summary is not None and summary.candidates_abstained:
        kinds = ", ".join(f"{kind} ({count})" for kind, count in summary.abstained_fact_kinds)
        facts = f" At privacy level L4 it named the facts it lacked: {kinds}." if kinds else ""
        items.append(
            Limitation(
                id=f"L-{len(items) + 1}",
                kind="model",
                statement=f"The model reached no verdict on {summary.candidates_abstained} of the "
                "findings it reviewed: what the privacy level let it see was not enough, or its "
                f"answers disagreed.{facts} They are marked undecided, keep their deterministic "
                "rating and need human review.",
            )
        )
    for note in (*counted_only, *coverage_notes(summary, settings)):
        items.append(Limitation(id=f"L-{len(items) + 1}", kind="coverage", statement=note))
    unmapped = any(f.risk is not None and f.risk.knowledge_base_version is None for f in findings)
    if unmapped or load_knowledge_base() is None:
        items.append(Limitation(id=f"L-{len(items) + 1}", kind="mapping", statement=NO_TABLES))
    return tuple(items)


def _engine_record(name: str, version: str) -> ToolRecord:
    """The report row of one engine, with its licence row from the engine manifest.

    An engine whose manifest row says it may not scan proprietary code ran only because the
    operator set its licence attestation, so the row says the client enabled it under their own
    licence and repeats the attestation sentence verbatim (E15-03). ``external-sarif.<tool>`` is
    looked up as ``external-sarif``.
    """
    from codekavach.analysis.engines.errors import attestation_sentence  # noqa: PLC0415
    from codekavach.analysis.engines.manifest import ManifestError, load_manifest  # noqa: PLC0415

    try:
        manifest = load_manifest()
    except (ManifestError, OSError):
        manifest = {}
    entry = manifest.get(name) or manifest.get(name.split(".", 1)[0])
    if entry is None:
        return ToolRecord(name=name, version=version, role="Detection engine")
    role = "Detection engine"
    if not entry.scans_proprietary_code:
        role = (
            "Detection engine, enabled by the client under their own licence. "
            f"Attestation: {attestation_sentence(entry.engine_id)}"
        )
    return ToolRecord(
        name=name,
        version=version,
        role=role,
        licence=entry.spdx_licence,
        distribution_mode=entry.distribution.value,
    )


def _tools(scan: Scan, findings: Sequence[Finding]) -> tuple[ToolRecord, ...]:
    tools: dict[str, ToolRecord] = {
        "CodeKavach": ToolRecord(
            name="CodeKavach",
            version=scan.codekavach_version or __version__,
            role="Orchestration, rules, taint analysis, privacy layer, reporting",
            licence="MIT",
            configuration_digest=scan.config_hash[:16],
        )
    }
    for finding in findings:
        for engine in finding.provenance.engines:
            name = engine.engine
            if name not in tools:
                tools[name] = _engine_record(name, engine.engine_version or "n/a")
    if scan.provider:
        tools[f"model:{scan.provider}"] = ToolRecord(
            name=f"{scan.provider} / {scan.model or 'default model'}",
            version="n/a",
            role="Model-assisted triage (advisory)",
            distribution_mode="local" if scan.provider in {"mock", "replay"} else "remote API",
        )
    return tuple(tools.values())


def offline_provider_kind(provider: str | None, settings: Settings | None) -> str | None:
    """``mock`` or ``replay`` when the scan's provider answers without a model, else ``None``."""
    if provider is None:
        return None
    if settings is not None and provider in settings.llm.providers:
        kind = settings.llm.providers[provider].kind.value
        return kind if kind in {"mock", "replay"} else None
    return provider if provider in {"mock", "replay"} else None


def _rating_method(findings: Sequence[Finding], settings: Settings) -> RatingMethod:
    """The rating method with the editions the findings were mapped to, else those configured."""
    configured = settings.risk.taxonomy
    chosen = Editions(configured.owasp_edition, configured.cwe_top25_edition)
    lists = load_knowledge_base(editions=editions_of(findings, chosen))
    if lists is None:
        return default_rating_method()
    return default_rating_method(owasp=lists.owasp_version, cwe_top25=lists.top25_version)


def build_report_document(
    scan: Scan,
    findings: Sequence[Finding],
    settings: Settings | None = None,
    ledger_summary: LedgerSummary | None = None,
    *,
    organisation: str | None = None,
    prepared_for: str | None = None,
    project_name: str | None = None,
    previous_ids: dict[str, str] | None = None,
    id_scheme: ReportIdScheme | None = None,
    scan_reference: str | None = None,
    model_summary: ModelSummary | None = None,
) -> ReportDocument:
    """The document for ``scan``: control, narrative, findings, attestation and appendices.

    ``model_summary`` is the summarise task's answer in the model-assisted narrative mode; it is
    added only when it passes the checks of ``apply_model_summary``, and a fallback is stated as a
    limitation.

    The summary is the scan's own when it stored one, otherwise it is aggregated from ``findings``.
    """
    ordered = tuple(sorted(findings, key=Finding.sort_key))
    if scan.provider is None and ledger_summary is not None and ledger_summary.provider:
        # Older scan records do not carry the provider; the ledger names who each request went to.
        scan = scan.model_copy(
            update={
                "provider": ledger_summary.provider,
                "model": scan.model or ledger_summary.model,
            }
        )
    reporting = settings.reporting if settings is not None else None
    summary = scan.summary or ScanSummary.from_findings(
        ordered,
        files_scanned=0,
        lines_scanned=0,
        candidates_total=len(ordered),
        candidates_reviewed_by_llm=0,
        egress=EgressTotals.empty(),
        duration_seconds=0.0,
    )
    wanted = reporting is None or reporting.include_privacy_attestation
    now = utc_now()
    year = scan.started_at.year
    project = project_name or (
        settings.project.name if settings is not None and settings.project.name else "the project"
    )
    # Empty when nobody said who reviewed: the report then has no "Prepared by" line.
    org = organisation or (reporting.auditor if reporting and reporting.auditor else "")
    client = prepared_for or (
        settings.project.client if settings is not None and settings.project.client else project
    )
    classification = reporting.classification if reporting else "Confidential"
    context = reporting.snippet_context_lines if reporting else None
    min_rank = reporting.min_severity.rank if reporting else 0
    ids = assign_report_ids(ordered, scheme=id_scheme, year=year, previous=previous_ids)
    every_view = tuple(
        FindingView.from_finding(
            finding,
            report_id=ids.get(str(finding.id)) or ids[finding.fingerprint],
            context_lines=context,
            include_secure_example=reporting.include_secure_examples if reporting else True,
            frameworks=reporting.compliance if reporting else None,
        )
        for finding in ordered
    )
    # A finding below reporting.min_severity has no entry of its own, but the totals and the overall
    # risk count it: a report must not say "no findings" because of a setting.
    views, counted_only = _described(every_view, min_rank)
    files = ledger_summary.files if ledger_summary else ()
    languages = [lang.display_name for lang in scan.languages if lang.is_programming_language] or [
        lang.display_name for lang in scan.languages or [found for found, _ in summary.by_language]
    ]
    if not languages and files:
        languages = sorted({lang for _, lang, _ in files})
    languages = [lang for lang in languages if lang and lang.lower() not in {"unknown", "other"}]
    files_analysed = summary.files_scanned or len(files)
    lines_analysed = summary.lines_scanned or sum(lines for _, _, lines in files)
    facts = AggregatedFacts.from_views(
        every_view,
        languages=languages,
        files_analysed=files_analysed,
        lines_analysed=lines_analysed,
        privacy_level=str(scan.privacy_level.value),
    )
    narrative = reporting.narrative if reporting else None
    roadmap = build_roadmap(
        views, sla_days={str(k): v for k, v in narrative.sla_days.items()} if narrative else None
    )
    maturity = (
        build_maturity(every_view, files_analysed=files_analysed)
        if narrative is None or narrative.include_maturity
        else ()
    )
    start = scan.started_at.strftime("%d %B %Y")
    end = (scan.finished_at or scan.started_at).strftime("%d %B %Y")
    period = f"on {start}" if start == end else f"between {start} and {end}"
    offline = offline_provider_kind(scan.provider, settings)
    change = ChangeView.of((ledger_summary or LedgerSummary()).change, ordered)
    executive = executive_summary(
        facts,
        views,
        roadmap,
        client=client,
        project=project,
        period=period,
        provider=None if offline or scan.provider in {None, "none"} else scan.provider,
        model=scan.model,
        offline=offline,
        change=change.sentence if change.asked else "",
        not_reviewed=next(
            (
                notice.message
                for notice in (ledger_summary.notices if ledger_summary else ())
                if notice.code == NOT_REVIEWED
            ),
            None,
        ),
        not_covered=(*counted_only, *without_rules_notes(summary)),
    )
    narrative_fallback = None
    if model_summary is not None:
        executive, narrative_fallback = apply_model_summary(
            executive,
            model_summary,
            facts,
            report_ids=[view.report_id for view in views],
            max_words=narrative.max_words if narrative else 250,
        )
    report_id = f"CK-RPT-{year}-{str(scan.id)[-8:].upper()}"
    issue_date = now.strftime("%d %B %Y")
    control = DocumentControl(
        report_id=report_id,
        version="1.0",
        issue_date=issue_date,
        prepared_by=org,
        prepared_for=client,
        classification=Classification(label=classification, banner=classification.upper()),
        versions=(
            VersionEntry(
                version="1.0",
                date=issue_date,
                author=org or "CodeKavach",
                change="Report issued from scan "
                + (f"{scan_reference} ({scan.id})" if scan_reference else str(scan.id)),
            ),
        ),
        distribution=(
            DistributionEntry(name="Security lead", role="Recipient", organisation=client),
            DistributionEntry(name="Engineering lead", role="Recipient", organisation=client),
        ),
        sign_offs=(
            SignOff(name="Lead reviewer", role="Prepared by"),
            SignOff(name="Quality reviewer", role="Reviewed by"),
            SignOff(name="Engagement owner", role="Approved by"),
        ),
        copyright_notice=(f"(c) {year} {org}. " if org else "") + f"Prepared for {client}.",
    )
    scope = EngagementScope(
        client_name=client,
        engagement_id=f"ENG-{str(scan.id)[-8:].upper()}",
        period_start=start,
        period_end=end,
        targets=(
            Target(
                repository=project,
                commit=scan.git_commit,
                branch=scan.git_branch,
                dirty=scan.git_dirty,
                languages=tuple(languages),
                paths_excluded=tuple(settings.scan.exclude) if settings is not None else (),
            ),
        ),
        objectives=(
            "Identify security weaknesses in the source code that could compromise the "
            "confidentiality, integrity or availability of the application and its data.",
            "Rate each weakness by severity, likelihood and impact, and map it to CWE, OWASP "
            "and the applicable compliance controls.",
            "Provide actionable remediation guidance prioritised by risk.",
            "Show, through the egress ledger, exactly what code left the client "
            "environment during model-assisted review.",
        ),
        assumptions=(
            _revision_statement(scan),
            "Configuration and secrets supplied at deployment time are outside the scope.",
        ),
    )
    coverage = Coverage(
        files_discovered=len(files) or files_analysed,
        files_analysed=files_analysed,
        lines_analysed=lines_analysed,
        by_language=tuple(
            (lang.display_name if lang.value != "unknown" else "other files", count)
            for lang, count in summary.by_language
        ),
        candidates_total=summary.candidates_total,
        candidates_reviewed_by_llm=summary.candidates_reviewed_by_llm,
        not_reviewed=ledger_summary.not_reviewed if ledger_summary else (),
        files_reviewed=tuple(path for path, _, _ in files),
    )
    methodology = Methodology(
        steps=default_steps(),
        tools=_tools(scan, ordered),
        rule_packs=tuple(sorted({e.engine for f in ordered for e in f.provenance.engines})),
        privacy_levels=default_privacy_levels(),
        techniques_not_performed=(
            "Dynamic application security testing (DAST)",
            "Fuzzing",
            "Manual penetration testing",
            "Infrastructure and cloud configuration review",
        ),
    )
    profile = ReportProfile(reporting.profile) if reporting else ReportProfile.FULL
    if profile is ReportProfile.CERT_IN and settings is not None:
        _check_cert_in(settings)
    weights = weights_from_settings((settings or Settings()).risk.posture)
    posture = compute_posture(summary, ordered, weights=weights)
    document = ReportDocument(
        title=(reporting.title if reporting and reporting.title else DEFAULT_TITLE),
        classification=classification,
        auditor=reporting.auditor if reporting else None,
        generated_at=now,
        scan=scan,
        scan_reference=scan_reference,
        summary=summary,
        findings=ordered,
        not_reviewed=ledger_summary.not_reviewed if ledger_summary else (),
        privacy_attestation=_attestation(scan, settings, ledger_summary) if wanted else None,
        tools=tuple((tool.name, tool.version) for tool in methodology.tools),
        report_id=report_id,
        version="1.0",
        project_name=project,
        organisation=org,
        prepared_for=client,
        control=control,
        scope=scope,
        coverage=coverage,
        methodology=methodology,
        rating_method=_rating_method(ordered, settings or Settings()),
        views=views,
        discoveries=tuple(
            item
            for finding in ordered
            if finding.severity.rank >= min_rank
            for item in DiscoveryView.all_of(
                finding, ids.get(str(finding.id)) or ids[finding.fingerprint]
            )
        )
        + tuple(
            DiscoveryView.of(item) for item in (ledger_summary or LedgerSummary()).discovery.issues
        ),
        discoveries_dropped=discoveries_dropped(
            ordered, (ledger_summary or LedgerSummary()).discovery
        ),
        access=AccessView.of((ledger_summary or LedgerSummary()).access),
        change=change,
        # Every one, also below reporting.min_severity: what is suppressed is not hidden.
        settled=SettledView.of(
            ((ids.get(str(f.id)) or ids[f.fingerprint], f) for f in ordered),
            (ledger_summary or LedgerSummary()).decisions,
        ),
        facts=facts,
        executive=executive,
        roadmap=roadmap,
        limitations=_limitations(
            scan, settings, ledger_summary, summary, ordered, counted_only=counted_only
        )
        + ((narrative_fallback,) if narrative_fallback else ()),
        profile=profile,
        summarised_only=len(ordered) - len(views),
        sections=SECTION_ORDER[profile],
        posture=posture,
        maturity=maturity,
    )
    return document.model_copy(update={"content_hash": compute_content_hash(document)})


def _check_cert_in(settings: Settings) -> None:
    """The ``cert_in`` profile's required parts, or :class:`ReportProfileError` naming the gap."""
    reporting = settings.reporting
    if not (reporting.compliance or reporting.annex.frameworks):
        raise ReportProfileError(
            "the cert_in profile needs the compliance annex: set reporting.compliance"
        )
    if not reporting.integrity.write_manifest:
        raise ReportProfileError(
            "the cert_in profile needs the artefact-hash appendix: set "
            "reporting.integrity.write_manifest = true"
        )
