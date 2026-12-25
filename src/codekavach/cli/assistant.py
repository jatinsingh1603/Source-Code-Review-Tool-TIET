"""The answers a coding assistant gets: through the MCP server, or from ``codekavach hook``.

Owning epic: E35. Decisions: ADR-0034, ADR-0044.

The MCP server hands an assistant exactly what ``findings --audience assistant`` and ``hook ...
--audience assistant`` print and nothing else, so this is the one place where a result becomes an
answer: the operator's settings and the privacy policy are
applied (``privacy.assistant_view``), the text is made, its entry is written to the record of
answers (``privacy.egress.assistant_answers``), and only then is it printed. When the entry cannot
be written the command fails and prints no part of the answer.
"""

import contextlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import typer

from codekavach.cli.context import with_target
from codekavach.cli.errors import PrivacyBlockError, UsageError
from codekavach.cli.output import get_output

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence

    from codekavach.cli.hook_check import Check, Recheck
    from codekavach.config import Settings
    from codekavach.config.loader import LoadedConfig
    from codekavach.integrations.store import StoredScan
    from codekavach.privacy.assistant_view import RuleText, Sharing, ShippedNames, Standing
    from codekavach.privacy.egress.assistant_answers import AnswerWriter, AssistantTool

SEVERITIES: Final = ("info", "low", "medium", "high", "critical")
TOOLS: Final = ("scan", "list_findings", "get_finding", "privacy_summary")
MAX_LISTED: Final = 200
MAX_NEW: Final = 20


def _shipped_rules() -> "dict[str, RuleText]":
    """The rules that come with CodeKavach; a client's own pack is never read here."""
    from codekavach.analysis.rules.builtin import BUILTIN_RULES  # noqa: PLC0415
    from codekavach.analysis.rules.engine import LANGUAGE_PREFIX  # noqa: PLC0415
    from codekavach.analysis.rules.errors import RuleLoadError  # noqa: PLC0415
    from codekavach.analysis.rules.loader import (  # noqa: PLC0415
        PACK_FILE,
        default_rules_root,
        licence_directories,
        load_pack,
    )
    from codekavach.privacy.assistant_view import RuleText  # noqa: PLC0415

    root = default_rules_root()
    found = {
        rule.rule_id(language): RuleText(rule.message, "")
        for rule in BUILTIN_RULES
        for language in LANGUAGE_PREFIX
    }
    for licence in licence_directories(root) if root is not None else ():
        for directory in sorted((licence / "packs").iterdir()):
            if not (directory / PACK_FILE).is_file():
                continue
            try:
                pack = load_pack(directory)
            except RuleLoadError:  # its rules are then treated as unknown ones
                continue
            for rule in pack.rules:
                found[rule.id] = RuleText(rule.message, rule.metadata.remediation)
    return found


def _shipped_names() -> "ShippedNames":
    """The engines and stages of this installation's own package, not those of a plugin."""
    from importlib.metadata import PackageNotFoundError, distribution  # noqa: PLC0415

    from codekavach.privacy.assistant_view import ShippedNames  # noqa: PLC0415
    from codekavach.privacy.payload_facts import OWN_ENGINES, RULES_ENGINE  # noqa: PLC0415

    try:
        points = distribution("codekavach").entry_points
    except PackageNotFoundError:  # nothing is known then to be ours, beyond the built-in ones
        return ShippedNames(OWN_ENGINES | {RULES_ENGINE})
    engines = {point.name for point in points if point.group == "codekavach.engines"}
    stages = {point.name for point in points if point.group == "codekavach.stages"}
    return ShippedNames(OWN_ENGINES | {RULES_ENGINE} | engines, frozenset(stages))


def _weakness(cwes: "Sequence[int]") -> tuple[str, str]:
    from codekavach.report.model.library import lookup  # noqa: PLC0415

    entry = lookup(tuple(cwes))
    return entry.name, entry.short_term


def _cleaner(settings: "Settings", sharing: "Sharing") -> "Callable[[str], str]":
    from codekavach.config.models.integrations import AssistantTier  # noqa: PLC0415
    from codekavach.privacy.assistant_view import TextCleaner  # noqa: PLC0415
    from codekavach.report.model.masking import mask_text  # noqa: PLC0415

    return mask_text if sharing.tier is AssistantTier.LOCAL else TextCleaner(settings)


def _kept_back(state_dir: Path, scan_id: str) -> frozenset[str]:
    """The candidates the scan kept back because their file held registered code then."""
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.base import ArtefactError  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.policy.records import PolicyDecisionRow  # noqa: PLC0415

    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(state_dir), scan_id)
        if not store.has(keys.POLICY_DECISIONS):
            return frozenset()
        rows = store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow)
    except ArtefactError:  # pruned; the registrations of today are still compared
        return frozenset()
    return frozenset(str(row.candidate_id) for row in rows if row.block_code == "protected_content")


class _Answerer:
    """Builds the answer of one tool about one stored scan."""

    def __init__(
        self, loaded: "LoadedConfig", root: Path, stored: "StoredScan", answers: "AnswerWriter"
    ) -> None:
        from codekavach.cli.protect import opened, parsed_files  # noqa: PLC0415
        from codekavach.privacy.assistant_view import Sharing  # noqa: PLC0415
        from codekavach.privacy.policy.engine import PolicyEngine  # noqa: PLC0415
        from codekavach.privacy.policy.errors import PolicyError  # noqa: PLC0415
        from codekavach.privacy.protect.match import NO_PROTECTION  # noqa: PLC0415

        settings = loaded.settings
        self._settings = settings
        self._stored = stored
        self._answers = answers
        self.sharing = Sharing.of(settings.integrations.mcp)
        self._names = _shipped_names()
        # Raises when something is registered and cannot be read: then nothing is told (I4).
        protection = opened(loaded) or NO_PROTECTION
        self._values = protection.value_matcher()
        self._files = parsed_files(loaded) if protection.store.has_code else None
        self._kept_back = _kept_back(stored.state_dir, stored.scan_id)
        try:
            self._policy = PolicyEngine.for_scan(
                settings, project_root=root, protected=protection.code_matcher(self._files or {})
            )
        except PolicyError:
            raise PrivacyBlockError(
                "the privacy policy cannot be read, so nothing is told to an assistant",
                code="policy_unreadable",
            ) from None

    def _standing(self, finding: "Mapping[str, Any]") -> "Standing":
        from codekavach.privacy.assistant_view import paths_of, standing_of  # noqa: PLC0415

        candidates = (finding.get("provenance") or {}).get("candidate_ids") or ()
        if not self._kept_back.isdisjoint(str(item) for item in candidates):
            return "restricted"
        if self._files is not None and any(
            path not in self._files for path in paths_of(finding)
        ):  # gone since the scan, so nothing tells whether it held a copy
            return "restricted"
        below = self._stored.subdirectory or ""
        return standing_of(finding, self._policy, self.sharing.tier, below=below)

    def _without_values(self, view: dict[str, Any]) -> dict[str, Any]:
        """``view``, or only its id and severity when it holds a registered value."""
        from codekavach.privacy.assistant_view import RESTRICTED, texts_of  # noqa: PLC0415
        from codekavach.privacy.egress.textview import normalise  # noqa: PLC0415

        if not self._values or not self._values.scan(normalise(texts_of(view)))[0]:
            return view
        return {"id": view["id"], "severity": view["severity"], "restricted": RESTRICTED}

    def _views(self, findings: "Sequence[Mapping[str, Any]]", *, detail: bool) -> list[Any]:
        from codekavach.privacy.assistant_view import view_of  # noqa: PLC0415

        rules = _shipped_rules() if findings else {}
        clean = _cleaner(self._settings, self.sharing)
        return [
            self._without_values(
                view_of(
                    item,
                    self.sharing,
                    standing=self._standing(item),
                    detail=detail,
                    file_token=self._answers.file_token,
                    rules=rules,
                    shipped_names=self._names,
                    weakness=_weakness,
                    clean=clean,
                )
            )
            for item in findings
        ]

    def _failed(self, stages: "Sequence[str]") -> list[str]:
        """The failed stages, by names that say nothing of the client at the public tier."""
        from codekavach.config.models.integrations import AssistantTier  # noqa: PLC0415

        if self.sharing.tier is not AssistantTier.PUBLIC:
            return list(stages)
        return list(dict.fromkeys(self._names.stage(name) for name in stages))

    def _framed(self, body: dict[str, Any]) -> dict[str, Any]:
        return {"tier": self.sharing.tier.value, "notice": self.sharing.notice, **body}

    def scan(self) -> dict[str, Any]:
        """Counts of the scan; no finding is named."""
        from codekavach.privacy.egress.ledger import open_reader  # noqa: PLC0415

        totals = open_reader(self._stored.state_dir, settings=self._settings).totals(
            self._stored.scan_id
        )
        return self._framed(
            {
                "scan_id": self._stored.scan_id,
                "summary": self._stored.summary,
                "complete": self._stored.complete,
                "failed_stages": self._failed(self._stored.failed_stages),
                "requests_sent": totals.requests_sent,
                "requests_blocked": totals.requests_blocked,
            }
        )

    def list_findings(
        self, min_severity: str, status: str | None, limit: int
    ) -> tuple[dict[str, Any], tuple[str, ...]]:
        """The findings, most severe first."""
        floor = SEVERITIES.index(min_severity)
        chosen = [
            item
            for item in self._stored.findings
            if SEVERITIES.index(item["severity"]) >= floor
            # a restricted finding is listed under every status, so that a filter tells nothing
            and (status is None or item["status"] == status or self._standing(item) == "restricted")
        ]
        chosen.sort(key=lambda item: -SEVERITIES.index(item["severity"]))
        shown = chosen[:limit]
        body = self._framed(
            {
                "scan_id": self._stored.scan_id,
                "total": len(chosen),
                # A failed stage may have found more: an empty list is then no clean bill of health.
                "failed_stages": self._failed(self._stored.failed_stages),
                "findings": self._views(shown, detail=False),
            }
        )
        return body, tuple(str(item["id"]) for item in shown)

    def get_finding(self, wanted: str) -> tuple[dict[str, Any], tuple[str, ...]]:
        """One finding in the detail the tier allows."""
        found = find(self._stored.findings, wanted)
        (view,) = self._views([found], detail=True)
        return self._framed(view), (str(found["id"]),)

    def _new(self, findings: "Sequence[Mapping[str, Any]]") -> list[Any]:
        """``findings`` with what the change did to each, a word of a closed vocabulary."""
        views = self._views(findings, detail=True)
        return [
            view if "restricted" in view else {**view, "change": item.get("change")}
            for view, item in zip(views, findings, strict=True)
        ]

    def check(
        self, check: "Check", root: Path, limit: int = MAX_NEW
    ) -> tuple[dict[str, Any], tuple[str, ...]]:
        """What a finished check of the change says; older findings are counted only."""
        shown = check.reported[:limit]
        body = {
            "checked": True,
            "new_findings": len(check.reported),
            "new_in_other_files": check.elsewhere,
            "older_findings": check.older,
            "compared_with_a_commit": check.compared,
            "files_not_analysed": len(check.not_read(root)),
            "failed_stages": self._failed(check.scan.failed_stages),
            "findings": self._new(shown),
        }
        return self._framed(body), tuple(str(item["id"]) for item in shown)

    def recheck(self, wanted: str, outcome: "Recheck") -> tuple[dict[str, Any], tuple[str, ...]]:
        """What became of one finding; the views are those of the check that was just run."""
        shown = outcome.now[:MAX_NEW]
        body = {
            "id": wanted,
            "result": outcome.result,
            "reason": outcome.reason,
            "now": self._new(shown),
        }
        return self._framed(body), (wanted, *(str(item["id"]) for item in shown))


def find(findings: "Sequence[Mapping[str, Any]]", wanted: str) -> "Mapping[str, Any]":
    """The finding with the id or fingerprint ``wanted``."""
    found = next((f for f in findings if wanted in {f["id"], f["fingerprint"]}), None)
    if found is None:
        raise UsageError("the scan has no finding with this id", code="finding_not_found")
    return found


def _privacy_summary(
    settings: "Settings", state_dir: Path, answers: "AnswerWriter"
) -> dict[str, Any]:
    """Counts of the ledger and whether it verifies; never payload text."""
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.chain import check_chain  # noqa: PLC0415
    from codekavach.privacy.egress.ledger import open_reader  # noqa: PLC0415

    layout = StateLayout(state_dir)
    reader = open_reader(layout, settings=settings)
    chain = check_chain(layout, (), settings, reader=reader)
    totals = reader.totals()
    before = answers.totals()
    return {
        "requests_sent": totals.requests_sent,
        "requests_blocked": totals.requests_blocked,
        "chain": chain.status,
        "chain_ok": chain.ok,
        "chain_guarantee": chain.guarantee,
        "payload_mismatches": len(reader.verify_payloads().issues),
        "answers_to_assistants_before_this_one": before.answers,
        "note": "the content of a payload is never given to an assistant",
    }


def require_enabled(settings: "Settings") -> None:
    """Refuse when the operator did not decide that an assistant may be told anything."""
    if not settings.integrations.mcp.enabled:
        raise UsageError(
            "nothing is told to a coding assistant while integrations.mcp.enabled is false",
            code="mcp_disabled",
        )


@contextlib.contextmanager
def _unrecorded_is_refused() -> "Iterator[None]":
    from codekavach.privacy.egress.ledger import LedgerError  # noqa: PLC0415

    try:
        yield
    except (LedgerError, OSError):
        raise PrivacyBlockError(
            "the answer could not be recorded beside the egress ledger, so it is not given; "
            "codekavach privacy ledger verify says what is wrong",
            code="answer_not_recorded",
        ) from None


def _recorded(
    settings: "Settings",
    answers: "AnswerWriter",
    body: "Mapping[str, Any]",
    *,
    tool: "AssistantTool",
    scan_id: str | None,
    ids: tuple[str, ...] = (),
) -> tuple[str, int]:
    """The text of ``body`` and the number of its entry, which is written first."""
    mcp = settings.integrations.mcp
    text = json.dumps(body, indent=1)
    entry = answers.record(
        text,
        tool=tool,
        tier=mcp.assistant_tier.value,
        scan_id=scan_id,
        finding_ids=ids,
        paths_shared=mcp.share_paths or mcp.assistant_tier.value == "local",
        code_shared=mcp.share_code,
    )
    return text, entry.seq


def answer_about(
    loaded: "LoadedConfig",
    root: Path,
    stored: "StoredScan",
    make: "Callable[[_Answerer], tuple[dict[str, Any], tuple[str, ...]]]",
    *,
    tool: "AssistantTool",
) -> tuple[str, int]:
    """Make and record one answer about ``stored``; its text and the number of its entry.

    The record lies beside the ledger of the project, wherever ``stored`` was kept.
    """
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.privacy.egress.assistant_answers import open_answer_writer  # noqa: PLC0415

    require_enabled(loaded.settings)
    with _unrecorded_is_refused():
        state_dir = resolve_state_dir(root, loaded.settings.project.state_dir)
        answers = open_answer_writer(state_dir, loaded.settings)
        body, ids = make(_Answerer(loaded, root, stored, answers))
        return _recorded(loaded.settings, answers, body, tool=tool, scan_id=stored.scan_id, ids=ids)


def answer_not_checked(
    loaded: "LoadedConfig", root: Path, reason: str, *, tool: "AssistantTool"
) -> tuple[str, int]:
    """The recorded answer that nothing was checked. ``reason`` is a fixed text of this program."""
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.privacy.egress.assistant_answers import open_answer_writer  # noqa: PLC0415

    require_enabled(loaded.settings)
    body = {"checked": False, "result": "not_checked", "reason": reason}
    with _unrecorded_is_refused():
        state_dir = resolve_state_dir(root, loaded.settings.project.state_dir)
        answers = open_answer_writer(state_dir, loaded.settings)
        return _recorded(loaded.settings, answers, body, tool=tool, scan_id=None)


def answer(
    ctx: typer.Context,
    path: Path,
    *,
    tool: str,
    scan: str,
    finding_id: str | None,
    min_severity: str,
    status: str | None,
    limit: int,
) -> None:
    """Make, record and print one answer."""
    from codekavach.config.paths import project_root_for, resolve_state_dir  # noqa: PLC0415
    from codekavach.integrations.store import ScanNotFoundError, load_scan  # noqa: PLC0415
    from codekavach.privacy.egress.assistant_answers import open_answer_writer  # noqa: PLC0415

    if tool not in TOOLS:
        raise UsageError("--tool must be one of " + ", ".join(TOOLS), code="bad_tool")
    if not 1 <= limit <= MAX_LISTED:
        raise UsageError(f"--limit must be from 1 to {MAX_LISTED}", code="bad_limit")
    if tool == "get_finding" and not finding_id:
        raise UsageError("--tool get_finding needs --id", code="finding_id_missing")
    loaded = with_target(ctx, path).loaded
    settings = loaded.settings
    require_enabled(settings)
    root = project_root_for(path)
    try:
        if tool == "privacy_summary":
            with _unrecorded_is_refused():
                state_dir = resolve_state_dir(root, settings.project.state_dir)
                answers = open_answer_writer(state_dir, settings)
                body = _privacy_summary(settings, state_dir, answers)
                text, entry = _recorded(
                    settings, answers, body, tool="privacy_summary", scan_id=None
                )
        else:
            stored = load_scan(path, settings, scan, paths_from=root)

            def make(answerer: _Answerer) -> tuple[dict[str, Any], tuple[str, ...]]:
                if tool == "scan":
                    return answerer.scan(), ()
                if tool == "list_findings":
                    return answerer.list_findings(min_severity, status, limit)
                return answerer.get_finding(str(finding_id))

            text, entry = answer_about(
                loaded,
                root,
                stored,
                make,
                tool=tool,  # type: ignore[arg-type]
            )
    except ScanNotFoundError as error:
        raise UsageError(str(error), code="scan_not_found") from None
    get_output(ctx).result(
        {"answer": text, "entry": entry}, human=lambda c: c.print(text, markup=False)
    )
