"""``codekavach privacy ledger show|verify``: audit the egress ledger.

Owning epic: E05.

The ledger is the client's proof of what left (or would have left) the machine. ``show`` prints
metadata only, never payload text. ``verify`` walks the whole hash chain in ``seq`` order, using
the model's own hashing (``EgressRecord.compute_entry_hash``) so the CLI cannot diverge from it,
and checks that every stored payload still hashes to its recorded ``payload_hash``. Records are
streamed: only the previous record, the payload hashes and a map from ``seq`` to payload hash
are kept. A failure means an entry was altered, removed or inserted after it was written, or the
file is corrupt; the tool cannot tell which, and says so without speaking of an attack. The entries
are also compared with what the stored scans say they sent, so a chain that was cut or deleted
fails, and a ledger with no entry is reported as having nothing to verify, never as intact. The end
of the chain is checked against its sealed head with the ledger's key, and the result says so when
that check could not be made. Neither command opens the vault or de-pseudonymises anything (I3);
failures exit 3.

Both commands also cover the record of what the MCP server told coding assistants
(``privacy.egress.assistant_answers``) and that of cloud sign-ins (``privacy.egress.sign_ins``),
each on a line of its own.

``verify`` is a list of ``VerifyStep`` callables: ``chain``, ``payloads``, ``answers``,
``sign_ins`` and, with
``--check-terms``, ``terms`` (E05-18), which searches stored payloads for listed sensitive terms
without ever printing them. All steps run; the first failing step decides the error code.
"""

import hashlib
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Protocol

import typer
from rich.console import Console

from codekavach.cli.backends import load_backend
from codekavach.cli.context import get_context, with_target
from codekavach.cli.errors import PrivacyBlockError, UsageError
from codekavach.cli.output import Output, get_output, to_jsonable
from codekavach.cli.term_check import Term, load_terms, search_payloads

if TYPE_CHECKING:
    from codekavach.core.models.egress import EgressRecord
    from codekavach.core.models.text import SanitisedText
    from codekavach.core.store.layout import StateLayout
    from codekavach.privacy.egress.assistant_answers import AnswerReader, AssistantAnswer
    from codekavach.privacy.egress.ledger import ChainReport
    from codekavach.privacy.egress.sealed_log import LogReport
    from codekavach.privacy.egress.sign_ins import SignInEntry, SignInLog

LOCAL_KINDS = frozenset({"mock", "replay"})
NEWLINE = chr(10)
EMPTY_LEDGER = "nothing to verify: the ledger has 0 records"
MOCK_SENTENCE = "these payloads were recorded but not transmitted (mock or replay provider)"

ledger_app = typer.Typer(help="Audit the egress ledger.", no_args_is_help=True)


class LedgerReader(Protocol):
    """Read access to the ledger of one project state directory."""

    def records(self, scan_id: str | None) -> "Iterator[EgressRecord]":
        """Records in ``seq`` order, of one scan or (``None``) of all scans."""

    def payload_text(self, payload_hash: str) -> "SanitisedText | None":
        """The stored payload for ``payload_hash``, or ``None`` when it is not stored."""


class Outcome(StrEnum):
    """Filter values of ``--outcome``."""

    sent = "sent"
    blocked = "blocked"
    completed = "completed"
    failed = "failed"
    not_sent_dry_run = "not_sent_dry_run"


@dataclass
class VerifyContext:
    """What every verification step may read, and what earlier steps leave for later ones."""

    reader: LedgerReader
    require_payloads: bool = False
    options: dict[str, Any] = field(default_factory=dict)
    payload_hashes: set[str] = field(default_factory=set)
    sent_hashes: set[str] = field(default_factory=set)
    seqs_by_hash: dict[str, list[int]] = field(default_factory=dict)
    records: int = 0
    # The state directory, for comparing the entries with what its stored scans say they sent.
    layout: "StateLayout | None" = None


@dataclass
class StepResult:
    """The outcome of one verification step."""

    name: str
    ok: bool
    error_code: str | None = None
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    warnings: list[tuple[str, str]] = field(default_factory=list)
    summary: str = ""


VerifyStep = Callable[[VerifyContext], StepResult]


def _open_reader(ctx: typer.Context, layout: "StateLayout") -> LedgerReader:
    """The ledger reader, with the run's settings so an encrypted payload store can be opened."""
    opener = load_backend(
        "codekavach.privacy.egress.ledger", "open_reader", feature="egress ledger"
    )
    reader: LedgerReader = opener(layout, settings=get_context(ctx).loaded.settings)
    return reader


def _layout(ctx: typer.Context, target: str) -> "StateLayout":
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

    path = Path(target)
    if not path.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    with_target(ctx, path)
    loaded = get_context(ctx).loaded
    return StateLayout(resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir))


def _chain_failure(  # noqa: PLR0911 - one return per reason code
    record: "EgressRecord", prev: "EgressRecord | None", seen: dict[int, str]
) -> tuple[int, str] | None:
    from codekavach.core.models.egress import GENESIS_PREV_HASH  # noqa: PLC0415

    expected = 1 if prev is None else prev.seq + 1
    if record.seq != expected:
        return expected, "seq_gap"
    if prev is None and record.prev_hash != GENESIS_PREV_HASH:
        return record.seq, "genesis_mismatch"
    if prev is not None and record.prev_hash != prev.entry_hash:
        return record.seq, "prev_hash_mismatch"
    if record.compute_entry_hash() != record.entry_hash:
        return record.seq, "entry_hash_mismatch"
    if record.ref_seq is not None and (
        record.ref_seq >= record.seq or seen.get(record.ref_seq) != record.payload_hash
    ):
        return record.seq, "ref_seq_invalid"
    try:
        record.verify_link(prev)
    except Exception:  # noqa: BLE001 - any other link rule the model enforces
        return record.seq, "prev_hash_mismatch"
    return None


def _chain_broken(seq: int, reason: str) -> StepResult:
    return StepResult(
        name="chain",
        ok=False,
        error_code="ledger_chain_broken",
        message=f"ledger integrity check failed at seq {seq} ({reason})",
        data={"ok": False, "first_bad_seq": seq, "reason": reason},
    )


def chain_step(context: VerifyContext) -> StepResult:
    """Walk the whole chain in ``seq`` order; stop at the first failure."""
    prev: EgressRecord | None = None
    seen: dict[int, str] = {}
    expected_head = context.options.get("expect_head")
    head_found = expected_head is None
    try:
        for record in context.reader.records(None):
            context.records += 1
            head_found = head_found or record.entry_hash == expected_head
            failure = _chain_failure(record, prev, seen)
            if failure is not None:
                return _chain_broken(*failure)
            seen[record.seq] = record.payload_hash
            if record.outcome.value in {"sent", "blocked", "not_sent_dry_run"}:
                context.payload_hashes.add(record.payload_hash)
                context.seqs_by_hash.setdefault(record.payload_hash, []).append(record.seq)
                if record.outcome.value == "sent":
                    context.sent_hashes.add(record.payload_hash)
            prev = record
    except Exception:  # noqa: BLE001 - a line the reader cannot parse is a broken chain, not a crash
        return _chain_broken(context.records + 1, "unreadable_entry")
    if not head_found:
        # The walk is consistent, but the entry kept elsewhere (a report, a verification file) is
        # gone: entries were cut off the end, or the chain was rewritten with new hashes.
        return StepResult(
            name="chain",
            ok=False,
            error_code="ledger_chain_broken",
            message="ledger integrity check failed: no entry has the expected hash "
            "(entries were removed, or the chain was rewritten)",
            data={"ok": False, "first_bad_seq": None, "reason": "expected_entry_missing"},
        )
    seal = _sealed_end(context)
    reason = seal.reason if seal is not None else None
    gap = "" if reason else " (entries were removed, or the ledger was deleted)"
    reason = reason or _evidence_gap(context)
    if reason is not None:
        from codekavach.privacy.chain import REASON_TEXT  # noqa: PLC0415

        return StepResult(
            name="chain",
            ok=False,
            error_code="ledger_chain_broken",
            message=f"ledger integrity check failed: {REASON_TEXT.get(reason, reason)}{gap}",
            data={
                "ok": False,
                "first_bad_seq": seal.first_bad_seq if seal is not None else None,
                "reason": reason,
            },
        )
    if not context.records:
        return StepResult(
            name="chain",
            ok=True,
            data={"ok": None, "first_bad_seq": None, "reason": None},
            summary=EMPTY_LEDGER,
        )
    data: dict[str, Any] = {"ok": True, "first_bad_seq": None, "reason": None}
    summary = f"chain intact: {context.records} records"
    warnings: list[tuple[str, str]] = []
    if seal is not None:
        from codekavach.privacy.egress.seal import guarantee  # noqa: PLC0415

        words = guarantee(seal.seal, seal.keyed_from, seal.unsealed)
        data |= {"seal": seal.seal, "keyed_from": seal.keyed_from, "guarantee": words}
        summary += f"; {words}"
        if seal.unsealed:
            warnings.append(("ledger_tail_unsealed", f"entry {seal.entries} is not sealed yet"))
    data["head_hash"] = prev.entry_hash if prev is not None else None
    return StepResult(name="chain", ok=True, data=data, warnings=warnings, summary=summary)


def _sealed_end(context: VerifyContext) -> "ChainReport | None":
    """The check of the chain's end with the ledger's key; ``None`` for a reader without one."""
    check: Callable[[], ChainReport] | None = getattr(context.reader, "verify_chain", None)
    return None if check is None else check()


def _evidence_gap(context: VerifyContext) -> str | None:
    """Why the entries fall short of what the stored scans say they sent, or ``None``."""
    from codekavach.core.store.artefacts import list_scan_ids  # noqa: PLC0415
    from codekavach.privacy.chain import UNREADABLE, missing_evidence  # noqa: PLC0415

    if context.layout is None:
        return None
    try:
        return missing_evidence(
            context.layout,
            context.reader.records(None),
            _orphaned_payloads(context),
            list_scan_ids(context.layout),
        )
    except Exception:  # noqa: BLE001 - records that cannot be compared are not a pass
        return UNREADABLE


def _orphaned_payloads(context: VerifyContext) -> tuple[str, ...]:
    """Payload files no chain entry names; a reader that cannot tell reports none."""
    lister = getattr(context.reader, "orphaned_payloads", None)
    if lister is None:
        return ()
    try:
        return tuple(lister())
    except Exception:  # noqa: BLE001 - a hint only; the chain and payload checks give the verdict
        return ()


def payloads_step(context: VerifyContext) -> StepResult:
    """Every stored payload of a sent or blocked record must still match its hash.

    A body that the ledger's own key does not authenticate was changed, so it counts as a mismatch;
    one that cannot be opened because the key is not here is only unreadable.
    """
    from codekavach.privacy.egress.ledger import LedgerIntegrityError  # noqa: PLC0415

    mismatched: list[str] = []
    missing: list[str] = []
    unreadable: list[str] = []
    for payload_hash in sorted(context.payload_hashes):
        try:
            text = context.reader.payload_text(payload_hash)
        except LedgerIntegrityError:
            mismatched.append(payload_hash)
            continue
        except Exception:  # noqa: BLE001 - for example an encrypted store without its key
            unreadable.append(payload_hash)
            continue
        if text is None:
            missing.append(payload_hash)
            continue
        if hashlib.sha256(text.expose().encode("utf-8")).hexdigest() != payload_hash:
            mismatched.append(payload_hash)
    checked = len(context.payload_hashes) - len(missing) - len(unreadable)
    data = {"mismatched": mismatched, "missing": missing, "unreadable": unreadable}
    warnings = [("payload_missing", f"payload {h[:12]} is not stored") for h in missing]
    warnings += [("payload_unreadable", f"payload {h[:12]} cannot be read") for h in unreadable]
    orphans = _orphaned_payloads(context)
    if orphans:
        notice = (
            f"{len(orphans)} stored payload(s) are named by no ledger entry: an append was "
            "interrupted, or entries were removed from the end of the chain"
        )
        warnings.append(("payload_orphaned", notice))
    summary = f"payloads: {checked} checked, {len(mismatched)} mismatches"
    if mismatched:
        return StepResult(
            "payloads",
            ok=False,
            error_code="ledger_payload_mismatch",
            message=f"{len(mismatched)} stored payload(s) no longer match their recorded hash",
            data=data | {"checked": checked},
            warnings=warnings,
            summary=summary,
        )
    if context.require_payloads and (missing or unreadable):
        return StepResult(
            "payloads",
            ok=False,
            error_code="ledger_payload_missing",
            message=f"{len(missing) + len(unreadable)} payload(s) are missing or unreadable",
            data=data | {"checked": checked},
            summary=summary,
        )
    return StepResult(
        "payloads", ok=True, data=data | {"checked": checked}, warnings=warnings, summary=summary
    )


def _stored_payloads(context: VerifyContext) -> tuple[list[tuple[str, str]], int]:
    """The texts to search, and how many payloads are there and could not be opened."""
    stored: list[tuple[str, str]] = []
    closed = 0
    for payload_hash in sorted(context.payload_hashes):
        try:
            text = context.reader.payload_text(payload_hash)
        except Exception:  # noqa: BLE001 - which ones is reported by the payload step
            closed += 1
            continue
        if text is not None:
            stored.append((payload_hash, text.expose()))
    return stored, closed


def terms_step(context: VerifyContext) -> StepResult:
    """Search every stored payload for the listed terms (runs only with ``--check-terms``).

    Finding nothing counts only when every one could be read: otherwise ``checked`` is 0.
    """
    files: list[Path] = context.options.get("terms_files", [])
    terms: list[Term] = []
    short: list[str] = []
    for path in files:
        loaded = load_terms(path)
        terms.extend(loaded.terms)
        short.extend(f"{path}:{line}" for line in loaded.short_lines)
    stored, closed = _stored_payloads(context)
    hits = search_payloads(terms, stored, ignore_case=bool(context.options.get("ignore_case")))
    include_blocked = bool(context.options.get("include_blocked"))
    lines: list[str] = []
    failing = 0
    for hit in hits:
        blocked = hit.payload_hash not in context.sent_hashes
        seqs = ", ".join(str(seq) for seq in context.seqs_by_hash.get(hit.payload_hash, []))
        suffix = " (blocked, not sent)" if blocked else ""
        lines.append(
            f"  {hit.terms_file}:{hit.line} found in seq {seqs} "
            f"(payload {hit.payload_hash[:12]}){suffix}"
        )
        if not blocked or include_blocked:
            failing += 1
    data = {
        "checked": len(terms) if hits or not closed else 0,
        "payloads_not_searched": closed,
        "skipped_short": len(short),
        "hits": [
            {
                "terms_file": hit.terms_file,
                "line": hit.line,
                "seq": context.seqs_by_hash.get(hit.payload_hash, []),
                "payload_hash": hit.payload_hash,
            }
            for hit in hits
        ],
    }
    warnings = []
    if short:
        skipped = ", ".join(short)
        warnings.append(
            (
                "terms_too_short",
                f"{len(short)} term(s) shorter than 4 characters skipped: {skipped}",
            )
        )
    summary_lines = [
        f"terms: {len(terms)} checked, {len(short)} skipped (too short), "
        f"{len(hits)} occurrence{'' if len(hits) == 1 else 's'}",
        *lines,
    ]
    if failing:
        summary = NEWLINE.join(summary_lines)
        return StepResult(
            "terms",
            ok=False,
            error_code="ledger_term_found",
            message="a listed term occurs verbatim in the egress ledger",
            data=data,
            warnings=warnings,
            summary=summary,
        )
    if closed:
        unread = f"{closed} payload(s) could not be opened, so they were not searched"
        return StepResult(
            "terms",
            ok=False,
            error_code="ledger_terms_not_checked",
            message=f"the search for listed terms is incomplete: {unread}",
            data=data,
            warnings=warnings,
            summary=NEWLINE.join([*summary_lines, f"  {unread}"]),
        )
    summary = NEWLINE.join([*summary_lines, VERBATIM_CAVEAT])
    return StepResult("terms", ok=True, data=data, warnings=warnings, summary=summary)


VERBATIM_CAVEAT = "verbatim check only; structural leakage is measured by 'codekavach eval leakage'"


def _answers(context: VerifyContext) -> "AnswerReader | None":
    """The record of what coding assistants were told, when this project has one."""
    from codekavach.privacy.egress.assistant_answers import AnswerReader  # noqa: PLC0415
    from codekavach.privacy.egress.ledger import LedgerReader as StoredLedger  # noqa: PLC0415

    if context.layout is None or not isinstance(context.reader, StoredLedger):
        return None
    answers = AnswerReader(context.layout, context.reader)
    return answers if answers.exists else None


def _unsealed_warning(code: str, report: "LogReport") -> list[tuple[str, str]]:
    """The last entry of a log is there, and nothing written with the key vouches for it."""
    return [(code, f"entry {report.entries} is not sealed yet")] if report.unsealed else []


def answers_step(context: VerifyContext) -> StepResult:
    """Every recorded answer to a coding assistant must verify (runs only when there is one)."""
    from codekavach.privacy.egress.seal import guarantee  # noqa: PLC0415

    answers = _answers(context)
    if answers is None:
        return StepResult("answers", ok=True)
    report, totals = answers.verify(), answers.totals()
    data = {
        "ok": report.ok,
        "entries": report.entries,
        "bytes": totals.bytes,
        "by_tier": dict(totals.by_tier),
        "seal": report.seal,
        "unsealed": report.unsealed,
        "reason": report.reason,
    }
    if not report.ok:
        return StepResult(
            "answers",
            ok=False,
            error_code="assistant_answers_broken",
            message=f"the record of answers to coding assistants does not verify: {report.detail}",
            data=data,
        )
    words = guarantee(report.seal, 1, report.unsealed)
    return StepResult(
        "answers",
        ok=True,
        data=data,
        warnings=_unsealed_warning("answers_tail_unsealed", report),
        summary=f"assistant answers: {totals.sentence}; {words}",
    )


def _sign_ins(context: VerifyContext) -> "SignInLog | None":
    """The record of cloud sign-ins, when this project has one."""
    from codekavach.privacy.egress.ledger import LedgerReader as StoredLedger  # noqa: PLC0415
    from codekavach.privacy.egress.sign_ins import sign_in_log  # noqa: PLC0415

    if context.layout is None or not isinstance(context.reader, StoredLedger):
        return None
    log = sign_in_log(context.layout, context.reader)
    return log if log.exists else None


def _sign_in_sentence(entries: "Iterable[SignInEntry]") -> str:
    hosts = Counter(f"{entry.host} for {entry.provider}" for entry in entries)
    return ", ".join(f"{name} {count}" for name, count in sorted(hosts.items())) or "none"


def sign_ins_step(context: VerifyContext) -> StepResult:
    """Every recorded sign-in to a cloud must verify (runs only when there is one)."""
    from codekavach.privacy.egress.seal import guarantee  # noqa: PLC0415

    log = _sign_ins(context)
    if log is None:
        return StepResult("sign_ins", ok=True)
    report = log.verify()
    data = {
        "ok": report.ok,
        "entries": report.entries,
        "seal": report.seal,
        "unsealed": report.unsealed,
        "reason": report.reason,
    }
    if not report.ok:
        return StepResult(
            "sign_ins",
            ok=False,
            error_code="sign_ins_broken",
            message=f"the record of cloud sign-ins does not verify: {report.detail}",
            data=data,
        )
    words = guarantee(report.seal, 1, report.unsealed)
    return StepResult(
        "sign_ins",
        ok=True,
        data=data,
        warnings=_unsealed_warning("sign_ins_tail_unsealed", report),
        summary=f"cloud sign-ins: {_sign_in_sentence(log.entries())}; {words}",
    )


VERIFY_STEPS: list[VerifyStep] = [
    chain_step,
    payloads_step,
    answers_step,
    sign_ins_step,
    terms_step,
]


def run_verify(context: VerifyContext, steps: Iterable[VerifyStep]) -> list[StepResult]:
    """Run the steps in order; terms, answers and sign-ins only with something to check."""
    results: list[StepResult] = []
    for step in steps:
        if step is terms_step and not context.options.get("terms_files"):
            continue
        if step is answers_step and _answers(context) is None:
            continue
        if step is sign_ins_step and _sign_ins(context) is None:
            continue
        results.append(step(context))
    return results


def verify_data(context: VerifyContext, results: list[StepResult]) -> dict[str, Any]:
    """The JSON ``data`` of ``verify``."""
    by_name = {result.name: result for result in results}
    payloads = by_name.get("payloads")
    data: dict[str, Any] = {
        "records": context.records,
        "payloads_checked": payloads.data.get("checked", 0) if payloads else 0,
        "chain": by_name["chain"].data if "chain" in by_name else None,
        "payloads": {
            "mismatched": payloads.data.get("mismatched", []) if payloads else [],
            "missing": payloads.data.get("missing", []) if payloads else [],
        },
    }
    for result in results:
        if result.name not in {"chain", "payloads"}:
            data[result.name] = result.data
    return data


def _has_content(context: VerifyContext, result: StepResult) -> bool:
    """False for the payload line of a ledger that holds nothing."""
    return bool(context.records) or result.name in {"answers", "sign_ins"} or not result.ok


def _finish_verify(out: Output, context: VerifyContext, results: list[StepResult]) -> None:
    for result in results:
        for code, message in result.warnings:
            out.warn(code, message)

    def render(console: Console) -> None:
        if context.records == 0 and all(result.ok for result in results):
            console.print(EMPTY_LEDGER, markup=False)
        for result in results:
            if result.summary and result.summary != EMPTY_LEDGER and _has_content(context, result):
                console.print(result.summary, markup=False, soft_wrap=True)

    out.result(verify_data(context, results), human=render)
    for result in results:
        if not result.ok:
            raise PrivacyBlockError(result.message, code=result.error_code or "ledger_invalid")


@ledger_app.command("verify")
def verify_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    require_payloads: Annotated[
        bool,
        typer.Option("--require-payloads", help="Fail when a payload is missing or unreadable."),
    ] = False,
    check_terms: Annotated[
        list[Path] | None,
        typer.Option(
            "--check-terms",
            help=(
                "File of sensitive terms (one per line, 4+ characters) that must not occur "
                "verbatim in any stored payload; repeatable. Avoid generic words: a term equal "
                "to a placeholder subtype such as email matches the placeholders."
            ),
        ),
    ] = None,
    ignore_case: Annotated[
        bool, typer.Option("--ignore-case", help="Also match terms case-insensitively.")
    ] = False,
    include_blocked: Annotated[
        bool,
        typer.Option("--include-blocked", help="Hits in blocked payloads also fail the check."),
    ] = False,
    expect_head: Annotated[
        str | None,
        typer.Option(
            "--expect-head",
            metavar="HASH",
            help=(
                "Entry hash (64 hex characters) that the chain must still contain, for example "
                "the ledger head hash printed in a report; fails when no entry has it."
            ),
        ),
    ] = None,
) -> None:
    """Recompute the hash chain and check stored payloads against their hashes."""
    if expect_head is not None:
        expect_head = expect_head.strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", expect_head) is None:
            raise UsageError("--expect-head takes 64 hex characters", code="expect_head_invalid")
    files = list(check_terms or [])
    for path in files:
        if not path.is_file():
            raise UsageError(f"terms file cannot be read: {path}", code="terms_file_unreadable")
    layout = _layout(ctx, target)
    reader = _open_reader(ctx, layout)
    context = VerifyContext(
        reader=reader,
        layout=layout,
        require_payloads=require_payloads,
        options={
            "terms_files": files,
            "ignore_case": ignore_case,
            "include_blocked": include_blocked,
            "expect_head": expect_head,
        },
    )
    _finish_verify(get_output(ctx), context, run_verify(context, VERIFY_STEPS))


def _since(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise UsageError("--since expects an ISO 8601 timestamp", code="bad_since") from None
    if moment.tzinfo is None:
        from datetime import UTC  # noqa: PLC0415

        moment = moment.replace(tzinfo=UTC)
    return moment


def _outcome_label(record: "EgressRecord", answered: set[int]) -> str:
    outcome = record.outcome.value
    if outcome == "sent" and record.seq not in answered:
        return "sent (no response recorded)"
    return outcome


def record_line(record: "EgressRecord", answered: set[int]) -> str:
    """One human line of ``show``: every column of the ledger, in a fixed order."""
    tokens = record.token_counts
    completion = "-" if tokens.completion is None else str(tokens.completion)
    parts = [
        f"{record.seq:>6}",
        record.timestamp.isoformat().replace("+00:00", "Z"),
        f"{_outcome_label(record, answered):<27}",
        f"{record.provider}/{record.model}",
        str(record.level.value),
        record.task or "-",
        str(record.candidate_id or "-"),
        f"payload {record.payload_hash[:12]}",
        f"tokens {tokens.prompt}/{completion}",
    ]
    if record.block_code:
        parts.append(f"block {record.block_code}")
    return "  ".join(parts)


SHOW_HEADER = (
    "   seq  timestamp             outcome                      provider/model  level  task  "
    "candidate  payload  tokens (prompt/completion)"
)


def _told(
    layout: "StateLayout", reader: LedgerReader, scan_id: str | None
) -> "tuple[AssistantAnswer, ...]":
    """The recorded answers to coding assistants, about one scan or in all."""
    answers = _answers(VerifyContext(reader=reader, layout=layout))
    return () if answers is None else answers.records(scan_id)


def _provider_kinds(ctx: typer.Context, providers: Iterable[str]) -> set[str]:
    llm = get_context(ctx).settings.llm
    kinds = set()
    for provider_id in providers:
        provider = llm.providers.get(provider_id)
        kinds.add(provider.kind.value if provider is not None else provider_id)
    return kinds


@ledger_app.command("show")
def show_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    scan: Annotated[str, typer.Option("--scan", help="Scan id, latest or all.")] = "latest",
    outcome: Annotated[
        list[Outcome] | None, typer.Option("--outcome", help="Outcome to list; repeatable.")
    ] = None,
    limit: Annotated[int, typer.Option("--limit", help="Records to show; 0 shows all.")] = 50,
    since: Annotated[
        str | None, typer.Option("--since", help="Only records at or after this ISO 8601 time.")
    ] = None,
) -> None:
    """List ledger entries as metadata (never payload text)."""
    from codekavach.core.store.artefacts import list_scan_ids  # noqa: PLC0415

    if limit < 0:
        raise UsageError("--limit must not be negative", code="bad_limit")
    layout = _layout(ctx, target)
    scan_filter: str | None = None
    if scan == "latest":
        ids = list_scan_ids(layout)
        scan_filter = ids[-1] if ids else None
        if scan_filter is None:
            scan = "all"
    elif scan != "all":
        scan_filter = scan
    reader = _open_reader(ctx, layout)
    moment = _since(since)
    wanted = {item.value for item in outcome or []}
    records = list(reader.records(scan_filter if scan != "all" else None))
    answered = {record.ref_seq for record in records if record.ref_seq is not None}
    selected = [
        record
        for record in records
        if (not wanted or record.outcome.value in wanted)
        and (moment is None or record.timestamp >= moment)
    ]
    shown = selected if limit == 0 else selected[:limit]
    out = get_output(ctx)
    told = _told(layout, reader, scan_filter)
    log = _sign_ins(VerifyContext(reader=reader, layout=layout))
    signed_in = () if log is None else log.of_scan(scan_filter)
    data = {
        "records": [to_jsonable(record) for record in shown],
        "total": len(selected),
        "shown": len(shown),
        # another way out than a payload to a provider, so never added to the counts above
        "assistant_answers": [to_jsonable(answer) for answer in told],
        "sign_ins": [to_jsonable(entry) for entry in signed_in],
    }
    kinds = _provider_kinds(ctx, {record.provider for record in shown})

    def render(console: Console) -> None:
        if told:
            from codekavach.privacy.egress.assistant_answers import AnswerTotals  # noqa: PLC0415

            sentence = AnswerTotals.of(told).sentence
            console.print(f"assistant answers: {sentence}", markup=False, soft_wrap=True)
        if signed_in:
            line = f"cloud sign-ins: {_sign_in_sentence(signed_in)}"
            console.print(line, markup=False, soft_wrap=True)
        if not shown:
            console.print("ledger is empty", markup=False)
            return
        console.print(SHOW_HEADER, markup=False, soft_wrap=True)
        for record in shown:
            console.print(record_line(record, answered), markup=False, soft_wrap=True)
        outcomes = Counter(record.outcome.value for record in shown)
        providers = Counter(record.provider for record in shown)
        console.print(
            "outcomes: " + ", ".join(f"{k} {v}" for k, v in sorted(outcomes.items())),
            markup=False,
        )
        console.print(
            "providers: " + ", ".join(f"{k} {v}" for k, v in sorted(providers.items())),
            markup=False,
        )
        if kinds and kinds <= LOCAL_KINDS:
            console.print(MOCK_SENTENCE, markup=False)
        if len(selected) > len(shown):
            console.print(
                f"{len(selected) - len(shown)} more record(s); use --limit 0", markup=False
            )

    out.result(data, human=render)
