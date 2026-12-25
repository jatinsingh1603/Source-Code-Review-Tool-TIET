"""``codekavach privacy``: inspect what is prepared for, and recorded as sent to, LLM providers.

Owning epic: E05.

``privacy inspect`` shows, per candidate, the client's original code next to the exact sanitised
payload whose hash the ledger records. It is read-only and local and never
opens the vault: showing both sides needs no mapping, and I3 forbids exporting one, so there is no
option that prints the identifier mapping. Original code is rendered to the terminal in human
mode and, with ``--html``, to the one local page the user names; it never enters the JSON envelope,
a log or a report; ``RawCode.expose()`` is called in this module
only, immediately before building the ``Syntax`` object. Sanitised text enters JSON only with
``--include-payload``. Each payload's hash is verified before display, so what the user audits is
what the ledger recorded (I6); a mismatch is reported and the payload is not shown.
"""

import fnmatch
import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Protocol

import typer
from rich.console import Console, Group, RenderableType
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from codekavach.cli.backends import load_backend
from codekavach.cli.consent import consent_app
from codekavach.cli.context import get_context, with_target
from codekavach.cli.errors import PrivacyBlockError, UsageError
from codekavach.cli.ledger import ledger_app
from codekavach.cli.onboarding import build_notice, notice_facts, notice_lines
from codekavach.cli.output import TABLE_BOX, get_output, simple_table, to_jsonable
from codekavach.cli.privacy_policy import explain_command, score_command
from codekavach.cli.protect import protect_app

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.config.loader import LoadedConfig
    from codekavach.core.models.candidate import Candidate
    from codekavach.core.models.payload import SanitisedPayload
    from codekavach.core.models.slice import CodeSlice
    from codekavach.core.store.layout import StateLayout

COLUMNS_MIN_WIDTH = 140
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
ORIGINAL_TITLE = "Original (stays on this machine)"
PAYLOAD_TITLE = "Payload (what the provider receives)"
NOT_AVAILABLE = "original not available (file changed or removed since the scan)"

privacy_app = typer.Typer(
    help="Inspect what is prepared for, and recorded as sent to, LLM providers.",
    no_args_is_help=True,
)
privacy_app.add_typer(ledger_app, name="ledger")
privacy_app.add_typer(consent_app, name="consent")
terms_app = typer.Typer(
    help="Domain terms: suggestions to review before anything is redacted.",
    no_args_is_help=True,
)
privacy_app.add_typer(terms_app, name="terms")
privacy_app.add_typer(protect_app, name="protect")


class PayloadSource(Protocol):
    """Read access to the payloads, slices, candidates and ledger outcomes of one scan."""

    def payloads(self, scan_id: str) -> "Sequence[SanitisedPayload]":
        """Every payload prepared in the scan."""

    def slice_of(self, payload: "SanitisedPayload") -> "CodeSlice | None":
        """The slice ``payload`` was built from."""

    def candidate(self, candidate_id: str) -> "Candidate | None":
        """The candidate of a payload."""

    def ledger_outcome(self, payload_hash: str) -> str | None:
        """``recorded``, ``sent``, ``blocked:<code>`` or ``None`` when not in the ledger."""


class Layout(StrEnum):
    """How a pair is rendered."""

    auto = "auto"
    columns = "columns"
    stacked = "stacked"


@dataclass(frozen=True)
class Entry:
    """One payload with everything needed to show it."""

    payload: "SanitisedPayload"
    candidate: "Candidate | None"
    slice: "CodeSlice | None"
    outcome: str | None
    hash_ok: bool


def _source(layout: "StateLayout", scan_id: str, settings: "Settings") -> PayloadSource:
    opener = load_backend(
        "codekavach.privacy.inspect_source", "open_payload_source", feature="payload inspection"
    )
    source: PayloadSource = opener(layout, scan_id, settings=settings)
    return source


def resolve_scan(layout: "StateLayout", requested: str) -> str:
    """``latest`` or an explicit id, checked against the stored scans."""
    from codekavach.core.store.artefacts import list_scan_ids  # noqa: PLC0415

    ids = list_scan_ids(layout)
    if requested == "latest" and ids:
        return ids[-1]
    if requested in ids:
        return requested
    raise UsageError("no stored scan matches --scan", code="scan_not_found",
                     hint="run codekavach scan first")  # fmt: skip


def _severity(candidate: "Candidate | None") -> int:
    if candidate is None or candidate.engine_severity is None:
        return len(SEVERITY_RANK)
    return SEVERITY_RANK.get(str(candidate.engine_severity.value), len(SEVERITY_RANK))


def _first_location(candidate: "Candidate | None") -> tuple[str, int]:
    if candidate is None:
        return ("", 0)
    location = candidate.locations[0]
    return (str(location.path), location.start_line)


def order_key(entry: Entry) -> tuple[int, str, int, str]:
    """Severity (descending), then path, line and candidate id."""
    path, line = _first_location(entry.candidate)
    return (_severity(entry.candidate), path, line, str(entry.payload.candidate_id))


def hash_matches(payload: "SanitisedPayload") -> bool:
    """True when the payload text still hashes to the recorded ``payload_hash``."""
    digest = hashlib.sha256(payload.text.expose().encode("utf-8")).hexdigest()
    return digest == payload.payload_hash


def placeholder_counts(payload: "SanitisedPayload") -> list[dict[str, Any]]:
    """Distinct placeholders per kind and subtype, in a stable order."""
    counts: dict[tuple[str, str], int] = {}
    for ref in payload.placeholders:
        key = (str(ref.kind.value), ref.exact)
        counts[key] = counts.get(key, 0) + 1
    return [
        {"kind": kind, "subtype": subtype, "count": count}
        for (kind, subtype), count in sorted(counts.items())
    ]


def outcome_text(outcome: str | None, provider_kind: str | None) -> str:
    """The ledger outcome as shown to people."""
    if outcome is None:
        return "not recorded"
    if outcome.startswith("blocked:"):
        return f"blocked: {outcome.removeprefix('blocked:')}"
    if outcome == "recorded" and provider_kind in {None, "mock", "replay"}:
        return "recorded (mock provider: not transmitted)"
    return outcome


def _tokens(entry: Entry) -> int:
    if entry.slice is not None:
        return entry.slice.token_estimate
    return max(1, len(entry.payload.text.expose()) // 4)


def _cwe(candidate: "Candidate | None") -> str:
    if candidate is None or not candidate.cwe:
        return ""
    return f"CWE-{int(candidate.cwe[0])}"


def header(entry: Entry, provider_kind: str | None) -> list[str]:
    """The two header lines of a pair."""
    candidate = entry.candidate
    path, line = _first_location(candidate)
    rule = candidate.rule_id if candidate else "unknown"
    level = str(entry.payload.level.value)
    placeholders = (
        ", ".join(
            f"{item['kind']}:{item['subtype']} x{item['count']}"
            for item in placeholder_counts(entry.payload)
        )
        or "none"
    )
    first = f"candidate {entry.payload.candidate_id} rule {rule} {_cwe(candidate)}".rstrip()
    first += f"  {path}:{line}  level {level}" if path else f"  level {level}"
    second = (
        f"payload {entry.payload.payload_hash[:12]}  ~{_tokens(entry)} tokens  "
        f"pseudonyms {entry.payload.pseudonym_count}  placeholders {placeholders}  "
        f"ledger: {outcome_text(entry.outcome, provider_kind)}"
    )
    return [first, second]


def _trim(text: str) -> str:
    """Drop the final line break so that no empty numbered line is shown."""
    return text.removesuffix("\n").removesuffix("\r")


def _original(entry: Entry) -> RenderableType:
    code_slice = entry.slice
    if code_slice is None:
        return Text(NOT_AVAILABLE)
    blocks: list[RenderableType] = []
    for segment in code_slice.segments:
        blocks.append(Text(str(segment.path), style="dim"))
        blocks.append(
            Syntax(
                _trim(segment.text.expose()),  # the only place the CLI exposes client code
                code_slice.language.value,
                line_numbers=True,
                start_line=segment.region.start_line,
                word_wrap=True,
            )
        )
    return Group(*blocks)


def _payload(entry: Entry) -> RenderableType:
    level = str(entry.payload.level.value)
    text = _trim(entry.payload.text.expose())
    if level == "L4":
        note = "L4: abstract facts, no code. The payload carried facts; no code text was sent."
        return Group(Text(note, style="bold"), Text(text))
    lexer = entry.slice.language.value if entry.slice is not None else "text"
    return Syntax(text, lexer, line_numbers=True, start_line=1, word_wrap=True)


def render_pair(console: Console, entry: Entry, layout: Layout, provider_kind: str | None) -> None:
    """Print one pair in the requested layout."""
    for line in header(entry, provider_kind):
        console.print(line, markup=False, highlight=False, soft_wrap=True)
    if str(entry.payload.level.value) == "L0":
        console.print("no payload: level L0", markup=False)
        return
    chosen = layout
    if layout is Layout.auto:
        chosen = Layout.columns if console.width >= COLUMNS_MIN_WIDTH else Layout.stacked
    if chosen is Layout.columns:
        table = Table(box=TABLE_BOX, show_header=True, expand=True)
        table.add_column(ORIGINAL_TITLE, ratio=1)
        table.add_column(PAYLOAD_TITLE, ratio=1)
        table.add_row(_original(entry), _payload(entry))
        console.print(table)
    else:
        console.print(ORIGINAL_TITLE, style="bold", markup=False)
        console.print(_original(entry))
        console.print(PAYLOAD_TITLE, style="bold", markup=False)
        console.print(_payload(entry))
    console.print()


def payload_row(entry: Entry, provider_kind: str | None) -> list[str]:
    """One row of the ``--list`` table."""
    path, line = _first_location(entry.candidate)
    placeholders = ", ".join(
        f"{item['kind']}:{item['subtype']} x{item['count']}"
        for item in placeholder_counts(entry.payload)
    )
    return [
        str(entry.payload.candidate_id),
        entry.candidate.rule_id if entry.candidate else "",
        _cwe(entry.candidate),
        f"{path}:{line}" if path else "",
        str(entry.payload.level.value),
        entry.payload.payload_hash[:12],
        str(_tokens(entry)),
        str(entry.payload.pseudonym_count),
        placeholders,
        outcome_text(entry.outcome, provider_kind),
    ]


LIST_COLUMNS = ["Candidate", "Rule", "CWE", "Location", "Level", "Payload", "Tokens",
                "Pseudonyms", "Placeholders", "Ledger"]  # fmt: skip


def payload_json(entry: Entry, *, include_payload: bool) -> dict[str, Any]:
    """Metadata of one payload; the sanitised text only on request, never original code."""
    segments = []
    if entry.slice is not None:
        segments = [
            {
                "path": str(segment.path),
                "start_line": segment.region.start_line,
                "end_line": segment.region.end_line,
            }
            for segment in entry.slice.segments
        ]
    data: dict[str, Any] = {
        "candidate_id": str(entry.payload.candidate_id),
        "rule_id": entry.candidate.rule_id if entry.candidate else None,
        "cwe": _cwe(entry.candidate) or None,
        "level": str(entry.payload.level.value),
        "payload_hash": entry.payload.payload_hash,
        "pseudonym_count": entry.payload.pseudonym_count,
        "placeholders": placeholder_counts(entry.payload),
        "segments": segments,
        "ledger_outcome": entry.outcome,
        "carries": "facts" if entry.payload.level.value == "L4" else "code",
    }
    if include_payload:
        data["payload_text"] = to_jsonable(entry.payload.text, allow_sanitised=True)
    return data


def _matches(entry: Entry, candidates: Sequence[str], file_glob: str | None) -> bool:
    if candidates and str(entry.payload.candidate_id) not in candidates:
        return False
    if file_glob is None:
        return True
    paths = (
        [str(location.path) for location in entry.candidate.locations] if entry.candidate else []
    )
    return any(fnmatch.fnmatch(path, file_glob) for path in paths)


def collect(
    source: PayloadSource, scan_id: str, candidates: Sequence[str], file_glob: str | None
) -> list[Entry]:
    """The filtered, ordered entries of a scan."""
    entries = []
    for payload in source.payloads(scan_id):
        candidate_id = str(payload.candidate_id)
        entry = Entry(
            payload=payload,
            candidate=source.candidate(candidate_id),
            slice=source.slice_of(payload),
            outcome=source.ledger_outcome(payload.payload_hash),
            hash_ok=hash_matches(payload),
        )
        if _matches(entry, candidates, file_glob):
            entries.append(entry)
    return sorted(entries, key=order_key)


def _renderer(
    shown: list[Entry],
    *,
    hidden: int,
    list_only: bool,
    layout: Layout,
    provider_kind: str | None,
    never_send: Sequence[str],
) -> Callable[[Console], None]:
    def render(console: Console) -> None:
        if list_only:
            table = simple_table(LIST_COLUMNS, [payload_row(e, provider_kind) for e in shown])
            table.columns[0].no_wrap = True
            console.print(table)
        else:
            for entry in shown:
                render_pair(console, entry, layout, provider_kind)
        for candidate_id in never_send:
            console.print(f"candidate {candidate_id}: no payload: policy never-send", markup=False)
        if hidden:
            noun = "payload" if hidden == 1 else "payloads"
            console.print(f"{hidden} more {noun}; use --limit 0 to show all", markup=False)

    return render


@privacy_app.command("notice")
def notice_command(ctx: typer.Context) -> None:
    """Show the privacy notice for the effective settings; it is not marked as shown."""
    facts = notice_facts(get_context(ctx))
    level = facts["level"]
    data = {
        "privacy_level": getattr(level, "value", str(level)),
        "origin": facts["origin"],
        "llm_enabled": facts["llm_enabled"],
        "provider": {
            "id": facts["provider_id"],
            "kind": facts["provider_kind"],
            "remote": facts["is_remote"],
        },
        "lines": notice_lines(**facts),  # type: ignore[arg-type]
    }
    get_output(ctx).result(
        data,
        human=lambda console: console.print(build_notice(**facts)),  # type: ignore[arg-type]
    )


@privacy_app.command("inspect")
def inspect_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    scan: Annotated[str, typer.Option("--scan", help="Scan id, or latest.")] = "latest",
    candidate: Annotated[
        list[str] | None, typer.Option("--candidate", help="Candidate id; repeatable.")
    ] = None,
    file_glob: Annotated[
        str | None, typer.Option("--file", help="Only candidates with a location matching.")
    ] = None,
    limit: Annotated[int, typer.Option("--limit", help="Pairs to show; 0 shows all.")] = 5,
    layout: Annotated[
        Layout, typer.Option("--layout", case_sensitive=False, help="auto, columns or stacked.")
    ] = Layout.auto,
    list_only: Annotated[
        bool, typer.Option("--list", help="Only the table of payloads, no code.")
    ] = False,
    include_payload: Annotated[
        bool, typer.Option("--include-payload", help="JSON mode: add the sanitised text.")
    ] = False,
    html: Annotated[
        Path | None,
        typer.Option("--html", metavar="PATH", help="Also write a two-column page of every pair."),
    ] = None,
) -> None:
    """Show original code next to the exact payload prepared for the LLM."""
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.egress.ledger import (  # noqa: PLC0415
        LedgerIntegrityError,
        LedgerKeyError,
    )

    if limit < 0:
        raise UsageError("--limit must not be negative", code="bad_limit")
    path = Path(target)
    if not path.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    cli_ctx = with_target(ctx, path)
    out = get_output(ctx)
    loaded = get_context(ctx).loaded
    state = StateLayout(resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir))
    scan_id = resolve_scan(state, scan)
    source = _source(state, scan_id, loaded.settings)
    try:
        entries = collect(source, scan_id, candidate or [], file_glob)
    except LedgerIntegrityError:
        raise PrivacyBlockError(
            "a stored payload of this scan was changed after it was recorded; "
            "codekavach privacy ledger verify names it",
            code="payload_hash_mismatch",
        ) from None
    except LedgerKeyError as error:
        raise PrivacyBlockError(
            f"the stored payloads cannot be opened: {error}", code="ledger_key_unavailable"
        ) from None
    mismatched = [entry for entry in entries if not entry.hash_ok]
    valid = [entry for entry in entries if entry.hash_ok]
    shown = valid if limit == 0 else valid[:limit]
    never_send = [
        str(item) for item in getattr(source, "never_send_candidates", lambda _: [])(scan_id)
    ]
    llm = cli_ctx.settings.llm
    provider_id = "mock" if llm.default_provider == "auto" else llm.default_provider
    provider = llm.providers.get(provider_id)
    provider_kind = provider.kind.value if provider is not None else None
    data = {
        "scan_id": scan_id,
        "payloads": [payload_json(entry, include_payload=include_payload) for entry in shown],
    }
    if html is not None:
        from codekavach.cli.inspect_page import render_page, write_page  # noqa: PLC0415

        written = write_page(
            loaded.resolve_path(html),
            render_page(valid, scan_id=scan_id, provider_kind=provider_kind),
        )
        data["html"] = str(written)
    out.result(
        data,
        human=_renderer(
            shown,
            hidden=len(valid) - len(shown),
            list_only=list_only,
            layout=layout,
            provider_kind=provider_kind,
            never_send=never_send,
        ),
    )
    if mismatched:
        ids = ", ".join(str(entry.payload.candidate_id) for entry in mismatched)
        raise PrivacyBlockError(
            f"payload text no longer matches the recorded hash for candidate(s) {ids}",
            code="payload_hash_mismatch",
        )


def _terms_file(loaded: "LoadedConfig") -> Path:
    """Where accepted terms go: the file that ``privacy.domain_terms_file`` names."""
    configured = loaded.settings.privacy.domain_terms_file
    if configured is None:
        raise UsageError(
            "there is no terms file to add to",
            code="no_terms_file",
            hint='create an empty file and set privacy.domain_terms_file = "domain-terms.txt"',
        )
    path = configured.expanduser()
    return path if path.is_absolute() else loaded.project_root / path


def _accept_terms(ctx: typer.Context, words: Sequence[str]) -> None:
    accept = load_backend(
        "codekavach.privacy.suggest", "accept_terms", feature="domain-term suggestions"
    )
    done = accept(_terms_file(get_context(ctx).loaded), words)
    data = {"file": str(done.path), "added": done.added, "listed": done.listed, "applied": True}

    def render(console: Console) -> None:
        console.print(
            f"{done.added} term(s) added to {done.path}, which now lists {done.listed}. They are "
            "hidden from the next scan on.",
            markup=False,
        )

    get_output(ctx).result(data, human=render)


@terms_app.command("suggest")
def terms_suggest_command(  # noqa: PLR0917 - Typer options
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    scan: Annotated[str, typer.Option("--scan", help="Scan id, or latest.")] = "latest",
    limit: Annotated[int, typer.Option("--limit", help="Most terms to suggest.")] = 200,
    accept: Annotated[
        Path | None,
        typer.Option("--accept", help="Add the terms of this reviewed file to your terms file."),
    ] = None,
    write_top: Annotated[
        int | None,
        typer.Option("--write-top", help="Add the N best suggestions to your terms file."),
    ] = None,
) -> None:
    """Suggest domain terms mined from a scan, and add the ones you accept to your list.

    Words that are common in this repository and rare in general code (for example "accrual") are
    written to a file in the state directory, in the format of a terms file. A scan hides such
    words by itself while privacy.domain_miner.apply is "redact". A term you accept is hidden in
    every scan and matched inside longer words too: --accept adds the lines you left in a reviewed
    file to the file that privacy.domain_terms_file names, and --write-top adds the best N without
    a review. The list is a summary of your code's vocabulary, so it is written to the private
    state directory and not to the project, and the terminal shows only a few words; the JSON
    output carries counts and the file path, never a word.
    """
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

    if limit < 1 or (write_top is not None and write_top < 1):
        raise UsageError("--limit and --write-top must be at least 1", code="bad_limit")
    if accept is not None and write_top is not None:
        raise UsageError("use --accept or --write-top, not both", code="bad_option")
    path = Path(target)
    if not path.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    with_target(ctx, path)
    loaded = get_context(ctx).loaded
    if not loaded.settings.privacy.domain_miner.enabled:
        raise UsageError(
            "domain-term suggestions are switched off",
            code="miner_disabled",
            hint="set privacy.domain_miner.enabled = true",
        )
    if accept is not None:
        from codekavach.config.domain_terms import read_terms_file  # noqa: PLC0415

        _accept_terms(ctx, read_terms_file(accept, confine_to=None))
        return
    if write_top is not None:
        _terms_file(loaded)  # say that it is missing before the work, not after
    state = StateLayout(resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir))
    scan_id = resolve_scan(state, scan)
    suggest = load_backend(
        "codekavach.privacy.suggest", "suggest_terms", feature="domain-term suggestions"
    )
    result = suggest(
        state, scan_id, settings=loaded.settings, project_root=loaded.project_root, limit=limit
    )
    data = {
        "scan_id": result.scan_id,
        "file": str(result.path),
        "suggested": result.count,
        "files_examined": result.files_examined,
        "applied": False,
    }
    if write_top is not None:
        _accept_terms(ctx, result.terms[:write_top])
        return

    def render(console: Console) -> None:
        console.print(
            f"{result.count} suggested term(s) from {result.files_examined} file(s) of scan "
            f"{result.scan_id}; none was added to your list.",
            markup=False,
        )
        console.print(f"written to {result.path}", markup=False)
        for item in result.sample:
            console.print(
                f"  {item.term}  score {item.score:.1f}, seen {item.occurrences}", markup=False
            )
        if result.count > len(result.sample):
            console.print(
                f"  ... and {result.count - len(result.sample)} more in the file", markup=False
            )
        console.print(
            "Review the file, then run codekavach privacy terms suggest --accept FILE.",
            markup=False,
        )

    get_output(ctx).result(data, human=render)


@terms_app.command("check")
def terms_check_command(
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
) -> None:
    """Name the listed domain terms that are also public names.

    A term such as "request" is also the name of a library object. It is replaced like a name of
    yours, so the model no longer sees which library the code calls. A term that is a word of the
    language, such as "return", cannot be replaced: code that uses it is not sent. The terminal
    names such terms; the JSON output carries their positions in the effective list, never a word.
    """
    path = Path(target)
    if not path.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    with_target(ctx, path)
    settings = get_context(ctx).loaded.settings
    found = load_backend(
        "codekavach.privacy.term_check", "public_terms", feature="the domain-term check"
    )(settings)
    listed = list(settings.privacy.domain_terms)
    data = {
        "listed": len(listed),
        "public": len(found),
        "positions": [listed.index(term) + 1 for term in found],
    }

    def render(console: Console) -> None:
        console.print(f"{len(listed)} domain term(s) listed, {len(found)} public.", markup=False)
        for term in found:
            console.print(f"  {term}", markup=False)
        if found:
            console.print(
                "The model does not see the library names among them, and code that uses a "
                "language keyword among them is not sent, so it is not reviewed. Remove each one "
                "from privacy.domain_terms, or list the longer name that is yours.",
                markup=False,
            )

    get_output(ctx).result(data, human=render)


privacy_app.command("explain")(explain_command)
privacy_app.command("score")(score_command)
