"""The context loop in a real scan: every further slice takes the whole road again (E23-03).

A scripted model asks for a function it saw only as a stub and changes its verdict once it has read
it. The stages, the guard, the vault and the ledger are the shipped ones; only the answers are
scripted. The checks are what the loop must never get wrong: a further payload is a payload of its
own (hash, guard decision, ledger entry), a refused file stays refused, a secret inside the added
code never leaves, and the number of requests is bounded.
"""

import json
import re
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.disclosure import DisclosureRows, PayloadStub
from codekavach.core.models.enums import Confidence, EgressOutcome, SliceStrategy
from codekavach.core.models.slice import CodeSlice
from codekavach.core.models.summary import ScanSummary
from codekavach.core.models.verdict import CandidateVerdict
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.events import Event, InMemoryEventBus
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.egress.guard import EgressGuard
from codekavach.privacy.egress.models import EgressDecision
from codekavach.privacy.inspect_source import open_payload_source
from codekavach.privacy.restore.engine import RestoreEngine
from codekavach.privacy.vault.store import Vault
from tests.support.context_scan import (
    CANARY_KEY,
    PROJECT,
    STAGES,
    ScriptedProvider,
    called,
    code_of,
    line_with,
    scan_with,
    settings_overrides,
    verdict,
    write_project,
)
from tests.support.faults import PrivacyStep, inject_failure

SENT = EgressOutcome.SENT
MARK = "raise ValueError"  # only the validator's body holds it

pytestmark = pytest.mark.privacy


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return write_project(tmp_path)


def asks_for_the_validator(prompt: str) -> dict[str, Any]:
    return verdict(
        None, ask=[("callee_body", called(prompt)[0])], reasoning="I cannot see the check."
    )


def always_undecided(prompt: str) -> dict[str, Any]:
    names = called(prompt)
    return verdict(None, ask=[("callee_body", names[0])], reasoning="Still not enough code.")


def dismisses(prompt: str) -> dict[str, Any]:
    checked = called(prompt)[0]
    return verdict(
        False,
        confidence="high",
        cited=[line_with(prompt, MARK)],
        reasoning=f"{checked} accepts digits only.",
    )


def test_the_model_asks_reads_the_function_and_changes_its_verdict(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    decisions: list[EgressDecision] = []
    evaluate = EgressGuard.evaluate

    def watched(self: EgressGuard, *args: Any, **kwargs: Any) -> EgressDecision:
        decisions.append(evaluate(self, *args, **kwargs))
        return decisions[-1]

    monkeypatch.setattr(EgressGuard, "evaluate", watched)
    provider = ScriptedProvider(script=[asks_for_the_validator, dismisses])
    done = scan_with(monkeypatch, root, provider)

    # two requests, each evaluated by the guard and ledgered under a hash of its own
    assert len(provider.prompts) == 2
    assert [d.allowed for d in decisions] == [True, True]
    sent = done.ledger(SENT)
    assert len(sent) == 2 and sent[0].payload_hash != sent[1].payload_hash

    # the second payload is the first slice with the validator's body, under the same names
    first, second = (code_of(prompt) for prompt in provider.prompts)
    wanted = called(first)[0]
    assert MARK not in first and MARK in second
    assert f"def {wanted}(" in second and called(second) == called(first)
    assert done.texts()[1] in provider.prompts[1]

    # nothing of the client's in either payload
    for text in done.texts():
        for word in (CANARY_KEY, "clean_account", "get_balance", "validators", "partner_key"):
            assert word not in text
        assert "unrelated" not in text

    # the verdict is the second one, and its citation lands in the second file
    restored = done.verdict()
    assert restored.is_vulnerable is False
    assert [(c.path, c.start_line) for c in restored.cited_locations] == [("app/validators.py", 4)]
    assert "clean_account accepts digits only" in restored.reasoning

    # the finding stands, ranked by the changed verdict, and names the request that decided
    finding = done.finding()
    (review,) = finding.provenance.llm_reviews
    assert review.is_vulnerable is False and finding.confidence is not Confidence.HIGH
    assert review.ledger_seq == sent[1].seq and review.context_rounds == 1
    assert (review.task, review.from_cache) == ("triage", False)


def test_the_rounds_are_counted_wherever_disclosure_is_reported(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    provider = ScriptedProvider(script=[asks_for_the_validator, dismisses])
    done = scan_with(monkeypatch, root, provider)
    store = done.store
    before = store.get(keys.DISCLOSURE, DisclosureRows)
    after = store.get(keys.DISCLOSED, DisclosureRows)
    assert (before.get("context_rounds"), after.get("context_rounds")) == ("0", "1")
    assert after.get("context_requests") == "1" and after.get("context_requests_refused") == "0"
    assert int(after.get("lines_disclosed")) > int(before.get("lines_disclosed"))
    assert int(after.get("exposure_symbols").split("/")[0]) > int(
        before.get("exposure_symbols").split("/")[0]
    )
    summary = store.get(keys.SCAN_SUMMARY, ScanSummary)
    assert (summary.context_rounds, summary.context_expansions) == (1, 1)
    attested = build_attestation(done.outcome.state_dir, done.scan_id, done.settings)
    assert attested.disclosure["context_rounds"] == "1"
    assert attested.payloads == 2
    # ``privacy inspect`` shows both payloads, each beside the slice it was built from
    source = open_payload_source(done.layout, done.scan_id, done.settings)
    shown = source.payloads(done.scan_id)
    assert [p.payload_hash for p in shown] == [r.payload_hash for r in done.ledger(SENT)]
    files = [slice_.files for p in shown if (slice_ := source.slice_of(p)) is not None]
    assert files == [("app/views.py",), ("app/validators.py", "app/views.py")]
    (stub,) = store.get_list(keys.EXPANDED_INDEX, PayloadStub)
    (slice_,) = store.get_list(keys.EXPANDED_SLICES, CodeSlice)
    assert stub.slice_id == slice_.id


@pytest.mark.parametrize(("cap", "requests"), [(0, 1), (1, 3), (2, 4)])
def test_the_round_cap_bounds_the_requests(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, cap: int, requests: int
) -> None:
    """Undecided for ever: the first answer, one per round, and one closing request."""
    files = {
        **PROJECT,
        "app/validators.py": (
            "from app.digits import only_digits\n\n\ndef clean_account(typed):\n"
            "    checked = only_digits(typed)\n    return checked\n"
        ),
        "app/digits.py": (
            "from app.ranges import in_range\n\n\ndef only_digits(typed):\n"
            "    checked = in_range(typed)\n    return checked\n"
        ),
        "app/ranges.py": "def in_range(typed):\n    return typed if typed.isdigit() else None\n",
    }

    def goes_on(prompt: str) -> dict[str, Any]:
        (stubbed,) = re.findall(r"def (fn_\d+)\(.*\): \.\.\.", code_of(prompt)) or ["fn_1"]
        return verdict(None, ask=[("callee_body", stubbed)])

    root = write_project(tmp_path, files)
    provider = ScriptedProvider(script=[goes_on])
    done = scan_with(monkeypatch, root, provider, settings_overrides(max_needs_context_rounds=cap))
    assert len(provider.prompts) == requests
    assert len(done.ledger(SENT)) == requests
    closing = ["no further context is available" in prompt for prompt in provider.prompts]
    assert closing == [False] * (requests - 1) + [cap > 0]
    raw = done.store.get_list(keys.VERDICTS_RAW, CandidateVerdict)
    assert raw[0].provenance is not None and raw[0].provenance.context_rounds == cap
    assert done.verdict().is_vulnerable is None


def test_a_blocked_further_payload_ends_the_loop_and_the_finding_stays(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    evaluate = EgressGuard.evaluate

    def blocks_the_second(
        self: EgressGuard, body: bytes, meta: Any, **kwargs: Any
    ) -> EgressDecision:
        if MARK.encode() not in body:
            return evaluate(self, body, meta, **kwargs)
        return evaluate(self, body + CANARY_KEY.encode(), meta, **kwargs)

    monkeypatch.setattr(EgressGuard, "evaluate", blocks_the_second)
    provider = ScriptedProvider(script=[asks_for_the_validator, dismisses])
    done = scan_with(monkeypatch, root, provider)
    assert len(provider.prompts) == 1  # the provider never saw the second payload
    assert [r.outcome for r in done.ledger()] == [
        EgressOutcome.SENT,
        EgressOutcome.COMPLETED,
        EgressOutcome.BLOCKED,
    ]
    finding = done.finding()
    assert finding.provenance.llm_reviews[0].is_vulnerable is None
    assert finding.provenance.llm_reviews[0].ledger_seq == done.ledger(SENT)[0].seq


@pytest.mark.parametrize(
    "step",
    [
        PrivacyStep.DETECTION,
        PrivacyStep.REDACTION,
        PrivacyStep.PSEUDONYMISATION,
        PrivacyStep.VALIDATION,
        PrivacyStep.VAULT_WRITE,
    ],
    ids=str,
)
def test_a_privacy_step_that_breaks_during_a_round_adds_nothing(
    monkeypatch: pytest.MonkeyPatch, root: Path, step: PrivacyStep
) -> None:
    def breaks_then_asks(prompt: str) -> dict[str, Any]:
        inject_failure(monkeypatch, step, "raise")  # the first payload is already prepared
        return asks_for_the_validator(prompt)

    provider = ScriptedProvider(script=[breaks_then_asks, always_undecided])
    done = scan_with(monkeypatch, root, provider)
    assert len(provider.prompts) == 2 and MARK not in provider.prompts[1]
    assert "no further context is available" in provider.prompts[1]
    assert len({record.payload_hash for record in done.ledger()}) == 1
    assert done.finding().provenance.llm_reviews[0].is_vulnerable is None


def test_an_exhausted_budget_gives_nothing_and_one_closing_request(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    overrides = settings_overrides(default_strategy="enclosing_function")
    # the first slice shows 11 of the 30 lines; the validator would pass 40 percent
    overrides["privacy"]["egress"] = {"aggregation_budget_pct": 40.0}
    provider = ScriptedProvider(script=[always_undecided])
    done = scan_with(monkeypatch, root, provider, overrides)
    assert len(provider.prompts) == 2
    assert all(MARK not in prompt for prompt in provider.prompts)
    assert "no further context is available" in provider.prompts[1]
    rows = done.store.get(keys.DISCLOSED, DisclosureRows)
    assert rows.get("context_rounds") == "0" and rows.get("context_requests_refused") == "1"


@pytest.mark.parametrize("position", [1, 2])
def test_a_file_the_policy_withholds_is_never_opened_by_a_request(
    monkeypatch: pytest.MonkeyPatch, root: Path, position: int
) -> None:
    """1 is in a file pinned to L4 (the candidate is at L3), 2 in a never-send file."""

    def asks(prompt: str) -> dict[str, Any]:
        return verdict(None, ask=[("callee_body", called(prompt)[position])])

    # the whole function, so the calls that do not feed the query are shown too
    overrides = settings_overrides(default_strategy="enclosing_function")
    provider = ScriptedProvider(script=[asks])
    done = scan_with(monkeypatch, root, provider, overrides)
    assert len(provider.prompts) == 2 and len(done.ledger(SENT)) == 2
    for text in (*provider.prompts, *done.texts()):
        assert "premium_ceiling" not in text and "unlock-phrase" not in text
    # the prompt says that nothing more comes, never why
    assert "no further context is available" in provider.prompts[1]
    for word in ("policy", "never-send", "L4", "excluded", "withheld"):
        assert word not in provider.prompts[1].replace(provider.prompts[0], "")
    assert done.store.get_list(keys.EXPANDED_SLICES, CodeSlice) == []


def test_a_name_the_payload_never_showed_does_not_reach_the_vault(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("the vault was asked about an unknown name")

    monkeypatch.setattr(RestoreEngine, "resolve_symbol", refuse)
    monkeypatch.setattr(Vault, "lookup", refuse)

    def invents(prompt: str) -> dict[str, Any]:
        return verdict(None, ask=[("callee_body", "fn_987")])

    provider = ScriptedProvider(script=[invents])
    done = scan_with(monkeypatch, root, provider)
    assert len(provider.prompts) == 1  # the output defence refuses an answer about a made-up name
    assert done.store.get(keys.DISCLOSED, DisclosureRows).get("context_requests") == "0"


def test_the_events_of_a_round_say_how_many_and_nothing_else(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    seen: list[Event] = []
    publish = InMemoryEventBus.publish

    def watched(self: InMemoryEventBus, event: Event) -> Any:
        seen.append(event)
        return publish(self, event)

    monkeypatch.setattr(InMemoryEventBus, "publish", watched)
    provider = ScriptedProvider(script=[asks_for_the_validator, always_undecided])
    scan_with(monkeypatch, root, provider)
    rounds = [event.to_dict() for event in seen if event.kind == "item.context"]
    assert [(r["round"], r["outcome"], r["delivered"], r["refused"]) for r in rounds] == [
        (1, "expanded", 1, 0),
        (1, "refused", 0, 1),
    ]
    assert "fn_" not in json.dumps(rounds) and "clean_account" not in json.dumps(rounds)


def asks_who_calls_it(prompt: str) -> dict[str, Any]:
    (own,) = re.findall(r"^def (fn_\d+)\(", code_of(prompt), re.MULTILINE)[:1]
    return verdict(None, ask=[("caller", own)], reasoning="I cannot see where the value is from.")


def test_a_caller_request_shows_the_route_handler_under_stand_in_names(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    provider = ScriptedProvider(script=[asks_who_calls_it, lambda _: verdict(True)])
    done = scan_with(monkeypatch, root, provider)
    first, second = (code_of(prompt) for prompt in provider.prompts)
    assert len(done.ledger(SENT)) == 2
    wider = done.store.get_list(keys.EXPANDED_SLICES, CodeSlice)
    assert "app/routes.py" in {path for slice_ in wider for path in slice_.files}
    own = re.findall(r"^def (fn_\d+)\(", first, re.MULTILINE)[0]
    assert f"return {own}(" in second and f"return {own}(" not in first  # the call site
    for word in ("balance_page", "get_balance", "wanted", "routes"):
        assert word not in second


def test_a_caller_in_a_withheld_file_is_refused(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    overrides = settings_overrides()
    overrides["privacy"]["never_send"].append("app/routes.py")
    provider = ScriptedProvider(script=[asks_who_calls_it, lambda _: verdict(True)])
    done = scan_with(monkeypatch, root, provider, overrides)
    assert "no further context is available" in provider.prompts[1]
    assert len({record.payload_hash for record in done.ledger()}) == 1


def test_a_configuration_value_is_never_given(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    def asks(prompt: str) -> dict[str, Any]:
        return verdict(None, ask=[("config_value", called(prompt)[0])])

    provider = ScriptedProvider(script=[asks, lambda _: verdict(True)])
    done = scan_with(monkeypatch, root, provider)
    assert "no further context is available" in provider.prompts[1]
    assert len({record.payload_hash for record in done.ledger()}) == 1


def test_a_default_scan_shows_both_functions_of_a_flow(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The shape of most injection findings: the handler reads the value, a helper runs it."""
    root = write_project(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/db.py": (
                "def find_invoices(conn, customer):\n"
                '    query = "SELECT id FROM invoices WHERE customer = \'" + customer + "\'"\n'
                "    cur = conn.cursor()\n"
                "    cur.execute(query)\n"
                "    return cur.fetchall()\n"
            ),
            "app/web.py": (
                "import sqlite3\n\n"
                "from flask import Flask, request\n\n"
                "from app.db import find_invoices\n\n"
                "app = Flask(__name__)\n\n\n"
                '@app.route("/invoices")\n'
                "def invoices():\n"
                '    conn = sqlite3.connect("x.db")\n'
                '    return {"items": find_invoices(conn, customer=request.args["customer"])}\n'
            ),
        },
    )
    provider = ScriptedProvider(script=[lambda _: verdict(True, confidence="high")])
    stages = (*STAGES[:3], "analyse-taint", *STAGES[3:])
    done = scan_with(monkeypatch, root, provider, {"llm": {"tasks": ["triage"]}}, stages=stages)
    (flow,) = [
        slice_
        for slice_ in done.store.get_list(keys.SLICES, CodeSlice)
        if slice_.strategy is SliceStrategy.TAINT_PATH
    ]
    assert set(flow.files) == {"app/db.py", "app/web.py"}
    assert done.ledger(EgressOutcome.BLOCKED) == []  # the shared name `customer` stays protected
    assert all("customer" not in text for text in done.texts())
    assert any("request.args[" in text and ".execute(" in text for text in done.texts())


# Ordinary parameter names that are also words CodeKavach or a provider adapter writes into a
# request: the payload header, the stub summaries, the delimiter lines and the JSON envelope.
SHARED_WORDS = (
    *("value", "payload", "context", "budget", "returns", "raises", "effects", "parameter"),
    *("facts", "fact", "canary", "summaries", "schema", "review", "verdict", "callee"),
)


def test_a_parameter_named_like_a_word_of_the_request_costs_no_review(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Each of these names was an original found again in CodeKavach's own words.

    ``payload`` failed the candidate that used it; a stub ending in "returns value" failed every
    caller of ``f(value)``; ``schema`` blocked every other request of the scan at the guard.
    """
    names, total = ", ".join(SHARED_WORDS), " + ".join(SHARED_WORDS)
    query = '"SELECT id FROM reports WHERE k = "'
    source = f"def find_rows(cursor, {names}):\n    cursor.execute({query} + {total})\n"
    root = write_project(
        tmp_path,
        {
            **PROJECT,
            "app/validators.py": "def clean_account(value):\n    return value\n",
            "app/reports.py": source,
        },
    )
    provider = ScriptedProvider(script=[lambda _: verdict(True, confidence="high")])
    done = scan_with(monkeypatch, root, provider)
    assert len(provider.prompts) == 2 and len(done.ledger(SENT)) == 2
    assert done.ledger(EgressOutcome.BLOCKED) == []
    assert any("returns_value; argument_0_flows_to_return" in text for text in done.texts())
    for text in done.texts():
        assert not set(SHARED_WORDS) & set(re.findall(r"[\w$]+", text))


def test_a_wider_payload_does_not_depend_on_what_other_findings_asked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Which review asks first depends on the network; the names of a round must not (I5)."""
    finder = (
        "from app.NAME_check import check_NAME\n\n\n"
        "def find_NAME(cursor, wanted):\n    checked = check_NAME(wanted)\n"
        '    cursor.execute("SELECT id FROM NAME WHERE id = " + checked)\n'
    )
    checker = (
        'def check_NAME(typed):\n    NAME_key = "KEY"\n    if not typed.isdigit():\n'
        "        raise ValueError(NAME_key)\n    NAME_number = int(typed)\n"
        "    return str(NAME_number)\n"
    )
    files: dict[str, str] = {}
    for name, key in (("orders", CANARY_KEY), ("refunds", "AKIAI44QH8DHBEXAMPLE")):
        files[f"app/{name}.py"] = finder.replace("NAME", name)
        files[f"app/{name}_check.py"] = checker.replace("NAME", name).replace("KEY", key)
    seen: list[set[str]] = []
    for number, first_asks in enumerate((True, False)):
        provider = ScriptedProvider(
            script=[
                asks_for_the_validator if first_asks else lambda _: verdict(True),
                *([lambda _: verdict(True)] if first_asks else []),
                asks_for_the_validator,
                lambda _: verdict(True),
            ]
        )
        root = write_project(tmp_path / str(number), files)
        done = scan_with(monkeypatch, root, provider)
        assert len(provider.prompts) == (4 if first_asks else 3)
        seen.append({text for text in done.texts() if MARK in text})
        assert all("<SECRET:aws_access_key:" in text for text in seen[-1])
    assert (len(seen[0]), len(seen[1])) == (2, 1) and seen[1] < seen[0]


def test_a_follow_up_is_not_lost_to_a_word_of_the_models_own_reasoning(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The model writes "customer" in English; the scanned code has a parameter of that name.

    The guard blocks the request, as it must. The follow-up is then asked with the verdict alone,
    and the name still leaves in no request.
    """
    source = (
        "def get_balance(cursor, customer):\n"
        '    cursor.execute("SELECT balance FROM t WHERE id = " + customer)\n'
        "    return cursor.fetchone()\n"
    )
    root = write_project(tmp_path, {"app/__init__.py": "", "app/views.py": source})
    overrides = settings_overrides()
    overrides["llm"] = {"review_mode": "separate", "tasks": ["triage", "remediate"]}
    said = "A customer number of the request reaches the query."
    fix = {
        "analysis": "The query is built by concatenation.",
        "guidance": "Bind the value as a parameter.",
        "secure_example": "",
        "secure_example_language": "",
        "defence_in_depth": [],
    }
    provider = ScriptedProvider(
        script=[lambda _: verdict(True, confidence="high", reasoning=said), lambda _: fix]
    )
    done = scan_with(monkeypatch, root, provider, overrides)
    assert [(r.task, r.outcome) for r in done.ledger()] == [
        ("triage", EgressOutcome.SENT),
        ("triage", EgressOutcome.COMPLETED),
        ("remediate", EgressOutcome.BLOCKED),
        ("remediate", EgressOutcome.SENT),
        ("remediate", EgressOutcome.COMPLETED),
    ]
    assert len(provider.prompts) == 2 and "customer" not in "".join(provider.prompts)
    assert "Bind the value as a parameter." in done.verdict().remediation


@pytest.mark.parametrize("name", ["file_1", "param_1", "var_1", "Fn_1"])
def test_a_name_that_looks_like_a_stand_in_costs_no_review(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str
) -> None:
    """Decompiled and generated code has such names; the numbers they use are left out."""
    source = (
        "def get_balance(cursor, NAME):\n"
        '    cursor.execute("SELECT balance FROM t WHERE id = " + NAME)\n'
        "    return cursor.fetchone()\n"
    ).replace("NAME", name)
    root = write_project(tmp_path, {"app/__init__.py": "", "app/views.py": source})
    provider = ScriptedProvider(script=[lambda _: verdict(True, confidence="high")])
    done = scan_with(monkeypatch, root, provider)
    assert [r.outcome for r in done.ledger()] == [EgressOutcome.SENT, EgressOutcome.COMPLETED]
    assert not re.search(rf"\b{name}\b", code_of(provider.prompts[0]))
    assert done.verdict().is_vulnerable is True
