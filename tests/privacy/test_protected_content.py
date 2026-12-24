"""Registered code and values are kept back wherever they turn up (E25, I4, I6).

The code under protection is registered in its own file and then met again somewhere else: copied,
renamed, reformatted, edited, called from another file or asked for by the model. The scans are
real ones; only the provider's answers are scripted.
"""

import dataclasses
import json
import re
import time
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given
from hypothesis import settings as profile
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.core.models import Candidate, Language
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel, TrustTier
from codekavach.core.models.finding import Finding
from codekavach.core.pipeline import keys, runner
from codekavach.core.pipeline.context import ProtectedStoreRef
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.ingest.discovery import discover
from codekavach.parsing import parse
from codekavach.parsing.stage import LazyAst
from codekavach.privacy.egress.models import EgressMeta
from codekavach.privacy.egress.scanners import ProtectedValueScanner
from codekavach.privacy.egress.textview import normalise
from codekavach.privacy.policy.engine import PolicyEngine
from codekavach.privacy.policy.records import PolicyDecisionRow
from codekavach.privacy.protect import fingerprint
from codekavach.privacy.protect.errors import ProtectError, RegistrationError
from codekavach.privacy.protect.match import THRESHOLD, CodeMatcher, Protection
from codekavach.privacy.protect.register import register_code, register_values, value_lines
from codekavach.privacy.protect.store import (
    CodePrint,
    ProtectAction,
    ProtectKey,
    ProtectStore,
    new_entry,
)
from codekavach.privacy.protect.values import ValueMatcher, hash_value
from codekavach.privacy.stages import _protection, _values
from tests.support import context_scan
from tests.support.cli import run_cli
from tests.support.context_scan import (
    ContextScan,
    ScriptedProvider,
    called,
    scan_with,
    verdict,
    write_project,
)
from tests.support.protected import COPY, OTHER, PRICING

pytestmark = pytest.mark.privacy
KEY = ProtectKey(bytes(range(32)))
SALT = ScanSalt(bytes(range(32)))
PASS = "synthetic passphrase for tests only"
ENV = {
    "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
    "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:CK_TEST_VAULT_PASSPHRASE",
    "CK_TEST_VAULT_PASSPHRASE": PASS,
}


def overrides(**privacy: Any) -> dict[str, Any]:
    return {"llm": {"tasks": ["triage"], "verify": "off"}, "privacy": privacy}


def protect(root: Path, *args: str) -> Any:
    """Run ``privacy protect`` on ``root`` as the scans of this module see it."""
    env = {**ENV, "CODEKAVACH_HOME": str(root.parent / "home")}
    result = run_cli(["--json", "privacy", "protect", *args, "--project", str(root)], env=env)
    assert result.exit_code == 0, result.stdout + result.stderr
    return result.json["data"]


def scan(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    provider: ScriptedProvider | None = None,
    **privacy: Any,
) -> ContextScan:
    answers = provider or ScriptedProvider(script=[lambda _prompt: verdict(True)])
    return scan_with(monkeypatch, root, answers, overrides(**privacy))


def rows(found: ContextScan) -> dict[str, PolicyDecisionRow]:
    """The policy row of each candidate, by the file it is in."""
    paths = {
        str(c.id): c.locations[0].path for c in found.store.get_list(keys.CANDIDATES, Candidate)
    }
    decided = found.store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow)
    return {paths[str(row.candidate_id)]: row for row in decided}


def failures(found: ContextScan) -> set[str]:
    return {item.error_code for item in found.outcome.result.item_failures}


# --- code ------------------------------------------------------------------------------------


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return write_project(
        tmp_path,
        {"core/pricing.py": PRICING, "shop/orders.py": COPY, "desk/tickets.py": OTHER},
    )


def test_a_renamed_and_reformatted_copy_is_never_sent(
    monkeypatch: pytest.MonkeyPatch, project: Path
) -> None:
    before = scan(monkeypatch, project)
    assert len(before.texts()) == 3  # without a registration all three functions are sent

    protect(project, "add", "core", "--label", "pricing engine")
    after = scan(monkeypatch, project)
    (text,) = after.texts()
    assert "SELECT * FROM" in text and "rebate" not in text and "SELECT z" not in text
    decided = rows(after)
    for path in ("core/pricing.py", "shop/orders.py"):
        assert decided[path].withheld and decided[path].block_code == "protected_content"
        assert decided[path].protected == ("pricing engine",)
        assert decided[path].rule_key == "protected_content:block"
    assert not decided["desk/tickets.py"].withheld and decided["desk/tickets.py"].protected == ()
    findings = {f.locations[0].path for f in after.store.get_list(keys.FINDINGS, Finding)}
    assert findings == {"core/pricing.py", "shop/orders.py", "desk/tickets.py"}  # all reported


def test_the_provider_and_the_ledger_learn_neither_the_label_nor_that_code_was_kept_back(
    monkeypatch: pytest.MonkeyPatch, project: Path
) -> None:
    protect(project, "add", "core", "--label", "zephyr-tariff")
    provider = ScriptedProvider(script=[lambda _prompt: verdict(True)])
    found = scan(monkeypatch, project, provider)
    seen = "\n".join(provider.prompts)
    assert seen and "zephyr" not in seen.lower() and "protected" not in seen.lower()
    ledger = (found.layout.root / "ledger").rglob("*")
    stored = b"".join(path.read_bytes() for path in ledger if path.is_file())
    assert stored and b"zephyr" not in stored


def test_an_entry_as_l4_sends_facts_and_no_code(
    monkeypatch: pytest.MonkeyPatch, project: Path
) -> None:
    protect(project, "add", "core", "--as", "l4")
    found = scan(monkeypatch, project)
    decided = rows(found)
    assert decided["shop/orders.py"].level is PrivacyLevel.L4
    assert not decided["shop/orders.py"].withheld
    code = [text for text in found.texts() if "def " in text]
    assert len(code) == 1  # the unrelated function only


MANIFEST = """kind: ConfigMap
apiVersion: v1
metadata: {name: jobs}
data:
  price.py: |
""" + "".join(f"    {line}\n" for line in PRICING.splitlines())
POD = """apiVersion: v1
kind: Pod
metadata: {name: api}
spec:
  containers:
    - name: api
      image: python:latest
      securityContext: {privileged: true}
"""


@pytest.mark.parametrize("level", ["L1", "L2", "L3"])
def test_a_configuration_file_stays_while_code_is_registered(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, level: str
) -> None:
    """A script inside a manifest has no syntax tree, so nobody can say that it is no copy."""
    root = write_project(
        tmp_path, {"core/pricing.py": PRICING, "deploy/api.yaml": f"{POD}---\n{MANIFEST}"}
    )
    stages = (*context_scan.STAGES, "analyse-iac")

    def sent() -> tuple[ContextScan, list[str]]:
        provider = ScriptedProvider(script=[lambda _prompt: verdict(True)])
        found = scan_with(monkeypatch, root, provider, overrides(level=level), stages=stages)
        return found, [text for text in found.texts() if "kind: Pod" in text]

    assert sent()[1]  # without a registration the manifest is reviewed
    protect(root, "add", "core", "--label", "pricing engine")
    found, manifests = sent()
    assert not manifests
    decided = rows(found)["deploy/api.yaml"]
    assert decided.withheld and decided.block_code == "protected_content"


@pytest.mark.parametrize("level", ["L1", "L2", "L3"])
def test_a_registered_value_in_a_configuration_file_does_not_leave(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, level: str
) -> None:
    root = write_project(tmp_path, {"deploy/api.yaml": POD.replace("api}", "zephyr-tariff}")})
    values = tmp_path / "values.txt"
    values.write_text("Zephyr Tariff\n", encoding="utf-8")
    protect(root, "add-values", str(values))
    provider = ScriptedProvider(script=[lambda _prompt: verdict(True)])
    stages = (*context_scan.STAGES, "analyse-iac")
    found = scan_with(monkeypatch, root, provider, overrides(level=level), stages=stages)
    assert rows(found)  # there was a finding to ask about
    assert not re.search(r"zephyr|tariff", "\n".join(provider.prompts), re.IGNORECASE)


def test_a_caller_and_a_context_round_do_not_reach_protected_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    caller = (
        "from shop.orders import f1\n\n\n"
        "def total_of(cursor, person, lines, table):\n"
        "    amount = f1(cursor, person, lines, table)\n"
        '    cursor.execute("SELECT a FROM b WHERE c = " + amount)\n'
        "    return cursor.fetchone()\n"
    )
    root = write_project(
        tmp_path,
        {"core/pricing.py": PRICING, "shop/__init__.py": "", "shop/orders.py": COPY,
         "shop/views.py": caller},
    )  # fmt: skip
    copied = re.compile(r"\bround\(|\bmax\(")
    open_budget: dict[str, Any] = {
        "slice": {"max_needs_context_rounds": 2},
        "egress": {"aggregation_budget_pct": 100.0},
    }

    asked: list[str] = []

    def ask_for_the_callee(prompt: str) -> dict[str, Any]:
        names = called(prompt)
        if not names or "round(" in prompt[prompt.rindex("codekavach_payload") :]:
            return verdict(True)
        asked.append(names[0])
        return verdict(None, ask=[("callee_body", names[0])])

    protect(root, "add", "core")
    provider = ScriptedProvider(script=[ask_for_the_callee])
    found = scan(monkeypatch, root, provider, **open_budget)
    assert found.ledger(EgressOutcome.SENT)
    shown = [prompt[prompt.rindex("codekavach_payload") :] for prompt in provider.prompts]
    assert asked and not any(copied.search(text) for text in shown)

    # The same scan without the registration does show the callee, so the request was a real one.
    protect(root, "remove", "--all", "--yes")
    provider = ScriptedProvider(script=[ask_for_the_callee])
    scan(monkeypatch, root, provider, **open_budget)
    shown = [prompt[prompt.rindex("codekavach_payload") :] for prompt in provider.prompts]
    assert any(copied.search(text) for text in shown)


def parsed(text: str, path: str = "a.py", language: Language = Language.PYTHON) -> Any:
    return parse(path, language, text)


def registered(*sources: str, action: ProtectAction = ProtectAction.BLOCK) -> ProtectStore:
    code = tuple(
        CodePrint(unit.tokens, unit.prints)
        for text in sources
        for unit in fingerprint.units_of(parsed(text), KEY.part("code"))
        if unit.prints
    )
    assert code
    return ProtectStore((new_entry("ours", action, code=code),))


def share(original: str, other: str) -> float:
    """The share the matcher finds, 0 when it is under the threshold."""
    hits = CodeMatcher(registered(original), KEY, {"b.py": parsed(other)})("b.py")
    return max((hit.share for hit in hits), default=0.0)


def test_a_copy_with_other_names_constants_comments_and_layout_is_the_same_code() -> None:
    assert share(PRICING, COPY) == 1.0


def test_an_edited_copy_is_recognised_down_to_the_threshold() -> None:
    lines = PRICING.splitlines(keepends=True)
    seen: list[float] = []
    for edits in range(6):
        edited = list(lines)
        for number in (4, 9, 13, 6, 11)[:edits]:  # one more statement is replaced each time
            indent = re.match(r" *", lines[number])[0]  # type: ignore[index]
            opens = lines[number].rstrip().endswith(":")
            new = "if check(total, [customer]):" if opens else "log[total] += {customer: basket}"
            edited[number] = f"{indent}{new}\n"
        seen.append(share(PRICING, "".join(edited)))
    assert seen[0] == 1.0 and THRESHOLD <= seen[1] < 1.0  # one edit: still a copy
    assert seen[-1] == 0.0  # five of twelve statements replaced: another function
    assert seen == sorted(seen, reverse=True)


def test_an_excerpt_and_a_copy_inside_a_longer_function_are_recognised() -> None:
    body = PRICING.splitlines(keepends=True)
    excerpt = "def part(total, basket, rates, customer):\n" + "".join(body[3:11])
    assert share(PRICING, excerpt) >= THRESHOLD
    longer = (
        "".join(body[:2]) + OTHER.split("\n", 1)[1].replace("return", "x =") + "".join(body[2:])
    )
    assert share(PRICING, longer) >= THRESHOLD


def test_unrelated_code_and_boilerplate_do_not_match() -> None:
    store = registered(PRICING)
    small = "def get_name(self):\n    return self.name\n"
    files = {"other.py": parsed(OTHER), "small.py": parsed(small)}
    match = CodeMatcher(store, KEY, files)
    assert match("other.py") == match("small.py") == ()


def test_the_bundled_projects_hold_no_false_copy() -> None:
    """Every function of one bundled project against every function of the others."""
    fixtures = Path(__file__).resolve().parents[2] / "fixtures"

    settings = Settings()
    trees = {}
    for name in ("kavachbank", "shopfront", "ledgerly"):
        files = {f.path: f for f in discover(fixtures / name, settings)}
        trees[name] = LazyAst(fixtures / name, files, settings.parsing)
    compared = read = 0
    for name, tree in trees.items():
        code = tuple(
            CodePrint(unit.tokens, unit.prints)
            for path in tree
            if (one := tree.get(path)) is not None
            for unit in fingerprint.units_of(one, KEY.part("code"))
            if unit.prints
        )
        if not code:
            continue
        store = ProtectStore((new_entry(name, ProtectAction.BLOCK, code=code),))
        for other, files_ in trees.items():
            if other == name:
                continue
            match = CodeMatcher(store, KEY, files_)
            for path in files_:
                compared += 1
                hits = match(path)
                if files_.get(path) is None:  # kept back unread, and never called a copy
                    assert all(hit.reason == "not_compared" for hit in hits), path
                    continue
                read += 1
                assert hits == (), (name, other, path)
    assert compared > 50 and read > 25


def test_a_file_without_a_syntax_tree_is_kept_back() -> None:
    broken = dataclasses.replace(parsed(OTHER), tree=None)
    match = CodeMatcher(registered(PRICING), KEY, {"b.py": broken})
    assert [(h.action, h.reason) for h in match("b.py")] == [(ProtectAction.BLOCK, "not_compared")]


def test_matching_a_large_file_takes_time_in_proportion_to_its_size() -> None:
    match_key = KEY.part("code")

    def seconds(copies: int) -> float:
        text = "\n\n".join(COPY.replace("f1", f"f{n}") for n in range(copies))
        tree = parsed(text)
        started = time.perf_counter()
        assert len(fingerprint.units_of(tree, match_key)) == copies
        return time.perf_counter() - started

    seconds(50)
    small, large = min(seconds(100) for _ in range(3)), min(seconds(800) for _ in range(3))
    assert large < 8 * small * 3  # eight times the code, with room for a busy machine


def test_code_that_the_vendored_files_have_too_is_not_registered(tmp_path: Path) -> None:
    root = write_project(
        tmp_path, {"core/a.py": PRICING, "third_party/b.py": COPY, "core/own.py": OTHER}
    )
    made = register_code(root, Path("core"), settings=Settings(), key=KEY, label="x")
    assert made.common == 1 and len(made.entry.code) == 1
    match = CodeMatcher(ProtectStore((made.entry,)), KEY, {"z.py": parsed(COPY)})
    assert match("z.py") == ()
    # The registered file itself stays protected by its path, whatever it holds now.
    (hit,) = CodeMatcher(ProtectStore((made.entry,)), KEY, {})("core/a.py")
    assert hit.reason == "registered"


def test_registering_nothing_recognisable_is_refused(tmp_path: Path) -> None:
    root = write_project(tmp_path, {"a.py": "x = 1\n", "b.toml": "x = 1\n"})
    for path in ("a.py", "b.toml", "missing.py", "../outside"):
        with pytest.raises(RegistrationError):
            register_code(root, Path(path), settings=Settings(), key=KEY, label="x")


@profile(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    level=st.sampled_from(["L1", "L2", "L3", "L4"]),
    registrations=st.lists(
        st.tuples(st.sampled_from([PRICING, OTHER]), st.sampled_from(list(ProtectAction))),
        max_size=3,
    ),
    never=st.booleans(),
)
def test_a_registration_never_makes_treatment_less_strict(
    level: str, registrations: Sequence[tuple[str, ProtectAction]], never: bool
) -> None:
    settings = Settings.model_validate(
        {"privacy": {"level": level, "min_level": "L1", "never_send": ["b.py"] if never else []}}
    )
    files = {"a.py": parsed(COPY), "b.py": parsed(OTHER)}
    plain = PolicyEngine(settings)
    store = ProtectStore()
    before = {path: plain.resolve(path, TrustTier.LOCAL) for path in files}
    for text, action in registrations:
        store = store.adding(registered(text, action=action).entries[0])
        engine = PolicyEngine(settings, protected=CodeMatcher(store, KEY, files))
        for path, last in before.items():
            now = engine.resolve(path, TrustTier.LOCAL)
            assert now.level.at_least(last.level) and now.never_send >= last.never_send
            before[path] = now


# --- values ----------------------------------------------------------------------------------


def test_a_registered_value_in_a_payload_is_blocked_by_the_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = OTHER.replace("found = []", "found = []  # see case QX-7781-0042")
    root = write_project(tmp_path, {"desk/tickets.py": source})
    values = tmp_path / "values.txt"
    values.write_text("# from the CRM\nqx 77810042\n", encoding="utf-8")
    # Comments are only sent at L1, where the redactor leaves such a number as it is.
    level: dict[str, Any] = {
        "level": "L1",
        "min_level": "L1",
        "provider_tier_levels": {"local": "L1"},
    }
    before = scan(monkeypatch, root, **level)
    assert "QX-7781-0042" in "".join(before.texts())
    protect(root, "add-values", str(values))
    after = scan(monkeypatch, root, **level)
    assert after.ledger(EgressOutcome.SENT) == []
    (blocked,) = after.ledger(EgressOutcome.BLOCKED)
    assert blocked.block_code == "protected_content"


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("ACME-0012 345", True),
        ("acme0012345", True),
        ("ref_acme_0012345_x", True),
        ("xacme0012345y", True),  # written as registered, inside a longer word
        ('{"customer": "ACME.0012.345"}', True),
        ("acme 0012346", False),
        ("the pacme 0012345", False),  # other separators, and it does not begin at a word
        ("acme 00123456", False),
    ],
)
def test_where_a_value_is_found(text: str, found: bool) -> None:
    value = hash_value("ACME 0012345", KEY.part("value"))
    assert value is not None
    count, first = ValueMatcher([value], KEY.part("value")).scan(normalise(text))
    assert (count > 0) is found
    assert (first >= 0) is found


def test_the_ends_of_two_words_do_not_add_up_to_a_value() -> None:
    value = hash_value("format", KEY.part("value"))
    assert value is not None
    matcher = ValueMatcher([value], KEY.part("value"))
    assert matcher.scan("wait for matter") == (0, -1)
    assert matcher.scan("the format is") == (1, 4)


def test_a_short_value_is_refused_by_its_line_and_nothing_is_registered(tmp_path: Path) -> None:
    lines = value_lines("# head\nlong-enough\n\nab-12\n\\#hash-value-1\n")
    assert [number for number, _ in lines] == [2, 4, 5]
    with pytest.raises(RegistrationError) as refused:
        register_values(lines, key=KEY, label="x")
    assert refused.value.lines == (4,)
    assert "ab-12" not in str(refused.value) and "long" not in str(refused.value)


# --- the store -------------------------------------------------------------------------------


def test_the_store_holds_no_text_and_is_private(project: Path) -> None:
    protect(project, "add", "core", "--label", "ours")
    values = project.parent / "values.txt"
    values.write_text("QX-7781-0042\n", encoding="utf-8")
    protect(project, "add-values", str(values), "--label", "numbers")
    path = project / ".codekavach" / "protected.json"
    assert path.stat().st_mode & 0o777 == 0o600
    text = path.read_text(encoding="utf-8").lower()
    for word in ("pricing", "quote_price", "customer", "core/", "qx", "77810042", "rebate"):
        assert word not in text
    shown = protect(project, "list")["entries"]
    assert [(row["label"], row["kind"]) for row in shown] == [
        ("ours", "code"),
        ("numbers", "values"),
    ]


def _tampered(text: str) -> list[str]:
    document = json.loads(text)
    weaker = json.loads(text)
    weaker["entries"][0]["action"] = "l4"
    fewer = {**document, "entries": []}
    return ["", "{", "[]", text[: len(text) // 2], json.dumps(weaker), json.dumps(fewer)]


@pytest.mark.parametrize("which", range(6))
def test_a_changed_store_stops_egress_and_keeps_the_findings(
    monkeypatch: pytest.MonkeyPatch, project: Path, which: int
) -> None:
    protect(project, "add", "core")
    path = project / ".codekavach" / "protected.json"
    path.write_text(_tampered(path.read_text(encoding="utf-8"))[which], encoding="utf-8")
    found = scan(monkeypatch, project)
    assert found.ledger() == [] and failures(found) == {"privacy_protected_unknown"}
    assert len(found.store.get_list(keys.FINDINGS, Finding)) == 3
    env = {**ENV, "CODEKAVACH_HOME": str(project.parent / "home")}
    shown = run_cli(["privacy", "protect", "list", "--project", str(project)], env=env)
    assert shown.exit_code == 3 and "protected_content_unreadable" in shown.stderr


def test_a_store_of_another_vault_stops_egress(
    monkeypatch: pytest.MonkeyPatch, project: Path
) -> None:
    protect(project, "add", "core")
    for file in (project / ".codekavach" / "vault").iterdir():
        file.unlink()
    found = scan(monkeypatch, project)
    assert found.ledger() == [] and failures(found) == {"privacy_protected_unknown"}


def test_a_store_that_breaks_after_the_payloads_were_made_blocks_each_request(
    tmp_path: Path,
) -> None:
    """A session opened without the scan's own record reads the store itself, and fails closed."""
    state = tmp_path / "state"
    state.mkdir()
    (state / "protected.json").write_text("{}", encoding="utf-8")
    assert _values(_protection(Settings(), state, None)) is None

    meta = EgressMeta(provider="p", model="m", level=PrivacyLevel.L3, payload_hash="0" * 64)
    with pytest.raises(RuntimeError):
        ProtectedValueScanner(None).scan(b"{}", meta)


def test_a_store_kept_elsewhere_is_used_with_its_own_secret(
    monkeypatch: pytest.MonkeyPatch, project: Path, tmp_path: Path
) -> None:
    key = ProtectKey.from_salt(SALT)
    made = register_code(project, Path("core"), settings=Settings(), key=key, label="x")
    path = tmp_path / "kept" / "protected.json"
    ProtectStore((made.entry,)).save(path, key)
    assert Protection.open(path, SALT).store.entries[0].label == "x"
    with pytest.raises(ProtectError):
        Protection.open(path, ScanSalt(bytes(32)))
    ref = ProtectedStoreRef(path, SALT)
    assert "kept" not in repr(ref)
    monkeypatch.setattr(context_scan, "run_scan", partial(runner.run_scan, protected_store=ref))
    assert len(scan(monkeypatch, project).texts()) == 1


# --- the command -----------------------------------------------------------------------------


def test_check_names_the_copies_and_remove_ends_the_protection(project: Path) -> None:
    made = protect(project, "add", "core/pricing.py", "--label", "pricing")
    assert (made["functions"], made["files"]) == (1, 1)
    found = protect(project, "check")["matches"]
    assert [(row["path"], row["reason"], row["same_pct"]) for row in found] == [
        ("core/pricing.py", "registered", 100),
        ("shop/orders.py", "copy", 100),
    ]
    assert found[1]["function"] == "f1"
    env = {**ENV, "CODEKAVACH_HOME": str(project.parent / "home")}
    why = run_cli(["privacy", "explain", "shop/orders.py", "--project", str(project)], env=env)
    assert "NEVER SENT" in why.stdout and "protected_content" in why.stdout
    protect(project, "remove", made["id"])
    assert protect(project, "list")["entries"] == [] and protect(project, "check")["matches"] == []


def test_a_project_cannot_leave_its_registrations_behind(
    monkeypatch: pytest.MonkeyPatch, project: Path
) -> None:
    """``project.state_dir`` comes from the scanned code; another one would be an empty store."""
    protect(project, "add", "core")
    (project / "codekavach.toml").write_text(
        '[project]\nstate_dir = "elsewhere"\n', encoding="utf-8"
    )
    found = scan(monkeypatch, project)
    assert found.layout.root == project / "elsewhere"
    assert found.ledger() == [] and failures(found) == {"privacy_protected_unknown"}
    env = {**ENV, "CODEKAVACH_HOME": str(project.parent / "home")}
    for command in (["list"], ["check"], ["add", "desk"]):
        shown = run_cli(["privacy", "protect", *command, "--project", str(project)], env=env)
        assert shown.exit_code == 3 and "protected_content_left_behind" in shown.stderr
