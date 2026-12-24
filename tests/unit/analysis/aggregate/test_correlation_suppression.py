"""Correlation, suppressions, baselines and deltas of the aggregate stage (issue 240)."""

from datetime import date, timedelta
from pathlib import Path

import pytest

from codekavach.analysis.aggregate.baseline import load_baseline, write_baseline
from codekavach.analysis.aggregate.correlate import correlate
from codekavach.analysis.aggregate.delta import compute_delta
from codekavach.analysis.aggregate.suppress import (
    DEFAULT_RELATIVE,
    FileRule,
    decide,
    describe_file_rules,
    inline_markers,
    load_rules,
    parse_rules,
    today_here,
)
from codekavach.config.models.aggregate import AggregateSettings
from codekavach.core.models import Candidate, ChangeState, Confidence, Location, Severity
from codekavach.core.models.enums import CandidateKind


def cand(  # noqa: PLR0917
    engine: str, rule: str, line: int, cwe: int = 89, fp: str = "a", path: str = "a.py"
) -> Candidate:
    return Candidate.create(
        rule_id=rule,
        engine=engine,
        cwe=(cwe,),
        locations=(Location(path=path, start_line=line, end_line=line),),
        engine_severity=Severity.HIGH,
        engine_confidence=Confidence.MEDIUM,
        fingerprint="ckfp1:" + fp * 32,
    )


def test_two_engines_on_one_weakness_become_one_with_higher_confidence() -> None:
    merged = correlate([cand("opengrep", "r1", 11, fp="b"), cand("codekavach-rules", "r2", 10)])
    assert len(merged) == 1
    kept = merged[0]
    assert kept.engine == "codekavach-rules"
    assert kept.engine_confidence is Confidence.HIGH
    assert "opengrep:r1" in dict(kept.properties)["aggregate.also_reported_by"]


def test_different_cwe_or_distant_lines_stay_separate() -> None:
    items = [cand("e1", "r", 10), cand("e2", "r", 10, cwe=79, fp="b"), cand("e3", "r", 40, fp="c")]
    assert len(correlate(items)) == 3


def test_secrets_are_not_folded_into_code_findings() -> None:
    secret = cand("codekavach-secrets", "secret.x", 10, cwe=798, fp="d").evolve(
        kind=CandidateKind.SECRET
    )
    assert len(correlate([secret, cand("codekavach-rules", "r", 10, cwe=798, fp="e")])) == 2


def test_inline_suppression_needs_a_justification(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "x = 1\n"
        "# codekavach:ignore[r1] -- value is a constant from our own table\n"
        "y = query(x)\n"
        "z = query(x)  # codekavach:ignore[r1]\n"
    )
    justified = cand("e", "r1", 3, fp="a")
    bare = cand("e", "r1", 4, fp="b")
    decided, unjustified = decide([justified, bare], tmp_path, [])
    assert set(decided) == {str(justified.id)}
    decision = decided[str(justified.id)]
    assert (decision.state, decision.source, decision.line) == ("suppressed", "inline", 2)
    assert decision.justification == "value is a constant from our own table"
    assert unjustified == [("a.py", 4)]


def test_inline_suppression_for_another_rule_does_not_apply(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("y = q(x)  # codekavach:ignore[other] -- reason here\n")
    assert decide([cand("e", "r1", 1)], tmp_path, [])[0] == {}


@pytest.mark.parametrize(
    ("line", "rule", "why"),
    [
        ("y = q(x)  # codekavach:ignore[r1] -- fine", "r1", "fine"),
        ("y = q(x); // codekavach:ignore[r1] - fine", "r1", "fine"),
        ("y = q(x); /* codekavach:ignore[r1] -- fine */", "r1", "fine"),
        ("y = q(x)  # codekavach:ignore[r1] until 2999-01-31 -- fine", "r1", "fine"),
        ("y = q(x)  # codekavach:ignore -- fine", "*", "fine"),
        ("<!-- codekavach:ignore[r1] -- fine -->", "r1", "fine"),
        # The end of a comment is no reason.
        ("<!-- codekavach:ignore[r1] -->", None, None),
        ("y = q(x); /* codekavach:ignore[r1] -- */", None, None),
        ("y = q(x); /* codekavach:ignore[r1] */", None, None),
        ("y = q(x)  # codekavach:ignore[r1] until 2020-01-31 -- fine", None, None),
        ("y = q(x)  # codekavach:ignore[r1] until 2999-99-99 -- fine", None, None),
    ],
)
def test_the_forms_of_an_inline_marker(
    tmp_path: Path, line: str, rule: str | None, why: str | None
) -> None:
    (tmp_path / "a.py").write_text(line + "\n", encoding="utf-8")
    decided = decide([cand("e", "r1", 1)], tmp_path, [])[0]
    assert [(d.rule, d.justification) for d in decided.values()] == (
        [] if rule is None else [(rule, why)]
    )
    listed = inline_markers(line, "a.py")
    assert [row["state"] == "active" for row in listed] == [rule is not None]


def test_file_rules_match_rule_cwe_and_glob(tmp_path: Path) -> None:
    rules = [FileRule("CWE-89", "deploy/**", "accepted by the risk board")]
    inside = cand("e", "r", 1, path="deploy/x.py")
    outside = cand("e", "r", 1, fp="b", path="src/x.py")
    decided, _ = decide([inside, outside], tmp_path, rules)
    assert set(decided) == {str(inside.id)}
    assert decided[str(inside.id)].source == "file"


def test_an_entry_in_effect_wins_over_one_that_is_not(tmp_path: Path) -> None:
    new = FileRule("*", "**", "added by the change")
    old = FileRule("r", "**", "agreed", approved_by="Security", line=4)
    candidate = cand("e", "r", 1)
    decided, _ = decide(
        [candidate], tmp_path, [new, old], rule_withheld=lambda r: None if r is old else "new"
    )
    decision = decided[str(candidate.id)]
    assert (decision.state, decision.approved_by, decision.line) == ("suppressed", "Security", 4)
    decided, _ = decide([candidate], tmp_path, [new], rule_withheld=lambda _r: "new here")
    decision = decided[str(candidate.id)]
    assert (decision.state, decision.in_effect, decision.reason) == ("proposed", False, "new here")


SOON = today_here() + timedelta(days=30)


@pytest.mark.parametrize(
    ("limits", "rule", "state"),
    [
        ({}, FileRule("*", "**", "why"), "suppressed"),
        ({"forbid_wildcard_suppression": True}, FileRule("*", "**", "why"), "refused"),
        ({"forbid_wildcard_suppression": True}, FileRule("r*", "**", "why"), "refused"),
        ({"forbid_wildcard_suppression": True}, FileRule("r", "**", "why"), "suppressed"),
        ({"max_suppression_days": 30}, FileRule("r", "**", "why", SOON), "suppressed"),
        ({"max_suppression_days": 29}, FileRule("r", "**", "why", SOON), "refused"),
        ({"max_suppression_days": 3650}, FileRule("r", "**", "why"), "refused"),
        ({"forbid_inline_suppression": True}, FileRule("r", "**", "why"), "suppressed"),
    ],
)
def test_the_limits_of_the_organisation(
    tmp_path: Path, limits: dict[str, object], rule: FileRule, state: str
) -> None:
    settings = AggregateSettings.model_validate(limits)
    decided, _ = decide([cand("e", "r", 1)], tmp_path, [rule], settings=settings)
    assert [d.state for d in decided.values()] == [state]


@pytest.mark.parametrize(
    ("limits", "marker", "state"),
    [
        ({"forbid_inline_suppression": True}, "ignore[r]", "refused"),
        ({"forbid_wildcard_suppression": True}, "ignore", "refused"),
        ({"forbid_wildcard_suppression": True}, "ignore[r]", "suppressed"),
        ({"max_suppression_days": 5}, "ignore[r]", "refused"),
        ({"max_suppression_days": 30}, f"ignore[r] until {SOON}", "suppressed"),
    ],
)
def test_the_limits_apply_to_inline_markers(
    tmp_path: Path, limits: dict[str, object], marker: str, state: str
) -> None:
    (tmp_path / "a.py").write_text(f"x = 1  # codekavach:{marker} -- why\n", encoding="utf-8")
    settings = AggregateSettings.model_validate(limits)
    decided, _ = decide([cand("e", "r", 1)], tmp_path, [], settings=settings)
    assert [d.state for d in decided.values()] == [state]


@pytest.mark.parametrize(
    "content",
    [
        b"suppressions: [\n",
        b"suppressions: {rule: '*'}\n",
        b"- rule: '*'\n",
        b"rules: []\n",
        b"\xff\xfe\x00bad",
        b"a: &a [*a]\nsuppressions: !!python/object:os.system x\n",
        b"suppressions:\n" + b"  - {rule: a, justification: b}\n" * 40_000,
    ],
)
def test_a_file_that_cannot_be_used_suppresses_nothing_and_says_so(
    tmp_path: Path, content: bytes
) -> None:
    path = tmp_path / DEFAULT_RELATIVE.name
    path.write_bytes(content)
    loaded = load_rules(path)
    assert loaded.rules == []
    (problem,) = loaded.problems("s.yaml")
    assert problem.startswith("The suppressions file s.yaml ")
    assert problem.endswith("suppresses nothing.")


@pytest.mark.parametrize(
    ("expires", "state"),
    [
        ("2999-01-01", "active"),
        ('"2999-01-01"', "active"),
        ("2999-01-01T10:00:00", "active"),
        ("2020-01-01T10:00:00", "expired"),
        ("next year", "invalid"),
        ("31/12/2999", "invalid"),
        ("[2999-01-01]", "invalid"),
    ],
)
def test_an_expiry_that_is_no_date_does_not_mean_for_ever(expires: str, state: str) -> None:
    text = f"suppressions:\n  - {{rule: a, justification: ok, expires: {expires}}}\n"
    (entry,) = parse_rules(text).entries
    assert entry.state == state


def test_an_entry_says_where_it_stands_and_moving_it_alters_nothing() -> None:
    body = "  - rule: a\n    justification: ok\n    approved_by: Board\n"
    first = parse_rules("suppressions:\n" + body).rules[0]
    moved = parse_rules("# a comment\nsuppressions:\n\n" + body).rules[0]
    assert (first.line, moved.line) == (2, 4)
    assert first.key == moved.key
    for old, new in (("rule: a", "rule: b"), (": ok", ": other"), ("Board", "Me")):
        assert parse_rules("suppressions:\n" + body.replace(old, new)).rules[0].key != first.key


def test_nothing_in_the_file_is_no_problem(tmp_path: Path) -> None:
    for text in (None, "", "# later\n", "suppressions: []\n"):
        assert parse_rules(text).problems("s.yaml") == []
    assert load_rules(tmp_path / "absent.yaml").problems("s.yaml") == []


def test_folding_keeps_the_strongest_state_of_the_change() -> None:
    old = cand("codekavach-rules", "r2", 10).evolve(change=ChangeState.EXISTING)
    new = cand("opengrep", "r1", 11, fp="b").evolve(change=ChangeState.EXPOSED)
    (merged,) = correlate([old, new])
    assert merged.engine == "codekavach-rules" and merged.change is ChangeState.EXPOSED


def test_suppressions_file_drops_entries_without_justification_or_expired(tmp_path: Path) -> None:
    path = tmp_path / "s.yaml"
    path.write_text(
        "suppressions:\n"
        "  - {rule: a, path: '**', justification: ok}\n"
        "  - {rule: b, path: '**'}\n"
        "  - {rule: c, path: '**', justification: old, expires: 2020-01-01}\n"
    )
    loaded = load_rules(path, today=date(2026, 1, 1))
    assert [r.rule for r in loaded.rules] == ["a"]
    assert loaded.problems("s.yaml") == [
        "An entry of s.yaml (line 3) suppresses nothing: it has no justification.",
        "An entry of s.yaml (line 4) suppresses nothing: it expired on 2020-01-01.",
    ]
    listed = describe_file_rules(path, today=date(2026, 1, 1))
    assert [row["state"] for row in listed] == ["active", "invalid", "expired"]


def test_baseline_round_trip_and_delta(tmp_path: Path) -> None:
    items = [cand("e", "r", 1, fp="a"), cand("e", "r", 2, fp="b")]
    path = tmp_path / ".codekavach" / "baseline.json"
    assert write_baseline(path, items) == 2
    known = load_baseline(path)
    assert set(known) == {i.fingerprint for i in items}
    delta = compute_delta(known, [items[1].fingerprint, "ckfp1:" + "c" * 32])
    assert delta.as_dict() == {"new": 1, "fixed": 1, "unchanged": 1}
