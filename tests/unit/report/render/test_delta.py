"""Retest delta: classification, identifier continuity and the not-reassessed rule (E31-04)."""

import json
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.core.models.enums import FindingStatus, Severity
from codekavach.core.models.finding import Finding
from codekavach.core.models.ids import new_finding_id
from codekavach.report.model import build_report_document
from codekavach.report.model.delta import (
    DELTA_SETS,
    DeltaCoverage,
    build_delta,
    continued_ids,
)
from codekavach.report.model.document import ReportDocument
from codekavach.report.render import renderer_registry
from codekavach.report.render.base import RenderError
from codekavach.report.render.delta import (
    DeltaRenderer,
    delta_data,
    delta_json,
    delta_markdown,
    render_delta_html,
)
from tests.support.factories import make_finding as _make_finding
from tests.support.factories import make_location, make_scan
from tests.support.perf import assert_within_budget, measure

GOLDEN = Path(__file__).parent / "golden" / "delta.json"
POLICY_A, POLICY_B = "a" * 64, "b" * 64


def finding(path: str, cwe: int, n: int, **overrides: object) -> Finding:
    """A finding at ``path`` with a fingerprint that depends only on ``n``."""
    overrides.setdefault("id", new_finding_id())
    overrides.setdefault("title", f"CWE-{cwe} in {path}")
    return _make_finding(
        cwe=(cwe,),
        locations=(make_location(path=path, start_line=10, end_line=10),),
        fingerprint=f"ckfp1:{n:032x}",
        **overrides,
    )


def doc(*findings: Finding, config_hash: str = POLICY_A, **settings: object) -> ReportDocument:
    return build_report_document(
        make_scan(config_hash=config_hash),
        list(findings),
        Settings.model_validate(settings) if settings else Settings(),
        project_name="KavachBank",
    )


def analysed(*paths: str, **extra: object) -> DeltaCoverage:
    return DeltaCoverage(analysed_paths=paths, **extra)  # type: ignore[arg-type]


ACCOUNTS, CONFIG, ADMIN = (
    "services/api/accounts.py",
    "services/api/config.py",
    "services/api/admin.py",
)


def worked_example() -> tuple[ReportDocument, ReportDocument, DeltaCoverage]:
    injection = finding(ACCOUNTS, 89, 1)
    secret = finding(CONFIG, 798, 2, severity=Severity.MEDIUM)
    access = finding(ADMIN, 862, 3)
    previous = doc(injection, secret, access, config_hash=POLICY_A)
    current = doc(secret.evolve(severity=Severity.HIGH), config_hash=POLICY_B)
    coverage = analysed(ACCOUNTS, CONFIG, excluded_patterns=(ADMIN,))
    return previous, current, coverage


def test_worked_delta_reproduces_exactly() -> None:
    previous, current, coverage = worked_example()
    ids_before = {v.fingerprint: v.report_id for v in previous.views}
    assert sorted(ids_before.values()) == ["CK-2026-001", "CK-2026-002", "CK-2026-003"]
    delta = build_delta(previous, current, coverage=coverage)
    assert [e.fingerprint for e in delta.fixed] == [f"ckfp1:{1:032x}"]
    assert [e.fingerprint for e in delta.unchanged] == [f"ckfp1:{2:032x}"]
    assert delta.new == () and delta.regressed == ()
    (gone,) = delta.not_reassessed
    assert gone.fingerprint == f"ckfp1:{3:032x}" and gone.reason == "path_excluded"
    (raised,) = delta.severity_changed
    assert (raised.previous_severity, raised.severity) == ("medium", "high")
    assert raised.reason == "rating_policy_changed"
    assert "policy" in raised.reason_label
    # the secret keeps its identifier; a genuinely new finding takes CK-2026-004
    secret_id = ids_before[f"ckfp1:{2:032x}"]
    assert delta.unchanged[0].report_id == secret_id
    fresh = doc(finding(CONFIG, 798, 2), finding("services/api/new.py", 79, 9))
    ids = continued_ids(previous, fresh)
    assert ids[f"ckfp1:{2:032x}"] == secret_id
    assert ids[f"ckfp1:{9:032x}"] == "CK-2026-004"


def test_moved_finding_is_unchanged_not_fixed_and_new() -> None:
    before = finding(ACCOUNTS, 89, 1)
    moved = before.evolve(locations=(make_location(path=ACCOUNTS, start_line=40, end_line=40),))
    delta = build_delta(doc(before), doc(moved), coverage=analysed(ACCOUNTS))
    assert len(delta.unchanged) == 1 and delta.new == () and delta.fixed == ()


def in_directory(directory: str, *findings: Finding) -> ReportDocument:
    document = doc(*findings)
    scan = document.scan.model_copy(update={"subdirectory": directory})
    return document.model_copy(update={"scan": scan})


def test_a_scan_of_a_directory_is_compared_by_the_path_from_the_project_root() -> None:
    """An older version scanned ``services/api``; the current one scans the whole project."""
    before = in_directory(
        "services/api", finding("accounts.py", 89, 1), finding("config.py", 798, 2)
    )
    now = finding(
        ACCOUNTS, 89, 7, fingerprint_path=ACCOUNTS, earlier_fingerprints=(f"ckfp1:{1:032x}",)
    )
    elsewhere = finding(
        "services/web/accounts.py", 89, 8, fingerprint_path="services/web/accounts.py",
        earlier_fingerprints=(f"ckfp1:{1:032x}",),
    )  # fmt: skip
    delta = build_delta(before, doc(now, elsewhere), coverage=analysed(ACCOUNTS, CONFIG))
    assert [e.fingerprint for e in delta.unchanged] == [now.fingerprint]
    assert delta.unchanged[0].report_id == delta.unchanged[0].previous_report_id
    assert [e.fingerprint for e in delta.new] == [elsewhere.fingerprint]
    assert [e.path for e in delta.fixed] == ["config.py"]


def test_a_finding_outside_the_scanned_directory_is_not_reassessed() -> None:
    before = doc(finding(ACCOUNTS, 89, 1), finding("web/accounts.py", 89, 2))
    delta = build_delta(before, in_directory("services/api"), coverage=analysed("accounts.py"))
    assert [e.path for e in delta.fixed] == [ACCOUNTS]
    assert [(e.path, e.reason) for e in delta.not_reassessed] == [
        ("web/accounts.py", "file_not_analysed")
    ]


def test_new_finding_is_new() -> None:
    delta = build_delta(doc(), doc(finding(ACCOUNTS, 89, 1)), coverage=analysed(ACCOUNTS))
    assert delta.counts["new"] == 1


def test_finding_fixed_before_and_present_again_is_regressed() -> None:
    was_fixed = finding(ACCOUNTS, 89, 1, status=FindingStatus.FIXED)
    again = was_fixed.evolve(status=FindingStatus.OPEN)
    delta = build_delta(doc(was_fixed), doc(again), coverage=analysed(ACCOUNTS))
    assert len(delta.regressed) == 1 and delta.unchanged == ()
    assert delta.status_changed[0].previous_status == "fixed"


def test_status_change_is_recorded_beside_unchanged() -> None:
    first = finding(ACCOUNTS, 89, 1)
    triaged = first.evolve(status=FindingStatus.ACCEPTED_RISK)
    delta = build_delta(doc(first), doc(triaged), coverage=analysed(ACCOUNTS))
    assert len(delta.unchanged) == 1 and len(delta.status_changed) == 1
    assert delta.severity_changed == ()


def test_severity_change_without_policy_change_names_the_inputs() -> None:
    first = finding(ACCOUNTS, 89, 1, severity=Severity.LOW)
    delta = build_delta(
        doc(first), doc(first.evolve(severity=Severity.HIGH)), coverage=analysed(ACCOUNTS)
    )
    assert delta.severity_changed[0].reason == "rating_inputs_changed"


def test_gone_from_an_analysed_file_is_fixed() -> None:
    delta = build_delta(doc(finding(ACCOUNTS, 89, 1)), doc(), coverage=analysed(ACCOUNTS))
    assert delta.counts["fixed"] == 1 and delta.not_reassessed == ()


@pytest.mark.parametrize(
    ("coverage", "reason"),
    [
        (analysed(excluded_patterns=("services/**",)), "path_excluded"),
        (analysed(skipped=((ACCOUNTS, "parse_error"),)), "parse_error"),
        (analysed(skipped=((ACCOUNTS, "size_cap"),)), "skipped"),
        (analysed(CONFIG), "file_not_analysed"),
        (analysed(ACCOUNTS, languages=("java",)), "language_not_analysed"),
        (DeltaCoverage(), "coverage_unknown"),
    ],
)
def test_gone_from_a_file_not_reassessed_is_never_fixed(
    coverage: DeltaCoverage, reason: str
) -> None:
    delta = build_delta(doc(finding(ACCOUNTS, 89, 1)), doc(), coverage=coverage)
    assert delta.fixed == ()
    assert [e.reason for e in delta.not_reassessed] == [reason]


def test_default_coverage_comes_from_the_current_document() -> None:
    # a document built without a ledger records no reviewed files, so nothing is shown fixed
    delta = build_delta(doc(finding(ACCOUNTS, 89, 1)), doc())
    assert delta.coverage_known is False
    assert delta.not_reassessed[0].reason == "coverage_unknown"


fingerprints = st.integers(min_value=1, max_value=12)
PATHS = (ACCOUNTS, CONFIG, ADMIN, "web/app.py")


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    before=st.dictionaries(
        fingerprints, st.tuples(st.sampled_from(PATHS), st.booleans()), max_size=6
    ),
    after=st.dictionaries(fingerprints, st.sampled_from(PATHS), max_size=6),
    seen=st.sets(st.sampled_from(PATHS)),
    known=st.booleans(),
)
def test_delta_partitions_the_union_and_never_fixes_an_unanalysed_file(
    before: dict[int, tuple[str, bool]], after: dict[int, str], seen: set[str], known: bool
) -> None:
    previous = doc(
        *(
            finding(path, 89, n, status=FindingStatus.FIXED if was_fixed else FindingStatus.OPEN)
            for n, (path, was_fixed) in sorted(before.items())
        )
    )
    current = doc(*(finding(path, 89, n) for n, path in sorted(after.items())))
    coverage = analysed(*sorted(seen)) if known else DeltaCoverage()
    delta = build_delta(previous, current, coverage=coverage)
    placed = [e.fingerprint for name in DELTA_SETS for e in getattr(delta, name)]
    union = {f"ckfp1:{n:032x}" for n in (*before, *after)}
    assert len(placed) == len(set(placed)) and set(placed) == union
    for entry in delta.fixed:
        assert known and entry.path in seen


def test_delta_budget_over_two_500_finding_documents() -> None:
    previous = doc(*(finding(f"src/m{n % 40}.py", 89, n) for n in range(1, 501)))
    current = doc(*(finding(f"src/m{n % 40}.py", 89, n) for n in range(250, 750)))
    coverage = analysed(*(f"src/m{n}.py" for n in range(40)))
    assert_within_budget(measure(lambda: build_delta(previous, current, coverage=coverage)), 1.0)


def _golden_pair() -> tuple[ReportDocument, ReportDocument, DeltaCoverage]:
    previous = doc(
        finding(ACCOUNTS, 89, 1),
        finding(CONFIG, 798, 2, severity=Severity.MEDIUM),
        finding(ADMIN, 862, 3),
        finding("web/app.py", 79, 4, status=FindingStatus.FIXED),
        finding("web/views.py", 352, 5),
        config_hash=POLICY_A,
    )
    current = doc(
        finding(CONFIG, 798, 2, severity=Severity.HIGH),
        finding("web/app.py", 79, 4),
        finding("web/views.py", 352, 5, status=FindingStatus.FALSE_POSITIVE),
        finding("web/forms.py", 601, 6),
        config_hash=POLICY_B,
    )
    coverage = analysed(
        ACCOUNTS, CONFIG, "web/app.py", "web/views.py", "web/forms.py", excluded_patterns=(ADMIN,)
    )
    return previous, current, coverage


def _stable(data: object) -> object:
    """``data`` as it reads back from JSON (tuples become lists)."""
    return json.loads(json.dumps(data))


def test_delta_json_matches_the_golden_file() -> None:
    previous, current, coverage = _golden_pair()
    data = delta_data(build_delta(previous, current, coverage=coverage))
    assert all(data["counts"][name] >= 1 for name in data["counts"])
    if not GOLDEN.exists():  # pragma: no cover - regenerate by deleting the file
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        pytest.fail(f"wrote {GOLDEN.name}; check it and rerun")
    assert _stable(data) == json.loads(GOLDEN.read_text(encoding="utf-8"))


def test_two_runs_give_identical_delta_content(tmp_path: Path) -> None:
    previous, current, coverage = _golden_pair()
    first = build_delta(previous, current, coverage=coverage)
    second = build_delta(previous, current, coverage=coverage)
    assert delta_json(first) == delta_json(second)
    assert delta_markdown(first, current) == delta_markdown(second, current)
    a = render_delta_html(first, current, tmp_path / "a.html").read_bytes()
    assert a == render_delta_html(second, current, tmp_path / "b.html").read_bytes()


def test_html_and_markdown_name_every_set_and_reason(tmp_path: Path) -> None:
    previous, current, coverage = _golden_pair()
    delta = build_delta(previous, current, coverage=coverage)
    page = render_delta_html(delta, current, tmp_path / "d.html").read_text(encoding="utf-8")
    text = delta_markdown(delta, current)
    for words in ("Not reassessed", "Regressed", "Severity changed", "Status changed"):
        assert words in page and words in text
    assert "excluded by configuration" in page and "<script" not in page


def test_markdown_escapes_hostile_titles() -> None:
    hostile = finding(ACCOUNTS, 89, 1, title="[click](https://evil.example) | x")
    delta = build_delta(doc(), doc(hostile), coverage=analysed(ACCOUNTS))
    text = delta_markdown(delta, doc(hostile))
    assert "\\[click\\](https://evil.example) \\| x" in text


def test_renderer_is_registered_and_needs_a_baseline(tmp_path: Path) -> None:
    registry = renderer_registry()
    assert isinstance(registry.get("delta"), DeltaRenderer)
    with pytest.raises(RenderError) as caught:
        DeltaRenderer().render(doc(), tmp_path / "x.delta.html")
    assert caught.value.reason_code == "missing_baseline"
    previous, current, coverage = worked_example()
    out = DeltaRenderer().render(
        current, tmp_path / "x.delta.html", context={"previous": previous, "coverage": coverage}
    )
    assert "Retest delta report" in out.read_text(encoding="utf-8")
