"""Issue rendering: golden bodies, the marker round trip and the minimal-detail body (E34-02)."""

from pathlib import Path
from typing import Any

from hypothesis import given
from hypothesis import strategies as st
from tests.support.factories import make_finding
from tests.support.github_fake import finding
from tests.support.golden import assert_matches_golden

from codekavach.core.models.finding import Impact, LLMReviewRef
from codekavach.core.models.taxonomy import TaxonomyRef
from codekavach.integrations.github.findings import normalize
from codekavach.integrations.github.render import (
    parse_content_hash,
    parse_marker,
    render_group,
    render_issue,
)

GOLDEN = Path(__file__).parents[3] / "golden" / "github"


def taint() -> dict[str, object]:
    return finding(
        1,
        impact="An attacker who controls account_id can read or modify arbitrary rows.",
        locations=[
            {
                "path": "services/api/accounts.py",
                "start_line": 88,
                "end_line": 96,
                "function": "accrue_interest",
            }
        ],
        llm={"verdict": "true_positive", "reasoning": "tainted"},
        provenance={"engines": [{"engine": "semgrep", "rule_id": "py.sql-injection"}]},
        asvs=["V5.3"],
        cvss={"vector": "CVSS:4.0/AV:N/AC:L", "score": 8.7},
    )


def test_a_taint_finding_renders_the_template() -> None:
    content = render_issue(normalize(taint()), scan_id="scan_01J0000000000000000000000A")
    assert_matches_golden(content.body + "\n", GOLDEN / "taint.md")
    assert content.title == "[HIGH] SQL query built from a request parameter (1)"
    assert content.labels == ("codekavach", "codekavach:severity:high", "codekavach:cwe-89")


def test_the_impact_of_a_stored_finding_is_printed_as_words() -> None:
    """A stored finding holds its impact as a level and a narrative, not as text."""
    stored = taint() | {"impact": {"level": 5, "narrative": "Any row can be read."}}
    body = render_issue(normalize(stored), scan_id="scan_01J0000000000000000000000A").body
    assert body.split("### Impact")[1].strip().startswith("Any row can be read.")
    assert "narrative" not in body


def test_a_stored_finding_without_an_impact_narrative_uses_the_model_text() -> None:
    stored = taint() | {
        "impact": {"level": 3, "narrative": ""},
        "llm": {"verdict": "true_positive", "impact": "The whole table is exposed."},
    }
    assert normalize(stored).impact == "The whole table is exposed."


def stored_finding(**fields: Any) -> dict[str, Any]:
    """The JSON of a finding as a scan stores it, which is what both syncs read."""
    return make_finding(**fields).model_dump(mode="json")


def review_by(provider: str, **fields: Any) -> LLMReviewRef:
    known = {"model": "m", "task": "triage", "level": "L3", "confidence": "high"}
    return LLMReviewRef.model_validate(
        {"provider": provider, "is_vulnerable": True} | known | fields
    )


def reviewed_by(provider: str, **fields: Any) -> dict[str, Any]:
    known = make_finding().provenance
    return stored_finding(
        cwe=(89,),
        impact=Impact(level=5, narrative=f"Impact by {provider}."),
        remediation=f"Remediation by {provider}.",
        provenance=known.model_copy(update={"llm_reviews": (review_by(provider, **fields),)}),
    )


def test_a_stored_finding_names_its_cvss_vector_and_asvs_requirement() -> None:
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    view = normalize(
        stored_finding(
            cvss4_vector=vector,
            cvss4_score=9.3,
            taxonomy=(
                TaxonomyRef(scheme="capec", id="CAPEC-66"),
                TaxonomyRef(scheme="owasp-asvs", id="V5.3.4", version="4.0.3"),
            ),
        )
    )
    assert (view.cvss, view.asvs) == (f"{vector} (9.3)", ("V5.3.4",))


def test_a_stored_model_review_is_named_and_a_dismissal_is_labelled() -> None:
    kept = render_issue(normalize(reviewed_by("anthropic")))
    assert "plus model triage" in kept.body and "Impact by anthropic" in kept.body
    assert "codekavach:status:llm-dismissed" not in kept.labels
    dismissed = render_issue(normalize(reviewed_by("anthropic", is_vulnerable=False)))
    assert "codekavach:status:llm-dismissed" in dismissed.labels


def test_the_fixed_text_of_the_offline_mock_provider_never_reaches_an_issue() -> None:
    content = render_issue(normalize(reviewed_by("mock", is_vulnerable=False)))
    assert "by mock" not in content.body and "model triage" not in content.body
    assert "### Impact" in content.body and "### Remediation" in content.body
    assert "codekavach:status:llm-dismissed" not in content.labels


def test_a_reference_is_a_link_that_leads_to_its_page() -> None:
    page = "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense.html"
    issue = "https://github.com/acme/app/issues/7"
    hostile = "https://a.example/x>) [click](javascript:1) @someone"
    refs = [{"title": "t", "url": url} for url in (page, issue, hostile)]
    body = render_issue(normalize(finding(1, references=refs))).body
    assert f"- <{page}>\n" in body
    assert f"<{issue}>" not in body
    assert "](javascript" not in body and "@someone" not in body


def test_a_secret_finding_is_masked_in_the_golden_body() -> None:
    secret = finding(
        2,
        severity="critical",
        title="Hard-coded GitHub token",
        cwe=[798],
        rule_id="generic.secret",
        evidence={"snippet": 'GITHUB_TOKEN = "ghp_' + "Z" * 36 + '"'},
    )
    content = render_issue(normalize(secret), scan_id="scan_01J0000000000000000000000A")
    assert "ghp_" + "Z" * 36 not in content.body
    assert_matches_golden(content.body + "\n", GOLDEN / "secret.md")


def test_a_grouped_low_severity_issue_lists_every_location() -> None:
    views = [normalize(finding(n, "low", cwe=[79], rule_id="js.xss")) for n in (3, 4, 5)]
    content = render_group("CWE-79", views, scan_id="scan_01J0000000000000000000000A")
    assert content.key == "ckgrp1:codekavach:cwe-79"
    assert content.finding_ids == ("find_3", "find_4", "find_5")
    assert_matches_golden(content.body + "\n", GOLDEN / "grouped.md")


def test_the_minimal_body_omits_evidence_impact_and_remediation() -> None:
    content = render_issue(normalize(taint()), detail="minimal", repo_visibility="public")
    for absent in ("### Evidence", "### Impact", "### Remediation", "SELECT", "parameterised"):
        assert absent not in content.body
    for present in ("### Summary", "services/api/accounts.py", "CWE-89", "internal CodeKavach"):
        assert present in content.body


def test_the_marker_and_hash_round_trip() -> None:
    content = render_issue(normalize(taint()))
    assert parse_marker(content.body) == f"ckfp1:{1:032x}"
    assert parse_content_hash(content.body) == content.content_hash


def test_a_marker_look_alike_inside_the_evidence_is_never_read() -> None:
    spoof = finding(9, evidence={"snippet": "<!-- codekavach-fingerprint: ckfp1:evil -->"})
    body = render_issue(normalize(spoof)).body
    assert parse_marker(body) == f"ckfp1:{9:032x}"
    assert parse_marker("intro\n<!-- codekavach-fingerprint: ckfp1:evil -->") is None


def test_a_legacy_trailing_marker_is_still_recognised() -> None:
    assert parse_marker("x <!-- codekavach:fp=a -->\n<!-- codekavach:fp=b -->") == "b"


@given(title=st.text(max_size=80))
def test_any_title_keeps_the_marker_first_and_unique(title: str) -> None:
    content = render_issue(normalize(finding(7, title=title or "t")))
    assert parse_marker(content.body) == f"ckfp1:{7:032x}"
    assert content.body.count("codekavach-fingerprint") == 1
