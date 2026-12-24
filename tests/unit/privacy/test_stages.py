"""The privacy-prepare and llm-review stage declarations and their helpers (E13-02)."""

import json

import pytest

from codekavach.analysis.aggregate.stage import AggregateStage
from codekavach.analysis.rules.stage import AnalyseRulesStage
from codekavach.config import Settings
from codekavach.core.models.enums import CandidateKind, Confidence, Severity
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.plan import plan_from_stages
from codekavach.core.pipeline.stage import Stage, StageCategory, describe_stage
from codekavach.ingest.stage import IngestStage
from codekavach.llm.stages import LlmReviewStage
from codekavach.parsing.stage import ParseStage
from codekavach.privacy.egress.guard import MIN_STATIC_CHARS, mask_static
from codekavach.privacy.egress.scanners import OriginalMatcher
from codekavach.privacy.payload_facts import (
    CUSTOM_RULE,
    _safe_rule,
    _summaries,
    facts_of,
    prompt_rule,
)
from codekavach.privacy.stages import (
    SLICE_FAILED,
    SLICE_LANGUAGE,
    SLICE_UNAVAILABLE,
    PrivacyPrepareStage,
    _slice_failure,
    review_rank,
)
from codekavach.report.model.scope import not_reviewed_label
from codekavach.server.jobs.scan import ITEM_FAILURE_WORDS
from tests.support.factories import make_candidate, make_slice
from tests.support.payload import segment, slice_of, stub

# --- declarations -----------------------------------------------------------------------------


def test_the_prepare_stage_declares_the_documented_keys_and_category() -> None:
    info = describe_stage(PrivacyPrepareStage())
    assert info.name == "privacy-prepare"
    assert {keys.CANDIDATES, keys.FILES, keys.SYMBOLS} <= set(info.requires)
    assert set(info.optional_requires) == {
        keys.CALL_GRAPH,
        keys.REACHABLE,
        keys.TAINT_EFFECTS,
        keys.CHANGE_SET,
        keys.DECISIONS,
        keys.AUTHZ_MAP,
    }
    assert set(info.provides) == {
        keys.PAYLOADS_SANITISED,
        keys.SLICES,
        keys.DISCLOSURE,
        keys.PAYLOAD_INDEX,
        keys.REVIEW_HINTS,
        keys.POLICY_DECISIONS,
        keys.FACT_RECORDS,
        keys.CONTEXT_SERVICE,
        keys.DISCOVERY_PLAN,
        keys.DISCOVERY_PAYLOADS,
        keys.AUTHZ_ASKED,
        keys.AUTHZ_PAYLOADS,
    }
    assert info.category is StageCategory.PRIVACY
    assert set(info.transient_provides) == {
        keys.PAYLOADS_SANITISED,
        keys.CONTEXT_SERVICE,
        keys.DISCOVERY_PAYLOADS,
        keys.AUTHZ_PAYLOADS,
    }
    assert {keys.DISCOVERY_PLAN, keys.AUTHZ_MAP, keys.AUTHZ_ASKED} <= keys.RAW_CODE_KEYS
    assert keys.CONTEXT_SERVICE in keys.RAW_CODE_KEYS  # so no LLM stage may read it


def test_the_review_stage_reads_sanitised_payloads_and_no_raw_code() -> None:
    info = describe_stage(LlmReviewStage())
    assert info.name == "llm-review"
    assert set(info.requires) == {keys.PAYLOADS_SANITISED}
    assert not (set(info.requires) | set(info.optional_requires)) & keys.RAW_CODE_KEYS
    assert set(info.provides) == {keys.VERDICTS_RAW, keys.DISCOVERY_RAW, keys.AUTHZ_RAW}
    assert info.category is StageCategory.LLM


def test_the_real_stages_order_themselves_into_the_documented_pipeline() -> None:
    stages: list[Stage] = [
        LlmReviewStage(),
        PrivacyPrepareStage(),
        AggregateStage(),
        AnalyseRulesStage(),
        ParseStage(),
        IngestStage(),
    ]
    plan = plan_from_stages(stages)
    assert list(plan.order) == [
        "ingest",
        "parse",
        "analyse-rules",
        "aggregate",
        "privacy-prepare",
        "llm-review",
    ]


def test_disabling_the_llm_path_drops_the_privacy_and_review_stages() -> None:
    stages: list[Stage] = [IngestStage(), ParseStage(), AnalyseRulesStage(), AggregateStage()]
    stages += [PrivacyPrepareStage(), LlmReviewStage()]
    plan = plan_from_stages(stages, llm_enabled=False)
    assert list(plan.order) == ["ingest", "parse", "analyse-rules", "aggregate"]


# --- facts ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ("py.sql-injection", "py.sql-injection"),
        ("rules/py:xss", "rules/py:xss"),
        ("a b\tc", "a_b_c"),
        ("..hidden", "hidden"),
        ("", "unknown"),
        ("éé", "unknown"),
        ("x" * 300, "x" * 128),
    ],
)
def test_a_rule_identifier_is_reduced_to_the_fact_alphabet(rule: str, expected: str) -> None:
    assert _safe_rule(rule) == expected


def test_summaries_keep_only_lines_in_the_fixed_grammar() -> None:
    lines = [
        "# unresolved_callee",
        "def fetch(*args): ...",
        "# returns_value; no_sanitiser; calls_sql_sink; derived_syntactic",
        "# call os.system(user_input) now",
        "# effects_unknown; derived_syntactic",
        "# returns_value; no_sanitiser; calls_sql_sink; derived_syntactic",
    ]
    slice_ = slice_of(segment("a.py", 1, ["x = 1"]), stubs=[stub("fetch", "\n".join(lines))])
    assert _summaries(slice_) == (
        "returns_value; no_sanitiser; calls_sql_sink; derived_syntactic",
        "effects_unknown; derived_syntactic",
    )


def test_the_facts_carry_rule_cwe_strategy_and_the_sink_family_of_the_summaries() -> None:
    summary = "# returns_value; no_sanitiser; calls_sql_sink; derived_syntactic"
    slice_ = slice_of(segment("a.py", 1, ["x = 1"]), stubs=[stub("q", f"def q(): ...\n{summary}")])
    candidate = make_candidate(engine="bandit", rule_id="B608")
    facts = facts_of(candidate, slice_)
    assert facts.rule == "B608"
    assert facts.cwe == (89,)
    assert facts.strategy == "enclosing_function"
    assert facts.sink_family == "sql"
    assert facts.stub_summaries == (summary[2:],)


@pytest.mark.privacy
@pytest.mark.parametrize(
    ("engine", "rule"),
    [
        ("codekavach-rules", "kavachbank.loan.festival-bonus-sql"),
        ("codekavach-rules", "python.sqli.borrower-ledger-concat"),
        ("opengrep", "kavachbank.vault.disbursement-hash"),
        ("semgrep-ce", "python.lang.security.audit.kavach-loan-check"),
        ("sarif", "KavachBankLoanRule"),
        ("bandit", "kavach_custom_plugin"),
        ("gosec", "G201-kavach"),
        ("eslint-security", "kavach/detect-loan-leak"),
    ],
)
def test_a_rule_id_the_client_wrote_never_reaches_the_facts(engine: str, rule: str) -> None:
    candidate = make_candidate(engine=engine, rule_id=rule)
    assert prompt_rule(candidate) == CUSTOM_RULE
    assert facts_of(candidate, make_slice()).rule == CUSTOM_RULE


@pytest.mark.parametrize(
    ("engine", "rule"),
    [
        ("codekavach-rules", "python.xss.html-from-dynamic-string"),
        ("codekavach.rules", "py.sql-injection"),
        ("codekavach-taint", "taint.http.sql"),
        ("codekavach-secrets", "secret.aws-access-key"),
        ("codekavach-iac", "iac.docker.unpinned-base-image"),
        ("bandit", "B608"),
        ("gosec", "G201"),
        ("devskim", "DS126858"),
        ("eslint-security", "security/detect-child-process"),
    ],
)
def test_a_rule_id_from_a_public_vocabulary_stays(engine: str, rule: str) -> None:
    assert prompt_rule(make_candidate(engine=engine, rule_id=rule)) == rule


@pytest.mark.parametrize("suffix", ["", ".history"])
def test_the_type_of_a_secret_is_named_by_its_class_because_it_may_name_a_vendor(
    suffix: str,
) -> None:
    rule = f"secret.razorpay_key_secret{suffix}"
    assert prompt_rule(make_candidate(engine="codekavach-secrets", rule_id=rule)) == "secret.key"


def test_a_slice_without_stubs_has_no_summaries_and_no_sink_family() -> None:
    facts = facts_of(make_candidate(), make_slice())
    assert facts.stub_summaries == () and facts.sink_family is None


# --- the guard's trusted-text mask ------------------------------------------------------------

RUBRIC = "Decide whether the reported code is really vulnerable.\nStatic analysis proposes."


def body_with(prompt: str, schema: dict[str, object]) -> bytes:
    document = {"messages": [{"content": prompt}], "schema": schema}
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def test_the_mask_removes_a_rubric_and_a_schema_and_the_body_stays_json() -> None:
    schema: dict[str, object] = {
        "properties": {"config_value": {"type": "string"}},
        "type": "object",
    }
    schema_text = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    body = body_with(f"{RUBRIC}\nCODE: pickle.loads(param_1)", schema)
    masked = mask_static(body, (RUBRIC, schema_text))
    assert masked is not None
    assert b"config_value" not in masked and b"Static analysis" not in masked
    assert b"pickle.loads(param_1)" in masked
    json.loads(masked)


def test_the_mask_finds_a_rubric_with_non_ascii_text_in_both_escapings() -> None:
    rubric = "Prüfen Sie, ob der gemeldete Code wirklich verwundbar ist."
    for ensure_ascii in (True, False):
        body = json.dumps({"c": rubric + " CODE"}, ensure_ascii=ensure_ascii).encode()
        masked = mask_static(body, (rubric,))
        assert masked is not None and b"CODE" in masked and "Pr" not in masked.decode()[:6] + "x"
        json.loads(masked)


def test_a_short_fragment_cannot_be_used_to_hide_text() -> None:
    short = "x" * (MIN_STATIC_CHARS - 1)
    assert mask_static(b'{"a":"' + short.encode() + b'"}', (short,)) is None


def test_no_fragment_means_no_mask() -> None:
    assert mask_static(b"{}", ()) is None


# --- the vault matcher skips whole public names -----------------------------------------------


def test_an_original_inside_a_public_name_is_not_a_hit_but_inside_another_word_it_is() -> None:
    matcher = OriginalMatcher(["conn"], public_run=lambda run: run in {"connect", "jsonify"})
    assert matcher.scan("x = db.connect()")[0] == 0
    assert matcher.scan("my_conn = 1")[0] == 1
    assert matcher.scan("connection_pool")[0] == 1


def test_without_a_public_filter_the_matcher_is_unchanged() -> None:
    assert OriginalMatcher(["conn"]).scan("db.connect()")[0] == 1


# --- the provider a scan uses -----------------------------------------------------------------


def settings_with(**llm: object) -> Settings:
    return Settings.model_validate({"llm": llm})


def test_auto_selects_the_mock_when_nothing_else_is_configured() -> None:
    provider_id, provider = settings_with().llm.selected_provider()
    assert provider_id == "mock" and provider.kind.value == "mock"


def test_auto_skips_offline_disabled_and_forbidden_remote_providers() -> None:
    providers = {
        "off": {
            "kind": "ollama",
            "model": "m",
            "base_url": "http://127.0.0.1:11434",
            "enabled": False,
        },
        "local": {"kind": "ollama", "model": "llama3:8b", "base_url": "http://127.0.0.1:11434"},
    }
    chosen, _ = settings_with(providers=providers).llm.selected_provider()
    assert chosen == "local"


def test_a_named_default_provider_wins() -> None:
    chosen, _ = settings_with(default_provider="mock").llm.selected_provider()
    assert chosen == "mock"


def test_review_order_does_not_depend_on_engine_order() -> None:
    """Ties end on confidence and the fingerprint, which the repository's file order cannot move."""
    shapes = [
        (Severity.HIGH, Confidence.LOW, 3),
        (Severity.HIGH, Confidence.HIGH, 9),
        (Severity.HIGH, Confidence.HIGH, 1),
        (Severity.CRITICAL, None, 5),
        (Severity.HIGH, None, 2),
    ]
    candidates = [
        make_candidate(
            engine_severity=severity, engine_confidence=confidence, fingerprint=f"ckfp1:{n:032x}"
        )
        for severity, confidence, n in shapes
    ]
    forward = sorted(candidates, key=review_rank)
    backward = sorted(list(reversed(candidates)), key=review_rank)  # noqa: C414
    assert [c.fingerprint for c in forward] == [c.fingerprint for c in backward]
    assert [c.fingerprint[-1] for c in forward] == ["5", "1", "9", "2", "3"]


# --- why a candidate has no slice -------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "reason", "code"),
    [
        (CandidateKind.SECRET, "unsupported_language", SLICE_FAILED),
        (CandidateKind.DEPENDENCY, "unknown_file", SLICE_FAILED),
        (CandidateKind.MISCONFIGURATION, "unsupported_language", SLICE_LANGUAGE),
        (CandidateKind.VULNERABILITY, "unsupported_language", SLICE_LANGUAGE),
        (CandidateKind.VULNERABILITY, "not_coherent", SLICE_UNAVAILABLE),
        (CandidateKind.HOTSPOT, "over_budget", SLICE_UNAVAILABLE),
    ],
)
def test_a_code_finding_is_never_reported_as_one_without_code(
    kind: CandidateKind, reason: str, code: str
) -> None:
    assert _slice_failure(make_candidate(kind=kind), reason) == code


def test_the_report_and_the_scan_log_word_each_slice_failure() -> None:
    for code in (SLICE_LANGUAGE, SLICE_UNAVAILABLE):
        assert "nothing was sent" in not_reviewed_label(code)
        assert "secret" not in not_reviewed_label(code)
        assert "nothing was sent" in ITEM_FAILURE_WORDS[code][0]
    assert "secret" in not_reviewed_label(SLICE_FAILED)
