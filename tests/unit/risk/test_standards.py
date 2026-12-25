"""The lists of weaknesses under data/standards/: the findings they apply to, and their sources."""

from collections.abc import Callable
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError
from tools.dev.gen_standard_tables import TABLES, main

from codekavach.config.models.root import Settings
from codekavach.core.cwe import default_data_dir
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import CandidateKind, Language
from codekavach.core.models.finding import Finding
from codekavach.core.pipeline import keys
from codekavach.core.store.memory import InMemoryArtefactStore
from codekavach.ingest.models import SourceFile
from codekavach.report.model.annex import AnnexFramework, build_annex
from codekavach.report.model.build import build_report_document
from codekavach.report.model.finding_view import FindingView
from codekavach.risk.stage import RateStage
from codekavach.risk.taxonomy.loader import KnowledgeBase, load_knowledge_base
from codekavach.risk.taxonomy.standards import CodeFacts, StandardRow, standard_refs
from tests.support.factories import make_candidate, make_location, make_scan
from tests.support.pipeline import make_run_context

DATA = default_data_dir()
WEB = "from flask import request\n\n@app.route('/x')\ndef x():\n    return request.args['q']\n"


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    base = load_knowledge_base()
    assert base is not None
    return base


def _ids(kb: KnowledgeBase, framework: str, cwe: int, facts: CodeFacts) -> list[str]:
    return [ref.id for ref in standard_refs(kb.standards, (cwe,), facts) if ref.scheme == framework]


@pytest.mark.parametrize(
    ("framework", "cwe", "facts", "expected"),
    [
        ("owasp-api-top10", 639, CodeFacts(request_handler=True), ["API1:2023"]),
        ("owasp-wstg", 89, CodeFacts(request_handler=True), ["WSTG-INPV-05"]),
        ("owasp-masvs", 922, CodeFacts(mobile=True), None),
        ("owasp-mobile-top10", 798, CodeFacts(mobile=True), ["M1"]),
        ("owasp-mobile-top10", 295, CodeFacts(mobile=True), ["M5"]),
        ("owasp-mobile-top10", 327, CodeFacts(mobile=True), ["M10"]),
        ("owasp-mobile-top10", 311, CodeFacts(mobile=True), ["M5", "M9"]),
        ("owasp-mobile-top10", 943, CodeFacts(mobile=True), ["M4"]),
        ("owasp-cicd-top10", 798, CodeFacts(pipeline=True), ["CICD-SEC-6"]),
        ("owasp-llm-top10", 400, CodeFacts(language_model=True), ["LLM10:2025"]),
    ],
)
def test_a_list_about_one_kind_of_code_applies_to_that_code_only(
    kb: KnowledgeBase, framework: str, cwe: int, facts: CodeFacts, expected: list[str] | None
) -> None:
    found = _ids(kb, framework, cwe, facts)
    assert found
    assert expected is None or found == expected
    assert _ids(kb, framework, cwe, CodeFacts()) == []


@pytest.mark.parametrize(
    ("framework", "cwe", "expected"),
    [
        ("cwe-kev-top10", 78, ["#1"]),
        ("owasp-bla-top10", 841, ["BLA6:2025"]),
        ("owasp-proactive-controls", 918, ["C10"]),
        ("opencre", 89, ["064-808", "732-873"]),
    ],
)
def test_the_other_lists_apply_to_their_weaknesses_in_any_code(
    kb: KnowledgeBase, framework: str, cwe: int, expected: list[str]
) -> None:
    assert _ids(kb, framework, cwe, CodeFacts()) == expected
    assert _ids(kb, framework, 1041, CodeFacts()) == []


@pytest.mark.parametrize(
    ("language", "cwe", "expected"),
    [("c", 467, "ARR01-C"), ("java", 111, "JNI01-J"), ("cpp", 415, "MEM50-CPP")],
)
def test_a_cert_rule_applies_to_its_own_language(
    kb: KnowledgeBase, language: str, cwe: int, expected: str
) -> None:
    assert expected in _ids(kb, "sei-cert", cwe, CodeFacts(language=language))
    assert _ids(kb, "sei-cert", cwe, CodeFacts(language="python")) == []


@pytest.mark.parametrize(
    ("path", "language", "android", "mobile", "pipeline"),
    [
        ("app/src/main/java/A.kt", "kotlin", True, True, False),
        ("app/src/main/java/A.java", "java", True, True, False),
        ("server/src/main/java/A.java", "java", False, False, False),
        ("tools/x.py", "python", True, False, False),
        ("ios/Login.swift", "unknown", False, True, False),
        (".github/workflows/ci.yml", "yaml", False, False, True),
        ("deploy/.gitlab-ci.yml", "yaml", False, False, True),
        ("k8s/deployment.yaml", "yaml", False, False, False),
    ],
)
def test_the_facts_of_a_file(
    path: str, language: str, android: bool, mobile: bool, pipeline: bool
) -> None:
    facts = CodeFacts.of(path, language, network=False, android=android)
    assert (facts.mobile, facts.pipeline, facts.request_handler) == (mobile, pipeline, False)


def test_the_basis_says_whether_the_publisher_names_the_weakness(kb: KnowledgeBase) -> None:
    refs = {
        (ref.scheme, ref.id): ref
        for cwe in (862, 639)
        for ref in standard_refs(kb.standards, (cwe,), CodeFacts(request_handler=True))
    }
    assert refs["owasp-api-top10", "API1:2023"].basis == "official"
    assert refs["owasp-api-top10", "API5:2023"].basis == "derived"
    assert refs["owasp-wstg", "WSTG-ATHZ-04"].basis == "derived"


def test_a_row_has_a_short_title_and_no_field_for_the_text_of_a_standard() -> None:
    StandardRow(id="X1", title="t" * 200)
    with pytest.raises(ValidationError):
        StandardRow(id="X1", title="t" * 201)
    with pytest.raises(ValidationError):
        StandardRow.model_validate({"id": "X1", "title": "t", "text": "The application shall"})


def test_every_table_is_recorded_once_with_its_source_licence_and_date(kb: KnowledgeBase) -> None:
    sources = yaml.safe_load((DATA / "SOURCES.yaml").read_text(encoding="utf-8"))
    assert set(kb.standards) == set(TABLES)
    for framework, table in kb.standards.items():
        assert sources["tables"][f"data/standards/{framework}.yaml"] == [table.source]
        entry = sources["sources"][table.source]
        assert entry["licence"] and entry["version"] and entry["url"].startswith("https://")
    for named in kb.frameworks.values():
        assert named.source in sources["tables"]["data/compliance/controls.yaml"]


def test_the_committed_tables_are_what_the_tool_wrote() -> None:
    assert main(["--check"]) == 0


def test_a_published_value_changed_by_hand_is_noticed_and_our_reading_is_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for path in (DATA / "standards").glob("*.yaml"):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    table = tmp_path / "owasp-wstg.yaml"
    text = table.read_text(encoding="utf-8")
    table.write_text(text.replace("derived: [352]", "derived: [352, 1275]"), encoding="utf-8")
    assert main(["--check", "--output", str(tmp_path)]) == 0
    table.write_text(text.replace("Testing for SQL Injection", "SQL"), encoding="utf-8")
    assert main(["--check", "--output", str(tmp_path)]) == 1
    assert "owasp-wstg.yaml" in capsys.readouterr().err


def _rate(root: Path, candidate: Candidate, *files: str) -> Finding:
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, [candidate])
    store.put(
        keys.FILES,
        [
            SourceFile(
                path=path, sha256="0" * 64, size_bytes=1, language=Language.XML, line_count=1,
                encoding="utf-8",
            )
            for path in files
        ],
    )  # fmt: skip
    RateStage().run(make_run_context(store=store, project_root=root).for_stage("rate"))
    (finding,) = store.get_list(keys.FINDINGS, Finding)
    return finding


def _schemes(finding: Finding) -> set[str]:
    return {ref.scheme for ref in finding.taxonomy}


def _candidate(path: str, **changes: object) -> Candidate:
    return make_candidate(
        **{"locations": (make_location(path=path),), "taint_path": None, "cwe": (639,)} | changes
    )


@pytest.fixture
def write(tmp_path: Path) -> Callable[[str, str], None]:
    def _write(path: str, text: str) -> None:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text + "x = 1\n" * 120, encoding="utf-8")

    return _write


def test_the_api_list_needs_code_that_a_request_reaches(
    tmp_path: Path, write: Callable[[str, str], None]
) -> None:
    write("web.py", WEB)
    write("tool.py", "import sys\n")
    assert "owasp-api-top10" in _schemes(_rate(tmp_path, _candidate("web.py")))
    assert "owasp-api-top10" not in _schemes(_rate(tmp_path, _candidate("tool.py")))
    secret = _candidate("web.py", kind=CandidateKind.MISCONFIGURATION)
    assert "owasp-api-top10" not in _schemes(_rate(tmp_path, secret))


@pytest.mark.parametrize("framework", ["owasp-masvs", "owasp-mobile-top10"])
def test_the_mobile_lists_need_an_android_project(
    tmp_path: Path, write: Callable[[str, str], None], framework: str
) -> None:
    write("app/A.java", "class A {}\n")
    candidate = _candidate("app/A.java", language=Language.JAVA, cwe=(922,))
    assert framework in _schemes(_rate(tmp_path, candidate, "app/AndroidManifest.xml"))
    assert framework not in _schemes(_rate(tmp_path, candidate, "pom.xml"))


def test_a_swift_finding_carries_its_mobile_category_and_the_report_prints_it(
    tmp_path: Path, write: Callable[[str, str], None]
) -> None:
    write("ios/Login.swift", "let a = 1\n")
    finding = _rate(tmp_path, _candidate("ios/Login.swift", language=Language.UNKNOWN, cwe=(295,)))
    (ref,) = [ref for ref in finding.taxonomy if ref.scheme == "owasp-mobile-top10"]
    assert (ref.id, ref.version, ref.basis) == ("M5", "2024", "derived")
    chosen = FindingView.from_finding(finding, report_id="CK-1", frameworks=["owasp-mobile-top10"])
    assert [(item.framework, item.clause) for item in chosen.compliance] == [
        ("OWASP Mobile Top 10 2024", "M5")
    ]
    rows = _framework([finding], "owasp-mobile-top10").rows
    assert [row.clause for row in rows] == [f"M{number}" for number in range(1, 11)]
    assert [row.clause for row in rows if row.report_ids] == ["M5"]


MODEL_CODE = [
    "import openai\n",
    "from langchain_openai import ChatOpenAI\n",
    "from google import genai\n",
    'import Anthropic from "@anthropic-ai/sdk";\n',
    "const OpenAI = require('openai');\n",
    "import dev.langchain4j.model.chat.ChatModel;\n",
    "using Microsoft.SemanticKernel;\n",
    'import (\n\t"github.com/openai/openai-go"\n)\n',
    "use OpenAI\\Client;\n",
    'requests.post("https://api.openai.com/v1/responses", json=body)\n',
    'client = boto3.client("bedrock-runtime")\n',
]
OTHER_CODE = [
    "import requests\n",
    "# from here on, openai is only a word\n",
    'PROVIDERS = ["openai", "anthropic"]\n',
    "import openapi_client\n",
    "from cohere_utils import join\n",
]


@pytest.mark.parametrize("text", MODEL_CODE)
def test_code_that_calls_a_model_is_recognised(
    tmp_path: Path, write: Callable[[str, str], None], text: str
) -> None:
    write("a.py", text)
    assert "owasp-llm-top10" in _schemes(_rate(tmp_path, _candidate("a.py", cwe=(400,))))


@pytest.mark.parametrize("text", OTHER_CODE)
def test_the_llm_list_does_not_apply_to_other_code(
    tmp_path: Path, write: Callable[[str, str], None], text: str
) -> None:
    write("a.py", text)
    assert "owasp-llm-top10" not in _schemes(_rate(tmp_path, _candidate("a.py", cwe=(400,))))
    prompt = _rate(tmp_path, _candidate("a.py", cwe=(1427,)))
    assert "LLM01:2025" in {ref.id for ref in prompt.taxonomy}, "it exists in such code only"


def test_a_package_that_exhausts_resources_is_no_risk_of_the_model(
    tmp_path: Path, write: Callable[[str, str], None]
) -> None:
    write("package.json", '{"scripts": {"ask": "curl https://api.openai.com/v1/models"}}\n')
    package = _candidate("package.json", kind=CandidateKind.DEPENDENCY, cwe=(400,))
    assert "owasp-llm-top10" not in _schemes(_rate(tmp_path, package))


def _framework(findings: list[Finding], key: str) -> AnnexFramework:
    document = build_report_document(make_scan(), findings, Settings())
    (framework,) = build_annex(document, [key]).frameworks
    return framework


def test_the_report_prints_a_list_that_is_selected_and_the_annex_its_evidence(
    tmp_path: Path, write: Callable[[str, str], None]
) -> None:
    write("web.py", WEB)
    write("tool.py", "import sys\n")
    finding = _rate(tmp_path, _candidate("web.py"))
    chosen = FindingView.from_finding(finding, report_id="CK-1", frameworks=["owasp-api-top10"])
    assert [(item.framework, item.clause) for item in chosen.compliance] == [
        ("OWASP API Security Top 10 2023", "API1:2023")
    ]
    usual = FindingView.from_finding(finding, report_id="CK-1")
    assert not any("API" in item.framework for item in usual.compliance)

    found = {row.clause: row for row in _framework([finding], "owasp-api-top10").rows}
    assert found["API1:2023"].status == "evidence_provided"
    assert found["API7:2023"].status == "no_findings"
    elsewhere = _framework([_rate(tmp_path, _candidate("tool.py"))], "owasp-api-top10")
    assert {row.status for row in elsewhere.rows} == {"not_assessed"}, "no such code was seen"
    assert "code that a network request reaches" in elsewhere.rows[0].contribution


def test_a_long_list_is_printed_with_its_evidence_only(
    tmp_path: Path, write: Callable[[str, str], None]
) -> None:
    write("web.py", WEB)
    framework = _framework([_rate(tmp_path, _candidate("web.py", cwe=(89,)))], "opencre")
    assert [row.clause for row in framework.rows] == ["064-808", "732-873", None]
    assert framework.rows[-1].status == "not_assessed"
    categories = _framework([_rate(tmp_path, _candidate("web.py", cwe=(89,)))], "cwe-1400")
    assert [row.title for row in categories.rows if row.report_ids] == [
        "Comprehensive Categorization: Injection"
    ]


def test_a_new_regulation_is_a_draft_without_clause_numbers(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n" * 120, encoding="utf-8")
    finding = _rate(tmp_path, _candidate("a.py", cwe=(359,)))
    for key in ("dpdp", "nist-800-53", "soc2", "cis-controls", "gdpr", "dora", "nis2", "mas-trm",
                "nydfs"):  # fmt: skip
        framework = _framework([finding], key)
        assert framework.review == "draft"
        assert framework.rows and all(row.clause is None for row in framework.rows)
        assert any(row.report_ids for row in framework.rows), key
