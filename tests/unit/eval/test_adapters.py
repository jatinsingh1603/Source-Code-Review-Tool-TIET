"""Every ground-truth adapter over a small synthetic corpus of its shape (E36-01)."""

import json
import sqlite3
from pathlib import Path

import pytest

from codekavach.core.models import Language
from codekavach.eval.datasets.adapters.base import (
    ADAPTER_MODULES,
    GroundTruthAdapter,
    adapter_for,
)
from codekavach.eval.datasets.adapters.eyeballvul import EyeballvulAdapter
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.datasets.registry import DATASETS
from codekavach.eval.datasets.truth import load_ground_truth
from codekavach.eval.groundtruth import GroundTruthItem
from tests.support.golden import assert_matches_golden

REPO = Path(__file__).parents[3]
GOLDEN = Path(__file__).parent / "golden"


def lines(item: GroundTruthItem) -> tuple[int, int]:
    assert item.region is not None
    return item.region.start_line, item.region.end_line


def corpus(tmp_path: Path, dataset: str, files: dict[str, str]) -> CorpusRoot:
    root = tmp_path / "corpus"
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return CorpusRoot(dataset, root, tmp_path / "meta", "0" * 64)


def test_every_registered_adapter_exists_and_follows_the_contract() -> None:
    for spec in DATASETS.values():
        if spec.adapter in ADAPTER_MODULES:
            assert isinstance(adapter_for(spec.adapter), GroundTruthAdapter)
    with pytest.raises(DatasetError):
        adapter_for("nope")


def test_kavachbank_matches_the_golden_truth(tmp_path: Path) -> None:
    root = CorpusRoot("kavachbank", REPO / "fixtures" / "kavachbank", tmp_path, "0" * 64)
    truth = adapter_for("kavachbank").load(root)
    out = tmp_path / "truth.jsonl"
    truth.save_jsonl(out)
    assert_matches_golden(out.read_text(encoding="utf-8"), GOLDEN / "kavachbank_truth.jsonl")
    assert all(i.label == "vulnerable" and i.region for i in truth.items)
    assert not any(i.id.startswith(("KB-SEC", "KB-PII")) for i in truth.items)
    targets = list(adapter_for("kavachbank").iter_targets(root))
    assert len(targets) == 1 and len(targets[0].expected) == len(truth)


def test_kavachbank_refuses_another_schema_version(tmp_path: Path) -> None:
    root = corpus(tmp_path, "kavachbank", {"ground-truth/manifest.yaml": "schema_version: 2\n"})
    with pytest.raises(DatasetError, match="schema_version"):
        adapter_for("kavachbank").load(root)


def test_load_ground_truth_reads_the_in_repo_fixture_offline(tmp_path: Path) -> None:
    from codekavach.config.models.root import Settings  # noqa: PLC0415

    settings = Settings.model_validate({"eval": {"cache_dir": str(tmp_path / "cache")}})
    truth = load_ground_truth("kavachbank", settings=settings, repo_root=REPO)
    assert len(truth) >= 10 and {i.dataset for i in truth.items} == {"kavachbank"}
    assert load_ground_truth("vuln-bank", settings=settings) == type(truth)(())


def test_owasp_benchmark_labels_files_from_the_results_table(tmp_path: Path) -> None:
    root = corpus(
        tmp_path,
        "owasp-benchmark-python",
        {
            "expectedresults-0.1.csv": "# test name, category, real vulnerability, cwe\n"
            "BenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,false,89\n",
            "testcode/BenchmarkTest00001.py": "x = 1\n",
            "testcode/BenchmarkTest00002.py": "x = 2\n",
        },
    )
    truth = adapter_for("owasp-benchmark").load(root)
    assert [(i.label, i.cwe, i.region) for i in truth.items] == [
        ("vulnerable", 89, None), ("safe", 89, None),
    ]  # fmt: skip
    assert len(list(adapter_for("owasp-benchmark").iter_targets(root))) == 2


def test_juliet_reads_the_cwe_from_the_name_and_the_sink_from_the_flaw_comment(
    tmp_path: Path,
) -> None:
    bad = "void bad() {\n    /* POTENTIAL FLAW: no check */\n\n    strcpy(dest, src);\n}\n"
    root = corpus(
        tmp_path,
        "juliet-c-cpp",
        {
            "CWE121_Stack_Based_Buffer_Overflow__char_01.c": bad,
            "CWE121_Stack_Based_Buffer_Overflow__char_01_good1.c": "void good1() {}\n",
        },
    )
    truth = adapter_for("juliet").load(root)
    by_label = {i.label: i for i in truth.items}
    assert by_label["vulnerable"].cwe == 121 and lines(by_label["vulnerable"])[0] == 4
    assert by_label["safe"].region is None


def test_ossf_cve_benchmark_yields_pre_and_post_patch_pairs(tmp_path: Path) -> None:
    record = {
        "CVE": "CVE-2020-0001",
        "CWEs": ["CWE-78"],
        "prePatch": {
            "commit": "a",
            "weaknesses": [{"location": {"file": "lib/run.ts", "line": 7}}],
        },
        "postPatch": {"commit": "b"},
    }
    root = corpus(tmp_path, "ossf-cve-benchmark", {"CVEs/CVE-2020-0001.json": json.dumps(record)})
    adapter = adapter_for("ossf-cve-benchmark")
    truth = adapter.load(root)
    assert len(truth.pairs()) == 1
    vulnerable, safe = truth.pairs()[0]
    assert vulnerable.language is Language.TYPESCRIPT and lines(vulnerable)[0] == 7
    assert str(safe.path) == "checkouts/CVE-2020-0001/post/lib/run.ts"
    targets = list(adapter.iter_targets(root))
    assert [t.root.name for t in targets] == ["post", "pre"]
    assert {t.pair_id for t in targets} == {"CVE-2020-0001:lib/run.ts:7"}


def test_cvefixes_reads_method_pairs_from_the_database(tmp_path: Path) -> None:
    root = corpus(tmp_path, "cvefixes", {})
    connection = sqlite3.connect(root.path / "CVEfixes.db")
    connection.executescript(
        """
        CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);
        CREATE TABLE commits (hash TEXT, repo_url TEXT, committer_date TEXT);
        CREATE TABLE file_change (file_change_id TEXT, hash TEXT, filename TEXT);
        CREATE TABLE method_change (method_change_id TEXT, file_change_id TEXT, name TEXT,
            before_change TEXT, code TEXT, start_line INT, end_line INT);
        CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);
        INSERT INTO fixes VALUES ('CVE-1', 'h1', 'https://r');
        INSERT INTO commits VALUES ('h1', 'https://r', '2023-05-01T10:00:00');
        INSERT INTO file_change VALUES ('f1', 'h1', 'db.py');
        INSERT INTO method_change VALUES ('m1', 'f1', 'q', 'True', 'def q(x): run(x)', 1, 1);
        INSERT INTO method_change VALUES ('m2', 'f1', 'q', 'False', 'def q(x): run(p(x))', 1, 1);
        INSERT INTO cwe_classification VALUES ('CVE-1', 'CWE-89');
        """
    )
    connection.commit()
    connection.close()
    truth = adapter_for("cvefixes").load(root)
    assert len(truth.pairs()) == 1 and {i.cwe for i in truth.items} == {89}
    assert {str(i.collected) for i in truth.items} == {"2023-05-01"}
    assert all((root.meta / str(i.path)).is_file() for i in truth.items)


def test_primevul_reads_paired_function_rows(tmp_path: Path) -> None:
    rows = [
        {"project": "p", "commit_id": "c", "target": 1, "func": "int f(){}", "cwe": ["CWE-787"],
         "file_name": "a.c", "func_hash": "1"},
        {"project": "p", "commit_id": "c", "target": 0, "func": "int f(){ }", "cwe": ["CWE-787"],
         "file_name": "a.c", "func_hash": "2"},
    ]  # fmt: skip
    text = "\n".join(json.dumps(r) for r in rows) + "\n"
    root = corpus(tmp_path, "primevul", {"primevul_test_paired.jsonl": text})
    truth = adapter_for("primevul").load(root)
    assert len(truth.pairs()) == 1 and {i.language for i in truth.items} == {Language.C}


def test_cwe_bench_java_is_project_level(tmp_path: Path) -> None:
    table = (
        "project_slug,cve,cwe,file,method_start,method_end\n"
        "acme__lib_1,CVE-2,CWE-22,src/A.java,10,20\n"
    )
    root = corpus(tmp_path, "cwe-bench-java", {"data/fix_info.csv": table})
    adapter = adapter_for("cwe-bench-java")
    item = adapter.load(root).items[0]
    assert (item.cwe, *lines(item)) == (22, 10, 20)
    assert [t.id for t in adapter.iter_targets(root)] == ["cwe-bench-java:acme__lib_1"]


def test_reality_check_reads_its_truth_sarif(tmp_path: Path) -> None:
    rule = {"id": "r1", "properties": {"tags": ["CWE-79"]}}
    physical = {
        "artifactLocation": {"uri": "web/app.js"},
        "region": {"startLine": 3, "endLine": 5},
    }
    result = {"ruleId": "r1", "locations": [{"physicalLocation": physical}]}
    sarif = {
        "runs": [{"tool": {"driver": {"name": "truth", "rules": [rule]}}, "results": [result]}]
    }
    root = corpus(tmp_path, "reality-check", {"projects/shop/truth.sarif": json.dumps(sarif)})
    item = adapter_for("reality-check").load(root).items[0]
    assert (str(item.path), item.cwe, lines(item)[1]) == ("projects/shop/web/app.js", 79, 5)


def test_castle_reads_the_label_header(tmp_path: Path) -> None:
    vulnerable = '/*\n{"CWE": 476, "vulnerable": true, "line": 6}\n*/\nint main() {}\n'
    safe = '/*\n{"CWE": 476, "vulnerable": false}\n*/\nint main() {}\n'
    root = corpus(tmp_path, "castle", {"a.c": vulnerable, "b.c": safe, "c.c": "int x;\n"})
    truth = adapter_for("castle").load(root)
    assert [(i.label, i.region.start_line if i.region else 0) for i in truth.items] == [
        ("vulnerable", 6), ("safe", 0),
    ]  # fmt: skip


def test_eyeballvul_keeps_only_vulnerabilities_after_the_cutoff(tmp_path: Path) -> None:
    from datetime import date  # noqa: PLC0415

    root = corpus(
        tmp_path,
        "eyeballvul",
        {
            "data/revisions/acme@abc.json": json.dumps({"commit": "abc", "vuln_ids": ["V1", "V2"]}),
            "data/vulns/V1.json": json.dumps({"id": "V1", "published": "2023-01-01"}),
            "data/vulns/V2.json": json.dumps(
                {
                    "id": "V2",
                    "published": "2025-06-01",
                    "database_specific": {"cwe_ids": ["CWE-918"]},
                }
            ),
        },
    )
    assert len(adapter_for("eyeballvul").load(root)) == 2
    late = EyeballvulAdapter(cutoff=date(2024, 1, 1)).load(root)
    assert [(i.metadata["vuln"], i.cwe) for i in late.items] == [("V2", 918)]


def test_identifiers_do_not_depend_on_iteration_order(tmp_path: Path) -> None:
    files = {
        "expectedresults-1.csv": "BenchmarkTest00002,x,true,79\nBenchmarkTest00001,x,true,89\n",
        "BenchmarkTest00001.py": "a\n",
        "BenchmarkTest00002.py": "b\n",
    }
    first = adapter_for("owasp-benchmark").load(corpus(tmp_path / "1", "o", files))
    second = adapter_for("owasp-benchmark").load(
        corpus(tmp_path / "2", "o", dict(reversed(files.items())))
    )
    assert [i.id for i in first.items] == [i.id for i in second.items]
