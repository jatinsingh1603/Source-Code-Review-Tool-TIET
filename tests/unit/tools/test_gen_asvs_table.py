"""The ASVS tool joins the files OWASP publishes and copies no requirement text."""

import json
from pathlib import Path

import yaml
from tools.dev.gen_asvs_table import main

ROOT = Path(__file__).resolve().parents[3]


def test_the_committed_table_is_what_the_tool_wrote() -> None:
    assert main(["--check"]) == 0


def test_a_table_changed_by_hand_is_noticed(tmp_path: Path) -> None:
    table = yaml.safe_load((ROOT / "data/taxonomy/owasp-asvs.yaml").read_text(encoding="utf-8"))
    table["cwe"][89] = ["1.2.5"]
    changed = tmp_path / "asvs.yaml"
    changed.write_text(yaml.safe_dump(table), encoding="utf-8")
    assert main(["--check", "--output", str(changed)]) == 1


def test_the_table_holds_numbers_and_section_titles_only() -> None:
    table = yaml.safe_load((ROOT / "data/taxonomy/owasp-asvs.yaml").read_text(encoding="utf-8"))
    assert set(table) == {
        "schema_version", "version", "files", "content_sha256", "sections", "cwe",
    }  # fmt: skip
    longest = max(len(section["title"]) for section in table["sections"].values())
    assert longest < 80
    known = {n for section in table["sections"].values() for n in section["requirements"]}
    assert {n for numbers in table["cwe"].values() for n in numbers} <= known
    assert json.dumps(table).count("Verify that") == 0
