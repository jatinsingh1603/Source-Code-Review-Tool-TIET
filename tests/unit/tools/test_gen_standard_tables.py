"""The tool that writes data/standards/ from the published files."""

import json
from pathlib import Path

import pytest
import yaml
from tools.dev.gen_standard_tables import main

ARCHIVE = """<?xml version="1.0"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7">
 <Weaknesses>
  <Weakness ID="467" Name="Use of sizeof() on a Pointer Type"><Taxonomy_Mappings>
   <Taxonomy_Mapping Taxonomy_Name="CERT C Secure Coding"><Entry_ID>ARR01-C</Entry_ID>
    <Entry_Name>Do not apply the sizeof operator
      to a pointer</Entry_Name></Taxonomy_Mapping>
   <Taxonomy_Mapping Taxonomy_Name="CLASP"><Entry_Name>Use of sizeof()</Entry_Name>
   </Taxonomy_Mapping></Taxonomy_Mappings></Weakness>
 </Weaknesses>
</Weakness_Catalog>
"""
PAGE = """---
tags:
 - cwe-999
---
# MEM50-CPP. Do not access freed memory
See https://cwe.mitre.org/data/definitions/1.html.
## Related Guidelines
| [MITRE CWE](https://cwe.mitre.org/) | [CWE 416](https://cwe.mitre.org/data/definitions/416.html) |
"""


def _build(sources: Path, out: Path, key: str) -> list[dict[str, object]]:
    assert main(["--sources", str(sources), "--output", str(out), key]) == 0
    rows: list[dict[str, object]] = yaml.safe_load((out / f"{key}.yaml").read_text("utf-8"))["rows"]
    return rows


def test_the_cert_rules_come_from_the_cwe_list_and_the_pages_of_the_sei(tmp_path: Path) -> None:
    folder = tmp_path / "in" / "sei-cert"
    (folder / "cpp").mkdir(parents=True)
    (folder / "cwec.xml").write_text(ARCHIVE, encoding="utf-8")
    (folder / "cpp" / "mem50-cpp.md").write_text(PAGE, encoding="utf-8")
    (folder / "cpp" / "dcl50-cpp.md").write_text("# DCL50-CPP. No weakness\n", encoding="utf-8")
    assert _build(tmp_path / "in", tmp_path / "out", "sei-cert") == [
        {
            "id": "ARR01-C",
            "title": "Do not apply the sizeof operator to a pointer",
            "languages": ["c"],
            "cwe": [467],
        },
        {
            "id": "MEM50-CPP",
            "title": "Do not access freed memory",
            "languages": ["cpp"],
            "cwe": [416],
        },
    ]


def _requirement(number: str, kind: str) -> dict[str, object]:
    return {"ltype": kind, "document": {"doctype": "CRE", "id": number, "name": f"Name {number}"}}


def test_a_link_that_opencre_made_by_machine_is_left_out(tmp_path: Path) -> None:
    folder = tmp_path / "in" / "opencre"
    folder.mkdir(parents=True)
    links = [
        _requirement("064-808", "Linked To"),
        _requirement("111-111", "Automatically linked to"),
    ]
    page = {"standards": [{"sectionID": "89", "links": links}]}
    (folder / "1.json").write_text(json.dumps(page), encoding="utf-8")
    rows = _build(tmp_path / "in", tmp_path / "out", "opencre")
    assert [(row["id"], row["cwe"]) for row in rows] == [("064-808", [89])]


def _risk(folder: Path, title: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "CICD-SEC-06.md").write_text(f'title: "CICD-SEC-6: {title}"\n', encoding="utf-8")


def test_our_reading_outlives_a_new_edition_but_not_the_entry_it_is_about(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder, out = tmp_path / "in" / "owasp-cicd-top10", tmp_path / "out"
    _risk(folder, "Insufficient Credential Hygiene")
    _build(tmp_path / "in", out, "owasp-cicd-top10")
    table = out / "owasp-cicd-top10.yaml"
    text = table.read_text(encoding="utf-8").replace('.md"}', '"}')
    table.write_text(text.replace("}\n", ", derived: [798]}\n"), encoding="utf-8")
    _risk(folder, "Credential Hygiene")
    (row,) = _build(tmp_path / "in", out, "owasp-cicd-top10")
    assert (row["title"], row["derived"]) == ("Credential Hygiene", [798])
    (folder / "CICD-SEC-06.md").write_text('title: "CICD-SEC-7: Other"\n', encoding="utf-8")
    assert main(["--sources", str(tmp_path / "in"), "--output", str(out), "owasp-cicd-top10"]) == 1
    assert "CICD-SEC-6" in capsys.readouterr().err


def test_a_title_long_enough_to_be_the_text_of_a_standard_is_refused(tmp_path: Path) -> None:
    _risk(tmp_path / "in" / "owasp-cicd-top10", "x" * 201)
    arguments = ["--sources", str(tmp_path / "in"), "--output", str(tmp_path / "out")]
    assert main([*arguments, "owasp-cicd-top10"]) == 1
