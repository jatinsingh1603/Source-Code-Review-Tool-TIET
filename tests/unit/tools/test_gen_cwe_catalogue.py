"""The CWE catalogue tool copies the published values and marks what a later release added."""

import json
import zipfile
from pathlib import Path

import pytest
from tools.dev.gen_cwe_catalogue import main, read_xml

RELEASE = """<?xml version="1.0"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="{version}" Date="2024-07-16">
 <Weaknesses>
  <Weakness ID="79" Name="Cross-site Scripting" Abstraction="Base" Status="Stable">
   <Description>The product does not
     neutralize input.</Description>
   <Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="1" View_ID="1003" Ordinal="Primary"/>
    <Related_Weakness Nature="ChildOf" CWE_ID="2" View_ID="1000"/>
    <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000" Ordinal="Primary"/>
   </Related_Weaknesses>
   <Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="63"/></Related_Attack_Patterns>
  </Weakness>{extra}
 </Weaknesses>
 <Categories>
  <Category ID="1347" Name="OWASP Top Ten 2021 Category A03:2021 - Injection" Status="Incomplete">
   <Summary>Injection.</Summary>
   <Relationships><Has_Member CWE_ID="79" View_ID="1344"/></Relationships>
  </Category>
 </Categories>
</Weakness_Catalog>
"""  # noqa: E501 - the published file's own layout
NEW = '<Weakness ID="1427" Name="New" Abstraction="Base"><Description>N.</Description></Weakness>'


def test_the_published_values_are_copied(tmp_path: Path) -> None:
    first = tmp_path / "first.zip"
    with zipfile.ZipFile(first, "w") as archive:
        archive.writestr("cwec.xml", RELEASE.format(version="4.15", extra=""))
    later = tmp_path / "later.xml"
    later.write_text(
        RELEASE.format(version="5.1", extra=NEW).replace("Cross-site Scripting", "Renamed"),
        encoding="utf-8",
    )
    output = tmp_path / "mitre.json"
    assert main([str(first), "--later", str(later), "--output", str(output)]) == 0
    content = json.loads(output.read_text(encoding="utf-8"))
    assert [release["version"] for release in content["releases"]] == ["4.15", "5.1"]
    assert content["entries"]["79"] == {
        "name": "Cross-site Scripting",
        "abstraction": "base",
        "summary": "The product does not neutralize input.",
        "parent": 74,
        "capec": [63],
        "owasp": "A03",
    }
    assert content["entries"]["1427"]["since"] == "5.1"


def test_a_file_with_a_dtd_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "bad.xml"
    path.write_text('<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>', encoding="utf-8")
    with pytest.raises(ValueError, match="DTD"):
        read_xml(path)
    assert main([str(path), "--output", str(tmp_path / "out.json")]) == 1
