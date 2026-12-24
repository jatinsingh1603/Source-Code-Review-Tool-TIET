"""The CWE catalogue tool copies the published values and notices a file changed by hand."""

import json
import zipfile
from pathlib import Path

import pytest
from tools.dev.gen_cwe_catalogue import main, read_xml

RELEASE = """<?xml version="1.0"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="5.1" Date="2026-12-16">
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
   <Mapping_Notes><Usage>Allowed-with-Review</Usage>
    <Suggestions><Suggestion CWE_ID="80" Comment="x"/></Suggestions></Mapping_Notes>
  </Weakness>
  <Weakness ID="80" Name="DEPRECATED: Old" Abstraction="Base" Status="Deprecated">
   <Description>Old.</Description>
   <Mapping_Notes><Usage>Prohibited</Usage></Mapping_Notes>
  </Weakness>
 </Weaknesses>
 <Categories>
  <Category ID="1347" Name="OWASP Top Ten 2021 Category A03:2021 - Injection" Status="Incomplete">
   <Summary>Injection.</Summary>
   <Relationships><Has_Member CWE_ID="79" View_ID="1344"/></Relationships>
  </Category>
  <Category ID="1409" Name="Comprehensive Categorization: Injection" Status="Incomplete">
   <Summary>Injection.</Summary>
   <Relationships><Has_Member CWE_ID="79" View_ID="1400"/></Relationships>
  </Category>
 </Categories>
 <Views>
  <View ID="1430" Type="Graph"
    Name="Weaknesses in the 2024 CWE Top 25 Most Dangerous Software Weaknesses">
   <Members>{members}</Members>
  </View>
 </Views>
</Weakness_Catalog>
"""


def _release(path: Path, count: int = 25) -> Path:
    members = "".join(
        f'<Has_Member CWE_ID="{number}" View_ID="1430"/>' for number in range(count, 0, -1)
    )
    path.write_text(RELEASE.format(members=members), encoding="utf-8")
    return path


def test_the_published_values_are_copied(tmp_path: Path) -> None:
    release = tmp_path / "release.zip"
    with zipfile.ZipFile(release, "w") as archive:
        archive.write(_release(tmp_path / "cwec.xml"), "cwec.xml")
    output = tmp_path / "mitre.json"
    assert main([str(release), "--output", str(output)]) == 0
    content = json.loads(output.read_text(encoding="utf-8"))
    assert (content["release"]["version"], content["release"]["date"]) == ("5.1", "2026-12-16")
    assert content["top25"] == {"2024": list(range(25, 0, -1))}, "the published order is the rank"
    assert content["entries"]["79"] == {
        "name": "Cross-site Scripting",
        "abstraction": "base",
        "summary": "The product does not neutralize input.",
        "usage": "allowed_with_review",
        "suggest": [80],
        "parents": [74, 2],
        "capec": [63],
        "owasp": {"2021": "A03"},
        "group": 1409,
    }
    assert content["entries"]["80"]["deprecated"] is True
    assert content["entries"]["80"]["usage"] == "prohibited"


def test_the_check_notices_a_change_by_hand_and_another_release(tmp_path: Path) -> None:
    release = _release(tmp_path / "cwec.xml")
    output = tmp_path / "mitre.json"
    assert main([str(release), "--output", str(output)]) == 0
    assert main(["--check", "--output", str(output)]) == 0
    assert main(["--check", str(release), "--output", str(output)]) == 0
    text = output.read_text(encoding="utf-8")
    output.write_text(text.replace("prohibited", "allowed"), encoding="utf-8")
    assert main(["--check", "--output", str(output)]) == 1
    output.write_text(text, encoding="utf-8")
    release.write_text(release.read_text(encoding="utf-8").replace('"5.1"', '"5.2"'), "utf-8")
    assert main(["--check", str(release), "--output", str(output)]) == 1


def test_the_committed_file_is_what_the_tool_wrote() -> None:
    assert main(["--check"]) == 0


def test_a_top25_view_that_is_not_25_long_is_refused(tmp_path: Path) -> None:
    release = _release(tmp_path / "cwec.xml", count=24)
    assert main([str(release), "--output", str(tmp_path / "out.json")]) == 1


def test_a_file_with_a_dtd_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "bad.xml"
    path.write_text('<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>', encoding="utf-8")
    with pytest.raises(ValueError, match="DTD"):
        read_xml(path)
    assert main([str(path), "--output", str(tmp_path / "out.json")]) == 1
