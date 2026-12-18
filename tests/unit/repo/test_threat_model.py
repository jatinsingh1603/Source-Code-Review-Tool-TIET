"""The threat model's tables stay checkable (E40-01).

Every element and data flow of the level-1 diagram has a STRIDE row, every control names an epic,
an issue or an ADR, every ADR it names exists and every epic it names is in the plan.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODEL = (ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
PLAN = (ROOT / "docs" / "PLAN.md").read_text(encoding="utf-8")
OWNER = re.compile(r"(?:\bE\d{2}(?:-\d{2})?\b|#\d+|\bADR-\d{4}\b)")


def _section(title: str) -> str:
    start = MODEL.index(title)
    following = MODEL.find("\n## ", start + 1)
    return MODEL[start : following if following != -1 else len(MODEL)]


def _rows(text: str) -> list[list[str]]:
    return [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in text.splitlines()
        if line.startswith("|") and not set(line) <= set("|- ")
    ]


def test_every_level_one_element_and_flow_has_a_stride_row() -> None:
    diagram = _section("### 5.2 Level 1")
    elements = set(re.findall(r"\b([PD]\d+) ", diagram))
    flows = set(re.findall(r"\|(F\d+) ", diagram))
    assert elements and flows
    stride = _section("## 6. STRIDE")
    covered = {row[0].split(" ", 1)[0] for row in _rows(stride)}
    assert elements <= covered, sorted(elements - covered)
    assert flows <= covered, sorted(flows - covered)


def test_every_control_names_an_owner() -> None:
    for title in ("## 6. STRIDE", "## 7. LINDDUN"):
        rows = _rows(_section(title))
        header, body = rows[0], [row for row in rows[1:] if row[0] not in {"Element", "Flow"}]
        owner = header.index("Owner")
        assert body
        for row in body:
            assert OWNER.search(row[owner]), row


def test_every_adr_and_epic_named_exists() -> None:
    adrs = {path.name[:8] for path in (ROOT / "docs" / "adr").glob("[0-9][0-9][0-9][0-9]-*.md")}
    for number in set(re.findall(r"ADR-(\d{4})", MODEL)):
        assert number + "-" in {name[:5] for name in adrs}, number
    epics = set(re.findall(r"^\| (E\d{2}) \|", PLAN, flags=re.MULTILINE))
    for epic in set(re.findall(r"\b(E\d{2})(?:-\d{2})?\b", MODEL)):
        assert epic in epics, epic


def test_the_non_defences_are_stated_and_linked_from_the_readme() -> None:
    assert "## 9. What we do not defend against" in MODEL
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/THREAT_MODEL.md#9-what-we-do-not-defend-against" in readme
