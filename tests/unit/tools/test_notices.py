"""``NOTICE.md`` names everything shipped, with the wording its publisher asks for."""

import json
import re
import shutil
from importlib.metadata import distributions
from pathlib import Path

import pytest
import yaml
from tools.release import notices

ROOT = Path(__file__).resolve().parents[3]


def _written(tmp_path: Path) -> tuple[Path, str]:
    """A tree with the committed notice and what it is made from, except ``node_modules``."""
    for name in (
        "NOTICE.md",
        "ui/package-lock.json",
        "data/cwe/mitre.json",
        "tools/release/third_party.toml",
    ):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, tmp_path / name)
    shutil.copytree(
        ROOT / "src/codekavach/server/static", tmp_path / "src/codekavach/server/static"
    )
    head, texts = notices.render(tmp_path)
    assert texts is None
    return tmp_path, head


def test_the_committed_notice_is_current() -> None:
    head, texts = notices.render()
    assert notices.problems(ROOT, head, texts) == []


def test_the_licence_of_mitre_is_repeated_word_for_word() -> None:
    catalogue = json.loads((ROOT / "data/cwe/mitre.json").read_text(encoding="utf-8"))
    text = (ROOT / "NOTICE.md").read_text(encoding="utf-8")
    assert catalogue["copyright"] in text
    assert catalogue["licence"] in text


def test_every_source_of_the_cwe_and_owasp_tables_has_a_notice() -> None:
    sources = yaml.safe_load((ROOT / "data/SOURCES.yaml").read_text(encoding="utf-8"))
    data = (ROOT / "NOTICE.md").read_text(encoding="utf-8").split("\n## Code in", 1)[0]
    used = {
        source
        for table, names in sources["tables"].items()
        if table.startswith(("data/cwe/", "data/taxonomy/"))
        for source in names
    }
    words = {"cwe": "CWE", "capec": "CAPEC", "cvss": "CVSS", "owasp": "OWASP"}
    assert used
    for source in used:
        assert words[re.split(r"[-]", source)[0]] in data, source


def test_a_new_dashboard_package_or_licence_makes_the_check_fail(tmp_path: Path) -> None:
    root, head = _written(tmp_path)
    assert notices.problems(root, head, None) == []
    path = root / "ui/package-lock.json"
    lock = json.loads(path.read_text(encoding="utf-8"))
    lock["packages"]["node_modules/new-one"] = {"version": "1.0.0", "license": "ISC"}
    path.write_text(json.dumps(lock), encoding="utf-8")
    changed, no_text = notices.problems(root, notices.render(root)[0], None)
    assert "+ | new-one | ISC |" in changed
    assert no_text == "no licence text for new-one"


@pytest.mark.parametrize("licence", ["AGPL-3.0-only", None])
def test_a_dashboard_package_the_policy_refuses_stops_it(
    tmp_path: Path, licence: str | None
) -> None:
    root, _ = _written(tmp_path)
    path = root / "ui/package-lock.json"
    lock = json.loads(path.read_text(encoding="utf-8"))
    lock["packages"]["node_modules/new-one"] = {"version": "1.0.0", "license": licence}
    path.write_text(json.dumps(lock), encoding="utf-8")
    with pytest.raises(notices.NoticeError, match="new-one"):
        notices.render(root)


def test_an_edited_licence_text_is_noticed(tmp_path: Path) -> None:
    root, head = _written(tmp_path)
    committed = (root / "NOTICE.md").read_text(encoding="utf-8")
    texts = notices.TEXTS_HEADING + committed.split(notices.TEXTS_HEADING, 1)[1].rstrip("\n")
    assert notices.problems(root, head, texts) == []
    edited = committed.replace("Permission is hereby granted, free of charge", "Permission is")
    (root / "NOTICE.md").write_text(edited, encoding="utf-8")
    assert notices.problems(root, head, texts) == [
        "the licence texts of the dashboard's packages changed"
    ]


def test_a_python_package_without_known_terms_is_an_error() -> None:
    assert notices.python_packages(
        {"only-on-windows": "MIT"}, export="only-on-windows==1\n", distributions=[]
    ) == {"only-on-windows": "MIT"}
    with pytest.raises(notices.NoticeError, match="unheard-of"):
        notices.python_packages({}, export="unheard-of==1\n", distributions=distributions())
