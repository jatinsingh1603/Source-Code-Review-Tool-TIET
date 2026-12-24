"""The share of findings that no model can be shown is counted from the scan itself (#253)."""

import hashlib
import json
import tarfile
from pathlib import Path

import pytest
from tools.research import review_reach
from tools.research.review_reach import PROJECTS, Project, markdown, reach, run

from codekavach.core.models import Candidate, CandidateKind, Language
from tests.support.factories import make_candidate, make_location

COMMIT = "a" * 40
SQL = "db.execute('SELECT a FROM t WHERE id = ' + request.args['id'])\n"
FILES = {
    "app/ledger.py": f"import sqlite3\nfrom flask import request\n\n\ndef show(db):\n    {SQL}",
    "deploy/pod.yaml": (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: ledger}\nspec:\n  containers:\n"
        "    - name: api\n      image: ledger/api:latest\n"
        "      securityContext: {privileged: true}\n"
    ),
}


def test_findings_without_code_and_settled_ones_are_not_counted() -> None:
    def finding(
        number: int, path: str, kind: CandidateKind = CandidateKind.VULNERABILITY
    ) -> Candidate:
        return make_candidate(
            id=f"cand_{number:026d}",
            locations=(make_location(path=path),),
            taint_path=None,
            kind=kind,
        )

    found = [
        finding(1, "a.py"),
        finding(2, "b.md"),
        finding(3, "Dockerfile"),
        finding(4, "c.py", CandidateKind.SECRET),
        finding(5, "d.py"),
    ]
    ids = [str(each.id) for each in found]
    failures = {
        ids[1]: "privacy_slice_language",
        ids[3]: "privacy_slice_failed",
        ids[4]: "finding_suppressed",
    }
    figures = reach(found, failures, [ids[0]])
    assert figures["findings"] == 3
    assert (figures["blocked"]["count"], figures["blocked"]["of"]) == (2, 3)
    assert figures["forms"] == {"Dockerfile": 1, "md": 1, "py": 1}
    assert figures["reasons"] == {
        "no_answer": {"Dockerfile": 1},
        "privacy_slice_language": {"md": 1},
    }


def test_a_project_is_scanned_from_its_verified_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / f"ledger-{COMMIT}"
    for name, text in FILES.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")
    archives = tmp_path / "archives"
    archives.mkdir()
    archive = archives / f"{COMMIT}.tar.gz"
    with tarfile.open(archive, "w:gz") as packed:
        packed.add(folder, folder.name)
    data = archive.read_bytes()
    project = Project(
        "ledger",
        "https://example.org/a/ledger",
        COMMIT,
        "MIT",
        (Language.PYTHON,),
        len(data),
        hashlib.sha256(data).hexdigest(),
    )
    monkeypatch.setattr(review_reach, "LEVELS", ("L2", "L3"))  # one scan after the other
    out = tmp_path / "out"
    results = run([project], out, archives)
    entry = results["projects"]["ledger"]["levels"]["L3"]
    assert {"py", "yaml"} <= set(entry["forms"])
    assert entry["blocked"]["count"] == 0 and entry["reasons"] == {}, "both kinds are shown"
    text = (out / "summary.md").read_text(encoding="utf-8")
    assert text == markdown(json.loads((out / "results.json").read_text(encoding="utf-8")))
    assert "None was blocked." in text
    assert "SELECT" not in text + (out / "results.json").read_text(encoding="utf-8")

    archive.write_bytes(data + b"x")
    with pytest.raises(Exception, match="does not match its pinned checksum"):
        run([project], out, archives)


def test_the_projects_are_pinned_and_have_a_licence() -> None:
    assert len({project.name for project in PROJECTS}) == 3
    for project in PROJECTS:
        assert len(project.commit) == 40 and len(project.sha256) == 64 and project.licence
        assert project.commit in project.spec().artefacts[0].url
