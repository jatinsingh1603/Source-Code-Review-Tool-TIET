"""The tools that prepare, build, describe and check a release (E39-01)."""

import base64
import datetime
import json
import os
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from spdx_tools.spdx.parser.parse_anything import parse_file
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document
from tools.dev.release_gate import RefusedError, check_changelog, check_version, notes
from tools.release import build as building
from tools.release import homebrew, prepare, sbom, verify

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = ROOT / "tests" / "golden" / "release"
DAY = datetime.date(2026, 12, 24)
PURLS = {"rich": "pkg:pypi/rich@", "react": "pkg:npm/react@"}


def _git(repo: Path, *arguments: str) -> str:
    return subprocess.run(
        [shutil.which("git") or "git", *arguments],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip


def _commit(repo: Path) -> None:
    if not (repo / ".git").exists():
        _git(repo, "init", "-q")
        _git(repo, "config", "user.email", "release@example.invalid")
        _git(repo, "config", "user.name", "Release Test")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "state")


# prepare


@pytest.fixture
def versioned(tmp_path: Path) -> Path:
    """A repository with every file that carries the version, as they are here."""
    repo = tmp_path / "repo"
    for name in {*prepare.BUILD, *prepare._PACKAGE, *prepare._RELEASE, "CHANGELOG.md"}:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, repo / name)
    (repo / "changelog.d").mkdir()
    (repo / "changelog.d" / "README.md").write_text("How to write one.\n", encoding="utf-8")
    (repo / "changelog.d" / "12.added.md").write_text("A new command.\n", encoding="utf-8")
    _commit(repo)
    return repo


def _numbers(repo: Path) -> dict[str, set[str]]:
    import re  # noqa: PLC0415

    tables = [*prepare.BUILD.items(), *prepare._PACKAGE.items(), *prepare._RELEASE.items()]
    return {
        f"{name} {pattern[:16]}": set(
            re.findall(pattern, (repo / name).read_text(encoding="utf-8"), re.MULTILINE)
        )
        for name, pattern in tables
    }


def test_preparing_a_release_leaves_only_the_sign_off_to_people(versioned: Path) -> None:
    assert prepare.prepare(versioned, "7.0.0", development=False, day=DAY) == "7.0.0"
    assert all(found == {"7.0.0"} for found in _numbers(versioned).values())
    check_version("v7.0.0", repo=versioned)
    check_changelog("v7.0.0", repo=versioned)
    assert notes("v7.0.0", repo=versioned).endswith("- A new command. (#12)")
    assert "## [7.0.0] - 2026-12-24" in (versioned / "CHANGELOG.md").read_text(encoding="utf-8")
    project = (versioned / "pyproject.toml").read_text(encoding="utf-8")
    assert "Development Status :: 5 - Production/Stable" in project
    assert _git(versioned, "tag", "--list") == ""


def test_only_the_version_of_this_package_changes_in_the_lock_files(versioned: Path) -> None:
    before = {
        n: (versioned / n).read_text(encoding="utf-8") for n in ("uv.lock", "ui/package-lock.json")
    }
    prepare.prepare(versioned, "7.0.0", development=False, day=DAY)
    for name, text in before.items():
        old, new = text.splitlines(), (versioned / name).read_text(encoding="utf-8").splitlines()
        changed = [b for a, b in zip(old, new, strict=True) if a != b]
        assert changed and all("7.0.0" in line for line in changed)
        assert len(changed) == (1 if name == "uv.lock" else 2)


def test_a_candidate_and_a_development_version(versioned: Path) -> None:
    assert prepare.prepare(versioned, "7.0.0-rc.1", development=False, day=DAY) == "7.0.0rc1"
    check_version("v7.0.0-rc.1", repo=versioned)
    text = (versioned / "pyproject.toml").read_text(encoding="utf-8")
    assert "Development Status :: 4 - Beta" in text
    _commit(versioned)
    assert prepare.prepare(versioned, "7.1.0", development=True, day=DAY) == "7.1.0.dev0"
    assert {"7.1.0.dev0"} in _numbers(versioned).values()
    assert "7.1.0" not in (versioned / "CHANGELOG.md").read_text(encoding="utf-8")


def test_it_refuses_a_bad_version_a_changed_tree_and_a_second_run(versioned: Path) -> None:
    with pytest.raises(RefusedError, match="not a version"):
        prepare.prepare(versioned, "seven", development=False, day=DAY)
    prepare.prepare(versioned, "7.0.0", development=False, day=DAY)
    with pytest.raises(RefusedError, match="uncommitted"):
        prepare.prepare(versioned, "7.0.1", development=False, day=DAY)
    _commit(versioned)
    with pytest.raises(RefusedError, match="already"):
        prepare.prepare(versioned, "7.0.0", development=False, day=DAY)


# what may be in an archive


@pytest.mark.parametrize(
    "name",
    [
        ".codekavach/codekavach.db",
        "codekavach/rules/python/.codekavach/ledger/scan_1",
        "fixtures/kavachbank/.codekavach/vault/vault.db",
        "src/codekavach/vault.db",
        "data/server.db",
        "codekavach/data/scan.vault",
        "tests/scan.ledger.jsonl",
        "codekavach-report/report.html",
        "src/codekavach/server.key",
        "docs/examples/.env",
        "codekavach.local.toml",
    ],
)
def test_the_data_of_a_scan_or_a_secret_is_recognised(name: str) -> None:
    assert building.private(["src/codekavach/cli/app.py", name]) == [name]


def _archives(directory: Path, extra: str | None = None) -> tuple[Path, Path]:
    """A small wheel and source archive that say what they need."""
    directory.mkdir(parents=True, exist_ok=True)
    metadata = "Metadata-Version: 2.4\nName: codekavach\nVersion: 7.0.0\nRequires-Dist: rich>=15\n"
    wheel = directory / "codekavach-7.0.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("codekavach-7.0.0.dist-info/METADATA", metadata)
        if extra:
            archive.writestr(extra, "x")
    text = directory / "PKG-INFO"
    text.write_text(metadata, encoding="utf-8")
    sdist = directory / "codekavach-7.0.0.tar.gz"
    with tarfile.open(sdist, "w:gz") as tar:
        tar.add(text, "codekavach-7.0.0/PKG-INFO")
    text.unlink()
    return wheel, sdist


def test_an_archive_with_a_vault_is_refused(tmp_path: Path) -> None:
    for path in _archives(tmp_path / "clean"):
        building.refuse_private(path)
    wheel, _ = _archives(tmp_path / "bad", "codekavach/rules/.codekavach/vault/vault.db")
    with pytest.raises(building.BuildError, match="private data"):
        building.refuse_private(wheel)


# the bill of materials


def _bill(directory: Path, spec: sbom.Spec = "cyclonedx") -> dict[str, Any]:
    files = _archives(directory)
    data: dict[str, Any] = sbom.document(sbom.contents(), files, "7.0.0", spec, 1_766_000_000)
    return data


def test_the_bill_lists_every_package_of_the_notice_once_and_validates(tmp_path: Path) -> None:
    data = _bill(tmp_path)
    assert JsonStrictValidator(SchemaVersion.V1_5).validate_str(json.dumps(data)) is None
    names = [component["name"] for component in data["components"]]
    from tools.release.notices import dashboard_packages  # noqa: PLC0415

    assert set(dashboard_packages(ROOT)) <= set(names)
    for name, purl in PURLS.items():
        assert any(c["name"] == name and c["purl"].startswith(purl) for c in data["components"])
    assert len({c["bom-ref"] for c in data["components"]}) == len(names)
    assert "pytest" not in names
    assert "vite" not in names
    assert all(c["licenses"] for c in data["components"])
    root = next(d for d in data["dependencies"] if d["ref"] == "root")
    assert any(ref.startswith("pkg:pypi/typer@") for ref in root["dependsOn"])
    assert _bill(tmp_path / "again")["serialNumber"].startswith("urn:uuid:")


def test_the_same_files_give_the_same_document(tmp_path: Path) -> None:
    files = _archives(tmp_path)
    graph = sbom.contents()
    for spec in ("cyclonedx", "spdx"):
        first, second = (
            sbom.document(graph, files, "7.0.0", spec, 1_766_000_000) for _ in range(2)
        )
        assert first == second


def test_the_spdx_document_validates(tmp_path: Path) -> None:
    path = tmp_path / "codekavach.spdx.json"
    path.write_text(json.dumps(_bill(tmp_path / "files", "spdx")), encoding="utf-8")
    assert validate_full_spdx_document(parse_file(str(path))) == []


# checking a release


@pytest.fixture
def release(tmp_path: Path) -> dict[str, Path]:
    """The files of a release, with the attestation of a workflow for them."""
    directory = tmp_path / "release"
    wheel, _ = _archives(directory)
    bill = directory / verify.SBOM
    bill.write_text(json.dumps(_bill(directory)), encoding="utf-8")
    manifest = building.write_manifest(directory)
    statement = {"subject": [{"name": wheel.name, "digest": {"sha256": building.sha256(wheel)}}]}
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    provenance = tmp_path / "provenance.sigstore.jsonl"
    provenance.write_text(json.dumps({"dsseEnvelope": {"payload": payload}}) + "\n", "utf-8")
    return {"artefact": wheel, "manifest": manifest, "sbom": bill, "provenance": provenance}


@pytest.fixture
def gh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A ``gh`` that writes down what it is asked, and accepts it."""
    folder = tmp_path / "bin"
    folder.mkdir()
    asked = tmp_path / "asked"
    (folder / "gh").write_text(f'#!/bin/sh\necho "$@" > "{asked}"\n', encoding="utf-8")
    (folder / "gh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")
    return asked


def _failing(files: dict[str, Path]) -> list[str]:
    report = verify.verify(
        files["artefact"], manifest=files["manifest"], sbom=files["sbom"],
        provenance=files["provenance"], repository="owner/name",
    )  # fmt: skip
    found = [check.name for check in report.checks if check.problem]
    assert report.ok == (not found)
    return found


def test_a_release_as_it_was_built_passes(release: dict[str, Path], gh: Path) -> None:
    assert _failing(release) == []
    asked = gh.read_text(encoding="utf-8")
    assert "attestation verify" in asked
    assert "--repo owner/name" in asked
    assert "--signer-workflow owner/name/.github/workflows/release.yml" in asked
    assert (ROOT / verify.WORKFLOW).is_file()


def test_an_altered_artefact_is_noticed(release: dict[str, Path], gh: Path) -> None:
    with zipfile.ZipFile(release["artefact"], "a") as archive:
        archive.writestr("codekavach/extra.py", "x = 1\n")
    assert _failing(release) == ["digest", "bill of materials", "provenance"]


def test_an_attestation_for_other_files_is_noticed(release: dict[str, Path], gh: Path) -> None:
    statement = {"subject": [{"name": "other", "digest": {"sha256": "0" * 64}}]}
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    release["provenance"].write_text(json.dumps({"dsseEnvelope": {"payload": payload}}), "utf-8")
    assert _failing(release) == ["provenance"]


def test_a_bill_that_lacks_a_package_is_noticed(release: dict[str, Path], gh: Path) -> None:
    data = json.loads(release["sbom"].read_text(encoding="utf-8"))
    data["components"] = [c for c in data["components"] if c["name"] != "rich"]
    release["sbom"].write_text(json.dumps(data), encoding="utf-8")
    assert _failing(release) == ["bill of materials"]


def test_a_signature_that_cannot_be_checked_is_not_passed_over(
    release: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert _failing(release) == ["signature"]


def test_the_command_line_checks_a_directory(
    release: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert verify.main([str(release["artefact"].parent)]) == 0
    release["manifest"].write_text("", encoding="utf-8")
    assert verify.main([str(release["artefact"].parent)]) == 1
    assert "digest: FAIL" in capsys.readouterr().out
    (tmp_path / "empty").mkdir()
    assert verify.main([str(tmp_path / "empty")]) == 1


def test_the_digests_are_those_sha256sum_reads(release: dict[str, Path]) -> None:
    done = subprocess.run(
        ["sha256sum", "--check", "--strict", building.MANIFEST],  # noqa: S607
        cwd=release["manifest"].parent, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert len(done.stdout.splitlines()) == 3


# Homebrew


def test_the_committed_formula_is_what_the_tool_writes() -> None:
    committed = (ROOT / homebrew.COMMITTED).read_text(encoding="utf-8")
    assert committed == homebrew.render_formula(None, None, None)
    assert "sha256" not in committed


def test_the_formula_of_a_release_matches_the_recorded_one(tmp_path: Path) -> None:
    _, sdist = _archives(tmp_path)
    assert homebrew.main([str(tmp_path), "--tag", "v7.0.0"]) == 0
    written = (tmp_path / "codekavach.rb").read_text(encoding="utf-8")
    digest = building.sha256(sdist)
    assert digest in written
    recorded = GOLDEN / "codekavach.rb"
    text = written.replace(digest, "0" * 64)
    if os.environ.get("CODEKAVACH_UPDATE_SNAPSHOTS") == "1":
        recorded.write_text(text, encoding="utf-8")
    assert text == recorded.read_text(encoding="utf-8")
    assert homebrew.main([str(tmp_path), "--tag", "v7.0.1"]) == 1
    with pytest.raises(ValueError, match="needs the address"):
        homebrew.render_formula("https://example.invalid/x.tar.gz", None, "7.0.0")


@pytest.mark.skipif(shutil.which("ruby") is None, reason="ruby reads the formula")
def test_the_formula_is_valid_ruby() -> None:
    for path in (ROOT / homebrew.COMMITTED, GOLDEN / "codekavach.rb"):
        subprocess.run(
            [shutil.which("ruby") or "ruby", "-c", str(path)], check=True, capture_output=True
        )


def test_the_formula_installs_what_the_lock_file_names() -> None:
    text = (ROOT / homebrew.COMMITTED).read_text(encoding="utf-8")
    assert '"uv", "sync", "--frozen"' in text
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    sdist = pyproject.split("[tool.hatch.build.targets.sdist]", 1)[1].split("\n[", 1)[0]
    assert '"/uv.lock"' in sdist
