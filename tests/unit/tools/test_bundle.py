"""The air-gapped bundle tooling (E39-02): build, manifest, verification and model refusal."""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from datetime import date
from pathlib import Path

import jsonschema
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from tools.bundle import build_bundle as bb
from tools.bundle import verify_bundle as vb

from codekavach.analysis.rules.loader import load_packs
from codekavach.config.models.root import Settings

REPO = Path(__file__).resolve().parents[3]
SCHEMA = json.loads((REPO / "deploy/bundle/MANIFEST.schema.json").read_text(encoding="utf-8"))
BASH = shutil.which("bash") if sys.platform != "win32" else None
needs_bash = pytest.mark.skipif(
    BASH is None or shutil.which("sha256sum") is None, reason="needs bash and sha256sum"
)


def make_wheel(directory: Path, filename: str, licence: str = "MIT") -> Path:
    name, version = filename.split("-")[:2]
    path = directory / filename
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            f"{name}-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
            f"License-Expression: {licence}\n",
        )
    return path


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def wheelhouse(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Synthetic wheels for two platforms and interpreters, their requirements and our wheel."""
    house = tmp_path / "house"
    house.mkdir()
    pure = make_wheel(house, "demo_pure-1.0-py3-none-any.whl", "BSD-3-Clause")
    native = [
        make_wheel(
            house, f"demo_native-2.0-cp{v}-cp{v}-manylinux_2_17_{arch}.manylinux2014_{arch}.whl"
        )
        for v in ("312", "313")
        for arch in ("x86_64", "aarch64")
    ]
    windows = make_wheel(house, "colorama-0.4.6-py2.py3-none-any.whl", "BSD-3-Clause")
    lines = [
        f"demo-pure==1.0 \\\n    --hash=sha256:{sha(pure)}",
        "demo-native==2.0 \\\n" + " \\\n".join(f"    --hash=sha256:{sha(w)}" for w in native),
        f"colorama==0.4.6 ; sys_platform == 'win32' \\\n    --hash=sha256:{sha(windows)}",
    ]
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("# uv export\n" + "\n".join(lines) + "\n", encoding="utf-8")
    ours = tmp_path / "ours"
    ours.mkdir()
    version = bb.project_version(REPO)
    project = make_wheel(ours, f"codekavach-{version}-py3-none-any.whl")
    return house, requirements, project


def stage_mirror(directory: Path) -> Path:
    (directory / "osv").mkdir(parents=True, exist_ok=True)
    payload = directory / "osv" / "PyPI.zip"
    payload.write_bytes(b"synthetic advisories")
    entry = {
        "path": "osv/PyPI.zip",
        "sha256": sha(payload),
        "date": "2026-12-01",
        "notice": "OSV.dev vulnerability data",
    }
    (directory / "snapshot.json").write_text(json.dumps({"files": {"osv:PyPI": entry}}), "utf-8")
    return directory


def build(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path], **extra: object
) -> tuple[Path, vb.BundleManifest]:
    house, requirements, project = wheelhouse
    options: dict[str, object] = {
        "platforms": ["manylinux_2_28_x86_64", "manylinux_2_28_aarch64"],
        "interpreters": ["3.12", "3.13"],
        "wheelhouse": house,
        "requirements": requirements,
        "project_wheel": project,
        "osv_mirror": stage_mirror(tmp_path / "mirror"),
        "today": date(2026, 12, 18),
    }
    options.update(extra)
    manifest = bb.build_bundle(tmp_path / "out", **options)  # type: ignore[arg-type]
    return tmp_path / "out" / f"codekavach-airgapped-{manifest.tool_version}", manifest


def test_the_bundle_holds_every_part_and_its_manifest_validates(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path]
) -> None:
    stage, manifest = build(tmp_path, wheelhouse, include_models=True)
    data = json.loads((stage / "MANIFEST.json").read_text(encoding="utf-8"))
    jsonschema.validate(data, SCHEMA)
    assert data == manifest.to_json()
    assert manifest.interpreters == ("3.12", "3.13")
    assert manifest.platforms == ("manylinux_2_28_x86_64", "manylinux_2_28_aarch64")
    assert manifest.built == "2026-12-18"
    paths = {component.path: component for component in manifest.components}
    for expected in (
        "LICENSE",
        "NOTICE.md",
        "data/SOURCES.yaml",
        "profile/airgapped.toml",
        "install.sh",
        "install.ps1",
        "tools/verify_bundle.py",
        "models/MODELS.json",
        "models/README.txt",
        "sca/snapshot.json",
        "wheels/requirements.txt",
        f"wheels/codekavach-{manifest.tool_version}-py3-none-any.whl",
    ):
        assert expected in paths, expected
    assert any(path.startswith("rules/mit/") for path in paths)
    assert any(path.startswith("fixtures/kavachbank/") for path in paths)
    assert all(component.mode == "bundled" for component in manifest.components)
    osv = paths["sca/osv/PyPI.zip"]
    assert osv.licence == "CC-BY-4.0"
    assert osv.notice == "OSV.dev vulnerability data (snapshot 2026-12-01)"
    assert "retrieved" in (paths["data/SOURCES.yaml"].notice or "")
    assert (
        paths["wheels/cp312-manylinux_2_28_x86_64/demo_pure-1.0-py3-none-any.whl"].licence
        == "BSD-3-Clause"
    )
    assert not any(path.endswith((".gguf", ".safetensors")) for path in paths)
    report = vb.verify_bundle(stage)
    assert report.ok, report.problems
    assert report.checked == len(manifest.components)
    sums = (stage / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert len(sums) == len(manifest.components)


def test_each_wheel_set_has_its_own_wheels(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path]
) -> None:
    stage, _manifest = build(tmp_path, wheelhouse)
    sets = sorted(path.name for path in (stage / "wheels").iterdir() if path.is_dir())
    assert sets == [
        "cp312-manylinux_2_28_aarch64",
        "cp312-manylinux_2_28_x86_64",
        "cp313-manylinux_2_28_aarch64",
        "cp313-manylinux_2_28_x86_64",
    ]
    wheels = sorted(p.name for p in (stage / "wheels/cp313-manylinux_2_28_aarch64").iterdir())
    assert wheels == [
        "demo_native-2.0-cp313-cp313-manylinux_2_17_aarch64.manylinux2014_aarch64.whl",
        "demo_pure-1.0-py3-none-any.whl",
    ]


def test_a_tampered_component_fails_verification(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path]
) -> None:
    stage, _manifest = build(tmp_path, wheelhouse)
    target = stage / "data/SOURCES.yaml"
    target.write_bytes(target.read_bytes().replace(b"2026", b"2025", 1))
    (stage / "rules/extra.yaml").write_text("rules: []\n", encoding="utf-8")
    (stage / "profile/airgapped.toml").unlink()
    problems = vb.verify_bundle(stage).problems
    assert "data/SOURCES.yaml: sha256 does not match the manifest" in problems
    assert "rules/extra.yaml: not listed in MANIFEST.json" in problems
    assert "profile/airgapped.toml: missing" in problems


def test_a_manifest_that_escapes_the_bundle_is_rejected(tmp_path: Path) -> None:
    bad = {
        "bundle_version": 1,
        "tool_version": "1.0.0",
        "built": "2026-11-02",
        "interpreters": ["3.12"],
        "platforms": ["manylinux_2_28_x86_64"],
        "components": [
            {
                "path": "../etc/passwd",
                "sha256": "0" * 64,
                "size": 1,
                "licence": "MIT",
                "mode": "client-installed",
            }
        ],
    }
    (tmp_path / "MANIFEST.json").write_text(json.dumps(bad), encoding="utf-8")
    (problem,) = vb.verify_bundle(tmp_path).problems
    assert "leaves the bundle" in problem
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, SCHEMA)


def test_a_component_that_is_not_bundled_is_reported(tmp_path: Path) -> None:
    engine = tmp_path / "engine.bin"
    engine.write_bytes(b"client engine")
    component = vb.Component(
        "engine.bin", sha(engine), engine.stat().st_size, "AGPL-3.0", "client-installed"
    )
    manifest = vb.BundleManifest("1.0.0", "2026-11-02", ("3.12",), ("any",), (component,))
    (tmp_path / "MANIFEST.json").write_text(manifest.dumps(), encoding="utf-8")
    assert vb.verify_bundle(tmp_path).problems == [
        "engine.bin: distribution mode is client-installed"
    ]


def test_no_osv_snapshot_stops_the_build_unless_waived(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path]
) -> None:
    with pytest.raises(bb.BundleError, match="codekavach sca update"):
        build(tmp_path, wheelhouse, osv_mirror=tmp_path / "nothing")
    stage, manifest = build(tmp_path, wheelhouse, osv_mirror=None, require_osv=False)
    assert not any(c.path.startswith("sca/") for c in manifest.components)
    assert vb.verify_bundle(stage).ok


def test_a_missing_wheel_or_a_wrong_hash_fails_loudly(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path]
) -> None:
    house, requirements, _project = wheelhouse
    pinned = bb.parse_requirements(requirements.read_text(encoding="utf-8"))
    with pytest.raises(
        bb.BundleError, match=r"CPython 3\.12 on musllinux_1_2_x86_64: demo-native==2\.0"
    ):
        bb.select_wheels(pinned, house.glob("*.whl"), "musllinux_1_2_x86_64", "3.12")
    pure = house / "demo_pure-1.0-py3-none-any.whl"
    pure.write_bytes(pure.read_bytes() + b"\0")
    with pytest.raises(bb.BundleError, match="sha256 is not one of the hashes"):
        bb.select_wheels(pinned, house.glob("*.whl"), "manylinux_2_28_x86_64", "3.12")


def test_tag_selection_follows_the_interpreter_platform_and_markers(
    wheelhouse: tuple[Path, Path, Path],
) -> None:
    house, requirements, _project = wheelhouse
    pinned = bb.parse_requirements(requirements.read_text(encoding="utf-8"))
    names = [
        p.name
        for p in bb.select_wheels(pinned, house.glob("*.whl"), "manylinux_2_28_x86_64", "3.12")
    ]
    assert names == [
        "demo_pure-1.0-py3-none-any.whl",
        "demo_native-2.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
    ]
    windows = [r for r in pinned if r.name == "colorama"]
    assert [
        p.name for p in bb.select_wheels(windows, house.glob("*.whl"), "win_amd64", "3.13")
    ] == ["colorama-0.4.6-py2.py3-none-any.whl"]


def test_platform_tags_expand_manylinux_downwards_only() -> None:
    tags = bb.platform_tags("manylinux_2_28_x86_64")
    assert tags[0] == "manylinux_2_28_x86_64"
    assert "manylinux2014_x86_64" in tags
    assert "manylinux1_x86_64" in tags
    assert "manylinux_2_29_x86_64" not in tags
    assert "manylinux2010_aarch64" not in bb.platform_tags("manylinux_2_28_aarch64")
    assert bb.platform_tags("win_amd64") == ["win_amd64"]
    with pytest.raises(bb.BundleError, match=r"CPython 3\.x"):
        bb.supported_tags("win_amd64", "pypy3.10")


def test_requirements_must_be_pinned_and_hashed() -> None:
    with pytest.raises(bb.BundleError, match="not pinned"):
        bb.parse_requirements("requests>=2\n")
    with pytest.raises(bb.BundleError, match="no --hash"):
        bb.parse_requirements("requests==2.32.3\n")


def test_a_model_weight_is_refused_unless_its_checksum_is_listed(tmp_path: Path) -> None:
    weights = tmp_path / "coder.gguf"
    weights.write_bytes(b"synthetic weights")
    listed = vb.ModelWeight(
        "coder", "coder.gguf", "gguf", sha(weights), "Apache-2.0", "ollama pull x"
    )
    assert vb.check_model(weights, [listed]) == listed
    with pytest.raises(ValueError, match="not in the bundle's checksum list"):
        vb.check_model(weights, [])
    pickled = tmp_path / "coder.bin"
    pickled.write_bytes(b"synthetic weights")
    with pytest.raises(ValueError, match="only GGUF or safetensors"):
        vb.check_model(pickled, [listed])


@needs_bash
def test_the_installer_verifies_and_refuses_an_unlisted_weight(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path]
) -> None:
    stage, _manifest = build(tmp_path, wheelhouse, include_models=True)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home")}
    verified = subprocess.run(
        [str(BASH), "install.sh", "--verify"],
        cwd=stage,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verified.returncode == 0, verified.stderr
    weights = tmp_path / "coder.gguf"
    weights.write_bytes(b"synthetic weights")
    refused = subprocess.run(
        [str(BASH), "install.sh", "--model", str(weights)],
        cwd=stage,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode == 1
    assert "is not in models/MODELS.json" in refused.stderr
    assert not (tmp_path / "home/.local/share/codekavach/models").exists()
    (stage / "data/SOURCES.yaml").write_text("changed\n", encoding="utf-8")
    tampered = subprocess.run(
        [str(BASH), "install.sh", "--verify"],
        cwd=stage,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert tampered.returncode != 0


def test_the_verifier_command_line(
    tmp_path: Path, wheelhouse: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    stage, _manifest = build(tmp_path, wheelhouse)
    assert vb.main([str(stage), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    weights = tmp_path / "w.safetensors"
    weights.write_bytes(b"x")
    assert vb.main([str(stage), "--model", str(weights)]) == 1


_hex = st.text("0123456789abcdef", min_size=64, max_size=64)
_component = st.builds(
    vb.Component,
    path=st.lists(
        st.from_regex(r"[a-z0-9_]{1,8}(\.[a-z]{1,4})?", fullmatch=True), min_size=1, max_size=3
    ).map("/".join),
    sha256=_hex,
    size=st.integers(min_value=0, max_value=2**40),
    licence=st.sampled_from(["MIT", "Apache-2.0", "CC-BY-4.0", "NOASSERTION"]),
    mode=st.sampled_from(vb.MODES),
    notice=st.none() | st.text(min_size=1, max_size=40),
)


@given(
    components=st.lists(_component, max_size=6, unique_by=lambda c: c.path),
    interpreters=st.lists(st.sampled_from(["3.12", "3.13"]), min_size=1, unique=True),
)
def test_the_manifest_round_trips_through_json(
    components: list[vb.Component], interpreters: list[str]
) -> None:
    manifest = vb.BundleManifest(
        tool_version="1.0.0",
        built="2026-11-02",
        interpreters=tuple(interpreters),
        platforms=("manylinux_2_28_x86_64",),
        components=tuple(components),
    )
    assert vb.BundleManifest.loads(manifest.dumps()) == manifest
    jsonschema.validate(json.loads(manifest.dumps()), SCHEMA)


@settings(max_examples=40, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    index=st.integers(min_value=0, max_value=2),
    position=st.integers(min_value=0, max_value=63),
    replacement=st.sampled_from("0123456789abcdef"),
)
def test_any_single_character_change_of_a_hash_fails(
    tmp_path: Path, index: int, position: int, replacement: str
) -> None:
    bundle = tmp_path / f"b{index}-{position}-{replacement}"
    bundle.mkdir()
    components = []
    for number in range(3):
        file = bundle / f"part{number}.txt"
        file.write_bytes(f"component {number}".encode())
        components.append(vb.Component(file.name, sha(file), file.stat().st_size, "MIT"))
    original = components[index].sha256
    if original[position] == replacement:
        replacement = "f" if replacement != "f" else "0"
    mutated = original[:position] + replacement + original[position + 1 :]
    components[index] = vb.Component(components[index].path, mutated, components[index].size, "MIT")
    manifest = vb.BundleManifest("1.0.0", "2026-11-02", ("3.12",), ("any",), tuple(components))
    (bundle / "MANIFEST.json").write_text(manifest.dumps(), encoding="utf-8")
    assert vb.verify_bundle(bundle).problems == [
        f"part{index}.txt: sha256 does not match the manifest"
    ]


def test_the_installer_config_loads_the_shipped_rules_and_the_replay_answers(
    tmp_path: Path,
) -> None:
    """install.sh writes a valid config.toml: the wheel's rule packs and the cassettes (#288)."""
    script = (REPO / "deploy" / "bundle" / "install.sh").read_text(encoding="utf-8")
    found = re.search(r"printf '(# Written by the air-gapped installer\.[^']*)'", script)
    assert found is not None
    text = found.group(1).replace("\\n", "\n") % (tmp_path / "kavachbank")
    data = tomllib.loads(text)
    settings = Settings.model_validate({k: v for k, v in data.items() if k != "profile"})
    assert data["profile"] == "airgapped"
    assert settings.engines.rule_paths == []
    assert [pack.id for pack in load_packs(settings)] == ["default"]
    replay = settings.llm.providers["replay"]
    assert replay.kind.value == "replay"
    ps1 = (REPO / "deploy" / "bundle" / "install.ps1").read_text(encoding="utf-8")
    assert "[llm.providers.replay]" in ps1 and "cassette_dir" in ps1
    assert "[engines]" not in ps1
    assert (
        "--provider replay --fail-on none" in script and "--provider replay --fail-on none" in ps1
    )
