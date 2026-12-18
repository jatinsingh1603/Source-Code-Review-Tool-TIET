"""The build-time licence gate of the container images (E39-02, INSIGHTS.md section 6.2 item 3)."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]
DOCKER = ROOT / "deploy" / "docker"
MANIFEST = DOCKER / "licences.toml"

pytestmark = pytest.mark.unit


def _load_gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("licence_gate", DOCKER / "licence_gate.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("licence_gate", module)
    spec.loader.exec_module(module)
    return module


gate = _load_gate()


def _manifest(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "licences.toml"
    path.write_text(body, encoding="utf-8")
    return path


def _present(tmp_path: Path, *names: str) -> Path:
    directory = tmp_path / "present"
    directory.mkdir()
    for name in names:
        (directory / name).touch()
    return directory


SMALL = """
[components.good]
licence = "MIT"
mode = "bundled"
hosted = true
required = true

[components.client]
licence = "AGPL-3.0-only"
mode = "client-installed"
hosted = false

[components.local-only]
licence = "Apache-2.0"
mode = "bundled"
hosted = false
"""


def test_a_bundled_component_is_accepted(tmp_path: Path) -> None:
    manifest = gate.load_manifest(_manifest(tmp_path, SMALL))
    assert gate.check(manifest, ["good"], require=True) == []


def test_a_client_installed_component_is_rejected(tmp_path: Path) -> None:
    manifest = gate.load_manifest(_manifest(tmp_path, SMALL))
    problems = gate.check(manifest, ["good", "client"])
    assert len(problems) == 1
    assert problems[0].startswith("client: present in the image but its mode is client-installed")


def test_a_hosted_false_component_is_rejected_only_in_the_hosted_variant(tmp_path: Path) -> None:
    manifest = gate.load_manifest(_manifest(tmp_path, SMALL))
    assert gate.check(manifest, ["good", "local-only"], variant="standard") == []
    problems = gate.check(manifest, ["good", "local-only"], variant="hosted")
    assert problems == ["local-only: hosted = false (Apache-2.0) but this is the hosted variant"]


def test_an_unknown_component_is_rejected(tmp_path: Path) -> None:
    manifest = gate.load_manifest(_manifest(tmp_path, SMALL))
    problems = gate.check(manifest, ["good", "mystery"])
    assert problems == ["mystery: present in the image but has no entry in the licence manifest"]


def test_a_missing_required_component_fails_only_with_require(tmp_path: Path) -> None:
    manifest = gate.load_manifest(_manifest(tmp_path, SMALL))
    assert gate.check(manifest, []) == []
    assert gate.check(manifest, [], require=True) == [
        "good: required component missing from the image"
    ]


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ('licence = ""\nmode = "bundled"\nhosted = true', "licence must be an SPDX expression"),
        ('licence = "MIT"\nmode = "shipped"\nhosted = true', "mode must be one of"),
        ('licence = "MIT"\nmode = "bundled"\nhosted = "yes"', "hosted must be true or false"),
        (
            'licence = "MIT"\nmode = "client-installed"\nhosted = true\nrequired = true',
            "a required component must be bundled",
        ),
    ],
)
def test_a_malformed_entry_is_refused(tmp_path: Path, entry: str, message: str) -> None:
    with pytest.raises(gate.ManifestError, match=message):
        gate.load_manifest(_manifest(tmp_path, f"[components.bad]\n{entry}\n"))


def test_the_cli_fails_the_build_and_names_the_problem(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = _manifest(tmp_path, SMALL)
    present = _present(tmp_path, "good", "client")
    rc = gate.main(["--manifest", str(manifest), "--present", str(present)])
    assert rc == 1
    assert "client: present in the image" in capsys.readouterr().err


def test_the_cli_writes_the_accepted_list(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path, SMALL)
    present = _present(tmp_path, "good")
    out = tmp_path / "out" / "accepted.txt"
    argv = ["--manifest", str(manifest), "--present", str(present), "--require", "--out", str(out)]
    assert gate.main([*argv, "--variant", "hosted"]) == 0
    assert out.read_text(encoding="utf-8").splitlines()[1] == "good\tMIT\tbundled"


def test_the_shipped_manifest_parses_and_names_the_required_minimum() -> None:
    manifest = gate.load_manifest(MANIFEST)
    required = {name for name, component in manifest.items() if component.required}
    assert required == {"codekavach", "tree-sitter-grammars", "rules-mit", "opengrep"}
    # AGPL and source-available tools are known but never bundled, and never hosted.
    for name in ("trufflehog", "brakeman", "bearer", "codeql"):
        assert manifest[name].mode != "bundled"
        assert manifest[name].hosted is False


def _markers(dockerfile: str) -> set[str]:
    """Component names an image's stages mark present (``touch .../present/<name>`` and helpers)."""
    import re  # noqa: PLC0415

    text = (DOCKER / dockerfile).read_text(encoding="utf-8")
    found = set(re.findall(r"/licence-gate/present/([a-z0-9-]+)", text))
    # The batched `cd /licence-gate/present; touch a b c` form.
    for names in re.findall(r"cd /licence-gate/present; \\\n\s+touch ([a-z0-9 -]+)", text):
        found.update(names.split())
    # The py-engines helper: `add <name> ...` marks <name>.
    found.update(re.findall(r"then add ([a-z0-9-]+) ", text))
    found.update(re.findall(r"^\s+add ([a-z0-9-]+) \"", text, re.MULTILINE))
    return found


@pytest.mark.parametrize("dockerfile", ["Dockerfile.cli", "Dockerfile.full"])
def test_every_marked_component_passes_the_gate_in_both_variants(dockerfile: str) -> None:
    manifest = gate.load_manifest(MANIFEST)
    present = sorted(_markers(dockerfile))
    assert "codekavach" in present
    require = dockerfile == "Dockerfile.full"
    for variant in ("standard", "hosted"):
        assert gate.check(manifest, present, variant=variant, require=require) == []


def test_the_full_image_marks_every_engine_it_installs() -> None:
    present = _markers("Dockerfile.full")
    expected = {
        "bandit", "detect-secrets", "checkov", "zizmor", "eslint-plugin-security",
        "eslint-plugin-no-unsanitized", "nodejs", "opengrep", "gitleaks", "osv-scanner",
        "syft", "grype",
    }  # fmt: skip
    assert expected <= present


def test_the_runtime_stage_depends_on_the_gate() -> None:
    for dockerfile in ("Dockerfile.cli", "Dockerfile.full"):
        runtime = (DOCKER / dockerfile).read_text(encoding="utf-8").split("AS runtime", 1)[1]
        assert "COPY --from=licence-gate /licence-gate/accepted.txt" in runtime, dockerfile
