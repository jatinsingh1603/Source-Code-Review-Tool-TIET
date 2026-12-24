"""Hygiene of the three container images, read from the Dockerfiles (E39-02).

No container runtime is needed: every property is parsed from the files. The integration test
that builds the slim image and inspects its configuration skips when docker is absent.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DOCKER = ROOT / "deploy" / "docker"
IMAGES = ("Dockerfile.cli", "Dockerfile.full", "Dockerfile.server")
OCI_LABELS = ("source", "revision", "version", "licenses")

pytestmark = pytest.mark.unit


def docker_daemon_available() -> bool:
    """True when a docker CLI is installed and its daemon answers (the CLI alone is not enough)."""
    docker = shutil.which("docker")
    if docker is None:
        return False
    try:
        probe = subprocess.run(
            [docker, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, timeout=20, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


def _text(name: str) -> str:
    return (DOCKER / name).read_text(encoding="utf-8")


def _runtime(name: str) -> str:
    return _text(name).split("AS runtime", 1)[1]


def _instructions(text: str) -> list[str]:
    """The instructions of a Dockerfile with continuation lines joined and comments dropped."""
    joined: list[str] = []
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not current and (not line or line.startswith("#")):
            continue
        current += " " + line.removesuffix("\\").strip() if current else line.removesuffix("\\")
        if not line.endswith("\\"):
            joined.append(current.strip())
            current = ""
    return joined


@pytest.mark.parametrize("name", IMAGES)
def test_every_base_is_pinned_by_digest_with_its_tag_in_a_comment(name: str) -> None:
    lines = _text(name).splitlines()
    pinned = 0
    for index, line in enumerate(lines):
        match = re.match(r"^ARG \w+_IMAGE=(\S+)@sha256:[0-9a-f]{64}$", line)
        if match:
            pinned += 1
            assert lines[index - 1] == f"# {match.group(1)}", f"{name}: no tag comment for {line}"
        elif re.match(r"^ARG \w+_IMAGE=", line):
            pytest.fail(f"{name}: unpinned base {line}")
    assert pinned >= 2
    for base in re.findall(r"^FROM (\S+)", _text(name), re.MULTILINE):
        assert base.startswith("${"), f"{name}: FROM {base} bypasses the pinned ARG"


@pytest.mark.parametrize("name", IMAGES)
def test_the_runtime_is_non_root_without_a_toolchain(name: str) -> None:
    runtime = _runtime(name)
    assert re.search(r"^USER 10001:10001$", runtime, re.MULTILINE)
    for tool in ("build-essential", "gcc", "g++", "make ", "clang"):
        assert tool not in runtime, f"{name}: {tool} in the final stage"


@pytest.mark.parametrize("name", IMAGES)
def test_the_runtime_sets_the_telemetry_free_defaults(name: str) -> None:
    runtime = _runtime(name)
    assert "DO_NOT_TRACK=1" in runtime
    assert "HF_HUB_DISABLE_TELEMETRY=1" in runtime


@pytest.mark.parametrize("name", IMAGES)
def test_the_runtime_carries_the_oci_labels(name: str) -> None:
    runtime = _runtime(name)
    for label in OCI_LABELS:
        assert f"org.opencontainers.image.{label}=" in runtime, f"{name}: no {label} label"


@pytest.mark.parametrize("name", IMAGES)
def test_every_writable_path_is_a_declared_volume(name: str) -> None:
    runtime = _runtime(name)
    volumes = re.findall(r"^VOLUME (\[.*\])$", runtime, re.MULTILINE)
    assert len(volumes) == 1
    declared = set(json.loads(volumes[0]))
    assert "/tmp" in declared
    home = re.search(r"HOME=(/\w+)", runtime)
    assert home is not None
    assert home.group(1) in declared, f"{name}: HOME {home.group(1)} is not a volume"


@pytest.mark.parametrize("name", IMAGES)
def test_no_package_manager_cache_is_left_behind(name: str) -> None:
    for instruction in _instructions(_text(name)):
        if instruction.startswith("RUN") and "apt-get install" in instruction:
            assert "rm -rf /var/lib/apt/lists/*" in instruction, f"{name}: {instruction[:80]}"
            assert "--no-install-recommends" in instruction
        if instruction.startswith("RUN") and re.search(
            r"\b(uv|npm) (sync|pip|install|ci)\b", instruction
        ):
            # uv and npm caches live in BuildKit cache mounts, never in a layer.
            assert "--mount=type=cache" in instruction, f"{name}: {instruction[:80]}"


def test_the_slim_image_runs_the_cli_as_its_entrypoint() -> None:
    runtime = _runtime("Dockerfile.cli")
    assert 'ENTRYPOINT ["codekavach"]' in runtime
    assert "--extra" not in _text("Dockerfile.cli"), "the slim image installs no optional extra"


def test_the_full_image_ships_the_reports_extra_and_the_kavachbank_sample() -> None:
    text = _text("Dockerfile.full")
    assert "--extra reports" in text
    assert "--extra server" not in text
    runtime = _runtime("Dockerfile.full")
    for path in ("rules", "fixtures/kavachbank"):
        assert f"COPY {path} " in runtime


def test_the_server_image_has_the_server_extra_and_an_http_healthcheck() -> None:
    text = _text("Dockerfile.server")
    assert "--extra server" in text
    healthcheck = _runtime("Dockerfile.server").split("HEALTHCHECK", 1)[1].split("\n\n", 1)[0]
    assert "urllib.request" in healthcheck
    assert "codekavach" not in healthcheck, "the health check must not start the CLI"


def test_the_digest_refresh_covers_every_image() -> None:
    script = (DOCKER / "refresh-digests.sh").read_text(encoding="utf-8")
    assert '"${DIR}"/Dockerfile.*' in script
    assert not (DOCKER / "Dockerfile").exists(), "the server image is Dockerfile.server"


@pytest.mark.integration
@pytest.mark.skipif(
    not docker_daemon_available(), reason="no container runtime (docker daemon) available"
)
def test_the_slim_image_builds_and_reports_its_version() -> None:  # pragma: no cover - needs docker
    tag = "codekavach-cli:test"
    build = ["docker", "build", "-q", "-f", str(DOCKER / "Dockerfile.cli"), "-t", tag, str(ROOT)]
    subprocess.run(build, check=True, timeout=1800)
    version = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", tag, "--version"],  # noqa: S607
        check=True, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert version.stdout.startswith("codekavach ")
    inspect = subprocess.run(
        ["docker", "image", "inspect", tag],  # noqa: S607
        check=True, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    config = json.loads(inspect.stdout)[0]["Config"]
    assert config["User"] == "10001:10001"
    assert "DO_NOT_TRACK=1" in config["Env"]
    assert "HF_HUB_DISABLE_TELEMETRY=1" in config["Env"]
    for label in OCI_LABELS:
        assert f"org.opencontainers.image.{label}" in config["Labels"]


def test_the_images_workflow_pins_every_action_and_pushes_on_tags_only() -> None:
    import yaml  # noqa: PLC0415

    path = ROOT / ".github" / "workflows" / "images.yml"
    text = path.read_text(encoding="utf-8")
    uses = re.findall(r"^\s*-?\s*uses: (\S+)", text, re.MULTILINE)
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), ref
    workflow = yaml.safe_load(text)
    triggers = workflow[True]  # PyYAML reads the bare key `on` as True
    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"] == {"tags": ["v*"]}
    job = workflow["jobs"]["image"]
    entries = job["strategy"]["matrix"]["include"]
    built = {(entry["image"], entry["package"], entry["variant"]) for entry in entries}
    assert built == {
        ("server", "codekavach", "standard"),
        ("cli", "codekavach-cli", "standard"),
        ("full", "codekavach-full", "standard"),
        ("full", "codekavach-full", "hosted"),
    }
    assert all((DOCKER / f"Dockerfile.{entry['image']}").is_file() for entry in entries)
    build = next(step for step in job["steps"] if step.get("id") == "build")["with"]
    assert build["platforms"] == "linux/amd64,linux/arm64"
    assert build["sbom"] is True


@pytest.mark.parametrize("name", ["Dockerfile.full", "Dockerfile.server"])
def test_an_image_that_writes_reports_can_sign_them_and_fill_a_word_template(name: str) -> None:
    installs = [line for line in _instructions(_text(name)) if "uv sync" in line]
    assert installs
    for line in installs:
        extras = set(re.findall(r"--extra ([a-z-]+)", line))
        assert {"reports", "report-signing", "report-docx-template"} <= extras
