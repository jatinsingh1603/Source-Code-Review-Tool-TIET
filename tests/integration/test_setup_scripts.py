"""``setup.sh`` and ``setup.ps1``: the first command a new user runs (#11).

The scripts run for real against a throw-away checkout. ``docker`` and ``uv`` are stand-ins on
``PATH`` that record their arguments and start a small HTTP server where the product would start
its own, so every step of the scripts themselves is exercised without a build. CI runs them once
more against the real tools (job ``setup-scripts``).
"""

import os
import re
import shutil
import socket
import stat
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from codekavach.server.auth.passwords import FORMER_DEFAULT_PASSWORD

ROOT = Path(__file__).resolve().parents[2]
FIRST_PASSWORD = "stand-in-first-password"
KEY = "stand-in-model-key"

pytestmark = [
    pytest.mark.allow_hosts(["127.0.0.1"]),
    pytest.mark.slow,
    pytest.mark.timeout(400),  # several runs of a script, each of which starts a server
    pytest.mark.skipif(sys.platform == "win32", reason="the stand-ins are POSIX scripts"),
]

HTTP = """
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""

UV = """#!/bin/sh
echo "uv $*" >> "$STUB/calls"
[ "$1" = sync ] || exit 0
mkdir -p .venv/bin
printf '#!/bin/sh\\nexit 0\\n' > .venv/bin/python
cp "$STUB/codekavach" .venv/bin/codekavach
chmod 755 .venv/bin/python .venv/bin/codekavach
"""

CODEKAVACH = """#!/bin/sh
echo "codekavach $*" >> "$STUB/calls"
case "$1" in
  doctor) echo '{"data":{"checks":[{"name":"secrets:keyring","status":"warn"}]}}' ;;
  config)
    config="$HOME/.config/codekavach/config.toml"
    printf '{"data":{"paths":[{"label":"user config","path":"%s"}]}}\\n' "$config" ;;
  selftest) [ "${2:-}" = --help ] || exit "${SELFTEST_EXIT:-0}" ;;
  serve)
    env | grep '^CODEKAVACH_' > "$STUB/serve-environment"
    while [ $# -gt 0 ]; do
      case "$1" in --port) port="$2" ;; --data-dir) data="$2" ;; esac
      shift
    done
    mkdir -p "$data"
    [ -f "$data/server.db" ] || printf '%s' "$FIRST_PASSWORD" > "$data/initial-admin-password"
    : > "$data/server.db"
    # The arguments stay visible in the process list, as those of the real command do.
    exec "$PYTHON" "$STUB/answer.py" "$port" serve --data-dir "$data" ;;
esac
"""

DOCKER = """#!/bin/sh
echo "docker $*" >> "$STUB/calls"
[ -z "${DOCKER_DOWN:-}" ] || exit 1
case "$1" in
  ps) cat "$STUB/project-home" 2>/dev/null; exit 0 ;;
  volume) [ -f "$STUB/volume" ]; exit ;;
  pull) [ -z "${PULL_FAILS:-}" ]; exit ;;
  image) exit 1 ;;
  compose) ;;
  *) exit 0 ;;
esac
[ "$2" = version ] && exit 0
shift 3
case "$1" in
  ps) if [ -f "$STUB/container" ]; then echo c0ffee; fi ;;
  up)
    [ ! -f "$STUB/container" ] || exit 0
    port=$(sed -n 's/^CODEKAVACH_PORT=//p' .env)
    "$PYTHON" "$STUB/answer.py" "$port" >/dev/null 2>&1 &
    echo $! > "$STUB/container"; : > "$STUB/volume"; pwd -P > "$STUB/project-home" ;;
  stop | down)
    if [ -f "$STUB/container" ]; then kill "$(cat "$STUB/container")"; fi
    rm -f "$STUB/container" "$STUB/project-home"
    case "$*" in *--volumes*) rm -f "$STUB/volume" ;; esac ;;
  exec) case "$*" in *initial-admin-password*) printf '%s' "$FIRST_PASSWORD" ;; esac ;;
esac
exit 0
"""


@dataclass
class Bench:
    """One throw-away checkout and the script under test in it."""

    script: str
    repo: Path
    stub: Path
    home: Path
    env: dict[str, str]

    def option(self, name: str) -> str:
        """``--data-dir`` as the script under test spells it."""
        if self.script == "setup.sh" or not name.startswith("--"):
            return name
        return "-" + "".join(part.capitalize() for part in name[2:].split("-"))

    def run(self, *arguments: str, **extra: str) -> subprocess.CompletedProcess[str]:
        shell = (
            ["bash"]
            if self.script == "setup.sh"
            else ["pwsh", "-NoProfile", "-NonInteractive", "-File"]
        )
        return subprocess.run(
            [*shell, str(self.repo / self.script), *(self.option(a) for a in arguments)],
            env={**self.env, **extra}, cwd=self.repo, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=110, check=False,
        )  # fmt: skip

    def ok(self, *arguments: str, **extra: str) -> str:
        done = self.run(*arguments, **extra)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout + done.stderr

    def calls(self) -> str:
        path = self.stub / "calls"
        return path.read_text(encoding="utf-8") if path.exists() else ""


def _executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


@pytest.fixture(params=["setup.sh", "setup.ps1"])
def bench(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Bench]:
    script: str = request.param
    if script == "setup.ps1" and shutil.which("pwsh") is None:
        pytest.skip("PowerShell is not installed")
    # A space in the path: a checkout under "My Documents" has one too.
    repo, stub, home = tmp_path / "my checkout", tmp_path / "stub", tmp_path / "home"
    for folder in (repo / "ui" / "dist", stub, home):
        folder.mkdir(parents=True)
    for name in (script, ".env.example", "uv.lock"):
        shutil.copy2(ROOT / name, repo / name)
    source = repo / "ui" / "index.html"
    source.write_text("<!doctype html>", encoding="utf-8")
    os.utime(source, (0, 0))
    (repo / "ui" / "dist" / "index.html").write_text("<!doctype html>", encoding="utf-8")
    (stub / "answer.py").write_text(HTTP, encoding="utf-8")
    _executable(stub / "codekavach", CODEKAVACH)
    _executable(stub / "uv", UV)
    _executable(stub / "docker", DOCKER)
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(("CODEKAVACH_", "COMPOSE_", "XDG_"))}  # fmt: skip
    env.update(HOME=str(home), STUB=str(stub), PYTHON=sys.executable, NO_COLOR="1",
               FIRST_PASSWORD=FIRST_PASSWORD, CODEKAVACH_WAIT_SECONDS="60",
               PATH=f"{stub}{os.pathsep}{os.environ['PATH']}")  # fmt: skip
    made = Bench(script, repo.resolve(), stub, home, env)
    yield made
    made.run("--local", "--data-dir", str(home / "data"), "--stop")
    made.run("--local", "--data-dir", str(home / ".local/share/codekavach"), "--stop")
    made.run("--docker", "--uninstall", "--purge")


@pytest.fixture
def port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        number: int = probe.getsockname()[1]
    return number


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# --- both scripts, no installation ------------------------------------------------------------


def test_the_shell_script_is_executable_and_parses() -> None:
    script = ROOT / "setup.sh"
    assert os.access(script, os.X_OK)
    subprocess.run(["bash", "-n", str(script)], check=True)  # noqa: S607


def test_the_scripts_are_ascii() -> None:
    # Windows PowerShell 5.1 reads a script without a byte order mark in the machine's code page.
    for name in ("setup.sh", "setup.ps1"):
        assert (ROOT / name).read_bytes().isascii(), name


def test_both_scripts_take_the_same_options() -> None:
    shell = (ROOT / "setup.sh").read_text(encoding="utf-8")
    power = (ROOT / "setup.ps1").read_text(encoding="utf-8")
    ours = {o.replace("-", "") for o in re.findall(r"^  --([a-z-]+)", _usage(shell), re.M)}
    theirs = {o.lower() for o in re.findall(r"^  -([A-Za-z]+)", _usage(power), re.M)}
    assert ours == theirs
    declared = re.search(r"^param\((.*?)^\)", power, re.M | re.S)
    assert declared is not None
    names = {name.lower() for name in re.findall(r"\[(?:switch|string)\]\$(\w+)", declared[1])}
    assert names - {"apikey"} == theirs  # -ApiKey is there to be refused


def _usage(text: str) -> str:
    return text[text.index("Usage: ") : text.index("Examples")]


def test_every_page_the_scripts_name_exists() -> None:
    for name in ("setup.sh", "setup.ps1"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for page, anchor in re.findall(r"(docs/[\w/.-]+\.md)(?:#([\w-]+))?", text):
            assert (ROOT / page).is_file(), page
            headings = re.findall(r"^#+ (.+)$", (ROOT / page).read_text(encoding="utf-8"), re.M)
            slugs = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
            assert not anchor or anchor in slugs, f"{page}#{anchor}"


def test_help_changes_nothing(bench: Bench) -> None:
    text = bench.ok("--help")
    for option in ("--docker", "--local", "--api-key-file", "--uninstall"):
        assert bench.option(option) in text
    assert not bench.calls()
    assert not (bench.repo / ".env").exists()


@pytest.mark.parametrize("option", ["--api-key", "--key", "--password"])
def test_a_secret_in_an_argument_is_refused_and_not_repeated(bench: Bench, option: str) -> None:
    for arguments in ([option, KEY], [f"{option}={KEY}"]):
        done = bench.run(*arguments)
        assert done.returncode != 0
        assert "never accepted as an argument" in done.stderr
        assert KEY not in done.stdout + done.stderr
    assert not bench.calls()


@pytest.mark.parametrize(
    "arguments",
    [
        ("--port", "0"),
        ("--port", "70000"),
        ("--port", "http"),
        ("--project-name", "Upper"),
        ("--purge",),
        ("--provider", "unknown"),
        ("--no-such-option",),
    ],
)
def test_a_wrong_option_is_refused_before_anything_is_changed(
    bench: Bench, arguments: tuple[str, ...]
) -> None:
    done = bench.run(*arguments)
    assert done.returncode != 0
    assert done.stderr.startswith("error: ")
    assert not bench.calls()
    assert not (bench.repo / ".env").exists()


def test_check_without_an_installation_says_what_to_do(bench: Bench) -> None:
    done = bench.run("--check")
    assert done.returncode != 0
    assert "no CodeKavach installation" in done.stderr
    assert bench.run("--status").returncode == 1


# --- local mode -------------------------------------------------------------------------------


def test_local_mode_from_set_up_to_removal(bench: Bench, port: int, tmp_path: Path) -> None:
    data = bench.home / "data"
    text = bench.ok("--local", "--yes", "--port", str(port), "--data-dir", str(data))
    assert f"http://127.0.0.1:{port}" in text
    assert FIRST_PASSWORD in text
    settings = data / "setup.env"
    for private in (settings, data / "vault.passphrase", data / "server.log"):
        assert _mode(private) == 0o600, private
    assert _mode(data) == 0o700
    assert "SAMPLE_PROJECT" not in settings.read_text(encoding="utf-8")
    config = bench.home / ".config" / "codekavach" / "config.toml"
    assert 'key_source = "passphrase"' in config.read_text(encoding="utf-8")
    assert _mode(config) == 0o600

    # A second run finds the installation by itself, changes nothing and restarts nothing.
    before, started = settings.read_bytes(), bench.calls().count("codekavach serve")
    again = bench.ok("--yes")
    assert "already running" in again and f"http://127.0.0.1:{port}" in again
    assert settings.read_bytes() == before
    assert bench.calls().count("codekavach serve") == started
    assert "running locally" in bench.ok("--status")

    # A key comes from a file; the server gets it in its environment, nobody in an argument.
    key_file = tmp_path / "key"
    key_file.write_text(f"{KEY}\n", encoding="utf-8")
    keyed = bench.ok("--yes", "--sample", "--api-key-file", str(key_file))
    environment = (bench.stub / "serve-environment").read_text(encoding="utf-8")
    assert f"CODEKAVACH_AGENTROUTER_API_KEY={KEY}\n" in environment
    assert "CODEKAVACH_SERVER_SAMPLE_PROJECT=1\n" in environment
    assert "CODEKAVACH_SETUP_" not in environment
    assert KEY not in keyed + bench.calls()
    assert _mode(settings) == 0o600

    assert "PASS" in bench.ok("--check")
    failing = bench.run("--check", SELFTEST_EXIT="3")
    assert failing.returncode != 0 and "FAIL" in failing.stdout

    bench.ok("--stop")
    assert bench.run("--status").returncode == 1
    bench.ok("--uninstall", "--yes")
    assert settings.exists(), "without --purge the data is kept"
    (data / "notes.txt").write_text("mine", encoding="utf-8")
    bench.ok("--uninstall", "--yes", "--purge")
    assert [path.name for path in data.iterdir()] == ["notes.txt"]
    assert not config.exists()


def test_local_mode_leaves_a_foreign_directory_and_configuration_alone(
    bench: Bench, port: int
) -> None:
    other = bench.home / "documents"
    other.mkdir()
    (other / "letter.txt").write_text("mine", encoding="utf-8")
    done = bench.run("--local", "--yes", "--port", str(port), "--data-dir", str(other))
    assert done.returncode != 0 and "holds no CodeKavach data" in done.stderr

    config = bench.home / ".config" / "codekavach" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text('profile = "airgapped"\n', encoding="utf-8")
    data = str(bench.home / "data")
    bench.ok("--local", "--yes", "--no-start", "--port", str(port), "--data-dir", data)
    assert config.read_text(encoding="utf-8") == 'profile = "airgapped"\n'
    assert "codekavach serve" not in bench.calls()


def test_a_process_that_reuses_the_number_is_not_taken_for_the_server(bench: Bench) -> None:
    data = bench.home / "data"
    args = ("--local", "--data-dir", str(data))
    bench.ok(*args, "--yes", "--no-start")
    stranger = subprocess.Popen(["sleep", "60"])  # noqa: S607
    try:
        (data / "server.pid").write_text(f"{stranger.pid} 1", encoding="utf-8")
        if bench.script == "setup.sh":
            (data / "server.pid").write_text(str(stranger.pid), encoding="utf-8")
        assert bench.run(*args, "--status").returncode == 1
        bench.ok(*args, "--stop")
        assert stranger.poll() is None
    finally:
        stranger.kill()
        stranger.wait()


def test_a_port_in_use_is_refused_when_named_and_skipped_when_not(bench: Bench) -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        number = taken.getsockname()[1]
        args = ("--local", "--yes", "--no-start", "--data-dir", str(bench.home / "data"))
        done = bench.run(*args, "--port", str(number))
        assert done.returncode != 0 and f"port {number} is in use" in done.stderr
        settings = bench.home / "data" / "setup.env"
        with settings.open("a", encoding="utf-8") as out:
            out.write(f"CODEKAVACH_SETUP_PORT={number}\n")
        bench.ok(*args)
        stored = re.search(r"^CODEKAVACH_SETUP_PORT=(\d+)$", settings.read_text("utf-8"), re.M)
        assert stored is not None and int(stored[1]) > number


# --- Docker mode ------------------------------------------------------------------------------


def test_docker_mode_from_set_up_to_removal(bench: Bench, port: int) -> None:
    # What is exported in the shell must not win over what the script settled on.
    text = bench.ok("--yes", "--port", str(port), CODEKAVACH_PORT="1")
    env_file = bench.repo / ".env"
    assert f"http://127.0.0.1:{port}" in text and FIRST_PASSWORD in text
    assert _mode(env_file) == 0o600
    written = env_file.read_text(encoding="utf-8")
    assert FORMER_DEFAULT_PASSWORD not in written and FIRST_PASSWORD not in written
    assert "compose -p codekavach build codekavach" in bench.calls()

    before = env_file.read_bytes()
    bench.ok("--yes")
    assert env_file.read_bytes() == before
    assert "running in Docker" in bench.ok("--status")
    assert "PASS" in bench.ok("--check")
    bench.ok("--stop")
    bench.ok("--yes", "--no-start")
    bench.ok("--uninstall", "--yes")
    assert env_file.exists() and (bench.stub / "volume").exists()
    bench.ok("--docker", "--uninstall", "--purge", "--yes")
    assert not env_file.exists() and not (bench.stub / "volume").exists()


def test_docker_mode_replaces_the_published_password_of_an_old_env_file(
    bench: Bench, port: int
) -> None:
    env_file = bench.repo / ".env"
    env_file.write_text(
        f"CODEKAVACH_ADMIN_PASSWORD='{FORMER_DEFAULT_PASSWORD}'\nCODEKAVACH_PORT={port}\n", "utf-8"
    )
    env_file.chmod(0o644)
    text = bench.ok("--docker", "--yes")
    assert "removed the published admin password" in text and FIRST_PASSWORD in text
    assert "CODEKAVACH_ADMIN_PASSWORD=\n" in env_file.read_text(encoding="utf-8")
    assert _mode(env_file) == 0o600


def test_docker_mode_keeps_a_chosen_password_and_refuses_a_short_one(
    bench: Bench, port: int
) -> None:
    env_file = bench.repo / ".env"
    chosen = "chosen-by-the-operator"
    env_file.write_text(f"CODEKAVACH_ADMIN_PASSWORD={chosen}\nCODEKAVACH_PORT={port}\n", "utf-8")
    text = bench.ok("--docker", "--yes", "--no-start")
    assert chosen not in text and chosen in env_file.read_text(encoding="utf-8")
    env_file.write_text("CODEKAVACH_ADMIN_PASSWORD=short\n", encoding="utf-8")
    done = bench.run("--docker", "--yes", "--no-start")
    assert done.returncode != 0 and "at least 10 characters" in done.stderr


def test_docker_mode_never_touches_the_project_of_another_folder(bench: Bench) -> None:
    (bench.stub / "project-home").write_text("/srv/another checkout\n", encoding="utf-8")
    for action in ((), ("--stop",), ("--uninstall", "--purge")):
        done = bench.run("--docker", "--yes", *action)
        assert done.returncode != 0
        assert "belongs to another folder" in done.stderr
    calls = bench.calls()
    assert not re.search(r"compose -p \S+ (up|stop|down|build)", calls)
    (bench.stub / "project-home").unlink()


def test_an_image_that_cannot_be_pulled_is_not_kept_as_the_setting(bench: Bench) -> None:
    done = bench.run("--docker", "--yes", "--pull", "--no-start", PULL_FAILS="1")
    assert done.returncode != 0 and "could not pull" in done.stderr
    assert "ghcr.io" not in "".join(
        line for line in (bench.repo / ".env").read_text("utf-8").splitlines(keepends=True)
        if not line.startswith("#")
    )  # fmt: skip


def test_without_docker_the_local_mode_is_chosen(bench: Bench) -> None:
    text = bench.ok("--yes", "--no-start", DOCKER_DOWN="1")
    assert "using the local mode" in text and "Local mode" in text
    assert not (bench.repo / ".env").exists()


def test_the_powershell_script_parses() -> None:
    pwsh = shutil.which("pwsh")
    if pwsh is None:
        pytest.skip("PowerShell is not installed")
    command = (
        "$found = $null; [void][Management.Automation.Language.Parser]::ParseFile("
        f"'{ROOT / 'setup.ps1'}', [ref]$null, [ref]$found); $found; exit $found.Count"
    )
    subprocess.run([pwsh, "-NoProfile", "-Command", command], check=True)


def test_powershell_does_not_take_a_key_for_a_short_file_option(bench: Bench) -> None:
    if bench.script != "setup.ps1":
        pytest.skip("PowerShell alone completes option names")
    done = bench.run("-ApiKey", KEY)
    assert done.returncode != 0 and KEY not in done.stdout + done.stderr
