"""The no-egress wrapper the network-less CI job runs the installed bundle under (#288)."""

import os
import re
from pathlib import Path

import pytest
from tools.bundle import no_egress

from tests.support.workflows import load_workflow

REPO_ROOT = Path(__file__).resolve().parents[3]
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"


@pytest.mark.parametrize(
    ("event", "args", "expected"),
    [
        ("socket.getaddrinfo", ("osv.dev", 443, 0, 1, 6, 0), "osv.dev:443"),
        ("socket.connect", (object(), ("203.0.113.7", 80)), "203.0.113.7:80"),
        ("socket.sendto", (object(), ("2001:db8::1", 53, 0, 0)), "2001:db8::1:53"),
        ("socket.getaddrinfo", (b"api.example.org", None), "api.example.org"),
        ("socket.connect", (object(), ("127.0.0.1", 8080)), None),
        ("socket.connect", (object(), ("::1", 8080)), None),
        ("socket.getaddrinfo", ("localhost", 11434), None),
        ("socket.connect", (object(), "/run/docker.sock"), None),
        ("socket.bind", (object(), ("192.0.2.1", 0)), None),
        ("open", ("/etc/hosts",), None),
    ],
)
def test_host_of_names_only_addresses_off_the_machine(
    event: str, args: tuple[object, ...], expected: str | None
) -> None:
    assert no_egress.host_of(event, args) == expected


def test_the_hook_refuses_and_records_each_address_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(no_egress, "_ATTEMPTS", [])
    for _ in range(2):
        with pytest.raises(no_egress.EgressRefusedError, match=r"osv\.dev:443"):
            no_egress._audit("socket.getaddrinfo", ("osv.dev", 443))
    no_egress._audit("socket.connect", (object(), ("127.0.0.1", 1)))
    no_egress._audit("os.listdir", (".",))
    assert no_egress.attempts() == ("osv.dev:443",)


def test_the_report_names_every_address_and_exits_3(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(no_egress, "_ATTEMPTS", ["osv.dev:443", "198.51.100.2:80"])
    exits: list[int] = []
    monkeypatch.setattr(os, "_exit", exits.append)
    no_egress._report()
    assert exits == [no_egress.EXIT_EGRESS]
    err = capsys.readouterr().err.splitlines()
    assert err == [
        "air-gapped run: connection attempt to osv.dev:443",
        "air-gapped run: connection attempt to 198.51.100.2:80",
    ]


def test_a_clean_run_reports_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(no_egress, "_ATTEMPTS", [])
    monkeypatch.setattr(os, "_exit", pytest.fail)
    no_egress._report()


def test_the_ci_job_installs_and_scans_with_no_network() -> None:
    jobs = load_workflow(CI)["jobs"]
    job = jobs["airgapped"]
    assert "airgapped" in jobs["ci-ok"]["needs"]
    script = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert "build_bundle.py" in script and "codekavach sca update" in script
    assert "--network none" in script
    assert "install.sh --pip" in script
    assert "no_egress.py --offline doctor --category airgapped" in script
    assert "--provider replay" in script


def test_the_ci_job_uses_the_cli_image_python() -> None:
    job = load_workflow(CI)["jobs"]["airgapped"]
    dockerfile = (REPO_ROOT / "deploy" / "docker" / "Dockerfile.cli").read_text(encoding="utf-8")
    pinned = re.search(r"^ARG PYTHON_IMAGE=(\S+)$", dockerfile, re.MULTILINE)
    assert pinned is not None
    assert job["env"]["PYTHON_IMAGE"] == pinned.group(1)
