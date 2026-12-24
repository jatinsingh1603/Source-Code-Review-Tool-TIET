"""``check_conformance`` measures the provider: every check fails for a provider that fails it."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from codekavach.config import Settings
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.llm.providers import conformance
from codekavach.llm.providers.conformance import CHECKS, ConformanceReport, check_conformance
from codekavach.llm.providers.probe import exchange_probe
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.egress.probe import PROBE_SNIPPET, STAND_IN_SNIPPET
from codekavach.privacy.egress.transport import Transport
from tests.support.factories import make_verdict

VERDICT: dict[str, Any] = {
    **make_verdict().model_dump(mode="json", exclude={"schema_version"}),
    "reasoning": "It is unsafe.",
    "impact": "",
    "remediation": "",
    "cited_lines": [],
}


class Vendor:
    """A model endpoint behind the real transport, and what it was sent."""

    def __init__(self) -> None:
        self.bodies: list[str] = []
        self.status = 200
        self.usage: dict[str, int] = {"prompt_tokens": 10, "completion_tokens": 5}
        self.answer: dict[str, Any] = {**VERDICT, "reasoning": "param_1 reaches cls_1.",
                                       "cited_lines": [4]}  # fmt: skip
        self.text: str | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(request.content.decode())
        message = {"role": "assistant", "content": self.text or json.dumps(self.answer)}
        return httpx.Response(
            self.status, json={"choices": [{"message": message}], "usage": self.usage}
        )


@pytest.fixture
def vendor(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Vendor:
    double = Vendor()
    original = Transport.__init__

    def with_double(self: Transport, *args: Any, **kwargs: Any) -> None:
        kwargs["http_transport"] = httpx.MockTransport(double)
        kwargs["resolver"] = lambda _host: ["93.184.216.34"]
        original(self, *args, **kwargs)

    monkeypatch.setattr(Transport, "__init__", with_double)
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("SYNTHETIC_KEY", "synthetic-value")
    return double


SETTINGS = Settings.model_validate(
    {
        "privacy": {
            "egress": {
                "provider_host_allowlist": ["llm.example.org"],
                "encrypt_at_rest": False,
            }
        },
        "llm": {
            "providers": {
                "own": {
                    "kind": "openai-compatible",
                    "base_url": "https://llm.example.org/v1",
                    "model": "m-1",
                    "api_key": "env:SYNTHETIC_KEY",
                }
            }
        },
    }
)


def _run(tmp_path: Path, provider: str = "own") -> ConformanceReport:
    state = tmp_path / "state"
    state.mkdir()
    return check_conformance(provider, SETTINGS, state_dir=state)


def _states(report: ConformanceReport) -> dict[str, tuple[str, str | None]]:
    return {check.id: (check.status, check.reason) for check in report.checks}


def test_a_sound_provider_passes_every_check(vendor: Vendor, tmp_path: Path) -> None:
    report = _run(tmp_path)
    assert _states(report) == dict.fromkeys(CHECKS, ("passed", None))
    assert (report.ok, report.model, report.count("passed")) == (True, "m-1", len(CHECKS))


def test_only_the_constant_payloads_leave_and_each_is_in_the_ledger(
    vendor: Vendor, tmp_path: Path
) -> None:
    report = _run(tmp_path)
    assert len(vendor.bodies) == 2  # the question without consent did not leave
    assert PROBE_SNIPPET.splitlines()[0] in vendor.bodies[0]
    assert STAND_IN_SNIPPET.splitlines()[0] in vendor.bodies[1]
    records = list(open_reader(tmp_path / "state", settings=SETTINGS).records(report.scan_id))
    outcomes = [str(record.outcome.value) for record in records]
    assert outcomes == ["blocked", "sent", "completed", "sent", "completed"]


@pytest.mark.parametrize(
    ("change", "check", "reason"),
    [
        ({"answer": {"verdict": "yes"}}, "schema", "bad_response"),
        ({"answer": {**VERDICT, "reasoning": "fn_77 is unsafe."}}, "stand_ins", "unknown_name"),
        ({"answer": {**VERDICT, "cited_lines": [40]}}, "stand_ins", "unknown_line"),
        ({"status": 401}, "answers", "unauthorised"),
        ({"status": 503}, "answers", "provider_unavailable"),
    ],
)
def test_a_provider_that_misbehaves_fails_the_check_that_names_it(
    vendor: Vendor, tmp_path: Path, change: dict[str, Any], check: str, reason: str
) -> None:
    for name, value in change.items():
        setattr(vendor, name, value)
    report = _run(tmp_path)
    assert _states(report)[check] == ("failed", reason)
    assert not report.ok


def test_what_could_not_be_measured_is_skipped_and_not_passed(
    vendor: Vendor, tmp_path: Path
) -> None:
    vendor.usage = {}
    vendor.answer = VERDICT
    states = _states(_run(tmp_path))
    assert states["usage"] == ("skipped", "not_reported")
    assert states["stand_ins"] == ("skipped", "nothing_named")


def test_a_guard_that_lets_a_request_out_without_consent_fails(
    vendor: Vendor, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = exchange_probe

    def careless(*args: Any, **kwargs: Any) -> Any:
        granted = ConsentDecision(granted=True, source="flag")
        return real(*args, **{**kwargs, "consent": granted})

    monkeypatch.setattr(conformance, "exchange_probe", careless)
    assert _states(_run(tmp_path))["consent"] == ("failed", "sent_without_consent")


def test_an_unknown_provider_is_asked_nothing(vendor: Vendor, tmp_path: Path) -> None:
    report = _run(tmp_path, "nobody")
    assert _states(report)["answers"] == ("failed", "provider_not_configured")
    assert vendor.bodies == []


def test_the_offline_provider_needs_no_consent(vendor: Vendor, tmp_path: Path) -> None:
    states = _states(_run(tmp_path, "mock"))
    assert states["consent"] == ("skipped", "local_provider")
    assert (states["answers"][0], states["schema"][0]) == ("passed", "passed")
    assert vendor.bodies == []
