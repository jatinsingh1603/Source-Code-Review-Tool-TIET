"""A whole ``codekavach scan`` against a model server that misbehaves (E22-02, E22-03).

The server is an in-process double behind the real egress transport, so every request passes the
guard and the ledger; nothing opens a socket. It stands for a local OpenAI-compatible server, so
no consent is asked for.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from codekavach.core.models.enums import EgressOutcome
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.egress.transport import Transport
from tests.support.cli import CliResult
from tests.support.factories import make_verdict
from tests.support.provider_plugin import install

Cli = Callable[..., CliResult]
VERDICT = json.dumps(make_verdict().model_dump(mode="json", exclude={"schema_version"}))
USED = {"prompt_tokens": 100, "completion_tokens": 50}
CONFIG = """
[privacy.vault]
key_source = "passphrase"
passphrase = "env:CK_TEST_VAULT_PASSPHRASE"

[reporting]
formats = ["json"]

[llm]
default_provider = "server"
tasks = ["triage"]
{llm}
[llm.providers.server]
kind = "openai-compatible"
model = "test-model"
base_url = "http://127.0.0.1:8000/v1"
{provider}
{tail}
"""


class Server:
    """Answers chat completions with one verdict, unless ``refuse`` returns a message."""

    def __init__(self) -> None:
        self.bodies: list[dict[str, Any]] = []
        self.refuse: Callable[[dict[str, Any]], str | None] = lambda _: None
        self.finish: Callable[[dict[str, Any]], str] = lambda _: "stop"
        # a status and an error object to answer with instead, by the number of the request
        self.fail: Callable[[int], tuple[int, dict[str, Any]] | None] = lambda _: None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        return self.answer(request)

    def answer(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.bodies.append(body)
        failure = self.fail(len(self.bodies))
        if failure is not None:
            headers = {"retry-after": "0"}
            return httpx.Response(failure[0], json={"error": failure[1]}, headers=headers)
        message = self.refuse(body)
        if message is not None:
            return httpx.Response(400, json={"error": {"message": message}})
        finish = self.finish(body)
        content = VERDICT if finish == "stop" else VERDICT[:40]
        choice = {"finish_reason": finish, "message": {"content": content}}
        return httpx.Response(200, json={"choices": [choice], "usage": USED})


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Server:
    double = Server()
    original = Transport.__init__

    def with_double(self: Transport, *args: Any, **kwargs: Any) -> None:
        kwargs["http_transport"] = httpx.MockTransport(double)
        original(self, *args, **kwargs)

    monkeypatch.setattr(Transport, "__init__", with_double)
    monkeypatch.setenv("CK_TEST_VAULT_PASSPHRASE", "synthetic passphrase for tests")
    return double


def make_project(root: Path, handlers: int) -> Path:
    """``handlers`` separate functions that each evaluate a request parameter."""
    (root / ".git").mkdir(parents=True)
    lines = ["from flask import Flask, request", "", "app = Flask(__name__)", ""]
    for number in range(handlers):
        lines += [
            "",
            f'@app.route("/run{number}")',
            f"def handler{number}():",
            f'    expression{number} = request.args.get("q{number}")',
            f"    return str(eval(expression{number}))",
            "",
        ]
    (root / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return root


def scan(cli: Cli, root: Path, *flags: str, **config: str) -> CliResult:
    text = CONFIG.format(**{"llm": "", "provider": "", "tail": "", **config})
    settings = root.parent / "settings.toml"
    settings.write_text(text, encoding="utf-8")
    return cli(["--config", str(settings), "scan", str(root), "--fail-on", "none", *flags])


def warned(result: CliResult) -> dict[str, str]:
    """The warnings of a ``--json`` run, by code."""
    return {each["code"]: each["message"] for each in result.json["warnings"]}


def report_text(root: Path) -> str:
    return (root / "codekavach-report" / "report.json").read_text("utf-8")


def test_a_budget_that_ends_half_way_leaves_the_rest_to_the_deterministic_result(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 40)
    result = scan(cli, root, "--json", tail="[llm.budget]\nmax_requests = 20\n")
    assert result.exit_code == 0, result.stderr
    data = result.json["data"]
    usage = data["llm_usage"]
    assert len(server.bodies) == usage["requests"] == 20
    assert usage["stopped_by"] == "max_requests"
    left = 40 - 20  # one request per candidate; the second looks come after the first reviews
    assert usage["over_budget"] == left
    assert usage["estimate"]["requests"] == 40 + 20  # and up to one second look for every other one
    assert usage["estimate"]["limit"] == "max_requests"
    assert data["egress"]["blocked"] == 0  # a budget is not a privacy block
    assert f"{left} candidate(s) were not reviewed" in (warned(result)["llm_budget_exhausted"])
    # nothing is dropped, and the report says which candidates the model did not see, and why
    assert data["summary"]["findings_total"] >= 40
    assert "llm_budget_exhausted" in report_text(root)
    said = warned(result)["code_findings_not_reviewed"]
    assert said.startswith(f"{left} of 40 code findings were not reviewed by the model: a limit")


def test_the_estimate_is_shown_before_the_first_request(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 3)
    prices = "price_input_per_mtok = 2.0\nprice_output_per_mtok = 10.0\n"
    result = scan(cli, root, "--progress", "plain", provider=prices)
    assert result.exit_code == 0, result.stderr
    assert "LLM estimate for" in result.stderr
    line = next(each for each in result.stderr.splitlines() if "LLM estimate for" in each)
    assert "input (approximate" in line and "about $" in line and "cost unknown" not in line
    assert "time unknown" in line  # nothing has measured this server yet
    assert result.stderr.index("LLM estimate for") < result.stderr.index("[llm-review] 1/3")


JUDGE = """
[llm.providers.second]
kind = "openai-compatible"
model = "second-model"
base_url = "{url}"
"""


def test_several_judging_models_are_named_counted_and_asked(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 2)
    settings = {
        "llm": 'consensus_models = ["second"]\nverify = "off"\n',
        "tail": JUDGE.format(url="http://127.0.0.1:8001/v1"),
    }
    result = scan(cli, root, "--json", **settings)
    assert result.exit_code == 0, result.stderr
    data = result.json["data"]
    judge = {"id": "second", "model": "second-model", "remote": False}
    assert data["provider"]["judges"] == [judge]
    assert [body["model"] for body in server.bodies] == ["test-model"] * 2 + ["second-model"] * 2
    usage = data["llm_usage"]
    assert (usage["requests"], usage["judges"][0]["requests"]) == (2, 2)
    assert usage["estimate"]["requests"] == 4
    assert "second-model" in report_text(root)
    said = scan(cli, root, "--progress", "plain", **settings)
    assert "judged too by: second (local)" in said.stdout


def test_a_hosted_judge_is_asked_nothing_without_consent(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 1)
    settings = {
        "llm": 'consensus_models = ["second"]\n',
        "tail": JUDGE.format(url="https://llm.example.org/v1")
        + '[privacy.egress]\nprovider_host_allowlist = ["llm.example.org"]\n',
    }
    result = scan(cli, root, "--json", **settings)
    assert result.exit_code != 0
    assert "second" in result.stdout + result.stderr
    assert server.bodies == []


def test_the_time_is_estimated_from_the_option_and_then_from_the_last_scan(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 4)
    stated = "options = { seconds_per_request = 100, concurrency = 2 }\n"
    first = scan(cli, root, "--json", provider=stated).json["data"]["llm_usage"]["estimate"]
    assert (first["at_once"], first["seconds"]) == (2, first["requests"] * 100 // 2)
    second = scan(cli, root, "--json", provider=stated).json["data"]["llm_usage"]["estimate"]
    assert 0 < second["seconds"] < 100  # as the answers of the first scan really took


def test_a_server_that_refuses_a_setting_still_gives_verdicts_and_each_request_is_ledgered(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 3)
    server.refuse = lambda body: (
        "`temperature` is deprecated for this model." if "temperature" in body else None
    )
    result = scan(cli, root, "--json", llm="temperature = 0.0")
    assert result.exit_code == 0, result.stderr
    usage = result.json["data"]["llm_usage"]
    assert usage["adjusted"] == 1
    assert ["temperature" in body for body in server.bodies].count(True) == 1
    assert "llm_request_adjusted" in warned(result)
    data = result.json["data"]
    entries = open_reader(StateLayout(Path(data["state_dir"]))).records(data["scan_id"])
    # the refused request and the one sent instead are two egresses, so two entries (I6)
    assert len([entry for entry in entries if entry.outcome is EgressOutcome.COMPLETED]) == len(
        server.bodies
    )


def test_a_prompt_the_vendor_filters_is_reported_as_refused_and_sent_once(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 3)
    server.fail = lambda _: (400, {"code": "content_filter", "message": "The prompt was filtered"})
    result = scan(cli, root, "--json", llm="temperature = 0.0")
    assert result.exit_code == 0, result.stderr
    assert len(server.bodies) == 3 and "adjusted" not in str(warned(result))
    assert "llm_refused" in report_text(root)


def test_a_busy_vendor_is_asked_again_until_it_answers(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 1)
    server.fail = lambda number: (529, {"message": "Overloaded"}) if number < 3 else None
    result = scan(cli, root, "--json")
    assert result.exit_code == 0, result.stderr
    assert len(server.bodies) == 3
    assert "llm_request_failed" not in report_text(root)


def test_a_server_with_a_small_window_still_gives_verdicts(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    """vLLM refuses the default output limit when it does not fit beside the prompt."""
    root = make_project(tmp_path / "app", 3)

    def refuse(body: dict[str, Any]) -> str | None:
        if 3000 + body["max_tokens"] <= 10_000:
            return None
        return (
            "'max_tokens' or 'max_completion_tokens' is too large. This model's maximum context "
            "length is 10000 tokens and your request has 3000 input tokens"
        )

    server.refuse = refuse
    result = scan(cli, root, "--json")
    assert result.exit_code == 0, result.stderr
    assert [each["max_tokens"] for each in server.bodies].count(8192) == 1
    assert "llm_request_failed" not in report_text(root)


def test_an_answer_that_stays_cut_off_is_reported_as_such(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 2)
    server.finish = lambda _: "length"
    result = scan(cli, root, "--json", llm="max_output_tokens = 1000")
    assert result.exit_code == 0, result.stderr
    assert sorted({body["max_tokens"] for body in server.bodies}) == [1000, 2000]
    assert "llm_output_truncated" in report_text(root)


def test_a_prompt_over_the_window_is_never_sent(cli: Cli, tmp_path: Path, server: Server) -> None:
    root = make_project(tmp_path / "app", 2)
    result = scan(cli, root, "--json", provider="options = { context_window = 2048 }")
    assert result.exit_code == 0, result.stderr
    assert server.bodies == []
    assert "llm_prompt_too_large" in report_text(root)


def test_a_cost_limit_without_prices_warns(cli: Cli, tmp_path: Path, server: Server) -> None:
    root = make_project(tmp_path / "app", 1)
    limit = "[llm.budget]\nmax_cost_usd = 1.0\n"
    result = scan(cli, root, tail=limit)
    assert "CK-CFG-080" in result.stderr
    priced = scan(
        cli, root, tail=limit, provider="price_input_per_mtok = 2.0\nprice_output_per_mtok = 10.0"
    )
    assert "CK-CFG-080" not in priced.stderr


def test_a_mode_that_contradicts_the_guided_decoding_is_named(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 1)
    options = 'options = { structured_mode = "prompt", guided_decoding = "guided_json" }'
    result = scan(cli, root, provider=options)
    assert result.exit_code == 2
    said = " ".join(result.stderr.split())
    assert "CK-CFG-003" in said and "needs structured_mode json_schema" in said
    assert server.bodies == []


def test_a_model_the_provider_does_not_offer_is_asked_for_once(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    root = make_project(tmp_path / "app", 5)
    server.refuse = lambda body: f"The model `{body['model']}` does not exist."
    result = scan(cli, root, "--json")
    assert result.exit_code == 0, result.stderr
    assert len(server.bodies) == 1  # the other candidates would get the same answer
    assert "llm.providers.server.model" in warned(result)["model_not_available"]
    notices = result.json["data"]["notices"]
    assert [notice["code"] for notice in notices] == [
        "model_not_available",
        "code_findings_not_reviewed",
    ]
    assert "does not offer the model test-model" in report_text(root)


def test_a_scan_without_a_provider_says_so_in_its_json_and_its_report(
    cli: Cli, tmp_path: Path
) -> None:
    root = make_project(tmp_path / "app", 1)
    settings = tmp_path / "settings.toml"
    settings.write_text('[reporting]\nformats = ["json"]\n', encoding="utf-8")
    result = cli(["--config", str(settings), "scan", str(root), "--fail-on", "none", "--json"])
    assert result.exit_code == 0, result.stderr
    # without a passphrase or a keyring there is no vault, so nothing could be prepared either
    notice, unseen = result.json["data"]["notices"]
    assert unseen["message"].startswith(
        "No code finding was reviewed by the model (1 of 1 left out): the vault that keeps"
    )
    assert notice["code"] == "provider_fallback_mock"
    limitations = json.loads(report_text(root))["limitations"]
    said = [item["statement"] for item in limitations]
    assert notice["message"] in said and "no provider is configured" in notice["message"]
    assert not any("No live language model" in statement for statement in said)  # said once


def test_a_provider_that_auto_chose_and_egress_refuses_is_named_with_its_host(
    cli: Cli, tmp_path: Path, server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CK_TEST_HOSTED_KEY", "synthetic")
    root = make_project(tmp_path / "app", 1)
    settings = tmp_path / "settings.toml"
    settings.write_text(
        CONFIG.split("[llm]", maxsplit=1)[0]
        + '[llm.providers.claude]\nkind = "anthropic"\nmodel = "m-1"\n'
        'api_key = "env:CK_TEST_HOSTED_KEY"\n',
        encoding="utf-8",
    )
    result = cli(
        ["--config", str(settings), "scan", str(root), "--fail-on", "none", "--accept-egress",
         "--json"]
    )  # fmt: skip
    assert result.exit_code == 0, result.stderr
    assert server.bodies == []
    said = warned(result)["provider_endpoint_refused"]
    assert 'add "api.anthropic.com" to privacy.egress.provider_host_allowlist' in said
    assert said in report_text(root).replace('\\"', '"')


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ((529, {"message": "Overloaded"}), "provider_unavailable"),
        ((429, {"message": "Slow down"}), "rate_limited"),
        ((429, {"message": "Quota exceeded", "code": "insufficient_quota"}), "quota_exhausted"),
        ((400, {"message": "Unknown field"}), "request_refused"),
        ((401, {"message": "Bad key"}), "unauthorised"),
        ((400, {"message": "The model `test-model` does not exist"}), "model_not_found"),
    ],
)
def test_the_provider_test_names_what_the_provider_said(
    cli: Cli, tmp_path: Path, server: Server, answer: tuple[int, dict[str, Any]], reason: str
) -> None:
    settings = tmp_path / "settings.toml"
    settings.write_text(CONFIG.format(llm="max_retries = 0", provider="", tail=""), "utf-8")
    server.fail = lambda _: answer
    result = cli(
        ["--config", str(settings), "providers", "test", "server", "--structured", "--json"]
    )
    assert result.exit_code != 0
    (found,) = result.json["data"]["results"]
    assert found["reason_code"] == reason and found["hint"]
    assert found["structured_output"] == "not-tested"  # there was no answer to judge


def test_a_candidate_that_cannot_be_made_safe_is_named_as_not_reviewed(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    """``return`` is a keyword: code without it is not valid, so nothing can be sent."""
    root = make_project(tmp_path / "app", 2)
    listed = scan(cli, root, "--json", tail='[privacy]\ndomain_terms = ["return"]\n')
    assert listed.exit_code == 0, listed.stderr
    assert server.bodies == []
    said = warned(listed)["not_prepared"]
    assert "2 candidate(s) could not be made safe to send" in said
    assert "privacy_pseudonymise_failed: 2" in said
    assert listed.json["data"]["summary"]["findings_total"] >= 2


@pytest.mark.parametrize("terms", [["request"], ["expression", "handler"]])
def test_a_listed_name_is_replaced_in_what_is_sent(
    cli: Cli, tmp_path: Path, server: Server, terms: list[str]
) -> None:
    """``request`` is the name of a public library; once listed, it is replaced like any other."""
    root = make_project(tmp_path / "app", 2)
    renamed = scan(cli, root, "--json", tail=f"[privacy]\ndomain_terms = {json.dumps(terms)}\n")
    assert renamed.exit_code == 0, renamed.stderr
    assert "not_prepared" not in warned(renamed)
    assert len(server.bodies) == 2
    sent = [json.dumps(body["messages"][1:]) for body in server.bodies]
    assert not [term for term in terms for text in sent if term in text]


PLUGIN = """
[privacy.vault]
key_source = "passphrase"
passphrase = "env:CK_TEST_VAULT_PASSPHRASE"

[reporting]
formats = ["json"]

[plugins]
allow_distributions = ["acme-codekavach"]
{disable}

[llm]
default_provider = "acme"
tasks = ["triage"]

[llm.providers.acme]
kind = "custom"
adapter = "acme"
model = "acme-1"
base_url = "http://127.0.0.1:9000"
trust_tier = "local"
"""


def test_a_scan_uses_the_adapter_of_a_plugin(
    cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, server: Server
) -> None:
    install(monkeypatch, tmp_path / "site")
    seen: list[httpx.Request] = []

    def acme(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"content": VERDICT})

    monkeypatch.setattr(server, "answer", acme)
    root = make_project(tmp_path / "app", 1)
    settings = tmp_path / "settings.toml"
    settings.write_text(PLUGIN.format(disable=""), encoding="utf-8")
    result = cli(["--config", str(settings), "scan", str(root), "--fail-on", "none", "--json"])
    assert result.exit_code == 0, result.stderr
    assert {str(request.url) for request in seen} == {"http://127.0.0.1:9000/ask"}
    assert {json.loads(request.content)["engine"] for request in seen} == {"acme-1"}
    assert all(b"expression0" not in request.content for request in seen)
    data = result.json["data"]
    records = open_reader(StateLayout(Path(data["state_dir"]))).records(data["scan_id"])
    sent = [each for each in records if each.outcome is EgressOutcome.SENT]
    assert {entry.provider for entry in sent} == {"acme"} and len(sent) == len(seen)

    seen.clear()
    settings.write_text(PLUGIN.format(disable='disable = ["provider:acme"]'), encoding="utf-8")
    result = cli(["--config", str(settings), "scan", str(root), "--fail-on", "none"])
    assert result.exit_code == 2 and not seen
    assert "plugins.disable keeps the adapter 'acme'" in " ".join(result.stderr.split())


def test_the_input_is_estimated_as_the_model_counted_it_in_the_last_scan(
    cli: Cli, tmp_path: Path, server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """This model takes five bytes for a token; the size alone is taken for 3.5."""

    def counting(request: httpx.Request) -> httpx.Response:
        server.bodies.append(json.loads(request.content))
        used = {"prompt_tokens": len(request.content) // 5, "completion_tokens": 50}
        choice = {"finish_reason": "stop", "message": {"content": VERDICT}}
        return httpx.Response(200, json={"choices": [choice], "usage": used})

    monkeypatch.setattr(server, "answer", counting)
    root = make_project(tmp_path / "app", 4)
    plain = 'cache = false\nverify = "off"\n'
    first = scan(cli, root, "--json", llm=plain).json["data"]["llm_usage"]
    second = scan(cli, root, "--json", llm=plain).json["data"]["llm_usage"]
    assert first["estimate"]["input_basis"] == "size"
    assert second["estimate"]["input_basis"] == "measured"
    assert second["estimate"]["requests"] == second["requests"]
    real = second["input_tokens"]
    assert first["estimate"]["input_tokens"] > 1.2 * real
    assert second["estimate"]["input_tokens"] == pytest.approx(real, rel=0.12)


def test_a_cache_salt_lasts_as_long_as_the_names_and_is_never_shared_by_two_projects(
    cli: Cli, tmp_path: Path, server: Server
) -> None:
    def salt_of(name: str, link_mode: str) -> str:
        server.bodies.clear()
        root = tmp_path / name
        result = scan(
            cli,
            root if root.exists() else make_project(root, 2),
            "--json",
            llm='cache = false\nverify = "off"\n',
            provider="options = { cache_salt = true }\n",
            tail=f'[privacy.pseudonym]\nlink_mode = "{link_mode}"\n',
        )
        assert result.exit_code == 0, result.stderr
        (salt,) = {body["cache_salt"] for body in server.bodies}
        return str(salt)

    assert salt_of("app", "per_scan") != salt_of("app", "per_scan")
    kept = salt_of("app", "per_engagement")
    assert kept == salt_of("app", "per_engagement") != salt_of("other", "per_engagement")
