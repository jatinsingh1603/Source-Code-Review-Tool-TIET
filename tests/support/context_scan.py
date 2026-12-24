"""A small project and a scripted model for the context rounds of a real scan (E23-03).

The project has one SQL injection candidate in ``app/views.py``. Its function calls a validator in
a second file (which holds a synthetic key), a function in a file pinned to L4 and one in a
never-send file, and is itself called by a route handler. ``ScriptedProvider`` answers each request
from a script, reading the stand-in names from the prompt exactly as a model would.
"""

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.config import Settings, load_settings
from codekavach.core.models.egress import EgressRecord
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.models.finding import Finding
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import ScanOutcome, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.llm.providers.base import PreparedRequest, RawResponse
from codekavach.llm.providers.mock import MockProvider
from codekavach.privacy.egress.ledger import LedgerReader, open_reader
from codekavach.privacy.restore.models import RestoredVerdict
from tests.support.ingest import SALT_HEX, stages_registry
from tests.support.synthetic import AWS_EXAMPLE_ACCESS_KEY_ID

CANARY_KEY = AWS_EXAMPLE_ACCESS_KEY_ID
PASSPHRASE_VARIABLE = "CK_TEST_VAULT_PASSPHRASE"
STAGES = (
    "ingest",
    "parse",
    "analyse-rules",
    "aggregate",
    "privacy-prepare",
    "llm-review",
    "restore",
    "rate",
)
PROJECT = {
    "app/__init__.py": "",
    "app/views.py": """\
from app.limits.rates import limit_for
from app.validators import clean_account
from secrets_store.keys import load_key


def get_balance(cursor, account_id):
    checked = clean_account(account_id)
    ceiling = limit_for(account_id)
    opened = load_key(account_id)
    cursor.execute("SELECT balance FROM accounts WHERE id = " + checked)
    return cursor.fetchone(), ceiling, opened
""",
    "app/validators.py": f'''\
def clean_account(typed):
    partner_key = "{CANARY_KEY}"
    if not typed.isdigit():
        raise ValueError(partner_key)
    return str(int(typed))


def unrelated_report(rows):
    return [row for row in rows if row]
''',
    "app/routes.py": """\
from app.views import get_balance


def balance_page(request, cursor):
    wanted = request.args["account"]
    return get_balance(cursor, wanted)
""",
    "app/limits/__init__.py": "",
    "app/limits/rates.py": "def limit_for(account):\n    return account.premium_ceiling\n",
    "secrets_store/keys.py": "def load_key(name):\n    return name + 'unlock-phrase'\n",
}
_CALLS = re.compile(r"= (fn_\d+)\(")
Answer = dict[str, Any]
Script = Sequence[Callable[[str], Answer]]


def verdict(
    vulnerable: bool | None,
    *,
    confidence: str = "low",
    ask: Sequence[tuple[str, str]] = (),
    cited: Sequence[int] = (),
    reasoning: str = "The value reaches the query.",
) -> Answer:
    """One triage answer; ``ask`` is ``(kind, symbol)`` pairs."""
    return {
        "is_vulnerable": vulnerable,
        "confidence": confidence,
        "cwe": [89],
        "reasoning": reasoning,
        "impact": "",
        "remediation": "",
        "needs_context": [
            {"kind": kind, "symbol": symbol, "reason": "Its body decides the verdict."}
            for kind, symbol in ask
        ],
        "cited_lines": list(cited),
    }


def called(prompt: str) -> list[str]:
    """The stand-in names the reported function calls, in source order: validator, limit, key."""
    return list(dict.fromkeys(_CALLS.findall(code_of(prompt))))


def code_of(prompt: str) -> str:
    """The payload text of a prompt, from its header line."""
    return prompt[prompt.rindex("codekavach_payload") - 2 :]


def line_with(prompt: str, needle: str) -> int:
    """The payload line on which ``needle`` first occurs, as a model would cite it."""
    return next(n for n, text in enumerate(code_of(prompt).splitlines(), 1) if needle in text)


@dataclass
class ScriptedProvider(MockProvider):
    """The mock provider with scripted answers; the last answer repeats."""

    script: Script = ()
    prompts: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        super().__init__("mock")

    def respond(self, request: PreparedRequest) -> RawResponse:
        messages = json.loads(request.body)["messages"]
        prompt = "\n".join(message["content"] for message in messages)
        step = self.script[min(len(self.prompts), len(self.script) - 1)]
        self.prompts.append(prompt)
        return RawResponse(200, json.dumps({"content": step(prompt)}).encode("utf-8"))


def write_project(into: Path, files: dict[str, str] | None = None) -> Path:
    root = into / "project"
    for path, text in (files or PROJECT).items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (root / ".git").mkdir()
    return root


def settings_overrides(**slice_: Any) -> dict[str, Any]:
    return {
        # The second look adds a request of its own; tests/integration/test_second_look.py asks it.
        "llm": {"tasks": ["triage"], "verify": "off"},
        "privacy": {
            "never_send": ["secrets_store/**"],
            "paths": [{"pattern": "app/limits/**", "level": "L4"}],
            "slice": slice_,
        },
    }


class RemoteScriptedProvider(ScriptedProvider):
    """The scripted model behind the (replaced) transport, so the cache and the budget apply."""

    respond = None  # type: ignore[assignment]

    def send(self, request: Any, _ticket: Any, **_: Any) -> Any:
        """Stands in for ``Transport.send``."""
        raw = ScriptedProvider.respond(self, request)
        return SimpleNamespace(status=raw.status, body=raw.body, headers={})


@dataclass
class ContextScan:
    """A finished scan and how to read what it left behind."""

    outcome: ScanOutcome
    settings: Settings

    @property
    def layout(self) -> StateLayout:
        return StateLayout(self.outcome.state_dir)

    @property
    def scan_id(self) -> str:
        return str(self.outcome.scan.id)

    @property
    def store(self) -> OnDiskArtefactStore:
        return OnDiskArtefactStore.open_existing(self.layout, self.scan_id)

    @property
    def reader(self) -> LedgerReader:
        return open_reader(self.layout, settings=self.settings)

    def ledger(self, outcome: EgressOutcome | None = None) -> list[EgressRecord]:
        """The scan's entries, in order; with ``outcome`` only those."""
        found = self.reader.records(self.scan_id)
        return [r for r in found if outcome is None or r.outcome is outcome]

    def texts(self) -> list[str]:
        """The payload text behind every entry that asked to send one."""
        reader = self.reader
        wanted = {EgressOutcome.SENT, EgressOutcome.BLOCKED}
        found = (reader.payload_text(r.payload_hash) for r in self.ledger() if r.outcome in wanted)
        return [text.expose() for text in found if text is not None]

    def finding(self, path: str = "app/views.py") -> Finding:
        found = self.store.get_list(keys.FINDINGS, Finding)
        return next(f for f in found if f.locations[0].path == path)

    def verdict(self) -> RestoredVerdict:
        (only,) = self.store.get_list(keys.VERDICTS_RESTORED, RestoredVerdict)
        return only


def scan_with(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    provider: MockProvider,
    overrides: dict[str, Any] | None = None,
    *,
    stages: Sequence[str] = STAGES,
    ingest_options: dict[str, object] | None = None,
    salt: str = SALT_HEX,
    persist: bool = False,
) -> ContextScan:
    """Scan ``root`` with ``provider`` answering; every stage is the shipped one."""
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
    monkeypatch.setattr("codekavach.llm.stages.build_provider", lambda *a, **k: provider)
    loaded = load_settings(
        target=root,
        env={
            "CODEKAVACH_HOME": str(root.parent / "home"),
            "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
            "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
        },
        cli_overrides=overrides or settings_overrides(),
    )
    outcome = run_scan(
        loaded,
        str(root),
        salt=ScanSalt.from_hex(salt),
        registry=stages_registry(*stages),
        persist=persist,
        ingest_options=ingest_options,
    )
    return ContextScan(outcome, loaded.settings)
