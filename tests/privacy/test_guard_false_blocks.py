"""How often the guard refuses a request that holds nothing of the client's (issue #253).

The code under review is a part of CodeKavach itself: a real program with public imports, words
that the tool also writes into its requests, credential-like names and no secret. Every slice went
through the redactor and the pseudonymiser, so a request that the guard refuses is a false alarm,
and a false alarm costs a finding its review. A leak would be refused as well, so a rise above the
tolerance is looked at either way.
"""

import shutil
from collections import Counter
from pathlib import Path

import pytest

import codekavach
from codekavach.config import load_settings
from codekavach.config.paths import user_config_file
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import open_reader
from tests.support.ingest import SALT_HEX, stages_registry

pytestmark = [pytest.mark.privacy, pytest.mark.slow]
PASSPHRASE_VARIABLE = "CK_TEST_VAULT_PASSPHRASE"
PACKAGES = ("privacy/vault", "privacy/egress", "ingest")
TOLERATED_SHARE = 0.05
"""Refused requests of all requests. None is refused at the time of writing."""


def outcomes(base: Path, level: str) -> tuple[Counter[str], Counter[str]]:
    """How each request ended, and the error of each slice that was not prepared."""
    root = base / "project"
    (root / ".git").mkdir(parents=True)
    source = Path(codekavach.__file__).parent
    for package in PACKAGES:
        shutil.copytree(
            source / package, root / package, ignore=shutil.ignore_patterns("__pycache__", "data")
        )
    env = {
        "CODEKAVACH_HOME": str(base / "home"),
        "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
        "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
        "CODEKAVACH_PRIVACY__LEVEL": level,
    }
    config = user_config_file(env)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        '[llm]\ndefault_provider = "mock"\ntasks = ["triage", "discover"]\ndiscovery_limit = 40\n'
        "[llm.task_shares]\ndiscover = 1.0\n[llm.defence]\nmax_candidates_per_scan = 200\n",
        encoding="utf-8",
    )
    loaded = load_settings(target=root, env=env)
    outcome = run_scan(
        loaded,
        str(root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(
            "ingest", "parse", "analyse-rules", "analyse-taint", "aggregate", "privacy-prepare",
            "llm-review",
        ),
        persist=False,
    )  # fmt: skip
    reader = open_reader(StateLayout(outcome.state_dir), settings=loaded.settings)
    ended = Counter(
        str(record.block_code) if record.outcome is EgressOutcome.BLOCKED else "sent"
        for record in reader.records(outcome.scan.id)
        if record.outcome in (EgressOutcome.SENT, EgressOutcome.BLOCKED)
    )
    failed = Counter(
        item.error_code for item in outcome.result.item_failures if item.stage == "privacy-prepare"
    )
    return ended, failed


@pytest.mark.parametrize(("level", "least"), [("L1", 5), ("L3", 8)])
def test_the_guard_refuses_next_to_none_of_the_tools_own_code(
    level: str, least: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
    ended, failed = outcomes(tmp_path, level)
    assert ended["sent"] >= least, ended
    refused = ended.total() - ended["sent"]
    assert refused <= TOLERATED_SHARE * ended.total(), ended
    assert failed.total() <= TOLERATED_SHARE * (ended.total() + failed.total()), failed
