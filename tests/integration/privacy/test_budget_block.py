"""A provider's exposure budget blocks slices before they leave (E26-01, #252).

KavachBank is scanned twice with a mock provider: once with no provider budget and once with a
10 % budget for that provider, counted in functions. The second scan must disclose fewer
functions, report the blocked count in the attestation rows and keep its account on disk free of
any path.
"""

import json
import socket
from collections.abc import Iterator
from pathlib import Path

import pytest

from codekavach.config.paths import user_config_file
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.aggregation import ACCOUNT_FILE
from tests.integration.privacy.test_policy_scenarios import (
    PASSPHRASE_VARIABLE,
    Run,
    make_project,
    scan,
    user_config,
)

pytestmark = pytest.mark.privacy

TIER = "private"
BUDGET = '[privacy.egress]\naggregation_unit = "symbol"\nprovider_budget_pct = {bank_llm = 10.0}\n'

SCAN_CEILING = "[privacy.egress]\naggregation_budget_pct = 15.0\n"


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


@pytest.fixture(scope="module", autouse=True)
def vault_passphrase() -> Iterator[None]:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
        yield


def _scan(base: Path, extra: str) -> tuple[Run, dict[str, str]]:
    project = make_project(base, TIER)
    user_config_file(project.env).write_text(user_config(TIER) + extra, encoding="utf-8")
    run = scan(project)
    store = OnDiskArtefactStore.open_existing(
        StateLayout(run.outcome.state_dir), run.outcome.scan.id
    )
    return run, dict(store.get(keys.DISCLOSURE, DisclosureRows).rows)


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> tuple[tuple[Run, dict[str, str]], ...]:
    free = _scan(tmp_path_factory.mktemp("free"), "")
    capped = _scan(tmp_path_factory.mktemp("capped"), BUDGET)
    ceiling = _scan(tmp_path_factory.mktemp("ceiling"), SCAN_CEILING)
    return free, capped, ceiling


def test_the_provider_budget_blocks_slices(runs: tuple[tuple[Run, dict[str, str]], ...]) -> None:
    (_, free), (_, capped), _ = runs
    assert free["budget_blocked"] == "0"
    assert int(capped["budget_blocked"]) > 0
    shown = int(capped["exposure_symbols"].split("/")[0])
    total = int(capped["exposure_symbols"].split("/")[1])
    assert shown * 100 <= total * 10  # the 10 % ceiling held
    assert int(free["exposure_symbols"].split("/")[0]) > shown


def test_the_attestation_names_the_unit(runs: tuple[tuple[Run, dict[str, str]], ...]) -> None:
    (_, capped) = runs[1]
    assert capped["exposure_unit"] == "symbol"
    assert "vendored" in capped["exposure_excludes"]


def test_the_account_on_disk_is_vault_keyed(runs: tuple[tuple[Run, dict[str, str]], ...]) -> None:
    run, _ = runs[1]
    raw = json.loads((run.outcome.state_dir / ACCOUNT_FILE).read_text(encoding="utf-8"))
    assert raw["schema_version"] == 2
    assert raw["keyed_by"] == "vault"
    assert "pepper" not in raw
    assert "services" not in json.dumps(raw)


def test_every_block_is_ledgered_and_every_candidate_reported(
    runs: tuple[tuple[Run, dict[str, str]], ...],
) -> None:
    """With a 15 % scan ceiling, blocked requests are in the ledger and the findings remain."""
    (free_run, _), _, (run, rows) = runs
    blocked = [r for r in run.ledger if r.block_code == "aggregation_budget"]
    assert int(rows["budget_blocked"]) > 0
    assert len({r.candidate_id for r in blocked}) >= int(rows["budget_blocked"])
    assert {f.fingerprint for f in run.findings} == {f.fingerprint for f in free_run.findings}
