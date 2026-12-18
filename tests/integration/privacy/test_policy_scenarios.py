"""Bank-strict policy scenarios (E25-03): what the organisation policy promises, end to end.

Every row of the scenario table in the issue is a test here. The organisation policy is the
shipped ``docs/examples/policy.bank-strict.toml`` and the profile is the built-in ``bank-strict``.
The provider is the mock adapter, given an explicit trust tier, so a "public" provider opens no
connection: the run is offline and the ledger still records what would have left.

The last scenario is the important one: the level ``codekavach privacy explain`` prints for a
candidate is the level of that candidate's ledger entry, so the explanation is evidence of the
behaviour rather than commentary on it.
"""

import json
import os
import shutil
import socket
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import LoadedConfig, load_settings
from codekavach.config.errors import ConfigError
from codekavach.config.paths import user_config_file
from codekavach.core.models import Candidate
from codekavach.core.models.egress import EgressRecord
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.finding import Finding
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import ScanOutcome, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.policy.engine import PolicyEngine
from codekavach.privacy.policy.errors import PolicyError
from codekavach.privacy.policy.records import PolicyDecisionRow
from codekavach.report.model.build import build_report_document, summarise_ledger
from codekavach.report.render.html import render_html
from tests.support.cli import run_cli
from tests.support.ingest import SALT_HEX, stages_registry
from tests.support.kavachbank import FIXTURE_ROOT

pytestmark = pytest.mark.privacy

REPO = Path(__file__).resolve().parents[3]
ORG_POLICY = REPO / "docs" / "examples" / "policy.bank-strict.toml"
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
PASSPHRASE_VARIABLE = "CK_TEST_VAULT_PASSPHRASE"
KEY_FILE = "services/api/keys/security.py"


def user_config(tier: str) -> str:
    """A user file naming a mock provider of the given trust tier; triage only."""
    return (
        "[llm]\n"
        'default_provider = "bank_llm"\n'
        'tasks = ["triage"]\n'
        "[llm.providers.bank_llm]\n"
        'kind = "mock"\n'
        f'trust_tier = "{tier}"\n'
    )


@dataclass
class Project:
    """A copy of KavachBank with a key-material file, a user home and the organisation policy."""

    root: Path
    home: Path
    env: dict[str, str]

    def load(self, *, trust_project_config: bool = False) -> LoadedConfig:
        return load_settings(
            target=self.root,
            profile="bank-strict",
            env=self.env,
            trust_project_config=trust_project_config,
        )


@dataclass
class Run:
    """A finished scan and what it stored."""

    outcome: ScanOutcome
    ledger: list[EgressRecord]
    rows: list[PolicyDecisionRow]
    candidates: list[Candidate]
    findings: list[Finding]


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A "public" provider here is the mock: any connection attempt fails the test."""

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


@pytest.fixture(scope="module", autouse=True)
def vault_passphrase() -> Iterator[None]:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
        yield


def make_project(base: Path, tier: str) -> Project:
    root = base / "kavachbank"
    shutil.copytree(FIXTURE_ROOT, root)
    (root / ".git").mkdir()
    key_file = root / KEY_FILE
    key_file.parent.mkdir(parents=True)
    shutil.copyfile(root / "services" / "api" / "security.py", key_file)
    home = base / "home"
    policy = base / "outside" / "policy.toml"
    policy.parent.mkdir()
    shutil.copyfile(ORG_POLICY, policy)
    env = {
        "CODEKAVACH_HOME": str(home),
        "CODEKAVACH_ORG_POLICY": str(policy),
        "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
        "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
    }
    config = user_config_file(env)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(user_config(tier), encoding="utf-8")
    return Project(root=root, home=home, env=env)


def scan(project: Project) -> Run:
    loaded = project.load()
    outcome = run_scan(
        loaded,
        str(project.root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(*STAGES),
        persist=False,
    )
    store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
    return Run(
        outcome=outcome,
        ledger=list(open_reader(StateLayout(outcome.state_dir)).records(outcome.scan.id)),
        rows=store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow),
        candidates=store.get_list(keys.CANDIDATES, Candidate),
        findings=store.get_list(keys.FINDINGS, Finding),
    )


@pytest.fixture(scope="module")
def public(tmp_path_factory: pytest.TempPathFactory) -> tuple[Project, Run]:
    project = make_project(tmp_path_factory.mktemp("bank-public"), "public")
    return project, scan(project)


@pytest.fixture(scope="module")
def private(tmp_path_factory: pytest.TempPathFactory) -> tuple[Project, Run]:
    project = make_project(tmp_path_factory.mktemp("bank-private"), "private")
    return project, scan(project)


def key_candidates(run: Run) -> set[str]:
    return {str(c.id) for c in run.candidates if c.locations[0].path == KEY_FILE}


# --- public provider, ordinary file -------------------------------------------------------------


def test_a_public_provider_gets_abstract_facts_only(public: tuple[Project, Run]) -> None:
    _, run = public
    sent = [r for r in run.ledger if r.outcome is EgressOutcome.SENT]
    assert sent
    assert {r.level for r in sent} == {PrivacyLevel.L4}
    assert {r.task for r in sent} == {"abstract_triage"}
    assert {r.policy_rule_key for r in sent} == {"provider_tier:public"}
    assert len({r.policy_hash for r in run.ledger}) == 1


def test_the_attestation_states_l4_for_every_sent_candidate(public: tuple[Project, Run]) -> None:
    project, run = public
    loaded = project.load()
    attestation = build_attestation(
        StateLayout(run.outcome.state_dir),
        run.outcome.scan.id,
        loaded.settings,
    )
    assert set(attestation.levels_by_candidate) == {"L4"}
    assert attestation.policy_hash == run.ledger[0].policy_hash
    assert attestation.never_send == len(key_candidates(run))


def test_the_report_attestation_groups_levels_and_lists_no_file(
    public: tuple[Project, Run],
) -> None:
    project, run = public
    settings = project.load().settings
    summary = summarise_ledger(run.outcome.state_dir, run.outcome.scan.id, settings)
    document = build_report_document(run.outcome.scan, run.findings, settings, summary)
    att = document.privacy_attestation
    assert att is not None
    assert att.policy_hash is not None
    assert att.policy_hash == run.ledger[0].policy_hash
    assert att.levels_by_provider == (("bank_llm", "L4"),)
    assert att.never_send_paths == len(key_candidates(run))
    assert att.comments_retained is False
    assert att.levels_by_path_group == (
        ("services/**", "L4", len(run.rows) - len(key_candidates(run))),
    )
    page = render_html(document)
    section = page[page.index('id="privacy"') : page.index('id="appendix"')]
    assert att.policy_hash in section
    assert "Candidates under services/**" in section
    assert not any(c.locations[0].path in section for c in run.candidates)


# --- private tenancy, ordinary file -------------------------------------------------------------


def test_a_private_tenancy_resolves_to_l3(private: tuple[Project, Run]) -> None:
    _, run = private
    sent = [r for r in run.ledger if r.outcome is EgressOutcome.SENT]
    assert sent
    assert {r.level for r in sent} == {PrivacyLevel.L3}
    assert {r.task for r in sent} == {"triage"}


# --- key material -------------------------------------------------------------------------------


@pytest.mark.parametrize("which", ["public", "private"])
def test_key_material_is_never_sent_and_still_reported(
    which: str, request: pytest.FixtureRequest
) -> None:
    _, run = request.getfixturevalue(which)
    held = key_candidates(run)
    assert held, "the copied key-material file produces candidates"
    codes = {str(row.candidate_id): row.block_code for row in run.rows}
    assert {codes[c] for c in held} == {"policy_never_send"}
    assert not held & {str(r.candidate_id) for r in run.ledger}
    reported = {loc.path for f in run.findings for loc in f.locations}
    assert KEY_FILE in reported  # reported from deterministic evidence


# --- the project tries to loosen ----------------------------------------------------------------


def test_a_project_file_cannot_lower_the_level(tmp_path: Path) -> None:
    project = make_project(tmp_path, "public")
    (project.root / "codekavach.toml").write_text('[privacy]\nlevel = "L1"\n', encoding="utf-8")
    with pytest.raises(ConfigError) as untrusted:
        project.load()
    assert "CK-CFG-041" in str(untrusted.value)
    # The organisation policy forbids trusting a project file, so trusting it changes nothing.
    with pytest.raises(ConfigError) as trusted:
        project.load(trust_project_config=True)
    assert "CK-CFG-041" in str(trusted.value)
    assert not (project.root / ".codekavach").exists()  # nothing ran, nothing was sent


def test_a_project_policy_cannot_lower_the_level(tmp_path: Path) -> None:
    project = make_project(tmp_path, "public")
    (project.root / "codekavach.policy.toml").write_text(
        'policy_version = 1\n[[path]]\npattern = "services/**"\nlevel = "L1"\n', encoding="utf-8"
    )
    loaded = project.load()
    with pytest.raises(PolicyError) as refused:
        PolicyEngine.discover(loaded.settings, loaded.project_root)
    assert refused.value.code == "CK-POL-006"
    outcome = run_scan(
        loaded,
        str(project.root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(*STAGES),
        persist=False,
    )
    ledger = list(open_reader(StateLayout(outcome.state_dir)).records(outcome.scan.id))
    assert not [r for r in ledger if r.outcome is EgressOutcome.SENT]


# --- the policy changes mid-scan ----------------------------------------------------------------


def test_a_policy_change_mid_scan_does_not_reach_later_candidates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = make_project(tmp_path, "private")
    policy = project.root / "codekavach.policy.toml"
    policy.write_text('policy_version = 1\n[[language]]\nlanguage = "python"\nlevel = "L4"\n')
    loaded = project.load()
    expected = PolicyEngine.discover(loaded.settings, loaded.project_root).policy_hash
    original = PolicyEngine.resolve
    calls = {"n": 0}

    def resolve_then_replace(self: PolicyEngine, *args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:  # a hostile or careless edit after the first candidate
            policy.write_text('policy_version = 1\n[[path]]\npattern = "**"\nnever_send = true\n')
        return original(self, *args, **kwargs)

    monkeypatch.setattr(PolicyEngine, "resolve", resolve_then_replace)
    run = scan(project)
    assert calls["n"] > 1
    held = key_candidates(run)
    rest = [r for r in run.rows if str(r.candidate_id) not in held]
    assert rest and not any(r.withheld for r in rest)  # the replaced file would withhold all
    python = [r for r in run.ledger if r.policy_rule_key == "language:0"]  # the first [[language]]
    assert python and {r.level for r in python} == {PrivacyLevel.L4}
    assert {r.policy_hash for r in run.ledger} == {expected}


# --- explain matches behaviour ------------------------------------------------------------------


@pytest.mark.parametrize("which", ["public", "private"])
def test_explain_prints_the_level_the_ledger_recorded(
    which: str, request: pytest.FixtureRequest
) -> None:
    project, run = request.getfixturevalue(which)
    by_candidate: dict[str, set[str]] = {}
    for record in run.ledger:
        if record.candidate_id is not None:
            by_candidate.setdefault(str(record.candidate_id), set()).add(record.level.value)
    assert by_candidate
    env = {k: v for k, v in project.env.items() if k != "CODEKAVACH_HOME"}
    checked = Counter[str]()
    for candidate_id, levels in sorted(by_candidate.items())[:4]:
        result = run_cli(
            ["--json", "--profile", "bank-strict", "privacy", "explain", candidate_id],
            cwd=project.root,
            env=env,
            home=project.home,
        )
        assert result.exit_code == 0, result.stderr
        data = json.loads(result.stdout)["data"]
        assert levels == {data["level"]}
        assert data["policy_hash"] == run.ledger[0].policy_hash
        checked[data["level"]] += 1
    assert sum(checked.values()) == min(4, len(by_candidate))


def test_the_environment_was_not_changed() -> None:
    assert "CODEKAVACH_ORG_POLICY" not in os.environ
