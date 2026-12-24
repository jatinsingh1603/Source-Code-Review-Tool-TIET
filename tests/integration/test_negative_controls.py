"""No analysis of a whole scan reports a safe counterpart of a planted flaw (E13-01).

The other suites look at one analysis each. A reader of a report sees them all together, so this
one runs every analysis that ships over ``fixtures/kavachbank`` and reads the findings of the scan.
"""

import pytest

from codekavach.config import load_settings
from codekavach.core.models import Candidate
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from tests.integration.test_kavachbank_candidates import copy_fixture
from tests.support.ingest import SALT_HEX, stages_registry
from tests.support.kavachbank import load_manifest, load_negative_controls

STAGES = (
    "ingest",
    "parse",
    "analyse-rules",
    "analyse-secrets",
    "analyse-taint",
    "analyse-authz",
    "analyse-iac",
    "analyse-sca",
    "aggregate",
)


@pytest.fixture(scope="module")
def candidates(tmp_path_factory: pytest.TempPathFactory) -> list[Candidate]:
    root = copy_fixture(tmp_path_factory.mktemp("controls"))
    loaded = load_settings(target=root, env={"CODEKAVACH_HOME": str(root.parent / "home")})
    outcome = run_scan(
        loaded,
        str(root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(*STAGES),
        persist=False,
    )
    assert not outcome.result.failed_stages()
    store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
    return store.get_list(keys.CANDIDATES, Candidate)


def at(candidate: Candidate, path: str, line: int, tolerance: int = 0) -> bool:
    where = candidate.primary_location
    end = where.end_line or where.start_line
    return where.path == path and where.start_line - tolerance <= line <= end + tolerance


def test_no_safe_counterpart_is_reported(candidates: list[Candidate]) -> None:
    reported = [
        (control.id, candidate.rule_id)
        for control in load_negative_controls()
        for candidate in candidates
        if at(candidate, control.file, control.line)
    ]
    assert reported == []


def test_every_planted_flaw_next_to_them_is(candidates: list[Candidate]) -> None:
    missed = [
        each.id
        for each in load_manifest().planted_vulnerabilities
        if not any(at(c, each.file, each.line, 2) and each.cwe in c.cwe for c in candidates)
    ]
    assert missed == []
