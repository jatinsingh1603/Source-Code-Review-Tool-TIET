"""A rescan of unchanged code sees what changed beside the code.

Rule packs and the advisory mirror are read from disk and are no input artefact of a stage. A
result served from the stage cache would hide every rule and advisory added since the last scan.
"""

import json
import shutil
import zipfile
from pathlib import Path

import pytest

from codekavach.config import load_settings
from codekavach.core.models import Finding
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from tests.support.ingest import SALT_HEX, stages_registry

RULES = Path(__file__).parents[2] / "rules" / "mit" / "packs" / "default"
ADVISORY = {
    "id": "OSV-SYNTHETIC-1",
    "summary": "A synthetic advisory for this test",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "synthetic-package"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}],
        }
    ],
    "database_specific": {"severity": "HIGH"},
}


def _rules_found(root: Path, *stages: str, rule_path: Path | None = None) -> list[str]:
    engines = {} if rule_path is None else {"rule_packs": [], "rule_paths": [str(rule_path)]}
    outcome = run_scan(
        load_settings(
            target=root,
            env={"CODEKAVACH_HOME": str(root.parent / "home")},
            cli_overrides={"engines": engines} if engines else {},
        ),
        str(root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry("ingest", "parse", *stages, "aggregate", "rate"),
        persist=False,
    )
    store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
    found = store.get_list(keys.FINDINGS, Finding)
    return sorted(finding.provenance.engines[0].rule_id for finding in found)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    directory = tmp_path / "project"
    directory.mkdir()
    return directory


def test_an_advisory_added_after_the_first_scan_is_reported(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mirror = tmp_path / "mirror"
    (mirror / "osv").mkdir(parents=True)
    monkeypatch.setenv("CODEKAVACH_SCA_MIRROR", str(mirror))
    (root / "requirements.txt").write_text("synthetic-package==1.0\n", encoding="utf-8")
    assert _rules_found(root, "analyse-sca") == []
    with zipfile.ZipFile(mirror / "osv" / "PyPI.zip", "w") as archive:
        archive.writestr("OSV-SYNTHETIC-1.json", json.dumps(ADVISORY))
    assert len(_rules_found(root, "analyse-sca")) == 1


def test_a_rule_added_to_a_pack_after_the_first_scan_is_applied(root: Path, tmp_path: Path) -> None:
    pack = tmp_path / "mit" / "packs" / "house"
    (pack / "crypto").mkdir(parents=True)
    shipped = (RULES / "pack.yaml").read_text(encoding="utf-8")
    text = shipped.replace("id: default", "id: house", 1)
    (pack / "pack.yaml").write_text(text, encoding="utf-8")
    rules = {path.name: path for path in RULES.rglob("java.crypto.*.yaml")}
    shutil.copy(rules["java.crypto.insecure-random.yaml"], pack / "crypto")
    (root / "A.java").write_text(
        'class A { Object f() throws Exception { return MessageDigest.getInstance("MD5"); } }\n',
        encoding="utf-8",
    )
    assert _rules_found(root, "analyse-rules", rule_path=pack) == []
    shutil.copy(rules["java.crypto.weak-algorithm.yaml"], pack / "crypto")
    assert _rules_found(root, "analyse-rules", rule_path=pack) == ["java.crypto.weak-algorithm"]
