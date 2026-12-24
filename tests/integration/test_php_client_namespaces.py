"""A client namespace below a public PHP vendor's name does not leave the machine (I6, #253).

The scan runs through the real stages with the mock provider. The word miner is off, so only the
decision about names can hide the client's words.
"""

from pathlib import Path

import pytest

from codekavach.config import load_settings
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.stages import PrivacyPrepareStage
from tests.support.ingest import SALT_HEX, stages_registry

STAGES = ("ingest", "parse", "analyse-rules", "analyse-taint", "aggregate", "privacy-prepare")
PASSPHRASE_VARIABLE = "CK_TEST_VAULT_PASSPHRASE"


@pytest.mark.privacy
@pytest.mark.parametrize("level", ["L2", "L3"])
def test_the_declared_namespace_is_renamed(
    level: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "project"
    (root / "lib").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "lib" / "store.php").write_text(
        "<?php\nnamespace Firebase\\ZephyrLedger;\n"
        "class MarigoldStore { public static function rows($x) { return $x; } }\n",
        encoding="utf-8",
    )
    (root / "lib" / "page.php").write_text(
        "<?php\nuse Firebase\\ZephyrLedger\\MarigoldStore;\nuse Firebase\\JWT\\JWT;\n"
        "class Page {\n  public function show($db) {\n"
        '    $name = MarigoldStore::rows(JWT::decode($_GET["name"]));\n'
        '    return $db->query("SELECT * FROM users WHERE name = \'" . $name . "\'");\n  }\n}\n',
        encoding="utf-8",
    )
    sent: list[str] = []
    original = PrivacyPrepareStage.run

    def spy(self: PrivacyPrepareStage, ctx: RunContext) -> None:
        original(self, ctx)
        payloads = ctx.artefacts.get_object(keys.PAYLOADS_SANITISED)
        assert isinstance(payloads, list)
        sent.extend(payload.text.expose() for payload in payloads)

    monkeypatch.setattr(PrivacyPrepareStage, "run", spy)
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
    loaded = load_settings(
        target=root,
        env={
            "CODEKAVACH_HOME": str(tmp_path / "home"),
            "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
            "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
        },
        cli_overrides={"privacy": {"level": level, "domain_miner": {"apply": "off"}}},
    )
    run_scan(
        loaded,
        str(root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(*STAGES),
        persist=False,
    )
    assert len(sent) == 1
    assert "JWT" in sent[0]
    assert "zephyr" not in sent[0].lower()
    assert "marigold" not in sent[0].lower()
