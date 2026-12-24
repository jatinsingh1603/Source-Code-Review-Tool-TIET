"""Nothing a scan leaves in the state directory is readable by group or others (I3).

The store writes every file 0o600 and every directory 0o700 (``core.store.layout``), so a copied
or moved state directory does not depend on its parent for protection. This scans the canary
corpus and walks the whole state directory: the vault, the ledger, the caches, the scan index and
the side files of the stages.
"""

import os
import stat
from pathlib import Path

import pytest

from tests.integration.test_privacy_pipeline import no_sockets, run_and_capture, vault_passphrase
from tests.support.canary import materialise

pytestmark = [
    pytest.mark.privacy,
    pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits only"),
]

__all__ = ["no_sockets", "vault_passphrase"]  # autouse fixtures of the pipeline module

PRIVATE = stat.S_IRWXG | stat.S_IRWXO


def test_every_state_file_and_directory_is_private_to_the_owner(tmp_path: Path) -> None:
    corpus = materialise(tmp_path)
    run = run_and_capture(corpus, home="home", overrides={"privacy": {"level": "L2"}})
    state = Path(run.outcome.state_dir)
    paths = [state, *state.rglob("*")]
    assert any(path.name == "aggregate.decisions.json" for path in paths)
    assert (state / "vault" / "vault.db").is_file()
    exposed = sorted(
        f"{oct(stat.S_IMODE(path.lstat().st_mode))} {path.relative_to(state.parent)}"
        for path in paths
        if not path.is_symlink() and path.lstat().st_mode & PRIVATE
    )
    assert not exposed, f"readable by group or others: {exposed}"
