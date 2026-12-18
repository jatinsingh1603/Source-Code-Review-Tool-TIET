"""The exposure account on disk holds no path, file name or identifier (E26-01, I3 style).

The account keys each file by an HMAC under a pepper of its own and stores line intervals only,
so whatever the paths of the disclosed slices, none of their text reaches ``exposure.json``.
"""

from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.egress.aggregation import ExposureAccount, key_from_salt
from tests.support.payload import segment, slice_of

_PART = st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=6, max_size=14).filter(
    lambda part: part.strip("_") == part
)


@settings(max_examples=40, deadline=None)
@given(st.lists(st.tuples(_PART, _PART), min_size=1, max_size=6, unique=True))
def test_no_path_part_reaches_the_account_file(
    tmp_path_factory: pytest.TempPathFactory, paths: list[tuple[str, str]]
) -> None:
    file = tmp_path_factory.mktemp("exposure") / "exposure.json"
    account = ExposureAccount(1_000, path=file)
    for directory, name in paths:
        account.record("scan-1", "provider", slice_of(segment(f"{directory}/{name}.py", 3, ["x"])))
    account.save()
    stored = file.read_text(encoding="utf-8")
    for directory, name in paths:
        assert directory not in stored
        assert name not in stored
    assert ExposureAccount(1_000, path=file).snapshot("provider", scope="engagement").files == len(
        {f"{d}/{n}.py" for d, n in paths}
    )


def test_two_accounts_key_the_same_path_differently(tmp_path: Path) -> None:
    """A per-account pepper: two projects' account files cannot be joined on their keys."""
    keys = []
    for name in ("one", "two"):
        file = tmp_path / f"{name}.json"
        account = ExposureAccount(100, path=file)
        account.record("s", "p", slice_of(segment("billing/ledger.py", 1, ["x"])))
        account.save()
        keys.append(set(file.read_text(encoding="utf-8").split('"')))
    assert not {k for k in keys[0] & keys[1] if len(k) == 32}


def test_a_vault_keyed_account_stores_no_secret(tmp_path: Path) -> None:
    """Keyed from the vault salt, the file holds neither the salt, the key nor a pepper."""
    salt = ScanSalt.generate()
    key = key_from_salt(salt)
    file = tmp_path / "exposure.json"
    account = ExposureAccount(100, path=file, key=key)
    account.record(
        "s", "p", slice_of(segment("billing/ledger.py", 1, ["x"])), [("billing/ledger.py", "post")]
    )
    account.save()
    stored = file.read_text(encoding="utf-8")
    assert '"keyed_by": "vault"' in stored
    assert "pepper" not in stored
    assert salt.reveal().hex() not in stored
    assert key.hex() not in stored
    assert "ledger" not in stored
    assert "post" not in stored
