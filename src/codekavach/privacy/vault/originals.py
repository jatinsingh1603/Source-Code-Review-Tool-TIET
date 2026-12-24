"""The names one stored scan replaced, for checking its payloads again (#281).

Owning epic: E10.

The leakage evaluation asks whether a payload that was sent contains a name the vault says was
replaced. That needs the originals of one scan and nothing else of the vault, so this is all it
gets: ``open_scan_originals`` yields them lazily to the egress guard's own scanner, and no mapping
record, pseudonym or key leaves this package (I3). ``open_name_judge`` answers the other question of
that evaluation, how good a guess of a replaced name is: the caller hands over the token and a
function that compares, and gets back only what the function returns. ``codekavach.eval`` loads this
module at run time, as the command line does with ``vault.admin``: the ``vault-record-locality``
contract keeps it from importing anything that could hold a mapping.
"""

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from codekavach.config import Settings
from codekavach.privacy.pseudonymise.linkage import pseudonyms_in
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault.store import Vault

MIN_LENGTH = 4


class ScanOriginals:
    """The vault as the guard's scanner sees it, limited to the names one scan replaced.

    A later scan of the project may have replaced a name that this scan left in clear on purpose
    (a public API name, a name only listed since); it says nothing about this scan's payloads.
    """

    __ck_never_persist__ = True

    def __init__(self, vault: Vault, scan_id: str) -> None:
        self._vault = vault
        self._scan_id = scan_id

    def __repr__(self) -> str:
        return "ScanOriginals()"

    def iter_originals(self, *, min_len: int = MIN_LENGTH) -> Iterator[str]:
        """Each original of the scan, lazily. The caller must not store, log or copy them."""
        for original in self._vault.iter_originals(min_len=min_len):
            if self._vault.reverse(original, scan_id=self._scan_id) is not None:
                yield original


@contextmanager
def open_scan_originals(
    state_dir: Path, scan_id: str, settings: Settings
) -> Iterator[ScanOriginals]:
    """The originals of ``scan_id`` in the vault below ``state_dir``; never creates a vault.

    Raises:
        VaultError: there is no vault, or its key cannot be used here.
    """
    with Vault(
        vault_path(state_dir), settings.privacy.vault.key_source, settings=settings, create=False
    ) as vault:
        yield ScanOriginals(vault, scan_id)


class NameJudge:
    """Compares guesses with the names one scan replaced, without handing the names out."""

    __ck_never_persist__ = True

    def __init__(self, vault: Vault, scan_id: str) -> None:
        self._vault = vault
        self._scan_id = scan_id

    def __repr__(self) -> str:
        return "NameJudge()"

    def knows(self, token: str) -> bool:
        """Whether ``token`` is a pseudonym this scan gave out."""
        return (
            token in pseudonyms_in(token)
            and self._vault.get_record(token, scan_id=self._scan_id) is not None
        )

    def judge[T](self, tokens: Sequence[str], compare: Callable[[Sequence[str]], T]) -> T:
        """``compare`` of the originals of ``tokens``, in that order.

        ``compare`` must return a score or a verdict, never an original or a part of one.

        Raises:
            KeyError: a token is not one of this scan; the message names the token only.
        """
        found = self._vault.lookup_many(tokens, scan_id=self._scan_id)
        missing = [token for token in tokens if token not in found]
        if missing:
            raise KeyError(f"no such pseudonym in this scan: {missing[0]}")
        return compare([found[token] for token in tokens])


@contextmanager
def open_name_judge(state_dir: Path, scan_id: str, settings: Settings) -> Iterator[NameJudge]:
    """The judge of the names ``scan_id`` replaced; never creates a vault.

    Raises:
        VaultError: there is no vault, or its key cannot be used here.
    """
    with Vault(
        vault_path(state_dir), settings.privacy.vault.key_source, settings=settings, create=False
    ) as vault:
        yield NameJudge(vault, scan_id)
