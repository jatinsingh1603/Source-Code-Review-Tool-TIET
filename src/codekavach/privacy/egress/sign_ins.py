"""The record of cloud sign-ins: one entry each time a provider's identity asks for a credential.

Owning epic: E22 (``docs/adr/ADR-0003-exception-cloud-sign-in.md``).

A sign-in is a connection that carries no payload, so it does not belong among the entries of the
ledger; it is written beside them (``ledger/sign-ins.ndjson``, see ``privacy.egress.sealed_log``)
before the connection is made. An entry holds the provider entry, the method and the host. It never
holds an account name, a secret or a token.
"""

from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.config.identity import IdentityMethod
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import LedgerReader
from codekavach.privacy.egress.sealed_log import LogEntry, SealedLog

SIGN_INS: Final = "sign-ins"


class SignInEntry(LogEntry):
    """One connection to a cloud's sign-in service."""

    kind: Literal["sign_in"] = "sign_in"
    scan_id: str = Field(max_length=128)
    provider: str = Field(min_length=1, max_length=128)
    method: IdentityMethod
    host: str = Field(max_length=253)


class SignInLog(SealedLog[SignInEntry]):
    """The sign-ins of one state directory."""

    NAME: ClassVar[str] = SIGN_INS
    KEY_LABEL: ClassVar[bytes] = b"ck-cloud-sign-ins-head-v1"
    WHAT: ClassVar[str] = "record of cloud sign-ins"
    entry_type = SignInEntry

    def record(self, *, scan_id: str, provider: str, method: IdentityMethod, host: str) -> None:
        """Write the entry of a connection that is about to be made.

        Raises:
            LedgerError: the record cannot be extended; the connection must not be made.
            OSError: the entry could not be written; the same holds.
        """
        self.append(
            lambda place: SignInEntry(
                **place, scan_id=scan_id, provider=provider, method=method, host=host
            )
        )

    def of_scan(self, scan_id: str | None) -> tuple[SignInEntry, ...]:
        """The entries of one scan, or all."""
        return tuple(e for e in self.entries() if scan_id is None or e.scan_id == scan_id)


def sign_in_log(layout: StateLayout, ledger: LedgerReader) -> SignInLog:
    """The record below ``layout``, sealed with the key of ``ledger``."""
    return SignInLog(layout, ledger)


__all__ = ["SIGN_INS", "SignInEntry", "SignInLog", "sign_in_log"]
