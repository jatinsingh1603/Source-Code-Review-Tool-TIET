"""The literal policy of one pseudonymisation run: numbers and enumeration strings (E26-02).

Owning epic: E26.

``privacy.literals`` decides how numbers and enumeration-like strings reach a payload. The
renamers sit several calls below the engine, so the policy is carried in a context variable that
``Pseudonymiser.apply`` sets for the duration of one payload (``use_policy``) and the shapers read
(``current_policy``). The default policy is the built-in behaviour: numbers bucketed, enumeration
strings pseudonymised, no security vocabulary kept, so code that runs outside an engine call keeps
the conservative behaviour.

The security vocabulary keep-list is the one setting that increases disclosure: it is restricted
(untrusted project configuration cannot set it), off by default, logged when on, and stated in the
attestation. Its words are the generic role and permission vocabulary of
``docs/research/INSIGHTS.md`` section 3.4, never a client's.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Final, Literal

SECURITY_VOCABULARY: Final = frozenset(
    {"admin", "owner", "tenant", "role", "user", "guest", "read", "write", "delete"}
)


@dataclass(frozen=True, slots=True)
class LiteralPolicy:
    """How numbers and enumeration strings are shaped; the default is the conservative one."""

    numeric_mode: Literal["keep", "bucket"] = "bucket"
    keep_numbers: frozenset[Decimal] = field(default_factory=frozenset)
    enum_mode: Literal["keep", "pseudonymise"] = "pseudonymise"
    security_vocabulary_keeplist: bool = False

    @classmethod
    def from_settings(cls, literals: Any) -> "LiteralPolicy":
        """The policy of a ``privacy.literals`` section."""
        return cls(
            numeric_mode=literals.numeric_mode,
            keep_numbers=frozenset(Decimal(value) for value in literals.keep_numbers),
            enum_mode=literals.enum_mode,
            security_vocabulary_keeplist=literals.security_vocabulary_keeplist,
        )

    def keeps_security_words(self, words: list[str]) -> bool:
        """True when the keep-list is on and every word is generic security vocabulary."""
        return (
            self.security_vocabulary_keeplist
            and bool(words)
            and all(word.lower() in SECURITY_VOCABULARY for word in words)
        )


DEFAULT_POLICY: Final = LiteralPolicy()
_CURRENT: ContextVar[LiteralPolicy] = ContextVar(
    "codekavach_literal_policy", default=DEFAULT_POLICY
)


def current_policy() -> LiteralPolicy:
    """The policy of the pseudonymisation running in this context."""
    return _CURRENT.get()


@contextmanager
def use_policy(policy: LiteralPolicy) -> Iterator[None]:
    """Apply ``policy`` to every literal shaped inside the ``with`` block."""
    token = _CURRENT.set(policy)
    try:
        yield
    finally:
        _CURRENT.reset(token)
