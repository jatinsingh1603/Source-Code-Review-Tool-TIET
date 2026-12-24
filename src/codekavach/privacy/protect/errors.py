"""Errors of the protected-content store.

Owning epic: E25. No message quotes registered code, a registered value or a hash.
"""


class ProtectError(Exception):
    """The store cannot be read or trusted, so nothing may be sent until it is repaired (I4)."""


class RegistrationError(ValueError):
    """What was given cannot be registered; ``lines`` names the lines of a values file."""

    def __init__(self, message: str, *, lines: tuple[int, ...] = ()) -> None:
        super().__init__(message)
        self.lines = lines
