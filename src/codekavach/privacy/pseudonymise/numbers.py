"""Numeric literal generalisation: keep the security-relevant values, coarsen the rest.

Owning epic: E09. Issues E09-03 and E26-02. Normative layout: docs/ARCHITECTURE.md section 3.
Decision record: docs/adr/0015.

A number is kept verbatim for one of three reasons:

* **its value** is public security evidence (``data/security_numbers.toml``): a key size, an
  iteration count, a power of two, an HTTP status code, a well-known port. A group whose values are
  also ordinary business numbers is kept only where the code uses it as what it is, so a registered
  status code stays in ``abort(403)`` and not in ``fee = 403`` or ``amount > 500``;
* **its name** says what it is, and it sits in a comparison, an argument or an assignment. The
  categories are matched on the words of the name (split on ``_`` and camel case): network ports,
  file permission modes, key and hash sizes, iteration and round counts, timeouts, retry counts,
  HTTP status codes, and buffer and length bounds used in a comparison. A bare ``max`` or ``limit``
  is not enough: ``max_price`` is business data;
* **the call** it is passed to is a key derivation or key generation function, whose every whole
  number is a cost, a length or a count.

Array indices below ``INDEX_KEEP_LIMIT`` and Unix permission literals in octal are kept too.

Everything else is replaced by the stand-in of its magnitude class: as many digits as the value
has, all of them ``1`` (``50000`` becomes ``11111``, ``0.0725`` becomes ``0.011``). The order of
magnitude survives and the exact business figure does not. A stand-in of ones cannot be mistaken for
a value that was kept: ``1000`` and ``100000`` are in the list, ``1111`` and ``111111`` are not.
Only a one-digit value has the ambiguous stand-in ``1``; the prompt says so.

A value that cannot be parsed as a number is never returned as it was: it is replaced by ``0``
(fail closed, invariant I4 in spirit).
"""

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Final

from codekavach.privacy.pseudonymise.evidence import places_of
from codekavach.privacy.pseudonymise.policy import current_policy

INDEX_KEEP_LIMIT: Final = 16
_SPLIT: Final = re.compile(r"[_\s\-.]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


class NumberSite(StrEnum):
    """Where a number occurs in the code."""

    COMPARISON = "comparison"
    EQUALITY = "equality"
    PUBLIC_ARGUMENT = "public_argument"
    CONSTANT_ASSIGNMENT = "constant_assignment"
    RETURNED = "returned"
    CASE_LABEL = "case_label"
    INDEX = "index"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class NumberContext:
    """The position of a number: its site and the name it is bound to, when there is one.

    ``name`` is the constant or variable the value is assigned to, the other operand's name in a
    comparison, or the callee's name for a public API argument. It is never shown in output.
    """

    site: NumberSite = NumberSite.OTHER
    name: str | None = None


_PORT = frozenset({"port"})
_MODE = frozenset({"mode", "perm", "perms", "permission", "permissions", "chmod", "umask"})
_KEY_SIZE_MARKS = frozenset({"bits", "keysize", "keylen"})
_KEY_WORDS = frozenset({"key", "hash", "digest"})
_SIZE_WORDS = frozenset({"size", "len", "length", "bits"})
_ITERATION = frozenset({"iteration", "iterations", "round", "rounds", "cost", "work"})
_TIMEOUT = frozenset({"timeout", "timeouts"})
_RETRY = frozenset({"retry", "retries", "attempt", "attempts"})
_STATUS = frozenset({"status"})
_BOUND = frozenset(
    {"buf", "buffer", "length", "len", "bound", "bounds", "strlen", "strnlen", "wcslen", "sizeof"}
)
_CODE = _STATUS | {"code", "http"}
_NETWORK = _PORT | {
    "address",
    "bind",
    "connect",
    "dial",
    "expose",
    "host",
    "htons",
    "listen",
    "listener",
    "proxy",
    "redis",
    "run",
    "server",
    "socket",
    "tcp",
    "udp",
    "url",
}
# Functions whose whole-number arguments are costs, lengths and counts of a key.
_KEY_FUNCTION_WORDS = frozenset({"argon2", "rsa", "dsa", "keygen", "bcrypt", "scrypt"})
_KEY_FUNCTIONS: Final = re.compile(
    r"pbkdf2|bcrypt|scrypt|argon2|pbekeyspec|pbeparameterspec|rfc2898|gensalt|password_?hash"
    r"|generate_?private_?key|generate_?key|key_?pair_?gen"
)
_PERMISSION: Final = re.compile(r"0[oO]?[0-7]{3,4}")
_DIRECT: Final = frozenset(
    {
        NumberSite.COMPARISON,
        NumberSite.EQUALITY,
        NumberSite.PUBLIC_ARGUMENT,
        NumberSite.CONSTANT_ASSIGNMENT,
    }
)
_COMPARED: Final = frozenset({NumberSite.COMPARISON, NumberSite.EQUALITY})


def _words(name: str) -> frozenset[str]:
    return frozenset(part.lower() for part in _SPLIT.split(name) if part)


def _parse(value: str) -> Decimal | None:
    """The numeric value of a literal, or ``None`` when it is not a number this module knows."""
    text = value.replace("_", "").strip()
    if text[-1:] in ("l", "L", "u", "U", "f", "F") and not text.lower().startswith("0x"):
        text = text[:-1]
    try:
        if text.lower().startswith("0o"):
            return Decimal(int(text[2:], 8))
        if text.lower().startswith("0b"):
            return Decimal(int(text[2:], 2))
        if text.lower().startswith("0x"):
            return Decimal(int(text[2:], 16))
        number = Decimal(text)
    except (InvalidOperation, ValueError):
        return None
    return number if number.is_finite() else None


def _magnitude_representative(number: Decimal) -> str:
    """The stand-in of the value's magnitude class: every digit from its first one on is ``1``."""
    if number == 0:
        return "0"
    exponent = number.copy_abs().adjusted()
    sign = "-" if number < 0 else ""
    if exponent < 0:
        return f"{sign}0.{'0' * (-exponent - 1)}11"
    return sign + "1" * (exponent + 1)


def _is_integer(number: Decimal) -> bool:
    return number == number.to_integral_value()


def _is_evident(number: Decimal, context: NumberContext, words: frozenset[str]) -> bool:
    """True when the value is on the public list and stands where its group is kept."""
    places = places_of(number)
    if "any" in places:
        return True
    if "code" in places and (
        context.site
        in (
            NumberSite.EQUALITY,
            NumberSite.PUBLIC_ARGUMENT,
            NumberSite.RETURNED,
            NumberSite.CASE_LABEL,
        )
        or (context.site in _DIRECT and bool(words & _CODE))
    ):
        return True
    if "unnamed" in places and (not words or bool(words & _NETWORK)):
        return True
    return "network" in places and context.site in _DIRECT and bool(words & _NETWORK)


def _is_key_function(name: str | None, words: frozenset[str]) -> bool:
    return name is not None and (
        bool(words & _KEY_FUNCTION_WORDS) or _KEY_FUNCTIONS.search(name.lower()) is not None
    )


def _is_security_relevant(value: str, number: Decimal, context: NumberContext) -> bool:
    """True when the number is security evidence by its value, its name or the call it is in."""
    words = _words(context.name) if context.name else frozenset()
    if _is_evident(number, context, words) or _PERMISSION.fullmatch(value):
        return True
    if context.site not in _DIRECT:
        in_index = context.site is NumberSite.INDEX
        return in_index and _is_integer(number) and 0 <= number < INDEX_KEEP_LIMIT
    if context.site is NumberSite.PUBLIC_ARGUMENT and _is_key_function(context.name, words):
        return _is_integer(number)
    return _is_named_evidence(value, number, context.site, words)


def _is_named_evidence(
    value: str, number: Decimal, site: NumberSite, words: frozenset[str]
) -> bool:
    """True when the name beside a number says that it is a security setting."""
    if words & _MODE or value.lower().startswith("0o"):
        return site not in _COMPARED
    if words & _BOUND:
        return site in _COMPARED
    if words & _STATUS:
        return _is_integer(number) and 100 <= number <= 599
    named_kinds = (_PORT, _KEY_SIZE_MARKS, _ITERATION, _TIMEOUT, _RETRY)
    return any(words & kind for kind in named_kinds) or bool(
        words & _KEY_WORDS and words & _SIZE_WORDS
    )


def generalise_number(value: str, context: NumberContext) -> str:
    """Keep ``value`` when it is security-relevant in ``context``, else coarsen it.

    A coarsened value is the stand-in of its magnitude class. A value that is not a parseable
    number is returned as ``"0"``, so no unparsed text can reach a payload.
    """
    number = _parse(value)
    if number is None:
        return "0"
    policy = current_policy()
    if policy.numeric_mode == "keep" or number in policy.keep_numbers:
        return value
    if _is_security_relevant(value, number, context):
        return value
    return _magnitude_representative(number)


_RADIX: Final = ("0x", "0o", "0b")
_INTEGER_SUFFIX: Final = re.compile(r"(?<![uUlLnN])[uUlLnN]++$")
_DECIMAL_SUFFIX: Final = re.compile(r"(?<![A-Za-z])[A-Za-z]++$")


def _is_c_octal(core: str) -> bool:
    """``017``: a leading zero and only digits, the C, Java and PHP form of an octal literal."""
    digits = core.replace("_", "")
    return len(digits) > 1 and digits[0] == "0" and digits.isdigit()


def generalise_literal(text: str, context: NumberContext) -> str:
    """``generalise_number`` for a numeric literal as written in code, keeping its lexical form.

    The radix prefix, the C-style leading zero of an octal literal, a type suffix (``5000UL``,
    ``2.5f``, ``10n``) and the decimal point of a floating literal are kept, so the literal keeps
    its node type and the payload stays isomorphic to the original. A hexadecimal or octal
    literal becomes ones in its own radix (``0x2A`` is ``0x11``). A literal that cannot be read
    becomes zero in the same form, so no unread text reaches a payload (fail closed).
    """
    lower = text.lower()
    radix = next((prefix for prefix in _RADIX if lower.startswith(prefix)), "")
    suffix_match = (_INTEGER_SUFFIX if radix else _DECIMAL_SUFFIX).search(text)
    suffix = suffix_match.group(0) if suffix_match else ""
    core = text[: len(text) - len(suffix)].replace("'", "")
    c_octal = not radix and _is_c_octal(core)
    value_text = "0o" + core.replace("_", "")[1:] if c_octal else core
    shaped = generalise_number(value_text, context)
    if shaped == value_text:
        return text
    if radix or c_octal:
        prefix = "0" if c_octal else text[:2]
        return prefix + _ones(value_text[2:], binary=radix == "0b", zero=shaped == "0") + suffix
    if any(mark in core for mark in ".eE") and "." not in shaped:
        shaped += ".1" if shaped != "0" else ".0"
    return shaped + suffix


def _ones(digits: str, *, binary: bool, zero: bool) -> str:
    """The digits of a stand-in in the radix of a literal: ones, or an alternation in base two."""
    if zero:
        return "0"
    count = len(digits.replace("_", "").lstrip("0"))
    # All ones in base two is a mask, which is a value that is kept; 1010 is not.
    return ("10" * count)[:count] if binary else "1" * count
