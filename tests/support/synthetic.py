"""Synthetic secret-shaped values for tests: the one audited home for them.

Rules (AGENTS.md section 3):

- The only contiguous secret-shaped literals are the two AWS documentation examples below.
- Every other value is assembled at runtime from prefix fragments, so that neither push
  protection nor the detect-secrets hook sees a token-shaped literal in a committed file.
- Values match their detector pattern but are not live credentials; formats with an embedded
  checksum fail it.

Nothing under src/ may import this module.
"""

import base64
import contextlib
import itertools
import json
import random
import re
import string
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from codekavach.privacy.detect.pii.checksums import gstin_check_character, luhn, verhoeff
from codekavach.privacy.detect.pii.national import (
    valid_cpf,
    valid_nhs_number,
    valid_nric,
    valid_sin,
    valid_tfn,
    valid_vid,
)

# Source: AWS documentation, "Managing access keys for IAM users" (example key pair).
AWS_EXAMPLE_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
# Source: AWS documentation, "Managing access keys for IAM users" (example key pair).
# pragma: allowlist nextline secret
AWS_EXAMPLE_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Personal-looking values for the domain models (E02-25). Never real people or numbers.
# Reserved test domain from RFC 2606 and RFC 6761.
EXAMPLE_EMAIL = "asha.verma@example.test"
# UK Ofcom range 07700 900000 to 900999, reserved for drama and documentation.
EXAMPLE_PHONE = "+44 7700 900123"
# North American 555-0100 to 555-0199, reserved for fictional use.
EXAMPLE_PHONE_US = "+1 202 555 0143"
EXAMPLE_PERSON = "Asha Verma"

_ALNUM = string.ascii_letters + string.digits
_UPPER_DIGITS = string.ascii_uppercase + string.digits
_URL_SAFE = _ALNUM + "_-"
_BASE64 = _ALNUM + "+/"
_PEM_MARKER = "PRIV" + "ATE KEY"


@dataclass(frozen=True)
class SecretShape:
    """The shape of one kind of secret, as a detector is expected to recognise it."""

    kind: str
    prefix: tuple[str, ...]
    alphabet: str
    length: int
    body_pattern: str
    suffix: tuple[str, ...] = ()
    example_body: str | None = None
    pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        whole = (
            re.escape("".join(self.prefix))
            + f"(?:{self.body_pattern})"
            + re.escape("".join(self.suffix))
        )
        object.__setattr__(self, "pattern", re.compile(whole))

    def example(self) -> str:
        """Return the deterministic example body."""
        if self.example_body is not None:
            return self.example_body
        repeats = self.length // len(self.alphabet) + 1
        return (self.alphabet * repeats)[: self.length]


def _cls(alphabet: str) -> str:
    return "[" + re.escape(alphabet) + "]"


def _repeat(alphabet: str, length: int) -> str:
    return (alphabet * (length // len(alphabet) + 1))[:length]


_PEM_BODY = "\n".join(_repeat(_BASE64[i:] + _BASE64[:i], 64) for i in range(4))

SECRET_SHAPES: dict[str, SecretShape] = {
    shape.kind: shape
    for shape in (
        SecretShape(
            kind="aws_access_key",
            prefix=("AK", "IA"),
            alphabet=_UPPER_DIGITS,
            length=16,
            body_pattern=_cls(_UPPER_DIGITS) + "{16}",
        ),
        SecretShape(
            kind="github_token",
            prefix=("gh", "p_"),
            alphabet=_ALNUM,
            length=36,
            body_pattern=_cls(_ALNUM) + "{36}",
            # The last six characters are GitHub's CRC32 checksum; zeros make it fail.
            example_body=_repeat(_ALNUM, 30) + "000000",
        ),
        SecretShape(
            kind="llm_api_key",
            prefix=("s", "k-"),
            alphabet=_ALNUM,
            length=40,
            body_pattern=_cls(_ALNUM) + "{40}",
        ),
        SecretShape(
            kind="google_api_key",
            prefix=("AI", "za"),
            alphabet=_URL_SAFE,
            length=35,
            body_pattern=_cls(_URL_SAFE) + "{35}",
        ),
        SecretShape(
            kind="slack_token",
            prefix=("xo", "xb-"),
            alphabet=string.digits + _ALNUM + "-",
            length=37,
            body_pattern="[0-9]{12}-" + _cls(_ALNUM) + "{24}",
            example_body=_repeat(string.digits, 12) + "-" + _repeat(_ALNUM, 24),
        ),
        SecretShape(
            kind="jwt",
            prefix=("ey", "J"),
            alphabet=_URL_SAFE + ".",
            length=47,
            body_pattern=(
                _cls(_URL_SAFE) + "{13,}" + r"\." + _cls(_URL_SAFE) + "{16,}"
                r"\." + _cls(_URL_SAFE) + "{16,}"
            ),
            example_body=_repeat(_URL_SAFE, 13) + "." + _repeat(_ALNUM, 16) + "." + "x" * 16,
        ),
        SecretShape(
            kind="private_key",
            prefix=("-----BEG", "IN ", _PEM_MARKER, "-----\n"),
            alphabet=_BASE64 + "\n",
            length=4 * 64 + 3,
            body_pattern=f"(?:{_cls(_BASE64)}{{64}}\\n){{3}}{_cls(_BASE64)}{{64}}",
            suffix=("\n-----E", "ND ", _PEM_MARKER, "-----"),
            example_body=_PEM_BODY,
        ),
        SecretShape(
            kind="bearer",
            prefix=("Bear", "er "),
            alphabet=_URL_SAFE,
            length=32,
            body_pattern=_cls(_URL_SAFE) + "{32}",
        ),
        SecretShape(
            kind="basic_auth_url",
            prefix=("https://", "user:"),
            alphabet=_ALNUM,
            length=12,
            body_pattern=_cls(_ALNUM) + "{12}",
            suffix=("@host", ".invalid/"),
        ),
        # Provider key shapes used by configuration tests (E03-15).
        SecretShape(
            kind="anthropic_api_key",
            prefix=("s", "k-", "an", "t-"),
            alphabet=_URL_SAFE,
            length=95,
            body_pattern=_cls(_URL_SAFE) + "{95}",
        ),
        SecretShape(
            kind="openai_project_key",
            prefix=("s", "k-", "pr", "oj-"),
            alphabet=_ALNUM,
            length=48,
            body_pattern=_cls(_ALNUM) + "{48}",
        ),
        SecretShape(
            kind="xai_api_key",
            prefix=("xa", "i-"),
            alphabet=_ALNUM,
            length=80,
            body_pattern=_cls(_ALNUM) + "{80}",
        ),
    )
}


def build_secret(kind: str, body: str) -> str:
    """Assemble a secret of the given kind around ``body``.

    Raises:
        KeyError: ``kind`` is not in SECRET_SHAPES.
        ValueError: the body uses characters outside the alphabet or the result does not
            match the shape's pattern (for example a wrong length).
    """
    shape = SECRET_SHAPES[kind]
    stray = sorted(set(body) - set(shape.alphabet))
    if stray:
        raise ValueError(f"{kind}: body contains characters outside the alphabet: {stray!r}")
    value = "".join(shape.prefix) + body + "".join(shape.suffix)
    if not shape.pattern.fullmatch(value):
        raise ValueError(f"{kind}: body does not produce a value that matches the pattern")
    return value


def example_secret(kind: str) -> str:
    """Return the fixed example value for ``kind``; the same on every call."""
    return build_secret(kind, SECRET_SHAPES[kind].example())


def make_tree(spec: Mapping[str, bytes | str]) -> Path:
    """Build a fresh directory from ``spec`` (relative POSIX path -> file content).

    A parent directory is created as needed. Returns the new, otherwise-empty root; the caller
    is responsible for cleaning it up (or lets the OS temp-directory cleanup do it).
    """
    root = Path(tempfile.mkdtemp(prefix="codekavach-tree-"))
    for rel_path, content in spec.items():
        full_path = root / rel_path
        full_path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, str):
            full_path.write_text(content, encoding="utf-8")
        else:
            full_path.write_bytes(content)
    return root


def make_hostile_tree() -> Path:
    """Build, on demand, a small tree exercising every ingest discovery safety limit (E06-01).

    Not committed as static fixtures under ``tests/fixtures/``: a 12 MB file and a 200 000-line
    bundle would both be rejected by the ``check-added-large-files`` pre-commit hook
    (512 KB limit), so this factory builds them fresh in a temporary directory instead. Returns
    the tree's root; the caller is responsible for cleanup.
    """
    root = Path(tempfile.mkdtemp(prefix="codekavach-hostile-"))

    (root / "normal.py").write_text("x = 1\n", encoding="utf-8")

    # A file over any plausible max_file_size_bytes default.
    large = root / "huge.bin"
    with large.open("wb") as handle:
        handle.write(b"A" * (12 * 1024 * 1024))

    # A path far longer than the 4096-byte cap.
    try:
        long_dir = root / ("d" * 200)
        long_dir.mkdir()
        remaining = 5000 - len(str(long_dir))
        long_name = "f" * max(remaining, 1) + ".txt"
        (long_dir / long_name).write_text("x\n", encoding="utf-8")
    except OSError:
        pass  # the host file system itself refuses the name; the walk never sees it either

    # 40 levels of nested, otherwise-ordinary directories.
    try:
        deep = root
        for level in range(40):
            deep = deep / f"level{level}"
        deep.mkdir(parents=True)
        (deep / "bottom.py").write_text("y = 2\n", encoding="utf-8")
    except OSError:
        pass  # the host's own path-length limit (e.g. Windows without long-path support)

    # A symlinked directory pointing outside the root.
    outside = Path(tempfile.mkdtemp(prefix="codekavach-outside-"))
    (outside / "secret.py").write_text("z = 3\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        # symlinks need a privilege this host does not grant; the case is simply absent then
        (root / "escape").symlink_to(outside, target_is_directory=True)

    # A symlink loop (a directory symlinked to its own ancestor).
    loop_parent = root / "loopy"
    loop_parent.mkdir()
    with contextlib.suppress(OSError):
        (loop_parent / "self").symlink_to(loop_parent, target_is_directory=True)

    # Invalid UTF-8 (a lone continuation byte, valid in no supported encoding's strict mode).
    (root / "invalid.txt").write_bytes(b"\xff\xfe\x00bad")

    # A file name containing a bidi override and a zero-width space (Trojan Source vectors).
    bidi_name = "re\u202eadme\u200b.txt"
    with contextlib.suppress(OSError):
        (root / bidi_name).write_text("hidden name\n", encoding="utf-8")

    # A 200 000-line minified-looking bundle.
    minified = root / "bundle.min.js"
    with minified.open("w", encoding="utf-8") as handle:
        for i in range(200_000):
            handle.write(f"var x{i}=1;")
            handle.write("\n" if i % 1000 == 0 else "")

    # A lockfile: returned by discovery (SCA needs it), classified as nothing special.
    (root / "package-lock.json").write_text('{"lockfileVersion": 2}\n', encoding="utf-8")

    return root


@dataclass(frozen=True)
class SyntheticValue:
    """One value for the detector tests, with the reason it is safe to commit.

    ``subtype`` is the placeholder subtype a detector should give it (the E08 vocabulary).
    """

    subtype: str
    value: str
    note: str


def _secret(subtype: str, shape: str, note: str) -> SyntheticValue:
    return SyntheticValue(subtype, example_secret(shape), note)


# The connection string of the E08-01 worked example: an AWS documentation key inside a URL.
EXAMPLE_CONNECTION_STRING = f"postgres://svc:{AWS_EXAMPLE_ACCESS_KEY_ID}@db.internal/app"

SYNTHETIC_SECRETS: tuple[SyntheticValue, ...] = (
    SyntheticValue(
        "aws_access_key",
        AWS_EXAMPLE_ACCESS_KEY_ID,
        "The access key id AWS prints in its own documentation; not a live credential.",
    ),
    SyntheticValue(
        "aws_secret_key",
        AWS_EXAMPLE_SECRET_ACCESS_KEY,
        "The secret access key AWS prints in its own documentation; not a live credential.",
    ),
    _secret(
        "github_token",
        "github_token",
        "Matches the token shape; the trailing checksum characters are zeros, so it fails.",
    ),
    _secret(
        "slack_token",
        "slack_token",
        "Matches the token shape with repeating digits and letters; never issued by Slack.",
    ),
    _secret(
        "jwt",
        "jwt",
        "Three base64url segments assembled from fixed alphabets; the header is not JSON.",
    ),
    _secret(
        "private_key_block",
        "private_key",
        "A PEM frame around repeating base64 characters; not a key of any algorithm.",
    ),
    _secret(
        "basic_auth_url",
        "basic_auth_url",
        "A URL on the reserved .invalid top-level domain (RFC 2606) with a repeating password.",
    ),
    _secret(
        "gcp_api_key",
        "google_api_key",
        "Matches the API key shape with repeating characters; never issued by Google.",
    ),
    SyntheticValue(
        "connection_string",
        EXAMPLE_CONNECTION_STRING,
        "Uses the AWS documentation key id as the password and a non-resolving host name.",
    ),
)

SYNTHETIC_PII: tuple[SyntheticValue, ...] = (
    SyntheticValue("email", EXAMPLE_EMAIL, "Reserved .test top-level domain (RFC 2606, 6761)."),
    SyntheticValue("phone_intl", EXAMPLE_PHONE, "UK Ofcom drama range 07700 900000 to 900999."),
    SyntheticValue(
        "pan_number",
        "ABCPD1234K",
        "Structurally valid (holder type P) but built from sequential letters and digits.",
    ),
    SyntheticValue(
        "indian_mobile",
        "9876543210",
        "A descending-digit dummy that is the usual placeholder, not a number we know is assigned.",
    ),
    SyntheticValue("upi_id", "ravi@examplebank", "The handle is not a registered UPI handle."),
    SyntheticValue(
        "credit_card",
        "4111 1111 1111 1111",  # pragma: allowlist secret
        "The Visa test number published in payment-gateway documentation.",
    ),
    SyntheticValue(
        "iban",
        "GB82WEST12345698765432",
        "The example IBAN used in the IBAN standard's own documentation.",
    ),
    SyntheticValue("ipv4", "192.0.2.17", "Documentation range TEST-NET-1 (RFC 5737)."),
    SyntheticValue("ipv6", "2001:db8::17", "Documentation prefix (RFC 3849)."),
    SyntheticValue(
        "mac_address", "00:00:5e:00:53:af", "Documentation range for MAC addresses (RFC 7042)."
    ),
)

# --- E08-03: values for the Indian formats and the checksummed international ones ------------
#
# Every value below is built, not issued: the digits follow a visible pattern, and the check
# digit or character is computed, so each passes the checksum and none belongs to a person.

_AADHAAR_BODY = "23412341234"
_GSTIN_BODY = "27ABCPD1234K1Z"
_CARD_BODY = "499999999999999"


def _verhoeff_check_digit(body: str) -> str:
    """The digit that makes ``body`` + digit pass Verhoeff (found by trying all ten)."""
    return next(str(d) for d in range(10) if verhoeff(body + str(d)))


def _luhn_check_digit(body: str) -> str:
    return next(str(d) for d in range(10) if luhn(body + str(d)))


_CARD_NUMBER = _CARD_BODY + _luhn_check_digit(_CARD_BODY)

SYNTHETIC_PII = (
    *SYNTHETIC_PII,
    SyntheticValue(
        "aadhaar_number",
        _AADHAAR_BODY + _verhoeff_check_digit(_AADHAAR_BODY),
        "A repeating 2341 block with a computed Verhoeff digit; built here, not issued by UIDAI.",
    ),
    SyntheticValue(
        "gstin",
        _GSTIN_BODY + str(gstin_check_character(_GSTIN_BODY)),
        "State 27, the synthetic PAN ABCPD1234K and a computed check character; not registered.",
    ),
    SyntheticValue(
        "ifsc_code",
        "ABCD0123456",  # pragma: allowlist secret
        "ABCD is not an RBI bank code; the branch is 123456.",
    ),
    SyntheticValue("date_of_birth", "1990-05-14", "An arbitrary date; it identifies nobody."),
    SyntheticValue("passport_number", "K1234567", "A letter and seven sequential digits."),
    SyntheticValue(
        "ipv4", "10.24.8.17", "A private (RFC 1918) address, outside the documentation ranges."
    ),
    SyntheticValue(
        "ipv6", "fd00:1234:5678::17", "A unique-local address (RFC 4193), not documentation."
    ),
    SyntheticValue(
        "indian_mobile", "+919812345678", "Not a digit run; the worked example of the issue."
    ),
    SyntheticValue(
        "credit_card",
        f"{_CARD_NUMBER[:4]} {_CARD_NUMBER[4:8]} {_CARD_NUMBER[8:12]} {_CARD_NUMBER[12:]}",
        "A Visa-prefixed run of 9s with a computed Luhn digit; not a vendor test number.",
    ),
)

SYNTHETIC_TERMS: tuple[SyntheticValue, ...] = (
    SyntheticValue("domain", "festival bonus", "An invented business phrase."),
    SyntheticValue("domain", "kisan credit", "An invented product name, not a real scheme code."),
)


def synthetic_value(kind: str, subtype: str, index: int = 0) -> str:
    """The ``index``-th synthetic value of ``subtype`` in the table for ``kind``.

    ``kind`` is ``"secret"``, ``"pii"`` or ``"term"``.
    """
    table = {"secret": SYNTHETIC_SECRETS, "pii": SYNTHETIC_PII, "term": SYNTHETIC_TERMS}[kind]
    return [entry.value for entry in table if entry.subtype == subtype][index]


# --- E08-02: one value per provider subtype -------------------------------------------------
#
# Each value is assembled at import time from a vendor-documented prefix and a body of ordinary
# letters, so no secret-shaped string is committed as a literal and none is a credential any
# provider issued. The bodies are the alphabet in order, which no random generator produces.

_ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"  # pragma: allowlist secret


def _random_string(alphabet: str, length: int, *, seed: int) -> str:
    generator = random.Random(seed)  # noqa: S311 - fixed test data, not a secret
    return "".join(generator.choice(alphabet) for _ in range(length))


def _with_marks(text: str, first: str, second: str) -> str:
    """``text`` with two fixed positions replaced, so the alphabet class is certain."""
    return text[:5] + first + text[6:17] + second + text[18:]


def _b64_json(document: dict[str, object]) -> str:
    raw = json.dumps(document, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _pem(label: str) -> str:
    body = "\n".join(_ALPHA + "+/" for _ in range(3))
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def _service_account_key() -> str:
    document = {
        "type": "service_account",
        "project_id": "example-project",
        "private_key": _pem("PRIVATE KEY") + "\n",
        "client_email": "svc@example-project.iam.gserviceaccount.com",
    }
    return json.dumps(document, indent=2)


PROVIDER_SECRETS: tuple[SyntheticValue, ...] = (
    SyntheticValue(
        "jwt",
        ".".join(
            [_b64_json({"alg": "HS256", "typ": "JWT"}), _b64_json({"sub": "synthetic"}), "x" * 22]
        ),
        "A well-formed token (header decodes, alg present) over a made-up subject and a signature "
        "of repeated letters; it verifies against no key.",
    ),
    SyntheticValue(
        "gcp_service_account_key",
        _service_account_key(),
        "A key file for the made-up project example-project; the key body is the alphabet.",
    ),
    SyntheticValue(
        "azure_storage_connection_string",
        "DefaultEndpointsProtocol=https;AccountName=examplestore;AccountKey="
        + ((_ALPHA[:62] + "+/") * 2)[:86]
        + "==",
        "An account that does not exist and a key that is the alphabet in order.",
    ),
    SyntheticValue(
        "azure_client_secret",
        "abc8Q~" + _ALPHA[:32],
        "Matches the marker layout; the body is the alphabet in order.",
    ),
    SyntheticValue(
        "slack_webhook",
        "https://hooks.slack.com/services/TABCDEFGHJ/BABCDEFGHJ/" + _ALPHA[:24],
        "A path of letters in order; no Slack workspace issued it.",
    ),
    SyntheticValue(
        "stripe_secret_key",
        "sk_" + "test_" + _ALPHA[:24],
        "A test-mode shape with the alphabet as body; Stripe never issued it.",
    ),
    SyntheticValue(
        "stripe_restricted_key",
        "rk_" + "test_" + _ALPHA[:24],
        "A test-mode shape with the alphabet as body; Stripe never issued it.",
    ),
    SyntheticValue(
        "razorpay_key_id",
        "rzp_" + "test_" + _ALPHA[:14],
        "A test-mode shape with the alphabet as body; Razorpay never issued it.",
    ),
    SyntheticValue(
        "razorpay_key_secret",
        _ALPHA[:24],
        "24 letters in order; only detected next to a razorpay secret name.",
    ),
    SyntheticValue(
        "paytm_merchant_key",
        _ALPHA[:16],
        "16 letters in order; only detected next to a paytm key name.",
    ),
    SyntheticValue(
        "ssh_private_key",
        _pem("OPENSSH PRIVATE KEY"),
        "A PEM frame around repeating base64 characters; not a key of any algorithm.",
    ),
    SyntheticValue("npm_token", "npm_" + _ALPHA[:36], "The prefix and the alphabet in order."),
    SyntheticValue(
        "pypi_token",
        "pypi-AgEIcHlwaS5vcmc" + _ALPHA[:56],
        "The documented prefix and marker with a body of letters in order; not a macaroon.",
    ),
    SyntheticValue(
        "docker_registry_auth",
        base64.b64encode(b"svc:abcdefghijkl").decode(),
        "Base64 of a made-up user and a password of letters in order.",
    ),
    SyntheticValue(
        "twilio_api_key", "SK" + "0123456789abcdef" * 2, "SK and 32 hex digits in order."
    ),
    SyntheticValue(
        "sendgrid_api_key",
        "SG." + _ALPHA[:22] + "." + (_ALPHA + _ALPHA)[:43],
        "The prefix, then ids made of the alphabet in order.",
    ),
    SyntheticValue(
        "generic_credential",
        "hunter2hunter2",
        "A password that is a meme; not any system's real password.",
    ),
    SyntheticValue(
        "generic_credential",
        "short1",
        "Six characters, so a credential-named assignment of it stays at LOW confidence.",
    ),
    SyntheticValue(
        "high_entropy_string",
        "3f9a1c7e5b2d8046a1c93e7f50b2d8a4",  # pragma: allowlist secret
        "32 hexadecimal digits typed by hand; hashes nothing.",
    ),
    SyntheticValue(
        "high_entropy_string",
        _random_string(_ALPHA + "+/", 44, seed=1),
        "44 base64 characters from a seeded generator; encodes nothing.",
    ),
    SyntheticValue(
        "high_entropy_string",
        _with_marks(_random_string(_ALPHA, 43, seed=2), "-", "_"),
        "43 base64url characters from a seeded generator; encodes nothing.",
    ),
    SyntheticValue(
        "high_entropy_string",
        _random_string(_ALPHA, 24, seed=3),
        "24 alphanumeric characters from a seeded generator.",
    ),
    SyntheticValue(
        "high_entropy_string",
        _random_string(_BASE58, 51, seed=4),
        "51 base58 characters from a seeded generator; not a key of any chain.",
    ),
)
SYNTHETIC_SECRETS = (*SYNTHETIC_SECRETS, *PROVIDER_SECRETS)


# --- live-detectors: values for the national identifiers and the newer provider keys -----------
#
# Each number is a visible digit pattern with a computed check digit where the format has one, or
# the example its issuer publishes. None was issued to a person, a vehicle or a company.


def _check(valid: Callable[[str], bool], body: str, alphabet: str = string.digits) -> str:
    """``body`` with the check characters that make ``valid`` true, found by trying all."""
    width = 2 if valid is valid_cpf else 1
    tails = ("".join(tail) for tail in itertools.product(alphabet, repeat=width))
    return next(body + tail for tail in tails if valid(body + tail))


_CPF = _check(valid_cpf, "123412341")

NATIONAL_IDS: tuple[SyntheticValue, ...] = (
    SyntheticValue("voter_id", "ZZZ1234123", "ZZZ is not a constituency prefix we know of."),
    SyntheticValue("driving_licence", "MH99 20101234123", "RTO 99 with a patterned serial."),
    SyntheticValue("vehicle_registration", "MH 99 ZZ 1234", "RTO 99 with a patterned number."),
    SyntheticValue("vehicle_registration", "22 BH 1234 ZZ", "A patterned BH-series mark."),
    SyntheticValue("abha_number", "12-3412-3412-3412", "A repeating 1234 block."),
    SyntheticValue(
        "aadhaar_vid",
        "2341 2341 2341 234" + _check(valid_vid, "234123412341234")[-1],
        "A repeating 2341 block with a computed Verhoeff digit; not issued by UIDAI.",
    ),
    SyntheticValue("uan", "101234123412", "A repeating 1234 block."),
    SyntheticValue("tan_number", "ZZZZ12341Z", "ZZZ is not an area code."),
    SyntheticValue("cin", "U12341MH2010PTC123412", "Patterned digits; not a registered company."),
    SyntheticValue("bank_account_number", "12341234123412", "A repeating 1234 block."),
    SyntheticValue("us_ssn", "219-09-9999", "A number the SSA voided after it was advertised."),
    SyntheticValue("uk_nino", "AB 12 34 12 C", "A patterned number in the published format."),
    SyntheticValue(
        "nhs_number",
        _check(valid_nhs_number, "123412343"),
        "A patterned number with a computed check digit.",
    ),
    SyntheticValue(
        "sg_nric",
        _check(valid_nric, "S1234123", string.ascii_uppercase),
        "A repeating 1234 block with a computed check letter.",
    ),
    SyntheticValue(
        "au_tfn", _check(valid_tfn, "12341234"), "A repeating 1234 block, computed check digit."
    ),
    SyntheticValue(
        "ca_sin", _check(valid_sin, "12341234"), "A repeating 1234 block, computed check digit."
    ),
    SyntheticValue(
        "br_cpf",
        f"{_CPF[:3]}.{_CPF[3:6]}.{_CPF[6:9]}-{_CPF[9:]}",
        "A repeating 1234 block with computed check digits.",
    ),
)
SYNTHETIC_PII = (*SYNTHETIC_PII, *NATIONAL_IDS)

NEWER_PROVIDER_SECRETS: tuple[SyntheticValue, ...] = (
    SyntheticValue(
        "openai_api_key",
        "s" + "k-pr" + "oj-" + _ALPHA + _ALPHA[:40],
        "The documented prefix and the alphabet in order; never issued by OpenAI.",
    ),
    SyntheticValue(
        "openai_api_key",
        "s" + "k-" + _ALPHA[:20] + "T3Blbk" + "FJ" + _ALPHA[20:40],
        "The legacy shape around the alphabet in order; never issued by OpenAI.",
    ),
    SyntheticValue(
        "anthropic_api_key",
        "s" + "k-an" + "t-api03-" + _ALPHA + _ALPHA[:33],
        "The documented prefix and the alphabet in order; never issued by Anthropic.",
    ),
    SyntheticValue(
        "gitlab_token",
        "gl" + "pat-" + _ALPHA[:20],
        "The documented prefix and the alphabet in order; never issued by GitLab.",
    ),
    SyntheticValue(
        "huggingface_token",
        "h" + "f_" + _ALPHA[:34],
        "The documented prefix and the alphabet in order; never issued by Hugging Face.",
    ),
    SyntheticValue(
        "vault_token",
        "hv" + "s." + _ALPHA + _ALPHA[:33],
        "The documented prefix and the alphabet in order; no Vault server issued it.",
    ),
)
SYNTHETIC_SECRETS = (*SYNTHETIC_SECRETS, *NEWER_PROVIDER_SECRETS)
