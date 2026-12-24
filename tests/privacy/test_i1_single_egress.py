"""I1: only ``codekavach.privacy.egress.transport`` opens connections to model endpoints (E12-04).

Four statements, each of which fails if the claim is weakened:

* the import contract names every network client individually, covers every network-capable
  distribution in the lock file, and breaks when another module imports one;
* a request without a valid ticket opens no socket, and a refused request opens none either;
* a request that passes every check is the one thing that does reach for a socket;
* the header allow-list stops a provider adapter from smuggling metadata past the guard.

The app-wide scan with sockets blocked needs the pipeline wiring of E13-02; until then the socket
statements are made at the transport itself.
"""

import configparser
import re
import tomllib
from collections.abc import Sequence
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.privacy.egress.guard import EgressGuard, ScannerRegistry
from codekavach.privacy.egress.models import EgressBlocked, EgressMeta, EgressTicket, LeakHit
from codekavach.privacy.egress.transport import (
    ALLOWED_HEADERS,
    Refusal,
    SimpleRequest,
    Transport,
    TransportRefused,
)
from tests.support.fake_tree import build_fake_tree
from tests.support.lint_imports import run_lint_imports
from tests.support.no_network import NetworkAttempts

pytestmark = pytest.mark.privacy

REPO = Path(__file__).resolve().parents[2]
CONFIG = REPO / ".importlinter"
LOCK_FILE = REPO / "uv.lock"

# Every distribution in the lock file that can open a network connection, with the name its
# import goes by. Each must be forbidden outside the transport by the contract. Adding a
# dependency fails ``test_every_locked_distribution_is_classified`` until it is placed here or in
# REVIEWED_OFFLINE, which is the point: a new dependency cannot quietly open a second door.
NETWORK_DISTRIBUTIONS = {
    "httpx": "httpx",
    "httpcore": "httpcore",
    "h11": "h11",
    "anyio": "anyio",
    "requests": "requests",
    "urllib3": "urllib3",
    "rdflib": "rdflib",  # development only, through spdx-tools; loads URLs
    "pg8000": "pg8000",  # the server's PostgreSQL driver: SQLAlchemy loads it for the database URL
    # The ``docs`` group (E41-01): development only. Each of these can reach a remote host when
    # asked to (a URL include, the catalogue behind ``mkdocs get-deps``, the push behind
    # ``mkdocs gh-deploy``, the theme's privacy and social plugins), none of which the site uses;
    # tests/integration/test_docs_site.py builds the site with the network refused.
    "ghp-import": "ghp_import",
    "mkdocs-get-deps": "mkdocs_get_deps",
    "mkdocs-include-markdown-plugin": "mkdocs_include_markdown_plugin",
    "mkdocs-material": "material",
}
# Reviewed and found not to open connections of their own in this product: they either run only
# in development or never touch a remote host (``jeepney`` and ``secretstorage`` speak D-Bus on a
# local socket for the keyring; ``certifi`` is a certificate bundle, not a client).
# ``weasyprint`` (the optional PDF renderer) can fetch a URL it is handed, so
# ``codekavach.report.render.pdf`` gives it a fetcher that refuses every URL; the report holds none
# (test_the_pdf_fetcher_refuses_every_url). Its dependencies only parse and draw.
# The ``server`` extra (E32: ``fastapi``, ``starlette``, ``uvicorn``, ``python-multipart`` and
# fastapi's no-op ``opentelemetry-api``) accepts inbound HTTP on the operator's machine and opens
# no outbound connection; ``codekavach.server`` never calls a model itself.
# The ``reports`` extra adds ``xlsxwriter`` and ``python-docx`` (with its parser ``lxml``): they
# write and read local Office files only. lxml parsers refuse network access by default
# (``no_network=True``) and the report writers never hand them a URL.
# The rest of the ``docs`` group (E41-01: MkDocs, mkdocstrings, griffe, Markdown and their
# helpers) reads and writes local files only; ``mkdocs serve`` listens on loopback.
REVIEWED_OFFLINE = frozenset(
    (
        "alembic",
        "annotated-doc",
        "annotated-types",
        "asn1crypto",  # with pg8000: parses certificates
        "arrow",  # SBOM validation, development only
        "ast-serialize",
        "attrs",
        "babel",  # documentation site, development only
        "backrefs",  # documentation site, development only
        "beartype",  # SBOM validation, development only
        "boolean-py",  # SBOM validation, development only
        "bracex",  # documentation site, development only
        "brotli",
        "brotlicffi",
        "certifi",
        "cffi",
        "cfgv",
        "charset-normalizer",
        "click",
        "codekavach",
        "colorama",
        "coverage",
        "cryptography",
        "cssselect2",
        "cyclonedx-python-lib",  # SBOM validation, development only
        "defusedxml",  # SBOM validation, development only
        "detect-secrets",
        "distlib",
        "execnet",
        "fastapi",
        "filelock",
        "fonttools",
        "fqdn",  # SBOM validation, development only
        "griffelib",  # documentation site, development only
        "grimp",
        "hypothesis",
        "identify",
        "idna",
        "import-linter",
        "iniconfig",
        "isoduration",  # SBOM validation, development only
        "jaraco-classes",
        "jaraco-context",
        "jaraco-functools",
        "jeepney",
        "jinja2",
        "jsonpointer",  # SBOM validation, development only
        "jsonschema",
        "jsonschema-specifications",
        "keyring",
        "lark",  # SBOM validation, development only
        "librt",
        "license-expression",  # SBOM validation, development only
        "lxml",
        "mako",
        "markdown",  # documentation site, development only
        "markdown-it-py",
        "markupsafe",
        "mdurl",
        "mergedeep",  # documentation site, development only
        "mkdocs",  # documentation site, development only
        "mkdocs-autorefs",  # documentation site, development only
        "mkdocs-material-extensions",  # documentation site, development only
        "mkdocstrings",  # documentation site, development only
        "mkdocstrings-python",  # documentation site, development only
        "more-itertools",
        "mypy",
        "mypy-extensions",
        "nodeenv",
        "opentelemetry-api",
        "packageurl-python",  # SBOM validation, development only
        "packaging",
        "paginate",  # documentation site, development only
        "pathspec",
        "pillow",
        "platformdirs",
        "pluggy",
        "ply",  # SBOM validation, development only
        "pre-commit",
        "py-serializable",  # SBOM validation, development only
        "pycparser",
        "pydantic",
        "pydantic-core",
        "pydantic-settings",
        "pydyf",
        "pygments",
        "pymdown-extensions",  # documentation site, development only
        "pyparsing",  # SBOM validation, development only
        "pypdf",  # PDF report structure checks in tests, development only; no network code
        "pyphen",
        "pytest",
        "pytest-cov",
        "pytest-randomly",
        "pytest-socket",
        "pytest-timeout",
        "pytest-xdist",
        "python-dateutil",  # with pg8000, and SBOM validation
        "python-discovery",
        "python-docx",
        "python-dotenv",
        "python-multipart",
        "pywin32-ctypes",
        "pyyaml",
        "pyyaml-env-tag",  # documentation site, development only
        "referencing",
        "rfc3339-validator",  # SBOM validation, development only
        "rfc3986-validator",  # SBOM validation, development only
        "rfc3987-syntax",  # SBOM validation, development only
        "rich",
        "rpds-py",
        "ruff",
        "scramp",  # with pg8000: computes the password exchange
        "secretstorage",
        "semantic-version",  # SBOM validation, development only
        "shellingham",
        "six",  # SBOM validation, development only
        "sortedcontainers",
        "spdx-tools",  # SBOM validation, development only
        "sqlalchemy",
        "starlette",
        "structlog",
        "tinycss2",
        "tinyhtml5",
        "tomli-w",
        "towncrier",
        "tree-sitter",
        "tree-sitter-c-sharp",
        "tree-sitter-embedded-template",
        "tree-sitter-language-pack",
        "tree-sitter-yaml",
        "typer",
        "types-jsonschema",
        "types-pyyaml",
        "typing-extensions",
        "typing-inspection",
        "tzdata",  # data files only
        "uri-template",  # SBOM validation, development only
        "uritools",  # SBOM validation, development only
        "uvicorn",
        "virtualenv",
        "watchdog",  # documentation site, development only
        "wcmatch",  # documentation site, development only
        "weasyprint",
        "webcolors",  # SBOM validation, development only
        "webencodings",
        "xlsxwriter",
        "xmltodict",  # SBOM validation, development only
        "zizmor",  # workflow audit, run with --offline, development only
        "zopfli",
    )
)
VENDOR_SDKS = (
    "anthropic",
    "openai",
    "boto3",
    "botocore",
    "azure",
    "litellm",
    "ollama",
    "aiohttp",
    "websockets",
)


def _forbidden() -> set[str]:
    parser = configparser.ConfigParser()
    parser.read(CONFIG, encoding="utf-8")
    return set(parser.get("importlinter:contract:i1-single-egress", "forbidden_modules").split())


def _locked() -> set[str]:
    lock = tomllib.loads(LOCK_FILE.read_text(encoding="utf-8"))
    return {re.sub(r"[-_.]+", "-", package["name"]).lower() for package in lock["package"]}


# --- the contract ---------------------------------------------------------------------------


def test_the_contract_names_each_client_and_vendor_sdk_individually() -> None:
    forbidden = _forbidden()
    assert "httpx" in forbidden
    for name in (*NETWORK_DISTRIBUTIONS.values(), *VENDOR_SDKS):
        assert name in forbidden, name
    assert not any("*" in entry for entry in forbidden)


def test_the_forbidden_list_covers_every_network_distribution_in_the_lock_file() -> None:
    locked = _locked()
    present = {dist: module for dist, module in NETWORK_DISTRIBUTIONS.items() if dist in locked}
    assert "httpx" in present  # the lock file was really read
    assert set(present.values()) <= _forbidden()


def test_every_locked_distribution_is_classified() -> None:
    unclassified = _locked() - set(NETWORK_DISTRIBUTIONS) - REVIEWED_OFFLINE
    assert unclassified == set(), (
        f"new locked distribution(s) {sorted(unclassified)}: decide whether each can open a "
        "network connection; if so add it to NETWORK_DISTRIBUTIONS and to the i1-single-egress "
        "contract in .importlinter, otherwise to REVIEWED_OFFLINE"
    )


@pytest.mark.parametrize("module", ["httpx", "h11", "anyio", "requests", "openai", "azure"])
def test_a_planted_import_outside_the_transport_breaks_the_build(
    tmp_path: Path, module: str
) -> None:
    tree = build_fake_tree(
        tmp_path, CONFIG, {"codekavach/report/render/bad.py": f"import {module}\n"}
    )
    completed = run_lint_imports(tree, CONFIG)
    assert completed.returncode == 1, completed.stdout
    assert "I1 only privacy.egress.transport" in completed.stdout


def test_the_transport_itself_may_import_the_client(tmp_path: Path) -> None:
    files = {"codekavach/privacy/egress/transport.py": "import httpx\n"}
    tree = build_fake_tree(tmp_path, CONFIG, files)
    assert run_lint_imports(tree, CONFIG).returncode == 0


# --- sockets --------------------------------------------------------------------------------

PAYLOAD = "def fn_1(var_1):\n    return var_1\n"
DIGEST = sha256_hex(PAYLOAD)
BODY = ('{"payload": "' + PAYLOAD.replace("\n", "\\n") + '", "h": "' + DIGEST + '"}').encode()
URL = "https://api.example.test/v1/messages"
SETTINGS = Settings.model_validate(
    {
        "llm": {
            "allow_remote": True,
            "providers": {
                "hosted": {"kind": "openai-compatible", "model": "m", "base_url": URL},
            },
        },
        "privacy": {"egress": {"provider_host_allowlist": ["api.example.test"]}},
    }
)


class Clean:
    id = "clean"

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        return ()


def _ticket(guard: EgressGuard) -> EgressTicket:
    meta = EgressMeta(provider="hosted", model="m", level=PrivacyLevel.L3, payload_hash=DIGEST)
    decision = guard.evaluate(
        BODY,
        meta,
        settings=SETTINGS,
        consent=ConsentDecision(granted=True, source="flag"),
        payload_text=PAYLOAD,
    )
    assert decision.ticket is not None
    return decision.ticket


def _transport(guard: EgressGuard) -> Transport:
    return Transport(guard, SETTINGS, resolver=lambda _host: ["93.184.216.34"])


def _request(**overrides: object) -> SimpleRequest:
    fields: dict[str, object] = {
        "method": "POST",
        "url": URL,
        "headers": {"content-type": "application/json"},
        "body": BODY,
    }
    return SimpleRequest(**(fields | overrides))  # type: ignore[arg-type]


def test_a_ticket_from_another_guard_opens_no_socket(no_network: NetworkAttempts) -> None:
    ours, theirs = EgressGuard(ScannerRegistry([Clean()])), EgressGuard(ScannerRegistry([Clean()]))
    foreign = _ticket(theirs)
    with pytest.raises(EgressBlocked):
        _transport(ours).send(_request(), foreign)
    assert no_network.count == 0


def test_a_consumed_ticket_opens_no_socket_the_second_time(no_network: NetworkAttempts) -> None:
    guard = EgressGuard(ScannerRegistry([Clean()]))
    ticket = _ticket(guard)
    transport = _transport(guard)
    with pytest.raises(AssertionError, match="network access attempted"):
        transport.send(_request(), ticket)  # the redemption happens, then the connection is tried
    first = no_network.count
    assert first >= 1
    with pytest.raises(EgressBlocked):
        transport.send(_request(), ticket)
    assert no_network.count == first


@pytest.mark.parametrize(
    "case",
    [
        {"url": "http://api.example.test/v1/messages"},
        {"url": "https://elsewhere.example.test/v1"},
        {"url": "https://203.0.113.9/v1"},
        {"headers": {"x-repository": "kavachbank"}},
        {"body": b"not the payload"},
    ],
)
def test_a_refused_request_opens_no_socket(
    case: dict[str, object], no_network: NetworkAttempts
) -> None:
    guard = EgressGuard(ScannerRegistry([Clean()]))
    with pytest.raises(TransportRefused):
        _transport(guard).send(_request(**case), _ticket(guard))
    assert no_network.count == 0


def test_the_one_request_that_passes_every_check_is_the_one_that_reaches_for_a_socket(
    no_network: NetworkAttempts,
) -> None:
    guard = EgressGuard(ScannerRegistry([Clean()]))
    with pytest.raises(AssertionError, match="network access attempted"):
        _transport(guard).send(_request(), _ticket(guard))
    assert no_network.count >= 1
    assert all(
        "api.example.test" in attempt or "socket" in attempt for attempt in no_network.attempts
    )


# --- headers --------------------------------------------------------------------------------


def test_the_header_allow_list_is_closed_and_an_extra_header_is_refused() -> None:
    assert {
        "authorization",
        "x-api-key",
        "api-key",
        "content-type",
        "accept",
        "user-agent",
        "x-goog-api-key",
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-security-token",
    } == ALLOWED_HEADERS
    guard = EgressGuard(ScannerRegistry([Clean()]))
    for name in ("x-repository", "x-machine-id", "x-forwarded-for", "cookie", "x-trace"):
        with pytest.raises(TransportRefused) as caught:
            _transport(guard).send(_request(headers={name: "v"}), _ticket(guard))
        assert caught.value.reason == Refusal.HEADER
