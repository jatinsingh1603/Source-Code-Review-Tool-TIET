"""Run-time configuration of the REST API server (``codekavach serve``).

Owning epic: E32.

``ServerConfig`` is built once by the ``serve`` command (or by a test) and handed to
``create_app``. Everything the server writes lives below ``data_dir``: the server database, the
per-scan workspaces, uploaded archives, the server key and the vault passphrase file. Nothing in
this module reads a provider key; provider credentials stay secret references resolved by the
pipeline at use time.
"""

import ipaddress
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import platformdirs

from codekavach.core.resources import bundled
from codekavach.server.auth.google import GoogleSso
from codekavach.server.auth.google import from_env as google_from_env
from codekavach.server.auth.oidc import OidcConfig
from codekavach.server.auth.oidc import from_env as oidc_from_env
from codekavach.server.auth.passwords import typed_password
from codekavach.server.key_refs import PROVIDER_KEY_REFS_ENV, VAULT_KEY_REFS_ENV, refs_from_env

ADMIN_PASSWORD_ENV: Final = "CODEKAVACH_ADMIN_PASSWORD"  # noqa: S105 - a variable name
ADMIN_PASSWORD_FILE_ENV: Final = "CODEKAVACH_ADMIN_PASSWORD_FILE"  # noqa: S105 - a variable name
FORCE_PASSWORD_CHANGE_ENV: Final = "CODEKAVACH_FORCE_PASSWORD_CHANGE"  # noqa: S105 - a name
INITIAL_PASSWORD_FILE: Final = "initial-admin-password"  # noqa: S105 - a file name
DATABASE_URL_ENV: Final = "CODEKAVACH_SERVER_DATABASE_URL"
RLS_ENV: Final = "CODEKAVACH_SERVER_ROW_LEVEL_SECURITY"
REQUIRE_EXTERNAL_KEYS_ENV: Final = "CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS"
JOB_MODE_ENV: Final = "CODEKAVACH_SERVER_JOB_MODE"
ORG_NAME_ENV: Final = "CODEKAVACH_ORG_NAME"
SAMPLE_PROJECT_ENV: Final = "CODEKAVACH_SERVER_SAMPLE_PROJECT"
MAX_ORG_NAME: Final = 200
SCAN_ISOLATION_ENV: Final = "CODEKAVACH_SERVER_SCAN_ISOLATION"
TRUSTED_PROXIES_ENV: Final = "CODEKAVACH_SERVER_TRUSTED_PROXIES"
DEV_ENV: Final = "CODEKAVACH_DEV"
DATA_DIR_ENV: Final = "CODEKAVACH_SERVER_DATA_DIR"
VAULT_PASSPHRASE_ENV: Final = "CODEKAVACH_SERVER_VAULT_PASSPHRASE"  # noqa: S105 - a variable name
DEV_ORIGINS: Final = ("http://localhost:5173", "http://127.0.0.1:5173")
FILE_MODE: Final = 0o600
DIR_MODE: Final = 0o700


def default_data_dir() -> Path:
    """``$CODEKAVACH_SERVER_DATA_DIR`` or the platform data directory plus ``server``."""
    configured = os.environ.get(DATA_DIR_ENV, "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path(platformdirs.user_data_dir("codekavach")) / "server"


class AdminPasswordError(ValueError):
    """The supplied password of the first administrator cannot be used."""


def configured_admin_password() -> str | None:
    """The first admin password the operator supplied, or ``None`` to have one generated.

    ``CODEKAVACH_ADMIN_PASSWORD`` wins; otherwise the first line of the file that
    ``CODEKAVACH_ADMIN_PASSWORD_FILE`` names (a mounted secret). It is used only when the server
    has no account yet.

    Raises:
        AdminPasswordError: the named file cannot be read or is empty.
    """
    value = typed_password(os.environ.get(ADMIN_PASSWORD_ENV, ""))
    if value:
        return value
    name = os.environ.get(ADMIN_PASSWORD_FILE_ENV, "").strip()
    if not name:
        return None
    try:
        lines = Path(name).expanduser().read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise AdminPasswordError(
            f"{ADMIN_PASSWORD_FILE_ENV} names a file that cannot be read ({type(error).__name__})"
        ) from None
    value = typed_password(lines[0]) if lines else ""
    if not value:
        raise AdminPasswordError(f"{ADMIN_PASSWORD_FILE_ENV} names an empty file")
    return value


def _force_password_change() -> bool:
    value = os.environ.get(FORCE_PASSWORD_CHANGE_ENV, "").strip().lower()
    return value not in {"0", "false", "no", "off"}


def _switched_on(variable: str) -> bool:
    """Whether ``variable`` turns something on; unset means no.

    Raises:
        ValueError: neither a yes nor a no. A protection must not stay off because of a spelling.
    """
    value = os.environ.get(variable, "").strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"", "0", "false", "no", "off"}:
        return False
    raise ValueError(f"{variable} must be 1 or 0")


def _trusted_proxies() -> tuple[str, ...]:
    listed = os.environ.get(TRUSTED_PROXIES_ENV, "").split(",")
    return tuple(item.strip() for item in listed if item.strip())


def default_ui_dir() -> Path | None:
    """The built dashboard of the installed package or the checkout (``ui/dist``), if any."""
    found = bundled("dashboard")
    return found if found is not None and (found / "index.html").is_file() else None


def sample_project_dir() -> Path | None:
    """The KavachBank sample project of the installed package or the checkout, if any."""
    return bundled("samples/kavachbank")


@dataclass
class ServerConfig:
    """Settings of one server process."""

    data_dir: Path = field(default_factory=default_data_dir)
    ui_dir: Path | None = field(default_factory=default_ui_dir)
    workers: int = 2
    # The password of the first ``admin`` account. ``None``: ``configured_admin_password`` is asked
    # when the account is made (a mounted secret may be gone at later starts), or one is generated.
    admin_password: str | None = field(default=None, repr=False)
    # Whoever signs in with a password somebody else chose may only change it until they have
    # chosen their own. Off for service accounts whose password a secret store rotates.
    force_password_change: bool = field(default_factory=_force_password_change)
    dev: bool = field(default_factory=lambda: os.environ.get(DEV_ENV, "") in {"1", "true", "yes"})
    cors_origins: tuple[str, ...] = ()
    # Addresses or networks of the reverse proxies in front of the server. Only a request that comes
    # from one of them may say, in X-Forwarded-For and X-Forwarded-Proto, whom it stands for.
    trusted_proxies: tuple[str, ...] = field(default_factory=_trusted_proxies)
    token_ttl_seconds: int = 12 * 3600
    login_attempts_per_minute: int = 10
    # "local": scans run in this process; "queue": enqueued for `codekavach serve --worker`.
    job_mode: str = field(default_factory=lambda: os.environ.get(JOB_MODE_ENV, "local") or "local")
    # How a queue worker runs a scan: "thread" (in the worker) or "process" (a child with limits).
    scan_isolation: str = field(
        default_factory=lambda: os.environ.get(SCAN_ISOLATION_ENV, "thread") or "thread"
    )
    # Limits of one scan process (scan_isolation = "process"); 0 means no limit.
    scan_memory_mb: int = 4096
    scan_cpu_seconds: int = 3600
    scan_open_files: int = 4096
    scan_wall_clock_seconds: int = 7200
    # Requests per minute per caller (token) and per client address; 0 turns the limit off.
    api_requests_per_minute: int = 1200
    max_upload_bytes: int = 200 * 1024 * 1024
    max_extracted_bytes: int = 1024 * 1024 * 1024
    max_archive_entries: int = 50_000
    max_compression_ratio: int = 200
    git_allowed_hosts: tuple[str, ...] = ("github.com", "gitlab.com", "bitbucket.org")
    allow_local_paths: bool = True
    # The only secret references a GitHub sync may name: any other reference could make the
    # server send another secret (a provider key, the vault passphrase) to GitHub as a token.
    github_token_refs: tuple[str, ...] = ("env:GITHUB_TOKEN", "env:GH_TOKEN")
    # References a provider key may name besides the variables documented for that provider, and
    # the only ones a tenant's vault key may name (codekavach.server.key_refs).
    provider_key_refs: tuple[str, ...] = field(
        default_factory=lambda: refs_from_env(PROVIDER_KEY_REFS_ENV)
    )
    vault_key_refs: tuple[str, ...] = field(
        default_factory=lambda: refs_from_env(VAULT_KEY_REFS_ENV)
    )
    # Optional Google sign-in; None (off) unless the CODEKAVACH_GOOGLE_* variables are set.
    google: GoogleSso | None = field(default_factory=google_from_env)
    # Optional OpenID Connect sign-in; None (off) unless the CODEKAVACH_OIDC_* variables are set.
    oidc: OidcConfig | None = field(default_factory=oidc_from_env)
    # Add the KavachBank sample project, once: deleted, it does not come back at the next start.
    seed: bool = field(default_factory=lambda: _switched_on(SAMPLE_PROJECT_ENV))
    # The organisation named in reports and the dashboard until one is saved in the settings.
    org_name: str = field(default_factory=lambda: os.environ.get(ORG_NAME_ENV, ""))
    # PostgreSQL for a hosted deployment (``postgresql+pg8000://...``); else SQLite in data_dir.
    database_url: str | None = field(default_factory=lambda: os.environ.get(DATABASE_URL_ENV))
    # Audit events and report artefact records older than this are deleted by the retention sweep.
    audit_retention_days: int = 365
    # Turn on PostgreSQL row-level security on the tenant tables (a second layer, never the only).
    row_level_security: bool = field(default_factory=lambda: _switched_on(RLS_ENV))
    # Refuse to start while the vault passphrase or the server key lies in ``data_dir``.
    require_external_keys: bool = field(
        default_factory=lambda: _switched_on(REQUIRE_EXTERNAL_KEYS_ENV)
    )
    sample_dir: Path | None = field(default_factory=sample_project_dir)

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir).expanduser().resolve()
        self.org_name = " ".join(self.org_name.split())
        if len(self.org_name) > MAX_ORG_NAME:
            raise ValueError(f"{ORG_NAME_ENV} may have at most {MAX_ORG_NAME} characters")
        for proxy in self.trusted_proxies:
            try:
                ipaddress.ip_network(proxy)
            except ValueError:
                raise ValueError(
                    f"{TRUSTED_PROXIES_ENV} takes IP addresses and networks such as 172.18.0.0/16, "
                    "separated by commas"
                ) from None
        if self.job_mode not in {"local", "queue"}:
            raise ValueError(f"{JOB_MODE_ENV} must be local or queue")
        if self.scan_isolation not in {"thread", "process"}:
            raise ValueError(f"{SCAN_ISOLATION_ENV} must be thread or process")

    @property
    def db_path(self) -> Path:
        """The server database file."""
        return self.data_dir / "server.db"

    @property
    def initial_password_path(self) -> Path:
        """Where a generated admin password waits (mode 0600) until ``admin`` has another one."""
        return self.data_dir / INITIAL_PASSWORD_FILE

    @property
    def scans_dir(self) -> Path:
        """Per-scan workspaces (source copy, state directory, reports, events)."""
        return self.data_dir / "scans"

    @property
    def uploads_dir(self) -> Path:
        """Uploaded project archives."""
        return self.data_dir / "uploads"

    @property
    def home_dir(self) -> Path:
        """``CODEKAVACH_HOME`` of the scans the server runs."""
        return self.data_dir / "home"

    def effective_cors_origins(self) -> tuple[str, ...]:
        """The configured origins, plus the Vite dev origin when ``CODEKAVACH_DEV=1``."""
        return self.cors_origins + (DEV_ORIGINS if self.dev else ())

    def prepare(self) -> None:
        """Create the data directory tree with owner-only permissions."""
        for path in (self.data_dir, self.scans_dir, self.uploads_dir, self.home_dir):
            path.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                path.chmod(DIR_MODE)

    def secret_file(
        self, name: str, *, size: int = 32, make: Callable[[], str] | None = None
    ) -> str:
        """A secret kept in ``data_dir/<name>`` (created on first use, mode 0600).

        It is ``size`` random bytes in hex, or what ``make`` returns.
        """
        path = self.data_dir / name
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
        value = secrets.token_hex(size) if make is None else make()
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(value)
        return value
