"""The state one server process shares between requests and workers, and first-start seeding.

Owning epic: E32.

``ServerState`` holds the configuration, the database, the event hub, the job runner and the login
rate limiter. ``bootstrap`` prepares the data directory, generates the server's vault passphrase
file on first start (mode 0600, kept in the process environment only as the value of
``CODEKAVACH_SERVER_VAULT_PASSPHRASE``), seeds the ``admin`` account and the
"KavachBank (sample)" project, and fails over scans orphaned by a previous process.
"""

import os
import secrets
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import func, select

from codekavach.core.log import get_logger
from codekavach.server.auth.passwords import hash_password
from codekavach.server.config import VAULT_PASSPHRASE_ENV, ServerConfig
from codekavach.server.db.engine import Database
from codekavach.server.db.models import Membership, Project, SettingRow, User
from codekavach.server.db.secrets import load_server_key
from codekavach.server.db.tenancy import (
    DEFAULT_TENANT,
    add_member,
    adopt_accounts,
    enable_row_level_security,
    ensure_default_tenant,
    retention_sweep,
)
from codekavach.server.events import EventHub
from codekavach.server.key_refs import check_provider_key_ref

if TYPE_CHECKING:
    from codekavach.config import Settings

_log = get_logger("codekavach.server.state")

SAMPLE_PROJECT_ID: Final = "prj_kavachbank_sample"
SAMPLE_NAME: Final = "KavachBank (sample)"
SETTINGS_KEY: Final = "server"
POLICY_KEY: Final = "policy"
DEFAULT_SETTINGS: Final[dict[str, Any]] = {
    "default_provider": "mock",
    "default_model": None,
    "default_privacy_level": "L3",
    "org_name": "Thapar Institute of Engineering and Technology",
    "report_title": "Secure Source Code Review Report",
    "classification": "Confidential",
    "send_by_default": True,
    "provider_key_refs": {},
}
KEY_REFERENCE_PREFIXES: Final = ("env:", "file:", "keyring:")


def new_id(prefix: str) -> str:
    """A random identifier such as ``prj_3f9c...``."""
    return f"{prefix}_{secrets.token_hex(10)}"


class RateLimiter:
    """A sliding one-minute window per key (client address or user name)."""

    def __init__(self, per_minute: int, clock: Any = time.monotonic) -> None:
        self._limit = per_minute
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    SWEEP_AT: Final = 1024  # keys kept before idle ones are evicted

    def hit(self, key: str) -> float | None:
        """Record an attempt; returns seconds to wait when over the limit, else ``None``."""
        now = self._clock()
        with self._lock:
            if len(self._hits) >= self.SWEEP_AT:
                self._sweep(now)
            window = self._hits.setdefault(key, deque())
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= self._limit:
                return float(max(1.0, 60.0 - (now - window[0])))
            window.append(now)
            return None

    def undo(self, key: str) -> None:
        """Take back the latest attempt of ``key``, so a successful login costs nothing."""
        with self._lock:
            window = self._hits.get(key)
            if window:
                window.pop()
            if not window:
                self._hits.pop(key, None)

    def reset(self, key: str) -> None:
        """Forget the attempts of ``key`` (after a successful login)."""
        with self._lock:
            self._hits.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._hits)

    def _sweep(self, now: float) -> None:
        """Drop keys with no attempt inside the window (caller holds the lock)."""
        idle = [k for k, w in self._hits.items() if not w or now - w[-1] > 60.0]
        for key in idle:
            del self._hits[key]


def _passphrase_origin(config: ServerConfig) -> str:
    """Where the vault passphrase comes from, in words for the Admin page; never the value."""
    preset = os.environ.get(VAULT_PASSPHRASE_ENV)
    path = config.data_dir / "vault.passphrase"
    if not preset:
        return "passphrase (server-generated file, mode 0600)"
    try:
        from_file = path.is_file() and path.read_text(encoding="utf-8").strip() == preset.strip()
    except OSError:
        from_file = False
    if from_file:
        return "passphrase (server-generated file, mode 0600)"
    return "passphrase (environment variable)"


class ServerState:
    """Everything a request handler or worker needs."""

    def __init__(self, config: ServerConfig) -> None:
        from codekavach.server.jobs.runner import JobRunner  # noqa: PLC0415
        from codekavach.server.jobs.worker import QueueRunner  # noqa: PLC0415

        self.config = config
        config.prepare()
        self.passphrase_env = VAULT_PASSPHRASE_ENV
        self.passphrase_origin = _passphrase_origin(config)
        if not os.environ.get(VAULT_PASSPHRASE_ENV):
            os.environ[VAULT_PASSPHRASE_ENV] = config.secret_file("vault.passphrase")
        self.db = Database(config.db_path, url=config.database_url)
        if config.row_level_security:
            enable_row_level_security(self.db.engine)
        self.hub = EventHub(config.scans_dir)
        self.login_limiter = RateLimiter(config.login_attempts_per_minute)
        self.api_limiter = RateLimiter(max(1, config.api_requests_per_minute))
        self.runner: JobRunner | QueueRunner = (
            QueueRunner(self) if config.job_mode == "queue" else JobRunner(self, config.workers)
        )
        self.started_at = time.time()

    # --- settings ------------------------------------------------------------------------

    def get_settings(self) -> dict[str, Any]:
        """The server settings merged over the defaults.

        A stored key reference the server does not allow (written by an older release, or allowed
        once and since taken off the operator's list) is left out, so it is never resolved.
        """
        with self.db.transaction() as session:
            row = session.get(SettingRow, SETTINGS_KEY)
            stored = dict(row.value) if row is not None else {}
        merged = {**DEFAULT_SETTINGS, **stored}
        refs = merged.get("provider_key_refs")
        merged["provider_key_refs"] = self._allowed_refs(refs if isinstance(refs, dict) else {})
        return merged

    def _allowed_refs(self, refs: dict[str, Any]) -> dict[str, str]:
        kept: dict[str, str] = {}
        for provider_id, ref in refs.items():
            try:
                check_provider_key_ref(str(ref), str(provider_id), self.config)
            except ValueError:
                _log.warning("server_provider_key_ref_ignored", provider=str(provider_id)[:64])
                continue
            kept[str(provider_id)] = str(ref)
        return kept

    def put_settings(self, values: dict[str, Any]) -> dict[str, Any]:
        """Store the known keys of ``values`` and return the merged settings.

        Raises:
            KeyRefNotAllowedError: a provider key reference the server does not allow.
            ValueError: a provider key that is not a reference.
        """
        current = self.get_settings()
        refs = values.get("provider_key_refs")
        if refs is not None:
            if not isinstance(refs, dict) or not all(
                isinstance(ref, str) and (not ref or ref.startswith(KEY_REFERENCE_PREFIXES))
                for ref in refs.values()
            ):
                raise ValueError("provider keys are accepted only as env:, file: or keyring: refs")
            chosen = {provider_id: ref for provider_id, ref in refs.items() if ref}
            for provider_id, ref in chosen.items():
                check_provider_key_ref(ref, provider_id, self.config)
            values = {**values, "provider_key_refs": chosen}
        current.update({key: value for key, value in values.items() if key in DEFAULT_SETTINGS})
        with self.db.transaction() as session:
            row = session.get(SettingRow, SETTINGS_KEY)
            if row is None:
                session.add(SettingRow(key=SETTINGS_KEY, value=current))
            else:
                row.value = current
        return current

    def provider_overrides(self) -> dict[str, Any]:
        """Configuration overrides that add the built-in provider presets and key references.

        The ``agentrouter`` preset is always offered; a key reference stored in the settings
        (``provider_key_refs``) is applied to its provider. Only references are stored.
        """
        try:
            from codekavach.config.models.llm import AGENTROUTER, PRESETS  # noqa: PLC0415
        except ImportError:
            return {}
        refs = self.get_settings().get("provider_key_refs") or {}
        providers: dict[str, Any] = {AGENTROUTER: {"preset": AGENTROUTER}}
        for provider_id, ref in refs.items():
            if provider_id in PRESETS and isinstance(ref, str) and ref:
                providers.setdefault(provider_id, {"preset": provider_id})["api_key"] = ref
        return {"llm": {"providers": providers}}

    def report_settings(self, settings: "Settings") -> "Settings":
        """``settings`` with the organisation name, title and classification of the server."""
        values = self.get_settings()
        reporting = settings.reporting.model_copy(
            update={
                "title": values.get("report_title") or settings.reporting.title,
                "auditor": values.get("org_name") or settings.reporting.auditor,
                "classification": values.get("classification") or settings.reporting.classification,
            }
        )
        return settings.model_copy(update={"reporting": reporting})

    # --- lifecycle -----------------------------------------------------------------------

    def bootstrap(self) -> dict[str, Any]:
        """Seed the admin user and the sample project when missing; recover orphaned scans."""
        seeded: dict[str, Any] = {"admin_created": False, "sample_created": False}
        self.server_key()  # creates server.key on first start, so sealing never fails later
        with self.db.transaction() as session:
            ensure_default_tenant(session)
            users = session.scalar(select(func.count()).select_from(User)) or 0
            if users == 0:
                admin = User(
                    id=new_id("usr"),
                    username="admin",
                    full_name="Administrator",
                    role="admin",
                    password_hash=hash_password(self.config.admin_password),
                )
                session.add(admin)
                session.flush()
                add_member(session, DEFAULT_TENANT, admin.id, "admin")
                seeded["admin_created"] = True
            seeded["accounts_adopted"] = adopt_accounts(session)
            operators = session.scalar(
                select(func.count())
                .select_from(Membership)
                .join(User, User.id == Membership.user_id)
                .where(
                    Membership.tenant_id == DEFAULT_TENANT,
                    Membership.role == "admin",
                    User.active.is_(True),
                )
            )
            if not operators:
                _log.warning(
                    "server_without_operator",
                    hint="run codekavach serve init-admin without --tenant",
                )
            if (
                self.config.seed
                and self.config.sample_dir is not None
                and session.get(Project, SAMPLE_PROJECT_ID) is None
            ):
                session.add(
                    Project(
                        id=SAMPLE_PROJECT_ID,
                        name=SAMPLE_NAME,
                        description="Synthetic banking application with planted vulnerabilities, "
                        "secrets and personal data; ships with CodeKavach for demonstrations.",
                        source_type="sample",
                        tenant_id=DEFAULT_TENANT,
                    )
                )
                seeded["sample_created"] = True
        seeded["recovered_scans"] = self.runner.recover()
        seeded["retention"] = self.sweep_retention()
        return seeded

    def server_key(self) -> bytes:
        """The key that wraps every tenant's data key (environment, else ``server.key``)."""
        return load_server_key(self.config.secret_file)

    def sweep_retention(self) -> dict[str, int]:
        """Delete audit events and report records past retention; reopen expired accepted risks."""
        from codekavach.server.insights import expire_risk_acceptances  # noqa: PLC0415

        with self.db.transaction() as session:
            removed = retention_sweep(session, days=self.config.audit_retention_days)
            removed["risk_acceptances_expired"] = expire_risk_acceptances(session)
            return removed

    def close(self) -> None:
        """Stop the workers and close the database."""
        self.runner.shutdown()
        self.db.dispose()
