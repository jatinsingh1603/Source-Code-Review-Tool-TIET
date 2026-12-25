"""The state one server process shares between requests and workers, and first-start seeding.

Owning epic: E32.

``ServerState`` holds the configuration, the database, the event hub, the job runner and the
limits on sign-in attempts. ``bootstrap`` prepares the data directory, generates the server's vault
passphrase file on first start (mode 0600, kept in the process environment only as the value of
``CODEKAVACH_SERVER_VAULT_PASSPHRASE``), creates the ``admin`` account, stores the organisation
name the operator gave, adds the "KavachBank (sample)" project when it was asked for, and fails
over scans orphaned by a previous process. A server that was told nothing starts with no
organisation name and no project.

No password is built in. The first ``admin`` password is the operator's, or one generated here,
shown once by ``serve`` and kept in a private file until ``admin`` has another password; both are
temporary. An installation of an earlier release whose ``admin`` still has the published default
gets a new password the same way at its first start with this release.
"""

import os
import secrets
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import func, select

from codekavach.core.log import get_logger
from codekavach.server import audit, key_custody
from codekavach.server.auth.passwords import (
    FORMER_DEFAULT_PASSWORD,
    generate_password,
    hash_password,
    password_problem,
    typed_password,
    verify_password,
)
from codekavach.server.auth.throttle import LoginThrottle, RateLimiter
from codekavach.server.auth.tokens import revoke_user_tokens
from codekavach.server.config import (
    FILE_MODE,
    VAULT_PASSPHRASE_ENV,
    AdminPasswordError,
    ServerConfig,
    configured_admin_password,
)
from codekavach.server.db.engine import Database
from codekavach.server.db.models import (
    Membership,
    Project,
    ScanRow,
    SettingRow,
    Tenant,
    User,
)
from codekavach.server.db.secrets import parse_server_key
from codekavach.server.db.tenancy import (
    DEFAULT_TENANT,
    add_member,
    adopt_accounts,
    bind_requests,
    enable_row_level_security,
    ensure_default_tenant,
    retention_sweep,
)
from codekavach.server.events import EventHub
from codekavach.server.key_refs import check_provider_key_ref

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from codekavach.config import Settings
    from codekavach.report.signature import ReportSigner

_log = get_logger("codekavach.server.state")

ADMIN_USERNAME: Final = "admin"
SAMPLE_PROJECT_ID: Final = "prj_kavachbank_sample"
SAMPLE_NAME: Final = "KavachBank (sample)"
SETTINGS_KEY: Final = "server"
POLICY_KEY: Final = "policy"
REPORT_TEXT_KEY: Final = "report_text_changed"
REPORT_TEXT: Final = ("org_name", "report_title", "classification")
"""The settings printed on every report; a change of one makes the rendered files out of date."""
SAMPLE_KEY: Final = "sample_project"
"""The setting that records that the sample was added, so a deleted one stays deleted."""
DEFAULT_SETTINGS: Final[dict[str, Any]] = {
    "default_provider": "mock",
    "default_model": None,
    "default_privacy_level": "L3",
    "local_provider": None,
    "local_routing": "by_level",
    "org_name": "",
    "report_title": "Secure Source Code Review Report",
    "classification": "Confidential",
    "send_by_default": True,
    "provider_key_refs": {},
}


def _default(tenant_id: str | None) -> bool:
    return (tenant_id or DEFAULT_TENANT) == DEFAULT_TENANT


def _of(key: str, tenant_id: str) -> str:
    """The name of the setting ``key`` of one organisation; the default one has the plain name."""
    return key if _default(tenant_id) else f"{key}:{tenant_id}"


KEY_REFERENCE_PREFIXES: Final = ("env:", "file:", "keyring:")


def _changed_now(tenant_id: str) -> SettingRow:
    """The record that the report text of an organisation changed at this moment."""
    now = {"at": datetime.now(UTC).isoformat()}
    return SettingRow(key=_of(REPORT_TEXT_KEY, tenant_id), value=now)


def new_id(prefix: str) -> str:
    """A random identifier such as ``prj_3f9c...``."""
    return f"{prefix}_{secrets.token_hex(10)}"


class ProviderIncompleteError(ValueError):
    """A key reference for a provider that this server has no model (or address) for."""

    def __init__(self, provider_id: str) -> None:
        name = provider_id.upper().replace("-", "_")
        super().__init__(
            f"this server has no complete definition of the provider {provider_id}, so a key alone "
            f"does not enable it: set CODEKAVACH_LLM__PROVIDERS__{name}__MODEL (and __KIND or "
            "__PRESET), or make it the default provider with a default model"
        )


def local_review_overrides(values: dict[str, Any]) -> dict[str, Any]:
    """The ``llm`` keys of the local model the operator chose on the dashboard, if one is chosen.

    Without one the configuration of the server (its environment) decides.
    """
    chosen = values.get("local_provider")
    if not chosen:
        return {}
    return {"local_provider": chosen, "routing": values.get("local_routing") or "by_level"}


def _passphrase_origin(place: key_custody.KeyPlace) -> str:
    """Where the vault passphrase comes from, in words for the Admin page; never the value."""
    return {
        "generated": "passphrase (server-generated file, mode 0600)",
        "environment": "passphrase (environment variable)",
        "file": "passphrase (the operator's file)",
    }[place.source]


class ServerState:
    """Everything a request handler or worker needs."""

    def __init__(self, config: ServerConfig) -> None:
        from codekavach.server.jobs.reports import ReportRunner  # noqa: PLC0415
        from codekavach.server.jobs.runner import JobRunner  # noqa: PLC0415
        from codekavach.server.jobs.worker import QueueRunner  # noqa: PLC0415

        self.config = config
        key_custody.check(config)  # before anything is written
        config.prepare()
        self.passphrase_env = VAULT_PASSPHRASE_ENV
        place = key_custody.vault_passphrase(config)
        self.passphrase_origin = _passphrase_origin(place)
        given = place.value() or os.environ.get(VAULT_PASSPHRASE_ENV)
        os.environ[VAULT_PASSPHRASE_ENV] = given or config.secret_file(place.generated.name)
        if places := key_custody.beside_data(config):
            _log.warning(
                "server_keys_beside_data", keys=[item.label for item in places],
                hint=key_custody.remedy(places),
            )  # fmt: skip
        self.db = Database(config.db_path, url=config.database_url)
        if config.row_level_security:
            enable_row_level_security(self.db.engine)
            bind_requests(self.db.sessions)
        self.hub = EventHub(config.scans_dir)
        self.login_throttle = LoginThrottle(config.login_attempts_per_minute)
        self.sso_limiter = RateLimiter(config.login_attempts_per_minute)
        self.api_limiter = RateLimiter(max(1, config.api_requests_per_minute))
        self.runner: JobRunner | QueueRunner = (
            QueueRunner(self) if config.job_mode == "queue" else JobRunner(self, config.workers)
        )
        self.reports = ReportRunner()
        self.started_at = time.time()
        self._generated_admin_password: str | None = None
        # What this start did to the ``admin`` password: None, "created" or "replaced".
        self.admin_account: str | None = None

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
            ProviderIncompleteError: a reference for a provider this server cannot ask.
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
        before = dict(current)
        current.update({key: value for key, value in values.items() if key in DEFAULT_SETTINGS})
        if refs:
            from codekavach.server.provider_definitions import entries  # noqa: PLC0415

            usable = self._referenced_providers(current, entries(self))
            for provider_id in values["provider_key_refs"]:
                if provider_id not in usable:
                    raise ProviderIncompleteError(provider_id)
        with self.db.transaction() as session:
            if any(current[key] != before[key] for key in REPORT_TEXT):
                session.merge(_changed_now(DEFAULT_TENANT))
            row = session.get(SettingRow, SETTINGS_KEY)
            if row is None:
                session.add(SettingRow(key=SETTINGS_KEY, value=current))
            else:
                row.value = current
        return current

    def provider_overrides(self) -> dict[str, Any]:
        """Configuration overrides that add the providers and key references of the server.

        The ``agentrouter`` preset is always offered, and so are the providers an operator added
        on the dashboard (``provider_definitions``); a key reference stored in the settings
        (``provider_key_refs``) is applied to its provider when that provider is complete
        (``_referenced_providers``). Only references are stored.
        """
        try:
            from codekavach.config.models.llm import AGENTROUTER  # noqa: PLC0415
        except ImportError:
            return {}
        from codekavach.server.provider_definitions import entries  # noqa: PLC0415

        added = entries(self)
        providers: dict[str, Any] = {AGENTROUTER: {"preset": AGENTROUTER}, **added}
        for provider_id, entry in self._referenced_providers(self.get_settings(), added).items():
            providers.setdefault(provider_id, {}).update(entry)
        return {"llm": {"providers": providers, **local_review_overrides(self.get_settings())}}

    def _referenced_providers(
        self, values: dict[str, Any], added: dict[str, dict[str, Any]]
    ) -> dict[str, dict[str, Any]]:
        """The configuration entry of each provider that ``provider_key_refs`` names a key for.

        A provider the operator configured, or ``added`` on the dashboard, keeps its definition
        and takes the reference. Any other comes from its preset, with the default model when it
        is the default provider. One that still lacks a model or an address is left out: a single
        incomplete entry makes the whole configuration invalid, and no scan of any organisation
        would start.
        """
        from codekavach.config import ConfigError  # noqa: PLC0415
        from codekavach.config.models.llm import (  # noqa: PLC0415
            AGENTROUTER,
            PRESETS,
            ProviderSettings,
        )
        from codekavach.server.provider_keys import load_server_settings  # noqa: PLC0415

        refs: dict[str, str] = values.get("provider_key_refs") or {}
        entries: dict[str, dict[str, Any]] = {}
        configured: Any = None
        for provider_id, ref in refs.items():
            entry: dict[str, Any] = {"api_key": ref}
            if provider_id != AGENTROUTER:  # its preset is complete, and always offered
                if configured is None:
                    try:
                        overrides = {"llm": {"providers": added}} if added else {}
                        configured = load_server_settings(self, overrides).llm.providers
                    except ConfigError:
                        configured = {}  # reported by the routes that need the configuration
                if provider_id not in configured:
                    if provider_id not in PRESETS:
                        _log.warning("server_provider_key_ref_unused", provider=provider_id[:64])
                        continue
                    entry["preset"] = provider_id
                    if values.get("default_provider") == provider_id and (
                        model := values.get("default_model")
                    ):
                        entry["model"] = model
                    try:
                        ProviderSettings.model_validate(entry).check(provider_id)
                    except ValueError:
                        _log.warning("server_provider_key_ref_unused", provider=provider_id[:64])
                        continue
            entries[provider_id] = entry
        return entries

    def report_text(self, tenant_id: str | None) -> dict[str, str]:
        """The organisation name, title and classification printed on the reports of a tenant.

        The default organisation's are part of the server settings. Another organisation has its
        own, and until it saves them its reports carry its own name, never the operator's.
        """
        tenant = tenant_id or DEFAULT_TENANT
        if tenant == DEFAULT_TENANT:
            values = self.get_settings()
            return {key: values[key] for key in REPORT_TEXT}
        with self.db.transaction() as session:
            organisation = session.get(Tenant, tenant)
            row = session.get(SettingRow, _of("report_text", tenant))
            saved = dict(row.value) if row is not None else {}
            name = organisation.name if organisation is not None else ""
        return {**{key: DEFAULT_SETTINGS[key] for key in REPORT_TEXT}, "org_name": name, **saved}

    def put_report_text(self, tenant_id: str, values: dict[str, str]) -> dict[str, str]:
        """Store what the reports of one organisation print; returns the complete text."""
        values = {key: value for key, value in values.items() if key in REPORT_TEXT}
        if tenant_id == DEFAULT_TENANT:
            self.put_settings(values)
            return self.report_text(tenant_id)
        before = self.report_text(tenant_id)
        after = {**before, **values}
        with self.db.transaction() as session:
            session.merge(SettingRow(key=_of("report_text", tenant_id), value=after))
            if after != before:
                session.merge(_changed_now(tenant_id))
        return after

    def report_settings(self, settings: "Settings", tenant_id: str | None) -> "Settings":
        """``settings`` with the organisation name, title and classification of ``tenant_id``."""
        values = self.report_text(tenant_id)
        # The configuration of the server names its operator, who is nobody to another organisation.
        fallback = settings.reporting.auditor if _default(tenant_id) else None
        reporting = settings.reporting.model_copy(
            update={
                "title": values.get("report_title") or settings.reporting.title,
                "auditor": values.get("org_name") or fallback,
                "classification": values.get("classification") or settings.reporting.classification,
            }
        )
        return settings.model_copy(update={"reporting": reporting})

    def reports_changed_at(
        self, triaged_at: datetime | None, tenant_id: str | None
    ) -> datetime | None:
        """When what a report of a scan prints last changed: its triage or its organisation's text.

        ``triaged_at`` is the time of the last triage of the scan, if any.
        """
        with self.db.transaction() as session:
            row = session.get(SettingRow, _of(REPORT_TEXT_KEY, tenant_id or DEFAULT_TENANT))
            changed = datetime.fromisoformat(row.value["at"]) if row is not None else None
        return max((at for at in (triaged_at, changed) if at is not None), default=None)

    # --- the first administrator -----------------------------------------------------------

    def _new_admin_password(self, *, replacing: bool) -> str:
        """The operator's password, or a generated one that is also written to the private file.

        Raises:
            AdminPasswordError: the operator's password is unreadable, too short or public. When an
                installed server's published default is being replaced, such a password is passed
                over instead, so the upgrade does not stop the server.
        """
        configured = typed_password(self.config.admin_password or "")
        try:
            configured = configured or configured_admin_password() or ""
        except AdminPasswordError:
            if not replacing:
                raise
        problem = password_problem(configured) if configured else None
        if configured and problem is None:
            return configured
        if problem is not None and not replacing:
            raise AdminPasswordError(f"the first administrator's password {problem}")
        generated = generate_password()
        path = self.config.initial_password_path
        path.unlink(missing_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(generated + "\n")
        self._generated_admin_password = generated
        return generated

    def take_generated_admin_password(self) -> str | None:
        """The password generated at this start, once; ``None`` afterwards or when none was."""
        value, self._generated_admin_password = self._generated_admin_password, None
        return value

    def discard_initial_password(self, user: User) -> None:
        """Delete the file with the generated password, when ``user`` is the ``admin`` it opens.

        Called once the file is of no more use: ``admin`` has another password, or signed in where
        nobody is asked to choose one. Signing in alone is not enough, because somebody who closes
        the page before choosing would be left without any password.
        """
        if user.username != ADMIN_USERNAME:
            return
        self._generated_admin_password = None
        try:
            self.config.initial_password_path.unlink(missing_ok=True)
        except OSError as error:
            _log.warning("initial_password_file_not_removed", error_type=type(error).__name__)

    def _retire_published_password(self, session: "Session") -> bool:
        """Replace the published default of earlier releases where ``admin`` still has it."""
        admin = session.scalars(select(User).where(User.username == ADMIN_USERNAME)).first()
        if admin is None or not verify_password(FORMER_DEFAULT_PASSWORD, admin.password_hash):
            return False
        admin.password_hash = hash_password(self._new_admin_password(replacing=True))
        admin.must_change_password = True
        revoked = revoke_user_tokens(session, admin.id)
        audit.record(self.db, actor="server", action="user.password_reset", resource=admin.id,
                     client="local",
                     detail={"reason": "published_default", "revoked": revoked})  # fmt: skip
        self.admin_account = "replaced"
        return True

    # --- lifecycle -----------------------------------------------------------------------

    def bootstrap(self) -> dict[str, Any]:
        """Create what the first start needs (see the module text); recover orphaned scans."""
        seeded: dict[str, Any] = {"admin_created": False, "sample_created": False}
        self.server_key()  # creates server.key on first start, so sealing never fails later
        self.own_report_signer()  # and the key that signs manifests and attestations
        with self.db.transaction() as session:
            ensure_default_tenant(session)
            users = session.scalar(select(func.count()).select_from(User)) or 0
            if users == 0:
                admin = User(
                    id=new_id("usr"),
                    username=ADMIN_USERNAME,
                    full_name="Administrator",
                    role="admin",
                    password_hash="",  # opens nothing; the password follows below
                    must_change_password=True,
                )
                session.add(admin)
                # Two servers that start together on one new database: the second fails here,
                # before it could replace the first one's password file.
                session.flush()
                admin.password_hash = hash_password(self._new_admin_password(replacing=False))
                add_member(session, DEFAULT_TENANT, admin.id, "admin")
                seeded["admin_created"] = True
                self.admin_account = "created"
            else:
                seeded["admin_password_replaced"] = self._retire_published_password(session)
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
            self._store_org_name(session)
            self._outdate_reports_with_a_shared_text(session)
            seeded["sample_created"] = self.config.seed and self._add_sample_once(session)
        seeded["recovered_scans"] = self.runner.recover()
        seeded["retention"] = self.sweep_retention()
        return seeded

    def _store_org_name(self, session: "Session") -> None:
        """Keep the operator's organisation name, unless the settings were saved before.

        Saved settings hold a name, perhaps an empty one an administrator chose: that one stays.
        """
        row = session.get(SettingRow, SETTINGS_KEY)
        if not self.config.org_name or (row is not None and "org_name" in row.value):
            return
        if row is None:
            session.add(SettingRow(key=SETTINGS_KEY, value={"org_name": self.config.org_name}))
        else:
            row.value = {**row.value, "org_name": self.config.org_name}

    def _outdate_reports_with_a_shared_text(self, session: "Session") -> None:
        """Have the reports of the other organisations rendered again, once.

        Earlier releases printed the server's organisation name on the reports of every
        organisation, and those files are kept beside their scans.
        """
        for tenant_id in session.scalars(select(Tenant.id).where(Tenant.id != DEFAULT_TENANT)):
            if session.get(SettingRow, _of(REPORT_TEXT_KEY, tenant_id)) is None:
                session.add(_changed_now(tenant_id))

    def _add_sample_once(self, session: "Session") -> bool:
        """Add the sample project, unless this server had it before; whether it was added."""
        if self.config.sample_dir is None or session.get(SettingRow, SAMPLE_KEY) is not None:
            return False
        session.add(SettingRow(key=SAMPLE_KEY, value={"added": True}))
        if session.get(Project, SAMPLE_PROJECT_ID) is not None:
            return False  # added by a release that kept no record of it
        session.add(
            Project(
                id=SAMPLE_PROJECT_ID,
                name=SAMPLE_NAME,
                description="Synthetic banking application with planted vulnerabilities, secrets "
                "and personal data. Bundled with CodeKavach to try a scan on.",
                source_type="sample",
                tenant_id=DEFAULT_TENANT,
            )
        )
        return True

    def server_key(self) -> bytes:
        """The key that wraps every tenant's data key (the operator's, else ``server.key``)."""
        given = key_custody.server_key(self.config).value()
        return parse_server_key(given or self.config.secret_file(key_custody.SERVER_KEY_FILE))

    def own_report_signer(self) -> "ReportSigner":
        """The signer with the key this server made for itself (``report-signing.key``)."""
        from codekavach.report.signature import new_private_key, signer_from_pem  # noqa: PLC0415

        return signer_from_pem(self.config.secret_file("report-signing.key", make=new_private_key))

    def report_signer(self, settings: "Settings") -> "ReportSigner":
        """Who signs manifests and attestations: the operator's key, or else the server's own.

        Raises:
            SigningKeyError: the operator named a key that cannot be used.
        """
        from codekavach.report.signature import configured_signer  # noqa: PLC0415

        return configured_signer(settings) or self.own_report_signer()

    def sweep_retention(self) -> dict[str, int]:
        """Delete audit events and report records past retention; reopen expired accepted risks."""
        from codekavach.server.insights import expire_risk_acceptances  # noqa: PLC0415

        with self.db.transaction() as session:
            removed = retention_sweep(session, days=self.config.audit_retention_days)
            removed["risk_acceptances_expired"] = expire_risk_acceptances(session)
            workspaces = [path for path in session.scalars(select(ScanRow.workspace)) if path]
        removed["cached_answers"] = self._expire_answers(workspaces)
        return removed

    def _expire_answers(self, workspaces: list[str]) -> int:
        """Delete the cached model answers of stored scans past ``llm.cache_ttl_days``."""
        from pathlib import Path  # noqa: PLC0415

        from codekavach.core.store.admin import CacheAdmin  # noqa: PLC0415
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
        from codekavach.server.results import ScanPaths  # noqa: PLC0415
        from codekavach.server.routers.platform import server_settings  # noqa: PLC0415

        days = server_settings(self).llm.cache_ttl_days
        removed = 0
        for workspace in workspaces:
            layout = StateLayout(ScanPaths(Path(workspace)).state_dir)
            removed += CacheAdmin(layout).prune_answers(days)[0]
        return removed

    def close(self) -> None:
        """Stop the workers and close the database."""
        self.reports.shutdown()
        self.runner.shutdown()
        audit.close(self.db)
        self.db.dispose()
