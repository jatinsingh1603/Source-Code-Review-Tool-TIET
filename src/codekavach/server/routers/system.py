"""Routes for health, version, dashboard statistics, settings, policy, providers and audit.

Owning epic: E32.

``/health`` and ``/version`` are public; everything else needs a token. ``/stats`` aggregates the
dashboard's home page from the server database. ``/policy`` stores the privacy policy document
(``codekavach.policy.toml``) that every server scan applies; it is validated by the E25 policy
engine before it is saved. Provider keys are never accepted or returned here, only references;
``/providers`` and the provider test use the keys the caller's organisation sealed on the server.
"""

import contextlib
import json
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

import codekavach
from codekavach.config import ConfigError
from codekavach.core.log import get_logger
from codekavach.llm.budget import Prices, prices_for
from codekavach.server import audit
from codekavach.server.auth.dependencies import (
    Principal,
    SessionDep,
    StateDep,
    client_of,
    require,
)
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import AuditEvent, FindingRow, Project, ScanRow
from codekavach.server.db.tenancy import DEFAULT_TENANT, visible, where_visible
from codekavach.server.errors import ApiError, not_found
from codekavach.server.insights import also_reported_by, merged_engines, mttr, trends, whole_project
from codekavach.server.key_refs import KeyRefNotAllowedError, public_ref
from codekavach.server.provider_checks import check_health
from codekavach.server.provider_keys import described, load_server_settings, states
from codekavach.server.providers import list_providers
from codekavach.server.rbac import Permission
from codekavach.server.results import SEVERITY_ORDER
from codekavach.server.schemas import (
    PolicyBody,
    ProviderTestBody,
    ReportTextBody,
    SettingsBody,
)
from codekavach.server.state import ProviderIncompleteError, ServerState, local_review_overrides

_log = get_logger("codekavach.server.system")
router = APIRouter(tags=["system"])
ReadDep = Depends(require(Permission.read))
SettingsDep = Depends(require(Permission.settings_write))
POLICY_NAME: Final = "codekavach.policy.toml"
DEFAULT_POLICY: Final = """# CodeKavach privacy policy, applied to every server scan.
# Rules can only tighten the privacy level chosen for a scan; never_send keeps a path local.
policy_version = 1

[[path]]
pattern = "**/secrets/**"
never_send = true

[[path]]
pattern = "**/payments/**"
level = "L3"
"""


def _version() -> str:
    try:
        from importlib.metadata import version  # noqa: PLC0415

        return version("codekavach")
    except Exception:  # noqa: BLE001 - running from a source tree without metadata
        return str(getattr(codekavach, "__version__", "0.0.0"))


@router.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness: the process answers. Public, and touches nothing."""
    return {"status": "ok"}


@router.get("/readyz")
def readyz(state: StateDep) -> JSONResponse:
    """Readiness: the database answers and the server key is usable; 503 otherwise."""
    checks: dict[str, str] = {}
    try:
        with state.db.transaction() as session:
            session.execute(select(1))
        checks["database"] = "ok"
    except Exception:  # noqa: BLE001 - reported, not raised
        checks["database"] = "error"
    try:
        state.server_key()
        checks["server_key"] = "ok"
    except Exception:  # noqa: BLE001 - reported, not raised
        checks["server_key"] = "error"
    ready = all(value == "ok" for value in checks.values())
    body = {"status": "ready" if ready else "not_ready", "checks": checks}
    return JSONResponse(body, status_code=200 if ready else 503)


@router.get("/health")
def health(state: StateDep) -> dict[str, Any]:
    """Liveness and readiness: the database answers and the workers run."""
    try:
        with state.db.transaction() as session:
            session.execute(select(1))
        database = "ok"
    except Exception:  # noqa: BLE001 - reported, not raised
        database = "error"
    return {
        "status": "ok" if database == "ok" else "degraded",
        "database": database,
        "active_scans": len(state.runner.active()),
        "uptime_seconds": int(time.time() - state.started_at),
        "network": network_posture(state),
    }


_posture: dict[str, tuple[float, str]] = {}


def network_posture(state: ServerState) -> str:
    """``online`` when the default provider is remote and enabled, else ``offline``.

    It says whether a default scan would send payloads off this machine (through the egress
    guard), not whether the host has a network connection. Cached for 30 seconds. A scan that
    is queued or running now with a remote provider also makes it ``online``, so the dashboard
    does not say "offline" while payloads are leaving.
    """
    cached = _posture.get("value")
    if cached is not None and time.monotonic() - cached[0] < 30.0:
        value = cached[1]
    else:
        value = "offline"
        try:
            default = str(state.get_settings().get("default_provider") or "mock")
            provider = _server_settings(state).llm.providers.get(default)
            if provider is not None and provider.is_remote and provider.enabled:
                value = "online"
        except Exception as error:  # noqa: BLE001 - an unreadable configuration sends nothing
            _log.info("server_network_posture_unknown", error_type=type(error).__name__)
        _posture["value"] = (time.monotonic(), value)
    if value == "offline" and _remote_scan_running(state):
        return "online"
    return value


def _remote_scan_running(state: ServerState) -> bool:
    """Whether a queued or running scan of this process uses a remote provider."""
    active = state.runner.active()
    if not active:
        return False
    try:
        with state.db.transaction() as session:
            names = {
                str(row.provider)
                for row in session.scalars(select(ScanRow).where(ScanRow.id.in_(active)))
                if row.send and row.provider not in {None, "", "none"}
            }
        providers = _server_settings(state).llm.providers
        return any(
            (chosen := providers.get(name)) is not None and chosen.is_remote for name in names
        )
    except Exception as error:  # noqa: BLE001 - unknown is reported as online, not offline
        _log.info("server_network_posture_unknown", error_type=type(error).__name__)
        return True


@router.get("/version")
def version() -> dict[str, Any]:
    """The version of the server and its API."""
    return {"name": "CodeKavach", "version": _version(), "api": "v1"}


@router.get("/stats", dependencies=[ReadDep])
def stats(session: SessionDep, project_id: str | None = None) -> dict[str, Any]:
    """Figures for the dashboard home page, over the latest completed scan of each project.

    With ``project_id``, every figure (scans, findings, trend, time to remediate) covers that
    project only.
    """
    from codekavach.server.routers.scans import scan_json  # noqa: PLC0415

    scoped = where_visible(session, select(ScanRow), ScanRow)
    if project_id is not None:
        project = session.get(Project, project_id)
        if project is None or not visible(session, project):
            raise not_found("project")
        scoped = scoped.where(ScanRow.project_id == project_id)
    projects = (
        1 if project_id is not None
        else session.scalar(select(func.count()).select_from(
            where_visible(session, select(Project), Project).subquery())) or 0
    )  # fmt: skip
    scans = session.scalar(select(func.count()).select_from(scoped.subquery())) or 0
    latest: dict[str, ScanRow] = {}
    completed = session.scalars(
        whole_project(scoped.where(ScanRow.status == "completed")).order_by(ScanRow.finished_at)
    ).all()
    for row in completed:
        latest[row.project_id] = row
    by_severity = dict.fromkeys(SEVERITY_ORDER, 0)
    open_findings = 0
    rows = (
        list(session.scalars(select(FindingRow).where(FindingRow.scan_id.in_(
            [row.id for row in latest.values()]))))
        if latest
        else []
    )  # fmt: skip
    by_status: Counter[str] = Counter()
    for item in rows:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_status[item.status] += 1
        if item.status in {"open", "confirmed"}:
            open_findings += 1
    last = session.scalars(scoped.order_by(ScanRow.created_at.desc()).limit(1)).first()
    trend = [
        {
            "scan_id": row.id,
            "project_id": row.project_id,
            "date": as_utc(row.finished_at),
            "started": as_utc(row.started_at or row.created_at),
            **{name: int((row.counts or {}).get(name, 0)) for name in SEVERITY_ORDER},
        }
        for row in completed[-20:]
    ]
    folded: dict[str, list[str]] = {}
    for scan in latest.values():
        folded.update(also_reported_by(scan))
    return {
        "projects": projects,
        "scans": scans,
        "findings_by_severity": by_severity,
        "findings_by_status": dict(sorted(by_status.items())),
        "findings_total": sum(by_severity.values()),
        "open_findings": open_findings,
        "last_scan": scan_json(last, session.get(Project, last.project_id))
        if last is not None
        else None,
        "trend": trend,
        **mttr(session, project_id=project_id),
        "risk_matrix": _risk_matrix(rows),
        "risk_matrix_bands": _risk_bands(rows),
        "owasp_by_engine": _owasp_by_engine(rows, folded),
        "top_cwes": _top_cwes(rows),
        "scope": {"scan_ids": [row.id for row in latest.values()]},
    }


def _risk_matrix(rows: list[FindingRow]) -> list[dict[str, int]]:
    """Counts by likelihood level (1..5) and impact level (1..5) of the findings."""
    cells: Counter[tuple[int, int]] = Counter()
    for row in rows:
        data = row.data or {}
        likelihood = (data.get("likelihood") or {}).get("level")
        impact = (data.get("impact") or {}).get("level")
        if isinstance(likelihood, int) and isinstance(impact, int):
            cells[(likelihood, impact)] += 1
    return [
        {"likelihood": likelihood, "impact": impact, "count": count}
        for (likelihood, impact), count in sorted(cells.items())
    ]


def _risk_bands(rows: list[FindingRow]) -> list[dict[str, Any]]:
    """Counts by the OWASP Risk Rating likelihood and impact bands (low, medium, high)."""
    cells: Counter[tuple[str, str]] = Counter()
    for row in rows:
        risk = (row.data or {}).get("risk") or {}
        likelihood, impact = risk.get("owasp_likelihood_band"), risk.get("owasp_impact_band")
        if likelihood and impact:
            cells[(str(likelihood), str(impact))] += 1
    return [
        {"likelihood": likelihood, "impact": impact, "count": count}
        for (likelihood, impact), count in sorted(cells.items())
    ]


def _owasp_by_engine(rows: list[FindingRow], folded: dict[str, list[str]]) -> list[dict[str, Any]]:
    """Counts by OWASP Top 10 category and every engine that reported the finding."""
    cells: Counter[tuple[str, str]] = Counter()
    titles: dict[str, str] = {}
    for row in rows:
        refs = [ref for ref in (row.data or {}).get("owasp") or [] if isinstance(ref, dict)]
        engines = [item["engine"] for item in merged_engines(row, folded)]
        for ref in refs:
            category = str(ref.get("id") or "")
            if not category:
                continue
            titles.setdefault(category, str(ref.get("title") or ""))
            for engine in engines:
                cells[(category, engine)] += 1
    return [
        {"owasp": owasp, "title": titles.get(owasp, ""), "engine": engine, "count": count}
        for (owasp, engine), count in sorted(cells.items())
    ]


def _top_cwes(rows: list[FindingRow], limit: int = 10) -> list[dict[str, Any]]:
    """The most frequent CWEs with their names, most frequent first."""
    counts: Counter[str] = Counter()
    names: dict[str, str | None] = {}
    for row in rows:
        primary = next((item for item in row.cwe.split(",") if item), None)
        if primary is None:
            continue
        counts[primary] += 1
        risk = (row.data or {}).get("risk") or {}
        names.setdefault(primary, risk.get("cwe_name"))
    return [
        {"cwe": cwe, "name": names.get(cwe), "count": count}
        for cwe, count in counts.most_common(limit)
    ]


def _server_settings(state: ServerState, tenant_id: str | None = None) -> Any:
    """The settings of a scan without a project, with the providers ``tenant_id`` has keys for.

    Without a tenant, those of every organisation: what this server may send anywhere.
    """
    return load_server_settings(state, described(state, tenant_id))


@router.get("/trends", dependencies=[ReadDep])
def get_trends(
    session: SessionDep, project_id: str | None = None, limit: int = 50, window_days: int = 30
) -> dict[str, Any]:
    """Posture over time, the top CWEs and the mean time to remediate.

    Per completed scan of everything (a diff scan is left out): open findings by severity, new
    versus fixed, and the posture score.
    """
    query = whole_project(select(ScanRow).where(ScanRow.status == "completed"))
    if project_id:
        query = query.where(ScanRow.project_id == project_id)
    query = where_visible(session, query.order_by(ScanRow.finished_at.desc()), ScanRow)
    scans = list(session.scalars(query.limit(max(1, min(limit, 500)))))
    body = trends(session, scans)
    body.update(mttr(session, max(1, min(window_days, 3650)), project_id))
    return body


@router.get("/settings")
def get_settings(state: StateDep, principal: Principal = ReadDep) -> dict[str, Any]:
    """Server settings: default provider, model and privacy level, report organisation.

    The defaults of a scan apply to every organisation, so everyone may read them; what a report
    prints (name, title, classification) is that of the acting organisation. Where the server keeps
    its provider keys (``provider_key_refs``) is shown to a server operator only.
    """
    values = {**state.get_settings(), **state.report_text(principal.tenant_id)}
    if not principal.operator:
        values.pop("provider_key_refs", None)
    return values


@router.put("/settings")
def put_settings(
    body: SettingsBody, request: Request, state: StateDep, principal: Principal = SettingsDep
) -> dict[str, Any]:
    """Change server settings, for every organisation (a server operator)."""
    values = body.model_dump(exclude_none=True)
    # A model belongs to its provider. Switching the default provider (to Mock, say) without
    # naming a model clears the old one; kept, every Mock scan recorded the remote model's name
    # in its ledger and attestation.
    switched = values.get("default_provider", None) not in (
        None,
        state.get_settings().get("default_provider"),
    )
    if body.default_model is None and (switched or "default_model" in body.model_fields_set):
        values["default_model"] = None
    if "local_provider" in body.model_fields_set and not body.local_provider:
        values |= {"local_provider": None, "local_routing": "by_level"}
    if values.get("local_provider") or values.get("local_routing") == "local_first":
        _check_local_review(state, {**state.get_settings(), **values})
    try:
        updated = state.put_settings(values)
    except KeyRefNotAllowedError as error:
        audit.record(state.db, actor=principal.username, action="settings.update",
                     outcome="denied", client=client_of(request),
                     detail={"reason": "key_ref_not_allowed"})  # fmt: skip
        raise ApiError(400, "key_ref_not_allowed", str(error)) from None
    except ProviderIncompleteError as error:
        raise ApiError(400, "provider_incomplete", str(error)) from None
    except ValueError as error:
        raise ApiError(400, "key_not_reference", str(error)) from None
    # The top bar's "Offline" pill follows the default provider: say so on the next health
    # check, not up to 30 seconds after the admin switched to a remote provider.
    _posture.clear()
    audit.record(state.db, actor=principal.username, action="settings.update",
                 client=client_of(request), detail={"fields": sorted(values)})  # fmt: skip
    return updated


def _check_local_review(state: ServerState, values: dict[str, Any]) -> None:
    """Refuse a local model that the configuration of a scan would refuse, and say why.

    Raises:
        ApiError: no such provider, not in the local trust tier, or an address no request may go to.
    """
    from codekavach.config import ConfigError  # noqa: PLC0415

    chosen = local_review_overrides(values)
    if not chosen:
        raise ApiError(400, "local_provider_missing", "choose the model on your network first")
    base = described(state, None)
    try:
        load_server_settings(state, {**base, "llm": {**(base.get("llm") or {}), **chosen}})
    except ConfigError as error:
        issues = getattr(error, "issues", None) or ()
        raise ApiError(400, "local_provider_refused",
                       issues[0].message if issues else "the configuration refuses it",
                       hint=issues[0].hint if issues else None) from None  # fmt: skip


@router.put("/settings/report")
def put_report_text(
    body: ReportTextBody,
    request: Request,
    state: StateDep,
    principal: Principal = Depends(require(Permission.users_admin)),
) -> dict[str, Any]:
    """Change what the reports of the acting organisation print (its administrator)."""
    values = body.model_dump(exclude_none=True)
    updated = state.put_report_text(principal.tenant_id, values)
    audit.record(state.db, actor=principal.username, action="settings.update",
                 client=client_of(request), detail={"fields": sorted(values)})  # fmt: skip
    return updated


def policy_path(state: ServerState) -> Path:
    """Where the server keeps its policy document."""
    return state.config.data_dir / POLICY_NAME


def _parse_policy(text: str) -> dict[str, Any]:
    try:
        from codekavach.privacy.policy.engine import PolicyError, load_document  # noqa: PLC0415
    except ImportError:
        import tomllib  # noqa: PLC0415

        try:
            return {"valid": True, "document": tomllib.loads(text), "hash": None}
        except tomllib.TOMLDecodeError as error:
            raise ApiError(400, "policy_invalid", f"invalid TOML: {error}") from None
    try:
        document, digest = load_document(text)
    except PolicyError as error:
        raise ApiError(400, "policy_invalid", str(error)) from None
    return {"valid": True, "document": document.model_dump(mode="json"), "hash": digest}


@router.get("/policy", dependencies=[ReadDep])
def get_policy(state: StateDep) -> dict[str, Any]:
    """The privacy policy document every server scan applies."""
    path = policy_path(state)
    text = path.read_text(encoding="utf-8") if path.is_file() else DEFAULT_POLICY
    return {"toml": text, "parsed": _parse_policy(text), "active": path.is_file()}


@router.put("/policy")
def put_policy(
    body: PolicyBody, request: Request, state: StateDep, principal: Principal = SettingsDep
) -> dict[str, Any]:
    """Validate and store the policy document of every scan (a server operator)."""
    parsed = _parse_policy(body.toml)
    policy_path(state).write_text(body.toml, encoding="utf-8")
    audit.record(state.db, actor=principal.username, action="policy.update",
                 client=client_of(request), detail={"hash": parsed.get("hash")})  # fmt: skip
    return {"toml": body.toml, "parsed": parsed, "active": True}


@router.get("/providers")
def providers(state: StateDep, principal: Principal = ReadDep) -> list[dict[str, Any]]:
    """The LLM providers the caller's organisation can use, its own sealed keys included."""
    try:
        settings = _server_settings(state, principal.tenant_id)
    except Exception as error:  # noqa: BLE001 - an invalid configuration is reported
        raise ApiError(500, "config_invalid", f"the configuration is invalid: "
                       f"{type(error).__name__}") from None  # fmt: skip
    default = state.get_settings().get("default_provider")
    sealed = states(state, principal.tenant_id)
    rows = list_providers(settings, str(default) if default else None, sealed)
    return rows if principal.operator else [_without_locations(row) for row in rows]


def _without_locations(row: dict[str, Any]) -> dict[str, Any]:
    """``row`` without where the operator keeps a key (``key_refs.public_ref``)."""
    return {
        **row,
        "key_refs": [public_ref(ref) for ref in row["key_refs"]],
        "key_ref_status": [
            {**item, "ref": public_ref(item["ref"])} for item in row["key_ref_status"]
        ],
    }


USAGE_FILE: Final = "usage.json"


def _scan_usage(state: ServerState, row: ScanRow) -> list[dict[str, Any]]:
    """Per (provider, model, month) requests and tokens of one completed scan (cached)."""
    from codekavach.server.routers.scans import scan_results  # noqa: PLC0415

    if not row.workspace:
        return []
    cache = Path(row.workspace) / USAGE_FILE
    if cache.is_file():
        try:
            loaded = json.loads(cache.read_text(encoding="utf-8"))
            return list(loaded) if isinstance(loaded, list) else []
        except (OSError, ValueError):
            pass
    try:
        records = scan_results(state, row).records()
    except ApiError:
        return []
    totals: dict[tuple[str, str, str], Counter[str]] = {}
    for record in records:
        outcome = str(record.outcome.value)
        key = (record.provider, record.model, record.timestamp.strftime("%Y-%m"))
        counter = totals.setdefault(key, Counter())
        if outcome == "sent":
            counter["requests"] += 1
            counter["input_tokens"] += int(record.token_counts.prompt)
        elif outcome == "completed":
            counter["output_tokens"] += int(record.token_counts.completion or 0)
        elif outcome == "blocked":
            counter["blocked"] += 1
        elif outcome == "not_sent_dry_run":
            counter["recorded"] += 1
    rows = [
        {"provider": provider, "model": model, "month": month, **dict(counter)}
        for (provider, model, month), counter in sorted(totals.items())
    ]
    with contextlib.suppress(OSError):
        cache.write_text(json.dumps(rows), encoding="utf-8")
    return rows


def _rate_cards(state: ServerState, tenant_id: str) -> dict[str, Prices]:
    """The prices of each provider as configured now; none when the configuration is invalid."""
    try:
        configured = _server_settings(state, tenant_id).llm.providers
    except ConfigError:
        return {}
    return {name: prices_for(provider) for name, provider in configured.items()}


def _cost(prices: Prices | None, counter: Counter[str]) -> float | None:
    if prices is None:
        return None
    cost = prices.cost(counter["input_tokens"], counter["output_tokens"])
    return None if cost is None else round(cost, 4)


@router.get("/providers/usage")
def provider_usage(
    state: StateDep,
    session: SessionDep,
    month: str | None = None,
    principal: Principal = Depends(require(Permission.ledger_read)),
) -> dict[str, Any]:
    """Requests, tokens and cost per provider and month, from the organisation's egress ledgers.

    ``cost_usd`` applies the prices configured now and is null for a provider without them.
    """
    if month is not None and not re.fullmatch(r"\d{4}-\d{2}", month):
        raise ApiError(400, "invalid_month", "give the month as YYYY-MM")
    totals: dict[tuple[str, str], Counter[str]] = {}
    models: dict[tuple[str, str], set[str]] = {}
    completed = select(ScanRow).where(ScanRow.status == "completed")
    for row in session.scalars(where_visible(session, completed, ScanRow)):
        for item in _scan_usage(state, row):
            if month is not None and item["month"] != month:
                continue
            key = (str(item["provider"]), str(item["month"]))
            counter = totals.setdefault(key, Counter())
            for name in ("requests", "input_tokens", "output_tokens", "blocked", "recorded"):
                counter[name] += int(item.get(name, 0))
            counter["scans"] += 1
            models.setdefault(key, set()).add(str(item["model"]))
    cards = _rate_cards(state, principal.tenant_id)
    return {
        "month": month,
        "source": "egress ledgers of the completed scans; tokens are estimates when the "
        "provider reported none",
        "usage": [
            {"provider": provider, "month": item_month, "models": sorted(models[(provider,
             item_month)]), **{name: counter.get(name, 0) for name in (
                "requests", "input_tokens", "output_tokens", "blocked", "recorded", "scans")},
             "cost_usd": _cost(cards.get(provider), counter)}
            for (provider, item_month), counter in sorted(totals.items())
        ],
    }  # fmt: skip


@router.post("/providers/{provider_id}/test")
def provider_test(
    provider_id: str,
    request: Request,
    state: StateDep,
    model: str | None = None,
    body: ProviderTestBody | None = None,
    principal: Any = Depends(require(Permission.provider_test)),
) -> dict[str, Any]:
    """Probe a provider with a constant synthetic payload: reachability, latency and model."""
    chosen = (body.model if body is not None else None) or model
    result = check_health(state, tenant_id=principal.tenant_id, provider_id=provider_id,
                          model=chosen, actor=principal.username)  # fmt: skip
    audit.record(state.db, actor=principal.username, action="provider.test",
                 resource=provider_id, client=client_of(request),
                 outcome="allowed" if result["ok"] else "failed")  # fmt: skip
    return result


@router.get("/audit")
def audit_log(
    state: StateDep,
    session: SessionDep,
    principal: Principal = Depends(require(Permission.audit_read)),
    limit: int = 200,
    offset: int = 0,
    actor: str | None = None,
    action: str | None = None,
    outcome: str | None = None,
    resource: str | None = None,
) -> dict[str, Any]:
    """The organisation's audit events, newest first, and whether the hash chain is intact.

    The chain runs through the events of every organisation, so its state is one answer for all.
    How many events it holds is told to the default organisation; another is told its own count.
    """
    # A session of its own: the request's sees one organisation's events under row-level security.
    with state.db.transaction() as whole:
        intact, checked = audit.verify_audit_chain(whole)
    query = where_visible(session, select(AuditEvent), AuditEvent)
    if principal.tenant_id != DEFAULT_TENANT:
        checked = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    if actor:
        query = query.where(AuditEvent.actor == actor)
    if action:
        query = query.where(AuditEvent.action.startswith(action))
    if outcome:
        query = query.where(AuditEvent.outcome == outcome)
    if resource:
        query = query.where(AuditEvent.resource.contains(resource))
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    size = max(1, min(limit, 1000))
    start = max(0, min(offset, total))  # past the end is the end, however large the number is
    rows = session.scalars(query.order_by(AuditEvent.id.desc()).offset(start).limit(size))
    return {
        "chain_intact": intact,
        "checked": checked,
        "total": total,
        "offset": start,
        "limit": size,
        "events": [
            {
                "id": row.id,
                "at": as_utc(row.at),
                "actor": row.actor,
                "action": row.action,
                "resource": row.resource,
                "outcome": row.outcome,
                "client": row.client,
                "detail": row.detail,
            }
            for row in rows
        ],
    }
