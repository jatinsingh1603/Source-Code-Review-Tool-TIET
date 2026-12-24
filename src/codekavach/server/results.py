"""Read the results of a finished scan from its state directory for the API.

Owning epic: E32.

Findings, payloads, slices and ledger entries live where the pipeline wrote them, below the
scan's workspace. This module turns them into the JSON the dashboard reads: finding rows and
details, the privacy summary, ledger entries and the original-versus-sent pair of one entry. The
ledger reader decrypts payload text only on the paths that return it (``ledger_entry_detail``),
which the routers guard with ``privacy:read_original``. Nothing here reads the vault: the
original side of a pair is the slice the pipeline stored, not a reversal of pseudonyms (I3).
"""

import json
import os
import re
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from codekavach.core.log import get_logger
from codekavach.ingest.encoding import read_source_text
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import FindingRow, column_width

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.core.models.finding import Finding
    from codekavach.privacy.chain import ChainCheck

_log = get_logger("codekavach.server.results")

SEVERITY_ORDER: Final = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK: Final = {name: 5 - index for index, name in enumerate(SEVERITY_ORDER)}
_REDACTION: Final = re.compile(r"<(SECRET|PII|TERM):[a-z][a-z0-9_]{0,47}:[1-9][0-9]{0,5}>")
_RENAME: Final = re.compile(
    r"\b(fn|cls|var|param|field|mod|const|file|tbl|col|key)_[0-9]+"
    r"(?:_(?:cred|authz|sanitised|tainted|sink_arg))?\b"
)
_LITERAL: Final = re.compile(r"<(STR|NUM|LIT|URL|PATH)[A-Z_]*(:[a-z0-9_]+)*(:[0-9]+)?>")
_KIND_OF: Final = {"SECRET": "secret", "PII": "pii", "TERM": "literal"}
# Server variables that are not configuration and must not reach a scan's loader.
SERVER_ONLY_VARIABLES: Final = (
    "CODEKAVACH_ADMIN_PASSWORD",
    "CODEKAVACH_FORCE_PASSWORD_CHANGE",
    "CODEKAVACH_SERVER_",
    "CODEKAVACH_GOOGLE_",
    "CODEKAVACH_OIDC_",
    "CODEKAVACH_ORG_NAME",
    "CODEKAVACH_PUBLIC_URL",
    "CODEKAVACH_DEV",
)


@dataclass
class ScanPaths:
    """Where one server scan keeps its files."""

    workspace: Path

    @property
    def source(self) -> Path:
        """The copy of the code that was scanned."""
        return self.workspace / "src"

    @property
    def state_dir(self) -> Path:
        """The pipeline's state directory."""
        return self.source / ".codekavach"

    @property
    def reports(self) -> Path:
        """Rendered reports."""
        return self.workspace / "reports"

    @property
    def scan_json(self) -> Path:
        """The core ``Scan`` record as JSON."""
        return self.workspace / "scan.json"

    @property
    def settings_json(self) -> Path:
        """The configuration overrides the scan ran with."""
        return self.workspace / "settings.json"

    @property
    def options_json(self) -> Path:
        """What the request asked beside the columns of the scan's row (``scan_options``)."""
        return self.workspace / "scan-options.json"

    @property
    def fetched(self) -> Path:
        """The repository the GitHub App put here for the scan, with its history."""
        return self.workspace / "fetched"

    @property
    def protected_json(self) -> Path:
        """The project's registered content as this scan compared with it (keyed hashes)."""
        return self.workspace / "protected.json"

    @property
    def decisions_json(self) -> Path:
        """The approved decisions of the team this scan used (``codekavach.server.decisions``)."""
        return self.workspace / "decisions.json"

    @property
    def provider_json(self) -> Path:
        """The provider the scan used, when only variables described it (``remember_provider``)."""
        return self.workspace / "provider.json"

    @property
    def reviews_json(self) -> Path:
        """Pipeline scan ids of the on-demand reviews run over this scan (``POST .../review``)."""
        return self.workspace / "reviews.json"

    def review_scan_ids(self) -> list[str]:
        """The pipeline scan ids of this scan's on-demand reviews, oldest first."""
        try:
            data = json.loads(self.reviews_json.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(data, list):
            return []
        return [str(item) for item in data if isinstance(item, str)]

    def add_review_scan_id(self, core_scan_id: str) -> None:
        """Remember an on-demand review's pipeline scan id, so its ledger entries are listed."""
        ids = self.review_scan_ids()
        if core_scan_id not in ids:
            ids.append(core_scan_id)
            self.reviews_json.write_text(json.dumps(ids), encoding="utf-8")


@dataclass
class PrivacySummary:
    """The figures of ``GET /scans/{id}/privacy``."""

    level: str
    provider: str | None
    model: str | None
    payloads: int = 0
    blocked: int = 0
    sent: int = 0
    recorded: int = 0
    placeholders_by_type: dict[str, int] = field(default_factory=dict)
    pseudonyms: int = 0
    tokens_sent: int = 0
    bytes_sent: int = 0
    lines_sent: int = 0
    bytes_recorded: int = 0
    lines_recorded: int = 0
    chain_ok: bool | None = None  # None: there was no ledger entry to verify
    chain_status: str = "not_checked"  # verified, broken or not_checked
    chain_reason: str | None = None
    chain_guarantee: str | None = None  # what a verified chain was checked against, in words
    chain_seal: str = "none"  # keyed, not_run or none
    chain_entries: int = 0
    ledger_head: str | None = None
    zero_leak: dict[str, Any] = field(default_factory=dict)
    privacy_score: int | None = None
    attestation_text: str = ""

    def to_json(self) -> dict[str, Any]:
        """The JSON form."""
        return dict(self.__dict__)


def scan_env(home: Path, passphrase_env: str) -> dict[str, str]:
    """The environment the configuration loader sees for a server scan.

    The ``CODEKAVACH_*`` variables of the server process pass through, except the server's own,
    so an operator configures providers, key variables such as ``CODEKAVACH_AGENTROUTER_API_KEY``
    and the vault the usual way; ``CODEKAVACH_HOME`` points into the data directory, and the vault
    uses the server's passphrase file unless the operator chose a key source.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key.startswith("CODEKAVACH_") and not key.startswith(SERVER_ONLY_VARIABLES)
    }
    env["CODEKAVACH_HOME"] = str(home)
    reference = env.get("CODEKAVACH_PRIVACY__VAULT__PASSPHRASE", "")
    unset = reference.startswith("env:") and not os.environ.get(reference[4:])
    if "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE" not in env or (
        env["CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE"] == "passphrase" and unset
    ):
        env["CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE"] = "passphrase"
        env["CODEKAVACH_PRIVACY__VAULT__PASSPHRASE"] = f"env:{passphrase_env}"
    return env


def remember_provider(paths: ScanPaths, settings: "Settings") -> None:
    """Keep the address, model and tier of the built-in ``ollama`` provider beside the scan.

    They come from variables (``OLLAMA_HOST`` and others) that may be changed or gone when the
    scan is opened again, and its report must say who received the payloads of that scan.
    """
    from codekavach.config.models.llm import OLLAMA  # noqa: PLC0415

    llm = settings.llm
    provider = llm.providers.get(OLLAMA)
    if not llm.enabled or llm.default_provider != OLLAMA or provider is None:
        return
    entry = provider.model_dump(mode="json", include={"kind", "allow_insecure_http"}) | {
        "base_url": provider.endpoint,
        "model": llm.model or provider.model,
        "trust_tier": provider.effective_trust_tier.value,
    }
    paths.provider_json.write_text(json.dumps({OLLAMA: entry}), encoding="utf-8")


def _with_remembered_provider(paths: ScanPaths, overrides: dict[str, Any]) -> dict[str, Any]:
    if not paths.provider_json.is_file():
        return overrides
    known = json.loads(paths.provider_json.read_text(encoding="utf-8"))
    llm = dict(overrides.get("llm") or {})
    return {**overrides, "llm": {**llm, "providers": {**(llm.get("providers") or {}), **known}}}


def scan_options(paths: ScanPaths) -> dict[str, Any]:
    """The request options stored beside the scan, or none.

    ``review_limit`` and ``discovery_limit`` come from a request, the others from the GitHub App:
    ``fetched`` (the source is in ``ScanPaths.fetched``), ``branch`` (what it is called) and
    ``repository_settings`` (what ``.github/codekavach.yml`` chose).
    """
    try:
        found = json.loads(paths.options_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def load_scan_settings(paths: ScanPaths, home: Path, passphrase_env: str) -> "Settings":
    """The settings a stored scan ran with (overrides re-applied).

    Reading a result asks no model. When the provider the scan used has been removed or may not be
    used any more, the settings are read with the model review off, so that the scan still opens.
    """
    from codekavach import config  # noqa: PLC0415

    overrides: dict[str, Any] = {}
    if paths.settings_json.is_file():
        overrides = json.loads(paths.settings_json.read_text(encoding="utf-8"))
    overrides = _with_remembered_provider(paths, overrides)
    env = scan_env(home, passphrase_env)
    additions = scan_options(paths).get("repository_settings")
    load_settings = partial(config.load_settings, project_additions=additions)
    try:
        return load_settings(target=paths.source, env=env, cli_overrides=overrides or None).settings
    except config.ConfigError as error:
        codes = sorted({str(issue.code) for issue in error.issues})
        _log.warning("scan_settings_without_provider", codes=codes)
    llm = {
        **(overrides.get("llm") or {}), "enabled": False, "default_provider": "auto", "model": None,
    }  # fmt: skip
    return load_settings(
        target=paths.source, env=env, cli_overrides={**overrides, "llm": llm}
    ).settings


def read_findings(paths: ScanPaths, core_scan_id: str) -> "list[Finding]":
    """The findings the pipeline stored for the scan."""
    from codekavach.core.models.finding import Finding  # noqa: PLC0415
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

    store = OnDiskArtefactStore.open_existing(StateLayout(paths.state_dir), core_scan_id)
    return list(store.get_list(keys.FINDINGS, Finding)) if store.has(keys.FINDINGS) else []


def read_discoveries(paths: ScanPaths, core_scan_id: str, *, planned: bool) -> dict[str, Any]:
    """The issues the model suggested that no rule reported, and how much was looked at.

    The issues beside a finding (its review named more than it was asked about) and those of the
    functions no rule flagged, as the reports list them. ``planned`` and ``reviewed`` count only
    the latter, and are null when discovery was off for the scan.
    """
    from codekavach.core.models.discovery import DiscoveryResults  # noqa: PLC0415
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.report.model.finding_view import (  # noqa: PLC0415
        DISCOVERY_NOTE,
        DiscoveryView,
        discoveries_dropped,
    )

    store = OnDiskArtefactStore.open_existing(StateLayout(paths.state_dir), core_scan_id)
    results = DiscoveryResults()
    if store.has(keys.DISCOVERY):
        results = store.get(keys.DISCOVERY, DiscoveryResults)
    findings = read_findings(paths, core_scan_id)
    views = [
        view for finding in findings for view in DiscoveryView.all_of(finding, str(finding.id))
    ]
    views += [DiscoveryView.of(item) for item in results.issues]
    return {
        "planned": results.planned if planned else None,
        "reviewed": results.reviewed if planned else None,
        "note": DISCOVERY_NOTE,
        "dropped": discoveries_dropped(findings, results),
        "items": [
            {**view.model_dump(mode="json", exclude={"near"}), "finding_id": view.near or None,
             "status": view.status, "source": view.source}
            for view in views
        ],
    }  # fmt: skip


def read_access_map(paths: ScanPaths, core_scan_id: str, *, enabled: bool) -> dict[str, Any]:
    """The access-control map of the scan in the words of the report, and whether there is one.

    ``analysed`` is false for a scan with ``engines.native.authz`` off (``enabled`` is false) and
    for one made before the analysis existed.
    """
    from codekavach.core.models.access import AccessMap  # noqa: PLC0415
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.report.model.access import ACCESS_NOTE, AccessView  # noqa: PLC0415

    store = OnDiskArtefactStore.open_existing(StateLayout(paths.state_dir), core_scan_id)
    analysed = enabled and store.has(keys.AUTHZ_MAP)
    view = AccessView.of(store.get(keys.AUTHZ_MAP, AccessMap) if analysed else AccessMap())
    return {
        "analysed": analysed,
        "note": ACCESS_NOTE,
        "omitted": view.omitted,
        "totals": [{"label": label, "count": count} for label, count in view.totals],
        "routes": [row.model_dump(mode="json") for row in view.rows],
    }


def every_stage_worked(paths: ScanPaths) -> bool:
    """Whether no stage of the scan failed; false when its record cannot be read."""
    try:
        record = json.loads(paths.scan_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(record, dict) and record.get("status") == "completed"


def policy_withheld(paths: ScanPaths, core_scan_id: str) -> int:
    """How many candidates the privacy policy withheld from the model (0 when unrecorded)."""
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.policy.records import PolicyDecisionRow  # noqa: PLC0415

    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(paths.state_dir), core_scan_id)
        if not store.has(keys.POLICY_DECISIONS):
            return 0
        rows = store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow)
    except Exception:  # noqa: BLE001 - a log line, never a reason to fail the scan
        return 0
    return sum(1 for row in rows if row.withheld)


def policy_withheld_code(paths: ScanPaths, core_scan_id: str) -> int:
    """How many withheld candidates are in code or configuration, the kind a payload is made for.

    Secrets and dependencies are never sent with a slice, so keeping them local does not lower the
    payload count; this number is what does.
    """
    from codekavach.core.models import Candidate  # noqa: PLC0415
    from codekavach.core.models.enums import CandidateKind  # noqa: PLC0415
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.policy.records import PolicyDecisionRow  # noqa: PLC0415

    code = {CandidateKind.VULNERABILITY, CandidateKind.HOTSPOT, CandidateKind.MISCONFIGURATION}
    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(paths.state_dir), core_scan_id)
        if not (store.has(keys.POLICY_DECISIONS) and store.has(keys.CANDIDATES)):
            return 0
        withheld = {
            str(row.candidate_id)
            for row in store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow)
            if row.withheld
        }
        candidates = store.get_list(keys.CANDIDATES, Candidate)
    except Exception:  # noqa: BLE001 - a log line, never a reason to fail the scan
        return 0
    return sum(1 for c in candidates if str(c.id) in withheld and c.kind in code)


RULE_WIDTH: Final = column_width(FindingRow, "rule_id")
CWE_WIDTH: Final = column_width(FindingRow, "cwe")


def finding_columns(finding: "Finding") -> dict[str, Any]:
    """The indexed columns of a finding row; ``data`` has every value in full.

    A rule name of another scanner, and the list of weaknesses, can be longer than the column.
    PostgreSQL would refuse the row, and with it the whole scan.
    """
    location = finding.locations[0] if finding.locations else None
    engines = finding.provenance.engines
    severity = str(finding.severity.value)
    return {
        "id": str(finding.id),
        "title": finding.title,
        "severity": severity,
        "severity_rank": SEVERITY_RANK.get(severity, 0),
        "confidence": str(finding.confidence.value),
        "cwe": _whole_items(f"CWE-{int(item)}" for item in finding.cwe),
        "path": str(location.path) if location else "",
        "line": int(location.start_line) if location else 0,
        "rule_id": engines[0].rule_id[:RULE_WIDTH] if engines else "",
        "engine": engines[0].engine if engines else "",
        "fingerprint": finding.fingerprint,
        "status": str(finding.status.value),
        "data": finding.model_dump(mode="json"),
    }


def _whole_items(items: Iterable[str]) -> str:
    """As many of ``items`` as fit the column, separated by commas; none is cut in two."""
    kept = ""
    for item in items:
        longer = f"{kept},{item}" if kept else item
        if len(longer) > CWE_WIDTH:
            break
        kept = longer
    return kept


LEVEL_WORDS: Final = {1: "Very low", 2: "Low", 3: "Medium", 4: "High", 5: "Very high"}


def _kb_entry(cwes: list[int]) -> Any:
    """The knowledge-base entry of the finding's main CWE (``None`` without the catalogue)."""
    try:
        from codekavach.risk.taxonomy.loader import load_knowledge_base  # noqa: PLC0415

        base = load_knowledge_base()
    except Exception:  # noqa: BLE001 - the catalogue is optional enrichment
        return None
    return base.primary(tuple(cwes)) if base is not None else None


def _cwe_numbers(data: dict[str, Any]) -> list[int]:
    numbers = []
    for item in data.get("cwe") or []:
        try:
            numbers.append(int(str(item).upper().removeprefix("CWE-")))
        except ValueError:
            continue
    return numbers


def _refs(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return [item for item in data.get(key) or [] if isinstance(item, dict)]


def _taxonomy(data: dict[str, Any], scheme_prefix: str) -> list[str]:
    return [
        str(item.get("id"))
        for key in ("taxonomy", "owasp", "compliance")
        for item in _refs(data, key)
        if str(item.get("scheme", "")).startswith(scheme_prefix)
    ]


def _owasp_text(data: dict[str, Any]) -> str | None:
    refs = _refs(data, "owasp")
    if not refs:
        return None
    first = refs[0]
    return f"{first.get('id')} {first.get('title') or ''}".strip()


def _verdict(data: dict[str, Any]) -> dict[str, Any] | None:
    reviews = (data.get("provenance") or {}).get("llm_reviews") or []
    if not reviews:
        return None
    review = reviews[-1]
    impact = data.get("impact") or {}
    return {
        "is_vulnerable": review.get("is_vulnerable"),
        "confidence": review.get("confidence"),
        "reasoning": review.get("reasoning", ""),
        "impact": review.get("impact") or impact.get("narrative", ""),
        "remediation": review.get("remediation") or data.get("remediation", ""),
        "model": review.get("model"),
        "provider": review.get("provider"),
        "level": review.get("level"),
        "ledger_seq": review.get("ledger_seq"),
        "task": review.get("task"),
        "from_cache": bool(review.get("from_cache")),
        "context_rounds": review.get("context_rounds") or 0,
        "injection_suspected": bool(review.get("injection_suspected")),
        "steered_dismissal": bool(review.get("steered_dismissal")),
        "needs": review.get("context_requests") or [],
        "check": review.get("check"),
    }


def _score(data: dict[str, Any], name: str) -> Any:
    risk = data.get("risk") if isinstance(data.get("risk"), dict) else {}
    return data.get(name, risk.get(name) if risk else None)


def _level_word(value: Any) -> str | None:
    level = value.get("level") if isinstance(value, dict) else value
    return LEVEL_WORDS.get(level) if isinstance(level, int) else None


def finding_summary(row: Any) -> dict[str, Any]:
    """The list-view JSON of a finding row (``FindingRow``)."""
    data: dict[str, Any] = row.data or {}
    cwes = [item for item in row.cwe.split(",") if item]
    location = (data.get("locations") or [{}])[0]
    return {
        "id": row.id,
        "scan_id": row.scan_id,
        "title": row.title,
        "severity": row.severity,
        "confidence": row.confidence,
        "cwe": cwes[0] if cwes else None,
        "cwes": cwes,
        "owasp": _owasp_text(data),
        "path": row.path,
        "line": row.line,
        "locations": [location] if location else [],
        "rule_id": row.rule_id,
        "engine": row.engine,
        "status": row.status,
        "assignee": row.assignee,
        "risk_expires_on": row.risk_expires_on.isoformat() if row.risk_expires_on else None,
        # Against the base of a diff scan, and what a suppression or the baseline says about it.
        "change": data.get("change"),
        "decision": (data.get("decision") or {}).get("state"),
        "gate_mode": (data.get("gate") or {}).get("mode"),
        "fingerprint": row.fingerprint,
        "cvss4_score": _score(data, "cvss4_score"),
        "cvss31_score": _score(data, "cvss31_score"),
        "likelihood": _level_word(data.get("likelihood")),
        "impact": _level_word(data.get("impact")),
        "llm_reviewed": bool((data.get("provenance") or {}).get("llm_reviews")),
        "created_at": data.get("created_at"),
        "updated_at": as_utc(row.updated_at),
    }


def _code(data: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    for evidence in _refs(data, "evidence"):
        lines = evidence.get("lines") or []
        if not lines:
            continue
        location = evidence.get("location") or {}
        highlights = [
            {"start": item.get("line"), "end": item.get("line")}
            for item in evidence.get("highlights") or []
            if isinstance(item, dict)
        ]
        if not highlights and location.get("start_line"):
            highlights = [{"start": location["start_line"],
                           "end": location.get("end_line") or location["start_line"]}]  # fmt: skip
        code = {
            "path": location.get("path"),
            "language": evidence.get("language"),
            "start_line": lines[0].get("number"),
            "lines": [
                {"number": line.get("number"), "text": line.get("text", "")} for line in lines
            ],
            "highlight": highlights,
            "masked": bool(evidence.get("masked")),
        }
        text = "\n".join(str(line.get("text", "")) for line in lines)
        return code, text
    return None, None


def _line_text(source_root: Path | None, path: str | None, number: int | None) -> str | None:
    if source_root is None or not path or not number:
        return None
    try:
        target = (source_root / path).resolve()
        if source_root.resolve() not in target.parents:
            return None
        lines = read_source_text(target).splitlines()
    except OSError:
        return None
    return lines[number - 1].strip() if 0 < number <= len(lines) else None


def _taint_steps(data: dict[str, Any], source_root: Path | None) -> list[dict[str, Any]]:
    path = data.get("taint_path") or {}
    steps = []
    for index, step in enumerate(path.get("steps") or [], start=1):
        if not isinstance(step, dict):
            continue
        location = step.get("location") or {}
        role = str(step.get("role") or "propagation")
        steps.append(
            {
                "index": index,
                "kind": {"sanitizer": "sanitiser"}.get(role, role),
                "label": step.get("note") or location.get("symbol") or role,
                "path": location.get("path"),
                "line": location.get("start_line"),
                "code": _line_text(source_root, location.get("path"), location.get("start_line")),
            }
        )
    return steps


def _impact(data: dict[str, Any], cwes: list[int]) -> dict[str, Any]:
    """The impact of a finding, with the weakness's impact statement in place of a rating line.

    Without a model verdict the rate stage writes a rating summary ("CVSS v4.0 9.3 (CVSS-B); ...")
    as the narrative; the scores are shown beside it already, so the page says what the weakness
    lets an attacker do instead, as the report does.
    """
    from codekavach.report.model.library import lookup  # noqa: PLC0415

    impact = dict(data.get("impact") or {})
    if str(impact.get("narrative") or "").startswith("CVSS v4.0"):
        impact["narrative"] = lookup(tuple(cwes)).impact
    return impact


OFFLINE_PROVIDERS: Final = frozenset({"mock"})


def _offline_review_only(data: dict[str, Any]) -> bool:
    """Whether every model review of the finding came from the offline mock provider."""
    reviews = (data.get("provenance") or {}).get("llm_reviews") or []
    return bool(reviews) and all(review.get("provider") in OFFLINE_PROVIDERS for review in reviews)


def _library_text(data: dict[str, Any], cwes: list[int], entry: Any) -> dict[str, Any]:
    """``data`` with the mock provider's placeholder impact and remediation replaced.

    The mock answers on the machine with fixed text ("Mock impact: ...", ``safe_call(...)  # mock
    example``); the page shows the weakness library's text instead, as the report does.
    """
    from codekavach.report.model.library import lookup  # noqa: PLC0415

    library = lookup(tuple(cwes))
    remediation = getattr(entry, "remediation", None) or (
        f"{library.short_term}\n\n{library.long_term}"
    )
    impact = {**(data.get("impact") or {}), "narrative": library.impact}
    return {**data, "impact": impact, "remediation": remediation}


def _shown_clauses(
    data: dict[str, Any], keys: tuple[str, ...], frameworks: Collection[str] | None
) -> list[dict[str, Any]]:
    """The clauses under ``keys`` that the reports of the scan would show, in the API's shape."""
    from codekavach.core.models.taxonomy import TaxonomyRef  # noqa: PLC0415
    from codekavach.report.model.compliance import shown_clauses  # noqa: PLC0415

    refs = [
        TaxonomyRef(
            scheme=str(item["scheme"]),
            id=str(item["id"]),
            title=item.get("title"),
            version=item.get("version"),
            basis=item.get("basis"),
        )
        for key in keys
        for item in _refs(data, key)
        if item.get("scheme") and item.get("id")
    ]
    return [
        {
            "framework": item.framework,
            "clause": item.clause,
            "title": item.title,
            "version": item.version,
            "derived": item.derived,
            "draft": item.draft,
        }
        for item in shown_clauses(refs, frameworks)
    ]


def shown_frameworks(data: dict[str, Any], frameworks: Collection[str] | None) -> list[str]:
    """The keys of the selected frameworks that a stored finding maps to, sorted.

    The list view asks this for every finding of a scan, so it reads the keys alone.
    """
    from codekavach.report.model.compliance import DEFAULT_FRAMEWORKS  # noqa: PLC0415

    selected = {str(key) for key in (DEFAULT_FRAMEWORKS if frameworks is None else frameworks)}
    mapped = {
        str(item["scheme"])
        for key in ("compliance", "taxonomy")
        for item in _refs(data, key)
        if item.get("scheme") and item.get("id")
    }
    return sorted(mapped & selected)


def _change_label(state: str | None) -> str | None:
    """What the change did, in the words of the reports."""
    from codekavach.core.models.enums import ChangeState  # noqa: PLC0415
    from codekavach.report.model.decisions import change_label  # noqa: PLC0415

    return change_label(ChangeState(state)) if state else None


def _suppression(raw: dict[str, Any]) -> dict[str, Any] | None:
    """The entry that names the finding: who, why, until when, where and whether it has effect.

    The copy in ``raw`` is masked like it.
    """
    from codekavach.core.models.change import FindingDecision  # noqa: PLC0415
    from codekavach.report.model.decisions import DecisionView  # noqa: PLC0415

    if not raw.get("decision"):
        return None
    view = DecisionView.of(FindingDecision.model_validate(raw["decision"]))
    raw["decision"] = {
        **raw["decision"],
        "justification": view.justification,
        "approved_by": view.approved_by,
    }
    said = {"why": view.why, "who": view.who, "until": view.until, "sentence": view.sentence}
    return {**view.model_dump(mode="json"), **said}


def _gate(raw: dict[str, Any]) -> dict[str, Any] | None:
    """What a gate rule or a team decision makes of the finding, masked like the reports.

    The copy in ``raw`` keeps no names of people: the words are in ``sentence``.
    """
    from codekavach.core.models.gate import FindingGate  # noqa: PLC0415
    from codekavach.report.model.decisions import gate_label  # noqa: PLC0415

    if not raw.get("gate"):
        return None
    gate = FindingGate.model_validate(raw["gate"])
    decided = gate.decision
    raw["gate"] = {**raw["gate"], "decision": decided.id if decided else None}
    return {
        "mode": gate.mode.value,
        "source": gate.source,
        "before": gate.before.value if gate.before else None,
        "sentence": gate_label(gate),
        "decision_id": decided.id if decided else None,
        "decision_effect": decided.effect if decided else None,
    }


def settled_and_change(rows: Iterable[Any], state_dir: Path, core_scan_id: str) -> dict[str, Any]:
    """What a scan was compared with, and its suppressed and known findings, for the API."""
    from codekavach.core.models.finding import Finding  # noqa: PLC0415
    from codekavach.report.model.build import stored_decisions  # noqa: PLC0415
    from codekavach.report.model.decisions import (  # noqa: PLC0415
        SETTLED_NOTE,
        ChangeView,
        SettledView,
    )

    change, decisions = stored_decisions(state_dir, core_scan_id)
    # The status a reviewer gave it since is in the column.
    findings = [Finding.model_validate({**row.data, "status": row.status}) for row in rows]
    compared = ChangeView.of(change, findings)
    settled = SettledView.of([(str(finding.id), finding) for finding in findings], decisions)
    return {
        "change": {**compared.model_dump(mode="json"), "summary": compared.sentence}
        if compared.asked
        else None,
        "note": SETTLED_NOTE,
        "summary": list(settled.sentences),
        "problems": list(settled.problems),
        "items": [
            {
                "finding_id": item.report_id,
                "severity": item.severity,
                "title": item.title,
                "location": item.location,
                "status": item.status,
                "label": item.decision.label,
                "in_effect": item.decision.in_effect,
                "source": item.decision.source_label,
                "rule": item.decision.rule,
                "why": item.decision.why,
                "who": item.decision.who,
                "until": item.decision.until,
                "place": item.decision.place,
                "reason": item.decision.reason,
            }
            for item in settled.rows
        ],
    }


def finding_detail(
    row: Any, source_root: Path | None = None, frameworks: Collection[str] | None = None
) -> dict[str, Any]:
    """The detail JSON of a finding row: everything the dashboard's finding page shows.

    ``frameworks`` is the ``reporting.compliance`` selection of the scan; None means its default.
    """
    raw: dict[str, Any] = dict(row.data or {})
    shown = _shown_clauses(raw, ("compliance",), frameworks)
    raw["compliance"] = [
        {
            "scheme": item["framework"],
            "id": item["clause"],
            "title": item["title"],
            "version": item["version"],
            "basis": "derived" if item["derived"] else "official",
        }
        for item in shown
    ]
    detail = finding_summary(row)
    detail["change_label"] = _change_label(raw.get("change"))
    detail["suppression"] = _suppression(raw)
    detail["gate"] = _gate(raw)
    cwes = _cwe_numbers(raw)
    entry = _kb_entry(cwes)
    offline = _offline_review_only(raw)
    data = _library_text(raw, cwes, entry) if offline else raw
    asvs = _taxonomy(data, "asvs") or list(getattr(entry, "asvs", ()) or ())
    capec = _taxonomy(data, "capec") or [
        f"CAPEC-{item}" for item in getattr(entry, "capec", ()) or ()
    ]
    references = [
        {"title": item.get("title") or item.get("url"), "url": item.get("url")}
        for item in _refs(data, "references")
    ]
    if entry is not None and not references:
        references = [{"title": f"CWE-{entry.id}: {entry.name}", "url": entry.url}]
    compliance = shown + _shown_clauses(data, ("taxonomy",), frameworks)
    code, snippet = _code(data)
    verdict = _verdict(data)
    if verdict is not None and offline:
        verdict["impact"] = data["impact"]["narrative"]
        verdict["remediation"] = data["remediation"]
    detail.update(
        {
            "description": data.get("description", ""),
            "kind": data.get("kind"),
            "language": data.get("language"),
            "cwe_name": getattr(entry, "name", None),
            "owasp_refs": _refs(data, "owasp"),
            "asvs": ", ".join(asvs) or None,
            "asvs_refs": asvs,
            "capec": ", ".join(capec) or None,
            "capec_refs": capec,
            "cvss4_vector": _score(data, "cvss4_vector"),
            "cvss31_vector": _score(data, "cvss31_vector"),
            "likelihood_detail": data.get("likelihood") or {},
            "impact_detail": _impact(data, cwes),
            "compliance": compliance,
            "locations": data.get("locations") or [],
            "evidence": {
                "snippet": snippet,
                "code": code,
                "taint_path": _taint_steps(data, source_root),
            },
            "llm": verdict,
            "llm_verdict": verdict,
            "remediation": data.get("remediation") or getattr(entry, "remediation", None) or "",
            "references": references,
            "provenance": data.get("provenance") or {},
            "risk": data.get("risk"),
            "raw": raw,
        }
    )
    return detail


def markup(text: str, side: str) -> list[dict[str, Any]]:
    """Spans of ``text`` that the privacy layer replaced: secrets, PII, identifiers, literals."""
    found = [
        (_KIND_OF.get(match.group(1), "literal"), match) for match in _REDACTION.finditer(text)
    ]
    found += [("identifier", match) for match in _RENAME.finditer(text)]
    found += [("literal", match) for match in _LITERAL.finditer(text)]
    spans: list[dict[str, Any]] = [
        {"kind": kind, "start": match.start(), "end": match.end(), "side": side}
        for kind, match in found
    ]
    spans.sort(key=lambda item: (item["start"], item["end"]))
    kept: list[dict[str, Any]] = []
    cursor = -1
    for span in spans:
        if span["start"] >= cursor:
            kept.append(span)
            cursor = span["end"]
    return kept


class ScanResults:
    """Reader of one stored scan's ledger, payloads and slices."""

    def __init__(self, paths: ScanPaths, core_scan_id: str, settings: "Settings") -> None:
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
        from codekavach.privacy.egress.ledger import open_reader  # noqa: PLC0415

        self.paths = paths
        self.scan_id = core_scan_id
        self.settings = settings
        self.layout = StateLayout(paths.state_dir)
        self.reader = open_reader(self.layout, settings=settings)
        self._sizes: dict[str, tuple[int, int] | None] = {}

    def payload_size(self, payload_hash: str) -> tuple[int, int] | None:
        """``(bytes, lines)`` of a stored payload; ``None`` when it is not stored or pruned.

        Only the size is kept: the text is decrypted, measured and dropped, never returned.
        """
        if payload_hash not in self._sizes:
            try:
                text = self.reader.payload_text(payload_hash)
            except Exception as error:  # noqa: BLE001 - an unreadable body has no size
                _log.info("server_payload_unreadable", error_type=type(error).__name__)
                text = None
            if text is None:
                self._sizes[payload_hash] = None
            else:
                body = text.expose()
                self._sizes[payload_hash] = (len(body.encode("utf-8")), _line_count(body))
        return self._sizes[payload_hash]

    @property
    def scan_ids(self) -> list[str]:
        """The scan's pipeline id, then those of its on-demand reviews (same state directory)."""
        return [self.scan_id, *(i for i in self.paths.review_scan_ids() if i != self.scan_id)]

    def records(self) -> list[Any]:
        """The ledger records of the scan and of its on-demand reviews, in order."""
        out: list[Any] = []
        for scan_id in self.scan_ids:
            try:
                out.extend(self.reader.records(scan_id))
            except Exception as error:  # noqa: BLE001 - a scan that sent nothing has no ledger
                _log.info("server_ledger_unreadable", error_type=type(error).__name__)
        return sorted(out, key=lambda record: record.seq)

    def review_egress(self) -> dict[str, int | None]:
        """What the on-demand reviews of this scan's findings sent after the scan finished.

        The scan's privacy summary and attestation are fixed when it completes; a later "Review
        with model" adds its payloads to the scan's ledger only. These figures let the Privacy
        Centre say so instead of showing fewer payloads than the ledger.
        """
        out = {"payloads": 0, "tokens_sent": 0, "blocked": 0}
        sent: list[tuple[int, int] | None] = []
        for scan_id in self.scan_ids[1:]:
            try:
                records = self.reader.records(scan_id)
            except Exception as error:  # noqa: BLE001 - a review that sent nothing has no ledger
                _log.info("server_ledger_unreadable", error_type=type(error).__name__)
                continue
            for record in records:
                outcome = str(record.outcome.value)
                if outcome == "blocked":
                    out["blocked"] += 1
                if outcome != "sent":
                    continue
                out["payloads"] += 1
                out["tokens_sent"] += int(record.token_counts.prompt)
                sent.append(self.payload_size(record.payload_hash))
        # Unknown, not zero, when a body cannot be read (pruned, or its key is not at hand).
        sizes = [size[0] for size in sent if size is not None]
        return {**out, "bytes_sent": sum(sizes) if len(sizes) == len(sent) else None}

    def entries(self) -> list[Any]:
        """The payload entries (payload, candidate, slice, outcome) of the scan and its reviews."""
        from codekavach.cli.privacy import collect  # noqa: PLC0415
        from codekavach.privacy.inspect_source import open_payload_source  # noqa: PLC0415

        out: list[Any] = []
        for scan_id in self.scan_ids:
            try:
                source = open_payload_source(self.layout, scan_id, settings=self.settings)
                out.extend(collect(source, scan_id, [], None))
            except Exception as error:  # noqa: BLE001 - no payloads were prepared
                _log.info("server_payloads_unreadable", error_type=type(error).__name__)
        return out

    def chain(self, recorded_head: str | None = None) -> "ChainCheck":
        """The chain walk, compared with what the scan and its reviews say they sent.

        ``recorded_head`` is the last entry of the scan as the server's database holds it.
        """
        from codekavach.privacy.chain import check_chain  # noqa: PLC0415

        return check_chain(
            self.layout, self.scan_ids, reader=self.reader, recorded_head=recorded_head
        )

    def verify(self, terms_file: Path | None, expect_head: str | None = None) -> list[Any]:
        """The ledger verification steps (chain, payloads, listed terms)."""
        from codekavach.cli.ledger import VERIFY_STEPS, VerifyContext, run_verify  # noqa: PLC0415

        context = VerifyContext(
            reader=self.reader,
            layout=self.layout,
            options={
                "terms_files": [terms_file] if terms_file and terms_file.is_file() else [],
                "ignore_case": True,
                "include_blocked": True,
                "expect_head": expect_head,
            },
        )
        return run_verify(context, VERIFY_STEPS)

    def privacy_summary(
        self, *, level: str, provider: str | None, model: str | None, terms_file: Path | None
    ) -> PrivacySummary:
        """Every figure of the privacy page, computed from the ledger and the payloads."""
        summary = PrivacySummary(level=level, provider=provider, model=model)
        records = self.records()
        outcomes = Counter(str(record.outcome.value) for record in records)
        summary.blocked = outcomes.get("blocked", 0)
        summary.sent = outcomes.get("sent", 0)
        summary.recorded = outcomes.get("not_sent_dry_run", 0)
        summary.tokens_sent = sum(
            int(record.token_counts.prompt)
            for record in records
            if str(record.outcome.value) == "sent"
        )
        for record in records:
            outcome = str(record.outcome.value)
            if outcome not in {"sent", "not_sent_dry_run"}:
                continue
            size = self.payload_size(record.payload_hash) or (0, 0)
            if outcome == "sent":
                summary.bytes_sent += size[0]
                summary.lines_sent += size[1]
            else:
                summary.bytes_recorded += size[0]
                summary.lines_recorded += size[1]
        if records:
            summary.ledger_head = records[-1].entry_hash
            if summary.model is None:
                summary.model = records[-1].model
        entries = self.entries()
        summary.payloads = len(entries)
        placeholders: Counter[str] = Counter()
        for entry in entries:
            for ref in entry.payload.placeholders:
                placeholders[str(ref.kind.value)] += 1
            summary.pseudonyms += int(entry.payload.pseudonym_count)
        if summary.pseudonyms:
            placeholders["identifier"] += summary.pseudonyms
        summary.placeholders_by_type = dict(sorted(placeholders.items()))
        chain = self.chain()
        summary.chain_ok, summary.chain_status = chain.ok, chain.status
        summary.chain_reason, summary.chain_entries = chain.detail, chain.entries
        summary.chain_guarantee, summary.chain_seal = chain.guarantee, chain.seal
        results = self.verify(terms_file)
        terms = next((result for result in results if result.name == "terms"), None)
        hits = terms.data.get("hits", []) if terms is not None else []
        checked = int(terms.data.get("checked", 0)) if terms is not None else 0
        summary.zero_leak = {
            "checked": checked,
            "occurrences": len(hits),
            "passed": bool(terms is not None and checked > 0 and not hits),
        }
        summary.attestation_text = attestation(summary)
        return summary

    def ledger_rows(self, finding_of: dict[str, str]) -> list[dict[str, Any]]:
        """The ledger entries as JSON, with the finding each candidate became."""
        rows = []
        for record in self.records():
            candidate = str(record.candidate_id) if record.candidate_id else None
            size = self.payload_size(record.payload_hash)
            rows.append(
                {
                    "seq": record.seq,
                    "timestamp": record.timestamp,
                    "provider": record.provider,
                    "model": record.model,
                    "task": record.task,
                    "level": str(record.level.value),
                    "payload_hash": record.payload_hash,
                    "entry_hash": record.entry_hash,
                    "prev_hash": record.prev_hash,
                    "tokens": int(record.token_counts.prompt)
                    + int(record.token_counts.completion or 0),
                    "tokens_prompt": int(record.token_counts.prompt),
                    "tokens_completion": record.token_counts.completion,
                    "outcome": str(record.outcome.value),
                    "bytes": size[0] if size else None,
                    "lines_sent": size[1] if size else None,
                    "policy_rule_key": record.policy_rule_key,
                    "retention_basis": record.retention_basis,
                    "block_code": record.block_code,
                    "ref_seq": record.ref_seq,
                    "candidate_id": candidate,
                    "finding_id": finding_of.get(candidate or ""),
                }
            )
        return rows

    def fingerprint_of(self, seq: int) -> str | None:
        """The fingerprint of the candidate behind ledger entry ``seq`` (stable across scans)."""
        record = next((item for item in self.records() if item.seq == seq), None)
        if record is None or not record.candidate_id:
            return None
        for entry in self.entries():
            if str(entry.payload.candidate_id) == str(record.candidate_id):
                return str(entry.candidate.fingerprint) if entry.candidate is not None else None
        return None

    def seq_of_fingerprint(self, fingerprint: str) -> int | None:
        """The first sent or dry-run ledger entry of the candidate with ``fingerprint``."""
        candidates = {
            str(entry.payload.candidate_id)
            for entry in self.entries()
            if entry.candidate is not None and str(entry.candidate.fingerprint) == fingerprint
        }
        for record in self.records():
            outcome = str(record.outcome.value)
            if outcome in {"sent", "not_sent_dry_run"} and str(record.candidate_id) in candidates:
                return int(record.seq)
        return None

    def ledger_entry_detail(self, seq: int, finding_of: dict[str, str]) -> dict[str, Any] | None:
        """One entry with its payload text, the original slice and the change markup."""
        rows = {row["seq"]: row for row in self.ledger_rows(finding_of)}
        row = rows.get(seq)
        if row is None:
            return None
        text = self.reader.payload_text(row["payload_hash"])
        payload_text = text.expose() if text is not None else ""
        original_text = ""
        original_start = None
        path: str | None = None
        slice_lines: list[int] = []
        source_line = sink_line = None
        other_segments = 0
        candidate = row["candidate_id"]
        if candidate:
            for entry in self.entries():
                if str(entry.payload.candidate_id) == candidate and entry.slice is not None:
                    segments = entry.slice.segments
                    primary = next(
                        (s for s in segments if str(getattr(s.role, "value", s.role)) == "primary"),
                        segments[0],
                    )
                    path = str(primary.path)
                    # The original pane shows one file: the primary segment's. Line numbers are
                    # the file's own, so only that file's segments count towards the slice.
                    own = [segment for segment in segments if str(segment.path) == path]
                    other_segments = len(segments) - len(own)
                    for segment in own:
                        lines = range(segment.region.start_line, segment.region.end_line + 1)
                        slice_lines.extend(lines)
                        role = str(getattr(segment.role, "value", segment.role))
                        if role == "taint_step" and source_line is None:
                            source_line = segment.region.start_line
                        if role == "primary" and sink_line is None:
                            sink_line = segment.region.start_line
                    span = self._file_span(path, min(slice_lines), max(slice_lines))
                    if span is not None:
                        original_start, original_text = span
                    else:
                        original_text = "\n...\n".join(segment.text.expose() for segment in own)
                        original_start = own[0].region.start_line
                    # The candidate's own location is the sink; a primary segment that covers a
                    # whole function or file starts above it.
                    located = entry.candidate.locations if entry.candidate is not None else ()
                    if located and str(located[0].path) == path:
                        line = int(located[0].start_line)
                        if line in slice_lines:
                            sink_line = line
                    break
        marks = markup(payload_text, "payload")
        kinds = Counter(str(item["kind"]) for item in marks)
        return {
            "entry": row,
            "payload_text": payload_text,
            "original_text": original_text,
            "original_start_line": original_start,
            "path": path,
            "start_line": original_start,
            "slice_lines": sorted(set(slice_lines)),
            "source_line": source_line,
            "sink_line": sink_line,
            "other_file_segments": other_segments,
            "bytes": row.get("bytes"),
            "lines_sent": _line_count(payload_text),
            "lines_original": _line_count(original_text),
            "lines_total": self._file_lines(path),
            "replacements": dict(sorted(kinds.items())),
            "markup": marks,
        }

    def _file_span(self, path: str, first: int, last: int) -> tuple[int, str] | None:
        """Lines ``first - 2`` to ``last + 2`` of the scanned copy of ``path``, with the start line.

        Contiguous, so the original pane can number every line truthfully and tint the slice; the
        lines between slice segments are shown untinted (they were not sent).
        """
        root = self.paths.source.resolve()
        try:
            target = (root / path).resolve()
            if root not in target.parents:
                return None
            lines = read_source_text(target).splitlines()
        except OSError:
            return None
        if not lines or first < 1 or last > len(lines):
            return None
        start = max(1, first - 2)
        end = min(len(lines), last + 2)
        return start, "\n".join(lines[start - 1 : end])

    def _file_lines(self, path: str | None) -> int | None:
        """Line count of a scanned file (the count only; the file is not returned)."""
        if not path:
            return None
        root = self.paths.source.resolve()
        try:
            target = (root / path).resolve()
            if root not in target.parents:
                return None
            return _line_count(read_source_text(target))
        except OSError:
            return None


def _line_count(text: str) -> int:
    return len(text.splitlines()) if text else 0


def attestation(summary: PrivacySummary) -> str:
    """A factual paragraph about what this scan disclosed, built from the measured figures."""
    provider = summary.provider or "none"
    model = summary.model or "provider default"
    if summary.chain_ok:
        chain = (
            f"The egress ledger hash chain verified intact over {summary.chain_entries} entries"
            + (f" (head {summary.ledger_head[:16]})" if summary.ledger_head else "")
            + (f", {summary.chain_guarantee}" if summary.chain_guarantee else "")
        )
    elif summary.chain_ok is None:
        chain = "The egress ledger holds no entry, so there was no hash chain to verify"
    else:
        chain = (
            "The egress ledger hash chain did not verify "
            f"({summary.chain_reason or 'it could not be read'})"
        )
    from codekavach.privacy.attest import count_words  # noqa: PLC0415

    zero = summary.zero_leak
    if zero.get("checked"):
        leak = (
            f"The zero-leak check searched every payload for {zero['checked']} listed project "
            f"terms and found {count_words(int(zero['occurrences']), 'occurrence')}."
        )
    else:
        leak = "No list of project terms was available, so the zero-leak check did not run."
    placeholders = ", ".join(
        f"{count} {kind}" for kind, count in summary.placeholders_by_type.items()
    )
    return (
        f"At privacy level {summary.level}, {summary.payloads} sanitised payload(s) were prepared "
        f"for provider {provider} (model {model}); {summary.sent} were sent, "
        f"{summary.recorded} were recorded without sending and {summary.blocked} were blocked by "
        f"the egress guard. Replacements made before egress: {placeholders or 'none'}. "
        f"{chain}. {leak} Only sanitised payloads are eligible to leave the machine; original "
        "code, secrets and the pseudonym vault stay local."
    )


def with_chain_status(privacy: dict[str, Any]) -> dict[str, Any]:
    """``privacy`` with ``chain_status``, also for a scan stored before the status was recorded.

    Those scans kept only ``chain_ok``, which was true, with a full score, when the ledger held no
    entry at all; that case reads as not checked and has no score.
    """
    if not privacy or privacy.get("chain_status"):
        return privacy
    from codekavach.privacy.chain import status_of  # noqa: PLC0415

    chain_ok = privacy.get("chain_ok")
    if chain_ok and not privacy.get("chain_entries"):
        return {**privacy, "chain_ok": None, "chain_status": "not_checked", "privacy_score": None}
    return {**privacy, "chain_status": status_of(chain_ok)}


def with_attestation(
    summary: PrivacySummary,
    paths: ScanPaths,
    core_scan_id: str,
    settings: "Settings",
    terms_file: Path | None,
) -> dict[str, Any]:
    """The privacy JSON: the server's figures overlaid with the E28 attestation and score.

    ``build_attestation`` (``codekavach.privacy.attestation``) adds the privacy score and its
    components, the policy and disclosure figures. The listed terms of the project are given to it
    for the zero-leak search only (the scan itself ran without them). Without that module the
    server's own figures are returned unchanged.
    """
    data = summary.to_json()
    try:
        from codekavach.core.models.enums import PrivacyLevel  # noqa: PLC0415
        from codekavach.privacy.attestation import build_attestation  # noqa: PLC0415

        checked = settings
        if terms_file is not None:
            privacy = settings.privacy.model_copy(update={"domain_terms_file": terms_file})
            checked = settings.model_copy(update={"privacy": privacy})
        attestation = build_attestation(
            paths.state_dir, core_scan_id, checked, level=PrivacyLevel(summary.level)
        )
        extra = attestation.to_api()
    except Exception as error:  # noqa: BLE001 - the attestation is an optional enrichment
        _log.info("server_attestation_unavailable", error_type=type(error).__name__)
        return data
    mine_checked = bool(data.get("zero_leak", {}).get("checked"))
    for key, value in extra.items():
        if (value is None and key not in {"chain_ok", "chain_reason", "privacy_score"}) or (
            key == "zero_leak" and mine_checked and not value.get("checked")
        ):
            continue
        if key in {"provider", "model"} and data.get(key):
            continue
        data[key] = value
    data["attestation_digest"] = attestation.digest()
    return data
