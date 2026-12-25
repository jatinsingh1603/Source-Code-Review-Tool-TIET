"""Derived figures the dashboard shows beside the stored results: baseline, SLA, engines, runs.

Owning epic: E32.

Everything here is computed from data the server already holds: the finding rows and their
triage history, the stored scan record (``scan.json``) and the scan's artefacts. Nothing is
estimated or invented; when the source of a figure is absent the figure is ``None``.

* ``baseline_states`` compares the fingerprints of a scan with those of a baseline scan through
  ``codekavach.analysis.aggregate.delta.compute_delta`` (new, unchanged, fixed).
* ``also_reported_by`` reads the ``aggregate.also_reported_by`` property the correlation step
  put on each kept candidate, so a finding lists every engine that reported it.
* ``sla`` adds a due date from the severity policy in the server settings (``sla_days``).
* ``llm_runs`` lists the model runs of a finding (one per review, with its ledger entry).
"""

import contextlib
import json
import re
from collections.abc import Iterable, Sequence
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from sqlalchemy import Select, or_, select
from sqlalchemy.orm import Session

from codekavach.core.log import get_logger
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import FindingEvent, FindingRow, ScanRow, utcnow
from codekavach.server.db.tenancy import where_visible
from codekavach.server.errors import ApiError
from codekavach.server.results import ScanPaths

_log = get_logger("codekavach.server.insights")

DEFAULT_SLA_DAYS: Final[dict[str, int | None]] = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
    "info": None,
}
# "suppressed" is set by the suppressions file, a marker or the baseline, never by a reviewer.
CLOSED_STATUSES: Final = frozenset({"fixed", "false_positive", "accepted_risk", "suppressed"})
ALSO_REPORTED_FILE: Final = "also_reported_by.json"
_SCENARIO: Final = re.compile(r"Attack scenario:\s*(.+?)(?:\n\n|$)", re.DOTALL)
_EXAMPLE: Final = re.compile(r"Secure example:\s*```([a-z0-9]*)\n(.*?)\n```", re.DOTALL)


# --- baseline -------------------------------------------------------------------------------


def whole_project(stmt: Select[Any]) -> Select[Any]:
    """``stmt`` without the diff scans.

    A diff scan is about a change that may never be merged, and leaves what existed before without
    a review, so it is never what a project looks like now, nor what a later scan is compared with.
    """
    return stmt.where(ScanRow.base_scan_id.is_(None), ScanRow.base_ref.is_(None))


def previous_scan(session: Session, row: ScanRow) -> ScanRow | None:
    """The completed scan of the same project to compare ``row`` with, finished before it started.

    The latest one of the same branch. The first scan of a branch, and a scan whose branch is not
    known, is compared with the latest one of any branch: for a pull request that is what it
    started from. A diff scan is never the one compared with.
    """
    query = whole_project(
        select(ScanRow)
        .where(
            ScanRow.project_id == row.project_id,
            ScanRow.status == "completed",
            ScanRow.id != row.id,
        )
        .order_by(ScanRow.finished_at.desc())
    )
    cutoff = as_utc(row.started_at or row.created_at)
    latest: ScanRow | None = None
    candidate: ScanRow
    for candidate in session.scalars(query):
        finished = as_utc(candidate.finished_at)
        if cutoff is not None and finished is not None and finished > cutoff:
            continue
        if row.git_branch is None or candidate.git_branch == row.git_branch:
            return candidate
        latest = latest or candidate
    return latest


def fingerprints(session: Session, scan_id: str) -> dict[str, str]:
    """Fingerprint to finding id for one scan."""
    rows = session.execute(
        select(FindingRow.fingerprint, FindingRow.id).where(FindingRow.scan_id == scan_id)
    )
    return {str(fp): str(fid) for fp, fid in rows if fp}


def _against_base(session: Session, scan: ScanRow) -> dict[str, str]:
    """``new`` or ``unchanged`` by what the pipeline found in the base of a diff scan.

    Empty for a scan from before the pipeline compared the two.
    """
    rows = session.execute(
        select(FindingRow.id, FindingRow.data).where(FindingRow.scan_id == scan.id)
    )
    return {
        finding_id: "unchanged" if data["change"] == "existing" else "new"
        for finding_id, data in rows
        if data and data.get("change")
    }


def baseline_states(
    session: Session, scan: ScanRow, baseline_id: str | None
) -> tuple[str | None, dict[str, str], list[str]]:
    """``(baseline scan id, finding id -> new|unchanged, fixed finding ids of the baseline)``.

    ``baseline_id`` names the scan to compare with; ``None`` picks the previous completed scan
    of the project. Without a baseline every state is absent. A diff scan was compared with its own
    base: unless ``baseline_id`` names another, "unchanged" is what the base has too, "new" is the
    rest, and nothing is called fixed.

    Raises:
        ApiError: 404 when ``baseline_id`` is not a scan of the same project, whoever owns it.
    """
    from codekavach.analysis.aggregate.delta import compute_delta  # noqa: PLC0415

    base = session.get(ScanRow, baseline_id) if baseline_id else previous_scan(session, scan)
    if baseline_id and (base is None or base.project_id != scan.project_id):
        raise ApiError(404, "baseline_not_found", "the baseline is not a scan of this project")
    if base is not None and base.is_diff:
        raise ApiError(400, "baseline_partial", "a diff scan covers only some of the files, so "
                       "nothing can be compared with it", hint="choose a full scan")  # fmt: skip
    if scan.is_diff and baseline_id is None and (compared := _against_base(session, scan)):
        return base.id if base is not None else None, compared, []
    if base is None or base.id == scan.id:
        return None, {}, []
    before = fingerprints(session, base.id)
    after = fingerprints(session, scan.id)
    delta = compute_delta(before, after)
    states = {after[fp]: "new" for fp in delta.new}
    states.update({after[fp]: "unchanged" for fp in delta.unchanged})
    return base.id, states, [] if scan.is_diff else [before[fp] for fp in delta.fixed]


# A reviewer's decision that still holds when the same finding is reported again. ``fixed`` is
# not carried: a finding that comes back after a fix is a regression and opens again.
CARRIED_STATUSES: Final = frozenset({"confirmed", "false_positive", "accepted_risk"})


_MAY_END: Final = frozenset({"accepted_risk", "false_positive"})
_REASON_MARK: Final = " Reason: "


def _decision_reason(session: Session, row: FindingRow) -> str | None:
    """Why ``row`` has its status, as its reviewer wrote it; found through carried decisions too."""
    event = session.scalars(
        select(FindingEvent)
        .where(
            FindingEvent.finding_id == row.id,
            FindingEvent.to_status == row.status,
            FindingEvent.action.in_(("status", "carried")),
        )
        .order_by(FindingEvent.id.desc())
    ).first()
    if event is None:
        return None
    text = event.comment or ""
    return (text.partition(_REASON_MARK)[2] if event.action == "carried" else text).strip() or None


def _diffs_between(session: Session, base: ScanRow | None, scan: ScanRow) -> list[str]:
    """The diff scans of the branch that finished after ``base`` and before ``scan`` began.

    When ``base`` is of another branch (a pull request is compared with where it started), or there
    is none, all earlier ones of the branch: what was decided on them, ``base`` never saw.
    """
    same = base is not None and scan.git_branch in (None, base.git_branch)
    if not same and scan.git_branch is None:
        return []
    query = select(ScanRow).where(
        ScanRow.project_id == scan.project_id,
        ScanRow.status == "completed",
        ScanRow.id != scan.id,
        or_(ScanRow.base_scan_id.is_not(None), ScanRow.base_ref.is_not(None)),
    )
    if base is not None and same:
        query = query.where(ScanRow.finished_at > base.finished_at)
    if scan.git_branch is not None:
        query = query.where(ScanRow.git_branch == scan.git_branch)
    begun = as_utc(scan.started_at or scan.created_at)
    return [
        row.id
        for row in session.scalars(query)
        if begun is None or (as_utc(row.finished_at) or begun) <= begun
    ]


def carry_triage(session: Session, scan: ScanRow) -> int:
    """Copy status and assignee from the previous scan to unchanged findings of ``scan``.

    The diff scans since the previous scan count too: of the rows with one fingerprint, the one
    changed last holds the reviewer's latest word. A finding with the same fingerprint as one the
    reviewer already triaged keeps that decision,
    with a history entry naming the scan it came from and the reviewer's reason. A dismissal keeps
    the day it ends, and one that has ended is not carried. Returns the number of findings
    carried.
    """
    base = previous_scan(session, scan)
    base_id = base.id if base is not None else ""
    since = [base_id, *_diffs_between(session, base, scan)]
    latest = {
        str(item.fingerprint): item
        for item in session.scalars(
            select(FindingRow)
            .where(FindingRow.scan_id.in_(since))
            .order_by(FindingRow.updated_at, FindingRow.scan_id == base_id)
        )
        if item.fingerprint
    }
    before = {
        fingerprint: item
        for fingerprint, item in latest.items()
        if item.status in CARRIED_STATUSES or item.assignee
    }
    if not before:
        return 0
    carried = 0
    for row in session.scalars(select(FindingRow).where(FindingRow.scan_id == scan.id)):
        old = before.get(str(row.fingerprint))
        if old is None or row.status != "open":
            continue
        ended = old.risk_expires_on is not None and old.risk_expires_on < utcnow().date()
        status = old.status if old.status in CARRIED_STATUSES and not ended else row.status
        if status == row.status and not old.assignee:
            continue
        reason = _decision_reason(session, old) if status != row.status else None
        label = "SCN-" + old.scan_id.removeprefix("scn_")[:6].upper()
        row.status = status
        row.risk_expires_on = old.risk_expires_on if status in _MAY_END else None
        row.assignee = old.assignee
        session.add(
            FindingEvent(
                finding_id=row.id,
                actor="CodeKavach",
                action="carried",
                from_status="open",
                to_status=status,
                assignee=old.assignee,
                comment=f"Kept the reviewer's decision from {label}: the finding is unchanged."
                + (f"{_REASON_MARK}{reason}" if reason else ""),
            )
        )
        carried += 1
    return carried


# --- merged engines -------------------------------------------------------------------------


def also_reported_by(scan: ScanRow) -> dict[str, list[str]]:
    """Candidate id to the ``engine:rule`` pairs folded into it by correlation (cached)."""
    if not scan.workspace or not scan.core_scan_id:
        return {}
    paths = ScanPaths(Path(scan.workspace))
    cache = paths.workspace / ALSO_REPORTED_FILE
    if cache.is_file():
        try:
            loaded = json.loads(cache.read_text(encoding="utf-8"))
            return {str(k): [str(v) for v in values] for k, values in loaded.items()}
        except (OSError, ValueError, AttributeError):
            pass
    found: dict[str, list[str]] = {}
    try:
        from codekavach.core.models import Candidate  # noqa: PLC0415
        from codekavach.core.pipeline import keys  # noqa: PLC0415
        from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

        store = OnDiskArtefactStore.open_existing(StateLayout(paths.state_dir), scan.core_scan_id)
        if store.has(keys.CANDIDATES):
            for candidate in store.get_list(keys.CANDIDATES, Candidate):
                for key, value in candidate.properties:
                    if key == "aggregate.also_reported_by" and value:
                        found[str(candidate.id)] = [item for item in str(value).split(",") if item]
    except Exception as error:  # noqa: BLE001 - the list is enrichment, not a failure
        _log.info("server_candidates_unreadable", error_type=type(error).__name__)
        return {}
    with contextlib.suppress(OSError):
        cache.write_text(json.dumps(found), encoding="utf-8")
    return found


def merged_engines(row: FindingRow, folded: dict[str, list[str]]) -> list[dict[str, Any]]:
    """Every engine that reported the finding: its own engines first, then the folded ones."""
    data = row.data or {}
    seen: dict[str, dict[str, Any]] = {}
    for ref in (data.get("provenance") or {}).get("engines") or []:
        engine = str(ref.get("engine") or "")
        if engine and engine not in seen:
            seen[engine] = {"engine": engine, "rule_id": ref.get("rule_id"), "merged": False}
    for candidate in (data.get("provenance") or {}).get("candidate_ids") or []:
        for pair in folded.get(str(candidate), []):
            engine, _, rule = pair.partition(":")
            if engine and engine not in seen:
                seen[engine] = {"engine": engine, "rule_id": rule or None, "merged": True}
    return list(seen.values())


# --- SLA ------------------------------------------------------------------------------------


def sla_policy(settings: dict[str, Any]) -> dict[str, int | None]:
    """The severity to days policy: the server setting over the defaults."""
    stored = settings.get("sla_days") or {}
    policy = dict(DEFAULT_SLA_DAYS)
    if isinstance(stored, dict):
        for key, value in stored.items():
            if key in policy and (value is None or (isinstance(value, int) and value > 0)):
                policy[key] = value
    return policy


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, str) and value:
        try:
            return as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
        except ValueError:
            return None
    return None


def sla(
    row: FindingRow, policy: dict[str, int | None], now: datetime | None = None
) -> dict[str, Any]:
    """``{sla_days, due_at, sla_state}`` of a finding; ``sla_state`` is ``None`` once closed."""
    days = policy.get(row.severity)
    first_seen = _parse_time((row.data or {}).get("created_at"))
    if days is None or first_seen is None:
        return {"sla_days": days, "due_at": None, "sla_state": None}
    due = first_seen + timedelta(days=days)
    state: str | None = None
    if row.status not in CLOSED_STATUSES:
        current = now or utcnow()
        if current > due:
            state = "overdue"
        elif due - current <= timedelta(days=max(1, days // 5)):
            state = "due_soon"
        else:
            state = "on_track"
    return {"sla_days": days, "due_at": due, "sla_state": state}


# --- LLM runs -------------------------------------------------------------------------------


_VERDICT_WORDS: Final[dict[bool | None, str]] = {True: "vulnerable", False: "not_vulnerable"}


def verdict_word(data: dict[str, Any]) -> str:
    """``vulnerable``, ``not_vulnerable``, ``uncertain`` or ``unreviewed`` (last review)."""
    reviews = (data.get("provenance") or {}).get("llm_reviews") or []
    if not reviews:
        return "unreviewed"
    return _VERDICT_WORDS.get(reviews[-1].get("is_vulnerable"), "uncertain")


def review_level(data: dict[str, Any]) -> str | None:
    """The privacy level the last review's payload was prepared at."""
    reviews = (data.get("provenance") or {}).get("llm_reviews") or []
    return str(reviews[-1].get("level")) if reviews and reviews[-1].get("level") else None


def llm_runs(data: dict[str, Any], ledger: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per model run: every answer the finding records, plus ledger calls not in them."""
    reviews = (data.get("provenance") or {}).get("llm_reviews") or []
    runs: list[dict[str, Any]] = []
    seen: set[int] = set()
    for review in reviews:
        # a finding stored before votes were kept has the one answer the review itself records
        for vote in (review.get("consensus") or {}).get("votes") or [review]:
            seq = vote.get("ledger_seq")
            if isinstance(seq, int):
                seen.add(seq)
            value = vote.get("is_vulnerable")
            runs.append(
                {
                    "source": "review",
                    "role": vote.get("role") or "sample",
                    "task": review.get("task"),
                    "provider": vote.get("provider") or review.get("provider"),
                    "model": vote.get("model") or review.get("model"),
                    "level": review.get("level"),
                    "verdict": _VERDICT_WORDS.get(value, "uncertain"),
                    "is_vulnerable": value,
                    "confidence": vote.get("confidence"),
                    "ledger_seq": seq,
                    "from_cache": bool(vote.get("from_cache")),
                }
            )
    for entry in ledger:
        if entry.get("seq") in seen:
            continue
        runs.append(
            {
                "source": "ledger",
                "task": entry.get("task"),
                "provider": entry.get("provider"),
                "model": entry.get("model"),
                "level": entry.get("level"),
                "verdict": None,
                "is_vulnerable": None,
                "confidence": None,
                "ledger_seq": entry.get("seq"),
                "outcome": entry.get("outcome"),
            }
        )
    return runs


def _judges(review: dict[str, Any], models: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each of several models that judged the finding: its decision, and its own words."""
    said = {each.get("provider"): each for each in review.get("others") or []}
    said[review.get("provider")] = review
    return [
        {
            "provider": each.get("provider"),
            "model": each.get("model"),
            "is_vulnerable": each.get("is_vulnerable"),
            "confidence": each.get("confidence"),
            "samples": each.get("samples"),
            "second_look": each.get("second_look"),
            "failure": each.get("failure"),
            "reasoning": (said.get(each.get("provider")) or {}).get("reasoning") or "",
            "ledger_seq": (said.get(each.get("provider")) or {}).get("ledger_seq"),
        }
        for each in models
    ]


def consensus(data: dict[str, Any], runs: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """How the runs of the finding ``data`` voted (``None`` without a review)."""
    votes = [run for run in runs if run.get("source") == "review"]
    if not votes:
        return None
    yes = sum(1 for run in votes if run.get("is_vulnerable") is True)
    no = sum(1 for run in votes if run.get("is_vulnerable") is False)
    decided = yes + no
    reviews = (data.get("provenance") or {}).get("llm_reviews") or [{}]
    stored = reviews[-1].get("consensus") or {}
    models = _judges(reviews[-1], stored.get("models") or [])
    sides = [each["is_vulnerable"] for each in models if each["is_vulnerable"] is not None]
    counted = (sides.count(True), sides.count(False)) if models else (yes, no)
    return {
        "samples": len(votes),
        "votes_vulnerable": yes,
        "votes_safe": no,
        "abstained": len(votes) - decided,
        "agreement": round(max(counted) / sum(counted), 3) if any(counted) else 0.0,
        "disagreement": bool(models) and all(counted),
        "models": models,
        "tie": bool(stored.get("tie")),
        "second_look": stored.get("second_look"),
    }


def exploit_scenario(impact_text: str | None) -> str | None:
    """The ``Attack scenario`` part the explain task wrote into the impact, if it ran."""
    if not impact_text:
        return None
    match = _SCENARIO.search(impact_text)
    return match.group(1).strip() if match else None


def remediation_example(text: str | None) -> dict[str, str] | None:
    """The secure example the remediate task wrote, if it ran: ``{language, code}``."""
    if not text:
        return None
    match = _EXAMPLE.search(text)
    return {"language": match.group(1), "code": match.group(2)} if match else None


# --- MTTR -----------------------------------------------------------------------------------


def remediation_times(
    session: Session, project_id: str | None = None
) -> list[tuple[datetime, float]]:
    """``(fixed_at, days to fix)`` for every finding whose status was changed to fixed.

    Inside a request only the caller's organisation counts; with ``project_id``, only the
    findings of that project's scans.
    """
    events = session.execute(
        select(FindingEvent.finding_id, FindingEvent.at)
        .where(FindingEvent.to_status == "fixed", FindingEvent.action == "status")
        .order_by(FindingEvent.at)
    ).all()
    first_fix: dict[str, datetime] = {}
    for finding_id, at in events:
        moment = as_utc(at)
        if moment is not None:
            first_fix.setdefault(str(finding_id), moment)
    if not first_fix:
        return []
    query = select(FindingRow).where(FindingRow.id.in_(list(first_fix)))
    query = where_visible(session, query, FindingRow)
    if project_id is not None:
        query = query.join(ScanRow, ScanRow.id == FindingRow.scan_id).where(
            ScanRow.project_id == project_id
        )
    rows = session.scalars(query)
    result = []
    for row in rows:
        seen = _parse_time((row.data or {}).get("created_at"))
        fixed = first_fix.get(row.id)
        if seen is not None and fixed is not None and fixed >= seen:
            result.append((fixed, (fixed - seen).total_seconds() / 86400.0))
    return result


LONGEST_WINDOW: Final = 3650  # ten years; much more is before the first day of the calendar


def mttr(session: Session, window_days: int = 30, project_id: str | None = None) -> dict[str, Any]:
    """Mean days to remediate: overall, this window, and the change from the window before."""
    times = remediation_times(session, project_id)
    if not times:
        return {"mttr_days": None, "mttr_delta_days": None, "mttr_samples": 0}
    now = utcnow()
    window_days = max(1, min(window_days, LONGEST_WINDOW))
    recent = [days for at, days in times if at >= now - timedelta(days=window_days)]
    earlier = [
        days
        for at, days in times
        if now - timedelta(days=2 * window_days) <= at < now - timedelta(days=window_days)
    ]
    overall = sum(days for _at, days in times) / len(times)
    delta = None
    if recent and earlier:
        delta = round(sum(recent) / len(recent) - sum(earlier) / len(earlier), 2)
    return {"mttr_days": round(overall, 2), "mttr_delta_days": delta, "mttr_samples": len(times)}


# --- trends ---------------------------------------------------------------------------------

POSTURE_WEIGHTS: Final = {"critical": 10, "high": 5, "medium": 2, "low": 1}
SEVERITIES: Final = ("critical", "high", "medium", "low", "info")


def posture_score(open_counts: dict[str, int]) -> int:
    """100 minus the weighted open findings (critical 10, high 5, medium 2, low 1), never below 0.

    A plain, documented scale for comparing one project's scans, not a rating of the code.
    """
    weight = sum(POSTURE_WEIGHTS.get(sev, 0) * count for sev, count in open_counts.items())
    return max(0, 100 - weight)


def trends(session: Session, scans: Sequence[ScanRow], *, top: int = 10) -> dict[str, Any]:
    """Posture over time for ``scans``, oldest first, and the top CWEs of each latest scan.

    Each scan gets its open findings by severity, the findings new and fixed since the previous
    scan of the same project (by fingerprint; of the same branch when there is one, as in
    ``previous_scan``), and the posture score.
    """
    series: list[dict[str, Any]] = []
    previous: dict[tuple[str, str | None], set[str]] = {}
    latest: dict[str, str] = {}
    for scan in sorted(scans, key=lambda row: as_utc(row.finished_at) or utcnow()):
        open_counts = dict.fromkeys(SEVERITIES, 0)
        prints: set[str] = set()
        for row in session.scalars(select(FindingRow).where(FindingRow.scan_id == scan.id)):
            if row.fingerprint:
                prints.add(str(row.fingerprint))
            if row.status not in CLOSED_STATUSES:
                sev = str(row.severity or "info").lower()
                open_counts[sev if sev in open_counts else "info"] += 1
        # The key without a branch holds the latest scan of any branch.
        before = previous.get(
            (scan.project_id, scan.git_branch), previous.get((scan.project_id, None))
        )
        series.append(
            {
                "scan_id": scan.id,
                "project_id": scan.project_id,
                "finished_at": as_utc(scan.finished_at),
                "open": open_counts,
                "open_total": sum(open_counts.values()),
                "new": len(prints - before) if before is not None else None,
                "fixed": len(before - prints) if before is not None else None,
                "posture": posture_score(open_counts),
            }
        )
        previous[scan.project_id, scan.git_branch] = previous[scan.project_id, None] = prints
        latest[scan.project_id] = scan.id
    cwes: dict[str, int] = {}
    if latest:
        rows = session.scalars(
            select(FindingRow).where(FindingRow.scan_id.in_(list(latest.values())))
        )
        for row in rows:
            if row.status in CLOSED_STATUSES:
                continue
            for cwe in re.findall(r"CWE-\d+", row.cwe or ""):
                cwes[cwe] = cwes.get(cwe, 0) + 1
    ranked = sorted(cwes.items(), key=lambda item: (-item[1], item[0]))[:top]
    return {
        "scans": series,
        "top_cwes": [{"cwe": cwe, "open": count} for cwe, count in ranked],
        "posture_scale": "100 minus open findings weighted critical 10, high 5, medium 2, low 1",
    }


def expire_dismissals(session: Session, today: date | None = None) -> int:
    """Open again every finding whose dismissal has ended; returns how many.

    An accepted risk always has an end, a false positive has one when a second person approved it.
    """
    day = today or utcnow().date()
    rows = session.scalars(
        select(FindingRow).where(
            FindingRow.status.in_(("accepted_risk", "false_positive")),
            FindingRow.risk_expires_on.is_not(None),
            FindingRow.risk_expires_on < day,
        )
    ).all()
    for row in rows:
        until, before = row.risk_expires_on, row.status
        what = "risk acceptance" if before == "accepted_risk" else "approved dismissal"
        row.status, row.risk_expires_on, row.updated_at = "open", None, utcnow()
        session.add(
            FindingEvent(
                finding_id=row.id,
                actor="CodeKavach",
                action="status",
                from_status=before,
                to_status="open",
                assignee=row.assignee,
                comment=f"The {what} ended on {until}; the finding is open again.",
            )
        )
        scan = session.get(ScanRow, row.scan_id)
        if scan is not None:
            scan.triage_updated_at = utcnow()
    return len(rows)
