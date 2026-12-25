"""The structured privacy attestation of one stored scan (E25-03, E28-03).

``build_attestation(state_dir, scan_id, settings)`` is the single function that the report, the
server (``GET /scans/{id}/privacy``) and ``codekavach privacy score`` call. It reads only
metadata: the policy rows, the disclosure figures and the ledger; the payload texts are read from
the ledger solely to count placeholders and to run the verbatim residual-term search. The result
holds no path, pattern, identifier or code. A scan id that left neither records nor ledger entries
is refused (``UnknownScanError``), and a scan with no ledger entry to verify is attested as
``not_checked`` without a score. ``Attestation.to_api()`` is the REST shape;
``Attestation.digest()`` can be recomputed from it; the server signs what it hands out
(``codekavach.report.signature``).
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field

from codekavach.config import Settings
from codekavach.config.provider_terms import recipient_of, recorded_tier
from codekavach.core.log import get_logger
from codekavach.core.models.disclosure import ROLE_HINTS, DisclosureRows
from codekavach.core.models.enums import PrivacyLevel, TrustTier
from codekavach.core.models.scan import Scan
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.usage import read_usage, reused_rows
from codekavach.privacy.attest import (
    PrivacyScore,
    ScoreInputs,
    compute_privacy_score,
    count_words,
    surface_of,
)
from codekavach.privacy.chain import NOT_CHECKED_TEXT, ChainCheck, ChainStatus, check_chain
from codekavach.privacy.egress.assistant_answers import AnswerTotals, open_answers
from codekavach.privacy.egress.ledger import LedgerReader, open_reader
from codekavach.privacy.levels import plan_for
from codekavach.privacy.policy.records import PolicyDecisionRow

_log = get_logger(__name__)

ATTESTATION_SCHEMA: Final = "codekavach.attestation/v1"


class UnknownScanError(LookupError):
    """The state directory holds neither records nor ledger entries of the scan."""


class ZeroLeakResult(BaseModel):
    """Verbatim residual-term search over the ledger payloads."""

    model_config = ConfigDict(frozen=True)

    checked: bool = False
    terms_checked: int = 0
    occurrences: int = 0

    @property
    def passed(self) -> bool:
        """True when a check ran and found nothing."""
        return self.checked and self.occurrences == 0


class Recipient(BaseModel):
    """What one provider was asked in the scan, by the ledger."""

    model_config = ConfigDict(frozen=True)

    provider: str
    tier: str
    stayed: bool  # inside the client's trust boundary
    requests: int = 0
    blocked: int = 0
    tokens: int = 0


class Attestation(BaseModel):
    """What was prepared, under which policy, what left, and how private it was."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    level: str
    provider: str | None = None
    model: str | None = None
    provider_tier: str = "local"
    provider_terms: str | None = None  # who receives payloads and what they keep
    payloads: int = 0
    blocked: int = 0
    withheld: int = 0
    never_send: int = 0  # candidates withheld because their path is never sent
    protected_content: int = 0  # candidates withheld because their file holds registered code
    on_site: int = 0  # candidates only the client's own model was shown (llm.local_provider)
    recipients: tuple[Recipient, ...] = ()  # in the order they were first asked
    # How many payloads were sent to one provider, to two and so on, by the ledger.
    providers_per_payload: dict[str, int] = Field(default_factory=dict)
    comments_retained: bool = False  # a payload kept comments and literals (L1)
    placeholders_by_type: dict[str, int] = Field(default_factory=dict)
    pseudonyms: int = 0
    tokens_sent: int = 0
    chain_ok: bool | None = None  # None: there was no ledger entry to verify
    chain_status: ChainStatus = "not_checked"
    chain_reason: str | None = None  # why the chain is broken, in words
    chain_guarantee: str | None = None  # what a verified chain was checked against, in words
    chain_seal: str = "none"  # keyed, not_run or none
    chain_entries: int = 0  # entries of the whole ledger, which holds every scan of the project
    ledger_entries: int = 0
    ledger_head_hash: str | None = None
    assistant_answers: AnswerTotals = AnswerTotals()  # what codekavach-mcp told about this scan
    answers_ok: bool | None = None  # None: there was no answer to verify
    zero_leak: ZeroLeakResult = ZeroLeakResult()
    levels_by_candidate: dict[str, int] = Field(default_factory=dict)
    policy_hash: str | None = None
    policy_rules: dict[str, int] = Field(default_factory=dict)
    disclosure: dict[str, str] = Field(default_factory=dict)
    score: PrivacyScore
    attestation_text: str

    @property
    def privacy_score(self) -> int | None:
        """The summary score (0..100), ``None`` when withheld; the components are in ``score``."""
        return self.score.score

    def to_api(self) -> dict[str, Any]:
        """The ``GET /scans/{id}/privacy`` body (a superset of the documented contract)."""
        return {
            "level": self.level,
            "payloads": self.payloads,
            "blocked": self.blocked,
            "placeholders_by_type": self.placeholders_by_type,
            "pseudonyms": self.pseudonyms,
            "tokens_sent": self.tokens_sent,
            "chain_ok": self.chain_ok,
            "chain_status": self.chain_status,
            "chain_reason": self.chain_reason,
            "chain_guarantee": self.chain_guarantee,
            "chain_seal": self.chain_seal,
            "chain_entries": self.chain_entries,
            "zero_leak": {
                "checked": self.zero_leak.terms_checked,
                "occurrences": self.zero_leak.occurrences,
                "passed": self.zero_leak.passed,
            },
            "privacy_score": self.privacy_score,
            "score_components": [c.model_dump() for c in self.score.components],
            "score_formula": self.score.formula,
            "score_caps": list(self.score.caps),
            "provider": self.provider,
            "model": self.model,
            "provider_tier": self.provider_tier,
            "provider_terms": self.provider_terms,
            "withheld": self.withheld,
            "on_site": self.on_site,
            "recipients": [each.model_dump() for each in self.recipients],
            "providers_per_payload": self.providers_per_payload,
            "levels_by_candidate": self.levels_by_candidate,
            "policy_hash": self.policy_hash,
            "policy_rules": self.policy_rules,
            "disclosure": self.disclosure,
            "ledger_head_hash": self.ledger_head_hash,
            "ledger_entries": self.ledger_entries,
            "assistant_answers": {
                "answers": self.assistant_answers.answers,
                "bytes": self.assistant_answers.bytes,
                "by_tier": dict(self.assistant_answers.by_tier),
                "verified": self.answers_ok,
            },
            "attestation_text": self.attestation_text,
        }

    def digest(self) -> str:
        """SHA-256 of the canonical JSON of ``to_api()``, so a reader of it can recompute it."""
        return api_digest(self.to_api())


def api_digest(attestation: Mapping[str, Any]) -> str:
    """The digest of an attestation in its REST shape (``Attestation.digest``)."""
    blob = json.dumps(attestation, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def _terms(settings: Settings) -> tuple[str, ...]:
    terms = [t for t in settings.privacy.domain_terms if t.strip()]
    file = settings.privacy.domain_terms_file
    if file is not None:
        try:
            lines = Path(file).read_text(encoding="utf-8").splitlines()
            terms.extend(x.strip() for x in lines if x.strip() and not x.startswith("#"))
        except OSError:
            _log.info("attestation_terms_file_unreadable")
    return tuple(dict.fromkeys(terms))


def _unavailable(att: dict[str, Any]) -> str:
    """The clause for candidates a scan withheld as ``level_unavailable``.

    Only L4 was ever in that state, before E27-02 delivered it; a scan stored by such a build still
    carries the rows, so the clause names L4 and says it was the build of that scan.
    """
    count = int(att.get("unavailable", 0))
    if not count:
        return ""
    return (
        f" ({count} of them at L4, which the build that ran the scan did not deliver, "
        "so they failed closed)"
    )


def _policy_lines(att: dict[str, Any]) -> list[str]:
    """What the policy kept back and what a payload kept, stated only when it happened."""
    lines = []
    if att.get("never_send"):
        lines.append(f"{att['never_send']} candidate(s) were on never-send paths.")
    if att.get("protected_content"):
        lines.append(
            f"{att['protected_content']} candidate(s) were in files that hold protected code."
        )
    if att.get("comments_retained"):
        lines.append(
            "Comments and string literals were sent unchanged at L1 (comments_retained), so "
            "the repository's own text reached the provider."
        )
    if att.get("role_hints"):
        lines.append(
            f"In {att['role_hints']} payload(s) a renamed name carries the part it plays according "
            "to the local analysis (cred, authz, sanitised, tainted or sink_arg)."
        )
    for name, left in att.get("not_perturbed", ()):
        lines.append(
            f"The structure change {name} was on and does not know the language of {left} "
            "payload(s); their structure is as in the code."
        )
    return lines


def _recipient_lines(
    recipients: tuple[Recipient, ...], on_site: int, shared: Mapping[str, int]
) -> list[str]:
    """Who was asked, when it was more than one provider, and what stayed on the network."""
    lines = []
    if on_site:
        lines.append(
            f"{on_site} candidate(s) were shown only to the model on the client's own network, "
            "and to no hosted provider."
        )
    for number, payloads in sorted(shared.items()):
        if number != "1":
            lines.append(f"{count_words(payloads, 'payload')} went to {number} providers each.")
    if len(recipients) > 1:
        each = ", ".join(
            f"{r.requests} to {r.provider} "
            f"({'stayed inside' if r.stayed else 'sent outside'} the trust boundary)"
            for r in recipients
        )
        lines.append(f"Requests: {each}.")
    return lines


def _chain_line(att: dict[str, Any]) -> str:
    check: ChainCheck = att["chain"]
    policy = f"Policy hash: {att['policy_hash'] or 'none'}."
    if check.ok is None:
        return f"Ledger chain: {NOT_CHECKED_TEXT}. {policy}"
    counts = f"{count_words(check.entries, 'entry', 'entries')}, {att['entries']} of this scan"
    if check.ok:
        return f"Ledger chain: verified ({counts}), {check.guarantee}. {policy}"
    return f"Ledger chain: NOT verified, {check.detail} ({counts}). {policy}"


def _score_line(score: int | None) -> str:
    if score is None:
        return (
            "No privacy score is given, because there is no ledger to check it against "
            "(see score_components for what was measured)."
        )
    return f"Privacy score {score}/100 (summary of named components; see score_components)."


def _answers_lines(att: dict[str, Any]) -> list[str]:
    """What a coding assistant was told about the scan; it is no payload to a provider."""
    totals: AnswerTotals = att["answers"]
    if att["answers_ok"] is False:
        return ["The record of answers to coding assistants does NOT verify."]
    if not totals.answers:
        return []
    return [f"Separately from these payloads, the MCP server gave {totals.sentence}."]


def _text(att: dict[str, Any]) -> str:
    lines = [
        f"Scan {att['scan_id']} was prepared at privacy level {att['level']} "
        f"for provider {att['provider'] or 'none'} ({att['tier']} trust tier).",
        f"{att['payloads']} sanitised payload(s) were {att['verb']}, {att['blocked']} blocked by "
        f"the egress guard and {att['withheld']} withheld by policy{_unavailable(att)}.",
        f"Disclosed {att['pct']}% of repository lines; residual-term check: {att['leak']}.",
        *_policy_lines(att),
        *_answers_lines(att),
        *_recipient_lines(att["recipients"], att["on_site"], att["shared"]),
        _chain_line(att),
        _score_line(att["score"]),
    ]
    if att["terms"]:
        lines.append(f"Provider {att['provider']}: {att['terms']}")
    if att["local"] and att["entries"]:
        lines.append(
            "The provider answered inside the trust boundary: the ledger shows what would have "
            "left the environment, not what did."
        )
    return " ".join(lines)


def _recipient(provider: str, seen: Counter[str], settings: Settings) -> Recipient:
    tier = recorded_tier(provider, settings)
    return Recipient(
        provider=provider,
        tier=tier.value,
        stayed=tier is TrustTier.LOCAL,
        requests=seen["requests"],
        blocked=seen["blocked"],
        tokens=seen["tokens"],
    )


def _gather(
    store: OnDiskArtefactStore | None, settings: Settings
) -> tuple[list[PolicyDecisionRow], dict[str, str]]:
    rows: list[PolicyDecisionRow] = []
    disclosure: dict[str, str] = {}
    if store is not None:
        if store.has(keys.POLICY_DECISIONS):
            rows = store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow)
        # the figures with the context rounds counted, when the review ran
        key = keys.DISCLOSED if store.has(keys.DISCLOSED) else keys.DISCLOSURE
        if store.has(key):
            disclosure = dict(store.get(key, DisclosureRows).rows)
    return rows, disclosure


def _recorded_level(store: OnDiskArtefactStore | None) -> PrivacyLevel | None:
    """The privacy level in the scan's stored record, if the scan left one."""
    if store is None or not store.has(keys.SCAN_RECORD):
        return None
    try:
        return store.get(keys.SCAN_RECORD, Scan).privacy_level
    except Exception:  # noqa: BLE001 - an unreadable record falls back to the settings
        _log.warning("attestation_scan_record_unreadable")
        return None


def build_attestation(  # noqa: PLR0912, PLR0915 - one linear gather-and-summarise
    state_dir: Path | StateLayout,
    scan_id: str,
    settings: Settings,
    *,
    level: PrivacyLevel | None = None,
) -> Attestation:
    """The attestation of ``scan_id`` stored below ``state_dir``.

    ``level`` is the scan's recorded privacy level. Without it the level comes from the scan's
    stored record, and only a scan with no record falls back to ``settings.privacy.level``: the
    settings may have changed since the scan ran.

    Raises:
        UnknownScanError: the state directory holds nothing about ``scan_id``.
    """
    layout = state_dir if isinstance(state_dir, StateLayout) else StateLayout(state_dir)
    try:
        store: OnDiskArtefactStore | None = OnDiskArtefactStore.open_existing(layout, scan_id)
    except Exception:  # noqa: BLE001 - a scan whose records are gone may still be in the ledger
        store = None
    scan_level = str(level or _recorded_level(store) or settings.privacy.level)
    rows, disclosure = _gather(store, settings)
    disclosure |= dict(reused_rows(layout.root, scan_id))

    provider = model = None
    tier = TrustTier.LOCAL
    try:
        provider, config = settings.llm.selected_provider()
        tier = config.effective_trust_tier
    except Exception:  # noqa: BLE001 - llm disabled
        _log.info("attestation_no_provider")

    # by what the scan recorded: the settings may have changed since
    judges = {
        str(each.get("provider")) for each in read_usage(layout.root, scan_id).get("judges") or ()
    }
    entries, head, blocked, tokens = 0, None, 0, 0
    asked: dict[str, Counter[str]] = {}
    shown: dict[str, set[str]] = {}  # payload hash -> the providers it was sent to
    chain = check_chain(layout, (scan_id,), settings)
    ledger = open_reader(layout, settings=settings)
    reader: LedgerReader | None = ledger
    try:
        for record in ledger.records(scan_id):
            entries += 1
            head = record.entry_hash
            if record.provider not in judges:  # the scan is named by the provider it chose
                provider, model = record.provider, record.model
            seen = asked.setdefault(record.provider, Counter())
            # A response record repeats its request's prompt count; count each request once.
            if record.outcome.value == "sent":
                tokens += record.token_counts.prompt
                seen["tokens"] += record.token_counts.prompt
                seen["requests"] += record.ref_seq is None
                shown.setdefault(record.payload_hash, set()).add(record.provider)
            blocked += record.outcome.value == "blocked"
            seen["blocked"] += record.outcome.value == "blocked"
    except Exception:  # noqa: BLE001 - the chain check above has said that it is broken
        _log.info("attestation_ledger_unreadable")
        reader = None
    if store is None and not entries:
        raise UnknownScanError(f"nothing is stored about scan {scan_id!r}")
    if entries and provider:
        tier = recorded_tier(provider, settings)  # of the scan's provider, not of today's default

    told = open_answers(layout, settings)
    answers = told.totals(scan_id)
    answers_ok = told.verify().ok if told.exists else None

    recipients = tuple(_recipient(name, seen, settings) for name, seen in asked.items())
    counted = Counter(len(providers) for providers in shown.values())
    reach = {str(number): counted[number] for number in sorted(counted)}
    stays = {row.candidate_id for row in rows if row.on_site}
    if all(each.stayed for each in recipients):
        only_here: set[str] = set()  # nothing left at all: every payload is measured alike
    else:
        only_here = {str(each) for each in stays}
    payload_levels: list[PrivacyLevel] = []
    placeholders: Counter[str] = Counter()
    pseudonyms = 0
    token_owners: Counter[str] = Counter()
    terms = _terms(settings)
    occurrences = 0
    checked = unread = False
    count = measured = 0
    clear_names: set[str] = set()
    share_sum = 0.0
    cooccurrence: list[int] = []
    if store is not None and reader is not None:
        try:
            from codekavach.privacy.inspect_source import open_payload_source  # noqa: PLC0415

            for payload in open_payload_source(layout, scan_id, settings).payloads(scan_id):
                count += 1
                pseudonyms += payload.pseudonym_count
                for ref in payload.placeholders:
                    placeholders[ref.exact] += ref.occurrences
                    token_owners[ref.token] += str(payload.candidate_id) not in only_here
                if terms:
                    checked = True
                    text = payload.text.expose().lower()
                    occurrences += sum(text.count(t.lower()) for t in terms)
                if str(payload.candidate_id) in only_here:
                    continue  # the score is about what may leave
                measured += 1
                payload_levels.append(payload.level)
                names, pseudo, share = surface_of(payload.text.expose())
                clear_names |= names
                share_sum += share
                cooccurrence.extend(len(names) for _token in pseudo)
        except Exception:  # noqa: BLE001 - attest what can be read
            _log.info("attestation_payloads_unreadable")
            unread = True  # a term may stand in what was not read
    if unread or (not terms and count):
        checked = False
    if store is not None and (unread or not count) and store.has(keys.PAYLOAD_INDEX):
        from codekavach.core.models.disclosure import PayloadStub  # noqa: PLC0415

        stubs = store.get_list(keys.PAYLOAD_INDEX, PayloadStub)
        if store.has(keys.EXPANDED_INDEX):
            stubs += store.get_list(keys.EXPANDED_INDEX, PayloadStub)
        count = len(stubs)
        payload_levels = [s.level for s in stubs if str(s.candidate_id) not in only_here]
        pseudonyms = sum(s.pseudonym_count for s in stubs)
    if terms and not count and not entries and chain.ok is not False:
        checked = True  # nothing was recorded, so no listed term can be in a payload

    by_level = Counter(row.level.value for row in rows if not row.withheld)
    withheld = sum(1 for row in rows if row.withheld)
    unavailable = sum(1 for row in rows if row.block_code == "level_unavailable")
    never_send = sum(1 for row in rows if row.block_code == "policy_never_send")
    protected = sum(1 for row in rows if row.block_code == "protected_content")
    comments_retained = any(plan_for(level).comments_retained for level in payload_levels)
    rules = Counter(row.rule_key for row in rows)
    hashes = {row.policy_hash for row in rows}
    pct = float(disclosure.get("repository_fraction_pct", "0") or 0)
    shared = sum(1 for n in token_owners.values() if n > 1)
    score = compute_privacy_score(
        ScoreInputs(
            payload_levels=tuple(payload_levels),
            repo_pct=pct,
            budget_ceiling_pct=settings.privacy.egress.aggregation_budget_pct,
            residual_checked=checked,
            residual_occurrences=occurrences,
            tokens_total=len(token_owners),
            tokens_shared=shared,
            chain_ok=chain.ok,
            placeholders_by_subtype=tuple(sorted(placeholders.items())),
            clear_names=len(clear_names),
            clear_token_share=share_sum / measured if measured else 0.0,
            naming_cooccurrence=(sum(cooccurrence) / len(cooccurrence) if cooccurrence else None),
        )
    )
    if checked and not count:
        leak = f"{count_words(len(terms), 'term')}, no occurrences (no payloads recorded)"
    elif not checked:
        why = "no payload text is recorded" if terms else "no terms configured"
        if terms and unread:
            why = "a stored payload could not be read"
        leak = f"not checked ({why})"
    else:
        leak = f"{count_words(len(terms), 'term')}, {count_words(occurrences, 'occurrence')}"
    local = tier is TrustTier.LOCAL and all(each.stayed for each in recipients)
    provider_terms = recipient_of(provider, settings) if provider else None
    text = _text(
        {
            "scan_id": scan_id,
            "level": scan_level,
            "provider": provider,
            "tier": tier.value,
            "payloads": count,
            "verb": "recorded" if entries else "prepared",
            "blocked": blocked,
            "withheld": withheld,
            "unavailable": unavailable,
            "never_send": never_send,
            "recipients": recipients,
            "shared": reach,
            "on_site": len(stays),
            "protected_content": protected,
            "comments_retained": comments_retained,
            "role_hints": int(disclosure.get(ROLE_HINTS, 0)),
            "not_perturbed": DisclosureRows(rows=tuple(disclosure.items())).perturbation_gaps(),
            "pct": f"{pct:.2f}",
            "leak": leak,
            "chain": chain,
            "answers": answers,
            "answers_ok": answers_ok,
            "entries": entries,
            "policy_hash": next(iter(hashes))[:16] if len(hashes) == 1 else None,
            "score": score.score,
            "local": local,
            "terms": provider_terms,
        }
    )
    return Attestation(
        scan_id=scan_id,
        level=scan_level,
        provider=provider,
        model=model,
        provider_tier=tier.value,
        provider_terms=provider_terms,
        payloads=count,
        blocked=blocked,
        withheld=withheld,
        never_send=never_send,
        on_site=len(stays),
        recipients=recipients,
        providers_per_payload=reach,
        protected_content=protected,
        comments_retained=comments_retained,
        placeholders_by_type=dict(sorted(placeholders.items())),
        pseudonyms=pseudonyms,
        tokens_sent=tokens,
        chain_ok=chain.ok,
        chain_status=chain.status,
        chain_reason=chain.detail,
        chain_guarantee=chain.guarantee,
        chain_seal=chain.seal,
        chain_entries=chain.entries,
        ledger_entries=entries,
        ledger_head_hash=head,
        assistant_answers=answers,
        answers_ok=answers_ok,
        zero_leak=ZeroLeakResult(
            checked=checked, terms_checked=len(terms) if checked else 0, occurrences=occurrences
        ),
        levels_by_candidate=dict(sorted(by_level.items())),
        policy_hash=next(iter(hashes)) if len(hashes) == 1 else None,
        policy_rules=dict(sorted(rules.items())),
        disclosure=disclosure,
        score=score,
        attestation_text=text,
    )
