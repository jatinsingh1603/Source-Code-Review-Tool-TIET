"""What a reader of a scan must know about its reviews, as fixed sentences (E22-01, E14-01).

Owning epic: E22 (used by E04, E05, E14, E31 and E32).

A notice is a closed code and a sentence made here from configured names: the provider id, the
model and the setting to change; or what an external engine did not look at, with at most the name
of a file. It never holds text from a provider's answer or from the code.
Notices are kept with the scan (``codekavach.core.store.usage``) and shown by the scan command,
its JSON, the server's scan record and the report, so that all four say the same.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

MOCK_FALLBACK: Final = "provider_fallback_mock"
MODEL_NOT_AVAILABLE: Final = "model_not_available"
CLIENT_NOT_ACCEPTED: Final = "client_not_accepted"
KEY_NOT_ACCEPTED: Final = "key_not_accepted"
SIGN_IN_FAILED: Final = "sign_in_failed"
JUDGE_NOT_ASKED: Final = "judge_not_asked"
NO_ANSWER: Final = "provider_no_answer"
ENDPOINT_REFUSED: Final = "provider_endpoint_refused"
RESPONSE_STORED: Final = "response_stored_by_provider"
ANSWERS_REUSED: Final = "answers_reused"
NOT_REVIEWED: Final = "code_findings_not_reviewed"
ENGINE_NOTE: Final = "engine_note"
IGNORE_RULES_CHANGED: Final = "ignore_rules_changed"
CHANGED_NOT_READ: Final = "changed_files_not_read"
CHANGED_LEFT_OUT: Final = "changed_files_left_out"
TERMS_IN_CLEAR: Final = "l1_sends_business_terms"
L1_SENDS_TERMS: Final = (
    "At L1 your code is sent with its own names, comments and text, and a business term is hidden "
    "only when it is listed or was recognised: expect every other business term to reach the "
    "provider."
)
"""What a person must read before code leaves at L1; the dashboard and the action say the same."""
DECISIONS_NOT_USED: Final = "team_decisions_not_used"
DECISIONS_EXPIRED: Final = "team_decisions_expired"
SETTINGS_CHANGED: Final = "project_settings_changed"
BASE_UNKNOWN: Final = "base_unknown"
BASE_INCOMPLETE: Final = "base_incomplete"
_BASE_REASONS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "base_not_found": (
            "it could not be found; a shallow clone needs the commit (fetch-depth: 0 in GitHub "
            "Actions)"
        ),
        "base_not_available": "only the names of the changed files are known",
        "base_too_large": "it is larger than the limits of the [ingest] settings",
        "base_failed": "its analysis failed",
    }
)

_NO_PROVIDER: Final = "no provider is configured and enabled"
_FALLBACK_REASONS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "command_providers_not_allowed": (
            "{ids} runs a command, which llm.allow_command_providers does not permit"
        ),
        "remote_not_allowed": "{ids} may not be used while llm.allow_remote is false",
        "zero_retention_required": (
            "{ids} is not declared zero_retention, which llm.require_zero_retention demands"
        ),
        "no_key_available": "the API key of {ids} is not set",
    }
)


@dataclass(frozen=True, slots=True)
class Notice:
    """One thing the reader must know: a closed code and a sentence."""

    code: str
    message: str


def engine_notice(engine: str, sentence: str) -> Notice:
    """What an external engine did not look at, and why."""
    return Notice(f"{ENGINE_NOTE}.{engine}", sentence)


def ignore_rules_notice(count: int) -> Notice:
    """The change under review alters the ignore rules, and what the scan made of that."""
    files = "one file" if count == 1 else f"{count} files"
    return Notice(
        IGNORE_RULES_CHANGED,
        f"This change alters an ignore file that would hide {files} from the scan. They were read "
        "as if the ignore files were those of the base.",
    )


def changed_not_read_notice(count: int, *, compared: bool = True) -> Notice:
    """Source files that the change under review adds or alters could not be read.

    Without a base (``compared`` is false) nobody knows which files the change touches, so every
    source file that could not be read counts.
    """
    files, them = ("one source file", "it") if count == 1 else (f"{count} source files", "them")
    said = (
        f"This change adds or alters {files} that could not be read"
        if compared
        else f"The base of this change is not known, and it may hold {files} that could not be read"
    )
    return Notice(
        CHANGED_NOT_READ,
        f"{said}: too large, too deep below the project, too slow to parse, too many syntax "
        "errors, binary content, an unknown text encoding or a link to a file of another kind. "
        f"Nothing was looked for in {them}, so review {them} by hand.",
    )


def changed_left_out_notice(count: int) -> Notice:
    """Source files of the change under review lie where the settings say not to look."""
    files, them = ("one source file", "it") if count == 1 else (f"{count} source files", "them")
    return Notice(
        CHANGED_LEFT_OUT,
        f"This change adds or alters {files} in a place that the scan leaves out (scan.include, "
        f"scan.exclude or an ignore file). Nothing was looked for in {them}, and the gate does not "
        f"count {them}.",
    )


def settings_notice(*, base_used: bool) -> Notice:
    """The change under review alters the project file, and whose settings the scan followed."""
    did = (
        "What is scanned and what counts follows the settings of the base; the new ones apply "
        "once the base has them."
        if base_used
        else "The configuration of the base cannot be used, so the settings of the change decided "
        "what is scanned and what counts. Read them before you rely on the result."
    )
    return Notice(SETTINGS_CHANGED, f"This change alters the project configuration. {did}")


def decisions_not_used_notice(reason: str) -> Notice:
    """The file with the decisions of the team gave none; ``reason`` completes "because"."""
    return Notice(
        DECISIONS_NOT_USED,
        f"The team decisions in gate.decisions_file were not used, because {reason}. Every finding "
        "counts as if there were none.",
    )


def decisions_expired_notice(count: int) -> Notice:
    """Findings are covered by a team decision whose last day has passed."""
    text = "One finding is" if count == 1 else f"{count} findings are"
    return Notice(
        DECISIONS_EXPIRED,
        f"{text} covered only by a team decision that has ended, so the decision has no effect. "
        "Fix the finding, or propose the decision again.",
    )


def base_unknown_notice(reason: str) -> Notice:
    """The change was not compared with its base; ``reason`` is the code of the analysis."""
    why = _BASE_REASONS.get(reason, "it could not be read")
    return Notice(
        BASE_UNKNOWN,
        f"The base of this change was not analysed: {why}. Every finding therefore counts as part "
        "of the change.",
    )


def base_incomplete_notice(names: Sequence[str]) -> Notice:
    """Some analysers gave no result for the base; ``names`` are engine and stage ids."""
    return Notice(
        BASE_INCOMPLETE,
        f"{', '.join(names)} gave no result for the base of this change, so what they found "
        "counts as part of the change.",
    )


_ABOUT_COVERAGE: Final = frozenset(
    {
        NOT_REVIEWED,
        IGNORE_RULES_CHANGED,
        CHANGED_NOT_READ,
        SETTINGS_CHANGED,
        BASE_UNKNOWN,
        BASE_INCOMPLETE,
        DECISIONS_NOT_USED,
        DECISIONS_EXPIRED,
    }
)


def is_coverage_notice(notice: Notice) -> bool:
    """Whether a notice is about what the scan read and compared, not about the model."""
    return notice.code in _ABOUT_COVERAGE or notice.code.startswith(f"{ENGINE_NOTE}.")


def fallback_notice(passed_over: Sequence[tuple[str, str]]) -> Notice:
    """Why ``llm.default_provider = "auto"`` chose ``mock``, and what its verdicts are worth.

    ``passed_over`` holds the id and the reason of each provider that ``auto`` could not use
    (``LLMSettings.passed_over``); none means that no provider is configured.
    """
    by_reason: dict[str, list[str]] = {}
    for provider_id, reason in passed_over:
        by_reason.setdefault(reason, []).append(provider_id)
    why = "; ".join(
        _FALLBACK_REASONS[reason].format(ids=f"provider {' and '.join(ids)}")
        for reason, ids in by_reason.items()
    ) or _NO_PROVIDER  # fmt: skip
    return Notice(
        MOCK_FALLBACK,
        f"The offline mock provider was used because {why}. Its verdicts are illustrative: no "
        "language model reviewed the code.",
    )


def endpoint_refused(provider_id: str, host: str, hint: str) -> Notice:
    """The egress settings refuse the provider ``auto`` chose, so every request is blocked."""
    return Notice(
        ENDPOINT_REFUSED,
        f"Nothing is sent to provider {provider_id}: its host {host} is not permitted by the "
        f"egress settings. What to change: {hint}.",
    )


def model_not_available(provider_id: str, model: str) -> Notice:
    """The provider answered that it does not offer the configured model to this key."""
    return Notice(
        MODEL_NOT_AVAILABLE,
        f"Provider {provider_id} does not offer the model {model} to this key. Set "
        f"llm.providers.{provider_id}.model, or --model for one run, to a model it offers.",
    )


def client_not_accepted(provider_id: str) -> Notice:
    """The provider serves only the client programs on its own list, and this is not one."""
    return Notice(
        CLIENT_NOT_ACCEPTED,
        f"Provider {provider_id} does not accept requests from CodeKavach: it serves only the "
        "client programs it has approved, and the key is not the cause. Ask its support to allow "
        "the client codekavach for your account, or use a client it accepts through a command "
        "provider (docs/guide/providers.md).",
    )


def key_not_accepted(provider_id: str) -> Notice:
    """The provider answered that the API key is not valid."""
    return Notice(
        KEY_NOT_ACCEPTED,
        f"Provider {provider_id} does not accept the API key. Check the secret that "
        f"llm.providers.{provider_id}.api_key names with `codekavach config key status`; its "
        "value is never shown.",
    )


# Why a cloud sign-in failed, by the reason codes of ``codekavach.privacy.egress.identity``.
_SIGN_IN_REASONS: Final = {
    "sso_login_missing_or_expired": "there is no valid login; run `aws sso login` for the profile",
    "aws_credentials_not_available": "the keys that assume the role are not available",
    # pragma: allowlist nextline secret
    "sign_in_secret_not_available": "the secret that api_key names cannot be read",
    # pragma: allowlist nextline secret
    "sign_in_secret_not_usable": "the stored secret holds characters that cannot be sent",
    "service_account_file_not_usable": "api_key does not name a service-account key file",
    "sign_in_host_not_allowed": "the key file names another address for the sign-in than Google's",
    "sign_in_service_not_reached": "the sign-in service of the cloud cannot be reached",
    "sign_in_refused": "the cloud refused the sign-in",
    "sign_in_not_recorded": "the sign-in could not be written to the record beside the ledger",
    "region_not_usable": "the region is not the name of an AWS region",
}


def sign_in_words(reason: str) -> str:
    """Why a cloud sign-in failed, in words."""
    return _SIGN_IN_REASONS.get(reason, "the answer of the sign-in service cannot be used")


def sign_in_failed(provider_id: str, reason: str) -> Notice:
    """The provider entry signs in to its cloud, and that did not work, so nothing was sent."""
    return Notice(
        SIGN_IN_FAILED,
        f"CodeKavach could not sign in to the cloud of provider {provider_id}, so a request was "
        f"not sent: {sign_in_words(reason)} (llm.providers.{provider_id}.identity).",
    )


def judge_not_asked(provider_id: str) -> Notice:
    """One of ``llm.consensus_models`` could not be set up, so the others judged without it."""
    return Notice(
        JUDGE_NOT_ASKED,
        f"Provider {provider_id} of llm.consensus_models was not asked, because its adapter or its "
        "key is not usable. The findings were judged by the other models; `codekavach providers "
        f"test {provider_id}` says what is wrong.",
    )


def no_answer(provider_id: str) -> Notice:
    """Every request of the scan failed, for another reason than the notices above give."""
    return Notice(
        NO_ANSWER,
        f"Provider {provider_id} answered no request of this scan. The findings are reported "
        f"without its review. `codekavach providers test {provider_id}` says what is wrong.",
    )


# Findings that are settled before a review: nothing is prepared, so nothing can be sent.
BEFORE_CHANGE: Final = "existed_before_change"
SUPPRESSED: Final = "finding_suppressed"
KNOWN: Final = "finding_in_baseline"
SETTLED: Final = frozenset({BEFORE_CHANGE, SUPPRESSED, KNOWN})
WITHHELD_BY_POLICY: Final = "withheld_by_policy"
NOT_SENT: Final = "nothing_sent"
STEP_FAILED: Final = "step_failed"
VAULT_CLOSED: Final = "vault_not_open"
"""Nothing was prepared, because the vault that keeps the pseudonyms did not open."""
REVIEW_BROKEN: Final = frozenset(
    {
        STEP_FAILED,
        VAULT_CLOSED,
        "llm_defence_halted",
        "llm_local_unavailable",
        "llm_request_failed",
        "privacy_detector_unavailable",
        "privacy_protected_unknown",
    }
)
"""Reasons that say the review did not work: neither a setting nor the code asked for them."""
_UNREVIEWED_REASONS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "llm_review_limit": (
            "over the limit of reviews for one scan (llm.review_limit or the scan's own limit, or "
            "llm.defence.max_candidates_per_scan)"
        ),
        WITHHELD_BY_POLICY: (
            "kept back by the privacy level, the never-send policy or as protected content"
        ),
        NOT_SENT: "nothing was sent, because this was a dry run",
        STEP_FAILED: "a step of the scan that prepares or sends the code failed",
        VAULT_CLOSED: "the vault that keeps the pseudonyms did not open, so nothing could be sent",
        "privacy_slice_failed": "no code could be cut out for them",
        "privacy_slice_language": "in a kind of file that is not prepared for a model",
        "privacy_slice_unavailable": "no usable piece of code could be cut around them",
        "privacy_detector_unavailable": "a detector that privacy.detect requires is not available",
        "privacy_protected_unknown": (
            "the store of protected content cannot be read (codekavach privacy protect check)"
        ),
        "egress_blocked": "blocked by the egress guard",
        "llm_payload_too_long": "longer than llm.defence.max_payload_lines",
        "llm_budget_exhausted": "a limit of llm.budget was reached first",
        "llm_prompt_too_large": "too long for the context window of the model",
        "llm_output_truncated": "the answer was cut off at the output limit",
        "llm_output_invalid": "the answer could not be used",
        "llm_request_failed": "the request to the provider failed",
        "llm_local_unavailable": (
            "the model on your own network did not answer; no other provider was asked instead"
        ),
        "llm_refused": "the model declined to answer",
        "no_answer": "no answer was recorded",
        "llm_defence_halted": "requests stopped after a canary leaked (llm.defence)",
    }
)


_CHOOSE: Final = "MY_VAULT_PASSPHRASE='<12 or more characters>'"
USE_A_PASSPHRASE: Final = (
    "export CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE=passphrase "
    f"CODEKAVACH_PRIVACY__VAULT__PASSPHRASE=env:MY_VAULT_PASSPHRASE {_CHOOSE}"
)
"""What to run where there is no keyring: the key of the vault then comes from a passphrase."""


@dataclass(frozen=True, slots=True)
class VaultRemedy:
    """Why the vault did not open, and what to do; both without a full stop."""

    why: str
    fix: str


def vault_remedy(
    key_source: str,
    passphrase: str | None = None,
    *,
    problem: Literal["no_key", "wrong_key", "unusable"] = "no_key",
) -> VaultRemedy:
    """What to tell the user of a vault that did not open.

    ``no_key``: the key source gave no key. ``wrong_key``: the vault refused the key it gave.
    ``unusable``: the vault is in use, or its file cannot be read. ``passphrase`` is the configured
    reference, of which only the name of a variable is shown.
    """
    if problem != "no_key":
        why = (
            "the configured key does not open it"
            if problem == "wrong_key"
            else "it is in use or cannot be read"
        )
        return VaultRemedy(why, "run codekavach vault status --unlock, follow what it says")
    if key_source == "keyring":
        return VaultRemedy(
            "the keyring of this machine gives no key for it", f"run {USE_A_PASSPHRASE}"
        )
    if key_source == "kms":
        return VaultRemedy(
            "the key-management service gave no key for it",
            "correct privacy.vault.kms (endpoint, key_id, token, host_allowlist)",
        )
    kind, _, name = (passphrase or "").partition(":")
    if kind == "env" and name:
        return VaultRemedy(
            f"its passphrase is not set ({name})", f"run export {name}='<the vault passphrase>'"
        )
    if passphrase is None:
        return VaultRemedy(
            "no passphrase is configured for it",
            f"run export CODEKAVACH_PRIVACY__VAULT__PASSPHRASE=env:MY_VAULT_PASSPHRASE {_CHOOSE}",
        )
    return VaultRemedy(
        "its passphrase cannot be read", "correct the secret that privacy.vault.passphrase names"
    )


def reason_words(code: str) -> str:
    """Why a finding got no review, in words; ``code`` itself when it is none of the known ones."""
    return _UNREVIEWED_REASONS.get(code, code.replace("_", " "))


def code_findings_not_reviewed(
    total: int, reasons: Mapping[str, int], *, remedy: VaultRemedy | None = None
) -> Notice:
    """How many of the ``total`` code findings the model gave no answer about, and why.

    ``remedy`` is for a vault that did not open: the sentence then gives the cause and the fix.

    ``reasons`` counts them by failure code. Findings without code to send (a secret, a dependency,
    a configuration setting) are not code findings and are not counted, and neither are those that
    needed no review (``SETTLED``).
    """
    left = sum(reasons.values())
    ordered = sorted(reasons.items(), key=lambda pair: (-pair[1], pair[0]))
    words = [(reason_words(code), n) for code, n in ordered]
    why = "; ".join(text if len(words) == 1 else f"{text} ({n})" for text, n in words)
    noun = "code finding was" if total == 1 else "code findings were"
    lead, fix = f"{left} of {total} {noun} not reviewed by the model", ""
    if remedy is not None and VAULT_CLOSED in reasons:
        if left == total:
            lead = f"No code finding was reviewed by the model ({left} of {total} left out)"
        why = f"{why} ({remedy.why})"
        fix = f" To have them reviewed, {remedy.fix} and scan again."
    return Notice(
        NOT_REVIEWED,
        f"{lead}: {why}. "
        f"{'It keeps its' if left == 1 else 'They keep their'} rating from the analysis alone."
        f"{fix}",
    )


INPUT_MEASURED: Final = "measured"  # the input was counted by the model in an earlier scan
INPUT_SIZE: Final = "size"  # only the size of the text is known


def token_words(input_tokens: int, output_tokens: int, *, basis: object) -> str:
    """The tokens a review may use, and whether the figure is more than the size of the text."""
    note = "" if basis == INPUT_MEASURED else " (approximate, from the size of the text)"
    return f"about {input_tokens} input{note} and {output_tokens} output tokens"


def time_words(seconds: int | None) -> str:
    """How long a model review may take, for the line that announces it."""
    if seconds is None:
        return "time unknown (no earlier scan here has measured this provider)"
    if seconds < 90:
        return f"up to about {seconds} seconds"
    minutes = (seconds + 59) // 60
    return f"up to about {minutes} minutes"


def answers_reused(reused: int, sent: int) -> Notice:
    """Some answers came from the response cache; without this the review would look fresh."""
    number = "One model answer" if reused == 1 else f"{reused} model answers"
    was = "was" if reused == 1 else "were"
    asked = "one request was" if sent == 1 else f"{sent} requests were"
    return Notice(
        ANSWERS_REUSED,
        f"{number} of this scan {was} reused from the response cache: the same question about the "
        f"same payload was answered before. For the rest, {asked} sent. "
        "Set llm.cache to false to ask everything again.",
    )


def response_stored(provider_id: str) -> Notice:
    """An answer said that the provider stored it although the request asked it not to."""
    return Notice(
        RESPONSE_STORED,
        f"Provider {provider_id} reported that it stored a response (store: true) although the "
        "request asked for store: false. Check its retention terms before you send more.",
    )
