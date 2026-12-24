"""What each provider does with the payloads it receives: retention, training, processors (E22-04).

Owning epic: E22 (used by E03, E05, E28, E31 and E32).

The facts are data, in ``data/llm/providers.yaml``: one entry per provider kind and per preset,
each with the page it was read from and the day it was read. A provider is matched by the host it
contacts, not by its kind, so an ``openai`` entry that points at a gateway is not described with
OpenAI's terms. Where no page was read the sentence says "terms not verified"; nothing is guessed.
``llm.provider_terms_file`` names a file of the same form whose entries replace the shipped ones,
for an operator whose contract says something else.

An **aggregator** passes payloads on to the vendor of the model: it is one more data processor, and
every description says so. The listing, the consent question, the dashboard, the attestation and
the report all take their sentence from here.
"""

import fnmatch
import os
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from codekavach.config.constants import MAX_CONFIG_BYTES
from codekavach.config.errors import ConfigError, ConfigErrorCode
from codekavach.config.models.llm import (
    AGGREGATOR_KINDS,
    BUILTIN_PROVIDERS,
    PRESETS,
    ProviderKind,
    ProviderSettings,
    builtin_provider,
    is_loopback_host,
)
from codekavach.config.models.root import Settings
from codekavach.config.toml_source import read_bounded_text
from codekavach.core.models import TrustTier
from codekavach.core.models.egress import RetentionBasis

DATA_DIR_ENV: Final = "CODEKAVACH_DATA_DIR"
TERMS_FILE_KEY: Final = "llm.provider_terms_file"
NOT_VERIFIED: Final = "Terms not verified"
_OFFLINE: Final = frozenset({ProviderKind.MOCK, ProviderKind.REPLAY})

Unknown = Literal["unknown"]


class _Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class ProviderTerms(_Entry):
    """What one provider's own page said on the day it was read."""

    operator: str = Field(min_length=1, max_length=120)
    hosting: Literal["offline", "self", "vendor", "aggregator", "depends"]
    hosts: tuple[str, ...] = ()
    retention_days: int | Literal["depends"] | Unknown = "unknown"
    training: Literal["no", "depends"] | Unknown = "unknown"
    zero_retention: Literal["agreement", "self-service", "depends", "not-found"] | Unknown = (
        "unknown"
    )
    zero_retention_exclusions: tuple[str, ...] = ()
    note: str = Field(default="", max_length=600)
    docs_url: str | None = Field(default=None, max_length=500)
    checked: date | None = None

    @model_validator(mode="after")
    def _facts_have_a_date(self) -> "ProviderTerms":
        facts = (self.retention_days, self.training, self.zero_retention)
        if self.checked is None and any(fact != "unknown" for fact in facts):
            raise ValueError("terms need the date they were checked")
        if self.docs_url is not None and urlsplit(self.docs_url).scheme != "https":
            raise ValueError("docs_url must be an https address")
        if isinstance(self.retention_days, int) and self.retention_days < 0:
            raise ValueError("retention_days must not be negative")
        return self

    @property
    def aggregator(self) -> bool:
        """Whether the provider passes payloads on to the vendor of the model."""
        return self.hosting == "aggregator"


class TermsDocument(_Entry):
    """A terms file: entries by kind, by preset and, in an operator's file, by provider id."""

    schema_version: Literal[1]
    kinds: dict[str, ProviderTerms] = Field(default_factory=dict)
    presets: dict[str, ProviderTerms] = Field(default_factory=dict)
    providers: dict[str, ProviderTerms] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _follow_references(cls, value: Any) -> Any:
        """``{same_as: <name>}`` in ``presets`` stands for the entry of that kind or preset."""
        if not isinstance(value, dict) or not isinstance(value.get("presets"), dict):
            return value
        kinds = value.get("kinds")
        kinds = kinds if isinstance(kinds, dict) else {}
        known = {**value["presets"], **kinds}
        presets = {
            name: known.get(str(entry["same_as"]), entry)
            if isinstance(entry, dict) and set(entry) == {"same_as"}
            else entry
            for name, entry in value["presets"].items()
        }
        return {**value, "presets": presets}

    @model_validator(mode="after")
    def _names_exist(self) -> "TermsDocument":
        """An entry under a name nobody has would replace nothing, silently."""
        for section, names, known in (
            ("kinds", self.kinds, {kind.value for kind in ProviderKind}),
            ("presets", self.presets, set(PRESETS)),
        ):
            if unknown := sorted(set(names) - known):
                choices = ", ".join(sorted(known))
                raise ValueError(f"{section} has no {', '.join(unknown)}; choose from {choices}")
        return self


def data_file(*parts: str) -> Path:
    """A file below ``data/``: at ``$CODEKAVACH_DATA_DIR``, or of the checkout, wheel or image."""
    override = os.environ.get(DATA_DIR_ENV)
    if override:
        return Path(override).joinpath(*parts)
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent.joinpath("data", *parts)
        if candidate.is_file():
            return candidate
    return here.parents[3].joinpath("data", *parts)


def _parse(text: str, source: str) -> TermsDocument:
    try:
        return TermsDocument.model_validate(yaml.safe_load(text))
    except yaml.YAMLError:
        raise ConfigError.single(
            ConfigErrorCode.CK_CFG_003, "the file is not valid YAML", key=TERMS_FILE_KEY,
            source=source,
        ) from None  # fmt: skip
    except ValidationError as error:
        first = error.errors(include_input=False, include_url=False)[0]
        where = ".".join(str(part) for part in first["loc"]) or "the file"
        raise ConfigError.single(
            ConfigErrorCode.CK_CFG_003, f"provider terms: {where}: {first['msg']}",
            key=TERMS_FILE_KEY, source=source,
        ) from None  # fmt: skip


@lru_cache(maxsize=4)
def _shipped(path: Path) -> TermsDocument:
    return _parse(path.read_text(encoding="utf-8"), str(path))


def shipped_terms() -> TermsDocument:
    """The entries that ship with this release."""
    return _shipped(data_file("llm", "providers.yaml"))


def load_overrides(path: Path) -> TermsDocument:
    """The operator's own entries.

    Raises:
        ConfigError: CK-CFG-005 when the file cannot be read, CK-CFG-003 when it is not valid.
    """
    text, _ = read_bounded_text(path.expanduser(), max_bytes=MAX_CONFIG_BYTES, confine_to=None)
    return _parse(text, str(path))


def _matching(host: str, document: TermsDocument) -> ProviderTerms | None:
    """The entry of ``document`` for ``host``; one that names no hosts has the shipped entry's."""
    shipped = shipped_terms()
    for entries, base in ((document.presets, shipped.presets), (document.kinds, shipped.kinds)):
        for name, terms in entries.items():
            hosts = terms.hosts or (base[name].hosts if name in base else ())
            if any(fnmatch.fnmatchcase(host, pattern.lower()) for pattern in hosts):
                return terms
    return None


def terms_of(
    provider_id: str, provider: ProviderSettings, overrides: TermsDocument | None = None
) -> ProviderTerms | None:
    """The terms that apply to ``provider``, or ``None`` when nobody has read any.

    In order: the operator's entry for this provider id; an entry (the operator's first) that names
    the host; the operator's entry for the kind; the shipped entry of a kind that names no hosts.
    An operator's entry that names no hosts replaces the shipped one for the hosts that one names.
    A kind whose entry names hosts is not used for another host.
    """
    documents = [item for item in (overrides, shipped_terms()) if item is not None]
    if overrides is not None and provider_id in overrides.providers:
        return overrides.providers[provider_id]
    if provider.kind not in _OFFLINE and provider.host:
        for document in documents:
            if (found := _matching(provider.host.lower().rstrip("."), document)) is not None:
                return found
    kind = provider.kind.value
    if shipped_terms().kinds[kind].hosts:
        return None  # a vendor's terms, and this is not the vendor's host
    for document in documents:
        terms = document.kinds.get(kind)
        if terms is not None and not terms.hosts:
            return terms
    return None


_OWN_TIERS: Final = frozenset({TrustTier.LOCAL, TrustTier.PRIVATE})
# Part of the consent question, the list of providers, the attestation and the report (ADR-0019).
RUNS_A_COMMAND: Final = (
    "CodeKavach runs a command on this machine for this provider: the prompts it gives the command "
    "are checked and recorded, but it cannot see or limit what that command sends, or to whom"
)
_TRAINING: Final = {
    "no": "it does not train on them without your permission",
    "depends": "whether it trains on them depends on the service and your settings",
}
_ZERO_RETENTION: Final = {
    "agreement": "Zero retention is possible after approval",
    "self-service": "Zero retention can be switched on in your account",
    "depends": "Zero retention depends on the model and the settings of your account",
    "not-found": "Its page names no zero-retention programme",
}


def _kept(days: int | str) -> str:
    if days == 0:
        return "keeps no requests or answers"
    if isinstance(days, int):
        return f"keeps requests and answers for up to {days} days"
    return "keeps requests and answers for a time that depends on the service and the model"


def _facts(terms: ProviderTerms) -> list[str]:
    said = f"{terms.operator} {_kept(terms.retention_days)}"
    if terms.training in _TRAINING:
        said += f"; {_TRAINING[terms.training]}"
    sentences = [said]
    if terms.zero_retention in _ZERO_RETENTION:
        zero = _ZERO_RETENTION[terms.zero_retention]
        if terms.zero_retention_exclusions:
            zero += f"; not covered: {'; '.join(terms.zero_retention_exclusions)}"
        sentences.append(zero)
    return sentences


def _describe(provider: ProviderSettings, terms: ProviderTerms | None) -> list[str]:
    if provider.kind is not ProviderKind.CLI_BRIDGE:
        return _describe_recipient(provider, terms)
    if provider.host is None and provider.trust_tier in _OWN_TIERS and not _third_party(terms):
        where = "this machine" if provider.trust_tier is TrustTier.LOCAL else "your own server"
        declared = f"Your trust tier declares that it sends to {where}: what is kept is set there"
        return [RUNS_A_COMMAND, declared]
    return [RUNS_A_COMMAND, *_describe_recipient(provider, terms)]


def _describe_recipient(provider: ProviderSettings, terms: ProviderTerms | None) -> list[str]:
    command = provider.kind is ProviderKind.CLI_BRIDGE
    host = provider.host or ("whoever the command sends to" if command else "this provider")
    if provider.kind in _OFFLINE:
        return ["Answers on this machine; nothing is sent to a provider"]
    sentences = []
    if terms is not None and terms.aggregator:
        name = terms.operator[0].upper() + terms.operator[1:]
        sentences.append(
            f"Intermediary: {name} receives every payload in addition to the vendor of the "
            "model and is an additional data processor"
        )
    elif terms is not None and terms.hosting == "vendor":
        sentences.append(f"Hosted by {terms.operator}: payloads leave the machine")
    elif not provider.is_remote:
        if is_loopback_host(provider.host):
            return ["Runs on this machine; nothing is retained by a third party"]
        return [f"Runs at {host}, which your trust tier declares to be this machine"]
    elif provider.effective_trust_tier is TrustTier.PRIVATE:
        return [f"Your own server at {host}, as its trust tier says: what it keeps is set there"]
    else:
        sentences.append(f"Payloads leave the machine for {host}")
    if terms is not None and terms.checked is not None:
        sentences += _facts(terms)
    else:
        whose = terms.operator if terms is not None and terms.aggregator else host
        sentences.append(
            f"{NOT_VERIFIED}: read the retention and training terms of {whose} before you send code"
        )
    if terms is not None and terms.note:
        sentences.append(terms.note.rstrip("."))
    if provider.is_remote and provider.zero_retention:
        sentences.append("Your configuration declares zero retention for this provider")
    if terms is not None and terms.checked is not None:
        page = f": {terms.docs_url}" if terms.docs_url else ""
        sentences.append(f"Read on {terms.checked.isoformat()}{page}")
    return sentences


def _third_party(terms: ProviderTerms | None) -> bool:
    return terms is not None and terms.hosting in {"aggregator", "vendor"}


def overrides_of(settings: Settings) -> TermsDocument | None:
    """The operator's entries of ``settings``, when a file is named."""
    path = settings.llm.provider_terms_file
    return load_overrides(path) if path is not None else None


def describe_provider(
    provider_id: str, provider: ProviderSettings, settings: Settings
) -> tuple[str, dict[str, Any]]:
    """The sentences for people and the facts for programs about ``provider``.

    Raises:
        ConfigError: the operator's terms file cannot be used.
    """
    terms = terms_of(provider_id, provider, overrides_of(settings))
    # a third party receives payloads, whatever trust tier the operator wrote
    applies = provider.effective_trust_tier is TrustTier.PUBLIC or _third_party(terms)
    known = terms if applies else None
    facts = {
        "operator": terms.operator if terms is not None else None,
        "aggregator": known is not None and known.aggregator,
        # null when no third party is involved, so that there are no terms to check
        "verified": (known is not None and known.checked is not None) if applies else None,
        "retention_days": known.retention_days if known is not None else "unknown",
        "training": known.training if known is not None else "unknown",
        "zero_retention": known.zero_retention if known is not None else "unknown",
        "zero_retention_exclusions": list(known.zero_retention_exclusions) if known else [],
        "docs_url": known.docs_url if known is not None else None,
        "checked": known.checked.isoformat() if known is not None and known.checked else None,
    }
    return ". ".join(_describe(provider, terms)) + ".", facts


def recorded_provider(provider_id: str, settings: Settings) -> ProviderSettings | None:
    """The provider a stored scan names: as configured now, or as built in, or ``None``.

    A hosted preset counts as built in. One for a server on this machine does not: that the scan's
    payloads stayed here would be a guess once the provider is not configured any more.
    """
    provider = settings.llm.providers.get(provider_id)
    if provider is None and provider_id in BUILTIN_PROVIDERS:
        provider = builtin_provider(provider_id)
    if provider is None and provider_id in PRESETS:
        preset = ProviderSettings(preset=provider_id)  # type: ignore[call-arg]
        provider = preset if preset.is_remote else None
    if provider is None and provider_id in {kind.value for kind in _OFFLINE}:
        provider = ProviderSettings(kind=ProviderKind(provider_id))
    return provider


def recorded_tier(provider_id: str, settings: Settings) -> TrustTier:
    """The trust tier of the provider a stored scan names; ``public`` when it is not known here.

    The settings a scan is attested under need not select the provider it ran with, so the tier is
    read from the provider in the ledger and an unknown one is never called local.
    """
    provider = recorded_provider(provider_id, settings)
    return provider.effective_trust_tier if provider is not None else TrustTier.PUBLIC


def recipient_of(provider_id: str, settings: Settings) -> str | None:
    """Who received the payloads of a scan by ``provider_id``, for its attestation and report.

    ``None`` when they stayed on this machine. A command is always described, because where its
    payloads went is only what the operator says.
    """
    provider = recorded_provider(provider_id, settings)
    if provider is None:
        return (
            f"{NOT_VERIFIED}: the provider {provider_id} is not in the configuration any more, so "
            "who received the payloads is not known here."
        )
    try:
        text, facts = describe_provider(provider_id, provider, settings)
    except ConfigError:  # the file was valid when the settings were loaded
        return f"{NOT_VERIFIED}: the file named by {TERMS_FILE_KEY} cannot be used."
    said = provider.is_remote or provider.kind is ProviderKind.CLI_BRIDGE
    return text if said or facts["verified"] is not None else None


def retention_basis(provider_id: str, settings: Settings) -> RetentionBasis:
    """What the ledger records about retention by the recipient of a request."""
    provider = recorded_provider(provider_id, settings)
    if provider is None:
        return "unverified"
    try:
        terms = terms_of(provider_id, provider, overrides_of(settings))
    except ConfigError:  # the file was valid when the settings were loaded
        return "unverified"
    if not _third_party(terms):
        if not provider.is_remote:
            return "local"
        if provider.effective_trust_tier is TrustTier.PRIVATE:
            return "own_server"
    if provider.zero_retention:
        return "declared"
    return "vendor_terms" if terms is not None and terms.checked is not None else "unverified"


def intermediary_without_tier(settings: Settings) -> list[str]:
    """Providers the operator's file calls intermediaries and that count as local by address.

    An intermediary passes payloads on, so a loopback address says nothing about where they end.
    """
    overrides = overrides_of(settings)
    if overrides is None:
        return []
    return [
        provider_id
        for provider_id, provider in settings.llm.providers.items()
        if provider.enabled
        and provider.trust_tier is None
        and provider.kind not in _OFFLINE | AGGREGATOR_KINDS
        and is_loopback_host(provider.host)
        and (terms := terms_of(provider_id, provider, overrides)) is not None
        and terms.aggregator
    ]
