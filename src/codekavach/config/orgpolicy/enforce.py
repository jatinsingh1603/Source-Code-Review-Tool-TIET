"""Enforcing an organisation policy on the merged settings (ADR decisions D2, D7, E03-29).

Owning epic: E03.

Enforcement works on ``settings.model_dump(mode="json")`` so that the loader can re-validate the
result with every section validator. Some rules only ever tighten and are applied, never reported:
``privacy.min_level`` raises the floor, ``privacy.never_send`` adds globs, the rules of ``findings``
switch on the limits of ``[aggregate]``, and the rules of ``gate`` join those of ``gate.rules`` with
their origin, beside its limits (``apply_additions``). An entry that breaks such a limit does not
stop a scan: the finding counts and the report says why. Every other rule is a check
(``check_policy``): a configuration that breaks it is a violation, reported with the origin of the
offending value. Levels, booleans, provider ids, kinds and host names are printed; other free text
is not (CWE-532).

In ``enforcement = "clamp"`` mode (E03-30, ``clamp_policy``) clampable violations are fixed
instead: a level is raised to the floor, an extra allow-list is emptied, remote use or the GitHub
integration is switched off, a provider is disabled, or a locked key is set. Clamping only moves
a value in the stricter direction and never enables anything. A provider that the configuration
names as ``llm.default_provider`` or ``llm.local_provider`` is not clamped, because the operator
asked for it by name.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from codekavach.config.models.llm import ProviderKind, ProviderSettings, is_loopback_host
from codekavach.config.orgpolicy.model import OrgPolicy
from codekavach.core.models import PrivacyLevel, TrustTier

ALWAYS_ALLOWED_KINDS = frozenset({ProviderKind.MOCK.value, ProviderKind.REPLAY.value})
_MISSING = object()


@dataclass(frozen=True, slots=True)
class Violation:
    """One way in which settings break a policy rule."""

    key: str
    rule: str
    message: str
    clampable: bool
    clamp_to: Any = None


def _get(data: Mapping[str, Any], key: str) -> Any:
    node: Any = data
    for part in key.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return _MISSING
        node = node[part]
    return node


def _level(value: Any) -> PrivacyLevel | None:
    try:
        return PrivacyLevel(str(value).upper())
    except ValueError:
        return None


def locked_keys_of(policy: OrgPolicy) -> set[str]:
    """Keys that no layer can change while ``policy`` applies."""
    keys = set(policy.lock)
    if policy.privacy.min_level is not None:
        keys.add("privacy.min_level")
    if policy.llm.allow_remote is not None:
        keys.add("llm.allow_remote")
    if policy.integrations.allow_github is not None:
        keys.add("integrations.github.enabled")
    keys |= {f"aggregate.{name}" for name in _finding_limits(policy)}
    keys |= {f"gate.{name}" for name in _gate_limits(policy)}
    if policy.gate.require_level is not None:
        keys.add("gate.require_level")
    return keys


def _gate_limits(policy: OrgPolicy) -> dict[str, bool]:
    """The switches of ``[gate]`` that ``policy`` sets to their strict side."""
    strict = {"allow_decisions": False, "fail_on_blocked_payloads": True, "fail_on_ledger": True}
    return {name: value for name, value in strict.items() if getattr(policy.gate, name) is value}


def _tighter_gate(
    settings_data: Mapping[str, Any], policy: OrgPolicy
) -> tuple[dict[str, Any], set[str]]:
    """``[gate]`` with the rules of ``policy`` added and its limits switched on."""
    section = dict(settings_data.get("gate", {}))
    wanted: dict[str, Any] = _gate_limits(policy)
    asked = policy.gate.require_level
    current = _level(section.get("require_level"))
    if asked is not None and (current is None or not current.at_least(asked)):
        wanted["require_level"] = asked.value
    if policy.gate.rules:
        given = section.get("rules", [])
        owner = {"source": "policy", "owner": policy.organisation}
        rules = [{**rule.model_dump(mode="json"), **owner} for rule in policy.gate.rules]
        wanted["rules"] = [*given, *(rule for rule in rules if rule not in given)]
    changed = {name for name, value in wanted.items() if section.get(name) != value}
    return {**section, **wanted}, {f"gate.{name}" for name in changed}


def _finding_limits(policy: OrgPolicy) -> dict[str, bool | int]:
    """The limits of ``[aggregate]`` that ``policy`` asks for; the names are the same in both."""
    asked = policy.findings.model_dump(exclude_none=True, exclude={"approve_dismissals_from"})
    return {name: value for name, value in asked.items() if value is not False}


def _tighter_findings(
    settings_data: Mapping[str, Any], policy: OrgPolicy
) -> tuple[dict[str, Any], set[str]]:
    """``[aggregate]`` with the limits of ``policy``; of two longest times the shorter one."""
    section = dict(settings_data.get("aggregate", {}))
    changed: set[str] = set()
    for name, asked in _finding_limits(policy).items():
        current = section.get(name)
        value = asked if name != "max_suppression_days" or current is None else min(current, asked)
        if value != current:
            section[name] = value
            changed.add(f"aggregate.{name}")
    return section, changed


def apply_additions(
    settings_data: Mapping[str, Any], policy: OrgPolicy
) -> tuple[dict[str, Any], set[str]]:
    """Raise the floor, add never-send globs and set the limits on suppressions.

    Returns new data and the keys that changed.
    """
    privacy = dict(settings_data.get("privacy", {}))
    changed: set[str] = set()
    floor = policy.privacy.min_level
    current = _level(privacy.get("min_level"))
    if floor is not None and (current is None or not current.at_least(floor)):
        privacy["min_level"] = floor.value
        changed.add("privacy.min_level")
    globs = policy.privacy.never_send or []
    existing = list(privacy.get("never_send", []))
    missing = [glob for glob in globs if glob not in existing]
    if missing:
        privacy["never_send"] = [*existing, *missing]
        changed.add("privacy.never_send")
    aggregate, limited = _tighter_findings(settings_data, policy)
    gate, gated = _tighter_gate(settings_data, policy)
    changed |= limited | gated
    if not changed:
        return dict(settings_data), changed
    tighter = {"privacy": privacy, "aggregate": aggregate, "gate": gate}
    return {**settings_data, **tighter}, changed


def _level_rules(data: Mapping[str, Any], policy: OrgPolicy, name: str) -> list[Violation]:
    found: list[Violation] = []
    floor = policy.privacy.min_level
    if floor is not None:
        level = _level(_get(data, "privacy.level"))
        if level is not None and not level.at_least(floor):
            found.append(
                Violation(
                    "privacy.level",
                    "privacy.min_level",
                    f"organisation policy '{name}' requires privacy.level to be at least "
                    f"{floor} (configured: {level})",
                    clampable=True,
                    clamp_to=floor.value,
                )
            )
        paths = _get(data, "privacy.paths")
        for index, rule in enumerate(paths if isinstance(paths, list) else []):
            rule_level = _level(rule.get("level")) if isinstance(rule, Mapping) else None
            if rule_level is not None and not rule_level.at_least(floor):
                found.append(
                    Violation(
                        f"privacy.paths[{index}].level",
                        "privacy.min_level",
                        f"organisation policy '{name}' requires privacy.paths[{index}].level to "
                        f"be at least {floor} (configured: {rule_level})",
                        clampable=True,
                        clamp_to=floor.value,
                    )
                )
    for tier, minimum in (policy.privacy.min_level_by_tier or {}).items():
        key = f"privacy.provider_tier_levels.{TrustTier(tier).value}"
        configured = _level(_get(data, key))
        if configured is None or not configured.at_least(minimum):
            found.append(
                Violation(
                    key,
                    "privacy.min_level_by_tier",
                    f"organisation policy '{name}' requires {key} to be at least {minimum} "
                    f"(configured: {configured or 'unset'})",
                    clampable=True,
                    clamp_to=minimum.value,
                )
            )
    extra = _get(data, "privacy.public_allowlist_extra")
    if policy.privacy.forbid_allowlist_extra and isinstance(extra, list) and extra:
        found.append(
            Violation(
                "privacy.public_allowlist_extra",
                "privacy.forbid_allowlist_extra",
                f"organisation policy '{name}' forbids privacy.public_allowlist_extra "
                f"({len(extra)} entries configured)",
                clampable=True,
                clamp_to=[],
            )
        )
    return found


def _enabled_providers(data: Mapping[str, Any]) -> list[tuple[str, ProviderSettings]]:
    providers = _get(data, "llm.providers")
    result = []
    for provider_id, raw in providers.items() if isinstance(providers, Mapping) else ():
        provider = ProviderSettings.model_validate(raw)
        if provider.enabled:
            result.append((str(provider_id), provider))
    return result


def _llm_rules(data: Mapping[str, Any], policy: OrgPolicy, name: str) -> list[Violation]:
    rules = policy.llm
    found: list[Violation] = []
    if rules.allow_remote is False and _get(data, "llm.allow_remote") is True:
        found.append(
            Violation(
                "llm.allow_remote",
                "llm.allow_remote",
                f"organisation policy '{name}' forbids remote providers (llm.allow_remote: true)",
                clampable=True,
                clamp_to=False,
            )
        )
    allowed_hosts = {host.lower() for host in rules.allowed_base_url_hosts or []}
    for provider_id, provider in _enabled_providers(data):
        key = f"llm.providers.{provider_id}"
        kind = str(provider.kind)
        if kind in ALWAYS_ALLOWED_KINDS:
            continue
        if rules.allowed_kinds is not None and kind not in {str(k) for k in rules.allowed_kinds}:
            found.append(
                Violation(
                    f"{key}.kind",
                    "llm.allowed_kinds",
                    f"organisation policy '{name}' does not allow provider kind {kind} "
                    f"({provider_id})",
                    clampable=True,
                    clamp_to=False,
                )
            )
        if rules.allowed_providers and provider_id not in rules.allowed_providers:
            found.append(
                Violation(
                    key,
                    "llm.allowed_providers",
                    f"organisation policy '{name}' does not allow provider '{provider_id}'",
                    clampable=True,
                    clamp_to=False,
                )
            )
        # The host decides, not the trust tier: a tier is what the configuration says of itself.
        if rules.allowed_base_url_hosts is not None and not is_loopback_host(provider.host):
            host = (provider.host or "").lower()  # base_url, or the vendor's own endpoint
            if not host:
                what = (
                    "it runs a command, which names no host that can be checked"
                    if provider.kind is ProviderKind.CLI_BRIDGE
                    else "set base_url explicitly so that the host can be checked"
                )
                found.append(
                    Violation(
                        f"{key}.base_url",
                        "llm.allowed_base_url_hosts",
                        f"organisation policy '{name}' restricts provider hosts; provider "
                        f"'{provider_id}': {what}",
                        clampable=True,
                        clamp_to=False,
                    )
                )
            elif host not in allowed_hosts:
                found.append(
                    Violation(
                        f"{key}.base_url",
                        "llm.allowed_base_url_hosts",
                        f"organisation policy '{name}' does not allow host {host} "
                        f"(provider '{provider_id}')",
                        clampable=True,
                        clamp_to=False,
                    )
                )
    return found


def _integration_rules(data: Mapping[str, Any], policy: OrgPolicy, name: str) -> list[Violation]:
    rules = policy.integrations
    found: list[Violation] = []
    enabled = _get(data, "integrations.github.enabled") is True
    if rules.allow_github is False and enabled:
        found.append(
            Violation(
                "integrations.github.enabled",
                "integrations.allow_github",
                f"organisation policy '{name}' forbids the GitHub integration",
                clampable=True,
                clamp_to=False,
            )
        )
    if rules.allowed_github_api_hosts is not None and enabled:
        api_url = _get(data, "integrations.github.api_url")
        host = (urlsplit(str(api_url)).hostname or "").lower() if api_url is not _MISSING else ""
        if host not in {h.lower() for h in rules.allowed_github_api_hosts}:
            found.append(
                Violation(
                    "integrations.github.api_url",
                    "integrations.allowed_github_api_hosts",
                    f"organisation policy '{name}' does not allow GitHub API host {host}",
                    clampable=False,
                )
            )
    return found


def _lock_rules(data: Mapping[str, Any], policy: OrgPolicy, name: str) -> list[Violation]:
    found: list[Violation] = []
    for key, locked in policy.lock.items():
        value = _get(data, key)
        if value is _MISSING or value != locked:
            found.append(
                Violation(
                    key,
                    "lock",
                    f"organisation policy '{name}' locks {key}; the configured value differs",
                    clampable=True,
                    clamp_to=locked,
                )
            )
    return found


def check_policy(settings_data: Mapping[str, Any], policy: OrgPolicy) -> list[Violation]:
    """Every violation of ``policy`` by ``settings_data`` (a dumped ``Settings``), in rule order."""
    name = policy.organisation
    return [
        *_level_rules(settings_data, policy, name),
        *_llm_rules(settings_data, policy, name),
        *_integration_rules(settings_data, policy, name),
        *_lock_rules(settings_data, policy, name),
    ]


# --- clamp mode (E03-30) ---------------------------------------------------------------------

_PATH_INDEX = re.compile(r"^(?P<name>[^\[\]]+)\[(?P<index>\d+)\]$")


@dataclass(frozen=True, slots=True)
class Clamp:
    """One value a clamp-mode policy changed: the violation and the key and value it set."""

    violation: Violation
    key: str
    value: Any


@dataclass(frozen=True, slots=True)
class PolicyOutcome:
    """The result of applying one policy in its own mode."""

    data: dict[str, Any]
    remaining: list[Violation]
    changed: set[str]
    clamps: list[Clamp]


def _set(data: dict[str, Any], key: str, value: Any) -> dict[str, Any]:
    """A copy of ``data`` with ``key`` (dotted, ``name[i]`` for list items) set to ``value``."""
    parts = key.split(".")
    head, rest = parts[0], ".".join(parts[1:])
    match = _PATH_INDEX.match(head)
    copy = dict(data)
    if match:
        items = list(copy.get(match["name"], []))
        index = int(match["index"])
        items[index] = _set(dict(items[index]), rest, value) if rest else value
        copy[match["name"]] = items
        return copy
    if not rest:
        copy[head] = value
        return copy
    child = copy.get(head)
    copy[head] = _set(dict(child) if isinstance(child, Mapping) else {}, rest, value)
    return copy


def _provider_of(key: str) -> str | None:
    parts = key.split(".")
    if len(parts) >= 3 and parts[0] == "llm" and parts[1] == "providers":
        return parts[2]
    return None


def _clamp_target(data: Mapping[str, Any], violation: Violation) -> tuple[str, Any] | None:
    """The key and value that make ``violation`` go away, or None when it cannot be clamped."""
    if not violation.clampable:
        return None
    provider_id = _provider_of(violation.key)
    if provider_id is None:
        return violation.key, violation.clamp_to
    named = {_get(data, "llm.default_provider"), _get(data, "llm.local_provider")}
    if provider_id in named | set(_get(data, "llm.consensus_models") or ()):
        return None  # the operator asked for this provider by name: disabling it would be a lie
    return f"llm.providers.{provider_id}.enabled", False


def clamp_policy(settings_data: Mapping[str, Any], policy: OrgPolicy) -> PolicyOutcome:
    """Apply ``policy`` in its own mode: additions always, then clamps in ``clamp`` mode.

    Clamping only moves a value in the stricter direction or disables a provider or the GitHub
    integration; it never enables anything. ``remaining`` lists the violations left afterwards:
    every violation in ``reject`` mode, and the non-clampable ones in ``clamp`` mode.
    """
    data, changed = apply_additions(settings_data, policy)
    violations = check_policy(data, policy)
    if policy.enforcement != "clamp":
        return PolicyOutcome(data, violations, changed, [])
    clamps: list[Clamp] = []
    for violation in violations:
        target = _clamp_target(data, violation)
        if target is None:
            continue
        key, value = target
        if _get(data, key) != value:
            data = _set(data, key, value)
            changed.add(key)
        clamps.append(Clamp(violation, key, value))
    return PolicyOutcome(data, check_policy(data, policy), changed, clamps)


def apply_policy(
    settings_data: Mapping[str, Any], policy: OrgPolicy
) -> tuple[dict[str, Any], list[Violation], set[str]]:
    """New data, the violations that remain, and the keys that changed (see ``clamp_policy``)."""
    outcome = clamp_policy(settings_data, policy)
    return outcome.data, outcome.remaining, outcome.changed


def clamp_message(clamp: Clamp) -> str:
    """The warning text of one clamp: ``...; clamped to L3 (configured: L2)``."""
    value = clamp.value
    shown = "disabled" if value is False and clamp.key.endswith(".enabled") else _show(value)
    message = clamp.violation.message
    configured = message.rfind(" (configured: ")
    if configured != -1 and message.endswith(")"):
        return f"{message[:configured]}; clamped to {shown}{message[configured:]}"
    return f"{message}; clamped to {shown}"


def _show(value: Any) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if value == []:
        return "an empty list"
    return str(value)
