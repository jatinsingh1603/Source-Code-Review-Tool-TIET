"""Where a provider's requests go, and whether the settings permit it (ADR-0012).

Owning epic: E12 (used by E03, E05, E22 and E32).

One rule, used by the egress guard, the transport, the configuration checks and every message
about a refused endpoint, so that they cannot disagree. It reads the settings only: no DNS lookup
and no connection. The transport adds what needs the network (which addresses the name resolves
to) before it sends.

* **https** to a host that is on ``privacy.egress.provider_host_allowlist`` or that belongs to the
  unchanged endpoint of a preset. A provider without a ``base_url`` uses its vendor's fixed
  endpoint (``ProviderSettings.endpoint``), and that host must be listed like any other. A
  ``local`` tier does not change this: only a loopback host needs no entry, and the transport
  refuses a local provider whose name resolves to a public address.
* **plain http** to the machine itself for a local provider. To any other host only when all four
  hold: ``allow_insecure_http = true``, the host is on the allow-list, ``trust_tier`` is written
  out as ``private`` or ``local``, and the address is private or loopback.
* **An address instead of a name** only for a provider whose tier is ``local`` or written out as
  ``private``, and only an address in a private range.
"""

from collections.abc import Sequence
from enum import StrEnum
from typing import Final
from urllib.parse import urlsplit

from codekavach.config.models.llm import (
    AGGREGATOR_KINDS,
    PRESETS,
    ProviderKind,
    ProviderSettings,
    is_address_literal,
    is_loopback_host,
    is_private_host,
)
from codekavach.core.models import TrustTier

ALLOWLIST_KEY: Final = "privacy.egress.provider_host_allowlist"
_EXPLICIT_TIERS: Final = frozenset({TrustTier.PRIVATE, TrustTier.LOCAL})
_NO_ENDPOINT_KINDS: Final = frozenset({ProviderKind.MOCK, ProviderKind.REPLAY})


class EndpointProblem(StrEnum):
    """Why the settings do not permit an endpoint; the transport refuses with the same words."""

    SCHEME = "scheme_not_allowed"
    HOST = "host_not_allowed"
    IP_LITERAL = "ip_literal_not_allowed"


def host_allowed(host: str | None, allowlist: Sequence[str]) -> bool:
    """True when ``allowlist`` names ``host`` (``*.example.com`` matches subdomains only).

    The list is default-deny: an empty list allows no remote host, and an unknown host is never
    allowed.
    """
    if host is None:
        return False
    name = host.lower().rstrip(".")
    for entry in allowlist:
        pattern = entry.lower()
        if pattern.startswith("*."):
            if name.endswith(pattern[1:]) and len(name) > len(pattern) - 1:
                return True
        elif name == pattern:
            return True
    return False


def target_problem(
    scheme: str, host: str, provider: ProviderSettings, allowlist: Sequence[str]
) -> EndpointProblem | None:
    """Why ``provider`` may not send to ``scheme://host``, or ``None`` when it may."""
    tier = provider.effective_trust_tier
    local = tier is TrustTier.LOCAL
    literal = is_address_literal(host)
    if literal and (tier not in _EXPLICIT_TIERS or not is_private_host(host)):
        return EndpointProblem.IP_LITERAL
    if scheme == "http":
        return _http_problem(host, provider, allowlist, literal=literal, local=local)
    if scheme != "https":
        return EndpointProblem.SCHEME
    if local and is_loopback_host(host):
        return None
    if host_allowed(host, allowlist) or host == provider.preset_host:
        return None
    return EndpointProblem.HOST


def _http_problem(
    host: str, provider: ProviderSettings, allowlist: Sequence[str], *, literal: bool, local: bool
) -> EndpointProblem | None:
    if local and is_loopback_host(host):
        return None
    if not provider.allow_insecure_http or provider.trust_tier not in _EXPLICIT_TIERS:
        return EndpointProblem.SCHEME
    if literal and not is_private_host(host):
        return EndpointProblem.IP_LITERAL
    return None if host_allowed(host, allowlist) else EndpointProblem.HOST


def endpoint_problem(
    provider: ProviderSettings, allowlist: Sequence[str]
) -> EndpointProblem | None:
    """Why ``provider`` cannot be reached under these settings, or ``None`` when it can.

    ``mock`` and ``replay`` have no endpoint and therefore no problem. Neither has a
    ``cli-bridge`` entry without a ``base_url``: what its command contacts is not known here, which
    is why ``llm.allow_command_providers`` guards the kind. Any other provider without an endpoint
    is not reachable.
    """
    if provider.kind in _NO_ENDPOINT_KINDS:
        return None
    if provider.kind is ProviderKind.CLI_BRIDGE and provider.base_url is None:
        return None
    parts = urlsplit(provider.endpoint or "")
    if not provider.host:
        return EndpointProblem.HOST if provider.is_remote else None
    return target_problem(parts.scheme, provider.host, provider, allowlist)


def _preset(provider: ProviderSettings) -> str:
    """The other way to use a vendor's own endpoint: a preset, whose host ships with the release."""
    name = provider.kind.value
    preset = PRESETS.get(name)
    if preset is None or preset.base_url is None or provider.preset is not None:
        return ""
    same = (provider.endpoint or "").rstrip("/") == preset.base_url.rstrip("/")
    return f', or set preset = "{name}" on the provider' if same else ""


def endpoint_hint(problem: EndpointProblem, provider_id: str, provider: ProviderSettings) -> str:
    """What to change so that ``provider`` can be reached; names settings and the host only."""
    key = f"llm.providers.{provider_id}"
    host = provider.host or "?"
    if provider.kind in AGGREGATOR_KINDS and is_loopback_host(host) and not provider.trust_tier:
        return (
            f"a gateway passes payloads on, so its address does not make it local: set "
            f'{key}.trust_tier = "local" only when every model behind it runs on this machine, '
            f'otherwise "private" with {key}.allow_insecure_http = true and "{host}" on '
            f"{ALLOWLIST_KEY}"
        )
    if problem is EndpointProblem.HOST:
        return f'add "{host}" to {ALLOWLIST_KEY} to permit sending to this host{_preset(provider)}'
    if problem is EndpointProblem.IP_LITERAL:
        return (
            f"{key}.base_url is an address: use the host name, or set "
            f'{key}.trust_tier = "private" for an address in a private range'
        )
    return (
        f"use https in {key}.base_url; for a server on your own network set "
        f'{key}.allow_insecure_http = true and {key}.trust_tier = "private", and add '
        f'"{host}" to {ALLOWLIST_KEY}'
    )
