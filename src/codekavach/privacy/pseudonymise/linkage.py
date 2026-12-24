"""Pseudonym link modes and a deterministic linkability measure (E26-01).

Owning epic: E26.

This module owns the vocabulary of ``privacy.pseudonym.link_mode``, the salt each mode uses and
the measurement of what each mode costs in linkability. The policy package (E25) only reads the
effective setting when it resolves a level; it has no second implementation of any of this.

The three modes and the salt each one uses, once, here:

``per_scan`` (the default)
    The salt of the scan, fresh for every new scan (``ScanSalt.generate`` at the command line).
    One generator for the whole scan: stable pseudonyms within the scan, a working verdict cache
    and cross-slice reasoning, and full linkability of the payloads of one scan at the provider.
``per_engagement``
    The persistent per-project salt kept sealed in the vault header (``Vault.salt``, salt mode
    ``project`` of ``vault.salt.get_or_create_salt``). One name keeps one pseudonym in every scan
    of the project, so the provider can also link the requests of different scans: the most
    linkable of the three, and the one longitudinal comparisons need.
``per_request``
    ``HMAC-SHA256(salt, f"{scan_id}:{request_id}")`` on top of the scan's salt, a fresh generator
    per payload whose numbers continue after the ones the scan already used, so no pseudonym
    occurs in two payloads and every verdict still restores from the scan's vault.

``salt_for`` raises instead of returning the undecorated salt when ``per_request`` is asked for
without a request id: a silent fallback would quietly restore full linkability.

``measure_linkability`` is an upper bound that needs no model, not an attacker: see its docstring.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal

from codekavach.core.models import SanitisedPayload
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.pseudonymise.generator import PseudonymKind, canonical, without_roles

SaltMode = Literal["project", "scan"]

_TOKEN: Final = re.compile(
    r"\b(?:" + "|".join(kind.value for kind in PseudonymKind) + r")_[1-9][0-9]*\b"
)


class LinkMode(StrEnum):
    """The values of ``privacy.pseudonym.link_mode``."""

    PER_SCAN = "per_scan"
    PER_REQUEST = "per_request"
    PER_ENGAGEMENT = "per_engagement"


SALT_MODES: Final[dict[LinkMode, SaltMode]] = {
    LinkMode.PER_SCAN: "scan",
    LinkMode.PER_REQUEST: "scan",
    LinkMode.PER_ENGAGEMENT: "project",
}
"""The salt mode of the single existing salt accessor that each link mode starts from."""


def request_nonce(scan_id: str, request_id: str) -> bytes:
    """The bytes a per-request salt is derived with: ``f"{scan_id}:{request_id}"``."""
    if not request_id:
        raise ValueError("a per-request salt needs a request id")
    return f"{scan_id}:{request_id}".encode()


def salt_for(
    mode: LinkMode | str,
    *,
    project_salt: ScanSalt,
    scan_id: str,
    request_id: str | None = None,
) -> ScanSalt:
    """The salt the pseudonym generator of ``mode`` uses.

    ``project_salt`` is the salt the mode starts from (``SALT_MODES``): the scan's own for
    ``per_scan`` and ``per_request``, the vault's project salt for ``per_engagement``.

    Raises:
        ValueError: ``per_request`` without a ``request_id``; never a fallback.
    """
    link = LinkMode(mode)
    if link is not LinkMode.PER_REQUEST:
        return project_salt
    if request_id is None:
        raise ValueError("per_request needs a request id; the scan salt is not a fallback")
    mac = hmac.new(project_salt.reveal(), request_nonce(scan_id, request_id), hashlib.sha256)
    return ScanSalt(mac.digest())


def requires_fresh_mappings(mode: LinkMode | str) -> bool:
    """True when every request gets pseudonyms of its own, so cached verdicts cannot match."""
    return LinkMode(mode) is LinkMode.PER_REQUEST


@dataclass(frozen=True, slots=True)
class LinkabilityReport:
    """How joinable the payloads of one scan are on their pseudonyms.

    ``shared_fraction``
        Pseudonyms occurring in at least two payloads, over distinct pseudonyms.
    ``linked_pairs`` and ``linked_pair_fraction``
        Payload pairs sharing at least one pseudonym, as a count and over all pairs.
    ``co_occurrences``
        Distinct unordered pseudonym pairs that appear together in a payload and of which at
        least one also occurs in another payload: the edges an observer can join into a larger
        graph, the deterministic proxy for reconstructible call edges. A pair seen only inside a
        single payload whose pseudonyms occur nowhere else joins nothing and is not counted.
    """

    payloads: int
    pseudonyms: int
    shared_fraction: float
    linked_pairs: int
    linked_pair_fraction: float
    co_occurrences: int


def pseudonyms_in(text: str) -> frozenset[str]:
    """The pseudonym tokens of ``text`` (``fn_3``, ``var_12``...), role hints ignored."""
    return frozenset(_TOKEN.findall(without_roles(canonical(text))))


def measure_linkability(payloads: Sequence[SanitisedPayload]) -> LinkabilityReport:
    """The linkability figures of ``payloads``, the payloads of one scan."""
    return linkability_of_token_sets([pseudonyms_in(p.text.expose()) for p in payloads])


def linkability_of_token_sets(sets: Sequence[Iterable[str]]) -> LinkabilityReport:
    """``measure_linkability`` over the pseudonym sets of the payloads, for tests and tools."""
    tokens = [frozenset(item) for item in sets]
    seen_in: dict[str, int] = {}
    for found in tokens:
        for token in found:
            seen_in[token] = seen_in.get(token, 0) + 1
    shared = {token for token, count in seen_in.items() if count >= 2}
    pairs = list(itertools.combinations(tokens, 2))
    linked = sum(1 for a, b in pairs if a & b)
    edges = {
        (x, y)
        for found in tokens
        for x, y in itertools.combinations(sorted(found), 2)
        if x in shared or y in shared
    }
    return LinkabilityReport(
        payloads=len(tokens),
        pseudonyms=len(seen_in),
        shared_fraction=len(shared) / len(seen_in) if seen_in else 0.0,
        linked_pairs=linked,
        linked_pair_fraction=linked / len(pairs) if pairs else 0.0,
        co_occurrences=len(edges),
    )
