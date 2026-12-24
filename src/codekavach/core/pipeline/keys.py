"""Artefact keys: the shared vocabulary through which stages are wired together.

Owning epic: E04.

The orchestrator derives execution order from ``requires`` and ``provides`` only, so every epic
imports the well-known keys from here instead of inventing its own spelling.

=====================  ======================  ==========================  =====================
Key                    Constant                Produced by                 Notes
=====================  ======================  ==========================  =====================
``scan.target``        ``TARGET``              runner (E04-16)             ``{"target": ...}``
``files``              ``FILES``               ingest (E06)                raw code
``languages``          ``LANGUAGES``           ingest (E06)
``ingest.coverage``    ``INGEST_COVERAGE``     ingest (E06-03)             counts and notes
``ingest.change_set``  ``CHANGE_SET``          ingest (ADR-0030)           base and changed lines
``scan.inventory``     ``INVENTORY``           ingest (E06-02)             totals and git revision
``ast``                ``AST``                 parse (E07)                 transient, raw code
``symbols``            ``SYMBOLS``             parse (E07)                 raw code
``callgraph``          ``CALL_GRAPH``          parse (E07)                 raw code
``rules.coverage``     ``RULES_COVERAGE``      analyse-rules (E16)         language names
``taint.coverage``     ``TAINT_COVERAGE``      analyse-taint (E17-03)      counts only
``taint.reachable``    ``REACHABLE``           analyse-taint (issue 247)   raw code
``taint.effects``      ``TAINT_EFFECTS``       analyse-taint (E17-03)      raw code
``authz.map``          ``AUTHZ_MAP``           analyse-authz (E17)         raw code, local only
``analysis.base``      ``BASE_ANALYSIS``       analyse-base (ADR-0030)     raw, never sent
``candidates.raw``     ``CANDIDATES_RAW``      analyse-* (E14 to E20)      multi-provider
``candidates``         ``CANDIDATES``          aggregate (E21)             raw code
``aggregate.decisions`` ``DECISIONS``          aggregate (ADR-0029)        raw, never sent
``slices``             ``SLICES``              privacy-prepare (E13-02)    raw code
``payloads.sanitised`` ``PAYLOADS_SANITISED``  privacy-prepare (E25)       sanitised
``discovery.plan``     ``DISCOVERY_PLAN``      privacy-prepare (247)       raw code
``discovery.payloads``  ``DISCOVERY_PAYLOADS``  privacy-prepare (247)       sanitised
``authz.asked``        ``AUTHZ_ASKED``         privacy-prepare (E17)       raw code
``authz.payloads``     ``AUTHZ_PAYLOADS``      privacy-prepare (E17)       sanitised
``privacy.facts``      ``FACT_RECORDS``        privacy-prepare (E27-02)    raw, L4 fact index
``privacy.disclosure``  ``DISCLOSURE``           privacy-prepare (E13-03)    metadata
``payloads.index``      ``PAYLOAD_INDEX``       privacy-prepare (E13-03)    metadata
``payloads.hints``      ``REVIEW_HINTS``        privacy-prepare (E23-03)    metadata, never sent
``privacy.policy``      ``POLICY_DECISIONS``    privacy-prepare (E25-03)    metadata, path-free
``privacy.context``    ``CONTEXT_SERVICE``     privacy-prepare (E23-03)    transient, raw code
``verdicts.raw``       ``VERDICTS_RAW``        llm-review (E23)            pseudonym space
``discovery.raw``      ``DISCOVERY_RAW``       llm-review (247)            pseudonym space
``authz.raw``          ``AUTHZ_RAW``           llm-review (E17)            pseudonym space
``discovery``          ``DISCOVERY``           restore (247)               raw code
``verdicts.restored``  ``VERDICTS_RESTORED``   restore (E10)
``verdicts.checks``    ``VERDICT_CHECKS``      verify (247)
``slices.expanded``    ``EXPANDED_SLICES``     restore (E23-03)            raw code
``payloads.expanded``  ``EXPANDED_INDEX``      restore (E23-03)            metadata
``privacy.disclosed``  ``DISCLOSED``           restore (E23-03)            metadata, final
``findings``           ``FINDINGS``            rate (E29)
``scan.summary``       ``SCAN_SUMMARY``        rate (E29)
``report.outputs``     ``REPORT_OUTPUTS``      report (E30, E31)
``sync.result``        ``SYNC_RESULT``         sync (E34)
``scan.manifest``      ``MANIFEST``            orchestrator (E04)
``scan.record``        ``SCAN_RECORD``         runner (E04-16)             final ``Scan``
=====================  ======================  ==========================  =====================

The vocabulary is open: a plugin may use any key matching ``KEY_PATTERN`` (at most 64
characters). For a key that is not multi-provider, at most one stage in a plan may provide it; a
multi-provider key collects one part per provider, read in part-name order.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from codekavach.core.pipeline.stage import MAX_KEY_LENGTH, StageCategory, StageInfo

TARGET: Final = "scan.target"
FILES: Final = "files"
LANGUAGES: Final = "languages"
INGEST_COVERAGE: Final = "ingest.coverage"
INVENTORY: Final = "scan.inventory"
# A change scan: what differs from the base, what the analysers found in the base, and which
# suppressions and baseline entries met a candidate, with the words that justify them.
CHANGE_SET: Final = "ingest.change_set"
BASE_ANALYSIS: Final = "analysis.base"
DECISIONS: Final = "aggregate.decisions"
AST: Final = "ast"
SYMBOLS: Final = "symbols"
CALL_GRAPH: Final = "callgraph"
RULES_COVERAGE: Final = "rules.coverage"
TAINT_COVERAGE: Final = "taint.coverage"
# Discovery (issue 247): the functions an entry point reaches, those of them the privacy layer chose
# to show the model where no rule fired, and what the model suggested about them. Kept apart from
# the candidates and the verdicts, so a suggestion can never be read as a finding.
REACHABLE: Final = "taint.reachable"
TAINT_EFFECTS: Final = "taint.effects"
DISCOVERY_PLAN: Final = "discovery.plan"
DISCOVERY_PAYLOADS: Final = "discovery.payloads"
DISCOVERY_RAW: Final = "discovery.raw"
DISCOVERY: Final = "discovery"
# The access-control map (E17): route texts and the names of handlers and guards. It is shown on
# this computer and in the report annex; no integration reads it and the model never sees it. With
# the authz task on, the model is asked about unclear routes in stand-ins: ``authz.asked`` says
# which routes those were, ``authz.payloads`` is what may leave and ``authz.raw`` what came back.
AUTHZ_MAP: Final = "authz.map"
AUTHZ_ASKED: Final = "authz.asked"
AUTHZ_PAYLOADS: Final = "authz.payloads"
AUTHZ_RAW: Final = "authz.raw"
CANDIDATES_RAW: Final = "candidates.raw"
CANDIDATES: Final = "candidates"
SLICES: Final = "slices"
FACT_RECORDS: Final = "privacy.facts"
PAYLOADS_SANITISED: Final = "payloads.sanitised"
# The context rounds of the review (E23-03). The service object lives in memory only; the restore
# stage writes what the rounds produced, in the order they ran: the slice and the stub of every
# further payload, and the disclosure figures with the rounds counted.
CONTEXT_SERVICE: Final = "privacy.context"
EXPANDED_SLICES: Final = "slices.expanded"
EXPANDED_INDEX: Final = "payloads.expanded"
DISCLOSED: Final = "privacy.disclosed"
VERDICTS_RAW: Final = "verdicts.raw"
DISCLOSURE: Final = "privacy.disclosure"
PAYLOAD_INDEX: Final = "payloads.index"
# How much review each payload is worth (engine severity, taint path); read by llm-review to decide
# how many requests to make, and never part of a prompt.
REVIEW_HINTS: Final = "payloads.hints"
POLICY_DECISIONS: Final = "privacy.policy"
VERDICTS_RESTORED: Final = "verdicts.restored"
# What the verify stage could confirm of each answer: codes and places, never the model's text.
VERDICT_CHECKS: Final = "verdicts.checks"
FINDINGS: Final = "findings"
SCAN_SUMMARY: Final = "scan.summary"
# Written by the orchestrator, never by a stage (E04-20); consumers use optional_requires.
ITEM_FAILURES: Final = "scan.item_failures"
REPORT_OUTPUTS: Final = "report.outputs"
SYNC_RESULT: Final = "sync.result"
MANIFEST: Final = "scan.manifest"
SCAN_RECORD: Final = "scan.record"

# Artefacts that contain or point at client code in the clear, and those produced by the privacy
# layer; E04-13 checks that an LLM stage reads only the latter (pipeline-level support for I2).
# ``slices`` is the original ``CodeSlice`` per candidate, kept so that ``privacy inspect`` (E05-16)
# can show it beside the payload; being in this set is what keeps an LLM stage from reading it.
# ``privacy.facts`` holds, for each L4 payload, where every fact came from (file and line).
RAW_CODE_KEYS: Final = frozenset(
    {
        FILES,
        INVENTORY,  # a branch name can name a client or a ticket
        CHANGE_SET,
        BASE_ANALYSIS,
        DECISIONS,  # a justification is written by a person, in words
        AST,
        SYMBOLS,
        CALL_GRAPH,
        REACHABLE,
        TAINT_EFFECTS,
        AUTHZ_MAP,
        AUTHZ_ASKED,
        DISCOVERY_PLAN,
        CANDIDATES_RAW,
        CANDIDATES,
        SLICES,
        EXPANDED_SLICES,
        FACT_RECORDS,
        CONTEXT_SERVICE,
    }
)
SANITISED_KEYS: Final = frozenset(
    {PAYLOADS_SANITISED, VERDICTS_RAW, DISCOVERY_PAYLOADS, DISCOVERY_RAW, AUTHZ_PAYLOADS, AUTHZ_RAW}
)

DEFAULT_STAGE_ORDER: Final[tuple[str, ...]] = (
    "ingest",
    "parse",
    "analyse",
    "aggregate",
    "privacy-prepare",
    "llm-review",
    "restore",
    "verify",
    "rate",
    "report",
    "sync",
)
CATEGORY_BY_DEFAULT_NAME: Final[Mapping[str, StageCategory]] = MappingProxyType(
    {name: StageCategory(name) for name in DEFAULT_STAGE_ORDER}
)

KEY_PATTERN: Final = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
MULTI_PROVIDER_KEYS: Final = frozenset({CANDIDATES_RAW})
PARTS_SUFFIX: Final = ".parts"

_KEY = re.compile(KEY_PATTERN)


def is_valid_key(key: str) -> bool:
    """True for a dotted lower-case key of at most 64 characters (no separators, no ``..``)."""
    return len(key) <= MAX_KEY_LENGTH and _KEY.fullmatch(key) is not None


def is_multi_provider(key: str) -> bool:
    """True when several stages may each provide a part of ``key``."""
    return key in MULTI_PROVIDER_KEYS or key.endswith(PARTS_SUFFIX)


def default_rank(info: StageInfo) -> int:
    """Position of the stage's category in the default order; uncategorised stages go last."""
    if info.category is None:
        return len(DEFAULT_STAGE_ORDER)
    return DEFAULT_STAGE_ORDER.index(info.category.value)


def matches_stage_selector(info: StageInfo, selector: str) -> bool:
    """True when ``selector`` is the stage's name or the default name of its category."""
    if selector == info.name:
        return True
    return (
        selector in CATEGORY_BY_DEFAULT_NAME
        and info.category is not None
        and info.category.value == selector
    )
