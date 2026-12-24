"""What is recorded about a payload beside its text: its prompt facts and its stub.

Owning epic: E13. Everything here comes from CodeKavach's own vocabulary or is replaced by a fixed
word: a rule name the client wrote never reaches a prompt (``prompt_rule``).
"""

import re
from functools import cache
from typing import Final

from codekavach.analysis.rules.errors import RuleLoadError
from codekavach.analysis.rules.loader import (
    PACK_FILE,
    default_rules_root,
    licence_directories,
    load_pack,
)
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, PlaceholderKind
from codekavach.core.models.disclosure import PayloadStub
from codekavach.core.models.payload import (
    MAX_STUB_SUMMARIES,
    MAX_SUMMARY_LENGTH,
    PayloadFacts,
    SanitisedPayload,
)
from codekavach.core.models.slice import CodeSlice
from codekavach.privacy.detect.vocabulary import VOCABULARY, coarse_label
from codekavach.privacy.slicing.stubs import is_valid_summary

_log = get_logger("codekavach.privacy.stages")

_RULE_UNSAFE: Final = frozenset(
    chr(code) for code in range(128) if not (chr(code).isalnum() or chr(code) in "_.:/-")
)
_COMMENT_MARKS: Final = ("#", "//", "--")
# The rule ids of these engines are built from CodeKavach's own vocabulary.
_OWN_ENGINES: Final = frozenset(
    {
        "codekavach.rules",
        "codekavach-taint",
        "codekavach-authz",
        "codekavach-sca",
        "codekavach-secrets",
        "codekavach-iac",
        "codekavach-discovery",
    }
)
# The engine of rule packs: shipped packs and a project's own packs (``engines.rule_paths``).
_RULES_ENGINE: Final = "codekavach-rules"
# Rule ids a third-party engine numbers itself, so no client word can be one of them.
_ENGINE_RULE_IDS: Final = {
    "bandit": re.compile(r"B\d{3}"),
    "gosec": re.compile(r"G\d{3}"),
    "devskim": re.compile(r"DS\d{6}"),
    "eslint-security": re.compile(r"security/detect(?:-[a-z]+)+"),
}
CUSTOM_RULE: Final = "custom-rule"
_SINK_CLAUSE: Final = re.compile(r"(?:calls|argument_\d+_reaches)_([a-z]+)_sink")


@cache
def _bundled_rule_ids() -> frozenset[str]:
    """The ids of the rules in the packs CodeKavach ships; empty when none can be read."""
    root = default_rules_root()
    if root is None:
        return frozenset()
    found: set[str] = set()
    for licence in licence_directories(root):
        for directory in sorted((licence / "packs").iterdir()):
            if not (directory / PACK_FILE).is_file():
                continue
            try:
                found.update(rule.id for rule in load_pack(directory).rules)
            except (RuleLoadError, OSError):
                _log.warning("bundled_rule_pack_unreadable", pack=directory.name)
    return frozenset(found)


def prompt_rule(candidate: Candidate) -> str:
    """The rule a prompt may name for ``candidate``: its id when the id is public, else a token.

    A rule id is written by whoever wrote the rule. The ids of CodeKavach's own engines and of
    its shipped packs, and the numbered ids a third-party engine fixes itself (``B608``,
    ``G201``), are public. A rule of a project's own pack, a custom Semgrep or Opengrep rule, an
    imported SARIF file or any other engine names its rule as the client likes
    (``kavachbank.loan-festival-bonus-sql``), so the prompt gets ``custom-rule`` and the CWE
    numbers instead.
    """
    rule_id = candidate.rule_id
    engine = candidate.engine
    if engine == "codekavach-secrets":
        subtype = rule_id.removeprefix("secret.").split(".")[0]
        if subtype in VOCABULARY[PlaceholderKind.SECRET]:  # the type may name a vendor
            return f"secret.{coarse_label(PlaceholderKind.SECRET, subtype)}"
    if engine in _OWN_ENGINES:
        return _safe_rule(rule_id)
    if engine == _RULES_ENGINE and rule_id in _bundled_rule_ids():
        return _safe_rule(rule_id)
    pattern = _ENGINE_RULE_IDS.get(engine)
    if pattern is not None and pattern.fullmatch(rule_id):
        return rule_id
    return CUSTOM_RULE


def _safe_rule(rule_id: str) -> str:
    """``rule_id`` restricted to the characters a prompt fact may hold."""
    cleaned = "".join("_" if char in _RULE_UNSAFE or ord(char) > 127 else char for char in rule_id)
    cleaned = cleaned.lstrip("_.:/-")[:128]
    return cleaned or "unknown"


def _summaries(slice_: CodeSlice) -> tuple[str, ...]:
    """The effect-summary lines the slicer wrote into the stubs, in the fixed grammar only."""
    found: list[str] = []
    for stub in slice_.stubs:
        for line in stub.signature.expose().splitlines():
            text = line.strip()
            for mark in _COMMENT_MARKS:
                if text.startswith(mark):
                    text = text[len(mark) :].strip()
                    break
            else:
                continue
            if len(text) <= MAX_SUMMARY_LENGTH and is_valid_summary(text) and text not in found:
                found.append(text)
    return tuple(found[:MAX_STUB_SUMMARIES])


def _sink_family(summaries: tuple[str, ...]) -> str | None:
    for line in summaries:
        for clause in line.split("; "):
            if (found := _SINK_CLAUSE.fullmatch(clause)) is not None:
                return found.group(1)
    return None


def facts_of(candidate: Candidate, slice_: CodeSlice) -> PayloadFacts:
    """The prompt facts of ``candidate``: rule, CWE, sink family, strategy, stub summaries."""
    summaries = _summaries(slice_)
    return PayloadFacts(
        rule=prompt_rule(candidate),
        cwe=tuple(candidate.cwe),
        sink_family=_sink_family(summaries),
        strategy=slice_.strategy.value,
        stub_summaries=summaries,
    )


def stub_of(payload: SanitisedPayload) -> PayloadStub:
    """``payload`` without its text, for the artefact store."""
    return PayloadStub(
        id=payload.id,
        candidate_id=payload.candidate_id,
        slice_id=payload.slice_id,
        level=payload.level,
        pseudonym_count=payload.pseudonym_count,
        line_map=payload.line_map,
        payload_hash=payload.payload_hash,
        facts=payload.facts,
        detected={ref.token: ref.detected for ref in payload.placeholders if ref.detected},
    )
