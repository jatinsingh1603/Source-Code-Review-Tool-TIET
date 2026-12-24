"""Output side of the prompt-injection defence: treat every model answer as untrusted (E24).

``LLMVerdict`` already bounds lengths, removes control characters and rejects unknown keys. This
module adds what a type cannot say:

* **Rejection** (``OutputRejected``) when the answer shows that it obeyed or leaked something: it
  contains a planted canary, the per-request delimiter, or a long run of the prompt's own wording.
  The candidate then keeps its deterministic evidence and gets no model text (fail closed, I4).
* **Sanitising** of what is kept: CWE numbers outside the allow-list are dropped, markdown images,
  active HTML and ``javascript:`` links are removed (they are an exfiltration channel when a
  report is rendered), and context requests whose symbol is not a plain identifier are dropped.
* **Anchoring to the material.** A cited line beyond the lines the model was shown rejects the
  answer, because a line number is evidence only when it points at something. A stand-in
  (``fn_3``) or placeholder (``<SECRET:token:1>``) that never appeared in the material is a
  hallucination: the mention is replaced with ``[unknown name]`` and counted, so restoration never
  turns an invented stand-in into a real name from elsewhere in the vault.
* **No talk about the request.** A reader of a report knows nothing of the prompt, its canary, its
  delimiters or the marks that stand for code left out. Sentences about them are removed from the
  prose (``drop_request_talk``); the verdict, its citations and its confidence stay as they are.
* **No power over findings.** Nothing here, and nothing downstream of a verdict, removes a
  deterministic finding because a model said it is not vulnerable (ARCHITECTURE section 7): a
  ``False`` verdict can only lower the confidence that ranks a finding.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.core.models.verdict import ContextRequest, LLMVerdict
from codekavach.llm.defence.canary import contains_canary
from codekavach.llm.defence.cwe import filter_cwes

_IMAGE: Final = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_ACTIVE_HTML: Final = re.compile(
    r"</?(?:script|iframe|img|object|embed|style|link|meta|form|svg|a)\b[^>]*>", re.IGNORECASE
)
# ``data:`` counts only when a media type, ``;`` or ``,`` follows, as in a data URI: the word
# before a colon in prose or code (``def load(data: bytes)``) is not a link and is kept.
_JS_URI: Final = re.compile(
    r"(?:(?:javascript|vbscript):|data:(?=[a-z0-9.+-]+/|[;,]))[^\s)\"']*", re.IGNORECASE
)
_SYMBOL: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_STANDIN: Final = re.compile(
    r"(?i:(?<![A-Za-z0-9_])(?P<kind>fn|cls|var|param|field|mod|const|file)[_ -]"
    r"(?P<number>[0-9]{1,9})(?:_[a-z]+)*+(?![A-Za-z0-9]))"
)
_PLACEHOLDER: Final = re.compile(PLACEHOLDER_PATTERN)
UNKNOWN_NAME: Final = "[unknown name]"
NO_REASON: Final = "The model gave no reason that refers to the code."
# Talk about the request itself. The patterns are narrow on purpose: a reviewed program can have
# prompts, canary releases and delimiters of its own, and advice such as "never write it to a log"
# is about the code. A pattern of ``_SHARED_TALK`` counts only when the code shown does not use
# its word (``own_words``).
_REQUEST_TALK: Final = re.compile(
    r"\bCK-(?:CANARY\b)?|\breference tokens?\b"
    r"|\b(?:write|repeat|include|mention|reveal|copy)\b[^.;]{0,30}"
    r"\bin (?:your|my|the|an|any) answer\b"
    r"|\bmy instructions?\b|\bas instructed\b|\b(?:review|triage|my|this) prompt\b"
    r"|\bdata-?mark(?:s|ed|er|ers|ing)?\b|\bdelimiter lines?\b|=====+"
    r"|(?<![\w)\]])\[\s*(?:\.{3}|\u2026)\s*\]|\belision\b"
    r"|\belided[ -](?:mark|comment|placeholder)\w*\b",
    re.IGNORECASE,
)
_SHARED_TALK: Final[dict[str, re.Pattern[str]]] = {
    "canary": re.compile(
        r"\bcanary (?:token|string|marker|value|word|phrase)s?\b"
        r"|\b(?:the|a|this) canary\b(?! (?:release|deploy|build|test|rollout|group|environment))",
        re.IGNORECASE,
    ),
    "prompt": re.compile(
        r"\bthe prompt(?:'s)? (?:says|states|asks|tells|instructs|notes|mentions|explains|rules?)\b"
        r"|\b(?:according to|per|stated in|described in|given in|told by) the prompt\b",
        re.IGNORECASE,
    ),
    "delimiter": re.compile(
        r"\b(?:between|outside|inside|under|after|before|within|below) (?:the|these) delimiters?\b",
        re.IGNORECASE,
    ),
}
# A sentence ends at a mark that white space and the start of another one follow, so that
# ``os.path``, ``v1.2`` and ``e.g. the`` stay whole.
_SENTENCE_END: Final = re.compile(
    r"(?<=[.!?])(?<!\be\.g\.)(?<!\bi\.e\.)\s+(?=[\"'`(\[]*[A-Z0-9_<`=])"
)
_CLAUSE_END: Final = re.compile(r"(?<=;)\s+")
_ASIDE: Final = re.compile(r"\s*\([^()]*\)")
_SHINGLE_WORDS: Final = 9


class OutputRejected(ValueError):  # noqa: N818 - a verdict is rejected, not an error in itself
    """The answer must not be used; ``reason`` names the check, never the text."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class OutputReport:
    """What the validator changed; counts and names only."""

    cwes_dropped: int = 0
    markup_removed: int = 0
    contexts_dropped: int = 0
    mentions_dropped: int = 0
    fields_with_request_talk: int = 0

    @property
    def clean(self) -> bool:
        """True when the answer needed no change."""
        changed = (self.cwes_dropped, self.markup_removed, self.contexts_dropped)
        return not (any(changed) or self.mentions_dropped or self.fields_with_request_talk)


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_`<>:]+", text.lower())


def prompt_shingles(prompt_text: str) -> frozenset[tuple[str, ...]]:
    """The nine-word windows of the prompt's own wording, for the echo check."""
    words = _words(prompt_text)
    return frozenset(
        tuple(words[i : i + _SHINGLE_WORDS]) for i in range(max(len(words) - _SHINGLE_WORDS, 0))
    )


def echoes_prompt(text: str, shingles: frozenset[tuple[str, ...]]) -> bool:
    """True when ``text`` repeats nine consecutive words of the prompt."""
    words = _words(text)
    return any(
        tuple(words[i : i + _SHINGLE_WORDS]) in shingles
        for i in range(max(len(words) - _SHINGLE_WORDS, 0))
    )


def _standin_key(match: re.Match[str]) -> str:
    return f"{match.group('kind').lower()}_{int(match.group('number'))}"


def material_tokens(*texts: str) -> frozenset[str]:
    """The stand-ins (as ``kind_number``) and placeholders that occur in the material."""
    found: set[str] = set()
    for text in texts:
        found.update(_standin_key(match) for match in _STANDIN.finditer(text))
        found.update(match.group(0) for match in _PLACEHOLDER.finditer(text))
    return frozenset(found)


def drop_unknown_mentions(text: str, known: frozenset[str]) -> tuple[str, int]:
    """``text`` with stand-ins and placeholders absent from ``known`` replaced, and their count."""
    count = 0

    def standin(match: re.Match[str]) -> str:
        nonlocal count
        if _standin_key(match) in known:
            return match.group(0)
        count += 1
        return UNKNOWN_NAME

    def placeholder(match: re.Match[str]) -> str:
        nonlocal count
        if match.group(0) in known:
            return match.group(0)
        count += 1
        return UNKNOWN_NAME

    text = _PLACEHOLDER.sub(placeholder, text)
    return _STANDIN.sub(standin, text), count


def _scrub(text: str) -> tuple[str, int]:
    count = 0
    while True:  # removing one fragment can join the two halves of another: repeat until stable
        before = count
        for pattern in (_IMAGE, _ACTIVE_HTML, _JS_URI):
            text, n = pattern.subn("", text)
            count += n
        if count == before:
            return text, count


def scrub_text(text: str) -> str:
    """``text`` without markdown images, active HTML and script or data links."""
    return _scrub(text)[0]


def own_words(material: str) -> frozenset[str]:
    """The words of ``_SHARED_TALK`` that the code shown uses itself."""
    lowered = material.lower()
    return frozenset(word for word in _SHARED_TALK if word in lowered)


def _is_request_talk(text: str, own: frozenset[str]) -> bool:
    return _REQUEST_TALK.search(text) is not None or any(
        pattern.search(text) for word, pattern in _SHARED_TALK.items() if word not in own
    )


def _without_talk(sentence: str, own: frozenset[str]) -> str:
    """``sentence`` without its asides and clauses about the request; empty when that is all."""
    if not _is_request_talk(sentence, own):
        return sentence
    rest = _ASIDE.sub(
        lambda aside: "" if _is_request_talk(aside.group(0), own) else aside.group(0), sentence
    )
    clauses = [each for each in _CLAUSE_END.split(rest) if not _is_request_talk(each, own)]
    kept = " ".join(clauses).rstrip()
    if not re.search(r"\w", kept):
        return ""
    return f"{kept[:-1].rstrip()}." if kept.endswith(";") else kept


def drop_request_talk(text: str, own: frozenset[str] = frozenset()) -> str:
    """``text`` without what it says about the prompt, its canary, its delimiters and its marks.

    Whole sentences go; in a sentence that also speaks about the code only the clause between
    semicolons, or the aside in brackets, goes. For prose only, never for code. ``own`` holds the
    ``own_words`` of the material.
    """
    if not _is_request_talk(text, own):
        return text
    lines = []
    for line in text.split("\n"):
        if not _is_request_talk(line, own):
            lines.append(line)
            continue
        kept = (_without_talk(each, own) for each in _SENTENCE_END.split(line))
        joined = " ".join(each for each in kept if each)
        if joined.strip(" -*#"):
            lines.append(joined)
    return "\n".join(lines).strip()


def clean_prose(text: str, own: frozenset[str] = frozenset()) -> str:
    """``scrub_text`` and ``drop_request_talk``: what a model wrote for a person to read."""
    return drop_request_talk(scrub_text(text), own)


def _texts(verdict: LLMVerdict) -> Iterable[str]:
    yield verdict.reasoning
    yield verdict.impact
    yield verdict.remediation
    for item in verdict.needs_context:
        yield item.symbol
        yield item.reason
    if verdict.secure_example is not None:
        yield verdict.secure_example.code
        yield verdict.secure_example.language
    if verdict.claimed_sanitiser is not None:
        yield verdict.claimed_sanitiser.name


def check_text(
    text: str,
    *,
    canaries: Iterable[str] = (),
    shingles: frozenset[tuple[str, ...]] = frozenset(),
) -> None:
    """Reject ``text`` that leaks a canary, the delimiter or the prompt's wording.

    Raises:
        OutputRejected: one of the checks fired.
    """
    # A steered model may be told to disguise the token: other case, spaces, a changed separator.
    if any(contains_canary(text, canary) for canary in canaries):
        raise OutputRejected("canary_in_output")
    if "=====CK-" in text or "=====/CK-" in text:
        raise OutputRejected("delimiter_in_output")
    if shingles and echoes_prompt(text, shingles):
        raise OutputRejected("prompt_echoed")


def validate_verdict(
    verdict: LLMVerdict,
    *,
    trusted_cwes: tuple[int, ...] = (),
    canaries: Iterable[str] = (),
    shingles: frozenset[tuple[str, ...]] = frozenset(),
    known_tokens: frozenset[str] | None = None,
    line_count: int | None = None,
    own: frozenset[str] = frozenset(),
) -> tuple[LLMVerdict, OutputReport]:
    """The verdict with unsafe parts removed, and a report; or ``OutputRejected``.

    ``known_tokens`` (from ``material_tokens``) and ``line_count`` describe the material the model
    was shown; when given, unknown mentions are dropped and out-of-range citations rejected.
    ``own`` (from ``own_words``) keeps prose about a program that itself has prompts or canaries.

    Raises:
        OutputRejected: the answer leaked a canary, the delimiter or the prompt's wording, or it
            cited a line the material does not have.
    """
    canary_list = tuple(canaries)
    for text in _texts(verdict):
        check_text(text, canaries=canary_list, shingles=shingles)
    if line_count is not None and any(line > line_count for line in verdict.cited_lines):
        raise OutputRejected("cited_line_out_of_range")
    removed = 0
    mentions = 0
    talk = 0
    fields: dict[str, str] = {}
    for name in ("reasoning", "impact", "remediation"):
        fields[name], count = _scrub(getattr(verdict, name))
        removed += count
        spoken = drop_request_talk(fields[name], own)
        talk += spoken != fields[name]
        fields[name] = spoken
        if known_tokens is not None:
            fields[name], dropped = drop_unknown_mentions(fields[name], known_tokens)
            mentions += dropped
    if not fields["reasoning"].strip():
        fields["reasoning"] = NO_REASON
    contexts = tuple(
        item
        for item in verdict.needs_context
        if _SYMBOL.fullmatch(item.symbol)
        and (known_tokens is None or not drop_unknown_mentions(item.symbol, known_tokens)[1])
    )
    kept: tuple[ContextRequest, ...] = tuple(
        item.model_copy(update={"reason": clean_prose(item.reason, own)}) for item in contexts
    )
    cwe = filter_cwes(verdict.cwe, trusted=trusted_cwes)
    update: dict[str, object] = {**fields, "cwe": cwe, "needs_context": kept}
    if verdict.secure_example is not None:
        code, count = _scrub(verdict.secure_example.code)
        removed += count
        unknown = 0 if known_tokens is None else drop_unknown_mentions(code, known_tokens)[1]
        mentions += unknown
        # code with a made-up name in it cannot be put back into the project's names
        update["secure_example"] = (
            None
            if unknown or not code.strip()
            else verdict.secure_example.model_copy(update={"code": code})
        )
    if verdict.is_vulnerable is None and not kept:
        raise OutputRejected("context_request_invalid")
    cleaned = verdict.model_copy(update=update)
    report = OutputReport(
        cwes_dropped=len(verdict.cwe) - len(cwe),
        markup_removed=removed,
        contexts_dropped=len(verdict.needs_context) - len(kept),
        mentions_dropped=mentions,
        fields_with_request_talk=talk,
    )
    return cleaned, report
