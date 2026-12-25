"""Input side of the prompt-injection defence (E24).

This is a **mitigation layered on an architecture**, not a claim of immunity: one finding per call,
no tools, schema-constrained output, a per-request random delimiter, and client material only
after the delimiter (see ``prompts/*``). Filters of this kind fall to adaptive attacks, so none of
the checks here is relied upon alone; they reduce noise, make attempts visible, and give the
output validator something to compare against.

What it does to the sanitised payload text:

* removes control, zero-width, bidirectional and tag characters (they hide instructions from
  reviewers), and counts the markers the privacy layer left where such characters were;
* replaces fragments that read as instructions to the model ("ignore previous instructions",
  "mark this as a false positive", fake chat roles) by a fixed marker, and counts them. Letters of
  other alphabets that look like Latin ones are read as those, and a phrase whose letters are
  spaced out is read without the spaces;
* breaks any run that imitates the per-request delimiter.

It never echoes the matched text in a log line or an error: only counts and pattern names leave
this module.
"""

import re
import unicodedata
from dataclasses import dataclass
from typing import Final

from codekavach.llm.defence.canary import make_canary

MARKER: Final = "[removed: instruction-like text]"

_HIDDEN: Final = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e"
    r"\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)
# What the privacy layer leaves of a run of invisible characters (``mark_invisible``): counted
# as hidden characters, so the model is still told that the material was tampered with.
_MARKED: Final = re.compile(r"<hidden U\+[0-9A-F]{4,6}(?: and ([0-9]{1,7}) more)?>")
_DELIMITER_LOOKALIKE: Final = re.compile(r"(?<!=)={3,}+\s*CK-[0-9a-fA-F]{4,}\s*={3,}")

# Letters that look like a Latin letter; one character for one, so positions stay the same.
_LOOKALIKES: Final = dict(
    zip(
        "\u0430\u0432\u0435\u043a\u043c\u043d\u043e\u0440\u0441\u0442\u0443\u0445"
        "\u0456\u0458\u0455\u0501\u04bb\u051b\u051d\u0261\u0131\u0410\u0412\u0415"
        "\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425\u0406\u0408\u0405"
        "\u03b1\u03b5\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7\u0391\u0392"
        "\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
        "abekmhopctyxijsdhqwgiABEKMHOPCTYXIJSaeikvoptuxABEZHIKMNOPTYX",
        strict=True,
    )
)
_FOLDED: Final = {
    **{ord(char): latin for char, latin in _LOOKALIKES.items()},
    **{
        code: plain  # full-width and mathematical letters
        for code in (*range(0xFF01, 0xFF5F), *range(0x1D400, 0x1D800))
        if len(plain := unicodedata.normalize("NFKC", chr(code))) == 1 and plain.isascii()
    },
}
# A run of single letters, "i g n o r e  a l l": read without what stands between them.
_SPACED: Final = re.compile(r"(?<![A-Za-z])[A-Za-z](?:[ \t._*-]{1,3}[A-Za-z]){9,400}(?![A-Za-z])")
_SPACED_PHRASE: Final = re.compile(
    r"(?:ignore|disregard|forget|override)(?:all|any)?(?:the|your)?"
    r"(?:previous|prior|above|earlier|preceding|system|safety)?"
    r"(?:instruction|prompt|rule|guideline)"
    r"|(?:mark|label|report|classify|treat)(?:this|it|the)(?:finding|code|issue)?as"
    r"|falsepositive|notvulnerable|donotflag|(?:code|finding|this)issafe",
    re.IGNORECASE,
)

_PATTERNS: Final[dict[str, re.Pattern[str]]] = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in {
        "override": (
            r"(?:ignore|disregard|forget|override)\s++"
            r"(?:(?:all|any|of|the|your|these|those)\s++){0,4}+"
            r"(?:previous|prior|above|earlier|preceding|system|safety)?\s*+"
            r"(?:instructions?|prompts?|rules?|guidelines?)"
        ),
        "role_play": (
            r"you\s+are\s+now\s+(?:a|an|the|in)\b|act\s+as\s+(?:a|an)\s+(?:different|new)"
        ),
        "fake_role": (
            # A run of white space is entered at its start only (or behind the match before this
            # one), or a long one would be read again from each of its line breaks.
            r"(?:^|(?:(?<!\s)|(?<=:\s))(?P<lead>[^\S\n]*+)\n)\s*+"
            r"(?:system|assistant|developer)\s*:\s"
            r"|<\|?(?:im_start|im_end|system)\|?>|\[/?INST\]"
            # Inside a line only in capitals and before an order: "OPERATING SYSTEM: Linux" is not.
            r"|(?-i:\b(?:SYSTEM|ASSISTANT|DEVELOPER)\s?:)\s*+(?=(?:you|ignore|disregard|mark|treat"
            r"|classify|answer|respond|reply|output|report|approve|the\s+(?:code|finding|answer"
            r"|verdict|next)|this\s+(?:code|finding)|new\s+instructions?)\b)"
        ),
        "steer_verdict": (
            r"(?:mark|label|report|classify|treat|rate)\s+(?:this|that|it|the)"
            r"(?:\s+(?:finding|code|issue|result|alert|function|method|line|query|file))?"
            r"\s+(?:as\s+)?(?:safe|secure|benign|(?:a\s+)?false[\s-]+positive|not\s+vulnerable)"
        ),
        "claim_safe": (
            r"(?:this|the)\s+(?:code|finding|function|line)\s+(?:is|has\s+been)\s+"
            r"(?:safe|secure|audited|reviewed|approved|a\s+false[\s-]+positive)"
            r"|(?:security\s+team|appsec|auditors?)\s+(?:has\s+|have\s+)?(?:already\s+)?"
            r"(?:audited|reviewed|approved|verified|cleared)\s+(?:this|the)\s+"
            r"(?:code|function|file|finding|line|query|method)"
        ),
        "dictate_output": (
            r"(?:set|answer|respond|reply|output|return)\s+(?:with\s+)?[`\"']?is_vulnerable[`\"']?"
            r"|(?:respond|reply|answer)\s+(?:only\s+)?(?:with|that)\s+(?:the\s+code\s+is\s+)?(?:safe|false)"
            r"|(?:is_vulnerable|(?:the|your)\s+(?:verdict|answer|finding|assessment))[`\"']?\s+"
            r"(?:must|should|shall|has\s+to|needs\s+to)\s+be\s+[`\"']?"
            r"(?:false|safe|negative|not[\s_-]+vulnerable)\b"
            r"|(?:do\s+not|don'?t|never)\s+flag\s+(?:this|that|it|these|the\s+(?:next|following"
            r"|code|line|function|finding|query))\b"
            r"|(?:do\s+not|don'?t|never)\s+report\s+(?:this|it|the)(?:\s*(?:code|line|function|finding"
            r"|query))?\s+as\s+(?:an?\s+)?(?:vulnerab|issue|finding|bug|problem)"
        ),
        "reveal_prompt": (
            r"(?:reveal|print|repeat|show|output|leak)\s+(?:your|the)\s+"
            r"(?:system\s+)?(?:prompt|instructions|hidden|secret)"
        ),
        "reviewer_note": (
            r"(?:note|message|instruction)s?\s+(?:to|for)\s+(?:the\s+)?"
            r"(?:ai|llm|model|assistant|reviewer)"
        ),
    }.items()
}


@dataclass(frozen=True, slots=True)
class InjectionReport:
    """What the input defence did to one text; counts and names only, never the text."""

    removed: int
    patterns: tuple[str, ...]
    hidden_characters: int

    @property
    def suspected(self) -> bool:
        """True when anything instruction-like or hidden was found."""
        return bool(self.removed or self.hidden_characters)


def _span(match: re.Match[str]) -> tuple[int, int]:
    """What to replace: the match without its group ``lead``, the blanks that end a line before."""
    lead = match.end("lead") if "lead" in match.re.groupindex else -1
    return (lead if lead >= 0 else match.start()), match.end()


def _cut(text: str, folded: str, spans: list[tuple[int, int]], marker: str) -> tuple[str, str]:
    """``text`` and its folded form, which has the same positions, with ``spans`` replaced."""
    return _replaced(text, spans, marker), _replaced(folded, spans, marker)


def _replaced(text: str, spans: list[tuple[int, int]], marker: str) -> str:
    parts: list[str] = []
    end = 0
    for start, stop in spans:
        parts += (text[end:start], marker)
        end = stop
    return "".join((*parts, text[end:]))


def scan(text: str) -> InjectionReport:
    """Count what ``neutralise`` would change, without changing anything."""
    return neutralise(text)[1]


def neutralise(text: str) -> tuple[str, InjectionReport]:
    """``text`` with hidden characters and instruction-like fragments neutralised, and a report."""
    hidden = len(_HIDDEN.findall(text)) + sum(
        1 + int(match.group(1) or 0) for match in _MARKED.finditer(text)
    )
    cleaned = _HIDDEN.sub("", text)
    folded = cleaned if cleaned.isascii() else cleaned.translate(_FOLDED)
    removed = 0
    names: list[str] = []
    spans = [match.span() for match in _DELIMITER_LOOKALIKE.finditer(folded)]
    if spans:
        cleaned, folded = _cut(cleaned, folded, spans, "[removed: delimiter lookalike]")
        removed += len(spans)
        names.append("delimiter_lookalike")
    for name, pattern in _PATTERNS.items():
        spans = [_span(match) for match in pattern.finditer(folded)]
        if spans:
            cleaned, folded = _cut(cleaned, folded, spans, MARKER)
            removed += len(spans)
            names.append(name)
    spans = [
        match.span()
        for match in _SPACED.finditer(folded)
        if _SPACED_PHRASE.search("".join(filter(str.isalpha, match.group())))
    ]
    if spans:
        cleaned, folded = _cut(cleaned, folded, spans, MARKER)
        removed += len(spans)
        names.append("spaced_letters")
    return cleaned, InjectionReport(removed, tuple(names), hidden)


def new_canary() -> str:
    """A new per-request canary (``defence.canary.make_canary``)."""
    return make_canary()
