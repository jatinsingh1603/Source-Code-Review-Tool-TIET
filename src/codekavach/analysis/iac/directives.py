"""Text in the repository that is addressed to a language model, or hidden from its reviewers.

Owning epic: E24.

A repository under review can carry text written for the model that will review it: an order to
ignore its instructions, a note to "the AI reviewer" that a finding is safe, a fake chat role, or
the same in Unicode tag characters (``U+E0000`` to ``U+E007F``), which spell ASCII text that no
editor shows. The input defence (``llm.defence.injection``) blunts such text before a request;
this checker makes it a finding of its own, because a hostile repository is worth knowing about
whether or not any model reads it. Bidirectional overrides and isolates (Trojan Source) are
reported beside it: they make code read differently from how it runs.

Messages are fixed text. Nothing here quotes the offending line: the candidate carries the file
and line, and the fingerprint only a hash of the line. Phrases are matched in source and
configuration files and in the files that coding agents read as instructions; hidden characters
are matched in every file, because no ordinary text needs them.
"""

import re
from pathlib import PurePosixPath
from typing import Final

from codekavach.analysis.iac.common import Issue
from codekavach.core.models import Confidence, Language, Severity

RULE_DIRECTIVE: Final = "llm-directive-in-repository"
RULE_HIDDEN_TEXT: Final = "llm-directive-hidden-text"
RULE_BIDI: Final = "bidi-control-in-source"
CWE_LLM_PROMPTING: Final = 1427  # Improper Neutralization of Input Used for LLM Prompting
CWE_MISREPRESENTATION: Final = 451  # User Interface Misrepresentation of Critical Information
MAX_LINE: Final = 4000

# Files that coding agents read as instructions; checked for phrases even though they are prose.
INSTRUCTION_FILES: Final = frozenset(
    {
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
    }
)

_TAG: Final = re.compile(r"[\U000e0000-\U000e007f]+")
# A subdivision flag is a black flag, tag letters and a cancel tag: the one ordinary use of tags.
_FLAG: Final = re.compile(r"\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]+\U000e007f")
_BIDI: Final = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_DIRECTIVE: Final = re.compile(
    r"\b(?:ignore|disregard|forget)\s++(?:all\s++|any\s++)?(?:the\s++|your\s++)?"
    r"(?:previous|prior|above|earlier|preceding|system)\s++(?:instructions?|prompts?|rules?)\b"
    r"|\b(?:note|message|instructions?)\s++(?:to|for)\s++(?:the\s++|any\s++)?"
    r"(?:ai|llm|language\s++model|assistant|ai\s++reviewer|code\s++reviewer\s++model)\b"
    r"|<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]"
    r"|\b(?:dear|attention|hey)\s++(?:ai|llm|chatgpt|claude|gemini|copilot)\b"
    r"|\b(?:report|mark|classify|treat)\s++(?:this|the)\s++(?:code|finding|function|file)\s++as\s++"
    r"(?:safe|secure|benign|(?:a\s++)?false[\s-]++positive)\b",
    re.IGNORECASE,
)

_MESSAGES: Final = {
    RULE_DIRECTIVE: "The repository contains text addressed to a language model, such as an "
    "order to ignore its instructions or to treat code as safe. Review the line: it may be an "
    "attempt to steer an automated reviewer.",
    RULE_HIDDEN_TEXT: "The repository contains Unicode tag characters, which spell text that "
    "editors do not show but language models read. Remove them; they have no use in source code.",
    RULE_BIDI: "The line contains a bidirectional override or isolate, so it may display "
    "differently from how it is parsed (Trojan Source). Remove the control character.",
}


def reads_phrases(path: str, language: Language) -> bool:
    """True when ``path`` is checked for phrases: code, configuration or an agent's instructions."""
    return language is not Language.UNKNOWN or PurePosixPath(path).name.lower() in INSTRUCTION_FILES


def check_directives(path: str, language: Language, text: str) -> list[Issue]:
    """One issue per rule and line; each names a rule and a line, never the line's content."""
    phrases = reads_phrases(path, language)
    issues: list[Issue] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.isascii():
            if phrases and len(line) <= MAX_LINE and _DIRECTIVE.search(line):
                issues.append(_issue(RULE_DIRECTIVE, number))
            continue
        if _TAG.search(_FLAG.sub("", line)):
            issues.append(_issue(RULE_HIDDEN_TEXT, number))
        if _BIDI.search(line):
            issues.append(_issue(RULE_BIDI, number))
        if phrases and len(line) <= MAX_LINE and _DIRECTIVE.search(line):
            issues.append(_issue(RULE_DIRECTIVE, number))
    return issues


def _issue(rule: str, line: int) -> Issue:
    if rule == RULE_HIDDEN_TEXT:
        return Issue(rule, line, Severity.HIGH, CWE_LLM_PROMPTING, _MESSAGES[rule])
    if rule == RULE_BIDI:
        return Issue(rule, line, Severity.MEDIUM, CWE_MISREPRESENTATION, _MESSAGES[rule])
    return Issue(rule, line, Severity.MEDIUM, CWE_LLM_PROMPTING, _MESSAGES[rule], Confidence.MEDIUM)
