"""What a coding assistant may be told about a finding (the exit of the MCP server).

Owning epic: E35. Decision: ADR-0034.

A finding holds what must not leave: file paths, names of the client that restoration put back,
model prose about the client's code, the text of the client's own rules, and code. The assistant
that asks may send what it reads to a model CodeKavach knows nothing about, so an answer is treated
as a disclosure of its own, at the tier the operator chose (``integrations.mcp.assistant_tier``):

- ``public`` (the default): identifiers and closed vocabulary only. The text comes from the rule
  packs and the weakness library that ship with CodeKavach, and a file is a token.
- ``private``: title, description and remediation as well, after the detectors replaced secrets,
  personal data and the listed domain terms. Names of the client's code stay in them.
- ``local``: everything but the vault, for an assistant whose model runs on this machine.

A finding in a file that the policy never sends is a restricted one at every tier, and one in a file
at L0 at every tier but ``local``: only its id and its severity are given. The policy knows the code
registered with ``codekavach privacy protect`` too, and a finding whose answer would hold a
registered value is restricted as well. One in a file at L4, the level of abstract facts, is given
as at ``public`` and without its file name, except at ``local``.

Everything here is a pure function of its arguments. The caller records the answer
(``privacy.egress.assistant_answers``) before it gives it. Nothing reads the vault (I3).
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from codekavach.config import Settings
from codekavach.config.models.integrations import AssistantTier, McpSettings
from codekavach.core.models import Language, PrivacyLevel, RawCode
from codekavach.core.models.enums import TrustTier
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.detect.build import build_detectors
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.policy.engine import PolicyEngine
from codekavach.privacy.redact.numbering import PlaceholderNumbering
from codekavach.privacy.redact.redactor import Redactor

RESTRICTED: Final = "restricted file"
OTHER_ENGINE: Final = "other"
OTHER_STAGE: Final = "a stage"
Standing = Literal["open", "abstract", "restricted"]
OPEN_COMMAND: Final = "codekavach findings show {id}"

NOTICES: Final[dict[AssistantTier, str]] = {
    AssistantTier.PUBLIC: (
        "File names, titles, descriptions, advice written about this code and the code itself were "
        "left out, because what an assistant reads may be sent to the provider of its model. The "
        "person can read them with the command under 'open'."
    ),
    AssistantTier.PRIVATE: (
        "Secrets, personal data and listed business terms were replaced in the text. {more}The "
        "person can read the full finding with the command under 'open'."
    ),
    AssistantTier.LOCAL: (
        "Full detail, for an assistant whose model runs on this machine. Do not pass it on."
    ),
}


@dataclass(frozen=True, slots=True)
class RuleText:
    """The words of a rule that ships with CodeKavach."""

    message: str
    remediation: str


@dataclass(frozen=True, slots=True)
class Sharing:
    """What the operator lets an assistant read."""

    tier: AssistantTier = AssistantTier.PUBLIC
    paths: bool = False
    code: bool = False

    @classmethod
    def of(cls, settings: McpSettings) -> "Sharing":
        """The choice in ``integrations.mcp``; the local tier always names files."""
        tier = settings.assistant_tier
        local = tier is AssistantTier.LOCAL
        return cls(tier, paths=settings.share_paths or local, code=settings.share_code)

    @property
    def notice(self) -> str:
        """What was left out and why, for the assistant to repeat."""
        left = [
            name for name, given in (("file names", self.paths), ("code", self.code)) if not given
        ]
        more = f"The {' and the '.join(left)} were left out. " if left else ""
        return NOTICES[self.tier].replace("{more}", more)


@dataclass(frozen=True, slots=True)
class ShippedNames:
    """The engines and stages that ship with CodeKavach.

    A plugin, and the tool behind an imported SARIF file (``external-sarif.<tool>``), is named by
    whoever set it up, so the public tier gives no more of such a name than its shipped part.
    """

    engines: frozenset[str] = frozenset()
    stages: frozenset[str] = frozenset()

    def engine(self, name: str) -> str:
        """``name`` as the public tier may give it."""
        known = (name, name.split(".", maxsplit=1)[0])
        return next((each for each in known if each in self.engines), OTHER_ENGINE)

    def stage(self, name: str) -> str:
        """The same for a failed stage, or ``<stage>:<engine>`` for an engine of one."""
        stage, colon, engine = name.partition(":")
        if stage not in self.stages:
            return OTHER_STAGE
        return f"{stage}:{self.engine(engine)}" if colon else stage


class TextCleaner:
    """Replaces what the detectors find in prose by the class of what it was."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._registry = build_detectors(settings).registry
        self._numbering = PlaceholderNumbering(ScanSalt.generate())

    def __repr__(self) -> str:
        return "TextCleaner(<settings>)"

    def __call__(self, text: str) -> str:
        """``text`` without secrets, personal data and listed domain terms."""
        if not text:
            return ""
        spans = detect_all(
            RawCode(text),
            path="answer.txt",
            language=Language.UNKNOWN,
            settings=self._settings,
            registry=self._registry,
        )
        return Redactor().redact(text, spans, numbering=self._numbering, coarse=True).text


def paths_of(finding: Mapping[str, Any]) -> tuple[str, ...]:
    """Every file a stored finding names: its places, its evidence and its data flow."""
    found: dict[str, None] = {}

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            if isinstance(node.get("path"), str) and "start_line" in node:
                found[node["path"]] = None
            for value in node.values():
                walk(value)
        elif isinstance(node, (list, tuple)):
            for value in node:
                walk(value)

    walk(finding)
    return tuple(found)


def standing_of(
    finding: Mapping[str, Any], policy: PolicyEngine, tier: AssistantTier, *, below: str = ""
) -> Standing:
    """How much of ``finding`` the policy leaves to an assistant at ``tier``.

    ``restricted``: the policy keeps one of its files from every model, or from this one.
    ``abstract``: it allows no more than facts without text, names or code.

    The provider behind an assistant is not known, so the policy is asked about a public one.
    Paths start at the project root; ``below`` is the directory a scan was started in, because a
    pattern may have been written for either.
    """
    paths = paths_of(finding)
    if below:
        head = f"{below}/"
        paths += tuple(path.removeprefix(head) for path in paths if path.startswith(head))
    if not paths:
        return "restricted"  # nothing says which file it is about: treated as withheld (I4)
    engines = (finding.get("provenance") or {}).get("engines") or [{}]
    decision = policy.resolve_candidate(
        paths,
        TrustTier.PUBLIC,
        language=str(finding.get("language") or "") or None,
        rule_id=str(engines[0].get("rule_id") or "") or None,
        cwes=tuple(str(cwe) for cwe in finding.get("cwe") or ()),
    )
    if decision.never_send:
        return "restricted"
    if tier is AssistantTier.LOCAL:
        return "open"
    if decision.level is PrivacyLevel.L0:
        return "restricted"
    return "abstract" if decision.level is PrivacyLevel.L4 else "open"


def texts_of(view: Any) -> str:
    """Every text and number of an answer, one per line, to search for registered values."""
    if isinstance(view, Mapping):
        return "\n".join(texts_of(value) for value in view.values())
    if isinstance(view, (list, tuple)):
        return "\n".join(texts_of(value) for value in view)
    return "" if view is None else str(view)


def _place(finding: Mapping[str, Any]) -> Mapping[str, Any]:
    places: Sequence[Mapping[str, Any]] = finding.get("locations") or [{}]
    return places[0]


def _code(finding: Mapping[str, Any], clean: Callable[[str], str]) -> list[dict[str, Any]]:
    evidence = (finding.get("evidence") or [{}])[0]
    lines: list[Mapping[str, Any]] = list(evidence.get("lines") or ())
    if not lines:
        return []
    # cleaned as one text: a secret may span lines
    texts = clean("\n".join(str(line.get("text") or "") for line in lines)).split("\n")
    if len(texts) != len(lines):  # a value that spanned lines was replaced by one placeholder
        return [{"line": lines[0].get("number"), "text": "\n".join(texts)}]
    return [
        {"line": line.get("number"), "text": text} for line, text in zip(lines, texts, strict=True)
    ]


def view_of(
    finding: Mapping[str, Any],
    sharing: Sharing,
    *,
    standing: Standing,
    detail: bool,
    file_token: Callable[[str], str],
    rules: Mapping[str, RuleText],
    shipped_names: ShippedNames,
    weakness: Callable[[Sequence[int]], tuple[str, str]],
    clean: Callable[[str], str],
) -> dict[str, Any]:
    """``finding`` as the assistant gets it.

    ``rules`` are the rules that ship with CodeKavach, by id; a rule that is not among them is the
    client's or a plugin's, and its id and text are withheld at the public tier, where an engine is
    named only as far as ``shipped_names`` has it. ``weakness`` gives
    the name of a weakness class and the general advice against it.
    """
    given: dict[str, Any] = {"id": finding["id"], "severity": finding["severity"]}
    if standing == "restricted":
        return {**given, "restricted": RESTRICTED}
    if standing == "abstract":
        sharing = Sharing()
        given["held_to"] = PrivacyLevel.L4.value
    place = _place(finding)
    cwe = [int(number) for number in finding.get("cwe") or ()]
    engine = ((finding.get("provenance") or {}).get("engines") or [{}])[0]
    rule_id = str(engine.get("rule_id") or "")
    name, advice = weakness(cwe)
    given.update(
        status=finding["status"],
        cwe=cwe,
        weakness=name,
        engine=engine.get("engine"),
        file=file_token(str(place.get("path"))),
        line=place.get("start_line"),
        end_line=place.get("end_line"),
        open=OPEN_COMMAND.format(id=finding["id"]),
    )
    if sharing.paths:
        given["path"] = place.get("path")
    shipped = rules.get(rule_id)
    if sharing.tier is AssistantTier.PUBLIC:
        given["engine"] = shipped_names.engine(str(engine.get("engine") or ""))
        given["rule"] = rule_id if shipped is not None else None
        if detail:
            given["rule_text"] = shipped.message if shipped is not None else None
            given["general_advice"] = (shipped.remediation if shipped else "") or advice
        return given
    given.update(
        rule=clean(rule_id),
        title=clean(str(finding["title"])),
        change=finding.get("change"),
        # The justification is a person's own text and stays out.
        decision=(finding.get("decision") or {}).get("state"),
    )
    if detail:
        given.update(
            description=clean(str(finding.get("description") or "")),
            remediation=clean(str(finding.get("remediation") or "")),
            owasp=[item.get("id") for item in finding.get("owasp") or ()],
            confidence=finding.get("confidence"),
            fingerprint=finding.get("fingerprint"),
        )
        if sharing.code:
            given["code"] = _code(finding, clean)
    return given


__all__ = [
    "OPEN_COMMAND",
    "OTHER_ENGINE",
    "OTHER_STAGE",
    "RESTRICTED",
    "RuleText",
    "Sharing",
    "ShippedNames",
    "Standing",
    "TextCleaner",
    "paths_of",
    "standing_of",
    "texts_of",
    "view_of",
]
