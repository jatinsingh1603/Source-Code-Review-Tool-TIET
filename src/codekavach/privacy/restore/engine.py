"""The restore engine: de-pseudonymise a model verdict and anchor it to real file lines (E10-02).

Owning epic: E10 (issue E10-02). Invariant I3: ``codekavach.privacy.restore`` is one of the two
packages that may hold a ``MappingRecord``; the engine reads originals through ``Vault.lookup_many``
for the duration of one ``restore`` call, never logs them and never keeps them afterwards.

Model output is untrusted text. A token is accepted in the forms a model actually writes it
(different case, backticks, quotes, parentheses, a call suffix, a possessive or plural ``s``, a
space or hyphen for the underscore, a markdown emphasis wrapper), and a token with a different
number is never corrected to a near match: ``fn_11`` when only ``fn_1`` exists is unknown, because
attributing a claim to the wrong function is worse than dropping it. Every unknown reference drops
the sentence that holds it; every cited line is resolved through the payload's line map, and the
file line that comes out is authoritative, never the model's guess. A verdict whose first sentence
(its primary assertion) cannot be anchored is dropped as a whole, and its candidate keeps the
deterministic evidence (invariant I4). Restored text is checked for leftover tokens and
placeholders and a failed check raises ``RestoreError``.

A name is never put into a link. Reviewed code can steer a model into writing
``https://host/?q=fn_1``; a real name there would leave the machine when a reader opens the
address, so a stand-in inside an address becomes ``[name]`` and is counted.

Known limit: the check is over the restored text, so an original identifier that happens to match
the token grammar (``file_1`` in a client repository) makes that verdict fail closed.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from codekavach.core.models.enums import Confidence, PlaceholderKind
from codekavach.core.models.finding import ModelDiscovery
from codekavach.core.models.location import Location
from codekavach.core.models.payload import (
    PLACEHOLDER_PATTERN,
    SanitisedPayload,
    parse_placeholder,
)
from codekavach.core.models.slice import CodeSlice
from codekavach.core.models.verdict import (
    DiscoveredHotspot,
    DiscoveryAnswer,
    LLMVerdict,
    join_split_words,
)
from codekavach.privacy.levels import LEVEL_PLANS
from codekavach.privacy.pseudonymise.generator import (
    aliases_in,
    canonical,
    hinted_in,
    without_roles,
)
from codekavach.privacy.restore.errors import RestoreError
from codekavach.privacy.restore.models import (
    DroppedClaim,
    DroppedSection,
    RestoredContext,
    RestoredExample,
    RestoredSanitiser,
    RestoredVerdict,
    RestoreStats,
)
from codekavach.privacy.vault.store import Vault

_NAME_BODY: Final = (
    r"(?P<kind>fn|cls|var|param|field|mod|const|file)"
    r"[_ -](?P<number>[0-9]+)"
    r"(?P<role>_[a-z]+(?:_[a-z]+)*)?"
)
_NAME: Final = rf"(?i:{_NAME_BODY})"
_POSSESSIVE: Final = r"(?P<possessive>(?i:'s|s))?"
# A token may follow a non-word character, or a markdown emphasis marker that follows one.
_START: Final = r"(?:(?<![A-Za-z0-9_])|(?<=[^A-Za-z0-9_][_*]))"
# A placeholder wrapped in backticks loses them: the phrase that replaces it is plain prose.
_SCAN: Final = re.compile(
    rf"(?P<tick>`)?(?P<placeholder>{PLACEHOLDER_PATTERN})(?(tick)`)"
    rf"|{_START}{_NAME}{_POSSESSIVE}(?![A-Za-z0-9])"
)
# An address up to where any reader or renderer would end it, and the target of a Markdown link.
# A placeholder in it does not end it, although it holds "<" and ">". The group ``scheme``
# is the whole run of characters a scheme may have, so that a long run is read once; the scheme
# begins at ``_SCHEME`` in it.
_ADDRESS: Final = re.compile(
    r"(?:(?i:(?<![a-z0-9+.-])(?:(?<!\]\()|(?=[a-z]))(?P<scheme>[a-z0-9+.-]++:))?//[A-Za-z0-9_\[]|(?i:\b(?:www\.|mailto:)))"
    rf"(?:{PLACEHOLDER_PATTERN}|[^\s<>\"'`])*"
    r"|(?<=\]\()[^()\n]*(?:\([^()\n]*\)[^()\n]*)*"
)
_SCHEME: Final = re.compile(r"\b[a-z]", re.IGNORECASE)
NAME_IN_ADDRESS: Final = "[name]"
_NAME_ONLY: Final = re.compile(_NAME)
_SENTENCE_BREAK: Final = re.compile(r"((?<=[.!?])\s+|\n+)")
_ACRONYMS: Final = frozenset({"api", "aws", "gcp", "jwt", "npm", "pypi", "sql", "ssh", "url"})


def _name_key(kind: str, number: str, role: str | None) -> str:
    """The vault key of a token: lower case, underscore separator, digits exactly as written."""
    return f"{kind.lower()}_{number}" + (role.lower() if role else "")


def _token_key(match: "re.Match[str]") -> str:
    return _name_key(match.group("kind"), match.group("number"), match.group("role"))


def _lookup_key(match: "re.Match[str]") -> str | None:
    """The key to look up for one match, or None for a placeholder that needs no lookup."""
    placeholder = match.group("placeholder")
    if placeholder is None:
        return _token_key(match)
    kind, _subtype, _index = parse_placeholder(placeholder)
    return placeholder if kind is PlaceholderKind.TERM else None


def _aliases(payload: SanitisedPayload) -> frozenset[str]:
    """The stand-ins that ``payload`` shows under another name or with a role behind them.

    None where names are in clear.
    """
    if LEVEL_PLANS[payload.level].names_retained:
        return frozenset()  # a column that the client itself calls ``col_1``
    text = payload.text.expose()
    return aliases_in(text) | hinted_in(text)


def _plain(text: str, aliases: frozenset[str] | None = None) -> str:
    """``text`` with each stand-in as the vault knows it; ``aliases`` are those of the payload."""
    return without_roles(canonical(text, aliases), aliases)


def _words(subtype: str) -> str:
    return " ".join(word.upper() if word in _ACRONYMS else word for word in subtype.split("_"))


def _exact_types(payload: SanitisedPayload) -> dict[str, str]:
    """The detector type of each placeholder of ``payload``; its label may name only a class."""
    return {ref.token: ref.exact for ref in payload.placeholders}


def _secret_phrase(subtype: str) -> str:
    """A human phrase for a secret placeholder; the value is never in the payload to restore."""
    return f"the hardcoded {_words(subtype)}"


def _personal_data_phrase(subtype: str) -> str:
    return f"the {_words(subtype)}"


def check_restored_text(text: str) -> None:
    """Raise ``RestoreError`` when restored text still holds a pseudonym or a placeholder.

    Raises:
        RestoreError: a token or a placeholder survived restoration. The text is not quoted.
    """
    if _SCAN.search(join_split_words(text)) is not None:
        raise RestoreError("restored text still holds a pseudonym or a placeholder")


def _sentences(text: str) -> list[tuple[str, str]]:
    """Split prose into ``(sentence, separator)`` pairs, so that kept text keeps its layout."""
    parts = _SENTENCE_BREAK.split(text)
    sentences = parts[0::2]
    separators = [*parts[1::2], ""]
    return list(zip(sentences, separators, strict=True))


@dataclass(slots=True)
class AbstractScope:
    """The text side of restoring an L4 verdict, where no token or placeholder can be real.

    An L4 payload carries none, so a token- or placeholder-shaped word in the answer is made up:
    the sentence that holds it is dropped as ``unknown_pseudonym`` and nothing is looked up.
    """

    claims: list[DroppedClaim] = field(default_factory=list)
    unknown: int = 0

    def prose(self, section: DroppedSection, text: str) -> tuple[str, bool]:
        """``text`` without made-up tokens, and whether its first sentence was dropped."""
        kept: list[str] = []
        primary: bool | None = None
        for sentence, separator in _sentences(text):
            if not sentence.strip():
                continue
            ok = self._clean(sentence, section)
            primary = (not ok) if primary is None else primary
            if ok:
                kept.append(sentence + separator)
        return "".join(kept).strip(), bool(primary)

    def needs(self, verdict: LLMVerdict) -> list[RestoredContext]:
        """The verdict's context requests whose symbol and reason hold no made-up token."""
        return [
            RestoredContext(kind=item.kind, symbol=item.symbol, reason=item.reason)
            for item in verdict.needs_context
            if self._clean(item.symbol, "needs_context")
            and self._clean(item.reason, "needs_context")
        ]

    def _clean(self, text: str, section: DroppedSection) -> bool:
        found = sum(1 for _ in _SCAN.finditer(join_split_words(text)))
        self.unknown += found
        self.claims.extend(
            DroppedClaim(section=section, reason="unknown_pseudonym") for _ in range(found)
        )
        return found == 0


@dataclass(slots=True, repr=False)
class _Scope:
    """The state of one ``restore`` call. It holds the originals it looked up: never shown."""

    found: Mapping[str, str]
    aliases: frozenset[str] = frozenset()
    exact: Mapping[str, str] = field(default_factory=dict)
    claims: list[DroppedClaim] = field(default_factory=list)
    unknown: int = 0
    unmappable: int = 0
    pseudonyms: int = 0
    secret: int = 0
    pii: int = 0
    term: int = 0
    in_address: int = 0

    def __repr__(self) -> str:
        return f"_Scope({len(self.claims)} claims)"


class RestoreEngine:
    """Turns a ``LLMVerdict`` in pseudonym space into a ``RestoredVerdict``.

    ``scan_id`` scopes every lookup to one scan, which is what a per-scan salt needs (the same
    pseudonym may stand for other originals in another scan). Without it the newest record of a
    name wins, as ``Vault.lookup`` does.
    """

    def __init__(self, vault: Vault, *, scan_id: str | None = None) -> None:
        self._vault = vault
        self._scan_id = scan_id

    def __repr__(self) -> str:
        return "RestoreEngine(<vault>)"

    def resolve_symbol(self, pseudonym: str) -> str | None:
        """The real name behind one pseudonym, or ``None`` when it is not a known token.

        This lets the context resolver turn a model's request for ``fn_12`` into a symbol. The
        number is matched exactly; no near match is ever tried.
        """
        match = _NAME_ONLY.fullmatch(_plain(join_split_words(pseudonym).strip()))
        if match is None:
            return None
        key = _token_key(match)
        return self._lookup([key]).get(key)

    def restore(
        self,
        verdict: LLMVerdict,
        payload: SanitisedPayload,
        slice_: CodeSlice,
        *,
        preconditions: Sequence[str] = (),
        discovered: Sequence[DiscoveredHotspot] = (),
    ) -> RestoredVerdict:
        """Restore one verdict. One vault query is issued for all its distinct tokens.

        Raises:
            RestoreError: the payload and the slice describe different candidates or slices, or
                restored text fails the leftover check.
        """
        if payload.candidate_id != slice_.candidate_id:
            raise RestoreError("the payload and the slice describe different candidates")
        if payload.slice_id is not None and payload.slice_id != slice_.id:
            raise RestoreError("the payload and the slice describe different slices")
        texts = [part for item in discovered for part in (item.title, item.reason)]
        aliases = _aliases(payload)
        found = self._lookup(_keys_of(verdict, aliases, (*preconditions, *texts)))
        scope = _Scope(found=found, aliases=aliases, exact=_exact_types(payload))
        reasoning, primary_dropped = self._prose("reasoning", verdict.reasoning, scope)
        impact, _ = self._prose("impact", verdict.impact, scope)
        remediation, _ = self._prose("remediation", verdict.remediation, scope)
        restored_preconditions = tuple(
            text
            for text in (self._prose("exploit_preconditions", p, scope)[0] for p in preconditions)
            if text.strip()
        )
        needs = self._needs(verdict, scope)
        locations = self._locations(verdict.cited_lines, payload, slice_, scope)
        example = self._example(verdict, scope)
        sanitiser = self._sanitiser(verdict, payload, slice_, scope)
        restored_discovered = self._discoveries(discovered, payload, slice_, scope)
        stats = RestoreStats(
            pseudonyms=scope.pseudonyms,
            secret_placeholders=scope.secret,
            pii_placeholders=scope.pii,
            term_placeholders=scope.term,
            unknown_pseudonyms=scope.unknown,
            unmappable_lines=scope.unmappable,
            names_kept_out_of_links=scope.in_address,
        )
        claims = tuple(scope.claims)
        if primary_dropped or (verdict.is_vulnerable is None and not needs):
            return RestoredVerdict(
                candidate_id=payload.candidate_id,
                verdict_dropped=True,
                is_vulnerable=None,
                confidence=Confidence.LOW,
                discovered=restored_discovered,
                dropped_claims=claims,
                restore_stats=stats,
            )
        for text in (
            reasoning,
            impact,
            remediation,
            *restored_preconditions,
            *(part for item in needs for part in (item.symbol, item.reason)),
        ):
            check_restored_text(text)
        return RestoredVerdict(
            candidate_id=payload.candidate_id,
            verdict_dropped=False,
            is_vulnerable=verdict.is_vulnerable,
            confidence=verdict.confidence,
            cwe=verdict.cwe,
            reasoning=reasoning,
            impact=impact,
            remediation=remediation,
            exploit_preconditions=restored_preconditions,
            needs_context=tuple(needs),
            cited_locations=tuple(locations),
            discovered=restored_discovered,
            secure_example=example,
            sanitiser=sanitiser,
            dropped_claims=claims,
            restore_stats=stats,
        )

    def restore_discovery(
        self, answer: DiscoveryAnswer, payload: SanitisedPayload, slice_: CodeSlice
    ) -> tuple[ModelDiscovery, ...]:
        """The issues suggested about a function no rule flagged, with real names and lines.

        An issue that names an unknown pseudonym or no line of the file is dropped.

        Raises:
            RestoreError: the answer, the payload and the slice do not belong together, or restored
                text fails the leftover check.
        """
        if not answer.candidate_id == payload.candidate_id == slice_.candidate_id:
            raise RestoreError("a discovery answer, its payload and its slice do not match")
        if answer.provenance.payload_hash != payload.payload_hash:
            raise RestoreError("a discovery answer names a payload this scan never made")
        texts = [part for item in answer.hotspots for part in (item.title, item.reason)]
        aliases = _aliases(payload)
        found = self._lookup(_keys_in(texts, aliases))
        scope = _Scope(found=found, aliases=aliases, exact=_exact_types(payload))
        restored = self._discoveries(answer.hotspots, payload, slice_, scope)
        seq = answer.provenance.ledger_seq
        return tuple(item.model_copy(update={"ledger_seq": seq}) for item in restored)

    def _lookup(self, keys: Iterable[str]) -> dict[str, str]:
        """One vault query for the distinct keys; no query at all when there are none."""
        distinct = list(dict.fromkeys(keys))
        if not distinct:
            return {}
        return self._vault.lookup_many(distinct, scan_id=self._scan_id)

    def _prose(self, section: DroppedSection, text: str, scope: _Scope) -> tuple[str, bool]:
        """Restore a free-text field sentence by sentence; report whether its first one dropped."""
        kept: list[str] = []
        primary_seen = False
        primary_dropped = False
        for sentence, separator in _sentences(text):
            if not sentence.strip():
                continue
            restored = self._unit(sentence, section, scope)
            if not primary_seen:
                primary_seen = True
                primary_dropped = restored is None
            if restored is not None:
                kept.append(restored + separator)
        return "".join(kept).strip(), primary_dropped

    def _needs(self, verdict: LLMVerdict, scope: _Scope) -> list[RestoredContext]:
        needs: list[RestoredContext] = []
        for item in verdict.needs_context:
            symbol = self._unit(item.symbol, "needs_context", scope)
            reason = self._unit(item.reason, "needs_context", scope)
            if symbol is None or reason is None:
                continue
            needs.append(RestoredContext(kind=item.kind, symbol=symbol, reason=reason))
        return needs

    def _example(self, verdict: LLMVerdict, scope: _Scope) -> RestoredExample | None:
        """The proposed code with real names, or nothing: a part of it would not be the example."""
        if verdict.secure_example is None:
            return None
        code = self._unit(verdict.secure_example.code, "secure_example", scope)
        if code is None:
            return None
        check_restored_text(code)
        return RestoredExample(code=code, language=verdict.secure_example.language)

    def _sanitiser(
        self, verdict: LLMVerdict, payload: SanitisedPayload, slice_: CodeSlice, scope: _Scope
    ) -> RestoredSanitiser | None:
        """What a dismissal rests on, with its real name and line; unknown parts stay empty."""
        claim = verdict.claimed_sanitiser
        if claim is None:
            return None
        name = self._unit(claim.name, "sanitiser", scope) or ""
        check_restored_text(name)
        lines = (claim.line,) if claim.line > 0 else ()
        places = self._locations(lines, payload, slice_, scope, section="sanitiser")
        return RestoredSanitiser(name=name, location=places[0] if places else None)

    def _unit(self, text: str, section: DroppedSection, scope: _Scope) -> str | None:
        """Restore one unit of text, or return None and record its claims when it is unanchored."""
        text = _plain(join_split_words(text), scope.aliases)
        unknown = [
            match
            for match in _SCAN.finditer(text)
            if (key := _lookup_key(match)) is not None and key not in scope.found
        ]
        if unknown:
            scope.unknown += len(unknown)
            scope.claims.extend(
                DroppedClaim(section=section, reason="unknown_pseudonym") for _ in unknown
            )
            return None
        text = _ADDRESS.sub(lambda address: self._address(address, scope), text)
        return _SCAN.sub(lambda match: self._replace(match, scope), text)

    @staticmethod
    def _address(address: "re.Match[str]", scope: _Scope) -> str:
        """``address`` with every stand-in for a client's name in it replaced by a fixed word."""

        def name(match: "re.Match[str]") -> str:
            if _lookup_key(match) is None:  # a secret or personal data: only its kind is written
                return match.group(0)
            scope.in_address += 1
            return NAME_IN_ADDRESS

        start = address.start()
        if address["scheme"] is not None:
            scheme = _SCHEME.search(address.string, *address.span("scheme"))
            start = scheme.start() if scheme is not None else address.end("scheme")
        before = address.string[address.start() : start]
        return before + _SCAN.sub(name, address.string[start : address.end()])

    @staticmethod
    def _replace(match: "re.Match[str]", scope: _Scope) -> str:
        placeholder = match.group("placeholder")
        if placeholder is not None:
            kind, label, _index = parse_placeholder(placeholder)
            subtype = scope.exact.get(placeholder, label)
            if kind is PlaceholderKind.TERM:
                scope.term += 1
                return scope.found[placeholder]
            if kind is PlaceholderKind.SECRET:
                scope.secret += 1
                return _secret_phrase(subtype)
            scope.pii += 1
            return _personal_data_phrase(subtype)
        scope.pseudonyms += 1
        suffix = match.group("possessive") or ""
        return scope.found[_token_key(match)] + suffix

    def _discoveries(
        self,
        discovered: Sequence[DiscoveredHotspot],
        payload: SanitisedPayload,
        slice_: CodeSlice,
        scope: _Scope,
    ) -> tuple[ModelDiscovery, ...]:
        """Each discovery restored to real names and a real line; one that cannot be is dropped.

        A discovery whose line maps to no file line, or whose title names an unknown pseudonym,
        is a hallucination and is dropped with a claim (section ``discovered``).
        """
        out: list[ModelDiscovery] = []
        for item in discovered:
            title = self._unit(item.title, "discovered", scope)
            reason, _ = self._prose("discovered", item.reason, scope)
            places = self._locations((item.line,), payload, slice_, scope, section="discovered")
            if title is None or not title.strip() or not places:
                continue
            check_restored_text(title)
            check_restored_text(reason)
            out.append(
                ModelDiscovery(
                    title=title[:120],
                    reason=reason[:300],
                    cwe=item.cwe,
                    location=places[0],
                    task=item.task,
                    verification=item.verification,
                )
            )
        return tuple(out)

    def _locations(
        self,
        cited: tuple[int, ...],
        payload: SanitisedPayload,
        slice_: CodeSlice,
        scope: _Scope,
        *,
        section: DroppedSection = "cited_lines",
    ) -> list[Location]:
        """Map each cited payload line to a real file line; an unmappable one is dropped."""
        locations: list[Location] = []
        for line in cited:
            mapped = payload.map_line(line)
            segment = None
            if mapped is not None and 0 <= mapped[0] < len(slice_.segments):
                segment = slice_.segments[mapped[0]]
            if mapped is None or segment is None or not segment.region.contains_line(mapped[1]):
                scope.unmappable += 1
                scope.claims.append(DroppedClaim(section=section, reason="unmappable_line"))
                continue
            file_line = mapped[1]
            locations.append(Location(path=segment.path, start_line=file_line, end_line=file_line))
        return locations


def _keys_of(verdict: LLMVerdict, aliases: frozenset[str], extra: Sequence[str] = ()) -> list[str]:
    """Every distinct lookup key of the verdict's free text, in first-seen order."""
    texts = [
        verdict.reasoning,
        verdict.impact,
        verdict.remediation,
        *extra,
        *(part for item in verdict.needs_context for part in (item.symbol, item.reason)),
        verdict.secure_example.code if verdict.secure_example is not None else "",
        verdict.claimed_sanitiser.name if verdict.claimed_sanitiser is not None else "",
    ]
    return _keys_in(texts, aliases)


def _keys_in(texts: Iterable[str], aliases: frozenset[str]) -> list[str]:
    """Every distinct lookup key of ``texts``, in first-seen order."""
    keys: list[str] = []
    for text in texts:
        for match in _SCAN.finditer(_plain(join_split_words(text), aliases)):
            key = _lookup_key(match)
            if key is not None:
                keys.append(key)
    return list(dict.fromkeys(keys))
