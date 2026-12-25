"""From a slice and its redaction to the payload the provider may see (E09-05).

Owning epic: E09.

``Pseudonymiser.apply`` is the one place where the pieces of E09 meet. The order is fixed: lay out
the slice (``layout_of``), check that the redaction kept the layout, classify the identifiers,
build and apply one rename plan, put the fixed lines (header, labels, elision markers, stub
summaries) back, verify that the result parses to the node-type sequence of its input, build the
line map, run the survival self-check, and only then build the ``SanitisedPayload``.

The text that the redactor works on is ``layout_of(slice_, level).text``. The renamer blanks
comments, which are most of the fixed lines; they are put back afterwards from the layout, which
holds no client data.

Levels. L1 replaces only values: the redacted text is the payload and nothing is classified or
renamed. L2 and L3 take the full path, and a configuration file or SQL, which has no syntax tree
here, the word by word path of ``structured``. L4 sends facts and no code
(``privacy.facts``) and L0 sends nothing, so both raise ``PseudonymError``.

Failure. Any exception from a step is raised as ``PseudonymError`` with the type of the failure
and no text, and no partial payload is ever returned (invariant I4). There is no path that
returns the original text.
"""

import re
from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from codekavach.core.models import (
    CodeSlice,
    PrivacyLevel,
    RawCode,
    SanitisedPayload,
    SanitisedText,
    SegmentRole,
)
from codekavach.core.models.payload import find_placeholders
from codekavach.core.models.text import split_lines
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.parsing import REGISTRY, ParsedFile, parse
from codekavach.parsing.imports import DefaultImportResolver, attach_imports
from codekavach.parsing.loader import is_jsx_dialect
from codekavach.parsing.symbols import build_symbol_table
from codekavach.privacy.detect.mask import blank_own_placeholders
from codekavach.privacy.detect.terms import TERM_WORD
from codekavach.privacy.egress.textview import mark_invisible
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.allowlist import (
    PublicAllowlist,
    blank_public_specifiers,
    blank_standard_imports,
)
from codekavach.privacy.pseudonymise.classify import (
    ClassificationResult,
    ConservativeCounts,
    classify_all,
)
from codekavach.privacy.pseudonymise.evidence import (
    blank_public_schemes,
    blank_security_strings,
)
from codekavach.privacy.pseudonymise.generator import (
    PseudonymGenerator,
    PseudonymKind,
    SecurityRole,
    canonical,
)
from codekavach.privacy.pseudonymise.linemap import (
    LayoutLine,
    LineKind,
    PayloadLayout,
    layout_of,
    map_layout,
)
from codekavach.privacy.pseudonymise.mapping import MappingBatch, MappingEntry
from codekavach.privacy.pseudonymise.perturb import apply_perturbations
from codekavach.privacy.pseudonymise.plan import EditReason, file_labels
from codekavach.privacy.pseudonymise.policy import DEFAULT_POLICY, LiteralPolicy, use_policy
from codekavach.privacy.pseudonymise.project import ProjectNames, project_names
from codekavach.privacy.pseudonymise.renamers.base import RenameReport
from codekavach.privacy.pseudonymise.renamers.registry import RenamerRegistry, default_registry
from codekavach.privacy.pseudonymise.residue import keywords_of
from codekavach.privacy.pseudonymise.roles import with_roles
from codekavach.privacy.pseudonymise.structured import (
    blank_public_words,
    replaced_words,
    rewrite,
    words_version,
)
from codekavach.privacy.pseudonymise.validate import check_against, signature_of
from codekavach.privacy.redact.redactor import RedactionResult
from codekavach.privacy.slicing.elide import comment_prefix
from codekavach.privacy.slicing.forms import StructuredForm, form_of

PSEUDONYMISE_VERSION: Final = "e09.9"
"""The version of the transformation. A change here invalidates cached verdicts, because a
cached answer refers to the payload that a given version produced."""

_MIN_SURVIVOR_LENGTH: Final = 4
_WORD: Final = re.compile(r"[\w$]+")
_TERM_WORD: Final = re.compile(TERM_WORD.encode("ascii"))
_IDENTIFIER: Final = re.compile(r"#?[\w$]+")


@dataclass(frozen=True, slots=True)
class PayloadProvenance:
    """What was kept and what was conservative in one payload; counts and public names only.

    Held by the caller and not part of ``SanitisedPayload``, whose fields are fixed. Every field
    is safe to record: no original identifier of the client appears in it.
    """

    pseudonymise_version: str
    level: PrivacyLevel
    allowlist_version: str | None
    grammar_version: str | None
    kept_public_names: tuple[str, ...] = ()
    conservative: ConservativeCounts = field(default_factory=ConservativeCounts)
    report: RenameReport = field(default_factory=RenameReport)


@dataclass(frozen=True, slots=True, repr=False)
class PseudonymisationResult:
    """The payload, the mappings to persist, and the provenance."""

    payload: SanitisedPayload
    batch: MappingBatch
    provenance: PayloadProvenance

    def __repr__(self) -> str:
        return f"PseudonymisationResult({self.provenance.level.value})"


@dataclass(frozen=True, slots=True, repr=False)
class NameFacts:
    """What the names of a slice are, read before a redaction hides part of the text.

    ``hidden`` holds the public names that contain a business word and are renamed for it.
    ``project`` says which member calls name a function the slice defines.
    """

    hidden: frozenset[str]
    project: ProjectNames

    def __repr__(self) -> str:
        return "NameFacts(<slice>)"


class Pseudonymiser:
    """Builds the payload of one candidate; it holds settings, never a salt or a text.

    ``internal_names`` are the namespaces the project declares. An import below one of them is the
    client's, even when its first segment is the name of a public vendor.
    """

    def __init__(
        self,
        *,
        allowlist_extra: Collection[str] = (),
        project_root: Path | None = None,
        internal_names: Collection[str] = (),
        registry: RenamerRegistry | None = None,
        literals: LiteralPolicy = DEFAULT_POLICY,
        perturbations: Sequence[str] = (),
    ) -> None:
        self._literals = literals
        self._perturbations = tuple(perturbations)
        self._extra = tuple(allowlist_extra)
        self._root = project_root if project_root is not None else Path()
        self._internal = frozenset(internal_names)
        self._registry = registry if registry is not None else default_registry()

    @staticmethod
    def layout(slice_: CodeSlice, level: PrivacyLevel) -> PayloadLayout:
        """The layout of ``slice_``: its ``text`` is what the redactor must be given."""
        return layout_of(slice_, level)

    def apply(
        self,
        slice_: CodeSlice,
        redaction: RedactionResult,
        *,
        salt: ScanSalt,
        level: PrivacyLevel,
        scan_id: str,
        generator: PseudonymGenerator | None = None,
    ) -> tuple[SanitisedPayload, MappingBatch]:
        """The payload and the mapping batch of ``slice_``; see ``process`` for the provenance."""
        result = self.process(
            slice_, redaction, salt=salt, level=level, scan_id=scan_id, generator=generator
        )
        return result.payload, result.batch

    def process(
        self,
        slice_: CodeSlice,
        redaction: RedactionResult,
        *,
        salt: ScanSalt,
        level: PrivacyLevel,
        scan_id: str,
        generator: PseudonymGenerator | None = None,
        facts: "NameFacts | None" = None,
        roles: Mapping[str, SecurityRole] | None = None,
    ) -> PseudonymisationResult:
        """The payload, the mapping batch and the provenance of ``slice_``.

        ``redaction`` is the redaction of ``Pseudonymiser.layout(slice_, level).text``.

        ``generator`` is the scan's generator. Pass the same one for every payload of a scan (and
        for the context rounds of a candidate) so that a symbol keeps its token in each of them;
        without one a fresh generator numbers only the names of this slice, so the same function
        gets different tokens in different slices. The mapping batch holds only the tokens that
        appear in this payload, whatever else the generator has numbered.

        ``facts`` is what ``renamed_names`` read from this slice before its redaction.

        ``roles`` are the parts that names play in the finding (``roles.roles_of``). They are
        shown only when the generator has role hints on.

        Raises:
            PseudonymError: any step failed, or the level sends no code (L0, and L4, whose payload
                ``privacy.facts`` makes); the message names the step and no text.
        """
        if level is PrivacyLevel.L0:
            raise PseudonymError("nothing is sent at L0, so there is no payload")
        if level is PrivacyLevel.L4:
            raise PseudonymError("L4 sends abstract facts, so there is no code to pseudonymise")
        try:
            with use_policy(self._literals):
                result = self._process(
                    slice_,
                    redaction,
                    salt=salt,
                    level=level,
                    scan_id=scan_id,
                    generator=generator,
                    facts=facts,
                    roles=roles or {},
                )
            if self._perturbations:
                result = apply_perturbations(result, self._perturbations, slice_)
            return result
        except PseudonymError:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed: every failure aborts the candidate
            raise PseudonymError(f"pseudonymisation failed ({type(exc).__name__})") from None

    def renamed_names(
        self, slice_: CodeSlice, text: str, terms: Sequence[tuple[int, int]] = ()
    ) -> tuple[tuple[tuple[int, int], ...], "NameFacts | None"]:
        """The byte ranges of ``text`` that need no placeholder, and what ``process`` must be given.

        ``text`` is the layout of ``slice_`` before its redaction and ``terms`` the byte ranges of
        the business words in it. The ranges are the names that ``process`` replaces when it is
        given the second value; a public name that holds a business word is one of them, because a
        placeholder inside a name is not code. A keyword that only contains such a word (``port``
        in ``import``) is among the ranges too and stays: it says nothing of the client. There are
        no ranges and no facts when the text does not parse: then nothing may count on a name
        being replaced.

        Raises:
            PseudonymError: the names cannot be read.
        """
        try:
            if (form := _form(slice_)) is not None:
                return replaced_words(text, form), None
            parsed, classification, allowlist, project = self._classified(slice_, text)
            if parsed.error_count or parsed.tree is None:
                return (), None
            data = text.encode("utf-8")
            words = [
                (match.start(), match.end())
                for start, end in terms
                for match in _TERM_WORD.finditer(data, start, end)
            ]
            renamer = self._registry.get(slice_.language)
            hidden = renamer.public_names_at(parsed, classification, words)
            classification = classification.hiding(hidden)
            ranges = {
                *renamer.replaced_ranges(parsed, classification, allowlist),
                *renamer.keywords_around(parsed, words),
            }
            return tuple(sorted(ranges)), NameFacts(hidden, project)
        except PseudonymError:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed: every failure aborts the candidate
            raise PseudonymError(f"reading the names failed ({type(exc).__name__})") from None

    # --- the steps -------------------------------------------------------------------------

    def _classified(
        self, slice_: CodeSlice, text: str, facts: "NameFacts | None" = None
    ) -> tuple[ParsedFile, ClassificationResult, PublicAllowlist, ProjectNames]:
        """``text``, a layout of ``slice_``, parsed and with every name classified.

        Every level that is renamed has the layout of L3, so the lines of ``text`` are its lines.
        """
        language = slice_.language
        # The payload is parsed under its own name, so the dialect (.tsx) comes from the slice.
        jsx = any(is_jsx_dialect(language, segment.path) for segment in slice_.segments)
        parsed = parse("payload", language, text, jsx=jsx)
        table = attach_imports(
            build_symbol_table(parsed, REGISTRY.get(language)),
            parsed,
            DefaultImportResolver(language, internal_names=self._internal),
            project_root=self._root,
        )
        allowlist = PublicAllowlist.bundled(language, extra=self._extra)
        project = (
            project_names(slice_, layout_of(slice_, PrivacyLevel.L3), table)
            if facts is None
            else facts.project
        )
        classified = classify_all(
            parsed,
            table,
            allowlist=allowlist,
            hidden=() if facts is None else facts.hidden,
            project=project,
        )
        return parsed, classified, allowlist, project

    def _process(
        self,
        slice_: CodeSlice,
        redaction: RedactionResult,
        *,
        salt: ScanSalt,
        level: PrivacyLevel,
        scan_id: str,
        generator: PseudonymGenerator | None,
        facts: NameFacts | None,
        roles: Mapping[str, SecurityRole],
    ) -> PseudonymisationResult:
        layout = layout_of(slice_, level)
        _check_redaction(layout, redaction)
        if level is PrivacyLevel.L1:
            text = mark_invisible(redaction.text)
            line_map = map_layout(layout, text)
            payload = SanitisedPayload.build(
                candidate_id=slice_.candidate_id,
                slice_id=slice_.id,
                text=SanitisedText(text),
                level=level,
                line_map=line_map,
            )
            provenance = PayloadProvenance(PSEUDONYMISE_VERSION, level, None, None)
            return PseudonymisationResult(payload, MappingBatch(scan_id), provenance)
        if (form := _form(slice_)) is not None:
            names = generator if generator is not None else PseudonymGenerator(salt)
            return self._structured(
                slice_, redaction, layout, form=form, level=level, scan_id=scan_id, generator=names
            )
        return self._full(
            slice_,
            redaction,
            layout,
            salt=salt,
            level=level,
            scan_id=scan_id,
            generator=generator,
            facts=facts,
            roles=roles,
        )

    @staticmethod
    def _structured(
        slice_: CodeSlice,
        redaction: RedactionResult,
        layout: PayloadLayout,
        *,
        form: StructuredForm,
        level: PrivacyLevel,
        scan_id: str,
        generator: PseudonymGenerator,
    ) -> PseudonymisationResult:
        """The payload of a configuration file or of SQL: every word that is not public replaced.

        It has no syntax tree to compare. What is checked instead is that the lines and the
        placeholders are the ones of the input, that the finished text holds no word outside the
        closed vocabulary (``structured.check_closed``), and that no original survives.
        """
        labels = file_labels(generator, (segment.path for segment in slice_.segments))
        rewritten = rewrite(redaction.text, form, generator)
        text = _restore_fixed_lines(layout, redaction.text, rewritten, labels)
        if Counter(find_placeholders(text)) != Counter(find_placeholders(redaction.text)):
            raise PseudonymError("pseudonymisation changed the placeholders of the text")
        text = mark_invisible(text)
        assignments = _used(generator.assignments(), text)
        _check_survival(blank_public_words(text), assignments, frozenset())
        payload = SanitisedPayload.build(
            candidate_id=slice_.candidate_id,
            slice_id=slice_.id,
            text=SanitisedText(text),
            level=level,
            pseudonym_count=len(assignments),
            line_map=map_layout(layout, text),
            structured=True,
        )
        provenance = PayloadProvenance(PSEUDONYMISE_VERSION, level, words_version(), None)
        return PseudonymisationResult(payload, _batch(scan_id, slice_, assignments), provenance)

    def _full(
        self,
        slice_: CodeSlice,
        redaction: RedactionResult,
        layout: PayloadLayout,
        *,
        salt: ScanSalt,
        level: PrivacyLevel,
        scan_id: str,
        generator: PseudonymGenerator | None,
        facts: NameFacts | None,
        roles: Mapping[str, SecurityRole],
    ) -> PseudonymisationResult:
        language = slice_.language
        spec = REGISTRY.get(language)
        renamer = self._registry.get(language)
        parsed, classification, allowlist, _ = self._classified(slice_, redaction.text, facts)
        generator = generator if generator is not None else PseudonymGenerator(salt)
        labels = file_labels(generator, (segment.path for segment in slice_.segments))
        plan, report = renamer.plan_with_report(
            parsed, classification, generator, allowlist=allowlist, level=level
        )
        renamed = renamer.rename(RawCode(redaction.text), plan)
        text = _restore_fixed_lines(layout, redaction.text, renamed, labels)
        expanded = [e.start_byte for e in plan.edits if e.reason is EditReason.SHORTHAND_KEY]
        if parsed.tree is None:
            raise PseudonymError("the redacted text has no syntax tree")
        check_against(
            signature_of(parsed.tree.root_node, expanded=expanded), text, spec, jsx=parsed.jsx
        )
        if Counter(find_placeholders(text)) != Counter(find_placeholders(redaction.text)):
            raise PseudonymError("pseudonymisation changed the placeholders of the text")
        text = mark_invisible(text)
        assignments = _used(generator.assignments(), text)
        text = with_roles(text, assignments, generator, roles)
        line_map = map_layout(layout, text)
        kept = classification.kept_public_names()
        searched = blank_public_specifiers(
            blank_standard_imports(blank_security_strings(text)), allowlist.package_names()
        )
        _check_survival(searched, assignments, frozenset(kept) | keywords_of(language))
        batch = _batch(scan_id, slice_, assignments)
        payload = SanitisedPayload.build(
            candidate_id=slice_.candidate_id,
            slice_id=slice_.id,
            text=SanitisedText(text),
            level=level,
            pseudonym_count=len(assignments),
            line_map=line_map,
        )
        provenance = PayloadProvenance(
            pseudonymise_version=PSEUDONYMISE_VERSION,
            level=level,
            allowlist_version=allowlist.version(),
            grammar_version=spec.grammar_version,
            kept_public_names=kept,
            conservative=classification.counts,
            report=report,
        )
        return PseudonymisationResult(payload, batch, provenance)


def _form(slice_: CodeSlice) -> StructuredForm | None:
    """The form of a slice of a configuration file or SQL; ``None`` for a slice of code."""
    return form_of(slice_.segments[0].path, slice_.language)


def _batch(
    scan_id: str,
    slice_: CodeSlice,
    assignments: tuple[tuple[PseudonymKind, str, str], ...],
) -> MappingBatch:
    primary = next(s for s in slice_.segments if s.role is SegmentRole.PRIMARY)
    return MappingBatch(
        scan_id,
        tuple(
            MappingEntry(token, original, kind, primary.path)
            for kind, original, token in assignments
        ),
    )


def _used(
    assignments: tuple[tuple[PseudonymKind, str, str], ...], text: str
) -> tuple[tuple[PseudonymKind, str, str], ...]:
    """The assignments whose token appears in ``text``: a shared generator numbers more names."""
    present = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", canonical(text)))
    return tuple(item for item in assignments if item[2] in present)


def _check_redaction(layout: PayloadLayout, redaction: RedactionResult) -> None:
    """The redaction must have the line structure and the fixed lines of the layout."""
    lines = split_lines(redaction.text)
    if len(lines) != len(layout.lines):
        raise PseudonymError(
            f"the redaction has {len(lines)} lines and the layout {len(layout.lines)}"
        )
    for expected, actual in zip(layout.lines, lines, strict=True):
        if expected.kind not in (LineKind.SEGMENT, LineKind.STUB) and expected.text != actual:
            raise PseudonymError("the redaction changed a fixed line of the layout")


def _restore_fixed_lines(
    layout: PayloadLayout, redacted: str, renamed: str, labels: dict[str, str]
) -> str:
    """``renamed`` with the lines that the renamer blanked put back from the layout."""
    prefix = comment_prefix(layout.language)
    before = split_lines(redacted)
    lines = split_lines(renamed)
    if len(lines) != len(layout.lines):
        raise PseudonymError("renaming changed the number of lines")
    for number, line in enumerate(layout.lines):
        lines[number] = _fixed_line(line, before[number], labels, prefix, lines[number])
    return "\n".join(lines) + "\n"


def _fixed_line(
    line: LayoutLine, redacted: str, labels: dict[str, str], prefix: str, renamed: str
) -> str:
    if line.kind is LineKind.LABEL and line.path is not None:
        return f"{prefix} {labels[line.path]}"
    if line.kind in (LineKind.HEADER, LineKind.ELISION, LineKind.SEPARATOR, LineKind.TAG):
        return line.text
    if line.kind is LineKind.STUB and redacted.lstrip().startswith(prefix):
        return redacted  # a summary line of ours; a stub holds no comment from the source
    return renamed


def _check_survival(
    text: str,
    assignments: Sequence[tuple[PseudonymKind, str, str]],
    kept: frozenset[str],
) -> None:
    """Raise if an original name of four characters or more is still in ``text``.

    This repeats a part of the egress guard on purpose (E12-02, the authoritative control): a
    renamer bug then fails here, close to its cause, and does not rely on a later stage. Only a
    name that stays in clear by design is allowed: a public name of the file (which is also the
    only kind of shorthand key the renamer writes as ``key: token``), and a word of the language,
    which can be the name of a client's file as well (``./default`` beside ``export default``).
    The label of a placeholder is ours: the client's name ``email`` does not survive in
    ``<PII:email:1>``.
    """
    text = blank_own_placeholders(text)
    words = set(_WORD.findall(blank_public_schemes(text)))
    for _, original, _token in assignments:
        if len(original) < _MIN_SURVIVOR_LENGTH or original in kept:
            continue
        if _IDENTIFIER.fullmatch(original):
            if original.removeprefix("#") in words:
                raise PseudonymError("an original name survives in the payload")
        elif original in text:
            raise PseudonymError("an original name survives in the payload")
