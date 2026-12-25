"""The eight leak scanners the egress guard runs over the final request body (invariant I6).

Owning epic: E12 (issue E12-02). They satisfy ``LeakScanner`` from ``guard`` and report hits as a
count and an offset, never as text.

======================  ===================  ==================================================
scanner id              block code           what it checks
======================  ===================  ==================================================
``residual_secret``     ``residual_secret``  the E08 secret detectors, run again on the body
``residual_pii``        ``residual_pii``     the E08 personal-data detectors, run again
``vault_original``      ``vault_identifier`` every original of 4+ characters the vault holds
``domain_term``         ``domain_term``      ``privacy.domain_terms``, matched as E08-03 matches
``protected_value``     ``protected_content``  the values of ``codekavach privacy protect``
``budget``              ``size_budget``,     body size, and a token bucket per provider
                        ``rate_budget``
``exact_label``         ``exact_label``      a placeholder label too exact for the provider
``aggregation``         ``aggregation_budget``  the union share of the repository disclosed
======================  ===================  ==================================================

**Why detect again.** Redaction ran on the slice; the body holds more than the slice. A template
variable, a schema description or a bug in payload assembly can add a value that never passed the
redactor, and a check is only meaningful if it is independent of the step it checks. The detectors
use the same confidence floor as redaction (``privacy.detect.min_confidence``), so a value that
redaction would have replaced and did not is a hit; a false positive here blocks a request, which is
why the floor is the one knob and why a block never quotes the value.

**The vault automaton.** One ``AhoCorasick`` (the class of E08-03, not a second one) is built per
scan from ``vault.iter_originals(min_len=4)``, minus names on the public allowlist, minus tokens
of the pseudonym grammar; a placeholder of ours is blanked before the search. It is the most
sensitive structure in the process after the vault: the scanner keeps nothing else (no list of
originals), nothing serialises it (``__ck_never_persist__``), it has no accessor that returns a
pattern, and
``release`` drops it when the scan ends. Matching is a case-insensitive substring match over the
normalised views of ``textview`` (JSON-unescaped, zero-width characters removed, lookalike
letters folded), which also finds the case-sensitive form. It is a verbatim check with
normalisation, not a semantic one.

**Registered values.** The guard holds no text of a registered value, only keyed hashes, and finds
one written with any separators (``codekavach.privacy.protect.values``). A store that cannot be
trusted makes the scanner fail, which blocks every request.

**Cost.** A vault original that is an ordinary word (``value``, ``result``) blocks a body that
contains that word anywhere, including in the instruction text around the payload. That is the
price of a substring check that does not trust where in the body a name sits; a stage that builds
the instruction text should avoid vocabulary that its own scan renamed. One narrowing: inside a
run that is exactly a word the tool writes into every payload (``_TOOL_WORDS``: the stub labels,
the effect-summary grammar, the header), only an original equal to the whole word is a hit, so
the client variable ``resolved`` does not match the stub label ``unresolved``.

**Public import paths.** A listed package stays in clear where it is imported, so a quoted path
that is exactly one (``"github.com/labstack/echo"``) is not searched for the client name
``labstack``. The same word anywhere else in the body is.

In a text that imports a public package, the words of that package's name are the package's
(``imported_public_words``): a client string ``"sqlite3"`` does not block the code that calls
``sqlite3.connect``. In a text that does not import it, the word is still a hit.

**Levels.** The vault holds the names that L2 and L3 renamed, in this scan or an earlier scan of
the same project. An L1 payload keeps names in clear by definition (ADR-0010), so it is not
compared with the vault; the other scanners run at every level.

**Rebuilds.** The automaton is built by ``warm`` before the first request. When the vault holds a
different number of originals at a later request (a context round added mappings), it is rebuilt,
because a stale automaton would pass a new original.
"""

import re
import threading
import time
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Sequence
from typing import Final

from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import Language, PlaceholderKind, PrivacyLevel, RawCode, TrustTier
from codekavach.privacy import route_map
from codekavach.privacy.detect.base import TypedSpan
from codekavach.privacy.detect.build import DetectorSet, build_detectors
from codekavach.privacy.detect.mask import PLACEHOLDER_MASK_PATTERN, blank_own_placeholders
from codekavach.privacy.detect.runner import detect_with_report
from codekavach.privacy.detect.terms import MIN_TERM_LENGTH, AhoCorasick, DomainTermDetector, fold
from codekavach.privacy.detect.vocabulary import is_coarse
from codekavach.privacy.egress.guard import (
    BoundScanner,
    LeakScanner,
    ScannerRegistry,
    VaultOriginals,
)
from codekavach.privacy.egress.models import EgressMeta, LeakHit
from codekavach.privacy.egress.textview import forget, normalise, view_of
from codekavach.privacy.ir import render as ir_render
from codekavach.privacy.levels import LEVEL_PLANS
from codekavach.privacy.protect.values import ValueMatcher
from codekavach.privacy.pseudonymise.allowlist import (
    NoAllowlistError,
    PublicAllowlist,
    blank_public_specifiers,
    blank_standard_imports,
    imported_public_names,
    imported_public_words,
)
from codekavach.privacy.pseudonymise.evidence import (
    blank_public_schemes,
    blank_security_strings,
    is_html_tags,
)
from codekavach.privacy.pseudonymise.generator import DISPLAY_KINDS, ROLE_SUFFIX, PseudonymKind
from codekavach.privacy.pseudonymise.linemap import header_text
from codekavach.privacy.pseudonymise.literals import is_public_ending
from codekavach.privacy.pseudonymise.residue import keywords_of
from codekavach.privacy.pseudonymise.structured import blank_public_words
from codekavach.privacy.slicing.elide import elision_marker
from codekavach.privacy.slicing.languages import SHAPES
from codekavach.privacy.slicing.metrics import ScanDisclosure
from codekavach.privacy.slicing.stubs import PAYLOAD_VOCABULARY

_log = get_logger("codekavach.privacy.egress")
NOTHING_PROTECTED: Final = ValueMatcher((), b"no values are registered")
MIN_ORIGINAL_LENGTH: Final = 4  # invariant I6's own threshold
SCANNER_IDS: Final = (
    "aggregation",
    "budget",
    "domain_term",
    "exact_label",
    "protected_value",
    "residual_pii",
    "residual_secret",
    "vault_original",
)
_PATH: Final = "request-body"
_WORD: Final = re.compile(r"[\w$]+")
_WORD_CHARS: Final = "".join(chr(n) if _WORD.fullmatch(chr(n)) else " " for n in range(128))
_TOKEN: Final = re.compile(
    "(?:"
    + "|".join((*(kind.value for kind in PseudonymKind), *DISPLAY_KINDS))
    + rf")_[0-9]+{ROLE_SUFFIX}"
)
_HINTED: Final = re.compile(
    rf"(?:{'|'.join(PseudonymKind)})_[1-9][0-9]*{ROLE_SUFFIX.removesuffix('?')}"
)
# What stands for a value of the program after renaming: ``var_12``, ``var_12.field_3``,
# ``param_4.strip``. Only a stand-in may hold a digit.
_REFERENCE: Final = re.compile(
    rf"(?:{'|'.join(PseudonymKind)})_[1-9][0-9]*+{ROLE_SUFFIX}"
    rf"(?:[?!]?\.(?:(?:{'|'.join(PseudonymKind)})_[1-9][0-9]*+{ROLE_SUFFIX}|[A-Za-z_]++(?![0-9])))*+"
)
# The words the tool writes into every payload around the client's code (see OriginalMatcher).
# The labels of placeholders are not among them: a whole placeholder is blanked before a search
# (``blank_own_placeholders``), and ``password`` anywhere else is a word like any other.
_TOOL_WORDS: Final = PAYLOAD_VOCABULARY | frozenset(
    word
    for language in sorted(SHAPES)
    for text in (header_text(language, PrivacyLevel.L3), elision_marker(language))
    for word in re.findall(r"[a-z_]{3,}", text)
)
_PATH_PATTERN: Final = re.compile(r"\A[\w$]+(?:[./\\][\w$]+)+")
_BYTE_WORD: Final = re.compile(rb"[A-Za-z0-9_$]+")
_OWN_WORDS: Final = frozenset(normalise(word) for word in _TOOL_WORDS)
_KEYWORDS: Final = frozenset(
    normalise(word) for language in sorted(SHAPES) for word in keywords_of(language)
)
_CLOSED_WORDS: Final = ir_render.CLOSED_WORDS | route_map.CLOSED_WORDS


def _words(text: str) -> list[str]:
    """``_WORD.findall(text)``; for a text of ASCII characters only, several times faster."""
    return text.translate(_WORD_CHARS).split() if text.isascii() else _WORD.findall(text)


def _hit(scanner_id: str, code: str, count: int, first: int) -> tuple[LeakHit, ...]:
    return (LeakHit(scanner_id=scanner_id, block_code=code, count=count, first_offset=first),)


# --- residual secrets and personal data -----------------------------------------------------


class _DetectorScanner:
    """Runs the scan's detectors again over the body and reports spans of one kind.

    ``detectors`` is the set the prepare stage redacted with, so a layer that depends on the scan
    (what an external engine found) is checked here too. Without it the set is built from the
    settings.
    """

    id: str
    __ck_never_persist__ = True

    def __init__(
        self,
        scanner_id: str,
        block_code: str,
        kind: PlaceholderKind,
        detectors: DetectorSet | None = None,
    ) -> None:
        self.id = scanner_id
        self._code = block_code
        self._kind = kind
        self._settings: Settings | None = None
        self._registry = detectors.residual(kind) if detectors is not None else None
        self._fixed = detectors is not None

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"

    def bind(self, vault: VaultOriginals | None, settings: Settings) -> None:
        """Receive the settings; the registry is rebuilt only when they change what it holds."""
        if self._registry is None or (not self._fixed and _key(self._settings) != _key(settings)):
            self._registry = build_detectors(settings).residual(self._kind)
        self._settings = settings

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        """Hits as a count and the byte offset of the first, in the unescaped view of the body."""
        if self._settings is None or self._registry is None:
            raise RuntimeError("scanner used before it was bound")
        text = view_of(body).strings
        spans, _ = detect_with_report(
            RawCode(text),
            path=_PATH,
            language=Language.UNKNOWN,
            settings=self._settings,
            registry=self._registry,
        )
        found = [span for span in spans if span.kind is self._kind]
        if found:
            found = self._without_references(found, text.encode())
        if not found:
            return ()
        return _hit(self.id, self._code, len(found), min(span.start_byte for span in found))

    def _without_references(self, spans: list[TypedSpan], text: bytes) -> list[TypedSpan]:
        """The spans that can hold a value of the client."""
        return spans


def _key(settings: Settings | None) -> object:
    """What decides which detectors a set holds."""
    if settings is None:
        return None
    privacy = settings.privacy
    return (tuple(sorted(privacy.pii_locales)), privacy.detect.ner, settings.plugins)


class ResidualSecretScanner(_DetectorScanner):
    """The secret detectors, external engines' findings and plugins, run again on the body.

    A stand-in is no secret: ``{"X-CSRFToken": var_12}`` hands a variable on, and the digits make
    the detectors take it for a token without quotes.
    """

    def __init__(self, detectors: DetectorSet | None = None) -> None:
        super().__init__("residual_secret", "residual_secret", PlaceholderKind.SECRET, detectors)

    def _without_references(self, spans: list[TypedSpan], text: bytes) -> list[TypedSpan]:
        return [
            span
            for span in spans
            if not _REFERENCE.fullmatch(text[span.start_byte : span.end_byte].decode())
        ]


class ResidualPiiScanner(_DetectorScanner):
    """The personal-data detectors of ``privacy.pii_locales`` and plugins, run again on the body.

    The checksum-validated formats (card numbers, Aadhaar, PAN, IBAN) are exact; the others
    (phone numbers, dates of birth) can match innocent text. The confidence floor
    ``privacy.detect.min_confidence`` decides which are reported, the same floor redaction uses.
    """

    def __init__(self, detectors: DetectorSet | None = None) -> None:
        super().__init__("residual_pii", "residual_pii", PlaceholderKind.PII, detectors)


# --- the vault automaton ----------------------------------------------------------------------


class OriginalMatcher:
    """A case-insensitive substring matcher over normalised patterns; it answers counts only.

    Patterns made of word characters only can sit inside one run of word characters, so they are
    matched against the distinct runs of the text and the result is multiplied by how often each
    run occurs. A pattern with spaces or punctuation is matched against the whole text. There is
    no method that returns a pattern, and the object never persists.

    ``public_run`` says that a whole run of word characters is a published API name (``connect``,
    ``jsonify``). The pseudonymiser leaves such a name in clear on purpose, so it is not searched:
    an original such as ``conn`` would otherwise match inside ``connect`` and block every request
    that calls it. Only a run that is exactly a public name is skipped; ``my_connect`` is not.

    ``tool_words`` are words the tool itself writes into a payload (a stub's ``unresolved`` label,
    the effect-summary grammar, the header). In a run that is exactly one of them only a pattern
    covering the whole run counts: the original ``resolved`` inside the label ``unresolved`` is the
    tool's own text, while an original that *is* ``unresolved`` is still a hit. A stand-in with a
    role behind it (``var_3_tainted``) is such a word too, for an original called ``tainted``.
    """

    __slots__ = ("_other", "_public_run", "_tool_words", "_words")
    __ck_never_persist__ = True

    def __init__(
        self,
        patterns: Iterable[str],
        *,
        public_run: Callable[[str], bool] | None = None,
        tool_words: Collection[str] = (),
    ) -> None:
        self._public_run = public_run
        self._tool_words = frozenset(normalise(word) for word in tool_words)
        words: list[str] = []
        other: list[str] = []
        for pattern in dict.fromkeys(patterns):
            (words if _WORD.fullmatch(pattern) else other).append(pattern)
        self._words = AhoCorasick(words) if words else None
        self._other = AhoCorasick(other) if other else None

    def __repr__(self) -> str:
        return "OriginalMatcher(<patterns>)"

    def __len__(self) -> int:
        return sum(len(part) for part in (self._words, self._other) if part is not None)

    def scan(
        self, text: str, imported: Collection[str] = (), taken: Collection[str] = ()
    ) -> tuple[int, int]:
        """``(count, first_offset)`` over ``text``; ``(0, -1)`` when nothing matches.

        ``imported`` are the words of the public packages that ``text`` imports: they are not
        searched, nor is a path that begins with one and holds public names only (``os.path``).
        ``taken`` are the names that ``text`` takes from those packages. In such a run, as in a
        tool word, only a pattern covering the whole run counts.
        """
        count, first = 0, -1
        if self._words is not None:
            positions: dict[str, int] = {}
            single = blank_public_schemes(text)
            for run, times in Counter(_words(single)).items():
                if run in imported or (self._public_run is not None and self._public_run(run)):
                    continue
                whole_only = (
                    run in self._tool_words or run in taken or _HINTED.fullmatch(run) is not None
                )
                for start, end, _index in self._words.finditer(run):
                    if whole_only and (start, end) != (0, len(run)):
                        continue  # a part of a word that is not the client's
                    count += times
                    if not positions:  # where each run occurs first; a clean text never needs it
                        for match in _WORD.finditer(single):
                            positions.setdefault(match.group(), match.start())
                    position = positions[run]
                    if first < 0 or position + start < first:
                        first = position + start
        if self._other is not None:
            for start, end, _index in self._other.finditer(text):
                if imported and self._public_path(text[start:end], imported):
                    continue
                count += 1
                if first < 0 or start < first:
                    first = start
        return count, first

    def _public_path(self, matched: str, imported: Collection[str]) -> bool:
        if _PATH_PATTERN.fullmatch(matched) is None:
            return False
        head, *rest = _WORD.findall(matched)
        public = self._public_run
        return head in imported and all(
            word in imported or (public is not None and public(word)) for word in rest
        )


def _public_names(settings: Settings) -> tuple[list[PublicAllowlist], frozenset[str]]:
    """The allowlists of every language that has one, and the names they list as members."""
    lists: list[PublicAllowlist] = []
    members: set[str] = set()
    for language in Language:
        try:
            allowlist = PublicAllowlist.from_settings(language, settings)
        except NoAllowlistError:
            continue
        lists.append(allowlist)
        for package in allowlist.package_names():
            members.update(allowlist.members_of(package))
    return lists, frozenset(members)


def _kept(original: str, lists: list[PublicAllowlist], members: frozenset[str]) -> bool:
    """Whether ``original`` is checked: neither a public name nor a pseudonym.

    Nor a bare file ending or a bare HTML tag: an older version kept ``.html`` and ``<b>`` as names,
    and the vault of a project outlives the version.
    """
    if len(original) < MIN_ORIGINAL_LENGTH or original in members:
        return False
    if is_public_ending(original) or is_html_tags(original):
        return False
    if _TOKEN.fullmatch(original.casefold()):
        return False
    return not any(allowlist.is_public(original) for allowlist in lists)


class VaultOriginalScanner:
    """Blocks a body that contains an original identifier, literal or secret the vault holds."""

    id = "vault_original"
    __ck_never_persist__ = True

    def __init__(self) -> None:
        self._matcher: OriginalMatcher | None = None
        self._packages: frozenset[str] = frozenset()
        self._signature: int | None = None
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "VaultOriginalScanner()"

    def warm(self, vault: VaultOriginals, settings: Settings) -> None:
        """Build the automaton now, so the first request does not pay for it."""
        self._ensure(vault, settings)

    def release(self) -> None:
        """Drop the automaton (the scan is over)."""
        with self._lock:
            self._matcher = None
            self._signature = None

    def bind(self, vault: VaultOriginals | None, settings: Settings) -> None:
        """Receive the vault; rebuilds the automaton if the vault changed since it was built."""
        if vault is None:
            raise RuntimeError("the vault scanner needs the vault")
        self._ensure(vault, settings)

    @staticmethod
    def _signature_of(vault: VaultOriginals) -> int | None:
        count = getattr(vault, "original_count", None)
        return int(count(MIN_ORIGINAL_LENGTH)) if callable(count) else None

    def _ensure(self, vault: VaultOriginals, settings: Settings) -> None:
        signature = self._signature_of(vault)
        with self._lock:
            if self._matcher is not None and (signature is None or signature == self._signature):
                return
            started = time.perf_counter()
            lists, members = _public_names(settings)
            patterns: dict[str, None] = {}
            for original in vault.iter_originals(min_len=MIN_ORIGINAL_LENGTH):
                if _kept(original, lists, members):
                    folded = normalise(original)
                    if len(folded) >= MIN_ORIGINAL_LENGTH:
                        patterns[folded] = None
            self._packages = frozenset(
                name.casefold() for item in lists for name in item.package_names()
            )
            folded_members = frozenset(member.casefold() for member in members)

            def public_run(run: str) -> bool:
                # PHP writes ``$_SERVER`` for the listed ``_SERVER``.
                name = run[1:] if run.startswith("$_") else run
                return name in folded_members or any(item.is_public(name) for item in lists)

            self._matcher = OriginalMatcher(patterns, public_run=public_run, tool_words=_TOOL_WORDS)
            self._signature = signature
            patterns.clear()
            _log.info(
                "egress_vault_automaton_built",
                patterns=len(self._matcher),
                elapsed_ms=round((time.perf_counter() - started) * 1000),
            )

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        """Hits as a count and the first offset in the view that matched; never the text.

        A payload at a level that keeps names in clear by definition (L1, ADR-0010) is not
        compared with the vault: the vault holds the names that *other* scans of the project
        renamed at L2 or L3, so the result would depend on the project's history, not on the
        payload. The guard admits an L1 request only where policy permits L1 for the provider.

        In a configuration file or SQL the public words of the format stay in clear (E26-02). A
        whole word on that list is not compared: a parameter that the client's code calls ``image``
        is not disclosed by the key ``image`` of a manifest. Any other word is, as in code.
        """
        matcher = self._matcher
        if matcher is None:
            raise RuntimeError("the vault automaton has not been built")
        if LEVEL_PLANS[meta.level].names_retained:
            return ()
        texts = map(blank_own_placeholders, view_of(body).matching_texts())
        if meta.structured:
            texts = map(blank_public_words, texts)
        count, first = _best(self._scan_text(matcher, text) for text in texts)
        return _hit(self.id, "vault_identifier", count, first) if count else ()

    def _scan_text(self, matcher: OriginalMatcher, text: str) -> tuple[int, int]:
        searched = blank_public_specifiers(
            blank_standard_imports(blank_security_strings(text)), self._packages
        )
        found = matcher.scan(searched)
        if not found[0]:
            return found
        imported = imported_public_words(text, self._packages)
        taken = imported_public_names(text, self._packages)
        return matcher.scan(searched, imported, taken) if imported or taken else found


def _best(results: Iterable[tuple[int, int]]) -> tuple[int, int]:
    """The largest count over the views and the earliest offset among the views that matched."""
    count, first = 0, -1
    for found, at in results:
        count = max(count, found)
        if found and (first < 0 or at < first):
            first = at
    return count, first


# --- domain terms -----------------------------------------------------------------------------


def _not_ours(text: str, spans: list[TypedSpan], *, closed: bool) -> list[TypedSpan]:
    """``spans`` without the terms inside a word of the tool (``_TOOL_WORDS``) or a keyword."""
    if not spans:
        return spans
    data = text.encode("utf-8")
    starts: list[int] = []
    ends: list[int] = []
    for match in _BYTE_WORD.finditer(data):
        starts.append(match.start())
        ends.append(match.end())

    def ours(span: TypedSpan) -> bool:
        at = bisect_right(starts, span.start_byte) - 1
        if at < 0 or span.end_byte > ends[at]:
            return False
        run = data[starts[at] : ends[at]].decode("ascii")
        if closed and run.rstrip("0123456789").strip("_") in _CLOSED_WORDS:
            return True
        whole = (span.start_byte, span.end_byte) == (starts[at], ends[at])
        return not whole and (
            run in _OWN_WORDS or run in _KEYWORDS or _TOKEN.fullmatch(run) is not None
        )

    return [span for span in spans if not ours(span)]


class DomainTermScanner:
    """Blocks a body that contains a domain term, matched as E08-03 matches it.

    The terms are ``privacy.domain_terms``. The words this scan mined and a term detector that a
    plugin adds run as well (``detectors``).

    **The tool's own words.** A term that is only a part of a word the tool writes into a payload
    (``payload`` in the header, ``budget`` in a stub label, ``file`` in ``file_3``) is not the
    client's text there; a term that is the whole word is still a hit, as for ``OriginalMatcher``.
    The same holds for a keyword of a programming language: ``port`` in ``import`` says nothing of
    the client, and as a hit it kept every file with an import from review. The whole
    word must be the keyword: ``imports`` and ``import_2`` are hits.
    At L4 the payload is a table or a list of facts made of closed vocabularies only, so there a
    whole word of them is not a hit either.
    """

    id = "domain_term"
    __ck_never_persist__ = True
    _PREFILTER_LIMIT = 128

    def __init__(self, detectors: DetectorSet | None = None) -> None:
        self._others = [
            detector
            for detector in (
                detectors.residual(PlaceholderKind.TERM).all() if detectors is not None else ()
            )
            if not isinstance(detector, DomainTermDetector)
        ]
        self._detector: DomainTermDetector | None = None
        self._terms: tuple[str, ...] = ()
        self._folded: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return "DomainTermScanner()"

    def bind(self, vault: VaultOriginals | None, settings: Settings) -> None:
        """Receive the settings; the detector is rebuilt only when the term list changed."""
        terms = tuple(settings.privacy.domain_terms)
        if self._detector is None or terms != self._terms:
            self._detector = DomainTermDetector(terms)
            self._terms = terms
            self._folded = tuple(
                form
                for form in dict.fromkeys(fold(term) for term in terms)
                if len(form) >= MIN_TERM_LENGTH
            )

    def _present(self, text: str) -> bool:
        """A cheap necessary condition, so the automaton runs only when a term can be there."""
        if len(self._folded) > self._PREFILTER_LIMIT:
            return True
        compact = fold(text)
        return any(form in compact for form in self._folded)

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        """Hits as a count and the byte offset of the first, in the normalised view."""
        detector = self._detector
        if detector is None:
            raise RuntimeError("scanner used before it was bound")
        if not self._folded and not self._others:
            return ()
        results: list[tuple[int, int]] = []
        for text in map(blank_own_placeholders, view_of(body).matching_texts()):
            spans: list[TypedSpan] = []
            for each in (*((detector,) if self._present(text) else ()), *self._others):
                spans.extend(each.detect(RawCode(text), path=_PATH, language=Language.UNKNOWN))
            spans = [span for span in spans if span.kind is PlaceholderKind.TERM]
            spans = _not_ours(text, spans, closed=meta.level is PrivacyLevel.L4)
            results.append((len(spans), min((s.start_byte for s in spans), default=-1)))
        count, first = _best(results)
        return _hit(self.id, "domain_term", count, first) if count else ()


# --- registered values ------------------------------------------------------------------------


class ProtectedValueScanner:
    """Blocks a body that contains a value registered with ``codekavach privacy protect``.

    ``matcher`` is ``None`` when the project's store cannot be read or trusted: which values are
    protected is then unknown, so every request is refused (I4).
    """

    id = "protected_value"
    __ck_never_persist__ = True

    def __init__(self, matcher: ValueMatcher | None) -> None:
        self._matcher = matcher

    def __repr__(self) -> str:
        return "ProtectedValueScanner()"

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        """Hits as a count and the first offset in the normalised view; never the text."""
        if self._matcher is None:
            raise RuntimeError("the protected values are not known")
        if not self._matcher:
            return ()
        count, first = _best(self._matcher.scan(text) for text in view_of(body).matching_texts())
        return _hit(self.id, "protected_content", count, first) if count else ()


# --- placeholder labels -----------------------------------------------------------------------


class ExactLabelScanner:
    """Blocks a placeholder that names the exact type of a value where only its class may leave.

    The label is checked against the tier of the provider the request goes to, not against what
    the payload was prepared for: one prepared for a private model never reaches a public one.
    """

    id = "exact_label"
    __ck_never_persist__ = True

    def __init__(self) -> None:
        self._settings: Settings | None = None

    def __repr__(self) -> str:
        return "ExactLabelScanner()"

    def bind(self, vault: VaultOriginals | None, settings: Settings) -> None:
        """Receive the settings that say how much a label may tell."""
        self._settings = settings

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        """Hits as a count and the first offset in the unescaped view of the body."""
        if self._settings is None:
            raise RuntimeError("scanner used before it was bound")
        provider = self._settings.llm.providers.get(meta.provider)
        tier = TrustTier.PUBLIC if provider is None else provider.effective_trust_tier
        if not self._settings.privacy.redact.coarse_for(tier):
            return ()
        found = [
            match.start()
            for match in PLACEHOLDER_MASK_PATTERN.finditer(view_of(body).strings)
            if not is_coarse(PlaceholderKind(match[1]), match[2])
        ]
        return _hit(self.id, "exact_label", len(found), found[0]) if found else ()


# --- size and rate ----------------------------------------------------------------------------


class _Bucket:
    """A token bucket: ``capacity`` tokens, refilled at ``capacity`` per 60 seconds."""

    __slots__ = ("capacity", "stamp", "tokens")

    def __init__(self, capacity: int, now: float) -> None:
        self.capacity = capacity
        self.tokens = float(capacity)
        self.stamp = now

    def take(self, capacity: int, now: float) -> bool:
        if capacity != self.capacity:  # the limit was changed in settings
            self.tokens = min(self.tokens, float(capacity))
            self.capacity = capacity
        self.tokens = min(float(capacity), self.tokens + (now - self.stamp) * capacity / 60.0)
        self.stamp = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class BudgetScanner:
    """Blocks a body over ``max_payload_bytes`` and a request over ``rate_per_minute``.

    The bucket is held per provider and lives as long as the scanner, which the stage creates per
    scan. A request the guard blocks for another reason still takes a token: a runaway loop is a
    runaway disclosure whatever stops it.
    """

    id = "budget"
    __ck_never_persist__ = True

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._settings: Settings | None = None
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "BudgetScanner()"

    def bind(self, vault: VaultOriginals | None, settings: Settings) -> None:
        """Receive the settings whose limits apply."""
        self._settings = settings

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        """``size_budget`` and ``rate_budget`` hits; the offset is the limit that was passed."""
        if self._settings is None:
            raise RuntimeError("scanner used before it was bound")
        egress = self._settings.privacy.egress
        hits: list[LeakHit] = []
        if len(body) > egress.max_payload_bytes:
            hits.extend(_hit(self.id, "size_budget", 1, egress.max_payload_bytes))
        now = self._clock()
        with self._lock:
            bucket = self._buckets.get(meta.provider)
            if bucket is None:
                bucket = self._buckets[meta.provider] = _Bucket(egress.rate_per_minute, now)
            allowed = bucket.take(egress.rate_per_minute, now)
        if not allowed:
            hits.extend(_hit(self.id, "rate_budget", 1, egress.rate_per_minute))
        return tuple(hits)


# --- aggregation ------------------------------------------------------------------------------


class AggregationScanner:
    """Blocks a request once the union share of the repository disclosed passes the ceiling.

    ``disclosure_for(provider)`` returns the scan's ``ScanDisclosure`` for that provider (the
    stage may keep one per provider; by default one record serves all). The slice of this request
    is already in the record, because slices are recorded when they are prepared, so the check is
    the record's share against ``privacy.egress.aggregation_budget_pct``. ``refused`` names the
    candidates whose slice the prepare stage found over the scan or engagement budget of the
    exposure account (E26-01); their requests are blocked here, so each refusal is ledgered with
    ``aggregation_budget``. At the default of 100 percent and no refusals it never blocks: the
    control is off until it is configured, and nothing here presents it as protection.
    """

    id = "aggregation"
    __ck_never_persist__ = True

    def __init__(
        self,
        disclosure: ScanDisclosure,
        *,
        disclosure_for: Callable[[str], ScanDisclosure] | None = None,
        refused: Collection[str] = (),
    ) -> None:
        self._disclosure_for = disclosure_for or (lambda _provider: disclosure)
        self._refused = frozenset(refused)
        self._settings: Settings | None = None

    def __repr__(self) -> str:
        return "AggregationScanner()"

    def bind(self, vault: VaultOriginals | None, settings: Settings) -> None:
        """Receive the settings whose ceiling applies."""
        self._settings = settings

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        """One ``aggregation_budget`` hit when the share is over the ceiling."""
        if self._settings is None:
            raise RuntimeError("scanner used before it was bound")
        if meta.candidate_id is not None and str(meta.candidate_id) in self._refused:
            return _hit(self.id, "aggregation_budget", 1, 0)
        ceiling = self._settings.privacy.egress.aggregation_budget_pct
        share = self._disclosure_for(meta.provider).repo_pct
        if share <= ceiling:
            return ()
        return _hit(self.id, "aggregation_budget", 1, round(share))


# --- registration -------------------------------------------------------------------------------


def default_scanners(
    disclosure: ScanDisclosure,
    *,
    disclosure_for: Callable[[str], ScanDisclosure] | None = None,
    clock: Callable[[], float] = time.monotonic,
    refused: Collection[str] = (),
    detectors: DetectorSet | None = None,
    protected: ValueMatcher | None = NOTHING_PROTECTED,
) -> tuple[LeakScanner, ...]:
    """A fresh set of the eight scanners, for one scan; ``detectors`` is what it redacted with."""
    return (
        ResidualSecretScanner(detectors),
        VaultOriginalScanner(),
        DomainTermScanner(detectors),
        ResidualPiiScanner(detectors),
        ExactLabelScanner(),
        ProtectedValueScanner(protected),
        BudgetScanner(clock),
        AggregationScanner(disclosure, disclosure_for=disclosure_for, refused=refused),
    )


def register_default_scanners(
    registry: ScannerRegistry,
    disclosure: ScanDisclosure,
    *,
    disclosure_for: Callable[[str], ScanDisclosure] | None = None,
    clock: Callable[[], float] = time.monotonic,
    refused: Collection[str] = (),
    detectors: DetectorSet | None = None,
    protected: ValueMatcher | None = NOTHING_PROTECTED,
) -> ScannerRegistry:
    """Add the eight scanners to ``registry`` and return it."""
    for scanner in default_scanners(
        disclosure,
        disclosure_for=disclosure_for,
        clock=clock,
        refused=refused,
        detectors=detectors,
        protected=protected,
    ):
        registry.register(scanner)
    return registry


def warm(registry: ScannerRegistry, vault: VaultOriginals, settings: Settings) -> None:
    """Build what the scanners build lazily (the vault automaton), off the first request's path."""
    for scanner in registry:
        if isinstance(scanner, VaultOriginalScanner):
            scanner.warm(vault, settings)
        elif isinstance(scanner, BoundScanner):
            scanner.bind(vault, settings)


def release(registry: ScannerRegistry) -> None:
    """Drop the automaton and the cached body: the scan is over."""
    for scanner in registry:
        if isinstance(scanner, VaultOriginalScanner):
            scanner.release()
    forget()


__all__ = [
    "SCANNER_IDS",
    "AggregationScanner",
    "BudgetScanner",
    "DomainTermScanner",
    "OriginalMatcher",
    "ProtectedValueScanner",
    "ResidualPiiScanner",
    "ResidualSecretScanner",
    "VaultOriginalScanner",
    "default_scanners",
    "register_default_scanners",
    "release",
    "warm",
]
