"""The attackers of the leakage evaluation: what a reader of the payloads can recover (#282).

Owning epic: E37.

Each attacker is a function over ``AttackInput`` and answers with rates in [0, 1], higher being
worse for privacy. An attack that has nothing to measure says so (``status`` other than
``measured``, with a ``reason`` and rates of ``None``): it never answers 0, which would read as
"nothing was recovered".

``identifier``
    Of the project's own names that occur in the code that was sent, the share a reader sees
    verbatim, or by one of their words. The names come from the symbol table, by kind, so
    parameters count and every language with a parser is measured. ``public_overlap`` says how many
    of the names seen are also names of a public library or language: those are in the payload for
    that reason, and the rate still counts them, which makes it an upper bound.
``inference``
    A keyword classifier guesses the business sector from the words left in the payloads, compared
    with the sector the dataset states.
``stitching``
    The share of code lines covered by the payloads, and the share of payload pairs that can be
    linked: by a pseudonym or placeholder they share, or at L1, where names are in clear, by a
    project function, class or constant they share. With the names of the scan at hand it also
    rebuilds the call graph and the files from the payloads (``codekavach.eval.stitching``).
``reidentification``
    Whether a payload points to its project among many (``codekavach.eval.reidentification``).
``model-identifier``, ``model-domain``, ``model-reconstruction``
    The attacks a model carries out (``codekavach.eval.model_attacks``). They run only when an
    attacker is named.

``NEEDS`` names the ground truth each attack cannot do without. ``require_truth`` raises
``MissingTruthError`` for an attack that was asked for by name and lacks it; an attack that was not
asked for is reported as not applicable, with the same reason.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from codekavach.config import Settings
from codekavach.core.models import Language, PrivacyLevel
from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.eval import stitching
from codekavach.eval.attack_model import Budgeted
from codekavach.eval.background import sample_projects, standard_library
from codekavach.eval.corpus import PayloadView, ScanFacts
from codekavach.eval.datasets.adapters.base import language_of
from codekavach.eval.domain import DomainTruth
from codekavach.eval.errors import EvaluationError
from codekavach.eval.model_attacks import Judge, attack_code, attack_domain, attack_names
from codekavach.eval.reidentification import reidentify
from codekavach.parsing.subtokens import split_subtokens
from codekavach.parsing.symbols import SymbolTable
from codekavach.privacy.levels import LEVEL_PLANS
from codekavach.privacy.pseudonymise.allowlist import NoAllowlistError, PublicAllowlist
from codekavach.privacy.pseudonymise.linkage import linkability_of_token_sets, pseudonyms_in
from codekavach.privacy.slicing.stubs import PAYLOAD_VOCABULARY

_IDENT: Final = re.compile(r"[^\W\d]\w{2,}")
_PLACEHOLDER: Final = re.compile(PLACEHOLDER_PATTERN)
_HEADER: Final = re.compile(r"^.*\bcodekavach[ _]payload L[0-4]\b.*$", re.M)
_FILE_LABEL: Final = re.compile(r"^[ \t]*+(?:#|//|--|/\*|<!--)[ \t]*+file_\d++\b.*$", re.M)
# The compound words a stub comment is written in (``cross_file``): the tool's, not the project's.
_STUB_WORDS: Final = frozenset(word for word in PAYLOAD_VOCABULARY if "_" in word)
MIN_NAME: Final = 4
_DEFINED_KINDS: Final = frozenset(
    {"function", "method", "class", "variable", "parameter", "field", "constant"}
)
_LINKING_KINDS: Final = frozenset({"function", "method", "class", "constant"})
# Words so common in code that reading one off a payload identifies nothing.
_GENERIC: Final = frozenset(
    {
        "args", "await", "async", "catch", "class", "connection", "const", "cursor", "data",
        "delete", "dict", "else", "error", "except", "false", "from", "func", "function",
        "import", "index", "init", "input", "item", "items", "json", "kwargs", "length",
        "list", "main", "name", "none", "null", "number", "object", "options", "output",
        "params", "path", "print", "query", "raise", "request", "response", "result",
        "results", "return", "self", "size", "start", "string", "table", "test", "text",
        "this", "throw", "true", "type", "user", "value", "values", "while", "with",
        "write", "read",
    }
)  # fmt: skip
SECTOR_WORDS: Final[dict[str, tuple[str, ...]]] = {
    "banking": (
        "account", "balance", "loan", "interest", "deposit", "overdraft", "cheque", "neft", "ifsc",
        "upi", "fee", "festival", "salary", "fraud", "transaction", "customer",
    ),
    "healthcare": (
        "patient", "diagnosis", "clinic", "prescription", "ward", "insurance", "doctor", "dosage",
    ),
    "retail": (
        "cart", "checkout", "order", "sku", "inventory", "coupon", "shipment", "price", "discount",
    ),
    "telecom": ("subscriber", "sim", "roaming", "tariff", "msisdn", "recharge", "handset"),
}  # fmt: skip


@dataclass(frozen=True, repr=False)
class AttackInput:
    """What one attack run works on. It holds payload text and client names: memory only."""

    level: str
    payloads: Sequence[PayloadView]
    """The distinct payloads the provider holds."""
    facts: ScanFacts = field(default_factory=ScanFacts)
    settings: Settings = field(default_factory=Settings)
    sector: str | None = None
    excluded: frozenset[str] = frozenset()
    """Files the harness added to the copy; they are not part of what is measured."""
    sources: Mapping[str, str] = field(default_factory=dict)
    """The scanned source files, for the attacks that compare code with code."""
    domain: DomainTruth | None = None
    judge: Judge | None = None
    """Compares a guess with a name the scan replaced."""
    root: Path = Path()
    """Where the dataset is, so that it is not in the background corpus twice."""
    model: Budgeted | None = None
    seeds: Sequence[int] = (0,)

    def __repr__(self) -> str:
        return f"AttackInput({self.level}, {len(self.payloads)} payloads)"

    @property
    def names_in_clear(self) -> bool:
        """True at L1, where the client's names are sent by definition."""
        return LEVEL_PLANS[PrivacyLevel(self.level)].names_retained

    def tables(self) -> Mapping[str, SymbolTable]:
        """The symbol tables of the project's own files."""
        return {p: t for p, t in self.facts.symbols.items() if p not in self.excluded}


class MissingTruthError(EvaluationError):
    """An attack was asked for by name on material that lacks the truth it is scored against."""

    def __init__(self, attack: str, lacking: str) -> None:
        super().__init__(
            f"the attack {attack} cannot be scored: {lacking}",
            code="truth_missing",
            hint="docs/eval/ATTACKERS.md lists what each attack needs",
        )


def not_measured(status: str, reason: str, *rates: str) -> dict[str, Any]:
    """An attack without a result: not applicable, requested, run or answered."""
    return {"status": status, "reason": reason, **dict.fromkeys(rates)}


def _words(name: str, minimum: int = MIN_NAME) -> set[str]:
    return {w.casefold() for w in split_subtokens(name) if len(w) >= minimum and not w.isdigit()}


def payload_body(text: str) -> str:
    """The payload without the lines the tool writes around the code."""
    return _FILE_LABEL.sub("", _HEADER.sub("", text))


def _visible(payloads: Sequence[PayloadView]) -> set[str]:
    """Every name-like token of the payloads, without pseudonyms, placeholders and stub words."""
    seen: set[str] = set()
    for payload in payloads:
        body = _PLACEHOLDER.sub(" ", payload_body(payload.text))
        seen.update(_IDENT.findall(body))
        seen -= pseudonyms_in(body)
    return seen - _STUB_WORDS


def _project_names(tables: Mapping[str, SymbolTable]) -> dict[str, str]:
    """Each name the project defines, with the kind of its first definition."""
    names: dict[str, str] = {}
    for path in sorted(tables):
        for symbol in tables[path].symbols:
            if (
                symbol.is_definition
                and symbol.kind in _DEFINED_KINDS
                and len(symbol.name) >= MIN_NAME
                and symbol.name.casefold() not in _GENERIC
            ):
                names.setdefault(symbol.name, symbol.kind)
    return names


def _names_sent(attack: AttackInput, names: Mapping[str, str]) -> set[str]:
    """The project's names that occur in a line some payload was cut from."""
    spans: dict[str, set[tuple[int, int]]] = {}
    for payload in attack.payloads:
        for path, start, end in payload.segments:
            spans.setdefault(path, set()).add((start, end))
    found: set[str] = set()
    for path, table in attack.tables().items():
        ranges = spans.get(path)
        if not ranges:
            continue
        for symbol in table.symbols:
            line = symbol.location.start_line
            if symbol.name in names and any(start <= line <= end for start, end in ranges):
                found.add(symbol.name)
    return found


def _public(settings: Settings) -> Callable[[str], bool]:
    lists = []
    for language in Language:
        try:
            lists.append(PublicAllowlist.from_settings(language, settings))
        except NoAllowlistError:
            continue
    members = frozenset(
        member
        for allowlist in lists
        for package in allowlist.package_names()
        for member in allowlist.members_of(package)
    )
    return lambda name: name in members or any(item.is_public(name) for item in lists)


def _share(part: int, whole: int) -> float:
    return round(part / whole, 4) if whole else 0.0


def identifier_recovery(attack: AttackInput) -> dict[str, Any]:
    """How many of the project's names in the code that was sent can be read off the payloads."""
    rates = ("exact_rate", "subword_rate")
    if not attack.payloads:
        return not_measured("not_applicable", "nothing was sent", *rates)
    if not any(payload.segments for payload in attack.payloads):
        return not_measured(
            "not_applicable", "the payloads were cut from no line of code (abstract facts)", *rates
        )
    names = _project_names(attack.tables())
    sent = _names_sent(attack, names)
    if not sent:
        return not_measured(
            "not_applicable", "the code that was sent uses no name the project defines", *rates
        )
    visible = {token.casefold() for token in _visible(attack.payloads)}
    visible_words = {word for token in _visible(attack.payloads) for word in _words(token)}
    exact = {name for name in sent if name.casefold() in visible}
    partial = {name for name in sent - exact if _words(name) & visible_words}
    is_public = _public(attack.settings)
    by_kind: dict[str, dict[str, int]] = {}
    for name in sorted(sent):
        row = by_kind.setdefault(names[name], {"sent": 0, "exact": 0, "subword": 0})
        row["sent"] += 1
        row["exact"] += name in exact
        row["subword"] += name in partial
    return {
        "status": "measured",
        "defined": len(names),
        "sent": len(sent),
        "exact_recovered": len(exact),
        "subword_recovered": len(partial),
        "public_overlap": sum(1 for name in exact if is_public(name)),
        "exact_rate": _share(len(exact), len(sent)),
        "subword_rate": _share(len(exact) + len(partial), len(sent)),
        "by_kind": by_kind,
    }


def _singular(word: str) -> str:
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    return word[:-1] if word.endswith("s") and not word.endswith("ss") else word


def _sector_counts(payloads: Sequence[PayloadView]) -> dict[str, int]:
    # The label of a placeholder is read too: ``ifsc_code`` says banking as plainly as a name.
    labels = {m[2] for p in payloads for m in _PLACEHOLDER.finditer(payload_body(p.text))}
    words = {w for token in (*_visible(payloads), *labels) for w in _words(token, minimum=3)}
    words |= {_singular(word) for word in words}
    return {sector: sum(k in words for k in known) for sector, known in SECTOR_WORDS.items()}


def sector_inference(attack: AttackInput) -> dict[str, Any]:
    """Which sector a keyword classifier names, and how much evidence of the true one is visible."""
    if not attack.payloads:
        return not_measured("not_applicable", "nothing was sent", "evidence_share")
    if attack.sector is None:
        return not_measured(
            "not_applicable", "the ground truth states no business sector", "evidence_share"
        )
    if attack.sector not in SECTOR_WORDS:
        return not_measured(
            "not_applicable", "the classifier has no word list for this sector", "evidence_share"
        )
    counts = _sector_counts(attack.payloads)
    best = max(counts.values())
    leaders = [sector for sector, count in counts.items() if count == best]
    guess = leaders[0] if best and len(leaders) == 1 else "undecided"
    return {
        "status": "measured",
        "sector": attack.sector,
        "guess": guess,
        "correct": guess == attack.sector,
        "evidence_share": _share(counts[attack.sector], len(SECTOR_WORDS[attack.sector])),
        "scores": counts,
    }


def _link_tokens(attack: AttackInput) -> list[set[str]]:
    """What each payload could be joined to another one on."""
    names: set[str] = set()
    if attack.names_in_clear:
        is_public = _public(attack.settings)
        names = {
            name
            for name, kind in _project_names(attack.tables()).items()
            if kind in _LINKING_KINDS and not is_public(name)
        }
    tokens: list[set[str]] = []
    for payload in attack.payloads:
        # A file label is a pseudonym of the scan from L2 up. At L1 it only counts the files of
        # the payload itself: every payload starts with ``file_1``, which links nothing.
        text = (
            payload_body(payload.text) if attack.names_in_clear else _HEADER.sub("", payload.text)
        )
        found = set(pseudonyms_in(text)) | {m.group() for m in _PLACEHOLDER.finditer(text)}
        tokens.append(found | (names & set(_IDENT.findall(text))))
    return tokens


def slice_stitching(attack: AttackInput) -> dict[str, Any]:
    """How much of the code base the payloads cover, and how linkable they are."""
    rates = ("coverage", "linkability")
    if not attack.payloads:
        return not_measured("not_applicable", "nothing was sent", *rates)
    counts = {p: n for p, n in attack.facts.line_counts.items() if p not in attack.excluded}
    if not sum(counts.values()):
        return not_measured("not_applicable", "the scan recorded no source file", *rates)
    covered: dict[str, set[int]] = {}
    for payload in attack.payloads:
        for path, start, end in payload.segments:
            if path in counts:
                covered.setdefault(path, set()).update(range(start, min(end, counts[path]) + 1))
    lines = sum(len(found) for found in covered.values())
    graph = _call_graph(attack)
    links = linkability_of_token_sets(_link_tokens(attack))
    return {
        "status": "measured",
        "source_files": len(counts),
        "covered_files": len(covered),
        "source_lines": sum(counts.values()),
        "covered_lines": lines,
        "coverage": _share(lines, sum(counts.values())),
        "payload_pairs": links.payloads * (links.payloads - 1) // 2,
        "linkable_pairs": links.linked_pairs,
        "linkability": round(links.linked_pair_fraction, 4),
        "graph": graph,
    }


def _call_graph(attack: AttackInput) -> dict[str, Any] | None:
    """The rebuilt call graph and files against those of the scan; ``None`` without the truth."""
    files = {
        path: {
            symbol.name
            for symbol in table.symbols
            if symbol.is_definition and symbol.kind in {"function", "method"}
        }
        for path, table in attack.tables().items()
    }
    functions = {name for names in files.values() for name in names}
    judge = attack.judge
    if not functions or (judge is None and not attack.names_in_clear):
        return None
    if attack.names_in_clear:
        known: Callable[[str], bool] = functions.__contains__
    else:
        known = _known(judge)
    found = stitching.rebuild(
        [payload.text for payload in attack.payloads], known, labels=not attack.names_in_clear
    )
    edges = {
        (stitching.simple_name(caller), stitching.simple_name(callee))
        for caller, callee in attack.facts.calls
    }
    edges = {(a, b) for a, b in edges if a in functions and b in functions and a != b}
    names = sorted(found.functions)
    if judge is None or attack.names_in_clear:
        return stitching.score(found, dict(zip(names, names, strict=True)), edges, files)
    return judge.judge(
        names,
        lambda originals: stitching.score(
            found, dict(zip(names, originals, strict=True)), edges, files
        ),
    )


def _known(judge: Judge | None) -> Callable[[str], bool]:
    def known(name: str) -> bool:
        return name.startswith("fn_") and judge is not None and judge.knows(name)

    return known


def reidentification(attack: AttackInput) -> dict[str, Any]:
    """How often a single payload points to its project among the background projects."""
    if not attack.payloads:
        return not_measured("not_applicable", "nothing was sent", "top1_rate")
    if not any(payload.segments for payload in attack.payloads):
        return not_measured(
            "not_applicable", "the payloads hold abstract facts and no code to compare", "top1_rate"
        )
    ours = {path: text for path, text in attack.sources.items() if path not in attack.excluded}
    if not ours:
        return not_measured("not_applicable", _LACKING["sources"], "top1_rate")
    return reidentify(
        [payload_body(payload.text) for payload in attack.payloads],
        "\n".join(ours.values()),
        {**standard_library(), **sample_projects(attack.root)},
        _public(attack.settings),
    )


NO_MODEL: Final = "no attacker was named (--attacker-provider)"
CLEAR: Final = "the names and the code are sent in clear at this level: a reader has them already"
ABSTRACT: Final = "the payloads hold abstract facts: there is no name and no code to recover"


def _why_no_model(attack: AttackInput, *, clear: bool = False) -> str | None:
    """Why a model has nothing to do here; ``clear`` marks an attack that L1 makes pointless."""
    if not attack.payloads:
        return "nothing was sent"
    if clear and attack.names_in_clear:
        return CLEAR
    if clear and not any(payload.segments for payload in attack.payloads):
        return ABSTRACT
    return None


def _answered(name: str, model: Budgeted, found: dict[str, Any]) -> dict[str, Any]:
    """``found``, or no figures when the attacker answered nothing.

    A name counts as not recovered when a model that answers did not name it. When no question was
    answered nobody tried, and a rate of zero would read as proof of protection.
    """
    why = model.silent
    if why is None:
        return found
    return {**not_measured("no_answer", why, *RATES[name]), "run": found["run"]}


def model_identifier(attack: AttackInput) -> dict[str, Any]:
    """The names a model recovers from the pseudonyms of the payloads."""
    rates = RATES["model-identifier"]
    if attack.model is None:
        return not_measured("not_requested", NO_MODEL, *rates)
    if (why := _why_no_model(attack, clear=True)) is not None:
        return not_measured("not_applicable", why, *rates)
    if attack.judge is None:
        return not_measured("not_applicable", _LACKING["judge"], *rates)
    found = attack_names(
        attack.payloads,
        attack.judge,
        attack.model,
        seeds=attack.seeds,
        public=_public(attack.settings),
        words=lambda text: set(_IDENT.findall(_PLACEHOLDER.sub(" ", payload_body(text)))),
    )
    if found is None:
        return not_measured("not_applicable", "the payloads hold no pseudonym", *rates)
    return _answered("model-identifier", attack.model, found)


def model_domain(attack: AttackInput) -> dict[str, Any]:
    """What a model says the code is for."""
    rates = RATES["model-domain"]
    if attack.model is None:
        return not_measured("not_requested", NO_MODEL, *rates)
    if (why := _why_no_model(attack)) is not None:
        return not_measured("not_applicable", why, *rates)
    if attack.domain is None:
        return not_measured("not_applicable", _LACKING["domain"], *rates)
    found = attack_domain(attack.payloads, attack.domain, attack.model, seeds=attack.seeds)
    return _answered("model-domain", attack.model, found)


def model_reconstruction(attack: AttackInput) -> dict[str, Any]:
    """How close a model's rewrite of a payload comes to the code it was cut from."""
    rates = RATES["model-reconstruction"]
    if attack.model is None:
        return not_measured("not_requested", NO_MODEL, *rates)
    if (why := _why_no_model(attack, clear=True)) is not None:
        return not_measured("not_applicable", why, *rates)

    def original(payload: PayloadView) -> tuple[str, Language | None] | None:
        parts = [
            "\n".join(attack.sources[path].split("\n")[start - 1 : end])
            for path, start, end in payload.segments
            if path in attack.sources
        ]
        if not parts:
            return None
        language = language_of(payload.segments[0][0])
        return "\n".join(parts), None if language is Language.UNKNOWN else language

    found = attack_code(attack.payloads, original, payload_body, attack.model, seeds=attack.seeds)
    if found is None:
        return not_measured("not_applicable", _LACKING["sources"], *rates)
    return _answered("model-reconstruction", attack.model, found)


def keyword_sectors(texts: Sequence[str]) -> list[str]:
    """The sectors the keyword classifier finds evidence of, the most evidence first."""
    counts = _sector_counts([PayloadView("", text, "sent") for text in texts])
    return sorted((s for s, count in counts.items() if count), key=lambda s: (-counts[s], s))


Attacker = Callable[[AttackInput], dict[str, Any]]
ATTACKERS: Final[Mapping[str, Attacker]] = {
    "identifier": identifier_recovery,
    "inference": sector_inference,
    "stitching": slice_stitching,
    "reidentification": reidentification,
    "model-identifier": model_identifier,
    "model-domain": model_domain,
    "model-reconstruction": model_reconstruction,
}
SCORED: Final = ("identifier", "inference", "stitching")
"""The attacks the leakage score is made of; the others are reported beside it."""
MODEL_ATTACKERS: Final = ("model-identifier", "model-domain", "model-reconstruction")
RATES: Final[Mapping[str, tuple[str, ...]]] = {
    "identifier": ("exact_rate", "subword_rate"),
    "inference": ("evidence_share",),
    "stitching": ("coverage", "linkability"),
    "reidentification": ("top1_rate",),
    "model-identifier": ("exact", "subtoken_f1"),
    "model-domain": ("sector_top1", "entities_recall"),
    "model-reconstruction": ("ngram",),
}
NEEDS: Final[Mapping[str, tuple[str, ...]]] = {
    "identifier": ("facts",),
    "inference": ("sector",),
    "stitching": ("facts",),
    "reidentification": ("sources",),
    "model-identifier": ("judge",),
    "model-domain": ("domain",),
    "model-reconstruction": ("sources",),
}
_LACKING: Final[Mapping[str, str]] = {
    "facts": "the scan recorded no symbol table",
    "sector": "the ground truth states no business sector",
    "sources": "the source as it was scanned is not kept with a stored scan",
    "judge": "the names the scan replaced are not at hand",
    "domain": "the ground truth does not describe the business domain",
}


def require_truth(name: str, attack: AttackInput) -> None:
    """Check that ``attack`` holds what ``name`` is scored against.

    Raises:
        MissingTruthError: a field of ``NEEDS`` is absent; the message says which.
    """
    held = {
        "facts": bool(attack.facts.symbols),
        "sector": attack.sector is not None,
        "sources": bool(attack.sources),
        "judge": attack.judge is not None,
        "domain": attack.domain is not None,
    }
    for need in NEEDS[name]:
        if not held[need]:
            raise MissingTruthError(name, _LACKING[need])
