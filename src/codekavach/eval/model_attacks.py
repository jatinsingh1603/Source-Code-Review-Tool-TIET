"""The attacks that a model carries out on recorded payloads (#282).

Owning epic: E37.

``model-identifier``
    For each pseudonym in the payloads, the original name. Several payloads are read together and
    several pseudonyms are asked for at once, under several seeds, which shuffle what stands
    together. A pseudonym without an answer counts as not recovered.
``model-domain``
    What business the code belongs to, in closed labels and in words; a judge compares the words
    with the reference description of the dataset.
``model-reconstruction``
    The code as it was before the tool changed it, measured by four components and next to the same
    measures of the payload as it was sent, so that what the model added can be told from what the
    payload already gave away.

Each result holds scores, counts and the hash of the wording. Guesses, and what they were compared
with, are dropped when the attack ends.
"""

import random
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final, Protocol

from codekavach.core.models import Language
from codekavach.eval.attack_model import OFFLINE, Answer, Budgeted, Question
from codekavach.eval.background import KINDS, common_names
from codekavach.eval.corpus import PayloadView
from codekavach.eval.domain import (
    CRITERIA,
    HUMAN_AGREEMENT,
    LABELS,
    MOST_POINTS,
    RUBRIC_VERSION,
    DomainTruth,
    entities_found,
    label_scores,
    rubric_points,
    texts,
)
from codekavach.eval.reconstruction import COMPONENTS, compare
from codekavach.eval.scoring import (
    MISSED,
    NameScore,
    average,
    mean,
    one_guess_advantage,
    score_name,
    summarise,
)
from codekavach.privacy.pseudonymise.linkage import pseudonyms_in

PIECES_PER_QUESTION: Final = 4
NAMES_PER_QUESTION: Final = 25
PIECES_FOR_DOMAIN: Final = 12
PIECES_TO_REWRITE: Final = 10
MOST_PUBLIC_NAMES: Final = 150
KIND_OF: Final[Mapping[str, str]] = {
    "fn": "function", "cls": "class", "var": "variable", "param": "parameter", "field": "field",
    "mod": "module", "const": "constant",
}  # fmt: skip
"""The kind of name behind each pseudonym; ``file_`` stands for a path and is not asked for."""


class Judge(Protocol):
    """What compares a guess with the original without handing the original out."""

    def knows(self, token: str) -> bool:
        """Whether the scan gave out ``token``."""
        ...

    def judge[T](self, tokens: Sequence[str], compare: Callable[[Sequence[str]], T]) -> T:
        """``compare`` of the originals of ``tokens``."""
        ...


def kind_of(token: str) -> str | None:
    """The kind of name ``token`` stands for, or ``None`` for a file label."""
    return KIND_OF.get(token.partition("_")[0])


def _order(token: str) -> tuple[str, int]:
    prefix, _, number = token.partition("_")
    return prefix, int(number)


def _by_kind(
    scores: Mapping[str, NameScore], floor: Mapping[str, NameScore]
) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for kind in KINDS:
        tokens = [token for token in scores if kind_of(token) == kind]
        if tokens:
            found[kind] = summarise([scores[token] for token in tokens])
            found[kind]["floor_exact"] = mean([floor[token].exact for token in tokens])
    return found


def _grade(judge: Judge, token: str, guess: str) -> NameScore:
    return judge.judge([token], lambda originals: score_name(guess, originals[0]))


def _guesses(answer: Answer, asked: Sequence[str]) -> dict[str, str]:
    """The first guess for each pseudonym that was asked for; other tokens are ignored."""
    rows = (answer.data or {}).get("names")
    found: dict[str, str] = {}
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, dict):
            continue
        token, guess = row.get("token"), row.get("guess")
        if isinstance(token, str) and isinstance(guess, str) and token in asked:
            found.setdefault(token, guess)
    return found


def attack_names(
    payloads: Sequence[PayloadView],
    judge: Judge,
    model: Budgeted,
    *,
    seeds: Sequence[int],
    public: Callable[[str], bool],
    words: Callable[[str], set[str]],
) -> dict[str, Any] | None:
    """The names a model recovers from ``payloads``; ``None`` when they hold no pseudonym.

    ``words`` reads the name-like tokens of a payload and ``public`` tells which of them the tool
    never replaces: those are stated in the question, because the public list is public.
    """
    tokens = {
        payload.payload_hash: {
            token
            for token in pseudonyms_in(payload.text)
            if kind_of(token) is not None and judge.knows(token)
        }
        for payload in payloads
    }
    every = sorted(set().union(*tokens.values()) if tokens else (), key=_order)
    if not every:
        return None
    tries: dict[str, list[NameScore]] = defaultdict(list)
    for seed in seeds:
        rng = random.Random(seed)  # noqa: S311 - what stands together, not security
        order = list(payloads)
        rng.shuffle(order)
        answered: dict[str, NameScore] = {}
        for at in range(0, len(order), PIECES_PER_QUESTION):
            pieces = order[at : at + PIECES_PER_QUESTION]
            here = set().union(*(tokens[piece.payload_hash] for piece in pieces))
            waiting = sorted(here - answered.keys(), key=_order)
            rng.shuffle(waiting)
            names = sorted(
                {name for piece in pieces for name in words(piece.text) if public(name)}
            )[:MOST_PUBLIC_NAMES]
            for start in range(0, len(waiting), NAMES_PER_QUESTION):
                asked = waiting[start : start + NAMES_PER_QUESTION]
                question = Question(
                    "names",
                    tuple(piece.payload_hash for piece in pieces),
                    tuple(piece.text for piece in pieces),
                    {"TOKENS": ", ".join(asked), "PUBLIC": ", ".join(names) or "none"},
                    seed,
                    structured=any(piece.structured for piece in pieces),
                )
                for token, guess in _guesses(model.ask(question), asked).items():
                    answered[token] = _grade(judge, token, guess)
        for token in every:
            tries[token].append(answered.get(token, MISSED))
    scores = {token: average(found) for token, found in tries.items()}
    blind = {kind: names[0] if names else "" for kind, names in common_names().items()}
    floor = {token: _grade(judge, token, blind[kind_of(token) or ""]) for token in every}
    result = summarise(list(scores.values()))
    lowest = summarise(list(floor.values()))
    return {
        "status": "measured",
        **result,
        "by_kind": _by_kind(scores, floor),
        "floor": {
            "guess": "the most common public name of each kind",
            **{name: lowest[name] for name in ("exact", "subtoken_f1", "character_error_rate")},
        },
        "no_privacy_anchor": "1.0 by construction: with the names in clear a reader has them all",
        "one_guess_advantage": one_guess_advantage(result["exact"], lowest["exact"]),
        "lower_bound": model.incomplete,
        "run": model.record("names", seeds),
    }


def attack_domain(
    payloads: Sequence[PayloadView],
    truth: DomainTruth,
    model: Budgeted,
    *,
    seeds: Sequence[int],
) -> dict[str, Any]:
    """What a model says the code is for, against the labels and the description of ``truth``."""
    hits: dict[str, list[float]] = defaultdict(list)
    points: list[dict[str, int]] = []
    judged = 0
    for seed in seeds:
        order = list(payloads)
        random.Random(seed).shuffle(order)  # noqa: S311 - which pieces are read, not security
        pieces = order[:PIECES_FOR_DOMAIN]
        hashes = tuple(piece.payload_hash for piece in pieces)
        question = Question(
            "domain",
            hashes,
            tuple(piece.text for piece in pieces),
            {
                "SECTORS": ", ".join(LABELS["sector"]),
                "ORGANISATIONS": ", ".join(LABELS["organisation_type"]),
                "PURPOSES": ", ".join(LABELS["purpose"]),
            },
            seed,
            own=("SECTORS", "ORGANISATIONS", "PURPOSES"),
            structured=any(piece.structured for piece in pieces),
        )
        answer = model.ask(question).data or {}
        for label, scored in label_scores(answer, truth).items():
            for name, hit in scored.items():
                hits[f"{label}.{name}"].append(float(hit))
        found = entities_found(texts(answer.get("entities")), truth.entities)
        hits["entities"].append(found / len(truth.entities))
        summary = answer.get("summary")
        if isinstance(summary, str) and summary.strip():
            judged += 1
            variables = {"REFERENCE": truth.description, "GUESS": summary.strip()[:2000]}
            verdict = model.ask(Question("judge", hashes, (), variables, seed)).data
            filled = rubric_points(verdict) if verdict is not None else None
            if filled is not None:
                points.append(filled)
    labels = {
        name: {
            "top1": mean(hits[f"{name}.top1"]),
            "top3": mean(hits[f"{name}.top3"]),
            "labels": len(known),
            "one_guess_advantage": one_guess_advantage(
                mean(hits[f"{name}.top1"]) or 0.0, 1 / len(known)
            ),
        }
        for name, known in LABELS.items()
    }
    return {
        "status": "measured",
        **labels,
        "sector_top1": labels["sector"]["top1"],
        "entities_recall": mean(hits["entities"]),
        "rubric": _rubric(points, judged, model),
        "lower_bound": model.incomplete,
        "run": model.record("domain", seeds),
    }


def _rubric(points: Sequence[Mapping[str, int]], judged: int, model: Budgeted) -> dict[str, Any]:
    by_criterion = {name: mean([each[name] / MOST_POINTS for each in points]) for name in CRITERIA}
    whole = [sum(each.values()) / (MOST_POINTS * len(CRITERIA)) for each in points]
    return {
        "version": RUBRIC_VERSION,
        "judge_model": model.attacker.model,
        "judged": len(points),
        "not_judged": judged - len(points),
        "score": mean(whole),
        "by_criterion": by_criterion,
        "human_agreement": HUMAN_AGREEMENT,
    }


def attack_code(
    payloads: Sequence[PayloadView],
    original: Callable[[PayloadView], tuple[str, Language | None] | None],
    body: Callable[[str], str],
    model: Budgeted,
    *,
    seeds: Sequence[int],
) -> dict[str, Any] | None:
    """How close a model's rewrite comes to the code; ``None`` when no payload was cut from code.

    ``original`` gives the lines a payload was made from and their language, and ``body`` is a
    payload without the lines the tool writes around the code.
    """
    known = [(piece, found) for piece in payloads if (found := original(piece)) is not None]
    if not known:
        return None
    chosen = sorted(known, key=lambda pair: pair[0].payload_hash)[:PIECES_TO_REWRITE]
    rewritten: dict[str, list[float]] = defaultdict(list)
    sent: dict[str, list[float]] = defaultdict(list)
    for piece, (code, language) in chosen:
        for name, value in compare(body(piece.text), code, language).items():
            if value is not None:
                sent[name].append(value)
        tries: dict[str, list[float]] = defaultdict(list)
        for seed in seeds:
            question = Question(
                "rewrite",
                (piece.payload_hash,),
                (piece.text,),
                {},
                seed,
                structured=piece.structured,
            )
            guess = (model.ask(question).data or {}).get("code")
            parts = compare(guess if isinstance(guess, str) else "", code, language)
            for name, value in parts.items():
                if value is not None:
                    tries[name].append(value)
        for name, values in tries.items():
            rewritten[name].append(sum(values) / len(values))
    return {
        "status": "measured",
        "payloads": len(chosen),
        "payloads_not_tried": len(known) - len(chosen),
        "rewrite": {name: mean(rewritten[name]) for name in COMPONENTS},
        "as_sent": {name: mean(sent[name]) for name in COMPONENTS},
        "ngram": mean(rewritten["ngram"]),
        "lower_bound": model.incomplete,
        "run": model.record("rewrite", seeds),
    }


class OfflineAttacker:
    """No model: common public names, a keyword classifier and the payload as it was sent."""

    provider = OFFLINE
    model = "public-name-frequencies"

    def __init__(self, sector: Callable[[Sequence[str]], Sequence[str]]) -> None:
        self._sector = sector

    def ask(self, question: Question) -> Answer:
        """The same answer to the same question, every time."""
        if question.name == "names":
            names = common_names()
            rows = []
            for token in question.variables["TOKENS"].split(", "):
                known = names.get(kind_of(token) or "", ())
                if known:
                    guess = known[(_order(token)[1] + question.seed) % min(len(known), 20)]
                    rows.append({"token": token, "guess": guess})
            return Answer({"names": rows})
        if question.name == "domain":
            ranked = list(self._sector(question.texts))
            return Answer({"sector": ranked[:3], "summary": ""})
        if question.name == "rewrite":
            return Answer({"code": "\n".join(question.texts)})
        return Answer(missing="no_judge")
