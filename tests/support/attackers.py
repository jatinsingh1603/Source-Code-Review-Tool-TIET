"""Scripted stand-ins for the model attacks: what is asked, what is answered, what is true (#282).

No test asks a model. ``Scripted`` answers from a function and records the questions; ``Names`` is
the judge over a table that the test writes down.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from codekavach.core.models.canonical import sha256_hex
from codekavach.eval.attack_model import Answer, Budgeted, Question
from codekavach.eval.corpus import PayloadView


@dataclass
class Scripted:
    """An attacker that answers each question with ``reply``."""

    reply: Callable[[Question], Answer]
    provider: str = "scripted"
    model: str = "scripted-1"
    asked: list[Question] = field(default_factory=list)

    def ask(self, question: Question) -> Answer:
        self.asked.append(question)
        return self.reply(question)


@dataclass(frozen=True)
class Names:
    """The originals of a made-up scan."""

    originals: Mapping[str, str]

    def knows(self, token: str) -> bool:
        return token in self.originals

    def judge[T](self, tokens: Sequence[str], compare: Callable[[Sequence[str]], T]) -> T:
        return compare([self.originals[token] for token in tokens])


def budgeted(
    reply: Callable[[Question], Answer], calls: int = 100, tokens: int = 10**6
) -> Budgeted:
    return Budgeted(Scripted(reply), calls, tokens)


def guesses(table: Mapping[str, str]) -> Callable[[Question], Answer]:
    """Answers a question about names from ``table``; a missing token gets no guess."""

    def reply(question: Question) -> Answer:
        asked = question.variables["TOKENS"].split(", ")
        rows = [{"token": token, "guess": table[token]} for token in asked if token in table]
        return Answer({"names": rows}, size=40 * len(rows))

    return reply


def piece(text: str, *segments: tuple[str, int, int]) -> PayloadView:
    return PayloadView("cand", text, "sent", segments, seq=1, payload_hash=sha256_hex(text))
