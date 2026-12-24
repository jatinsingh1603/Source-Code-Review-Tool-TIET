"""What the taint analysis knows about a function, for the summary of a callee (E11, E17-03).

Owning epic: E17. ``TaintEffects`` is the artefact ``taint.effects``: the analysis writes which
argument of a function comes back from it and which reaches a dangerous call, however many calls
deeper, and the privacy layer says so in the stub that stands for the function. The relations are
numbers and members of a closed list, so a summary made of them holds no word of the code.
"""

from typing import ClassVar, Literal

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel

SinkFamily = Literal[
    "sql",
    "nosql",
    "subprocess",
    "eval",
    "deserialise",
    "template",
    "file",
    "request",
    "redirect",
    "xml",
    "html",
    "ldap",
    "xpath",
    "header",
    "log",
]
"""What a dangerous call does with its argument."""


class FunctionEffects(KavachModel):
    """What a call to one function does with its arguments, counted from 0 without the receiver.

    Only what the analysis is sure of is here; a function without a relation has no entry.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    path: str
    name: str = Field(max_length=512)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    returns_arguments: tuple[int, ...] = ()
    returns_outside_data: bool = Field(
        default=False, description="It reads data from outside the program and returns it."
    )
    reaches: tuple[tuple[int, SinkFamily], ...] = Field(
        default=(), description="Which argument reaches which kind of dangerous call."
    )


class FileCalls(KavachModel):
    """The other files of the project whose functions are called from one file."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    path: str
    calls: tuple[str, ...]


class TaintEffects(KavachModel):
    """The relations of a project, and the files each of them may rest on."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    functions: tuple[FunctionEffects, ...] = ()
    files: tuple[FileCalls, ...] = ()


__all__ = ["FileCalls", "FunctionEffects", "SinkFamily", "TaintEffects"]
