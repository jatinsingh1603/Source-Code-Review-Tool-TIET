"""Typed refusals of the evaluation harnesses, independent of the command line.

Owning epic: E36.

``codekavach.cli.eval_cmd`` turns each into the matching CLI error: a usage error (exit 2) or, for
``PrivacyRefusal``, a privacy block (exit 3). The message never quotes a payload or a planted value.
"""


class EvaluationError(ValueError):
    """The evaluation cannot be carried out as asked."""

    def __init__(self, message: str, *, code: str, hint: str | None = None) -> None:
        self.code = code
        self.hint = hint
        super().__init__(message)


class PrivacyRefusal(EvaluationError):  # noqa: N818 - a refusal, not a defect
    """A privacy control (offline mode, policy, missing consent) refused the evaluation."""
