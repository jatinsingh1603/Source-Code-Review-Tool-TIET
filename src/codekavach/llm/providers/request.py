"""The effective settings of one request, and the size estimate they are checked against (E22-01).

Owning epic: E22.

``RequestSettings`` is the one place where ``[llm]`` and a provider entry meet: a value in the
provider's ``options`` wins, then the global ``llm`` key, then the default. Every adapter is built
from it, for a scan, for the summary and for ``codekavach providers test`` alike, so a setting
either changes the request body or is refused with a reason.

Token counts are estimated from the size of the request, because asking a vendor to count them
would send it the content. The size is that of the JSON body, escapes and schema included, so the
estimate tends to be high rather than low; it keeps a prompt inside the context window and
reserves budget before a request goes.
"""

from dataclasses import dataclass, replace
from typing import Final

from codekavach.config.models.llm import LLMSettings, ProviderSettings, StructuredOutput

DEFAULT_MAX_OUTPUT_TOKENS: Final = 8192
MAX_OUTPUT_TOKENS: Final = 65_536
CHARACTERS_PER_TOKEN: Final = 3.5
_DIGITS: Final = 6


def estimate_tokens(size: int) -> int:
    """The tokens in ``size`` bytes of text, by the characters-per-token rule, rounded up."""
    return max(1, int(-(-size // CHARACTERS_PER_TOKEN)))


@dataclass(frozen=True, slots=True)
class RequestSettings:
    """What a request asks for besides its prompt; ``None`` leaves the vendor's default."""

    temperature: float | None = None
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS
    reasoning_effort: str | None = None
    structured_mode: str | None = None
    context_window: int | None = None
    # Chat Completions has two names for the output limit; True uses the one the adapter does not.
    other_limit_field: bool = False

    @classmethod
    def resolve(
        cls, provider: ProviderSettings, llm: LLMSettings | None = None
    ) -> "RequestSettings":
        """The settings for ``provider`` under ``llm`` (none given: the provider's own alone).

        The values were validated when the configuration was loaded, so they are only read here.
        """
        options = provider.options

        def pick(name: str, fallback: object) -> object:
            return options.get(name, fallback)

        temperature = pick("temperature", llm.temperature if llm else None)
        limit = pick("max_output_tokens", llm.max_output_tokens if llm else None)
        effort = pick("reasoning_effort", llm.reasoning_effort if llm else None)
        chosen = llm.structured_output if llm else StructuredOutput.AUTO
        mode = pick("structured_mode", None if chosen is StructuredOutput.AUTO else chosen.value)
        window = options.get("context_window")
        return cls(
            temperature=None if temperature is None else float(str(temperature)),
            max_output_tokens=DEFAULT_MAX_OUTPUT_TOKENS if limit is None else int(str(limit)),
            reasoning_effort=None if effort is None else str(effort),
            structured_mode=None if mode is None else str(mode),
            context_window=None if window is None else int(str(window)),
        )

    def with_more_output(self) -> "RequestSettings | None":
        """The settings with twice the room for the answer, or ``None`` at the maximum."""
        wanted = min(self.max_output_tokens * 2, MAX_OUTPUT_TOKENS)
        if wanted <= self.max_output_tokens:
            return None
        return replace(self, max_output_tokens=wanted)

    def within(self, output: int | None, window: int | None) -> "RequestSettings | None":
        """The settings under limits a provider stated, or ``None`` when they already are.

        A stated ``output`` limit is exact; without one the window is applied, and the size of the
        prompt decides what it leaves.
        """
        if output is not None:
            if output >= self.max_output_tokens:
                return None
            return replace(self, max_output_tokens=output)
        if window is None or (self.context_window is not None and self.context_window <= window):
            return None
        return replace(self, context_window=window)

    @property
    def key(self) -> str:
        """The settings that can change an accepted answer, as one line.

        The output limit is left out: an answer that reached it is never accepted.
        """
        temperature = "default" if self.temperature is None else round(self.temperature, _DIGITS)
        return (
            f"mode={self.structured_mode};temperature={temperature};"
            f"effort={self.reasoning_effort or 'default'}"
        )
