"""``unwrap_json`` removes one surrounding code fence, in linear time (#289)."""

import pytest

from codekavach.llm.providers.base import unwrap_json
from tests.support.perf import processor_seconds


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"a": 1}', '{"a": 1}'),
        ('```json\n{"a": 1}\n```', '{"a": 1}'),
        ('```\n{"a": 1}```', '{"a": 1}'),
        ('  ```json  \n\n {"a": 1} \n```  ', '{"a": 1}'),
        ("```\n```", ""),
        ('```json{"a": 1}```', '```json{"a": 1}```'),  # no newline after the opening fence
        ('note\n```json\n{"a": 1}\n```', 'note\n```json\n{"a": 1}\n```'),  # prose is kept
        ("```", "```"),
    ],
)
def test_one_fence_is_removed(text: str, expected: str) -> None:
    assert unwrap_json(text) == expected


def test_a_hostile_answer_is_unwrapped_quickly() -> None:
    """Many fence-like lines once made the lazy pattern backtrack; now it is one scan."""
    text = "```\n" + "\n`" * 200_000 + "``"
    started = processor_seconds()
    unwrap_json(text)
    assert processor_seconds() - started < 0.5
