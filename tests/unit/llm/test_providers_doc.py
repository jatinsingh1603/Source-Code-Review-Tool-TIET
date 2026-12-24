"""The generated provider reference lists every kind and is current (E22-04)."""

from pathlib import Path

import pytest

from codekavach.config.models.llm import PRESETS, ProviderKind
from codekavach.llm.providers import docgen

ROOT = Path(__file__).resolve().parents[3]


def test_the_committed_page_is_current() -> None:
    committed = (ROOT / docgen.OUTPUT).read_text(encoding="utf-8")
    assert committed == docgen.render(), (
        "docs/reference/providers.md is stale; run: "
        "uv run python -m codekavach.llm.providers.docgen"
    )


def test_every_kind_is_listed() -> None:
    page = docgen.render()
    for kind in ProviderKind:
        assert f"| `{kind.value}` |" in page


@pytest.mark.parametrize(
    "path",
    [
        ".env.example",
        "docs/guide/install.md",
        "docs/guide/providers.md",
        "docs/reference/rest-api.md",
    ],
)
def test_the_texts_name_the_model_the_agentrouter_preset_asks_for(path: str) -> None:
    model = PRESETS["agentrouter"].model
    assert model is not None
    text = (ROOT / path).read_text(encoding="utf-8")
    assert model in text
    # AgentRouter keys are not offered OpenAI's models, so none stands beside the gateway's name
    assert not [x for x in text.splitlines() if "agentrouter" in x.lower() and "gpt-" in x]
