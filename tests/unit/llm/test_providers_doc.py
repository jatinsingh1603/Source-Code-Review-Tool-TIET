"""The generated provider reference lists every kind and is current (E22-04)."""

import json
import re
import shutil
from pathlib import Path

import pytest
from tools.docs import gen_provider_page as docgen

from codekavach.config.models.llm import BUILTIN_PROVIDERS, PRESETS, LLMSettings, ProviderKind

ROOT = Path(__file__).resolve().parents[3]


def test_the_committed_page_is_current() -> None:
    committed = (ROOT / docgen.OUTPUT).read_text(encoding="utf-8")
    assert committed == docgen.render(ROOT / docgen.CASSETTES), (
        "docs/reference/providers.md is stale; run: uv run python tools/docs/gen_provider_page.py"
    )


def test_every_kind_is_listed() -> None:
    page = docgen.render(ROOT / docgen.CASSETTES)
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


def _row(page: str, kind: str) -> str:
    (row,) = [line for line in page.splitlines() if line.startswith(f"| `{kind}` | ")][:1]
    return row


def test_what_is_said_about_verification_follows_the_recordings(tmp_path: Path) -> None:
    cassettes = tmp_path / "cassettes"
    shutil.copytree(ROOT / docgen.CASSETTES, cassettes)
    before = docgen.render(cassettes)
    assert "not from the vendor's own endpoint" in _row(before, "openai")
    about = {
        "kind": "anthropic", "wire_format": "anthropic-messages", "model": "claude-test",
        "host": "api.anthropic.com", "recorded_at": "2026-12-01",
    }  # fmt: skip
    (cassettes / "new").mkdir()
    (cassettes / "new" / "0.json").write_text(json.dumps({"conformance": about}), encoding="utf-8")
    row = _row(docgen.render(cassettes), "anthropic")
    assert "`api.anthropic.com` on 2026-12-01 (`claude-test`, anthropic-messages)" in row
    assert "vendor's own" not in row
    shutil.rmtree(cassettes / "new")
    assert docgen.render(cassettes) == before


def test_a_kind_without_a_recording_is_never_called_verified(tmp_path: Path) -> None:
    page = docgen.render(tmp_path)
    for kind in ProviderKind:
        said = _row(page, kind.value).rsplit("|", 2)[1].strip()
        in_process = kind in {ProviderKind.MOCK, ProviderKind.REPLAY}
        assert said == ("answers in this process" if in_process else docgen.SHAPE_ONLY)
    with pytest.raises(FileNotFoundError):
        docgen.render(tmp_path / "missing")


@pytest.mark.parametrize("provider_id", sorted(BUILTIN_PROVIDERS))
def test_the_variables_the_page_names_add_the_built_in_provider(
    provider_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = (ROOT / "docs" / "reference" / "providers.md").read_text(encoding="utf-8")
    (line,) = [x for x in page.splitlines() if x.startswith(f"- `{provider_id}`: its ")]
    first, *others = re.findall(r"`([A-Z_]+)`", line)
    for name in (first, *others):
        monkeypatch.delenv(name, raising=False)
    assert provider_id not in LLMSettings().providers
    ways = [[name] for name in (first, *others) if " or " in line] or [[first, *others]]
    for names in ways:
        with monkeypatch.context() as patch:
            for name in names:
                patch.setenv(name, "/run/key" if name.endswith("_FILE") else "127.0.0.1")
            assert provider_id in LLMSettings().providers, names
