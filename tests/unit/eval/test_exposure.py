"""How much of a project one scan discloses (M7, #281)."""

from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.config import load_settings
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.layout import StateLayout
from codekavach.eval.corpus import PayloadView
from codekavach.eval.exposure import UNITS, Disclosed, exposure, exposure_lines, share
from codekavach.eval.leakage import run_leakage
from codekavach.privacy.attestation import build_attestation

FLAWED = """import os


def run(name):
    os.system("ls " + name)


def unused(value):
    return value


def also_unused(value):
    return value
"""


def request(candidate: str, outcome: str = "sent", tokens: int = 100) -> PayloadView:
    return PayloadView(candidate, "text", outcome, prompt_tokens=tokens)


def test_the_figures_of_a_scan_worked_out_by_hand() -> None:
    payloads = [
        request("c1", tokens=300),
        request("c1", tokens=100),
        request("c2", tokens=200),
        request("c3", "blocked:CK-EGRESS-SECRET", tokens=900),
        request("c4", "blocked:CK-EGRESS-SECRET", tokens=900),
        request("c5", "blocked:CK-EGRESS-TERM", tokens=900),
        request("c6", "recorded", tokens=900),
        request("c2", tokens=0),
    ]
    counts = {"files": (1, 4), "functions": (3, 12), "lines": (30, 300)}
    whole = {"files": (2, 4), "functions": (6, 12), "lines": (90, 300)}
    found = exposure(payloads, Disclosed(counts, whole, expansions=2, context_rounds=1))
    assert found["shares"]["lines"] == {"disclosed": 30, "of": 300, "share": 0.1}
    assert [found["shares"][unit]["share"] for unit in UNITS] == [0.25, 0.25, 0.1]
    assert [found["engagement"][unit]["share"] for unit in UNITS] == [0.5, 0.5, 0.3]
    assert (found["payloads"], found["payloads_sent"], found["findings_reviewed"]) == (8, 4, 2)
    # Only what left is counted: 600 tokens for two findings.
    assert (found["tokens_sent"], found["tokens_per_finding"]) == (600, 300.0)
    assert (found["context_expansions"], found["context_rounds"]) == (2, 1)
    assert found["blocked_share"] == 0.375
    assert found["blocked_by_code"] == {
        "CK-EGRESS-SECRET": {"count": 2, "share": 0.25},
        "CK-EGRESS-TERM": {"count": 1, "share": 0.125},
    }
    table = "\n".join(exposure_lines({"L3": {"exposure": found}}))
    assert "| 30 of 300 (10.0%) | 90 of 300 (30.0%) | 4 | 600 | 300.0 | 2 |" in table
    assert "CK-EGRESS-SECRET 25.0%, CK-EGRESS-TERM 12.5%" in table


def test_no_payload_and_an_empty_project_have_defined_values() -> None:
    nothing = exposure([], Disclosed())
    assert nothing["shares"] is None and nothing["tokens_per_finding"] is None
    assert nothing["blocked_share"] == 0.0 and nothing["tokens_sent"] == 0
    assert "not measured" in "\n".join(exposure_lines({"L3": {"exposure": nothing}}))
    empty = exposure([], Disclosed(dict.fromkeys(UNITS, (0, 0))))
    assert all(empty["shares"][unit]["share"] == 0.0 for unit in UNITS)
    single = exposure([request("c")], Disclosed(dict.fromkeys(UNITS, (1, 1))))
    assert all(single["shares"][unit]["share"] == 1.0 for unit in UNITS)


@given(st.integers(0, 50), st.lists(st.sets(st.integers(0, 49)), max_size=8))
def test_a_share_is_bounded_and_grows_with_the_payloads(size: int, sent: list[set[int]]) -> None:
    """Each payload is a set of lines; the numerator is their union, as in the account."""
    seen: set[int] = set()
    before = 0.0
    for lines in sent:
        seen |= {line for line in lines if line < size}
        now = share(len(seen), size)
        assert 0.0 <= before <= now <= 1.0
        before = now


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name, value in {
        "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
        "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:EXPOSURE_PASSPHRASE",
        "EXPOSURE_PASSPHRASE": "a synthetic passphrase for tests",  # pragma: allowlist secret
        "CODEKAVACH_HOME": str(tmp_path / "home"),
    }.items():
        monkeypatch.setenv(name, value)
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "app.py").write_text(FLAWED)
    (root / "other.py").write_text("def quiet():\n    return 1\n")
    return root


def scan(root: Path) -> str:
    loaded = load_settings(
        target=root,
        cli_overrides={
            "llm": {"default_provider": "mock"},
            "reporting": {"output_dir": "out"},
        },
        use_user_config=False,
    )
    return str(run_scan(loaded, str(root), salt=ScanSalt.from_hex("5e" * 32)).scan.id)


def test_the_shares_are_those_of_the_attestation(project: Path) -> None:
    first = scan(project)
    block = run_leakage(first, target=project)["levels"]["L3"]["exposure"]
    assert (block["shares"]["files"]["disclosed"], block["shares"]["files"]["of"]) == (1, 2)
    assert block["shares"]["functions"] == {"disclosed": 1, "of": 4, "share": 0.25}
    assert 0 < block["shares"]["lines"]["disclosed"] < block["shares"]["lines"]["of"]
    settings = load_settings(target=project, use_user_config=False).settings
    attested = build_attestation(StateLayout(project / ".codekavach"), first, settings=settings)
    rows = dict(attested.disclosure)
    for unit, name in (("files", "files"), ("functions", "symbols"), ("lines", "lines")):
        figure = block["shares"][unit]
        assert rows[f"exposure_{name}"] == f"{figure['disclosed']}/{figure['of']}"
    assert attested.tokens_sent == block["tokens_sent"] > 0
    # A second scan of a new flaw adds to the engagement and not to the first scan's own figure.
    (project / "other.py").write_text(FLAWED.replace("run", "launch"))
    second = run_leakage(scan(project), target=project)["levels"]["L3"]["exposure"]
    assert second["engagement"]["files"]["disclosed"] == 2
    assert second["engagement"]["lines"]["disclosed"] >= second["shares"]["lines"]["disclosed"]
