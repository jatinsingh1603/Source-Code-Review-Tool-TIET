"""The scan log words pipeline warning codes for people (no raw machine codes on screen)."""

from collections import Counter
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

from codekavach.config import Settings
from codekavach.core.pipeline.events import (
    ItemContext,
    ItemReviewed,
    LlmEstimated,
    WarningRaised,
)
from codekavach.server.db.models import ScanRow
from codekavach.server.jobs.scan import (
    STAGE_LABELS,
    _floor_words,
    _opening_words,
    _overrides,
    _Progress,
    estimate_words,
)


class _Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, dict[str, Any]]] = []

    def append(self, kind: str, data: dict[str, Any]) -> None:
        self.lines.append((kind, data))


def _engines_ended(total: int | None) -> list[str]:
    log = _Log()
    progress = _Progress.__new__(_Progress)
    progress.log = log  # type: ignore[assignment]
    progress.done, progress.total, progress.limited, progress.failed = 0, 10, {}, {}
    progress.counts = {} if total is None else {"analyse-engines": (total, total)}
    progress._update = lambda **_: None  # type: ignore[method-assign]
    progress._stage_ended("stage.finished", "analyse-engines", "Running external engines", {})
    return [str(data["message"]) for kind, data in log.lines if kind == "log"]


def test_the_log_says_when_no_external_engine_ran() -> None:
    assert any(line.startswith("No external engine") for line in _engines_ended(None))
    assert not any(line.startswith("No external engine") for line in _engines_ended(2))


def _logged(code: str) -> str:
    log = _Log()
    progress = _Progress.__new__(_Progress)
    progress.log = log  # type: ignore[assignment]
    progress.handle(WarningRaised(scan_id="scn_1", stage="analyse-engines", code=code))
    ((kind, data),) = log.lines
    assert (kind, data["level"]) == ("log", "warning")
    return str(data["message"])


def test_a_known_warning_code_is_worded() -> None:
    message = _logged("engine_network_not_isolated")
    assert "engine_network_not_isolated" not in message
    assert message.startswith("External engines ran without network isolation")


def test_an_unknown_warning_code_is_shown_as_it_is() -> None:
    assert _logged("something_new") == "something_new"


def _context_line(delivered: int, refused: int) -> str:
    log = _Log()
    progress = _Progress.__new__(_Progress)
    progress.log = log  # type: ignore[assignment]
    progress.handle(
        ItemContext(
            scan_id="scn_1",
            stage="llm-review",
            item_id="cand_1",
            round=1,
            outcome="expanded" if delivered else "refused",
            delivered=delivered,
            refused=refused,
        )
    )
    ((kind, data),) = log.lines
    assert (kind, data["level"]) == ("log", "info")
    return str(data["message"])


def test_a_context_round_says_how_much_code_was_added_and_no_more() -> None:
    assert _context_line(2, 1).endswith("2 added after sanitising, 1 refused.")
    assert _context_line(0, 1).endswith("none was given.")


def _verdict_line(verdict: str, confidence: str) -> str:
    log = _Log()
    progress = _Progress.__new__(_Progress)
    progress.log = log  # type: ignore[assignment]
    progress.queued = {"cand_1": ("critical", [89])}
    progress.handle(
        ItemReviewed(
            scan_id="scn_1", stage="llm-review", item_id="cand_1", verdict=verdict,
            confidence=confidence, current=1, total=3,
        )
    )  # fmt: skip
    ((kind, data),) = log.lines
    assert kind == "finding"
    return str(data["title"])


def test_a_confident_verdict_reads_confirmed() -> None:
    line = _verdict_line("vulnerable", "high")
    assert line == "1 of 3 · CWE-89 (critical): confirmed by the model"


def test_a_low_confidence_verdict_reads_needs_review_like_the_findings_table() -> None:
    for confidence in ("low", "medium"):
        line = _verdict_line("vulnerable", confidence)
        assert "confirmed" not in line
        assert line.endswith(f"vulnerable per the model, {confidence} confidence: needs review")
    assert _verdict_line("not_vulnerable", "low").endswith("judged not exploitable by the model")


def test_every_built_in_stage_has_a_label_for_the_log() -> None:
    """The live log says "Scanning for secrets done in 431 ms", never "analyse-secrets done"."""
    names = {entry.name for entry in entry_points(group="codekavach.stages")}
    assert names
    assert names - set(STAGE_LABELS) == set()


def test_an_l0_scan_does_not_say_payloads_are_sent() -> None:
    l0 = _opening_words({"level": "L0", "provider": "mock", "send": True}, remote=False)
    assert "payloads sent" not in l0
    assert "nothing is sent to a model" in l0
    l3 = _opening_words({"level": "L3", "provider": "mock", "send": True}, remote=False)
    assert l3 == "Privacy level L3; provider mock (local); payloads sent"


def test_the_log_names_every_model_that_receives_the_payloads() -> None:
    scan = {"level": "L3", "provider": "vendor", "send": True}
    assert _opening_words(scan, remote=True, judges=["lab", "other"]) == (
        "Privacy level L3; provider vendor (remote), judged too by lab, other; payloads sent"
    )


def test_an_l4_scan_reads_like_any_sending_level() -> None:
    # L4 is delivered (E27-02): its payloads are abstract facts, and they are sent.
    l4 = _opening_words({"level": "L4", "provider": "mock", "send": True}, remote=False)
    assert l4 == "Privacy level L4; provider mock (local); payloads sent"


def test_the_log_says_when_the_provider_tier_raises_the_level() -> None:
    """An API scan at L2 with a public provider is prepared at L3: the log must say so."""
    settings = Settings.model_validate(
        {"llm": {"enabled": True, "providers": {"hosted": {"kind": "openai", "model": "m"}}}}
    )
    words = _floor_words({"level": "L2", "provider": "hosted"}, settings)
    assert words is not None
    assert "needs L3 or stricter" in words and "prepared at L3, not L2" in words
    assert _floor_words({"level": "L3", "provider": "hosted"}, settings) is None
    assert _floor_words({"level": "L0", "provider": "hosted"}, settings) is None
    assert _floor_words({"level": "L1", "provider": "mock"}, Settings()) is None


def _failed_line(stage: str, code: str, number: int) -> str:
    log = _Log()
    progress = _Progress.__new__(_Progress)
    progress.log = log  # type: ignore[assignment]
    progress.done, progress.total, progress.limited, progress.counts = 0, 10, {}, {}
    progress.failed = {stage: Counter({code: number})}
    progress._update = lambda **_: None  # type: ignore[method-assign]
    progress._stage_ended("stage.finished", stage, STAGE_LABELS[stage], {})
    return next(str(data["message"]) for kind, data in log.lines if "candidate" in str(data))


def test_the_log_says_how_many_candidates_the_budget_left() -> None:
    line = _failed_line("llm-review", "llm_budget_exhausted", 20)
    assert line.startswith("20 candidates not reviewed by the model: a limit of llm.budget")


def test_an_answer_that_was_cut_off_is_not_called_unsent() -> None:
    line = _failed_line("llm-review", "llm_output_truncated", 1)
    assert line.startswith("1 candidate not reviewed by the model: the model's answer was cut off")
    assert "not sent" not in line


def test_the_log_shows_the_estimate() -> None:
    log = _Log()
    progress = _Progress.__new__(_Progress)
    progress.log = log  # type: ignore[assignment]
    progress.handle(
        LlmEstimated(
            scan_id="scn_1", stage="llm-review", candidates=8, requests=9, input_tokens=21000,
            output_tokens=12000, cost_microusd=162000, limit="max_requests", seconds=241,
            input_basis="measured",
        )
    )  # fmt: skip
    ((kind, data),) = log.lines
    assert (kind, data["level"]) == ("log", "info")
    assert data["message"] == (
        "Model review of 8 candidates: up to 9 requests, about 21000 input and 12000 output "
        "tokens, about $0.1620, up to about 5 minutes; llm.budget.max_requests may stop it before "
        "it is complete"
    )


def test_the_estimate_names_the_functions_no_rule_flagged() -> None:
    data = {"candidates": 8, "functions": 5, "requests": 30, "input_tokens": 1, "output_tokens": 2}
    assert estimate_words(data).startswith(
        "Model review of 8 candidates and 5 functions where no rule fired: up to 30 requests"
    )


def test_a_scan_may_choose_discovery_and_only_with_a_model(tmp_path: Path) -> None:
    (tmp_path / "scan-options.json").write_text('{"discovery_limit": 5}', encoding="utf-8")
    row = ScanRow(privacy_level="L3", provider="mock", model=None, workspace=str(tmp_path))
    assert _overrides(row, {})["llm"]["discovery_limit"] == 5
    row.provider = "none"
    assert "discovery_limit" not in _overrides(row, {})["llm"]
