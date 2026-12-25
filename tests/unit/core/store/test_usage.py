"""The notices kept with a scan: each code once, and nothing malformed is shown."""

from pathlib import Path
from typing import Any

from codekavach.core.models.ids import new_scan_id
from codekavach.core.notices import Notice, fallback_notice, judge_not_asked, response_stored
from codekavach.core.store.usage import (
    PACE_FILE,
    add_notices,
    asked_in_all,
    notices_of,
    read_notices,
    read_pace,
    read_usage,
    record_pace,
    replace_notice,
    reused_answers,
    share_pace,
    write_usage,
)


def test_notices_are_added_once_and_keep_the_counts(tmp_path: Path) -> None:
    scan_id = new_scan_id()
    (tmp_path / "scans" / scan_id).mkdir(parents=True)
    fallback, stored = fallback_notice([("lab", "no_key_available")]), response_stored("lab")
    write_usage(tmp_path, scan_id, {"requests": 3})
    add_notices(tmp_path, scan_id, [fallback])
    add_notices(tmp_path, scan_id, [Notice(fallback.code, "another wording"), stored])
    assert read_notices(tmp_path, scan_id) == (fallback, stored)
    assert read_usage(tmp_path, scan_id)["requests"] == 3


def test_the_fallback_names_each_provider_that_was_passed_over() -> None:
    said = fallback_notice(
        [("a", "no_key_available"), ("b", "remote_not_allowed"), ("c", "no_key_available")]
    ).message
    assert "the API key of provider a and c is not set; provider b may not be used" in said
    assert "no provider is configured and enabled" in fallback_notice([]).message


def test_a_malformed_notice_is_left_out() -> None:
    assert notices_of({"notices": [{"code": "x"}, 3, {"code": "a", "message": "b"}]}) == (
        Notice("a", "b"),
    )
    assert notices_of({"notices": "x"}) == notices_of({}) == ()


def test_a_counted_notice_is_replaced_or_taken_back(tmp_path: Path) -> None:
    scan_id = new_scan_id()
    (tmp_path / "scans" / scan_id).mkdir(parents=True)
    stored, first, second = response_stored("lab"), Notice("n", "3 of 9"), Notice("n", "1 of 9")
    add_notices(tmp_path, scan_id, [stored, first])
    replace_notice(tmp_path, scan_id, "n", second)  # a resumed scan counts again
    assert read_notices(tmp_path, scan_id) == (stored, second)
    replace_notice(tmp_path, scan_id, "n", None)
    assert read_notices(tmp_path, scan_id) == (stored,)


def test_the_pace_is_kept_per_provider_and_model_and_carried_over(tmp_path: Path) -> None:
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    share_pace(one, two)
    assert not (two / PACE_FILE).exists()  # nothing measured, nothing written
    record_pace(one, "lab", "m-1", 12.34567)
    record_pace(two, "lab", "m-2", 3)
    share_pace(one, two)
    assert (read_pace(two, "lab", "m-1"), read_pace(two, "lab", "m-2")) == (12.346, 3)
    assert read_pace(two, "lab", "m-3") is None
    (two / PACE_FILE).write_text('{"lab m-1": "fast", "lab m-2": -1}', encoding="utf-8")
    assert read_pace(two, "lab", "m-1") is None and read_pace(two, "lab", "m-2") is None
    (two / PACE_FILE).write_text("{", encoding="utf-8")
    assert read_pace(two, "lab", "m-1") is None


def test_the_same_notice_about_another_model_is_put_beside_the_first(tmp_path: Path) -> None:
    scan_id = new_scan_id()
    one, two = judge_not_asked("one"), judge_not_asked("two")
    add_notices(tmp_path, scan_id, [one, two], beside=True)
    add_notices(tmp_path, scan_id, [two, one], beside=True)  # a resumed scan says it again
    (kept,) = read_notices(tmp_path, scan_id)
    assert kept == Notice(one.code, f"{one.message} {two.message}")


def test_reused_answers_are_counted_for_every_model_a_scan_asked(tmp_path: Path) -> None:
    scan_id = new_scan_id()

    def count(usage: dict[str, Any]) -> tuple[int, int]:
        write_usage(tmp_path, scan_id, {"on_site": None, "judges": [], **usage})
        assert reused_answers(tmp_path, scan_id) == asked_in_all(usage)[0]
        return asked_in_all(usage)

    main = {"provider": "a", "cache_hits": 1, "requests": 2}
    assert count(main) == (1, 2)
    judges = [{"provider": "b", "cache_hits": 3, "requests": 4}, "damaged"]
    own = {"provider": "c", "cache_hits": 5, "requests": 6}
    assert count({**main, "judges": judges, "on_site": own}) == (9, 12)
    # only the client's own model was asked: its figures are the scan's
    assert count({**main, "on_site": main}) == (1, 2)
