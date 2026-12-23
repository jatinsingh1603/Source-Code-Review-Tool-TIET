"""The notices kept with a scan: each code once, and nothing malformed is shown."""

from pathlib import Path

from codekavach.core.models.ids import new_scan_id
from codekavach.core.notices import Notice, fallback_notice, response_stored
from codekavach.core.store.usage import (
    add_notices,
    notices_of,
    read_notices,
    read_usage,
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
