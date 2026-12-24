"""Which notices are about what a scan covered, and which about the model (#240)."""

import pytest

from codekavach.core.notices import (
    Notice,
    base_incomplete_notice,
    base_unknown_notice,
    changed_not_read_notice,
    client_not_accepted,
    engine_notice,
    fallback_notice,
    ignore_rules_notice,
    is_coverage_notice,
    settings_notice,
)


@pytest.mark.parametrize(
    "notice",
    [
        settings_notice(base_used=True),
        settings_notice(base_used=False),
        base_unknown_notice("base_not_found"),
        base_incomplete_notice(["gosec"]),
        ignore_rules_notice(2),
        changed_not_read_notice(1),
        changed_not_read_notice(3, compared=False),
        engine_notice("gosec", "It saw no module."),
    ],
)
def test_what_a_scan_of_a_change_compared_is_a_limit_of_its_coverage(notice: Notice) -> None:
    assert is_coverage_notice(notice)


@pytest.mark.parametrize("notice", [fallback_notice(()), client_not_accepted("own")])
def test_what_a_provider_answered_is_not(notice: Notice) -> None:
    assert not is_coverage_notice(notice)
