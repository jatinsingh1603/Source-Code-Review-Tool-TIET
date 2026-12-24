"""Runs of ``codekavach selftest`` for tests that do not look at the PDF."""

from collections.abc import Iterator

import pytest

from codekavach.cli import selftest_runner


@pytest.fixture(scope="module")
def without_the_pdf() -> Iterator[None]:
    """Render the HTML report only: the PDF is most of the cost of a run.

    ``tests/perf/test_report_budget.py`` and the ``selftest`` job of the CI run the whole sequence.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(selftest_runner, "SELFTEST_FORMATS", ("html",))
        yield
