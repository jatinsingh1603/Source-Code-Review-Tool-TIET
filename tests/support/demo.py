"""Runs of the Demo 1 sequence for tests that do not look at the PDF."""

from collections.abc import Iterator

import pytest

from codekavach.cli import demo_runner


@pytest.fixture(scope="module")
def without_the_pdf() -> Iterator[None]:
    """Render the HTML report only: the PDF is most of the cost of a run.

    ``tests/perf/test_report_budget.py`` and the ``demo`` job of the CI run the whole sequence.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(demo_runner, "DEMO_FORMATS", ("html",))
        yield
