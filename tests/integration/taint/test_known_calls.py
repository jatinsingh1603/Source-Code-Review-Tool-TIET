"""Each dangerous call of the catalogues has a fixture that reaches it and one that is safe.

The fixtures are the projects of ``tests/fixtures/taint/<language>``, whose marked lines
``test_typed_languages.py`` holds. This module asks the other way round: which entries of the
catalogues does no fixture use? An entry without one can name a call that does not exist.
"""

from pathlib import Path

import pytest

from codekavach.analysis.taint.catalogue import sink_kind
from codekavach.analysis.taint.ir import Call
from codekavach.analysis.taint.load import load_project
from codekavach.analysis.taint.stage import AnalyseTaintStage
from codekavach.core.models import Candidate
from codekavach.core.pipeline import keys
from tests.integration.taint.test_typed_languages import FIXTURES, project
from tests.support.taint_project import PACK, STAGE, project_context

PROVEN = {"python": {"sql", "nosql"}}
"""The kinds of sink every entry of which has both fixtures, by language."""


def used_in(case: str, root: Path) -> tuple[set[str], set[str]]:
    """The sinks that lines of a project reach with outside data, and those that lines do not."""
    files = project(case)
    ctx = project_context(root, files)
    AnalyseTaintStage(packs=[PACK]).run(ctx)
    found = ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate).get(STAGE, [])
    reached = {dict(item.properties)["taint.sink"] for item in found}
    lines = {(i.primary_location.path, i.primary_location.start_line) for i in found}
    loaded = load_project(ctx)
    bindings = loaded.bindings(PACK.catalogues)
    safe = {
        match.entry.id
        for path, module in loaded.index.modules.items()
        for function in module.functions
        for block in function.blocks
        for call in block.stmts
        if isinstance(call, Call) and (path, call.location.start_line) not in lines
        for match in bindings[path].sinks_for(call)
    }
    return reached, safe


@pytest.mark.parametrize("language", sorted(PROVEN))
def test_every_dangerous_call_has_a_fixture_that_reaches_it_and_a_safe_one(
    language: str, tmp_path: Path
) -> None:
    listed = {
        entry.id
        for catalogue in PACK.catalogues
        if catalogue.language == language
        for entry in catalogue.sinks
        if sink_kind(entry) in PROVEN[language]
    }
    reached: set[str] = set()
    safe: set[str] = set()
    for folder in sorted((FIXTURES / language).iterdir()):
        dangerous, harmless = used_in(f"{language}/{folder.name}", tmp_path / folder.name)
        reached |= dangerous
        safe |= harmless
    assert (sorted(listed - reached), sorted(listed - safe)) == ([], [])
