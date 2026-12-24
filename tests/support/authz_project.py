"""Run the access-control analysis over a small project given as file texts."""

from pathlib import Path

from codekavach.analysis.authz.stage import AnalyseAuthzStage
from codekavach.config import Settings
from codekavach.core.models import Candidate
from codekavach.core.models.access import AccessMap, Endpoint
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from tests.support.taint_project import PACK, project_context

STAGE = AnalyseAuthzStage.name


def analyse(
    root: Path, files: dict[str, str], *, settings: Settings | None = None
) -> tuple[AccessMap, list[Candidate]]:
    """The access-control map and the candidates of ``files``."""
    ctx = project_context(root, files, settings=settings).for_stage(STAGE)
    return run(ctx)


def run(ctx: RunContext) -> tuple[AccessMap, list[Candidate]]:
    """The same for a context that is ready."""
    AnalyseAuthzStage(packs=[PACK]).run(ctx)
    assert ctx.item_failures.snapshot() == ()
    access = ctx.artefacts.get(keys.AUTHZ_MAP, AccessMap)
    parts = ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate)
    return access, parts.get(STAGE, [])


def rules(candidates: list[Candidate]) -> list[tuple[str, str, int]]:
    """Rule without its prefix, file and line of each candidate, sorted."""
    return sorted(
        (
            candidate.rule_id.removeprefix("authz."),
            candidate.primary_location.path,
            candidate.primary_location.start_line,
        )
        for candidate in candidates
    )


def route(access: AccessMap, text: str, method: str | None = None) -> Endpoint:
    """The one route with this text."""
    (found,) = [
        item for item in access.endpoints if item.path == text and method in {None, item.method}
    ]
    return found
