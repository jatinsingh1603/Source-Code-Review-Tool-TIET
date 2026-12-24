"""``AnalyseAuthzStage``: the access-control map and its findings (E17).

Owning epic: E17. The stage reads the lowered functions the taint stage hands over, or builds them
when that stage did not run, and publishes its part of ``candidates.raw`` and the artefact
``authz.map``. Nothing is executed and nothing is sent: the map holds route texts and names of the
project, so it stays on this computer (``RAW_CODE_KEYS``) and no integration gets it.

``engines.native.authz = false`` makes the stage publish an empty part and an empty map.
``analysis.authz.public_routes`` lists routes that anybody may call.
"""

from collections.abc import Sequence
from typing import Final

from codekavach.analysis.authz.decide import Issue, assess, issues_of, map_of, with_declared
from codekavach.analysis.decisions import declared_functions, declared_property
from codekavach.analysis.rules.loader import load_packs
from codekavach.analysis.rules.pack import RulePack
from codekavach.analysis.taint.load import LoadedProject, load_project
from codekavach.core.absence import places_of
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, Location
from codekavach.core.models.access import AccessMap
from codekavach.core.models.fingerprint import FingerprintParts, fingerprint_fields, snippet_hash
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import StageCategory

AUTHZ_ENGINE: Final = "codekavach-authz"
_log = get_logger("codekavach.analysis.authz")


def candidates_for(issues: Sequence[Issue], project: LoadedProject) -> list[Candidate]:
    """One candidate for each issue, identified by its rule and the text at its place."""
    by_path = {item.module.path: item for item in project.files}
    parts = [
        FingerprintParts(
            engine=AUTHZ_ENGINE,
            rule_id=issue.rule,
            path=issue.location.path,
            symbol=issue.location.symbol,
            snippet_hash=snippet_hash(
                by_path[issue.location.path].lines[
                    issue.location.start_line - 1 : issue.location.start_line
                ]
            ),
            start_line=issue.location.start_line,
        )
        for issue in issues
    ]
    return [
        Candidate.create(
            rule_id=issue.rule,
            engine=AUTHZ_ENGINE,
            engine_version=AnalyseAuthzStage.version,
            cwe=(issue.cwe,),
            locations=(issue.location,),
            engine_severity=issue.severity,
            engine_confidence=issue.confidence,
            **identity,
            kind=issue.kind,
            language=by_path[issue.location.path].file.language,
            message=issue.message,
            properties=(
                *places_of(_handler(issue, project), issue.guarded),
                *declared_property(issue.declared),
            ),
        )
        for issue, identity in zip(issues, fingerprint_fields(parts), strict=True)
    ]


def _handler(issue: Issue, project: LoadedProject) -> Location | None:
    """Where the function stands that answers the route, for whoever has to read it whole."""
    function = project.index.functions.get(issue.handler) if issue.handler is not None else None
    if issue.handler is None or function is None or function.location is None:
        return None
    line = function.location.start_line
    return Location(path=issue.handler[0], start_line=line, end_line=line)


class AnalyseAuthzStage:
    """Access control of Python, JavaScript and TypeScript web applications."""

    name = "analyse-authz"
    version = "4"  # 4: a finding names the team decisions about a guard in front of its route
    requires = frozenset({keys.FILES, keys.SYMBOLS})
    # after the taint stage, which hands its project over
    optional_requires = frozenset({keys.AST, keys.TAINT_COVERAGE})
    provides = frozenset({keys.CANDIDATES_RAW, keys.AUTHZ_MAP})
    category = StageCategory.ANALYSE
    # The catalogues of guards and routes come from the rule packs on disk, which are no artefact.
    cacheable = False

    def __init__(self, packs: Sequence[RulePack] | None = None) -> None:
        self._packs = packs

    def run(self, ctx: RunContext) -> None:
        """Publish the map and this stage's part of ``candidates.raw``."""
        if not ctx.config.engines.native.authz:
            _log.info("native_authz_disabled")
            self._publish(ctx, AccessMap(), [])
            return
        packs = self._packs if self._packs is not None else load_packs(ctx.config)
        project = load_project(ctx)
        ctx.check_cancelled()
        catalogues = tuple(catalogue for pack in packs for catalogue in pack.catalogues)
        found = assess(project, catalogues, ctx.config.analysis.authz.public_routes)
        issues = with_declared(
            issues_of(found), found, project.index, declared_functions(ctx, "guard")
        )
        candidates = candidates_for(issues, project)
        ctx.emit_progress(len(found), len(found), "routes")
        self._publish(ctx, map_of(found), candidates)

    def _publish(self, ctx: RunContext, access: AccessMap, candidates: list[Candidate]) -> None:
        ctx.artefacts.put(keys.AUTHZ_MAP, access)
        ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, candidates)


__all__ = ["AUTHZ_ENGINE", "AnalyseAuthzStage", "candidates_for"]
