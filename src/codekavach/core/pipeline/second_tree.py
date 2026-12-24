"""Run the deterministic stages of a scan over a second tree: the base of a change (ADR-0028).

Owning epic: E04.

The runner puts a function on the context (``RunContext.analyse_tree``) that runs the ingest, parse
and analyse stages of the scan's own plan over another directory, with the same settings, and
returns their results. It is the only way a stage can start others, and it is narrow on purpose:

- no privacy, model, restore, rate, report or sync stage is part of the second plan, so nothing of
  that tree can be sliced, mapped, sent or reported;
- the results live in memory and in a private directory of the caller, never in the records of the
  scan; its events and item failures stay apart from those of the scan;
- the deadline and the cancellation of the scan apply. Results per file are shared with the scan
  through the item memo, whose keys hold the content of the file, so unchanged files cost little.
"""

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from codekavach.core.models.ids import new_scan_id
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext, ScanRoot
from codekavach.core.pipeline.events import InMemoryEventBus
from codekavach.core.pipeline.items import ItemFailure, ItemFailureLog
from codekavach.core.pipeline.memo import NullMemo
from codekavach.core.pipeline.orchestrator import Orchestrator
from codekavach.core.pipeline.plan import RunPlan, plan_from_stages
from codekavach.core.pipeline.result import RunLog
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.base import ArtefactStore
from codekavach.core.store.memory import InMemoryArtefactStore

SECOND_CATEGORIES = frozenset({StageCategory.INGEST, StageCategory.PARSE, StageCategory.ANALYSE})


@dataclass(frozen=True, slots=True)
class SecondTree:
    """What the stages gave for the second tree."""

    artefacts: ArtefactStore
    root: Path
    analysers: tuple[str, ...]  # the stages that were to contribute candidates
    failures: tuple[ItemFailure, ...]


def analyse_second_tree(
    plan: RunPlan,
    make_orchestrator: Callable[[], Orchestrator],
    ctx: RunContext,
    *,
    project_root: Path,
    target: Path,
    state_dir: Path,
) -> SecondTree:
    """Run the deterministic stages of ``plan`` over ``target``, on behalf of the stage of ``ctx``.

    ``project_root`` stands for the project's root in the second tree, so that path rules mean
    there what they mean in the scan. ``state_dir`` is where the stages may write.
    """
    chosen = [
        stage
        for stage in plan.stages
        if plan.infos[stage.name].category in SECOND_CATEGORIES and stage.name != ctx.stage
    ]
    second = plan_from_stages(chosen, llm_enabled=False)
    store = InMemoryArtefactStore()
    store.put(keys.TARGET, {"target": str(target)})
    result = make_orchestrator().run(
        second,
        dataclasses.replace(
            ctx,
            scan_id=new_scan_id(),
            artefacts=store,
            events=InMemoryEventBus(),
            cancellation=ctx.cancellation.child(),
            project_root=project_root,
            state_dir=state_dir,
            run_log=RunLog(),
            item_failures=ItemFailureLog(),
            manifest_provider=None,
            analyse_tree=None,
            stage=None,
            consent=None,
            memo=NullMemo(),
            scan_root=ScanRoot(),
        ),
    )
    ctx.check_cancelled()
    return SecondTree(
        artefacts=store,
        root=target,
        analysers=tuple(
            name for name in second.order if keys.CANDIDATES_RAW in second.infos[name].provides
        ),
        failures=result.item_failures,
    )


__all__ = ["SecondTree", "analyse_second_tree"]
