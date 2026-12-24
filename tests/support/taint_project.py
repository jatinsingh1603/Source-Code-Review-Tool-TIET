"""Run ``AnalyseTaintStage`` over a small project given as file texts."""

import hashlib
from pathlib import Path

from codekavach.analysis.rules.loader import load_pack
from codekavach.analysis.taint.stage import AnalyseTaintStage
from codekavach.config import Settings
from codekavach.core.models import Candidate, Language
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.memo import DiskItemMemo
from codekavach.core.store.layout import StateLayout
from codekavach.ingest.models import SourceFile
from codekavach.parsing.symbols import SymbolsArtefact
from tests.support.pipeline import make_run_context

ROOT = Path(__file__).resolve().parents[2]
PACK = load_pack(ROOT / "rules" / "mit" / "packs" / "default")
STAGE = AnalyseTaintStage.name
LANGUAGES = {
    ".py": Language.PYTHON,
    ".js": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
    ".mjs": Language.JAVASCRIPT,
    ".cjs": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT,
    ".tsx": Language.TYPESCRIPT,
    ".mts": Language.TYPESCRIPT,
    ".java": Language.JAVA,
    ".go": Language.GO,
    ".php": Language.PHP,
    ".cs": Language.CSHARP,
}


def project_context(
    root: Path,
    files: dict[str, str],
    state: Path | None = None,
    settings: Settings | None = None,
) -> RunContext:
    """A context for ``files`` written under ``root``; other suffixes are written, not analysed."""
    sources = []
    for name, code in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code, encoding="utf-8", newline="\n")
        language = LANGUAGES.get(path.suffix)
        if language is not None:
            sources.append(
                SourceFile(
                    path=name,
                    sha256=hashlib.sha256(code.encode()).hexdigest(),
                    size_bytes=len(code),
                    language=language,
                    line_count=code.count("\n"),
                    encoding="utf-8",
                )
            )
    base = make_run_context(settings=settings or Settings(), project_root=root)
    memo = DiskItemMemo(StateLayout(state)) if state is not None else None
    ctx = base.for_stage(STAGE, memo=memo) if memo is not None else base.for_stage(STAGE)
    ctx.artefacts.put(keys.FILES, sources)
    ctx.artefacts.put(keys.SYMBOLS, SymbolsArtefact(tables={}))
    return ctx


def scan(root: Path, files: dict[str, str], state: Path | None = None) -> list[Candidate]:
    """The taint candidates of ``files``; fails when an item of the stage failed."""
    ctx = project_context(root, files, state)
    AnalyseTaintStage(packs=[PACK]).run(ctx)
    assert ctx.item_failures.snapshot() == ()
    return ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate).get(STAGE, [])


def found(candidates: list[Candidate]) -> list[tuple[str, str, int]]:
    """Rule id, sink file and sink line of each candidate, sorted."""
    return sorted(
        (c.rule_id, c.primary_location.path, c.primary_location.start_line) for c in candidates
    )
