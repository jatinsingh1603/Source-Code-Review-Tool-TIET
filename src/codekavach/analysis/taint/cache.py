"""Memoised lowering and summaries: unchanged code is not analysed again (E17-01, E17-03).

Owning epic: E17. The key covers everything the result depends on, per the rules in
``codekavach.core.pipeline.memo``: the content hash, the path (it is inside every ``Location``),
the language, the grammar version, the lowering version, the three settings that change the shape
of the result (``max_access_path``, ``max_function_nodes``, ``max_blocks``) and the timeout,
because a function skipped by the timeout depends on how slow the machine was. ``explain`` does
not change the intermediate representation and is not in the key.

Summaries are memoised per strongly connected component of the call graph. The key covers the
lowering key of each member's file, the catalogues, the settings the propagation reads and the
key of every component it calls, so a change anywhere below a function changes the key of
each of its callers.
"""

import hashlib
from collections.abc import Iterable
from typing import ClassVar, Final

from codekavach.analysis.rules.pack import Catalogue
from codekavach.analysis.taint.ir import IRModule
from codekavach.analysis.taint.lowering import Lowering
from codekavach.analysis.taint.summary import SUMMARY_VERSION, FunctionSummary
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.pipeline.memo import ItemMemo, memo_key
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.symbols import SymbolTable

NAMESPACE: Final = "taint.ir.v1"
SUMMARY_NAMESPACE: Final = "taint.summary.v1"


class SummaryBundle(KavachModel):
    """The summaries of one component of the call graph, in the order of its members."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    summaries: tuple[FunctionSummary, ...]


def catalogue_digest(catalogues: Iterable[Catalogue]) -> str:
    """A digest of the catalogues, independent of the order the packs were loaded in."""
    digest = hashlib.sha256()
    for text in sorted(item.model_dump_json() for item in catalogues):
        digest.update(text.encode())
    return digest.hexdigest()


def summary_key(
    members: Iterable[str],
    callees: Iterable[str],
    catalogues: str,
    settings: TaintSettings,
    *,
    block_unknown: bool,
) -> str:
    """The memo key of one component: ``members`` and ``callees`` identify code by content.

    ``callees`` says for each call, in order, which function it runs and that function's own key.
    """
    return memo_key(
        SUMMARY_VERSION,
        catalogues,
        str(settings.recursion_iterations),
        str(settings.max_path_steps),
        str(settings.loop_iterations),
        str(settings.max_access_path),
        repr(settings.timeout_seconds),
        str(block_unknown),
        *members,
        "calls",
        *callees,
    )


def cache_key(sha256: str, parsed: ParsedFile, lowering: Lowering, settings: TaintSettings) -> str:
    """The memo key of one file's lowering."""
    return memo_key(
        sha256,
        parsed.path,
        parsed.language.value,
        lowering.grammar_version,
        lowering.version,
        str(settings.max_access_path),
        str(settings.max_function_nodes),
        str(settings.max_blocks),
        repr(settings.timeout_seconds),
    )


def lower_cached(  # noqa: PLR0917 - a flat call reads better than a bundle type
    memo: ItemMemo,
    sha256: str,
    parsed: ParsedFile,
    symbols: SymbolTable,
    lowering: Lowering,
    settings: TaintSettings,
) -> IRModule:
    """The lowering of ``parsed``, from the per-item memo when the same input was lowered before."""
    return memo.get_or_compute(
        NAMESPACE,
        cache_key(sha256, parsed, lowering, settings),
        lambda: lowering.lower(parsed, symbols),
        IRModule,
    )
