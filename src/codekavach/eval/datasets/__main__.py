"""``python -m codekavach.eval.datasets``: list, materialise, verify and count the corpora.

Owning epic: E36.

``list`` prints every registry entry with its SPDX licence and distribution mode. ``ensure <id>``
materialises a corpus as ``codekavach.eval.datasets.cache.ensure`` does and prints where it is;
``verify <id>`` re-checks its checksum; ``truth <id>`` loads its ground truth and prints counts only
(items, vulnerable, safe, pairs, CWEs), never a path, a line or code. Settings come from the
ordinary configuration chain of the working directory, so ``[eval]`` in ``codekavach.toml`` (or a
``CODEKAVACH_EVAL__*`` variable) decides whether anything may be downloaded. Exit status 0 is
success, 1 a refused or failed corpus, 2 a usage error. No Typer command is added: the ``eval``
grammar of ``codekavach.cli`` belongs to E05-27.
"""

import argparse
import sys
from collections.abc import Sequence
from typing import TextIO

from codekavach.config.loader import load_settings
from codekavach.config.models.root import Settings
from codekavach.eval.datasets.cache import CorpusError, ensure, load_truth, verify
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.datasets.registry import DATASETS, DatasetSpec, UnknownDatasetError, resolve
from codekavach.eval.datasets.truth import parser_for


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m codekavach.eval.datasets",
        description="List, materialise, verify and count the evaluation corpora.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="every registered corpus with its licence and mode")
    for name, text in (
        ("ensure", "materialise a corpus in the cache"),
        ("verify", "re-check a materialised corpus against its checksum"),
        ("truth", "load a corpus's ground truth and print counts"),
    ):
        commands.add_parser(name, help=text).add_argument("dataset", metavar="ID")
    return parser


def _list(out: TextIO) -> int:
    width = max(len(name) for name in DATASETS)
    for spec in DATASETS.values():
        out.write(f"{spec.id:<{width}}  {spec.spdx_licence:<14} {spec.distribution}\n")
    return 0


def _spec(name: str) -> DatasetSpec:
    found = resolve(name)
    if not isinstance(found, DatasetSpec):
        raise UnknownDatasetError(f"{name!r} is a directory, not a registered dataset")
    return found


def run(argv: Sequence[str], *, settings: Settings, out: TextIO, err: TextIO) -> int:
    """Run one sub-command; separated from ``main`` so tests pass their own settings."""
    args = _parser().parse_args(list(argv))
    if args.command == "list":
        return _list(out)
    try:
        spec = _spec(args.dataset)
        root = ensure(spec, settings=settings)
        if args.command == "ensure":
            hit = "cache hit, nothing downloaded or unpacked" if root.cache_hit else "materialised"
            out.write(f"{spec.id}: {root.path} ({hit})\n{spec.id}: records in {root.meta}\n")
            return 0
        if args.command == "verify":
            ok = verify(root)
            out.write(f"{spec.id}: {'checksum matches' if ok else 'checksum does not match'}\n")
            return 0 if ok else 1
        truth = load_truth(root, parse=parser_for(spec))
    except (CorpusError, DatasetError, UnknownDatasetError) as error:
        err.write(f"error: {error}\n")
        return 1
    labels = [item.label for item in truth.items]
    out.write(
        f"{spec.id}: {len(labels)} items, {labels.count('vulnerable')} vulnerable, "
        f"{labels.count('safe')} safe, {len(truth.pairs())} pairs, "
        f"{len(truth.counts_by_cwe())} CWEs\n"
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point of ``python -m codekavach.eval.datasets``."""
    settings = load_settings().settings
    return run(
        sys.argv[1:] if argv is None else argv, settings=settings, out=sys.stdout, err=sys.stderr
    )


if __name__ == "__main__":
    raise SystemExit(main())
