"""Turn the recogniser tests of Presidio into cases for ``tools/detector_eval.py``.

Usage: ``uv run python tools/presidio_cases.py SOURCE OUT``.

Presidio (MIT licence) tests each of its recognisers with a table of texts, the positions of the
identifiers in them and the texts that must not match. They were written by other people for
another detector, which makes them a better question than cases written beside our own patterns.
``tools/fetch_eval_corpora.py presidio`` downloads them at a pinned commit; nothing of them is
committed here.

``SOURCE`` is the extracted archive. The test files are **parsed, never imported**: only the
literal rows of ``pytest.mark.parametrize`` tables that name a text and its expected positions are
read, and a row with anything but literals in it is left out and counted.

Two corpora are written below ``OUT``: ``as-written`` holds the texts unchanged, and ``named``
holds each with the name of its field before it (``ssn: 078 05 1123``), because our formats ask for
such a word wherever a number has no shape of its own. The difference between the two is the
price of that rule. This is development tooling and is not shipped in the package.
"""

import argparse
import ast
import json
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

# test file -> (our subtype, the field name written before the text in the "named" corpus)
RECOGNISERS: Final[dict[str, tuple[str, str]]] = {
    "au_tfn": ("au_tfn", "tfn"),
    "ca_sin": ("ca_sin", "sin"),
    "credit_card": ("credit_card", "card"),
    "email": ("email", "email"),
    "iban": ("iban", "iban"),
    "in_aadhaar": ("aadhaar_number", "aadhaar"),
    "in_gstin": ("gstin", "gstin"),
    "in_pan": ("pan_number", "pan"),
    "in_passport": ("passport_number", "passport"),
    "in_vehicle_registration": ("vehicle_registration", "vehicle"),
    "in_voter": ("voter_id", "voter id"),
    "sg_fin": ("sg_nric", "nric"),
    "uk_nhs": ("nhs_number", "nhs"),
    "uk_nino": ("uk_nino", "nino"),
    "us_ssn": ("us_ssn", "ssn"),
}
# The names the tables give the two columns that are read.
_TEXT: Final = frozenset({"text", "iban"})
_WHERE: Final = frozenset({"expected_positions", "expected_position", "expected_res"})
_MISSING: Final = object()


@dataclass(frozen=True)
class Row:
    """One text and the character ranges Presidio expects in it."""

    text: str
    positions: tuple[tuple[int, int], ...]


def _literal(node: ast.expr) -> Any:
    try:
        return ast.literal_eval(node)
    except ValueError:
        return _MISSING


def _positions(value: Any) -> tuple[tuple[int, int], ...] | None:
    """``value`` as ranges; one bare pair is accepted, as some tables write it."""
    if isinstance(value, tuple | list):
        if len(value) == 2 and all(isinstance(item, int) for item in value):
            return ((value[0], value[1]),) if value[0] < value[1] else ()
        pairs = [tuple(item) for item in value if isinstance(item, tuple | list)]
        if len(pairs) == len(value) and all(len(pair) == 2 for pair in pairs):
            return tuple((int(start), int(end)) for start, end in pairs)
    return None


def _tables(source: str) -> Iterator[tuple[list[str], list[ast.expr]]]:
    """``(argument names, rows)`` of every parametrize table in ``source``."""
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr != "parametrize" or len(node.args) < 2:
            continue
        names, table = _literal(node.args[0]), node.args[1]
        if isinstance(names, str) and isinstance(table, ast.List):
            yield [name.strip() for name in names.split(",")], table.elts


def rows_of(source: str) -> tuple[list[Row], int]:
    """The usable rows of one test file and the number that could not be read."""
    rows: list[Row] = []
    skipped = 0
    for names, table in _tables(source):
        at = next((i for i, name in enumerate(names) if name in _TEXT), None)
        where = next((i for i, name in enumerate(names) if name in _WHERE), None)
        if at is None or where is None:
            continue
        for item in table:
            cells = item.elts if isinstance(item, ast.Tuple) else []
            text = _literal(cells[at]) if len(cells) == len(names) else _MISSING
            found = _positions(_literal(cells[where])) if text is not _MISSING else None
            if not isinstance(text, str) or found is None:
                skipped += 1
                continue
            rows.append(Row(text, found))
    return rows, skipped


def case_of(row: Row, subtype: str, prefix: str = "") -> dict[str, Any]:
    """The ``cases.jsonl`` object of ``row``, with ``prefix`` written before the text."""
    text = prefix + row.text

    def offset(position: int) -> int:
        return len(text[: len(prefix) + position].encode("utf-8"))

    return {
        "path": "data/records.txt",
        "language": "unknown",
        "text": text,
        "labels": [
            {
                "kind": "PII",
                "subtype": subtype,
                "confidence": "medium",
                "start_byte": offset(start),
                "end_byte": offset(end),
            }
            for start, end in row.positions
        ],
    }


def convert(source: Path, out: Path) -> tuple[int, int]:
    """Write both corpora; return the number of rows used and skipped.

    Raises:
        FileNotFoundError: the archive does not hold a test file this tool reads.
    """
    written: dict[str, list[str]] = {"as-written": [], "named": []}
    used = skipped = 0
    for name, (subtype, field) in sorted(RECOGNISERS.items()):
        path = next(source.rglob(f"presidio-analyzer/tests/test_{name}_recognizer.py"), None)
        if path is None:
            raise FileNotFoundError(f"test_{name}_recognizer.py")
        rows, left_out = rows_of(path.read_text(encoding="utf-8"))
        used += len(rows)
        skipped += left_out
        for row in rows:
            written["as-written"].append(json.dumps(case_of(row, subtype)))
            written["named"].append(json.dumps(case_of(row, subtype, f"{field}: ")))
    for corpus, lines in written.items():
        target = out / corpus / "cases.jsonl"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return used, skipped


def main(argv: Sequence[str] | None = None) -> int:
    """Convert one extracted archive."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    parser.add_argument("source", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args(argv)
    used, skipped = convert(args.source, args.out)
    sys.stdout.write(f"{used} cases, {skipped} rows left out\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
