"""Regenerate docs/research/notes/pseudonymisation-techniques.md (E26-02).

Usage: ``uv run python tools/research/technique_report.py [--check]``. With ``--check`` it exits 1
when the committed report differs from what ``codekavach.eval.techniques`` renders.
"""

import sys
from pathlib import Path

from codekavach.eval.techniques import REPORT_PATH, render_report

ROOT = Path(__file__).resolve().parents[2]


def main(argv: list[str]) -> int:
    """Write the report, or check it with ``--check``."""
    target = ROOT / REPORT_PATH
    text = render_report()
    if "--check" in argv:
        current = target.read_text(encoding="utf-8") if target.is_file() else ""
        return 0 if current == text else 1
    target.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
