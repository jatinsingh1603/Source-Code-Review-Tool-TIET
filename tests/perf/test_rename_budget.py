"""Performance budget of renaming (E09-04).

Building the plan and applying it to a 2 000-line slice takes under 40 ms once the file is parsed
and classified, because the pseudonymiser renames every slice. Parsing and classification have
budgets of their own. The budget scales with the performance factor.
"""

from pathlib import Path

import pytest

from codekavach.core.models import Language, RawCode
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.parsing import REGISTRY, parse
from codekavach.parsing.imports import DefaultImportResolver, attach_imports
from codekavach.parsing.symbols import build_symbol_table
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from codekavach.privacy.pseudonymise.classify import classify_all
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.renamers.registry import default_registry
from tests.support.perf import assert_within_budget, measure

BUDGET_SECONDS = 0.040
TARGET_LINES = 2000


def _python_source(target_lines: int) -> str:
    lines = ["from flask import request", "from billing.engine import accrue_interest", "", ""]
    number = 0
    while len(lines) < target_lines:
        lines.extend(
            [
                f"def handler_{number}(account_id, rate):",
                '    """Festival handler."""',
                "    value = request.args.get('rate', type=float)  # note",
                "    label = f'account {account_id} at {rate}'",
                f"    return accrue_interest(account_id, rate=value, label=label, days={number})",
                "",
                "",
            ]
        )
        number += 1
    return "\n".join(lines) + "\n"


def _javascript_source(target_lines: int) -> str:
    lines = ["import { accrueInterest } from './engine';", ""]
    number = 0
    while len(lines) < target_lines:
        lines.extend(
            [
                f"function handler{number}({{ accountId, rate }}, options) {{",
                "  const value = options.rate; // note",
                "  const label = `account ${accountId} at ${rate}`;",
                "  return accrueInterest({ accountId, value, label, tier: 'premium' });",
                "}",
                "",
            ]
        )
        number += 1
    return "\n".join(lines) + "\n"


# One repeated block per language: ``{n}`` numbers the definitions so that every name is new;
# the blocks are plain text, not format strings.
_BLOCKS: dict[Language, tuple[str, str, str, str]] = {
    Language.JAVA: (
        "slice/Ledger.java",
        "package billing;\n\npublic class Ledger {\n",
        "    long handler{n}(long accountId, double rate) {\n"
        '        String label = "account " + accountId; // note\n'
        "        return accountId + (long) (rate * {n}) + label.length();\n    }\n\n",
        "}\n",
    ),
    Language.GO: (
        "slice.go",
        "package billing\n\n",
        "func handler{n}(accountID int64, rate float64) int64 {\n"
        '\tlabel := "account" // note\n'
        "\treturn accountID + int64(rate*{n}) + int64(len(label))\n}\n\n",
        "",
    ),
    Language.KOTLIN: (
        "slice.kt",
        "package billing\n\n",
        "fun handler{n}(accountId: Long, rate: Double): Long {\n"
        '    val label = "account $accountId" // note\n'
        "    return accountId + (rate * {n}).toLong() + label.length\n}\n\n",
        "",
    ),
    Language.PHP: (
        "slice.php",
        "<?php\n",
        "function handler{n}(int $accountId, float $rate): int\n{\n"
        '    $label = "account $accountId"; // note\n'
        "    return $accountId + (int) ($rate * {n}) + strlen($label);\n}\n\n",
        "",
    ),
    Language.CSHARP: (
        "Slice.cs",
        "public static class Ledger\n{\n",
        "    public static long Handler{n}(long accountId, double rate)\n    {\n"
        '        var label = $"account {accountId}"; // note\n'
        "        return accountId + (long)(rate * {n}) + label.Length;\n    }\n\n",
        "}\n",
    ),
    Language.RUBY: (
        "slice.rb",
        "",
        "def handler{n}(account_id, rate)\n"
        '  label = "account #{account_id}" # note\n'
        "  account_id + (rate * {n}).to_i + label.length\nend\n\n",
        "",
    ),
    Language.C: (
        "slice.c",
        "#include <string.h>\n\n",
        "long handler{n}(long account_id, double rate)\n{\n"
        '    const char *label = "account"; /* note */\n'
        "    return account_id + (long)(rate * {n}) + (long)strlen(label);\n}\n\n",
        "",
    ),
    Language.CPP: (
        "slice.cpp",
        "#include <string>\n\nnamespace billing {\n",
        "long handler{n}(long account_id, double rate) {\n"
        '  std::string label = "account";  // note\n'
        "  return account_id + static_cast<long>(rate * {n})\n"
        "         + static_cast<long>(label.size());\n}\n\n",
        "}  // namespace billing\n",
    ),
}


def _block_source(language: Language, target_lines: int) -> str:
    _, head, block, tail = _BLOCKS[language]
    parts = [head]
    lines = head.count("\n") + tail.count("\n")
    number = 0
    while lines < target_lines:
        piece = block.replace("{n}", str(number))
        parts.append(piece)
        lines += piece.count("\n")
        number += 1
    parts.append(tail)
    return "".join(parts)


_CASES = [
    (Language.PYTHON, _python_source, "slice.py"),
    (Language.JAVASCRIPT, _javascript_source, "slice.js"),
    *(
        (language, lambda lines, language=language: _block_source(language, lines), entry[0])
        for language, entry in _BLOCKS.items()
    ),
]


@pytest.mark.perf
@pytest.mark.parametrize(
    ("language", "build", "path"), _CASES, ids=[case[0].value for case in _CASES]
)
def test_a_two_thousand_line_slice_is_renamed_within_budget(
    language: Language, build: object, path: str
) -> None:
    text = build(TARGET_LINES)  # type: ignore[operator]
    assert len(text.splitlines()) >= TARGET_LINES
    parsed = parse(path, language, text)
    table = attach_imports(
        build_symbol_table(parsed, REGISTRY.get(language)),
        parsed,
        DefaultImportResolver(language),
        project_root=Path(),
    )
    allowlist = PublicAllowlist.bundled(language)
    classification = classify_all(parsed, table, allowlist=allowlist)
    renamer = default_registry().get(language)
    source = RawCode(text)

    def rename() -> str:
        generator = PseudonymGenerator(ScanSalt(bytes(range(32))))
        plan = renamer.plan(parsed, classification, generator, allowlist=allowlist)
        return renamer.rename(source, plan)

    renamed = rename()  # warm the caches, and check the result is a real rename
    assert renamed != text
    assert_within_budget(measure(rename, repeat=5), BUDGET_SECONDS, label=f"rename {path}")
