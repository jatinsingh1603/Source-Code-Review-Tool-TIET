"""Performance budgets of the E15-03 adapters.

A 20,000-error cppcheck XML report converts in under 3 seconds with the incremental parser, and
building the invocations of the C, C++ and PHP engines stays under 200 ms.
"""

import json
from pathlib import Path

import pytest

from codekavach.analysis.engines.adapters.clang_sa import ClangSaAdapter
from codekavach.analysis.engines.adapters.clang_tidy import ClangTidyAdapter
from codekavach.analysis.engines.adapters.cppcheck import CppcheckAdapter, report_to_sarif
from codekavach.analysis.engines.adapters.flawfinder import FlawfinderAdapter
from codekavach.analysis.engines.adapters.progpilot import ProgpilotAdapter
from codekavach.analysis.engines.adapters.psalm import PsalmAdapter
from codekavach.config import Settings
from tests.support.engines import tree_files
from tests.support.perf import budget, measure

pytestmark = pytest.mark.perf

ERRORS = 20_000


def test_a_20000_error_cppcheck_report_converts_in_under_three_seconds() -> None:
    body = "".join(
        f'<error id="e{n % 50}" severity="warning" msg="m{n}" cwe="{120 + n % 5}">'
        f'<location file="src/f{n % 40}.c" line="{1 + n % 300}" column="3"/></error>'
        for n in range(ERRORS)
    )
    raw = f'<?xml version="1.0"?><results version="2"><errors>{body}</errors></results>'.encode()

    def convert() -> None:
        assert len(json.loads(report_to_sarif(raw))["runs"][0]["results"]) == ERRORS

    assert measure(convert, repeat=1) < budget(3.0)


def test_building_the_c_and_php_invocations_takes_under_200_ms(tmp_path: Path) -> None:
    root = tmp_path / "scan"
    (root / "src").mkdir(parents=True)
    (root / "vendor").mkdir()
    for n in range(50):
        (root / "src" / f"f{n}.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
        (root / "src" / f"p{n}.php").write_text("<?php\n", encoding="utf-8")
    (root / "psalm.xml").write_text("<psalm/>", encoding="utf-8")
    (root / "vendor" / "autoload.php").write_text("<?php\n", encoding="utf-8")
    (root / "compile_commands.json").write_text(
        json.dumps(
            [
                {
                    "directory": "/w",
                    "arguments": ["cc", "-Iinclude", "-c", f"src/f{n}.c"],
                    "file": f"src/f{n}.c",
                }
                for n in range(50)
            ]
        ),
        encoding="utf-8",
    )
    files = tree_files(root)
    settings = Settings.model_validate(
        {"engines": {"allow_build": True, "options": {"progpilot": {"enabled": True}}}}
    )
    adapters = (
        CppcheckAdapter(),
        FlawfinderAdapter(),
        ClangTidyAdapter(),
        ClangSaAdapter(),
        PsalmAdapter(),
        ProgpilotAdapter(),
    )

    def build() -> None:
        for adapter in adapters:
            assert adapter.build_invocation(root, files, settings) is not None, adapter.spec.id

    assert measure(build) < budget(0.2)
