"""A scan of the sample needs no API key, and its payloads hold none of the confidential terms."""

import shutil
from pathlib import Path

from codekavach.cli.term_check import Term, search_payloads
from tests.support.cli import run_cli

VAULT = {
    "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
    "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:CK_TEST_VAULT_PASSPHRASE",
    "CK_TEST_VAULT_PASSPHRASE": "synthetic-passphrase-for-this-test",
}
KAVACHBANK = Path(__file__).resolve().parents[3] / "fixtures" / "kavachbank"


def test_payloads_contain_no_domain_term(tmp_path: Path) -> None:
    project = tmp_path / "bank"
    shutil.copytree(KAVACHBANK, project, ignore=shutil.ignore_patterns("ground-truth", ".*"))
    terms_file = KAVACHBANK / "ground-truth" / "terms.txt"
    shutil.copy(terms_file, project / ".codekavach-terms.txt")
    home = tmp_path / "home"
    scan = run_cli(
        ["scan", str(project), "--provider", "mock", "--fail-on", "none", "--json"],
        home=home,
        env=VAULT,
    )
    assert scan.exit_code == 0, scan.stderr
    assert scan.json["data"]["degraded_stages"] == []
    shown = run_cli(
        ["privacy", "inspect", str(project), "--limit", "0", "--json", "--include-payload"],
        home=home,
        env=VAULT,
    )
    assert shown.exit_code == 0, shown.stderr
    payloads = [
        (str(number), item["payload_text"])
        for number, item in enumerate(shown.json["data"]["payloads"])
    ]
    assert len(payloads) > 10
    lines = terms_file.read_text(encoding="utf-8").splitlines()
    terms = [
        Term("terms.txt", number, line)
        for number, line in enumerate(lines, start=1)
        if len(line) >= 4 and not line.startswith("#")
    ]
    assert len(terms) > 20
    assert not search_payloads(terms, payloads, ignore_case=True)
