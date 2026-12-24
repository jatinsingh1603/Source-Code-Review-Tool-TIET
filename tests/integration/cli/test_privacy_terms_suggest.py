"""``codekavach privacy terms suggest`` over a real scan (E08-04)."""

import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.support.cli import CliResult

Cli = Callable[..., CliResult]

BILLING = "".join(
    f"def accrual_rate_{i}(mandate, value):\n"
    "    accrual = value * mandate\n"
    "    return accrual + value\n\n"
    for i in range(6)
)
HANDLER = (
    "def handler(request):\n"
    "    print(request.args, request.headers)\n"
    "    return isinstance(request, dict) and len(request)\n"
) * 4


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "billing.py").write_bytes(BILLING.encode())
    (root / "handler.py").write_bytes(HANDLER.encode())
    return root


@pytest.fixture
def scanned(cli: Cli, repo: Path) -> Path:
    assert cli(["scan", str(repo), "--profile", "offline"]).exit_code == 0
    return repo


def suggestion_file(repo: Path) -> Path:
    (found,) = (repo / ".codekavach" / "suggestions").glob("domain-terms-*.txt")
    return found


def terms_in(path: Path) -> list[str]:
    return [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]


def test_domain_words_are_written_to_the_state_directory_and_nothing_takes_effect(
    cli: Cli, scanned: Path
) -> None:
    result = cli(["privacy", "terms", "suggest", str(scanned)])
    assert result.exit_code == 0, result.stderr
    assert "none was added" in result.stdout
    assert "accrual" in result.stdout and "mandate" in result.stdout
    written = suggestion_file(scanned)
    assert {"accrual", "mandate"} <= set(terms_in(written))
    assert "do not commit" in written.read_text(encoding="utf-8")
    assert not (scanned / "codekavach.toml").exists()


def test_common_words_keywords_builtins_and_public_names_are_not_suggested(
    cli: Cli, scanned: Path
) -> None:
    cli(["privacy", "terms", "suggest", str(scanned)])
    suggested = set(terms_in(suggestion_file(scanned)))
    assert not suggested & {"request", "print", "isinstance", "return", "args", "headers", "dict"}


def test_json_output_carries_counts_and_a_path_but_no_word(cli: Cli, scanned: Path) -> None:
    result = cli(["privacy", "terms", "suggest", str(scanned), "--json"])
    assert result.exit_code == 0
    data = result.json["data"]
    assert data["applied"] is False and data["suggested"] >= 2 and data["files_examined"] == 2
    assert Path(data["file"]) == suggestion_file(scanned)
    assert "accrual" not in result.stdout and "mandate" not in result.stdout


def test_a_term_that_is_already_configured_is_not_suggested_again(cli: Cli, scanned: Path) -> None:
    (scanned / "codekavach.toml").write_text('[privacy]\ndomain_terms = ["Accrual"]\n')
    result = cli(["privacy", "terms", "suggest", str(scanned)])
    assert result.exit_code == 0, result.stderr
    suggested = set(terms_in(suggestion_file(scanned)))
    assert "accrual" not in suggested and "mandate" in suggested


def test_the_command_changes_no_setting_and_no_project_file(cli: Cli, scanned: Path) -> None:
    before = sorted(
        p.relative_to(scanned).as_posix()
        for p in scanned.rglob("*")
        if ".codekavach" not in p.parts
    )
    cli(["privacy", "terms", "suggest", str(scanned)])
    after = sorted(
        p.relative_to(scanned).as_posix()
        for p in scanned.rglob("*")
        if ".codekavach" not in p.parts
    )
    assert before == after


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_the_suggestion_file_is_private(cli: Cli, scanned: Path) -> None:
    cli(["privacy", "terms", "suggest", str(scanned)])
    mode = suggestion_file(scanned).stat().st_mode & 0o777
    assert mode & 0o077 == 0


def test_without_a_scan_the_command_asks_for_one(cli: Cli, repo: Path) -> None:
    result = cli(["privacy", "terms", "suggest", str(repo)])
    assert result.exit_code != 0
    assert "scan_not_found" in result.stderr or "no stored scan" in result.stderr


def test_a_limit_below_one_is_a_usage_error(cli: Cli, scanned: Path) -> None:
    assert cli(["privacy", "terms", "suggest", str(scanned), "--limit", "0"]).exit_code != 0


# --- accepting ------------------------------------------------------------------------------


@pytest.fixture
def listed(scanned: Path) -> Path:
    """The project's terms file, with a term and a comment of its own."""
    terms = scanned / "domain-terms.txt"
    terms.write_text("# ours\nfestival bonus\nMandate", encoding="utf-8")
    config = '[privacy]\ndomain_terms_file = "domain-terms.txt"\n'
    (scanned / "codekavach.toml").write_text(config, encoding="utf-8")
    return terms


def test_a_reviewed_file_is_added_to_the_terms_file_once(
    cli: Cli, scanned: Path, listed: Path, tmp_path: Path
) -> None:
    reviewed = tmp_path / "reviewed.txt"
    reviewed.write_text("# score 9\naccrual\nmandate\nfestival-bonus\n", encoding="utf-8")
    argv = ["privacy", "terms", "suggest", str(scanned), "--accept", str(reviewed), "--json"]
    first = cli(argv)
    assert first.exit_code == 0, first.stderr
    assert (first.json["data"]["added"], first.json["data"]["listed"]) == (1, 3)
    assert "accrual" not in first.stdout
    text = "# ours\nfestival bonus\nMandate\naccrual\n"
    assert listed.read_text(encoding="utf-8") == text
    assert cli(argv).json["data"]["added"] == 0
    assert listed.read_text(encoding="utf-8") == text


def test_the_best_suggestions_can_be_written_without_a_review(
    cli: Cli, scanned: Path, listed: Path
) -> None:
    result = cli(["privacy", "terms", "suggest", str(scanned), "--write-top", "1"])
    assert result.exit_code == 0, result.stderr
    assert terms_in(listed) == ["festival bonus", "Mandate", "accrual"]
    shown = cli(["config", "show", str(scanned), "--reveal-domain-terms"])
    assert "accrual" in shown.stdout


@pytest.mark.parametrize("option", ["--accept", "--write-top"])
def test_without_a_terms_file_the_command_says_how_to_make_one(
    cli: Cli, scanned: Path, option: str
) -> None:
    value = str(scanned / "billing.py") if option == "--accept" else "3"
    result = cli(["privacy", "terms", "suggest", str(scanned), option, value])
    assert result.exit_code != 0
    assert "privacy.domain_terms_file" in result.stderr


def test_the_two_ways_to_accept_exclude_each_other(cli: Cli, scanned: Path, listed: Path) -> None:
    argv = ["privacy", "terms", "suggest", str(scanned), "--write-top", "3"]
    assert cli([*argv, "--accept", str(listed)]).exit_code != 0


def test_a_reviewed_file_with_a_bad_line_changes_nothing(
    cli: Cli, scanned: Path, listed: Path, tmp_path: Path
) -> None:
    before = listed.read_bytes()
    bad = tmp_path / "bad.txt"
    bad.write_text("accrual\nx\n", encoding="utf-8")
    result = cli(["privacy", "terms", "suggest", str(scanned), "--accept", str(bad)])
    assert result.exit_code != 0
    assert listed.read_bytes() == before


def test_the_help_says_what_a_scan_does_by_itself_and_how_to_accept(cli: Cli) -> None:
    text = " ".join(cli(["privacy", "terms", "suggest", "--help"]).stdout.split())
    assert "privacy.domain_miner.apply" in text and "privacy.domain_terms_file" in text
