"""Corrected code is asked the same question as the original before it is shown (#247)."""

import time

import pytest

from codekavach.analysis.taint.stage import TAINT_ENGINE
from codekavach.analysis.verify.example import MAX_RESTORED_CHARS
from codekavach.core.models.check import ExampleReason, ExampleStatus
from tests.support.evidence_scan import Analysed

SQL = "SELECT * FROM people WHERE name = "
CASES: list[tuple[str, str, str, ExampleStatus, ExampleReason | None]] = [
    ("+ shown +", "python", f'cursor.execute("{SQL}%s", (name,))', "no_longer_fires", None),
    ("+ shown +", "", f'cursor.execute("{SQL}%s", (name,))', "no_longer_fires", None),
    ("+ shown +", "python", f"""cursor.execute("{SQL}'" + name + "'")""", "still_present", None),
    ("+ shown +", "py", f"""q = f"{SQL}'{{name}}'"\ncursor.execute(q)""", "still_present", None),
    (
        "+ shown +",
        "python",
        "def people(cursor, wanted):\n"
        f"""    cursor.execute("{SQL}'" + wanted.strip() + "'")\n""",
        "still_present",
        None,
    ),
    (
        "+ shown +",
        "python",
        "if not name.isalnum():\n    raise ValueError()\n"
        f"""cursor.execute("{SQL}'" + name + "'")""",
        "not_checked",
        "own_check",
    ),
    # a test that the value is there lets every hostile text through
    (
        "+ shown +",
        "python",
        f"""if not name:\n    raise ValueError()\ncursor.execute("{SQL}'" + name + "'")""",
        "still_present",
        None,
    ),
    # and a test of another value says nothing about this one
    (
        "+ shown +",
        "python",
        "if not name or order not in ALLOWED:\n    raise ValueError()\n"
        f"""cursor.execute("{SQL}'" + name + "' ORDER BY " + order)""",
        "still_present",
        None,
    ),
    (
        "+ shown +",
        "python",
        f"""run = cursor.execute\nrun("{SQL}'" + name + "'")""",
        "not_checked",
        "own_check",
    ),
    # the original function quotes the value, so only the example can show the flow
    (
        '"ls " + quoted',
        "python",
        "subprocess.run(['sh', '-c', 'ls ' + folder])",
        "still_present",
        None,
    ),
    ("+ shown +", "java", "statement.setString(1, name);", "not_checked", "other_language"),
    ("+ shown +", "klingon", "bind(name)", "not_checked", "other_language"),
    ("+ shown +", "python", "def people(:", "not_checked", "not_parseable"),
    ("+ shown +", "python", "# bind the value", "not_checked", "not_parseable"),
    ('"ls " + quoted', "python", 'subprocess.run(["ls", folder])', "no_longer_fires", None),
    (
        '"ls " + quoted',
        "python",
        'subprocess.run(f"ls {folder}", shell=True)',
        "still_present",
        None,
    ),
    ("du", "python", 'subprocess.run(["du", folder], check=True)', "no_longer_fires", None),
    ("hashlib.md5", "python", "digest = hashlib.sha256(value).digest()", "no_longer_fires", None),
    ("hashlib.md5", "python", "digest = hashlib.md5(value).digest()", "still_present", None),
    (
        "statement.executeQuery",
        "java",
        'PreparedStatement bound = link.prepareStatement("SELECT ?");\nbound.setString(1, name);',
        "no_longer_fires",
        None,
    ),
    (
        "statement.executeQuery",
        "java",
        """statement.executeQuery("SELECT * FROM t WHERE name = '" + name + "'");""",
        "still_present",
        None,
    ),
    (
        "new SqlCommand",
        "csharp",
        """var command = new SqlCommand("SELECT * FROM notes WHERE name = '" + name + "'", _db);""",
        "still_present",
        None,
    ),
    (
        "new SqlCommand",
        "csharp",
        'var command = new SqlCommand("SELECT * FROM notes WHERE name = @name", _db);\n'
        'command.Parameters.AddWithValue("@name", name);',
        "no_longer_fires",
        None,
    ),
    ("system(", "php", "system('ls ' . $name);", "still_present", None),
    ("system(", "php", "system('ls ' . escapeshellarg($name));", "no_longer_fires", None),
    ("system(", "php", "system('ls ' . cleaned($name));", "not_checked", "own_check"),
]


@pytest.mark.parametrize(("finding", "language", "code", "status", "reason"), CASES)
def test_the_rule_of_the_finding_is_run_on_the_example(  # noqa: PLR0917
    project: Analysed,
    finding: str,
    language: str,
    code: str,
    status: ExampleStatus,
    reason: ExampleReason | None,
) -> None:
    candidate = project.candidate(finding)
    check = project.check(candidate, vulnerable=True, example=(code, language))
    assert (check.example, check.example_reason) == (status, reason)


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("execFile('ping', ['-c', '1', host]);", "no_longer_fires"),
        ("exec(`ping ${host}`);", "still_present"),
        ("app.get('/p', (req, res) => {\n  exec('ping ' + req.query.h);\n});", "still_present"),
    ],
)
def test_the_data_flow_of_a_javascript_example_is_followed(
    project: Analysed, code: str, status: ExampleStatus
) -> None:
    candidate = project.candidate("ping -c", engine=TAINT_ENGINE)
    assert project.check(candidate, vulnerable=True, example=(code, "js")).example == status


@pytest.mark.parametrize(
    "code",
    [
        "execSync('ping ' + host);",  # not imported, so the taint engine cannot name it
        "child_process.exec('ping ' + host);",
        "spawn('ping ' + host, { shell: true });",
    ],
)
def test_a_dangerous_call_without_its_import_is_not_called_a_correction(
    project: Analysed, code: str
) -> None:
    candidate = project.candidate("ping -c", engine=TAINT_ENGINE)
    check = project.check(candidate, vulnerable=True, example=(code, "js"))
    assert (check.example, check.example_reason) == ("not_checked", "own_check")


@pytest.mark.parametrize(
    "code",
    [
        "(" * 2400,
        "x = " + "[" * 1200 + "]" * 1200,
        "x = " + "-" * 2400 + "1",
        "if a:\n" + "".join(" " * n + "if a:\n" for n in range(1, 60)) + " " * 60 + "a()",
        "a = b\n" * (MAX_RESTORED_CHARS // 6 + 1),
        "\x00\u202e\ud7ff" * 200,
    ],
    ids=["open", "nested", "signs", "ladder", "huge", "control"],
)
def test_a_hostile_example_ends_soon_and_fails_no_item(project: Analysed, code: str) -> None:
    before = len(project.ctx.item_failures)
    started = time.monotonic()
    check = project.check(project.candidate("+ shown +"), vulnerable=True, example=(code, "python"))
    assert time.monotonic() - started < 15
    assert check.example != "still_present"
    assert check.example_reason != "check_failed"
    assert len(project.ctx.item_failures) == before


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ('subprocess.run(["wc", path], shell=False)', "not_checked"),
        ('subprocess.run(["wc", path], shell=True)', "still_present"),
        ('subprocess.run(["bash", "-c", path])', "still_present"),
        ('subprocess.run("wc " + path, shell=True)', "still_present"),
    ],
)
def test_a_program_started_without_a_shell_is_not_called_the_same_flaw(
    project: Analysed, code: str, status: ExampleStatus
) -> None:
    check = project.check(project.candidate("wc "), vulnerable=True, example=(code, "python"))
    assert check.example == status
    assert check.example_reason == ("own_check" if status == "not_checked" else None)


def test_without_a_baseline_the_silence_of_the_rule_means_nothing(
    project: Analysed, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "codekavach.analysis.verify.example.ExampleChecker._fires", lambda *_: False
    )
    check = project.check(
        project.candidate("hashlib.md5"), vulnerable=True, example=("hashlib.sha256(value)", "")
    )
    assert (check.example, check.example_reason) == ("not_checked", "no_baseline")


def test_the_words_never_promise_that_the_example_is_right(project: Analysed) -> None:
    good = project.check(
        project.candidate("+ shown +"), vulnerable=True, example=(CASES[0][2], "python")
    )
    assert good.example_text == "the same rule no longer fires on this example"
    assert "verified" not in good.example_text
