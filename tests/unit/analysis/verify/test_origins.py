"""A check of one value does not excuse another one in the same query or command (issue 247)."""

import time
from pathlib import Path

import pytest

from codekavach.core.models import Location
from codekavach.core.models.check import RationaleProblem
from tests.support.evidence_scan import Analysed, analysed

PROJECT = {
    "app.py": """\
import os, re, shlex
from flask import request, abort

ALLOWED = {"a", "b"}

def f1(cursor):
    n1 = request.args["n"]
    s1 = request.args["sort"]
    if s1 not in ALLOWED:
        abort(400)
    query = "SELECT 1 WHERE a='" + n1 + "' ORDER BY " + s1
    cursor.execute(query)

def run2(cursor, n2, s2):
    if s2 not in ALLOWED:
        raise ValueError()
    cursor.execute("SELECT 2 WHERE a='" + n2 + "' ORDER BY " + s2)

def f2(cursor):
    run2(cursor, request.args["n"], request.args["sort"])

def f3(cursor):
    held = request.args
    n3 = held["n"]
    s3 = held["s"]
    if s3 not in ALLOWED:
        abort(400)
    cursor.execute("SELECT 3 WHERE a='" + n3 + "'")

def f4(cursor):
    body4 = request.get_json()
    if body4["sort"] not in ALLOWED:
        abort(400)
    cursor.execute("SELECT 4 WHERE a='" + body4["n"] + "' ORDER BY " + body4["sort"])

def f5(cursor):
    body5 = request.get_json()
    if not is_name(body5["n"]):
        abort(400)
    cursor.execute("SELECT 5 WHERE a='" + body5["n"] + "'")

def is_name(value):
    return re.fullmatch("[a-z]+", value) is not None

def f6(cursor):
    n6 = request.args.get("n")
    s6 = request.args.get("s")
    if not is_name(n6):
        abort(400)
    cursor.execute("SELECT 6 WHERE a='" + n6 + "' ORDER BY " + s6)

def logged(value):
    print(shlex.quote(value))
    return value

def f7():
    n7 = logged(request.args.get("n"))
    os.system("ls 7 " + n7)

def quoted(value):
    return shlex.quote(value)

def f8():
    n8 = quoted(request.args.get("n"))
    os.system("ls 8 " + n8)

def same(one, other):
    if one != other:
        raise ValueError()

def f9():
    n9 = request.args.get("n")
    same(n9, request.args.get("again"))
    os.system("ls 9 " + n9)

def f10(cursor):
    n10 = request.args["n"]
    if not re.fullmatch(request.args["pattern"], n10):
        abort(400)
    cursor.execute("SELECT 10 WHERE a='" + n10 + "'")

def f11(cursor):
    n11 = request.args["n"]
    if n11 not in ALLOWED:
        abort(400)
    n11 = request.args["other"]
    cursor.execute("SELECT 11 WHERE a='" + n11 + "'")

def find12(cursor, table, name):
    if table not in ALLOWED:
        raise ValueError()
    cursor.execute(f"SELECT 12 FROM {table} WHERE n='{name}'")

def find13(cursor, table, size: int):
    if table not in ALLOWED:
        raise ValueError()
    cursor.execute(f"SELECT 13 FROM {table} LIMIT {size}")

def find14(cursor, table, name):
    if table not in ALLOWED:
        raise ValueError()
    cursor.execute(f"SELECT 14 FROM {table} WHERE n=%s", (name,))
""",
    "web.js": """\
const { exec } = require('child_process');
app.get('/a', (req, res) => {
  if (!GOOD.includes(req.query.b)) { return res.status(400).end(); }
  exec('ping 1 ' + req.query.a + req.query.b);
});
app.get('/b', (req, res) => {
  const { host } = req.body;
  if (!NAME.test(host)) { return res.status(400).end(); }
  exec('ping 2 ' + host);
});
app.get('/c', (req, res) => {
  const key = req.body.key;
  if (!good.has(req.body[key])) { return res.status(400).end(); }
  exec('ping 3 ' + req.body[req.query.other]);
});
""",
    "Page.java": """\
import javax.servlet.http.*;
import java.sql.*;
class Page extends HttpServlet {
  Connection link;
  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {
    if (!req.getParameter("n").matches("[a-z]+")) { throw new Exception("x"); }
    String n1 = req.getParameter("n");
    link.createStatement().executeQuery("SELECT 1 WHERE a='" + n1 + "'");
  }
  public void doPost(HttpServletRequest req, HttpServletResponse res) throws Exception {
    if (!req.getParameter("s").matches("[a-z]+")) { throw new Exception("x"); }
    String n2 = req.getParameter("n");
    link.createStatement().executeQuery("SELECT 2 WHERE a='" + n2 + "'");
  }
}
""",
}

OFF_PATH: RationaleProblem = "sanitiser_off_path"
UNPROVEN: RationaleProblem = "sanitiser_unproven"
PARTIAL: RationaleProblem = "sanitiser_partial"

CASES: list[tuple[str, str, str, str, list[RationaleProblem | None]]] = [
    # the file, the dangerous line, the name the model gives, the line it cites, and what is wrong
    # with it for the finding of each value that gets there
    ("app.py", "cursor.execute(query)", "ALLOWED", "s1 not in", [OFF_PATH]),
    ("app.py", "SELECT 2", "ALLOWED", "s2 not in", [OFF_PATH]),
    ("app.py", "SELECT 3", "ALLOWED", "s3 not in", [UNPROVEN]),
    ("app.py", "SELECT 4", "ALLOWED", 'body4["sort"] not in', [PARTIAL]),
    ("app.py", "SELECT 5", "is_name", 'is_name(body5["n"])', [None]),
    ("app.py", "SELECT 6", "is_name", "is_name(n6)", [None, OFF_PATH]),
    ("app.py", "ls 7", "logged", "n7 = logged", [UNPROVEN]),
    ("app.py", "ls 7", "shlex.quote", "print(shlex.quote", [OFF_PATH]),
    ("app.py", "ls 8", "quoted", "n8 = quoted", [None]),
    ("app.py", "ls 9", "same", "same(n9", [OFF_PATH]),
    ("app.py", "SELECT 10", "fullmatch", 'request.args["pattern"]', [UNPROVEN]),
    ("app.py", "SELECT 11", "ALLOWED", "n11 not in", [UNPROVEN]),
    # no path is known here, so every value the function is given counts, unless it is a number or
    # goes to the driver as a bound value
    ("app.py", "SELECT 12", "ALLOWED", "table not in", [PARTIAL]),
    ("app.py", "SELECT 13", "ALLOWED", "table not in", [None]),
    ("app.py", "SELECT 14", "ALLOWED", "table not in", [None]),
    ("web.js", "ping 1", "includes", "GOOD.includes", [PARTIAL]),
    ("web.js", "ping 2", "test", "NAME.test", [None]),
    ("web.js", "ping 3", "has", "good.has", [UNPROVEN]),
    ("Page.java", "SELECT 1", "matches", '"n").matches', [None]),
    ("Page.java", "SELECT 2", "matches", '"s").matches', [UNPROVEN]),
]


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Analysed:
    return analysed(tmp_path_factory.mktemp("origins") / "project", PROJECT)


@pytest.mark.parametrize(("path", "sink", "name", "cited", "problems"), CASES)
def test_every_value_of_the_finding_has_to_be_checked(  # noqa: PLR0917
    project: Analysed,
    path: str,
    sink: str,
    name: str,
    cited: str,
    problems: list[RationaleProblem | None],
) -> None:
    lines = PROJECT[path].splitlines()
    line = next(number for number, text in enumerate(lines, 1) if sink in text)
    before = [number for number, text in enumerate(lines[:line], 1) if cited in text]
    place = Location(path=path, start_line=before[-1], end_line=before[-1])
    candidates = sorted(
        (
            item
            for item in project.candidates
            if (item.primary_location.path, item.primary_location.start_line) == (path, line)
        ),
        key=lambda item: (
            0 if item.taint_path is None else item.taint_path.source.location.start_line
        ),
    )
    checks = [project.check(item, sanitiser=(name, place)) for item in candidates]
    assert [check.problem for check in checks] == problems
    assert [check.dismissal_set_aside for check in checks] == [p is not None for p in problems]


def test_a_long_function_with_many_values_is_checked_in_bounded_time(tmp_path: Path) -> None:
    names = range(30)
    source = "\n".join(
        [
            "from flask import request, abort",
            "def long(cursor):",
            *(f"    v{i} = request.args['a{i}']" for i in names),
            *(f"    if v{i} not in ALLOWED:\n        abort(400)" for i in names if i),
            "    q = 'SELECT '",
            *(f"    if v{i % 30}:\n        q = q + v{i % 30}" for i in range(300)),
            "    cursor.execute(q)\n",
        ]
    )
    project = analysed(tmp_path / "long", {"app.py": source})
    candidate = project.candidate("cursor.execute(q)")
    started = time.monotonic()
    check = project.check(candidate, sanitiser=("ALLOWED", project.line("app.py", "if v1 not")))
    assert check.dismissal_set_aside  # the finding is about v0, which nothing looks at
    assert time.monotonic() - started < 20
