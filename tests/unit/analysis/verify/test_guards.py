"""Passing a test protects a call only when it says what the value is (issue 247)."""

import re

import pytest

from codekavach.core.models.check import RationaleProblem
from tests.support.evidence_scan import Analysed, analysed

PROJECT = {
    "present.py": """\
import shlex, subprocess, html, re
from flask import request, abort

ALLOWED = {"a", "b"}

def f1(cursor):
    n1 = request.args["n"]
    if not n1:
        abort(400)
    cursor.execute("SELECT 1 WHERE a='" + n1 + "'")

def f2(cursor):
    n2 = request.args.get("n")
    if n2 is None:
        return None
    cursor.execute("SELECT 2 WHERE a='" + n2 + "'")

def f3(cursor):
    n3 = request.args.get("n")
    if len(n3) > 100:
        return None
    cursor.execute("SELECT 3 WHERE a='" + n3 + "'")

def f4(cursor):
    n4 = request.args.get("n")
    if not isinstance(n4, str):
        raise TypeError()
    cursor.execute("SELECT 4 WHERE a='" + n4 + "'")

def require(v):
    if v is None:
        raise ValueError()
    return v

def f5(cursor):
    n5 = require(request.args.get("n"))
    cursor.execute("SELECT 5 WHERE a='" + n5 + "'")

def f6(cursor):
    n6 = request.args.get("n")
    if n6 in ALLOWED:
        cursor.execute("SELECT 6 WHERE a='" + n6 + "'")

def f7(cursor):
    n7 = request.args.get("n")
    if request.method != "POST":
        return None
    cursor.execute("SELECT 7 WHERE a='" + n7 + "'")

def f8(cursor):
    n8 = request.args.get("n")
    cursor.execute("SELECT 8 WHERE a='" + n8 + "'")
    if n8 not in ALLOWED:
        raise ValueError()

def f9(cursor):
    n9 = request.args.get("n")
    ok = re.fullmatch("[a-z]+", n9)
    if not ok:
        abort(400)
    cursor.execute("SELECT 9 WHERE a='" + n9 + "'")

def f10(cursor):
    n10 = request.args.get("n")
    if n10 and request.args.get("debug"):
        cursor.execute("SELECT 10 WHERE a='" + n10 + "'")

def f11(cursor):
    n11 = request.args.get("n")
    if n11 == "":
        return None
    cursor.execute("SELECT 11 WHERE a='" + n11 + "'")

def f12(cursor):
    n12 = request.args.get("n")
    if n12 != "admin":
        return None
    cursor.execute("SELECT 12 WHERE a='" + n12 + "'")

def f13(cursor):
    n13 = request.args.get("n")
    if n13 in ALLOWED:
        return None
    cursor.execute("SELECT 13 WHERE a='" + n13 + "'")
""",
    "present.js": """\
const { exec } = require('child_process');
const express = require('express');
const app = express();
app.get('/a', (req, res) => {
  const h1 = req.query.host;
  if (!h1) { return res.status(400).end(); }
  exec('ping 1 ' + h1);
});
app.get('/b', (req, res) => {
  const h2 = req.query.host;
  if (typeof h2 !== 'string') { return res.status(400).end(); }
  exec('ping 2 ' + h2);
});
app.get('/c', (req, res) => {
  const h3 = req.query.host;
  if (h3 === undefined || h3.length === 0) { return res.status(400).end(); }
  exec('ping 3 ' + h3);
});
""",
    "checked.py": """\
import shlex, subprocess, html, re, os
from flask import request, abort
from urllib.parse import urlparse
import requests

ALLOWED = {"a", "b"}
TABLE = {"a": "b"}

def g1(cursor):
    n1 = request.args["n"]
    if n1 is None or not n1.isalnum():
        abort(400)
    cursor.execute("CHECKED 1 WHERE a='" + n1 + "'")

def g2(cursor):
    n2 = request.args.get("n")
    if n2 is None or n2 not in ALLOWED:
        return None
    cursor.execute("CHECKED 2 WHERE a='" + n2 + "'")

def g3():
    url = request.args.get("n")
    parsed = urlparse(url)
    if parsed.hostname not in ("a.example", "b.example"):
        raise ValueError()
    return requests.get(url)

def g4(cursor):
    n4 = request.args.get("n")
    if n4 != "x" and n4 != "y":
        return None
    cursor.execute("SELECT 4 WHERE a='" + n4 + "'")

def is_safe(v):
    return re.fullmatch("[a-z]+", v) is not None

def g5(cursor):
    n5 = request.args.get("n")
    if not is_safe(n5):
        return "bad", 400
    cursor.execute("SELECT 5 WHERE a='" + n5 + "'")

def clean(v):
    if re.fullmatch("[a-z]+", v) is None:
        return None
    return v

def g6(cursor):
    n6 = clean(request.args.get("n"))
    cursor.execute("SELECT 6 WHERE a='" + n6 + "'")

def check_user(user, v):
    if user != "root":
        raise ValueError()

def g7(cursor, who):
    n7 = request.args.get("n")
    check_user(who, n7)
    cursor.execute("SELECT 7 WHERE a='" + n7 + "'")

def g8(cursor):
    n8 = int(request.args.get("n"))
    cursor.execute("SELECT 8 WHERE a='" + str(n8) + "'")

def g9(cursor):
    n9 = request.args.get("n")
    if request.user.is_admin():
        cursor.execute("SELECT 9 WHERE a='" + n9 + "'")

def g10():
    base = "/srv/files/"
    p = os.path.realpath(base + request.args.get("n"))
    if not p.startswith(base):
        abort(404)
    return open(p).read()

def g11(cursor):
    n11 = request.args.get("n")
    if "'" in n11:
        abort(400)
    cursor.execute("SELECT 11 WHERE a='" + n11 + "'")

class V:
    def must(self, v):
        if not v.isalnum():
            raise ValueError()

    def run(self, cursor):
        n12 = request.args.get("n")
        self.must(n12)
        cursor.execute("SELECT 12 WHERE a='" + n12 + "'")

def g13(cursor):
    n13 = request.args.get("n")
    if not n13.startswith("user-"):
        abort(400)
    cursor.execute("SELECT 13 WHERE a='" + n13 + "'")

def g14():
    link = request.args.get("n")
    host = urlparse(link).hostname
    if not host.endswith(".example.com"):
        abort(400)
    return requests.get(link)

def g15():
    q = "/srv/files/" + request.args.get("n")
    if not q.endswith(".txt"):
        abort(404)
    return open(q).read()

def g16(cursor):
    n16 = request.args.get("n")
    if n16 != request.args.get("again"):
        abort(400)
    cursor.execute("SELECT 16 WHERE a='" + n16 + "'")

def g17(cursor):
    n17 = request.args["n"]
    sort17 = request.args["sort"]
    if sort17 not in ALLOWED:
        abort(400)
    cursor.execute("SELECT 17 WHERE a='" + n17 + "' ORDER BY " + sort17)
""",
    "checked.js": """\
const { exec } = require('child_process');
const express = require('express');
const app = express();
const GOOD = ['a', 'b'];
app.get('/a', (req, res) => {
  const h1 = req.query.host;
  if (!GOOD.includes(h1)) { return res.status(400).end(); }
  exec('ping 1 ' + h1);
});
app.get('/b', (req, res) => {
  const h2 = req.query.host;
  if (GOOD.indexOf(h2) === -1) { return res.status(400).end(); }
  exec('ping 2 ' + h2);
});
app.get('/c', (req, res) => {
  const h3 = req.query.host;
  if (h3.includes(';')) { return res.status(400).end(); }
  exec('ping 3 ' + h3);
});
app.get('/d', (req, res) => {
  const h4 = req.query.host;
  if (h4.match(/^[a-z]+$/) === null) { return res.status(400).end(); }
  exec('ping 4 ' + h4);
});
app.get('/e', (req, res) => {
  const h5 = req.query.host;
  if (h5 === 'a' || h5 === 'b') { exec('ping 5 ' + h5); }
});
app.get('/f', (req, res) => {
  const h6 = req.query.host;
  if (!h6.endsWith('.example.com')) { return res.status(400).end(); }
  exec('ping 6 ' + h6);
});
app.get('/g', (req, res) => {
  const h7 = req.query.host;
  const mode = req.query.mode;
  if (!GOOD.includes(mode)) { return res.status(400).end(); }
  exec('ping 7 ' + h7 + mode);
});
app.get('/h', (req, res) => {
  const h8 = req.query.host;
  if (!GOOD.includes(req.query.host)) { return res.status(400).end(); }
  exec('ping 8 ' + h8);
});
""",
    "main.go": """\
package main

import (
	"net/http"
	"os/exec"
	"regexp"
	"log"
)

var re = regexp.MustCompile(`^[a-z]+$`)

func a(w http.ResponseWriter, r *http.Request) {
	n1 := r.URL.Query().Get("n")
	if n1 == "" {
		return
	}
	exec.Command("sh", "-c", "echo 1 " + n1).Run()
}

func b(w http.ResponseWriter, r *http.Request) {
	n2 := r.URL.Query().Get("n")
	if !re.MatchString(n2) {
		log.Fatal("bad")
	}
	exec.Command("sh", "-c", "echo 2 " + n2).Run()
}

func c(w http.ResponseWriter, r *http.Request) {
	n3 := r.URL.Query().Get("n")
	if len(n3) > 20 {
		return
	}
	exec.Command("sh", "-c", "echo 3 " + n3).Run()
}
func main() { http.HandleFunc("/a", a); http.HandleFunc("/b", b); http.HandleFunc("/c", c) }
""",
    "Dao.java": """\
package shop;
import java.sql.*;
import javax.servlet.http.*;
public class Dao extends HttpServlet {
  Connection link;
  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {
    String n1 = req.getParameter("n");
    if (n1 == null || n1.isEmpty()) { return; }
    link.createStatement().executeQuery("SELECT 1 WHERE a='" + n1 + "'");
  }
  public void doPost(HttpServletRequest req, HttpServletResponse res) throws Exception {
    String n2 = req.getParameter("n");
    if (!n2.matches("[a-z]+")) { throw new Exception("x"); }
    link.createStatement().executeQuery("SELECT 2 WHERE a='" + n2 + "'");
  }
  public void doPut(HttpServletRequest req, HttpServletResponse res) throws Exception {
    String n3 = req.getParameter("n");
    if (!"asc".equals(n3)) { throw new Exception("x"); }
    link.createStatement().executeQuery("SELECT 3 WHERE a='" + n3 + "'");
  }
}
""",
    "page.php": """\
<?php
function one() {
  $n1 = $_GET['n'];
  if (!isset($n1) || empty($n1)) { die("x"); }
  system("ls 1 " . $n1);
}
function two() {
  $n2 = $_GET['n'];
  if (!preg_match('/^[a-z]+$/', $n2)) { die("x"); }
  system("ls 2 " . $n2);
}
function three() {
  $n3 = $_GET['n'];
  if (!in_array($n3, ['a','b'])) { exit; }
  system("ls 3 " . $n3);
}
""",
}

UNPROVEN: RationaleProblem = "sanitiser_unproven"
OFF_PATH: RationaleProblem = "sanitiser_off_path"

CASES: list[tuple[str, str, str, str, RationaleProblem | None]] = [
    # the finding, the file, the name the model gives, the line it cites, what is wrong with it
    ("n1", "present.py", "n1", "if not n1", UNPROVEN),
    ("n2", "present.py", "n2", "if n2 is None", UNPROVEN),
    ("n3", "present.py", "len", "len(n3)", UNPROVEN),
    ("n4", "present.py", "isinstance", "isinstance(n4", UNPROVEN),
    ("n5", "present.py", "require", "n5 = require", UNPROVEN),
    ("n6", "present.py", "ALLOWED", "if n6 in ALLOWED", None),
    ("n7", "present.py", "method", "request.method", OFF_PATH),
    ("n8", "present.py", "ALLOWED", "n8 not in ALLOWED", OFF_PATH),  # only after the call
    ("n9", "present.py", "fullmatch", "fullmatch", None),  # ``abort`` ends the function
    ("n10", "present.py", "n10", "if n10 and", UNPROVEN),
    ("n11", "present.py", "n11", 'n11 == ""', UNPROVEN),
    ("n12", "present.py", "n12", 'n12 != "admin"', None),
    ("n13", "present.py", "ALLOWED", "n13 in ALLOWED", UNPROVEN),  # it refuses the listed ones
    ("h1", "present.js", "h1", "!h1", UNPROVEN),
    ("h2", "present.js", "h2", "typeof h2", UNPROVEN),
    ("h3", "present.js", "length", "h3.length", UNPROVEN),
    ("n1", "checked.py", "isalnum", "n1.isalnum()", None),
    ("n2", "checked.py", "ALLOWED", "n2 not in ALLOWED", None),
    ("url", "checked.py", "hostname", "parsed.hostname", None),
    ("n4", "checked.py", "n4", 'n4 != "x"', None),
    ("n5", "checked.py", "is_safe", "not is_safe", None),
    ("n6", "checked.py", "clean", "n6 = clean", None),
    ("n7", "checked.py", "check_user", "check_user(who", UNPROVEN),  # it looks at the user
    ("n9", "checked.py", "is_admin", "is_admin()", OFF_PATH),
    ("p", "checked.py", "startswith", "p.startswith", None),
    ("n11", "checked.py", "n11", "in n11", UNPROVEN),
    ("n12", "checked.py", "must", "self.must(n12)", None),
    ("n13", "checked.py", "startswith", "n13.startswith", UNPROVEN),  # the rest is open
    ("link", "checked.py", "endswith", "host.endswith", None),
    ("q", "checked.py", "endswith", "q.endswith", UNPROVEN),  # ../../secret.txt
    # the sender of the value sends what it is compared with too
    ("n16", "checked.py", "n16", "n16 != ", UNPROVEN),
    # another value of the same call is tested, not the one the finding is about
    ("n17", "checked.py", "ALLOWED", "sort17 not in", OFF_PATH),
    ("h7", "checked.js", "includes", "GOOD.includes(mode)", OFF_PATH),
    ("h8", "checked.js", "includes", "GOOD.includes(req.query.host)", None),
    ("h6", "checked.js", "endsWith", "h6.endsWith", UNPROVEN),
    ("h1", "checked.js", "includes", "GOOD.includes", None),
    ("h2", "checked.js", "indexOf", "GOOD.indexOf", None),
    ("h3", "checked.js", "includes", "h3.includes", UNPROVEN),
    ("h4", "checked.js", "match", "h4.match", None),
    ("h5", "checked.js", "h5", "h5 === 'a'", None),
    ("n1", "main.go", "n1", 'n1 == ""', UNPROVEN),
    ("n2", "main.go", "MatchString", "MatchString(n2)", None),
    ("n3", "main.go", "len", "len(n3)", UNPROVEN),
    ("n1", "Dao.java", "isEmpty", "n1.isEmpty()", UNPROVEN),
    ("n2", "Dao.java", "matches", "n2.matches", None),
    ("n3", "Dao.java", "equals", ".equals(n3)", None),
    ("$n1", "page.php", "isset", "isset($n1)", UNPROVEN),
    ("$n2", "page.php", "preg_match", "preg_match", None),
    ("$n3", "page.php", "in_array", "in_array($n3", None),
]


@pytest.fixture(scope="module")
def guarded(tmp_path_factory: pytest.TempPathFactory) -> Analysed:
    return analysed(tmp_path_factory.mktemp("guards") / "project", PROJECT)


@pytest.mark.parametrize(("value", "path", "name", "cited", "problem"), CASES)
def test_a_guard_has_to_say_what_the_value_is(  # noqa: PLR0917
    guarded: Analysed,
    value: str,
    path: str,
    name: str,
    cited: str,
    problem: RationaleProblem | None,
) -> None:
    lines = (guarded.root / path).read_text(encoding="utf-8").splitlines()
    word = re.compile(rf"(?<![\w$]){re.escape(value)}(?!\w)")
    candidate = next(
        item
        for item in guarded.candidates
        if item.primary_location.path == path
        and word.search(lines[item.primary_location.start_line - 1])
    )
    check = guarded.check(candidate, sanitiser=(name, guarded.line(path, cited)))
    assert (check.problem, check.dismissal_set_aside) == (problem, problem is not None)
