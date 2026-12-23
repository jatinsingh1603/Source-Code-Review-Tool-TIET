"""Small copies of the benchmark layouts the evaluation reads, each with its answer key (#279)."""

import json
from pathlib import Path

SERVLET = """package org.owasp.benchmark;
@WebServlet(value = "/CATEGORY-00/BenchmarkTest0000NUMBER")
public class BenchmarkTest0000NUMBER extends HttpServlet {
  void doPost(HttpServletRequest request) throws Exception {
    String param = request.getParameter("p");
    java.sql.Statement s = Db.getSqlStatement();
    s.executeQuery("SELECT * FROM users WHERE name='" + param + "'");
  }
}
"""


def generic(root: Path) -> Path:
    root.mkdir()
    (root / "app.py").write_text("import os\n\n\ndef run(name):\n    os.system(name)\n")
    (root / "docs").mkdir()
    (root / "docs" / "ground-truth.json").write_text("{}")  # the project's own file, not the key
    (root / "ground-truth.json").write_text(
        json.dumps({"vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 5}]})
    )
    return root


def owasp(root: Path) -> Path:
    code = root / "src" / "main" / "java"
    code.mkdir(parents=True)
    for number, category in ((1, "sqli"), (2, "sqli")):
        text = SERVLET.replace("CATEGORY", category).replace("NUMBER", str(number))
        (code / f"BenchmarkTest0000{number}.java").write_text(text)
        (code / f"BenchmarkTest0000{number}.xml").write_text("<cwe>89</cwe><real>true</real>")
    # OWASP publishes the suite for Python in the same layout; the built-in rules cover it.
    (root / "testcode").mkdir()
    (root / "testcode" / "BenchmarkTest00003.py").write_text(
        "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
        '@app.route("/benchmark/cmdi-00/BenchmarkTest00003", methods=["POST"])\n'
        "def BenchmarkTest00003_post():\n"
        '    param = request.form.get("BenchmarkTest00003")\n'
        '    os.system("echo " + param)\n'
        '    return "ok"\n'
    )
    (root / "expectedresults-1.2.csv").write_text(
        "# test name, category, real vulnerability, cwe\n"
        "BenchmarkTest00001, sqli, true, 89\nBenchmarkTest00002, sqli, false, 89\n"
        "BenchmarkTest00003, cmdi, true, 78\n"
    )
    for name in ("results", "scorecard"):
        (root / name).mkdir()
        (root / name / "tool.csv").write_text("BenchmarkTest00001,true\n")
    return root


def juliet(root: Path) -> Path:
    root.mkdir()
    (root / "manifest.xml").write_text("<flaw line='5' name='CWE-89'/>")
    (root / "CWE89_SQL_Injection__Servlet_01.java").write_text(
        "public class CWE89_SQL_Injection__Servlet_01 extends AbstractTestCase {\n"
        "  public void bad(String data) throws Throwable {\n"
        "    /* POTENTIAL FLAW: concatenated\n"
        "       into a query */\n"
        '    db.executeQuery("select * from t where n=\'" + data + "\'"); // flaw here\n'
        "  }\n"
        '  private void goodG2B() { log("http://example.com/x"); }\n'
        "}\n"
    )
    # The same naming in a language the built-in rules cover, so that a payload is prepared.
    (root / "CWE78_OS_Command_Injection__environment_01.js").write_text(
        "const { exec } = require('child_process');\n\n"
        "/* POTENTIAL FLAW: a command built from input */\n"
        "function badSink(req, res) {\n"
        "  // FLAW: not quoted\n"
        "  exec('ls ' + req.query.dir, () => res.end());\n"
        "}\n"
        "module.exports = { CWE78_OS_Command_Injection__environment_01: badSink };\n"
    )
    return root


BUILDERS = {"generic": generic, "owasp": owasp, "juliet": juliet}
