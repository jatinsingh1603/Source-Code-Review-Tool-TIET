"""What the taint analysis tells the stub of a callee, from real code in five languages (E17-03)."""

from pathlib import Path
from typing import get_args

import pytest

from codekavach.analysis.taint.catalogue import SINK_CLASSES
from codekavach.analysis.taint.effects import SINK_FAMILIES
from codekavach.core.models.effects import FunctionEffects, SinkFamily, TaintEffects
from codekavach.core.pipeline import keys
from tests.integration import test_privacy_pipeline as pipeline
from tests.integration.test_privacy_pipeline import scan, store_of, vault_passphrase

__all__ = ["vault_passphrase"]

FILES = {
    "a.py": (
        "import html\nfrom b import run_query\n\n\nclass Store:\n"
        "    def find(self, conn, key):\n        run_query(conn, 'SELECT 1 WHERE a=' + key)\n"
        "        return 1\n\n    @staticmethod\n    def pick(a, b=1):\n        return b\n\n\n"
        "def outside(q):\n    return input()\n\n\ndef nothing(q):\n    return 1\n"
    ),
    "b.py": "def run_query(conn, text):\n    conn.cursor().execute(text)\n",
    "c.js": (
        "const db = require('mysql').createConnection({});\n"
        "function show(a, { b, c }) { db.query('SELECT ' + b); return a; }\n"
    ),
    "D.java": (
        "class D { String load(java.sql.Statement s, String q) throws Exception {\n"
        ' s.executeQuery("SELECT " + q); return q; } }\n'
    ),
    "e.go": (
        'package a\nimport "database/sql"\nfunc run(db *sql.DB, q string) string {\n'
        '\tdb.Query("SELECT " + q)\n\treturn q\n}\n'
    ),
    "f.php": "<?php\nfunction rows($c, $q) { mysqli_query($c, 'SELECT ' . $q); return $q; }\n",
}


def effects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **llm: object) -> TaintEffects:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    for name, text in FILES.items():
        (root / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-taint"))
    outcome = scan(root, overrides={"llm": llm} if llm else None)
    return store_of(outcome).get(keys.TAINT_EFFECTS, TaintEffects)


def test_each_function_states_what_happens_to_its_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found = effects(tmp_path, monkeypatch)

    def shown(each: FunctionEffects) -> tuple[object, ...]:
        return each.returns_arguments, each.returns_outside_data, each.reaches

    assert {(each.path, each.name): shown(each) for each in found.functions} == {
        ("a.py", "find"): ((), False, ((1, "sql"),)),  # one call deeper, and without ``self``
        ("a.py", "pick"): ((1,), False, ()),
        ("a.py", "outside"): ((), True, ()),
        ("b.py", "run_query"): ((), False, ((1, "sql"),)),
        ("c.js", "show"): ((0,), False, ((1, "sql"),)),  # a member of the second argument
        ("D.java", "load"): ((1,), False, ((1, "sql"),)),
        ("e.go", "run"): ((1,), False, ((1, "sql"),)),
        ("f.php", "rows"): ((1,), False, ((1, "sql"),)),
    }
    assert {each.path: each.calls for each in found.files} == {"a.py": ("b.py",)}


def test_nothing_is_kept_when_no_model_is_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert effects(tmp_path, monkeypatch, enabled=False) == TaintEffects()


def test_every_kind_of_sink_has_a_word_of_the_closed_list() -> None:
    assert set(SINK_FAMILIES) == set(SINK_CLASSES)
    assert set(SINK_FAMILIES.values()) == set(get_args(SinkFamily))
