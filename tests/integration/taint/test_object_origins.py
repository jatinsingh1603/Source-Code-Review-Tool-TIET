"""Methods with a common name, such as ``get``, count as a query only on an object that the code
shows to come from the library, or with a text that is written as a query (``origins.py``)."""

from pathlib import Path

import pytest

from codekavach.core.models import Candidate
from tests.support.taint_project import found, scan

SQL = "taint.http_param.sql"
SQLITE = "const sqlite3 = require('sqlite3');\nconst db = new sqlite3.Database('a.db');\n"
VERBOSE = (
    "const sqlite3 = require('sqlite3').verbose();\nconst db = new sqlite3.Database('a.db');\n"
)
BETTER = "const Database = require('better-sqlite3');\nconst db = new Database('a.db');\n"
OPEN = "import sqlite3 from 'sqlite3';\nimport { open } from 'sqlite';\n"
TYPED = "import Database from 'better-sqlite3';\n"
BUILT = "'delete from t where a = ' + req.query.q"
VALUE = "req.query.q"  # says nothing about being a query


def node(head: str, body: str, name: str = "main.js") -> dict[str, str]:
    return {name: f"{head}async function show(req, res) {{\n  {body}\n}}\n"}


def method_of(head: str, members: str, use: str) -> dict[str, str]:
    return {
        "main.ts": (
            f"{head}class Store {{\n  {members}\n  find(req, res) {{ return {use}; }}\n}}\n"
        )
    }


QUERIES: dict[str, dict[str, str]] = {
    **{f"sqlite3_{name}": node(SQLITE, f"db.{name}({VALUE});") for name in ("run", "get", "all")},
    "sqlite3_each": node(SQLITE, f"db.each({VALUE}, show);"),
    "sqlite3_exec": node(SQLITE, f"db.exec({VALUE});"),
    "sqlite3_prepare": node(SQLITE, f"db.prepare({VALUE}).get();"),
    "sqlite3_verbose": node(VERBOSE, f"db.all({VALUE}, done);"),
    "sqlite3_cached": node(
        SQLITE.replace("sqlite3.Database", "sqlite3.cached.Database"), f"db.all({VALUE}, done);"
    ),
    "sqlite3_class_taken_out": node(
        "const { Database } = require('sqlite3').verbose();\nconst db = new Database('a.db');\n",
        f"db.all({VALUE}, done);",
    ),
    "sqlite3_chained": node(
        "const sqlite3 = require('sqlite3');\n", f"new sqlite3.Database('a.db').all({VALUE}, done);"
    ),
    "sqlite_open": node(OPEN, f"const db = await open({{}});\n  await db.all({VALUE});", "main.ts"),
    "sqlite_open_opened_later": {
        "main.js": (
            f"{OPEN}let db;\nasync function start() {{ db = await open({{}}); }}\n"
            f"async function show(req, res) {{ await db.get({BUILT}); }}\n"
        )
    },
    "node_sqlite": node(
        "const { DatabaseSync } = require('node:sqlite');\nconst db = new DatabaseSync('a.db');\n",
        f"db.exec({VALUE});",
    ),
    "better_sqlite3_prepare": node(BETTER, f"return db.prepare({VALUE}).all();"),
    "better_sqlite3_exec": node(BETTER, f"db.exec({VALUE});"),
    "better_sqlite3_pragma": node(BETTER, f"db.pragma({VALUE});"),
    "better_sqlite3_called_where_it_is_required": node(
        "const db = require('better-sqlite3')('a.db');\n", f"db.exec({VALUE});"
    ),
    "in_a_local_variable": node(
        "const Database = require('better-sqlite3');\n",
        f"const db = new Database('a.db');\n  db.exec({VALUE});",
    ),
    "under_a_second_name": node(BETTER, f"const handle = db;\n  handle.exec({VALUE});"),
    "one_of_two": node(BETTER, f"const own = req.db || db;\n  own.exec({VALUE});"),
    "annotated_parameter": {
        "main.ts": (
            f"{TYPED}export function show(req, res) {{ run(req.query.q); }}\n"
            "function run(q: string, db?: Database.Database) { db.exec(q); }\n"
        )
    },
    "field_set_in_the_constructor": method_of(
        TYPED, "constructor() { this.db = new Database('a.db'); }", f"this.db.exec({VALUE})"
    ),
    "field_with_a_type": method_of(
        TYPED, "private db: Database.Database;", f"this.db.exec({VALUE})"
    ),
    "field_from_an_annotated_parameter": method_of(
        TYPED, "constructor(db: Database.Database) { this.db = db; }", f"this.db.exec({VALUE})"
    ),
    "field_of_a_base_class": {
        **method_of(TYPED, "constructor() { this.db = new Database('a.db'); }", "null"),
        "main.ts": (
            f"{TYPED}class Base {{ constructor() {{ this.db = new Database('a.db'); }} }}\n"
            f"class Store extends Base {{ find(req, res) {{ return this.db.exec({VALUE}); }} }}\n"
        ),
    },
    "exported_object": {
        **node("const db = require('./db');\n", f"db.all({VALUE}, done);"),
        "db.js": f"{VERBOSE}module.exports = db;\n",
    },
    "exported_as_it_is_made": {
        **node("const db = require('./db');\n", f"db.all({VALUE}, done);"),
        "db.js": (
            "const sqlite3 = require('sqlite3');\nmodule.exports = new sqlite3.Database('a.db');\n"
        ),
    },
    "exported_by_name": {
        **node("import { db } from './db';\n", f"db.exec({VALUE});", "main.ts"),
        "db.ts": f"{TYPED}export const db = new Database('a.db');\n",
    },
    "exported_in_an_object": {
        **node("const store = require('./db');\n", f"store.db.all({VALUE}, done);"),
        "db.js": f"{VERBOSE}module.exports = {{ db }};\n",
    },
    "returned_by_a_function_of_another_file": {
        **node(
            "const { connect } = require('./db');\n", f"const c = connect();\n  c.all({VALUE});"
        ),
        "db.js": f"{VERBOSE}function connect() {{ return db; }}\nmodule.exports = {{ connect }};\n",
    },
    "unknown_object_with_a_query": {
        "main.js": (
            "const sqlite3 = require('sqlite3');\n"
            "module.exports = (db) => function show(req, res) { db.all(`SELECT a FROM t"
            " WHERE b = '${req.query.q}'`, done); };\n"
        )
    },
    "unknown_object_with_a_query_in_a_variable": {
        "main.js": (
            "const sqlite3 = require('sqlite3');\nfunction show(req, res, db) {\n"
            "  let sql = 'SELECT a FROM t';\n  sql += ` WHERE b = ${req.query.q}`;\n"
            "  db.all(sql, done);\n}\n"
        )
    },
}

CLEAN: dict[str, dict[str, str]] = {
    "bound_value": node(SQLITE, "db.all('select a from t where b = ?', [req.query.q], done);"),
    "bound_value_of_a_statement": node(
        BETTER, "return db.prepare('select a from t where b = ?').get(req.query.q);"
    ),
    "statement_in_a_variable": node(
        SQLITE, "const s = db.prepare('select a from t where b = ?');\n  s.all(req.query.q);"
    ),
    "number": node(BETTER, "db.exec(`delete from t where a = ${Number(req.query.q)}`);"),
    "tagged_text": node(
        f"{OPEN}import SQL from 'sql-template-strings';\n",
        "const db = await open({});\n  await db.all(SQL`select ${req.query.q} from t`);",
    ),
    "map": node(SQLITE, "const seen = new Map();\n  return seen.get(req.query.q);"),
    "cache_of_another_library": node(
        f"{SQLITE}const NodeCache = require('node-cache');\nconst cache = new NodeCache();\n",
        "return cache.get('user ' + req.query.q);",
    ),
    "service_of_the_project": {
        **node(f"{SQLITE}const users = require('./users');\n", "users.get(req.query.q);"),
        "users.js": "const store = make();\nmodule.exports = store;\n",
    },
    "regular_expression": node(BETTER, "return /^a/.exec(req.query.q);"),
    "words_that_are_no_query": node(SQLITE, "texts.get('select a colour ' + req.query.q);"),
    "parameter_that_hides_the_object": {
        "main.js": f"{SQLITE}function show(req, res, db) {{ return db.get(req.query.q); }}\n"
    },
}


@pytest.mark.parametrize("name", sorted(QUERIES))
def test_a_query_on_an_object_of_the_library_is_found_once(tmp_path: Path, name: str) -> None:
    assert [item[0] for item in found(scan(tmp_path, QUERIES[name]))] == [SQL]


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_the_same_method_elsewhere_and_a_bound_value_are_clean(tmp_path: Path, name: str) -> None:
    assert found(scan(tmp_path, CLEAN[name])) == []


def properties(candidate: Candidate) -> dict[str, str]:
    return dict(candidate.properties)


def test_a_known_origin_is_a_certain_match_and_a_text_alone_is_not(tmp_path: Path) -> None:
    (known,) = scan(tmp_path / "a", QUERIES["sqlite3_all"])
    (guessed,) = scan(tmp_path / "b", QUERIES["unknown_object_with_a_query"])
    assert "taint.sink_match" not in properties(known)
    assert properties(guessed)["taint.sink_match"] == "method"


def test_a_change_of_what_another_file_exports_is_not_answered_from_the_cache(
    tmp_path: Path,
) -> None:
    files = {
        "main.js": (
            "const { find } = require('./repo');\nfunction show(req, res) { find(req.query.q); }\n"
        ),
        "repo.js": (
            "const db = require('./db');\nexports.find = (q) => db.all(q, done);\n"
            "const sqlite3 = require('sqlite3');\n"
        ),
        "db.js": "module.exports = make();\n",
    }
    state = tmp_path / "state"
    assert found(scan(tmp_path / "a", files, state)) == []
    files["db.js"] = f"{SQLITE}module.exports = db;\n"
    assert found(scan(tmp_path / "a", files, state)) == [(SQL, "repo.js", 2)]
