"""Database calls: each query builder has a raw escape hatch that must be found and a parameterised
form that must stay clean (E17-03)."""

from pathlib import Path

import pytest

from codekavach.core.models import Candidate
from tests.support.taint_project import found, scan

FLASK = "from flask import request\n"
SQL = "taint.http_param.sql"
NOSQL = "taint.http_body.nosql"
CONCAT = '"select * from t where a = \'" + req.query.q + "\'"'
KNEX = "const knex = require('knex')({ client: 'pg' });\n"
PG = "const { Pool } = require('pg');\nconst pool = new Pool();\n"
MYSQL = "const mysql = require('mysql');\nconst db = mysql.createConnection({});\n"
MYSQL2 = "const mysql = require('mysql2/promise');\nconst db = mysql.createPool({});\n"
SEQUELIZE = (
    "const { Sequelize, literal } = require('sequelize');\nconst sequelize = new Sequelize('x');\n"
)
PRISMA = (
    "import { Prisma, PrismaClient } from '@prisma/client';\nconst prisma = new PrismaClient();\n"
)
TYPEORM = "import { DataSource } from 'typeorm';\nconst source = new DataSource({});\n"
BUILDER = "source.getRepository(User).createQueryBuilder('u')"
TEXT = '"u.a = \'" + req.query.q + "\'"'
MONGO = "const { MongoClient, ObjectId } = require('mongodb');\n"
MONGOOSE = "const mongoose = require('mongoose');\nconst User = mongoose.model('User');\n"
ALCHEMY = "from sqlalchemy import select, text, update\nfrom sqlalchemy.orm import Session\n"
SQLITE = "import sqlite3\nconnection = sqlite3.connect('a.db')\n"
LONG = ".filter(status_of_the_order=1)" * 20  # a chain longer than a kept callee
DJANGO = "from django.db.models.expressions import RawSQL\nfrom shop.models import User\n"


def node(head: str, body: str) -> dict[str, str]:
    return {"main.js": f"{head}async function show(req, res) {{\n  {body}\n}}\n"}


def builder(body: str) -> dict[str, str]:
    return node(TYPEORM, body)


def python(head: str, body: str, signature: str = "db: Session") -> dict[str, str]:
    lines = "".join(f"    {line}\n" for line in body.split("\n"))
    return {
        "main.py": f"{FLASK}{head}\ndef show({signature}):\n    q = request.args['q']\n{lines}",
        "shop/__init__.py": "",
        "shop/models.py": "from django.db import models\n\nclass User(models.Model):\n    pass\n",
    }


RAW: dict[str, tuple[str, dict[str, str]]] = {
    "pg_query": (SQL, node(PG, f"await pool.query({CONCAT});")),
    "pg_query_object": (SQL, node(PG, f"await pool.query({{ text: {CONCAT}, values: [1] }});")),
    "pg_query_object_in_a_variable": (
        SQL,
        node(PG, f"const c = {{ text: {CONCAT}, values: [1] }};\n  await pool.query(c);"),
    ),
    "mysql_query": (SQL, node(MYSQL, f"db.query({CONCAT}, done);")),
    "mysql_query_object": (SQL, node(MYSQL, f"db.query({{ sql: {CONCAT} }}, done);")),
    "mysql2_execute": (SQL, node(MYSQL2, f"await db.execute({CONCAT});")),
    "knex_raw": (SQL, node(KNEX, f"await knex.raw({CONCAT});")),
    "knex_where_raw": (SQL, node(KNEX, "await knex('t').whereRaw('a = ' + req.query.q);")),
    "sequelize_query": (SQL, node(SEQUELIZE, f"await sequelize.query({CONCAT});")),
    "sequelize_literal": (
        SQL,
        node(SEQUELIZE, "await User.findAll({ order: sequelize.literal(req.query.q) });"),
    ),
    "sequelize_imported_literal": (
        SQL,
        node(SEQUELIZE, "await User.findAll({ order: literal(req.query.q) });"),
    ),
    "prisma_query_raw_unsafe": (SQL, node(PRISMA, f"await prisma.$queryRawUnsafe({CONCAT});")),
    "prisma_execute_raw_unsafe": (SQL, node(PRISMA, f"await prisma.$executeRawUnsafe({CONCAT});")),
    "prisma_raw_fragment": (
        SQL,
        node(PRISMA, "await prisma.$queryRaw`select ${Prisma.raw(req.query.q)}`;"),
    ),
    "typeorm_query": (SQL, node(TYPEORM, f"await source.query({CONCAT});")),
    "typeorm_where": (SQL, builder(f"{BUILDER}.where({TEXT}).getMany();")),
    "typeorm_and_where_template": (SQL, builder(f"{BUILDER}.andWhere(`u.a = ${{req.query.q}}`);")),
    "typeorm_where_in_a_variable": (
        SQL,
        builder(f"const cond = {TEXT};\n  await {BUILDER}.where(cond).getMany();"),
    ),
    "typeorm_where_value_itself": (SQL, builder(f"{BUILDER}.where(req.query.filter);")),
    "typeorm_where_either_of_two": (
        SQL,
        builder(f"{BUILDER}.where(req.query.q ? {TEXT} : {{ a: 1 }});"),
    ),
    "typeorm_where_joined_conditions": (
        SQL,
        builder(
            f"const parts = [];\n  parts.push({TEXT});\n"
            f"  await {BUILDER}.where(parts.join(' AND ')).getMany();"
        ),
    ),
    "typeorm_having": (SQL, builder(f"{BUILDER}.having('count > ' + req.query.q);")),
    "typeorm_order_by": (SQL, builder(f"{BUILDER}.orderBy('u.' + req.query.q);")),
    "typeorm_select_list": (SQL, builder(f"{BUILDER}.select(['u.id', 'u.' + req.query.q]);")),
    "typeorm_join_condition": (
        SQL,
        builder(f"{BUILDER}.leftJoin('u.photos', 'p', 'p.a = ' + req.query.q);"),
    ),
    "typeorm_raw_operator": (
        SQL,
        node(
            "import { Raw } from 'typeorm';\n",
            "await repo.find({ where: { a: Raw('x = ' + req.query.q) } });",
        ),
    ),
    "typeorm_where_text_through_a_repository": (
        SQL,
        {
            **node("const { search } = require('./repo');\n", f"return search({TEXT});"),
            "repo.js": f"{TYPEORM}exports.search = (cond) => {BUILDER}.where(cond);\n",
        },
    ),
    "typeorm_where_member_through_a_repository": (
        SQL,
        {
            **node("const { search } = require('./repo');\n", "return search({ a: req.query.q });"),
            "repo.js": f"{TYPEORM}exports.search = (c) => {BUILDER}.where(`u.a = ${{c.a}}`);\n",
        },
    ),
    "wrapper_of_the_project": (
        SQL,
        {
            **node("const db = require('./db');\n", f"await db.query({CONCAT});"),
            "db.js": "module.exports = connect();\n",
        },
    ),
    "mongo_find": (NOSQL, node(MONGO, "await db.collection('u').find({ name: req.body.name });")),
    "mongo_whole_filter": (NOSQL, node(MONGO, "await db.collection('u').findOne(req.body);")),
    "mongoose_filter_in_a_variable": (
        NOSQL,
        node(MONGOOSE, "const f = { name: req.body.name };\n  await User.findOne(f);"),
    ),
    "mongo_object_parsed_from_text": (
        NOSQL,
        node(MONGO, "await db.collection('u').find(JSON.parse(String(req.body.filter)));"),
    ),
    "mysql_format_text": (SQL, node(MYSQL, "db.query(mysql.format('x ' + req.query.q, [1]));")),
    "escape_of_another_library": (
        SQL,
        node(
            "const validator = require('validator');\n" + MYSQL,
            "db.query('x ' + validator.escape(req.query.q));",
        ),
    ),
    "text_added_to_a_tagged_query": (
        SQL,
        node(
            "const SQL = require('sql-template-strings');\n" + PG,
            "const s = SQL`select ${req.query.a}`;\n  s.append(req.query.b);\n"
            "  await pool.query(s);",
        ),
    ),
    "query_text_that_was_trimmed": (SQL, node(PG, "await pool.query('x ' + req.query.q.trim());")),
    "mongo_where_script": (
        "taint.http_param.nosql",
        node(MONGOOSE, "await User.find({ $where: 'this.a == ' + req.query.q });"),
    ),
    "mongo_where_script_in_a_variable": (
        "taint.http_param.nosql",
        node(
            MONGOOSE,
            "const f = { a: 1 };\n  f.$where = `this.a == ${req.params.q}`;\n  await User.find(f);",
        ),
    ),
    "mongoose_where_method": (
        "taint.http_param.code",
        node(MONGOOSE, "await User.$where('this.a == ' + req.query.q);"),
    ),
    "mongo_aggregate": (
        NOSQL,
        node(MONGOOSE, "await User.aggregate([{ $match: { a: req.body.a } }]);"),
    ),
    "mongo_aggregate_in_a_variable": (
        NOSQL,
        node(MONGOOSE, "const p = [{ $match: { a: req.body.a } }];\n  await User.aggregate(p);"),
    ),
    "mongoose_exists": (NOSQL, node(MONGOOSE, "await User.exists({ a: req.body.a });")),
    "mongo_other_field_than_the_checked_one": (
        NOSQL,
        node(
            MONGOOSE,
            "const { user, pass } = req.body;\n  if (!USERS.includes(user)) { return null; }\n"
            "  await User.findOne({ user, pass });",
        ),
    ),
    "raw_method_after_a_long_chain": (
        SQL,
        node(KNEX, f"await knex('t'){LONG}.whereRaw('a = ' + req.query.q);"),
    ),
    "raw_method_after_a_long_chain_on_an_import": (
        SQL,
        python(DJANGO, f"return User.objects{LONG}.extra(where=['a = ' + q])"),
    ),
    "sqlite_chained": (
        SQL,
        python("import sqlite3\n", "query = 'x' + q\nsqlite3.connect('a.db').execute(query)"),
    ),
    "sqlite_script_of_a_cursor": (
        SQL,
        python(SQLITE, "cursor = connection.cursor()\ncursor.executescript('delete ' + q)"),
    ),
    "sqlite_script_of_a_connection": (SQL, python(SQLITE, "connection.executescript('x' + q)")),
    "sqlite_script_chained": (
        SQL,
        python("import sqlite3\n", "sqlite3.connect('a.db').executescript('x' + q)"),
    ),
    "psycopg_chained": (
        SQL,
        python("import psycopg2\n", "psycopg2.connect('a').cursor().execute('x' + q)"),
    ),
    "pymysql_imported_connect_chained": (
        SQL,
        python("from pymysql import connect\n", "connect(host='a').cursor().execute('x' + q)"),
    ),
    "sqlalchemy_chained": (
        SQL,
        python("import sqlalchemy as sa\n", "sa.create_engine('a').connect().execute('x' + q)"),
    ),
    "django_connection_by_name": (
        SQL,
        python("from django.db import connections\n", "connections['a'].cursor().execute('x' + q)"),
    ),
    "pg_client_chained": (
        SQL,
        node("const pg = require('pg');\n", f"await new pg.Client().query({CONCAT});"),
    ),
    "mysql_chained": (SQL, node(MYSQL, f"mysql.createConnection({{}}).query({CONCAT}, done);")),
    "typeorm_imported_repository_chained": (
        SQL,
        node(
            "import typeorm from 'typeorm';\n",
            f"await typeorm.getRepository(User).createQueryBuilder('u').where({TEXT});",
        ),
    ),
    "mongo_chained": (
        NOSQL,
        node(MONGOOSE, "await mongoose.model('User').findOne({ a: req.body.a });"),
    ),
    "sqlalchemy_text": (SQL, python(ALCHEMY, "db.execute(text('select ' + q))")),
    "sqlalchemy_execute": (SQL, python(ALCHEMY, "db.execute(statement='select ' + q)")),
    "sqlalchemy_session_of_the_project": (
        SQL,
        {
            **python("from store import session\nimport sqlalchemy\n", "session.execute('x' + q)"),
            "store.py": "session = make()\n",
        },
    ),
    "sqlalchemy_raw_text_with_a_bound_value": (
        SQL,
        python(ALCHEMY, "db.execute(text('select ' + q).bindparams(a=1))"),
    ),
    "django_extra": (SQL, python(DJANGO, "return User.objects.extra(where=['a = ' + q])")),
    "django_raw": (SQL, python(DJANGO, "return User.objects.raw('select ' + q)")),
    "django_raw_expression": (
        SQL,
        python(DJANGO, "return User.objects.annotate(a=RawSQL('select ' + q, ()))"),
    ),
}

CLEAN: dict[str, dict[str, str]] = {
    "pg_values": node(PG, "await pool.query('select $1', [req.query.q]);"),
    "pg_query_object": node(PG, "await pool.query({ text: 'select $1', values: [req.query.q] });"),
    "pg_query_object_in_a_variable": node(
        PG, "const c = { text: 'select $1', values: [req.query.q] };\n  await pool.query(c);"
    ),
    "mysql_values": node(MYSQL, "db.query('select ?', [req.query.q], done);"),
    "mysql_escape": node(MYSQL, "db.query('select ' + mysql.escape(req.query.q), done);"),
    "mysql_connection_escape": node(MYSQL, "db.query('x ' + db.escape(req.query.q), done);"),
    "mysql_format_values": node(MYSQL, "db.query(mysql.format('select ?', [req.query.q]), done);"),
    "mysql_default_import": node(
        MYSQL.replace("const mysql = require('mysql')", "import mysql from 'mysql'"),
        "db.query('x ' + mysql.escape(req.query.q), done);",
    ),
    "pg_escape_literal": node(PG, "await pool.query('x ' + pool.escapeLiteral(req.query.q));"),
    "pg_tagged_query": node(
        "const SQL = require('sql-template-strings');\n" + PG,
        "await pool.query(SQL`select ${req.query.q}`);",
    ),
    "mongo_text_of_a_field": node(
        MONGO, "await db.collection('u').findOne({ a: req.body.a.toString() });"
    ),
    "mongo_where_number": node(
        MONGOOSE, "await User.find({ $where: `this.a == ${Number(req.query.q)}` });"
    ),
    "mongo_aggregate_page_size": node(
        MONGOOSE, "await User.aggregate([{ $match: { a: 1 } }, { $limit: req.body.n }]);"
    ),
    "psycopg_composed_query": python(
        "from psycopg2 import sql\n",
        "db.cursor().execute(sql.SQL('x {}').format(sql.Literal(q)))",
        "db",
    ),
    "sqlite_script_with_a_number": python(
        SQLITE, "connection.executescript(f'delete from t where a = {int(q)}')"
    ),
    "sqlite_chained_values": python(
        "import sqlite3\n", "sqlite3.connect('a.db').execute('select ?', (q,))"
    ),
    "mysql_chained_escape": node(
        MYSQL, "db.query('x ' + mysql.createConnection({}).escape(req.query.q), done);"
    ),
    "stream_that_answers_no_request": node(
        "const fs = require('fs');\n", "fs.createWriteStream('a.log').end(req.query.q);"
    ),
    "list_searched_with_another_library": node(
        MONGO + "const lodash = require('lodash');\n",
        "return lodash.chain(rows).find({ a: req.body.a });",
    ),
    "list_grouped_with_another_library": builder(
        "const lodash = require('lodash');\n  return lodash.chain(rows).groupBy(req.query.q);"
    ),
    "selection_of_another_library": node(
        TYPEORM + "const d3 = require('d3');\n", "return d3.select('svg').select(req.query.q);"
    ),
    "mysql2_values": node(MYSQL2, "await db.execute('select ?', [req.query.q]);"),
    "knex_bindings": node(KNEX, "await knex.raw('select ?', [req.query.q]);"),
    "knex_where": node(KNEX, "await knex('t').where({ a: req.query.q });"),
    "knex_where_raw_bindings": node(KNEX, "await knex('t').whereRaw('a = ?', [req.query.q]);"),
    "sequelize_replacements": node(
        SEQUELIZE, "await sequelize.query('select :a', { replacements: { a: req.query.q } });"
    ),
    "sequelize_where": node(SEQUELIZE, "await User.findAll({ where: { a: req.query.q } });"),
    "prisma_tagged_template": node(PRISMA, "await prisma.$queryRaw`select ${req.query.q}`;"),
    "prisma_unsafe_values": node(PRISMA, "await prisma.$queryRawUnsafe('select $1', req.query.q);"),
    "prisma_where": node(PRISMA, "await prisma.user.findMany({ where: { a: req.query.q } });"),
    "typeorm_parameters": node(TYPEORM, "await source.query('select $1', [req.query.q]);"),
    "typeorm_where_object": builder(f"{BUILDER}.where({{ a: req.query.q }}).getMany();"),
    "typeorm_where_objects": builder(f"{BUILDER}.where([{{ a: req.query.q }}, {{ b: 1 }}]);"),
    "typeorm_where_object_in_a_variable": builder(
        "const cond = { a: req.query.q };\n  cond.b = req.query.b;\n"
        f"  await {BUILDER}.where(cond);"
    ),
    "typeorm_where_operator": builder(f"{BUILDER}.where({{ a: Like(`%${{req.query.q}}%`) }});"),
    "typeorm_where_parameters": builder(
        f"{BUILDER}.where('u.a = :q', {{ q: req.query.q }}).andWhere('u.b = 1').getMany();"
    ),
    "typeorm_where_object_through_repositories": {
        **node("const { search } = require('./svc');\n", "return search({ a: req.query.q });"),
        "svc.js": "const repo = require('./repo');\nexports.search = (c) => repo.search(c);\n",
        "repo.js": f"{TYPEORM}exports.search = (c) => {BUILDER}.where(c);\n",
    },
    "where_of_another_library": node(KNEX, "await knex('t').where('a', req.query.q);"),
    "typeorm_where_in_a_project_with_mongo": node(
        TYPEORM + MONGO, "await repo.findOne({ where: { a: req.body.a } });"
    ),
    "number": node(PG, "await pool.query('select ' + Number(req.query.q));"),
    "graphql_client": node("", "await client.query({ query: Q, variables: { a: req.query.q } });"),
    "mongo_text": node(MONGO, "await db.collection('u').find({ a: String(req.body.a) });"),
    "mongo_template_text": node(MONGO, "await db.collection('u').find({ a: `${req.body.a}` });"),
    "mongo_equality_operator": node(
        MONGO, "await db.collection('u').find({ a: { $eq: req.body.a } });"
    ),
    "mongo_equality_operator_in_a_variable": node(
        MONGO, "const f = { a: { $eq: req.body.a } };\n  await db.collection('u').find(f);"
    ),
    "mongo_object_id": node(
        MONGO, "await db.collection('u').findOne({ _id: new ObjectId(req.body.id) });"
    ),
    "mongo_route_parameter": node(MONGOOSE, "await User.findOne({ a: req.params.a });"),
    "array_find": node(MONGO, "return items.find((item) => item.id === req.body.id);"),
    "find_without_mongo": node("", "return tree.find(req.body.name);"),
    "sqlalchemy_bound_text": python(ALCHEMY, "db.execute(text('select :a'), {'a': q})"),
    "sqlalchemy_bindparams": python(ALCHEMY, "db.execute(text('select :a').bindparams(a=q))"),
    "sqlalchemy_where": python(ALCHEMY, "db.execute(select(User).where(User.a == q))"),
    "sqlalchemy_filter_by": python(ALCHEMY, "db.execute(select(User).filter_by(a=q))"),
    "sqlalchemy_like": python(
        ALCHEMY, "db.execute(select(User).where(User.a.like('%' + q + '%')))"
    ),
    "sqlalchemy_values": python(ALCHEMY, "db.execute(update(User).values(a=q))"),
    "django_extra_params": python(
        DJANGO, "return User.objects.extra(where=['a = %s'], params=[q])"
    ),
    "django_filter": python(DJANGO, "return User.objects.filter(a=q)"),
    "django_raw_params": python(DJANGO, "return User.objects.raw('select %s', [q])"),
    "django_raw_expression_params": python(
        DJANGO, "return User.objects.annotate(a=RawSQL('select %s', (q,)))"
    ),
}


@pytest.mark.parametrize("name", sorted(RAW))
def test_text_of_the_request_in_a_raw_query_is_found_once(tmp_path: Path, name: str) -> None:
    rule, files = RAW[name]
    assert [item[0] for item in found(scan(tmp_path, files))] == [rule]


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_a_value_the_driver_receives_separately_is_clean(tmp_path: Path, name: str) -> None:
    assert found(scan(tmp_path, CLEAN[name])) == []


def properties(candidate: Candidate) -> dict[str, str]:
    return dict(candidate.properties)


@pytest.mark.parametrize("name", ["django_raw_expression", "sqlalchemy_text"])
def test_a_raw_fragment_resolved_through_its_import_is_certain(tmp_path: Path, name: str) -> None:
    (candidate,) = scan(tmp_path, RAW[name][1])
    assert "taint.uncertain" not in properties(candidate)
    assert "taint.sink_match" not in properties(candidate)


def test_a_method_of_an_untyped_object_says_how_it_was_matched(tmp_path: Path) -> None:
    (candidate,) = scan(tmp_path, RAW["pg_query"][1])
    assert properties(candidate)["taint.sink"] == "javascript.sink.sql.pg-query"
    assert properties(candidate)["taint.sink_match"] == "method"


def test_a_query_filter_from_the_request_has_its_own_weakness(tmp_path: Path) -> None:
    (candidate,) = scan(tmp_path, RAW["mongo_find"][1])
    assert candidate.cwe == (943,)
    assert "a database query filter" in candidate.message


def test_a_flow_through_a_repository_file_reaches_the_query(tmp_path: Path) -> None:
    files = {
        "main.js": (
            "const { search } = require('./repo');\n"
            "function show(req, res) { return search(req.query.q); }\n"
        ),
        "repo.js": f"{PG}exports.search = (q) => pool.query('select ' + q);\n",
    }
    assert found(scan(tmp_path, files)) == [(SQL, "repo.js", 3)]


def test_adding_the_driver_is_not_answered_from_the_cache(tmp_path: Path) -> None:
    files = {
        "main.js": (
            "const { search } = require('./repo');\n"
            "function show(req, res) { return search(req.body.q); }\n"
        ),
        "repo.js": "exports.search = (q) => users.find({ a: q });\n",
        "db.js": "exports.connect = () => null;\n",
    }
    state = tmp_path / "state"
    assert scan(tmp_path / "project", files, state) == []
    files["db.js"] = "const { MongoClient } = require('mongodb');\n"
    assert [item[0] for item in found(scan(tmp_path / "project", files, state))] == [NOSQL]
