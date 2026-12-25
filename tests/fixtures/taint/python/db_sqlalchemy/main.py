import sqlalchemy
from flask import request
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import DDL, literal_column, schema, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.sql import expression
from sqlalchemy.sql import text as sql_text

db = SQLAlchemy()


def fragments():
    name = request.args["name"]
    text("a = '" + name + "'")  # taint: http_param.sql
    text("a = :a").bindparams(a=name)
    sql_text("a = '" + name + "'")  # taint: http_param.sql
    sql_text("a = :a").bindparams(a=name)
    expression.text("a = '" + name + "'")  # taint: http_param.sql
    expression.text("a = :a").bindparams(a=name)
    literal_column("'" + name + "'")  # taint: http_param.sql
    literal_column("1")
    db.text("a = '" + name + "'")  # taint: http_param.sql
    db.text("a = :a").bindparams(a=name)
    DDL("DROP TABLE " + name)  # taint: http_param.sql
    DDL("DROP TABLE old")
    schema.DDL("DROP TABLE " + name)  # taint: http_param.sql
    schema.DDL("DROP TABLE old")


def hints(orders):
    name = request.args["name"]
    query = select(orders)
    query.prefix_with(name)  # taint: http_param.sql
    query.prefix_with("HIGH_PRIORITY")
    query.suffix_with(name)  # taint: http_param.sql
    query.suffix_with("FOR UPDATE")
    query.with_hint(orders, "INDEX(" + name + ")")  # taint: http_param.sql
    query.with_hint(orders, "INDEX(by_day)")
    query.with_statement_hint(name)  # taint: http_param.sql
    query.with_statement_hint("MAX_EXECUTION_TIME(100)")


def sessions(session: Session):
    name = request.args["name"]
    found = "SELECT a FROM t WHERE b = '" + name + "'"
    fixed = "SELECT a FROM t WHERE b = :b"
    session.execute(found)  # taint: http_param.sql
    session.execute(fixed, {"b": name})
    session.scalars(found)  # taint: http_param.sql
    session.scalars(fixed, {"b": name})
    session.scalar(found)  # taint: http_param.sql
    session.scalar(fixed, {"b": name})
    engine = sqlalchemy.create_engine("sqlite://")
    with engine.connect() as connection:
        connection.exec_driver_sql(found)  # taint: http_param.sql
        connection.exec_driver_sql("SELECT a FROM t WHERE b = ?", (name,))


async def streams(session: AsyncSession, camera):
    name = request.args["name"]
    await session.stream(name)  # taint: http_param.sql
    await session.stream("SELECT a FROM t WHERE b = :b", {"b": name})
    await session.stream_scalars(name)  # taint: http_param.sql
    await session.stream_scalars("SELECT a FROM t WHERE b = :b", {"b": name})
    await camera.stream(name)
