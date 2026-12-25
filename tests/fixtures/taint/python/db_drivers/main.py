import cx_Oracle
import MySQLdb
import oracledb
import psycopg
import psycopg2
import pymysql
import sqlite3
from cassandra.cluster import Cluster
from cassandra.query import SimpleStatement
from flask import request
from psycopg2.extras import execute_batch, execute_values


def sqlite_cursor():
    name = request.args["name"]
    cursor = sqlite3.connect("shop.db").cursor()
    cursor.execute("SELECT a FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    cursor.execute("SELECT a FROM t WHERE b = ?", (name,))
    cursor.executemany("INSERT INTO t VALUES ('" + name + "', ?)", [])  # taint: http_param.sql
    cursor.executemany("INSERT INTO t VALUES (?)", [(name,)])
    cursor.executescript("DELETE FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    cursor.executescript("DELETE FROM t WHERE b = " + str(int(name)))


def by_keyword(connection):
    name = request.args["name"]
    cursor = connection.cursor()
    cursor.execute(query="SELECT a FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    cursor.execute(query="SELECT a FROM t WHERE b = %s", args=(name,))


def psycopg_2(out):
    name = request.args["name"]
    connection = psycopg2.connect("dbname=shop")
    cursor = connection.cursor()
    cursor.copy_expert("COPY " + name + " TO STDOUT", out)  # taint: http_param.sql
    cursor.copy_expert("COPY t TO STDOUT", out)
    execute_values(cursor, "INSERT INTO " + name + " VALUES %s", [])  # taint: http_param.sql
    execute_values(cursor, "INSERT INTO t VALUES %s", [(name,)])
    execute_batch(cursor, "UPDATE t SET " + name + " = %s", [])  # taint: http_param.sql
    execute_batch(cursor, "UPDATE t SET a = %s", [(name,)])


def psycopg_3():
    name = request.args["name"]
    with psycopg.connect("dbname=shop") as connection, connection.cursor() as cursor:
        with cursor.copy("COPY " + name + " TO STDOUT") as rows:  # taint: http_param.sql
            rows.read()
        with cursor.copy("COPY t TO STDOUT") as rows:
            rows.read()
        for _ in cursor.stream("SELECT a FROM " + name):  # taint: http_param.sql
            pass
        for _ in cursor.stream("SELECT a FROM t WHERE b = %s", [name]):
            pass


def mysql():
    name = request.args["name"]
    MySQLdb.connect(db="shop").query("DROP TABLE " + name)  # taint: http_param.sql
    connection = pymysql.connect(db="shop")
    connection.query("DROP TABLE " + name)  # taint: http_param.sql
    connection.query("DROP TABLE old")


def oracle():
    name = request.args["name"]
    cursor = oracledb.connect("shop").cursor()
    cursor.prepare("SELECT a FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    cursor.prepare("SELECT a FROM t WHERE b = :1")
    older = cx_Oracle.connect("shop").cursor()
    older.parse("SELECT a FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    older.parse("SELECT a FROM t WHERE b = :1")


def cassandra():
    name = request.args["name"]
    session = Cluster().connect("shop")
    text = "SELECT a FROM t WHERE b = '" + name + "'"
    session.execute(SimpleStatement(text))  # taint: http_param.sql
    session.execute(SimpleStatement("SELECT a FROM t WHERE b = %s"), [name])


def names_that_other_objects_have(settings, parser, template):
    name = request.args["name"]
    settings.copy(name)
    parser.parse(name)
    template.prepare(name)
    return name.title()
