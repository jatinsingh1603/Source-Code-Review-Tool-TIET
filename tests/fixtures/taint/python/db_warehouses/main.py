import clickhouse_connect
import pandas as pd
import snowflake.connector
from flask import request
from google.cloud import bigquery
from pyspark.sql import SparkSession


def warehouses():
    name = request.args["name"]
    text = "SELECT a FROM t WHERE b = '" + name + "'"
    fixed = "SELECT a FROM t WHERE b = %(b)s"

    house = clickhouse_connect.get_client(host="localhost")
    house.query(text)  # taint: http_param.sql
    house.query(fixed, parameters={"b": name})
    house.command("DROP TABLE " + name)  # taint: http_param.sql
    house.command("SELECT %(b)s", parameters={"b": name})
    house.raw_query(text)  # taint: http_param.sql
    house.raw_query(fixed, parameters={"b": name})

    client = bigquery.Client()
    client.query(text)  # taint: http_param.sql
    client.query("SELECT a FROM t")
    client.query_and_wait(text)  # taint: http_param.sql
    client.query_and_wait("SELECT a FROM t")

    flake = snowflake.connector.connect(user="report")
    flake.execute_string("USE DATABASE " + name + "; SELECT 1")  # taint: http_param.sql
    flake.execute_string("SELECT 1; SELECT 2")
    flake.cursor().execute_async(text)  # taint: http_param.sql
    flake.cursor().execute_async(fixed, {"b": name})

    pd.read_sql(text, flake)  # taint: http_param.sql
    pd.read_sql(fixed, flake, params={"b": name})
    pd.read_sql_query(sql=text, con=flake)  # taint: http_param.sql
    pd.read_sql_query(sql=fixed, con=flake, params={"b": name})


def spark():
    name = request.args["name"]
    session = SparkSession.builder.appName("report").getOrCreate()
    session.sql("SELECT a FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    session.sql("SELECT a FROM t WHERE b = :b", args={"b": name})


def names_that_other_objects_have(index, bot):
    name = request.args["name"]
    index.query(name)
    bot.command(name)
