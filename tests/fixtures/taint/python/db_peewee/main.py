from flask import request
from peewee import SQL, Model, SqliteDatabase

db = SqliteDatabase("shop.db")


class Order(Model):
    class Meta:
        database = db


def orders():
    name = request.args["name"]
    text = "SELECT a FROM t WHERE b = '" + name + "'"
    db.execute_sql(text)  # taint: http_param.sql
    db.execute_sql("SELECT a FROM t WHERE b = ?", (name,))
    Order.raw(text)  # taint: http_param.sql
    Order.raw("SELECT a FROM t WHERE b = ?", name)
    Order.select().order_by(SQL(name))  # taint: http_param.sql
    Order.select().where(SQL("b = ?", [name]))
