from flask import request
from pony.orm import Database, Required, raw_sql, select

db = Database()


class Order(db.Entity):
    name = Required(str)


def orders():
    name = request.args["name"]
    Order.select_by_sql("SELECT * FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    Order.select_by_sql("SELECT * FROM t WHERE b = $name")
    Order.get_by_sql("SELECT * FROM t WHERE b = '" + name + "'")  # taint: http_param.sql
    Order.get_by_sql("SELECT * FROM t WHERE b = $name")
    select(o for o in Order).order_by(raw_sql(name))  # taint: http_param.sql
    select(o for o in Order).order_by(raw_sql("price"))
