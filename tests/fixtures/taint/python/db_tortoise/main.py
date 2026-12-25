from fastapi import FastAPI
from tortoise import Tortoise, fields
from tortoise.expressions import RawSQL
from tortoise.models import Model

app = FastAPI()


class Order(Model):
    id = fields.IntField(primary_key=True)


@app.get("/orders/{name}")
async def orders(name: str):
    text = "SELECT a FROM t WHERE b = '" + name + "'"
    connection = Tortoise.get_connection("default")
    await connection.execute_query(text)  # taint: http_param.sql
    await connection.execute_query("SELECT a FROM t WHERE b = ?", [name])
    await connection.execute_query_dict(text)  # taint: http_param.sql
    await connection.execute_query_dict("SELECT a FROM t WHERE b = ?", [name])
    await connection.execute_script("DELETE FROM " + name)  # taint: http_param.sql
    await connection.execute_script("DELETE FROM t")
    text = "INSERT INTO " + name + " VALUES (1)"
    await connection.execute_insert(text, [])  # taint: http_param.sql
    await connection.execute_insert("INSERT INTO t VALUES (?)", [name])
    await Order.raw(text)  # taint: http_param.sql
    await Order.raw("SELECT a FROM t")
    await Order.annotate(a=RawSQL("sum(" + name + ")"))  # taint: http_param.sql
    await Order.annotate(a=RawSQL("sum(price)"))
