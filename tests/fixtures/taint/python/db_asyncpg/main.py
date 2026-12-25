import asyncpg
from fastapi import FastAPI

app = FastAPI()


@app.get("/orders/{name}")
async def orders(name: str):
    connection = await asyncpg.connect(database="shop")
    text = "SELECT a FROM t WHERE b = '" + name + "'"
    await connection.fetch(text)  # taint: http_param.sql
    await connection.fetch("SELECT a FROM t WHERE b = $1", name)
    await connection.fetchrow(text)  # taint: http_param.sql
    await connection.fetchrow("SELECT a FROM t WHERE b = $1", name)
    await connection.fetchval(text)  # taint: http_param.sql
    await connection.fetchval("SELECT a FROM t WHERE b = $1", name)
    await connection.prepare(text)  # taint: http_param.sql
    statement = await connection.prepare("SELECT a FROM t WHERE b = $1")
    await statement.fetch(name)
    async for _ in connection.cursor(text):  # taint: http_param.sql
        pass
    async for _ in connection.cursor("SELECT a FROM t WHERE b = $1", name):
        pass
    await connection.copy_from_query(text, output="t.csv")  # taint: http_param.sql
    await connection.copy_from_query("SELECT a FROM t WHERE b = $1", name, output="t.csv")


@app.get("/pool/{name}")
async def pooled(name: str):
    pool = await asyncpg.create_pool(database="shop")
    async with pool.acquire() as connection:
        await connection.fetch("DELETE FROM t WHERE b = '" + name + "'")  # taint: http_param.sql


@app.get("/given/{name}")
async def given(name: str, connection: asyncpg.Connection, feed):
    await connection.fetch(query="SELECT " + name)  # taint: http_param.sql
    await feed.fetch(name)
