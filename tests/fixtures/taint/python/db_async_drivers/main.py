import aiosqlite
import databases
from fastapi import FastAPI

app = FastAPI()
store = databases.Database("sqlite:///shop.db")


@app.get("/sqlite/{name}")
async def sqlite(name: str):
    async with aiosqlite.connect("shop.db") as db:
        text = "SELECT a FROM t WHERE b = '" + name + "'"
        await db.execute_fetchall(text)  # taint: http_param.sql
        await db.execute_fetchall("SELECT a FROM t WHERE b = ?", (name,))
        await db.execute_insert("INSERT INTO " + name + " VALUES (1)")  # taint: http_param.sql
        await db.execute_insert("INSERT INTO t VALUES (?)", (name,))
        await db.executescript("DELETE FROM " + name)  # taint: http_param.sql


@app.get("/databases/{name}")
async def with_databases(name: str):
    text = f"SELECT a FROM t WHERE b = '{name}'"
    await store.fetch_all(query=text)  # taint: http_param.sql
    await store.fetch_all(query="SELECT a FROM t WHERE b = :b", values={"b": name})
    await store.fetch_one(text)  # taint: http_param.sql
    await store.fetch_one("SELECT a FROM t WHERE b = :b", {"b": name})
    await store.fetch_val(text)  # taint: http_param.sql
    await store.fetch_val("SELECT a FROM t WHERE b = :b", {"b": name})
    async for _ in store.iterate(text):  # taint: http_param.sql
        pass
    async for _ in store.iterate("SELECT a FROM t WHERE b = :b", {"b": name}):
        pass
