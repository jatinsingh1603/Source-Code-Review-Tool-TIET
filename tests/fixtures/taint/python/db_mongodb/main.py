from bson import ObjectId
from flask import request
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient

client = MongoClient()
db = client["shop"]
orders = db["orders"]


def by_filter():
    name = request.json["name"]
    orders.find({"name": name})  # taint: http_body.nosql
    orders.find({"name": str(name)})
    client.shop.orders.find(request.json)  # taint: http_body.nosql
    client.shop.orders.find({"name": {"$eq": name}})
    db.get_collection("orders").find(name)  # taint: http_body.nosql
    orders.find({"name": request.args["name"]})
    orders.find({"$where": "this.a == '" + request.args["name"] + "'"})  # taint: http_param.nosql
    orders.find_one({"name": name})  # taint: http_body.nosql
    orders.find_one({"_id": ObjectId(name)})
    orders.find_one_and_delete({"name": name})  # taint: http_body.nosql
    orders.find_one_and_delete({"name": str(name)})
    orders.find_one_and_replace({"name": name}, {})  # taint: http_body.nosql
    orders.find_one_and_replace({"name": str(name)}, {})
    orders.find_one_and_update({"name": name}, {})  # taint: http_body.nosql
    orders.find_one_and_update({"name": str(name)}, {})
    orders.find_raw_batches({"name": name})  # taint: http_body.nosql
    orders.find_raw_batches({"name": str(name)})


def changes():
    name = request.json["name"]
    orders.update_one({"name": name}, {"$set": {"a": 1}})  # taint: http_body.nosql
    orders.update_one({"a": 1}, {"$set": {"name": name}})
    orders.update_many(filter={"name": name}, update={})  # taint: http_body.nosql
    orders.update_many(filter={"a": 1}, update={"$set": {"name": name}})
    orders.replace_one({"name": name}, {})  # taint: http_body.nosql
    orders.replace_one({"a": 1}, {"name": name})
    orders.delete_one({"name": name})  # taint: http_body.nosql
    orders.delete_one({"name": str(name)})
    orders.delete_many({"name": name})  # taint: http_body.nosql
    orders.delete_many({"name": str(name)})


def totals():
    name = request.json["name"]
    orders.count_documents({"name": name})  # taint: http_body.nosql
    orders.count_documents({"name": str(name)})
    orders.distinct("price", {"name": name})  # taint: http_body.nosql
    orders.distinct("price", {"name": str(name)})
    orders.aggregate([{"$match": {"name": name}}])  # taint: http_body.nosql
    orders.aggregate([{"$match": {"a": 1}}, {"$limit": name}])


async def with_motor():
    name = request.json["name"]
    await AsyncIOMotorClient().shop.orders.find({"name": name}).to_list(5)  # taint: http_body.nosql


def part_of_a_text(title, bson_id):
    from bson.objectid import ObjectId as Id

    orders.find_one({"_id": Id(request.json["id"])})
    return title.find(request.json["name"])
