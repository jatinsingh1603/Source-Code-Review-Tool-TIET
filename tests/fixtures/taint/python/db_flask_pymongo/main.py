from flask import Flask, request
from flask_pymongo import PyMongo

app = Flask(__name__)
mongo = PyMongo(app)


@app.route("/users/<name>")
def user(name):
    mongo.db.users.find(request.json)  # taint: http_body.nosql
    mongo.db.users.find_one_or_404({"name": request.json["name"]})  # taint: http_body.nosql
    return mongo.db.users.find_one_or_404({"name": name})
