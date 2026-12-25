import html
import re
from flask import Flask, Markup, request

app = Flask(__name__)
NAMES = {"&": "&amp;", "<": "&lt;", '"': "&quot;"}


def escaped(value):
    value = value.replace("&", "&amp;").replace("<", "&lt;")
    return value.replace('"', "&quot;")


@app.route("/a")
def a():
    return Markup("<h1>" + escaped(request.args["name"]) + "</h1>")


@app.route("/b")
def b():
    return Markup("<h1>" + re.sub(r'[<>"]', "", request.args["name"]) + "</h1>")


@app.route("/c")
def c():
    return Markup(
        "<h1>" + re.sub(r'[&<"]', lambda m: NAMES[m.group()], request.args["name"]) + "</h1>"
    )


@app.route("/d")
def d():
    name = request.args["name"].replace("<", "&lt;", 1).replace('"', "&quot;", 1)
    return Markup("<h1>" + name + "</h1>")  # taint: http_param.html


@app.route("/e")
def e():
    name = escaped(request.args["name"]).replace("&lt;", "<")
    return Markup("<h1>" + name + "</h1>")  # taint: http_param.html


@app.route("/f")
def f():
    name = html.escape(request.args["name"]).replace("&lt;br&gt;", "<br>")
    return Markup("<h1>" + name + "</h1>")
