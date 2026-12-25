import os
import sys
from pathlib import Path
from urllib.parse import unquote
from flask import Flask, request, abort

app = Flask(__name__)
BASE = "/data"
KINDS = {"daily", "weekly"}


@app.route("/a")
def a():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    if not p.startswith(BASE + os.sep):
        abort(400)
    return open(p).read()


@app.route("/b")
def b():
    p = (Path(BASE) / request.args["f"]).resolve()
    if not p.is_relative_to(BASE):
        abort(400)
    return open(p).read()


@app.route("/c")
def c():
    p = os.path.join(BASE, request.args["f"])
    if not p.startswith("/data/"):
        abort(400)
    return open(p).read()  # taint: http_param.path


@app.route("/d")
def d():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    if not p.startswith(f"{BASE}/"):
        return "no", 400
    return open(p).read()


@app.route("/e")
def e():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    if not p.startswith(BASE + os.sep):
        app.logger.warning("outside")
    return open(p).read()  # taint: http_param.path


@app.route("/f")
def f():
    p = unquote(os.path.realpath(os.path.join(BASE, request.args["f"])))
    if not p.startswith("/data/"):
        abort(400)
    return open(p).read()  # taint: http_param.path


@app.route("/g")
def g():
    return open(inside(request.args["f"])).read()


def inside(name):
    p = os.path.realpath(os.path.join(BASE, name))
    if not p.startswith(BASE + os.sep):
        raise ValueError
    return p


@app.route("/h")
def h():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    start = request.args["start"] + "/"
    if not p.startswith(start):
        abort(400)
    return open(p).read()  # taint: http_param.path


@app.route("/i")
def i():
    kind = request.args["kind"]
    if kind not in KINDS:
        sys.exit(1)
    os.system("report " + kind)
    ok = kind == "x" or sys.exit(2)
    os.system("report " + request.args["name"])  # taint: http_param.shell
