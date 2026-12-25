import os
from pathlib import Path
from flask import Flask, request, abort

app = Flask(__name__)
BASE = "/data"


@app.route("/a")
def a():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    if os.path.commonpath([BASE, p]) != BASE:
        abort(400)
    return open(p).read()


@app.route("/b")
def b():
    p = os.path.abspath(os.path.join(BASE, request.args["f"]))
    if os.path.commonpath((p, BASE)) == BASE:
        return open(p).read()
    return "", 404


@app.route("/c")
def c():
    p = os.path.join(BASE, request.args["f"])
    if os.path.commonpath([BASE, p]) != BASE:
        abort(400)
    return open(p).read()  # taint: http_param.path


@app.route("/d")
def d():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    if os.path.commonprefix([BASE, p]) != BASE:
        abort(400)
    return open(p).read()  # taint: http_param.path


@app.route("/e")
def e():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    if os.path.relpath(p, BASE).startswith(".."):
        abort(400)
    return open(p).read()


@app.route("/f")
def f():
    p = (Path(BASE) / request.args["f"]).resolve()
    try:
        p.relative_to(BASE)
    except ValueError:
        abort(400)
    return open(p).read()


@app.route("/g")
def g():
    p = (Path(BASE) / request.args["f"]).resolve()
    if Path(BASE) not in p.parents:
        abort(400)
    return open(p).read()


@app.route("/h")
def h():
    p = (Path(BASE) / request.args["f"]).resolve()
    if p in Path(BASE).parents:
        abort(400)
    return open(p).read()  # taint: http_param.path


@app.route("/i")
def i():
    p = (Path(BASE) / request.args["f"]).resolve()
    try:
        p.relative_to(BASE)
    except ValueError:
        app.logger.warning("outside")
    return open(p).read()  # taint: http_param.path


@app.route("/j")
def j():
    p = Path(BASE) / request.args["f"]
    p.relative_to(BASE)
    return open(p).read()  # taint: http_param.path
