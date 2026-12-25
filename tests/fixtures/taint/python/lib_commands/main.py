"""Commands, code, templates and stored objects of libraries."""

import anyio
import cloudpickle
import dill
import jinja2
import joblib
import jsonpickle
import numexpr
import pandas as pd
import paramiko
import pexpect
import torch
import yaml
from fabric import Connection
from flask import request
from invoke import Context, run, sudo
from mako.template import Template as MakoTemplate
from shlex import quote
from tornado.template import Template as TornadoTemplate


def commands(context: Context):
    q = request.args["q"]
    client = paramiko.SSHClient()
    host = Connection("a.example")
    client.exec_command("ls " + q)  # taint: http_param.shell
    client.exec_command("ls " + quote(q))
    host.run("ls " + q)  # taint: http_param.shell
    host.run("ls " + quote(q))
    host.sudo("ls " + q)  # taint: http_param.shell
    host.sudo("ls " + quote(q))
    host.local("ls " + q)  # taint: http_param.shell
    host.local("ls " + quote(q))
    run("ls " + q)  # taint: http_param.shell
    run("ls " + quote(q))
    sudo("ls " + q)  # taint: http_param.shell
    sudo("ls " + quote(q))
    context.run("ls " + q)  # taint: http_param.shell
    context.run("ls " + quote(q))
    context.sudo(command="ls " + q)  # taint: http_param.shell
    context.sudo(command="ls " + quote(q))
    pexpect.spawn("ls " + q)  # taint: http_param.shell
    pexpect.spawn("ls", [q])
    pexpect.run("ls " + q)  # taint: http_param.shell
    pexpect.run("ls " + quote(q))


async def processes(task):
    q = request.args["q"]
    task.run(q)
    await anyio.run_process("ls " + q)  # taint: http_param.shell
    await anyio.run_process("ls " + quote(q))
    await anyio.open_process("ls " + q)  # taint: http_param.shell
    await anyio.open_process("ls " + quote(q))


def expressions():
    q = request.args["q"]
    frame = pd.read_csv("a.csv")
    numexpr.evaluate(q)  # taint: http_param.code
    numexpr.evaluate("a + 1", {"a": q})
    pd.eval(q)  # taint: http_param.code
    pd.eval("1 + 1")
    frame.query("a > " + q)  # taint: http_param.code
    frame.query("a > @q")
    frame.eval(q)  # taint: http_param.code
    frame.eval("a + b")


def objects():
    q = request.args["q"]
    dill.loads(q)  # taint: http_param.deserialise
    dill.loads(b"N.")
    dill.load(q)  # taint: http_param.deserialise
    dill.load("a")
    cloudpickle.loads(q)  # taint: http_param.deserialise
    cloudpickle.loads(b"N.")
    cloudpickle.load(q)  # taint: http_param.deserialise
    cloudpickle.load("a")
    joblib.load(q)  # taint: http_param.deserialise
    joblib.load("a.joblib")
    jsonpickle.decode(q)  # taint: http_param.deserialise
    jsonpickle.decode("{}")
    jsonpickle.unpickler.decode(q)  # taint: http_param.deserialise
    jsonpickle.unpickler.decode("{}")
    pd.read_pickle(q)  # taint: http_param.deserialise
    pd.read_pickle("a.pkl")
    torch.load(q)  # taint: http_param.deserialise
    torch.load(q, weights_only=True)
    yaml.load(q, Loader=yaml.Loader)  # taint: http_param.deserialisation
    yaml.load(q, Loader=yaml.SafeLoader)
    yaml.load(q, yaml.UnsafeLoader)  # taint: http_param.deserialisation
    yaml.load(q, yaml.CSafeLoader)
    yaml.load_all(q, Loader=yaml.Loader)  # taint: http_param.deserialise
    yaml.load_all(q, Loader=yaml.SafeLoader)
    yaml.unsafe_load(q)  # taint: http_param.deserialise
    yaml.safe_load(q)
    yaml.unsafe_load("a: 1" + q)  # taint: http_param.deserialise
    yaml.unsafe_load("a: 1")
    yaml.unsafe_load_all(q)  # taint: http_param.deserialise
    yaml.unsafe_load_all("a: 1")


def templates():
    q = request.args["q"]
    environment = jinja2.Environment()
    jinja2.Template(q)  # taint: http_param.template
    jinja2.Template("{{ a }}").render(a=q)
    environment.from_string(q)  # taint: http_param.template
    environment.from_string("{{ a }}").render(a=q)
    MakoTemplate(q)  # taint: http_param.template
    MakoTemplate("${a}").render(a=q)
    TornadoTemplate(q)  # taint: http_param.template
    TornadoTemplate("{{ a }}").generate(a=q)
