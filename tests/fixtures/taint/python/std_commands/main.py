"""Commands and code of the standard library: the marked call and the same one without the value."""

import asyncio
import code
import importlib
import os
import pty
import runpy
import subprocess
import timeit
from shlex import quote

from flask import request


def commands():
    q = request.args["q"]
    os.system("ls " + q)  # taint: http_param.shell
    os.system("ls " + quote(q))
    os.popen("ls " + q)  # taint: http_param.shell
    os.popen("ls " + quote(q))
    subprocess.run("ls " + q, shell=True)  # taint: http_param.shell
    subprocess.run("ls " + quote(q), shell=True)
    subprocess.run(args="ls " + q, shell=True)  # taint: http_param.shell
    subprocess.run(args="ls", input=q)
    subprocess.call("ls " + q, shell=True)  # taint: http_param.shell
    subprocess.call("ls " + quote(q), shell=True)
    subprocess.Popen("ls " + q, shell=True)  # taint: http_param.shell
    subprocess.Popen("ls " + quote(q), shell=True)
    subprocess.check_output("ls " + q, shell=True)  # taint: http_param.shell
    subprocess.check_output("ls " + quote(q), shell=True)
    subprocess.check_call("ls " + q, shell=True)  # taint: http_param.shell
    subprocess.check_call("ls " + quote(q), shell=True)
    subprocess.getoutput("ls " + q)  # taint: http_param.shell
    subprocess.getoutput("ls " + quote(q))
    subprocess.getstatusoutput("ls " + q)  # taint: http_param.shell
    subprocess.getstatusoutput("ls " + quote(q))
    os.startfile(q)  # taint: http_param.shell
    os.startfile("report.pdf")
    pty.spawn(["sh", "-c", q])  # taint: http_param.shell
    pty.spawn("sh")


def programs():
    q = request.args["q"]
    os.execl(q, "a")  # taint: http_param.shell
    os.execl("ls", q)
    os.execle(q, "a", {})  # taint: http_param.shell
    os.execle("ls", q, {})
    os.execlp(q, "a")  # taint: http_param.shell
    os.execlp("ls", q)
    os.execlpe(q, "a", {})  # taint: http_param.shell
    os.execlpe("ls", q, {})
    os.execv(q, ["a"])  # taint: http_param.shell
    os.execv("ls", ["ls", q])
    os.execve(q, ["a"], {})  # taint: http_param.shell
    os.execve("ls", ["ls", q], {})
    os.execvp(q, ["a"])  # taint: http_param.shell
    os.execvp("ls", ["ls", q])
    os.execvpe(q, ["a"], {})  # taint: http_param.shell
    os.execvpe("ls", ["ls", q], {})
    os.posix_spawn(q, ["a"], {})  # taint: http_param.shell
    os.posix_spawn("ls", ["ls", q], {})
    os.posix_spawnp(q, ["a"], {})  # taint: http_param.shell
    os.posix_spawnp("ls", ["ls", q], {})
    os.spawnl(os.P_WAIT, q, "a")  # taint: http_param.shell
    os.spawnl(os.P_WAIT, "ls", q)
    os.spawnle(os.P_WAIT, q, "a", {})  # taint: http_param.shell
    os.spawnle(os.P_WAIT, "ls", q, {})
    os.spawnlp(os.P_WAIT, q, "a")  # taint: http_param.shell
    os.spawnlp(os.P_WAIT, "ls", q)
    os.spawnlpe(os.P_WAIT, q, "a", {})  # taint: http_param.shell
    os.spawnlpe(os.P_WAIT, "ls", q, {})
    os.spawnv(os.P_WAIT, q, ["a"])  # taint: http_param.shell
    os.spawnv(os.P_WAIT, "ls", ["ls", q])
    os.spawnve(os.P_WAIT, q, ["a"], {})  # taint: http_param.shell
    os.spawnve(os.P_WAIT, "ls", ["ls", q], {})
    os.spawnvp(os.P_WAIT, q, ["a"])  # taint: http_param.shell
    os.spawnvp(os.P_WAIT, "ls", ["ls", q])
    os.spawnvpe(os.P_WAIT, q, ["a"], {})  # taint: http_param.shell
    os.spawnvpe(os.P_WAIT, "ls", ["ls", q], {})


async def with_asyncio(protocol):
    q = request.args["q"]
    loop = asyncio.get_running_loop()
    await asyncio.create_subprocess_shell("ls " + q)  # taint: http_param.shell
    await asyncio.create_subprocess_shell("ls " + quote(q))
    await asyncio.create_subprocess_exec(q, "-l")  # taint: http_param.shell
    await asyncio.create_subprocess_exec("ls", q)
    await loop.subprocess_shell(protocol, "ls " + q)  # taint: http_param.shell
    await loop.subprocess_shell(protocol, "ls")
    await loop.subprocess_exec(protocol, q)  # taint: http_param.shell
    await loop.subprocess_exec(protocol, "ls", q)


def code_of_the_request():
    q = request.args["q"]
    eval(q)  # taint: http_param.code
    eval("1 + 1", {"q": q})
    exec(q)  # taint: http_param.code
    exec("print(q)", {"q": q})
    compile(q, "a.py", "exec")  # taint: http_param.code
    compile("1", q, "exec")
    __import__(q)  # taint: http_param.code
    __import__("json")
    importlib.import_module(q)  # taint: http_param.code
    importlib.import_module("json")
    runpy.run_path(q)  # taint: http_param.code
    runpy.run_path("job.py", {"q": q})
    runpy.run_module(q)  # taint: http_param.code
    runpy.run_module("job", {"q": q})
    timeit.timeit(q)  # taint: http_param.code
    timeit.timeit("1", globals={"q": q})
    timeit.repeat(stmt=q)  # taint: http_param.code
    timeit.repeat(stmt="1", globals={"q": q})
    code.InteractiveInterpreter().runsource(q)  # taint: http_param.code
    code.InteractiveInterpreter({"q": q}).runsource("q")
