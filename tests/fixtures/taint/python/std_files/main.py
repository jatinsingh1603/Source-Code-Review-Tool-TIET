"""Files and stored objects of the standard library."""

import codecs
import glob
import io
import linecache
import marshal
import os
import pickle
import shelve
import shutil
import tarfile
from os.path import basename
from pathlib import Path

from flask import request

ROOT = Path("/srv/files")


def files():
    q = request.args["q"]
    open("/srv/" + q)  # taint: http_param.path
    open("/srv/" + basename(q))
    io.open("/srv/" + q)  # taint: http_param.path
    io.open("/srv/" + basename(q))
    os.open("/srv/" + q, os.O_RDONLY)  # taint: http_param.path
    os.open("/srv/" + basename(q), os.O_RDONLY)
    codecs.open("/srv/" + q)  # taint: http_param.path
    codecs.open("/srv/" + basename(q))
    os.remove("/srv/" + q)  # taint: http_param.path
    os.remove("/srv/" + basename(q))
    os.unlink("/srv/" + q)  # taint: http_param.path
    os.unlink("/srv/" + basename(q))
    os.rmdir("/srv/" + q)  # taint: http_param.path
    os.rmdir("/srv/" + basename(q))
    os.removedirs("/srv/" + q)  # taint: http_param.path
    os.removedirs("/srv/" + basename(q))
    os.mkdir("/srv/" + q)  # taint: http_param.path
    os.mkdir("/srv/" + basename(q))
    os.makedirs("/srv/" + q)  # taint: http_param.path
    os.makedirs("/srv/" + basename(q))
    os.listdir("/srv/" + q)  # taint: http_param.path
    os.listdir("/srv/" + basename(q))
    os.scandir("/srv/" + q)  # taint: http_param.path
    os.scandir("/srv/" + basename(q))
    os.walk("/srv/" + q)  # taint: http_param.path
    os.walk("/srv/" + basename(q))
    os.chmod("/srv/" + q, 0o600)  # taint: http_param.path
    os.chmod("/srv/" + basename(q), 0o600)
    os.chown("/srv/" + q, 1, 1)  # taint: http_param.path
    os.chown("/srv/" + basename(q), 1, 1)
    os.truncate("/srv/" + q, 0)  # taint: http_param.path
    os.truncate("/srv/" + basename(q), 0)
    os.utime("/srv/" + q)  # taint: http_param.path
    os.utime("/srv/" + basename(q))
    shutil.rmtree("/srv/" + q)  # taint: http_param.path
    shutil.rmtree("/srv/" + basename(q))
    tarfile.open("/srv/" + q)  # taint: http_param.path
    tarfile.open("/srv/" + basename(q))
    glob.glob("/srv/" + q)  # taint: http_param.path
    glob.glob("/srv/" + basename(q))
    glob.iglob("/srv/" + q)  # taint: http_param.path
    glob.iglob("/srv/" + basename(q))
    linecache.getline("/srv/" + q, 1)  # taint: http_param.path
    linecache.getline("/srv/" + basename(q), 1)
    open(file=q)  # taint: http_param.path
    open(file="a.txt")


def from_one_to_another():
    q = request.args["q"]
    os.rename("a", q)  # taint: http_param.path
    os.rename("a", basename(q))
    os.renames("a", q)  # taint: http_param.path
    os.renames("a", basename(q))
    os.replace("a", q)  # taint: http_param.path
    os.replace("a", basename(q))
    os.symlink("a", q)  # taint: http_param.path
    os.symlink("a", basename(q))
    os.link("a", q)  # taint: http_param.path
    os.link("a", basename(q))
    shutil.copy("a", q)  # taint: http_param.path
    shutil.copy("a", basename(q))
    shutil.copy2("a", q)  # taint: http_param.path
    shutil.copy2("a", basename(q))
    shutil.copyfile("a", q)  # taint: http_param.path
    shutil.copyfile("a", basename(q))
    shutil.copytree("a", q)  # taint: http_param.path
    shutil.copytree("a", basename(q))
    shutil.move("a", q)  # taint: http_param.path
    shutil.move("a", basename(q))
    shutil.unpack_archive("a", q)  # taint: http_param.path
    shutil.unpack_archive("a", basename(q))
    shutil.make_archive(q, "zip", "a")  # taint: http_param.path
    shutil.make_archive("a", "zip", "a")


def paths():
    q = request.args["q"]
    path = ROOT / q
    fixed = ROOT / "a.txt"
    Path(q).read_text()  # taint: http_param.path
    Path(basename(q)).read_text()
    path.read_bytes()  # taint: http_param.path
    fixed.read_bytes()
    path.write_text("a")  # taint: http_param.path
    fixed.write_text(q)
    path.write_bytes(b"a")  # taint: http_param.path
    fixed.write_bytes(q.encode())
    path.iterdir()  # taint: http_param.path
    fixed.iterdir()
    path.unlink()  # taint: http_param.path
    fixed.unlink()
    path.open()  # taint: http_param.path
    fixed.open()
    path.mkdir()  # taint: http_param.path
    fixed.mkdir()
    path.rmdir()  # taint: http_param.path
    fixed.rmdir()
    path.touch()  # taint: http_param.path
    fixed.touch()
    path.chmod(0o600)  # taint: http_param.path
    fixed.chmod(0o600)
    path.glob("*")  # taint: http_param.path
    fixed.glob("*")
    path.rglob("*")  # taint: http_param.path
    fixed.rglob("*")
    path.rename("a")  # taint: http_param.path
    fixed.rename("a")
    path.replace("a")  # taint: http_param.path
    fixed.replace("a")
    path.symlink_to("a")  # taint: http_param.path
    fixed.symlink_to("a")
    (ROOT / "old" / q).resolve().open()  # taint: http_param.path
    (ROOT / "old" / basename(q)).resolve().open()


def names_and_texts(door):
    q = request.args["q"]
    Path(q).parent.mkdir()  # taint: http_param.path
    Path(q).name.replace(" ", "_")
    door.open(q)


def objects():
    q = request.args["q"]
    pickle.loads(q.encode())  # taint: http_param.deserialise
    pickle.loads(b"N.")
    pickle.load(io.BytesIO(q.encode()))  # taint: http_param.deserialise
    pickle.load(io.BytesIO(b"N."))
    pickle.Unpickler(io.BytesIO(q.encode())).load()  # taint: http_param.deserialise
    pickle.Unpickler(io.BytesIO(b"N.")).load()
    marshal.loads(q.encode())  # taint: http_param.deserialise
    marshal.loads(b"N")
    marshal.load(io.BytesIO(q.encode()))  # taint: http_param.deserialise
    marshal.load(io.BytesIO(b"N"))
    shelve.open(q)  # taint: http_param.deserialise
    shelve.open("a.db")
