"""One analysed project for the checks of model answers; the stages run once per module."""

import pytest

from tests.support.evidence_scan import Analysed, analysed

PROJECT = {
    "app.py": """\
import html
import shlex
import subprocess
from flask import request

ALLOWED = {"name", "city"}


def people(cursor):
    name = request.args["name"]
    shown = html.escape(name)
    quoted = shlex.quote(name)
    cursor.execute("SELECT * FROM people WHERE name = '" + shown + "'")  # made safe by clean_sql
    return quoted


def listing(folder):
    quoted = shlex.quote(folder)
    subprocess.run("ls " + quoted, shell=True)


def sometimes(folder, careful):
    if careful:
        folder = shlex.quote(folder)
    subprocess.run("du " + folder, shell=True)


def column_of(cursor, column):
    if column not in ALLOWED:
        raise ValueError("column")
    cursor.execute("SELECT " + column + " FROM people")


def logged(cursor, column, verbose):
    if len(verbose) > 3:
        print(verbose)
    cursor.execute("SELECT " + column + " FROM towns")


def refuse(value):
    if not value.isalnum():
        raise ValueError("bad")
    return value


def shorten(value):
    return value.replace("x", "")


def refused(cursor):
    town = request.args["town"]
    refuse(town)
    cursor.execute("SELECT * FROM people WHERE town = '" + town + "'")


def swallowed(cursor):
    street = request.args["street"]
    try:
        refuse(street)
    except ValueError:
        pass
    cursor.execute("SELECT * FROM people WHERE street = '" + street + "'")


def shortened(cursor):
    city = shorten(request.args["city"])
    cursor.execute("SELECT * FROM people WHERE city = '" + city + "'")


def count_lines():
    path = request.args["path"]
    subprocess.run("wc " + path, shell=True)


def digest(value):
    import hashlib

    return hashlib.md5(value.encode()).hexdigest()
""",
    "web.js": """\
const { exec } = require('child_process');
const express = require('express');
const app = express();

app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec('ping -c 1 ' + host);
  res.end();
});

app.get('/look', (req, res) => {
  const host = req.query.host;
  if (!/^[a-z.]+$/.test(host)) {
    return res.status(400).end();
  }
  exec('nslookup ' + host);
  res.end();
});
""",
    "Dao.java": """\
package shop;

import java.sql.Connection;
import java.sql.Statement;

public class Dao {
  public void find(Connection link, String name) throws Exception {
    Statement statement = link.createStatement();
    statement.executeQuery("SELECT * FROM t WHERE name = '" + escapeSql(name) + "'");
  }
}
""",
    "page.php": """\
<?php
$name = $_GET['name'];
system("ls " . $name);
system("du " . cleaned($name));
""",
    "NotesController.cs": """\
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class NotesController : Controller
{
    private readonly SqlConnection _db;

    public object Find(string name)
    {
        var command = new SqlCommand("SELECT * FROM notes WHERE name = '" + name + "'", _db);
        return command.ExecuteScalar();
    }
}
""",
    "page.rb": """\
def show(params)
  name = params[:name]
  system("ls " + name)
  system("du " + cleaned(name))
end
""",
}


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Analysed:
    return analysed(tmp_path_factory.mktemp("verify") / "project", PROJECT)
