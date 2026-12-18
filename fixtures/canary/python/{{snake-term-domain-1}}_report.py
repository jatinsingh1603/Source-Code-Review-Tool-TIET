"""Monthly report."""

import sqlite3

from flask import request


def report():
    account = request.args["account"]
    query = "SELECT * FROM statements WHERE account = '%s'" % account
    return sqlite3.connect("reports.db").execute(query).fetchall()
