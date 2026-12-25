import json

from flask import (
    Markup,
    make_response,
    redirect,
    render_template_string,
    request,
    send_file,
    send_from_directory,
    stream_template_string,
)
from markupsafe import Markup as SafeMarkup
from markupsafe import escape
from os.path import basename


def answers():
    q = request.args["q"]
    render_template_string(q)  # taint: http_param.template
    render_template_string("{{ a }}", a=q)
    stream_template_string(q)  # taint: http_param.template
    stream_template_string("{{ a }}", a=q)
    Markup(q)  # taint: http_param.html
    Markup(escape(q))
    SafeMarkup(q)  # taint: http_param.html
    SafeMarkup(escape(q))
    make_response("<b>" + q)  # taint: http_param.html
    make_response("<b>" + escape(q))
    redirect(q)  # taint: http_param.redirect
    redirect("/found?q=" + q)
    send_file(q)  # taint: http_param.path
    send_file(basename(q))
    send_from_directory(q, "a.txt")  # taint: http_param.path
    send_from_directory("files", q)
