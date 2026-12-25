from django.http import HttpResponsePermanentRedirect, HttpResponseRedirect
from django.shortcuts import redirect
from django.template import Engine, Template
from django.utils.html import escape
from django.utils.safestring import mark_safe


def answers(request):
    q = request.GET["q"]
    mark_safe(q)  # taint: http_param.html
    mark_safe(escape(q))
    redirect(q)  # taint: http_param.redirect
    redirect("/found?q=" + q)
    HttpResponseRedirect(q)  # taint: http_param.redirect
    HttpResponseRedirect("/found?q=" + q)
    HttpResponsePermanentRedirect(q)  # taint: http_param.redirect
    HttpResponsePermanentRedirect("/found?q=" + q)
    Template(q)  # taint: http_param.template
    Template("{{ a }}")
    Engine().from_string(q)  # taint: http_param.template
    Engine().from_string("{{ a }}")
