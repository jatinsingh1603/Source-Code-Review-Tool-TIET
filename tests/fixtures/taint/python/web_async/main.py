from fastapi import FastAPI, responses
from html import escape
from os.path import basename
from starlette import responses as starlette

app = FastAPI()


@app.get("/a/{q}")
def show(q: str):
    size = len(q)
    responses.HTMLResponse(q)  # taint: http_param.html
    responses.HTMLResponse(escape(q))
    responses.RedirectResponse(q)  # taint: http_param.redirect
    responses.RedirectResponse("/a?q=" + q)
    responses.FileResponse(q)  # taint: http_param.path
    responses.FileResponse(basename(q))
    starlette.HTMLResponse(q)  # taint: http_param.html
    starlette.HTMLResponse(escape(q))
    starlette.RedirectResponse(q)  # taint: http_param.redirect
    starlette.RedirectResponse("/a?q=" + q)
    starlette.FileResponse(q)  # taint: http_param.path
    starlette.FileResponse(basename(q))
