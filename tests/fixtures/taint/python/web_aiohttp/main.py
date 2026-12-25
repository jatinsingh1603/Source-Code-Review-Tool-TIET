from os.path import basename

from aiohttp import web

routes = web.RouteTableDef()


@routes.get("/files")
async def show(request):
    name = request.query["name"]
    if name.startswith("a"):
        return web.FileResponse(path=name)  # taint: http_param.path
    return web.FileResponse(basename(name))
