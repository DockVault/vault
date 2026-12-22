"""The class of every route of the web server: a route that ends has let its locks go (app/core/request_end.py).

It is a class, not a dependency or a middleware, for where it stands. A dependency's end runs after others have given
the loop back; a middleware runs after the session is closed; neither is inside the thread of a route that is not
``async``. ``api_router`` makes a router whose routes are of this class, and tests/test_request_end.py holds every route
of the app to it, also one that somebody adds to a router of their own."""
import functools
import inspect

from fastapi import APIRouter
from fastapi.routing import APIRoute

from app.core import request_end


def _lets_go_in_its_thread(endpoint):
    """``endpoint``, which runs in a worker thread, letting its locks go there: between the end of the thread and the
    request's next step on the loop, another request may already run."""
    @functools.wraps(endpoint)
    def run(*args, **kwargs):
        try:
            return endpoint(*args, **kwargs)
        finally:
            request_end.let_go()
    return run


class Route(APIRoute):
    def __init__(self, path, endpoint, **kwargs):
        if not any(map(inspect.iscoroutinefunction, (endpoint, inspect.unwrap(endpoint)))):
            endpoint = _lets_go_in_its_thread(endpoint)
        super().__init__(path, endpoint, **kwargs)

    def get_route_handler(self):
        answer = super().get_route_handler()

        async def run(request):
            request_end.begin()
            try:
                return await answer(request)
            finally:
                request_end.let_go()        # nothing is awaited between the route's end and this
        return run


def api_router(**kwargs) -> APIRouter:
    return APIRouter(route_class=Route, **kwargs)
