"""The class of every route of the web server: a route that ends has let its locks go, and an answer goes out without a
connection of the database (app/core/request_end.py).

It is a class, not a dependency or a middleware, for where it stands. A dependency's end runs after others have given
the loop back; a middleware runs after the session is closed; neither is inside the thread of a route that is not
``async``. ``api_router`` makes a router whose routes are of this class, and tests/test_request_end.py holds every route
of the app to it, also one that somebody adds to a router of their own."""
import functools
import inspect

from fastapi import APIRouter
from fastapi.routing import APIRoute

from app.core import lock_wait, request_end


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


async def _in_pieces(pieces, sessions):
    """The body ``pieces``, which the server asks for after the route ended (a download writes to the audit log at its
    end): its waits for a lock are its own as the route's are, and its locks go when it ends or is given up.

    ``sessions``: those of its own request, named here. A body whose client went away may stand until Python clears it
    away, in whatever request runs then: asked for at that moment, they would be that request's, and what it had
    written and not yet committed would be rolled back."""
    try:
        while True:
            try:
                piece = await lock_wait.alone(anext(pieces))
            except StopAsyncIteration:
                return
            yield piece
    finally:
        try:
            await lock_wait.alone(pieces.aclose())
        finally:
            request_end.let_go(sessions)


class Route(APIRoute):
    def __init__(self, path, endpoint, **kwargs):
        if not any(map(inspect.iscoroutinefunction, (endpoint, inspect.unwrap(endpoint)))):
            endpoint = _lets_go_in_its_thread(endpoint)
        super().__init__(path, endpoint, **kwargs)

    def get_route_handler(self):
        answer = super().get_route_handler()
        left_out = getattr(self.endpoint, "holds_the_loop", False)

        async def run(request):
            request_end.begin()
            try:
                response = await (answer(request) if left_out else lock_wait.alone(answer(request)))
            finally:
                request_end.let_go()        # nothing is awaited between the route's end and this
            if inspect.isasyncgen(getattr(response, "body_iterator", None)):
                response.body_iterator = _in_pieces(response.body_iterator, request_end.noted())
            elif not hasattr(response, "body_iterator"):
                request_end.give_back()
            return response
        return run


def api_router(**kwargs) -> APIRouter:
    return APIRouter(route_class=Route, **kwargs)
