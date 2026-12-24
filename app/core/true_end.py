"""An answer that broke off half way must not look like a whole one.

An answer without a length (an export, made as it is sent) says where it ends with its last, empty piece. When the
application fails while it sends one, the server closes the connection without that piece, and whoever reads it sees
the break. Starlette's BaseHTTPMiddleware sends the piece all the same, and raises the failure only then: the
download counts as complete. TrueEndMiddleware is that class with this one thing changed. Every middleware of the app
that would extend BaseHTTPMiddleware extends this instead: a single one that does not closes the answer in order.
"""
from starlette.middleware.base import BaseHTTPMiddleware

_BROKE = "dockvault.answer_broke_off"


class _NotesABreak:
    """The application inside the middleware: notes in the scope that it failed after its answer had begun."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        under_way = False

        async def noted(message):
            nonlocal under_way
            if message["type"] == "http.response.start":
                under_way = True
            elif message["type"] == "http.response.body" and not message.get("more_body", False):
                under_way = False
            await send(message)
        try:
            await self.app(scope, receive, noted)
        except BaseException:
            if under_way:
                scope[_BROKE] = True
            raise


class TrueEndMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, dispatch=None):
        super().__init__(_NotesABreak(app), dispatch=dispatch)

    async def __call__(self, scope, receive, send):
        async def unless_it_broke_off(message):
            if (message["type"] == "http.response.body" and not message.get("more_body", False)
                    and scope.get(_BROKE)):
                return
            await send(message)
        await super().__call__(scope, receive, unless_it_broke_off)
