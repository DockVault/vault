"""An answer that broke off half way must not look like a whole one.

An answer without a length (an export, made as it is sent) says where it ends with its last, empty piece. When the
application fails while it sends one, the server closes the connection without that piece, and whoever reads it sees
the break. Starlette's BaseHTTPMiddleware sends the piece all the same, and raises the failure only then: the
download counts as complete. TrueEndMiddleware is that class with this one thing changed. Every middleware of the app
that would extend BaseHTTPMiddleware extends this instead: a single one that does not closes the answer in order.

And a client that left before its answer began is no failure of the server. A request whose body never came whole, or a
file of the page that was held to be read (app/core/response_tripwire.py) and about to go out, ends then without any
answer: BaseHTTPMiddleware raises "No response returned", which stood in the log as an unhandled error each time
somebody left a page while it was still sending or loading. Such a request ends with an answer nobody reads
(CLIENT_LEFT). Where the client is still there, a missing answer is a failure as before.
"""
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

_BROKE = "dockvault.answer_broke_off"
_LEFT = "dockvault.client_left"
CLIENT_LEFT = 499        # what web servers note for it; the server sends nothing of it to a client that left


class _NotesABreak:
    """The application inside the middleware: notes in the scope that it failed after its answer had begun, or that it
    ended without a failure and its client had gone."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        under_way = left = False

        async def heard():
            nonlocal left
            message = await receive()
            left = left or message["type"] == "http.disconnect"
            return message

        async def noted(message):
            nonlocal under_way
            if message["type"] == "http.response.start":
                under_way = True
            elif message["type"] == "http.response.body" and not message.get("more_body", False):
                under_way = False
            await send(message)
        try:
            await self.app(scope, heard, noted)
        except BaseException:
            scope.pop(_LEFT, None)                       # noted by one further in, whose request ended well
            if under_way:
                scope[_BROKE] = True
            raise
        if left:
            scope[_LEFT] = True


class TrueEndMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, dispatch=None):
        super().__init__(_NotesABreak(app), dispatch=dispatch)
        its_own = self.dispatch_func

        async def dispatched(request, call_next):
            async def answered(request):
                try:
                    return await call_next(request)
                except RuntimeError:                     # after an end without a failure: there was no answer
                    if request.scope.get(_LEFT):
                        return Response(status_code=CLIENT_LEFT)
                    raise
            return await its_own(request, answered)
        self.dispatch_func = dispatched

    async def __call__(self, scope, receive, send):
        async def unless_it_broke_off(message):
            if (message["type"] == "http.response.body" and not message.get("more_body", False)
                    and scope.get(_BROKE)):
                return
            await send(message)
        await super().__call__(scope, receive, unless_it_broke_off)
