"""What the tests of links from a terminal share: a request as curl or wget sends it, and a stand-in for Redis."""
import asyncio
import base64

from starlette.datastructures import Headers

from _async_run import run_coroutine


def basic(password, user="link") -> dict:
    """The header of ``curl -u link`` once the password was typed; ``password`` as text or as bytes."""
    typed = password if isinstance(password, bytes) else password.encode()
    return {"authorization": "Basic " + base64.b64encode(user.encode() + b":" + typed).decode()}


class Request:
    """The parts of a request the routes read. ``body`` arrives in the pieces given; ``read`` says whether it was."""

    def __init__(self, body=b"", headers=None, address="192.0.2.10"):
        self.headers = Headers(headers or {})
        self.pieces = [body] if isinstance(body, bytes) else body
        self.address, self.read, self.first_taken = address, False, False

    async def stream(self):
        self.read = True
        for piece in self.pieces:
            if isinstance(piece, BaseException):
                raise piece
            if callable(piece):
                piece = piece()
            await asyncio.sleep(0)
            yield piece

    async def body(self):
        return b"".join([piece async for piece in self.stream()])

    async def is_disconnected(self):
        return False

    async def receive(self):
        """The first of the body, asked for before a refusal; a sender without one sends nothing, ever."""
        self.first_taken = True
        if not self.pieces:
            await asyncio.Event().wait()
        return {"type": "http.request", "body": self.pieces[0], "more_body": len(self.pieces) > 1}


class Redis:
    """The commands the links use: a value a key (a download's grant), and a hash a key (the wrong passwords)."""

    def __init__(self):
        self.values, self.hashes = {}, {}

    def set(self, key, value, ex=None, nx=False):
        self.values[key] = value.encode()
        return True

    def get(self, key):
        return self.values.get(key)

    def delete(self, key):
        return 1 if self.values.pop(key, None) is not None else 0

    def hvals(self, key):
        return [str(n).encode() for n in self.hashes.get(key, {}).values()]

    def hdel(self, key, field):
        self.hashes.get(key, {}).pop(field, None)

    def pipeline(self):
        redis = self

        class Pipeline:
            def __init__(self):
                self.steps = []

            def hincrby(self, key, field, by):
                def step():
                    fields = redis.hashes.setdefault(key, {})
                    fields[field] = fields.get(field, 0) + by
                self.steps.append(step)

            def expire(self, key, seconds, nx=False):
                self.steps.append(lambda: True)

            def hvals(self, key):
                self.steps.append(lambda: redis.hvals(key))

            def execute(self):
                return [step() for step in self.steps]
        return Pipeline()

    @property
    def wrong(self):
        return sum(n for counts in self.hashes.values() for n in counts.values())


class Untouched:
    """A database session that nothing may ask."""

    def __getattr__(self, name):
        raise AssertionError(f"the database was asked ({name})")


def line(answer) -> str:
    """The one line of a plain-text answer, held to its form."""
    assert answer.headers["content-type"] == "text/plain; charset=utf-8"
    assert answer.headers["cache-control"] == "no-store"
    text = answer.body.decode()
    assert text.endswith("\n") and text.count("\n") == 1 and "\r" not in text, text
    return text[:-1]


def sent(answer) -> bytes:
    """The bytes of a streamed answer."""
    async def read():
        return b"".join([piece async for piece in answer.body_iterator])
    return run_coroutine(read())
