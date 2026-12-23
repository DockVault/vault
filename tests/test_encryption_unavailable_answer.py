"""A crypto provider that cannot do what is asked answers 503 with a sentence, on every route of the one application
that serves the web app and the administration (app/api/api_server.py, _encryption_unavailable_handler).

It was a 500, also on the routes of the encryption keys, which make a 500 of their own of whatever fails. The log says
what failed and where under the id the answer names, and never the failure's text."""
import json

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from fastapi import HTTPException  # noqa: E402

import app.api.api_server as api  # noqa: E402
from app.core import crypto_providers as providers  # noqa: E402

pytestmark = pytest.mark.unit

TEXT = "text-of-the-failure"
PATH = "/raises-for-this-test"


@pytest.fixture
def ask():
    """Ask the real application for a route that raises what it is given."""
    failure = []

    async def raises():
        failure[0]()

    routes = list(api.app.router.routes)
    api.app.add_api_route(PATH, raises, methods=["GET"])
    api.app.router.routes.insert(0, api.app.router.routes.pop())        # before the pages' own catch-all

    def asked(raising):
        failure[:] = [raising]
        sent = []

        async def drive():
            scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "path": PATH,
                     "raw_path": PATH.encode(), "query_string": b"", "root_path": "", "scheme": "http",
                     "headers": [(b"host", b"localhost")], "client": ("127.0.0.1", 50000), "server": ("localhost", 80)}

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                sent.append(message)
            await api.app(scope, receive, send)
        run_coroutine(drive(), timeout=60)
        status = next(m["status"] for m in sent if m["type"] == "http.response.start")
        return status, json.loads(b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"))
    yield asked
    api.app.router.routes[:] = routes


def _raise(kind, wrapped=False):
    def plain():
        raise kind(TEXT)

    def as_a_500():
        try:
            plain()
        except Exception as error:
            raise HTTPException(status_code=500, detail="Point decompression failed") from error
    return as_a_500 if wrapped else plain


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("kind", [providers.UnsupportedSuite, providers.SelfTestFailed, providers.ProviderMismatch,
                                  providers.KeyAlgorithmUnsupported])
def test_a_providers_failure_is_503_with_a_sentence_and_the_logs_id(ask, capsys, kind, wrapped):
    status, body = ask(_raise(kind, wrapped))
    assert status == 503
    assert body["detail"] == ("The vault cannot do this right now, because a part of its encryption is not working. An "
                              "administrator finds the reason in the vault's log.")
    said = capsys.readouterr()
    assert f"Encryption unavailable (ID: {body['error_id']})" in said.out and kind.__name__ in said.out
    assert TEXT not in said.out + said.err + json.dumps(body)


@pytest.mark.parametrize("kind", [providers.OpenFailed, RuntimeError])
def test_a_value_that_does_not_open_and_any_other_error_stay_a_500(ask, capsys, kind):
    """What does not open is damaged or was never the vault's: trying again later does not help."""
    status, body = ask(_raise(kind, wrapped=True))
    assert status == 500 and "encryption" not in body["detail"]
    assert TEXT not in capsys.readouterr().out


def test_a_value_that_does_not_open_and_is_caught_by_no_route_is_not_the_handlers():
    with pytest.raises(providers.OpenFailed):
        run_coroutine(api._encryption_unavailable_handler(None, providers.OpenFailed(TEXT)))
    assert api.app.exception_handlers[providers.ProviderError] is api._encryption_unavailable_handler
