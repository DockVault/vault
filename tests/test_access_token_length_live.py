"""The deployed API refuses a bearer token that is too long, as it refuses any bad token, and one of a megabyte sooner.

tests/test_access_token_length.py holds verify_access_token to it offline: a token longer than any
the server signs is refused on its length, without being decoded. A request's first line and headers
have a bound of 32 KiB together (app/core/request_guard.py): what is longer is answered with 431
before the vault reads any of it. So this sends both through the server: the longest kind that comes
in, to signed-in routes, sign-out, the second-factor step, and a body large enough that the upload
size check asks who is calling, each of which must answer exactly what a short invalid token gets;
and a megabyte, in the token or in another header.
"""
import uuid

import pytest
import requests

from conftest import BASE_URL

TIMEOUT = 30

# Shaped like a token: three base64url segments. Longer than any the server signs (8,192), and short
# enough to come in.
LONG = f"{'e' * 16_000}.{'e' * 12_000}.{'e' * 43}"
BIG = f"{'e' * 600_000}.{'e' * 400_000}.{'e' * 43}"
SHORT = "e.e.e"

# A body over what anyone may send to this route without a live session, so the size check has to
# look at the token before it reads the body.
_NOTE = {"title": "t", "content": "x" * (80 * 1024)}

# (method, path, JSON body)
_ROUTES = [
    ("GET", "/users/me", None),
    ("GET", "/vaults", None),
    ("POST", "/api/logout", None),
    ("POST", "/auth/second-factor/verify", {"code": "123456"}),
    ("POST", "/notes", _NOTE),
]
_IDS = [f"{m} {p}" for m, p, _ in _ROUTES]


def _send(method, path, token, body=None, extra_headers=None):
    headers = {
        "Authorization": f"Bearer {token}",
        # Its own rate-limit bucket, as the other live modules do.
        "X-Forwarded-For": f"198.51.100.{uuid.uuid4().int % 250 + 1}",
    }
    headers.update(extra_headers or {})
    return requests.request(method, f"{BASE_URL}{path}", headers=headers, json=body, timeout=TIMEOUT)


@pytest.mark.parametrize("method, path, body", _ROUTES, ids=_IDS)
def test_a_token_too_long_gets_what_any_invalid_token_gets(method, path, body):
    long, short = _send(method, path, LONG, body), _send(method, path, SHORT, body)
    # A 401 from the vault itself, not a refusal of the header's size (which would prove nothing
    # about the vault), and the same answer as a short invalid token.
    assert long.status_code == 401, (long.status_code, long.text[:300])
    assert (long.status_code, long.json()) == (short.status_code, short.json())


def _turned_away(send):
    """The refusal of the headers' size. The server answers and closes while the rest is still being sent, so a
    client may see the end of the connection and not the answer."""
    try:
        r = send()
    except requests.exceptions.ConnectionError:
        return True
    return r.status_code == 431 and "eee" not in r.text


@pytest.mark.parametrize("method, path, body", _ROUTES, ids=_IDS)
def test_a_megabyte_is_turned_away_before_the_vault_reads_it(method, path, body):
    assert _turned_away(lambda: _send(method, path, BIG, body)), "in the token"
    assert _turned_away(lambda: _send(method, path, SHORT, body, {"X-Padding": BIG})), "in another header"


def test_the_service_is_still_up_after_them():
    assert _turned_away(lambda: _send("GET", "/users/me", BIG))
    assert _send("GET", "/users/me", LONG).status_code == 401
    health = requests.get(f"{BASE_URL}/health", timeout=TIMEOUT)
    assert health.status_code == 200, health.text[:300]
