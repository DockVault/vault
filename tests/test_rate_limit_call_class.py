"""Who the general-API rate limit counts, and the class of a call's signalling.

The middleware counts a request that carries a valid sign-in for its account, and one that carries none (or one that
is not valid) by its address: people behind one address do not share a budget, and one account sending from many
addresses has one budget. A call's signalling and keep-alive (two-person and group calls) is counted in a class of its
own, the call class, so a six-person group call (a mesh, where each person negotiates with each other one) is not
refused by the default budget it shared with everything else the page asks; a request to those routes without a valid
sign-in is counted in the default class, by address, as any other request without one: a token signed with another
key and an expired one among them, as the server itself verifies them.
"""
from collections import defaultdict
from datetime import timedelta

import pytest
from starlette.requests import Request
from starlette.responses import Response

from _async_run import run_coroutine
from app.core.config import Settings, settings
from app.core.rate_limiter import (
    API_RATE_LIMIT_CLASSES,
    RateLimitMiddleware,
    RateLimitRule,
    classify_api_rate_limit,
    resolve_api_rate_limit_policy,
)

pytestmark = pytest.mark.unit


def _default(name):
    return Settings.model_fields[name].default


DEFAULT = (_default("rate_limit_api_default"), _default("rate_limit_api_default_window"))
CALL = (_default("rate_limit_api_call"), _default("rate_limit_api_call_window"))


class _Counter:
    """The limiter's two methods the middleware uses, counting in memory: every request of a bucket and identifier
    falls in one window."""

    def __init__(self):
        self.counts = defaultdict(int)

    def check_rate_limit(self, identifier, limit, window, prefix="rate_limit", **_kw):
        self.counts[(prefix, identifier)] += 1
        used = self.counts[(prefix, identifier)]
        return used <= limit, max(0, limit - used), 2_000_000_000

    def get_rate_limit_headers(self, limit, remaining, reset_time):
        return {"X-RateLimit-Limit": str(limit), "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Reset": str(reset_time)}


def _sender(monkeypatch):
    """send(method, path, account=None, ip=..., bad=False, token=None) -> the status the middleware answers, at the
    deployment defaults. ``account`` signs the request in (a token naming it), ``bad`` sends a token that is not
    valid, ``token`` sends that bearer token."""
    monkeypatch.setattr("app.core.net_utils.client_ip", lambda request: request.client.host)
    counter = _Counter()
    middleware = RateLimitMiddleware(
        lambda scope, receive, send_: None, rate_limiter=counter,
        default_limit=DEFAULT[0], default_window=DEFAULT[1],
        auth_limit=_default("rate_limit_api_auth"), auth_window=_default("rate_limit_api_auth_window"),
        upload_limit=_default("rate_limit_api_upload"), upload_window=_default("rate_limit_api_upload_window"),
        download_limit=_default("rate_limit_api_download"), download_window=_default("rate_limit_api_download_window"),
        poll_limit=_default("rate_limit_api_poll"), poll_window=_default("rate_limit_api_poll_window"),
        call_limit=CALL[0], call_window=CALL[1],
    )

    async def ok(_request):
        return Response(status_code=200)

    def _send(method, path, account=None, ip="198.51.100.7", bad=False, token=None):
        headers = []
        if token or account or bad:
            bearer = token.encode() if token else b"forged" if bad else b"tok-" + account.encode()
            headers.append((b"authorization", b"Bearer " + bearer))
        request = Request({"type": "http", "method": method, "path": path, "headers": headers,
                           "client": (ip, 40000), "scheme": "https", "server": ("vault.example", 443)})
        return run_coroutine(middleware.dispatch(request, ok)).status_code

    _send.counter = counter
    return _send


@pytest.fixture
def send(monkeypatch):
    """_sender, with a token read as "tok-" and the account it names (any other token is not valid)."""
    monkeypatch.setattr("app.core.security.verify_access_token",
                        lambda token: {"sub": token[4:]} if token.startswith("tok-") else None)
    return _sender(monkeypatch)


@pytest.fixture
def send_verified(monkeypatch):
    """_sender, with each token verified as the server verifies it (signature, expiry, audience)."""
    return _sender(monkeypatch)


SIGNAL = "/chat/group-calls/c1/signal"


@pytest.mark.parametrize("method, path, expected", [
    ("POST", "/chat/calls/c1/signal", "call"),
    ("POST", "/chat/calls/c1/alive", "call"),
    ("POST", "/chat/group-calls/c1/signal", "call"),
    ("POST", "/chat/group-calls/c1/alive/", "call"),
    ("POST", "/chat/calls/c1/keys", "call"),
    ("POST", "/chat/group-calls/c1/keys", "call"),
    ("GET", "/chat/group-calls/c1/keys", "default"),
    ("POST", "/chat/calls/c1/can-take", "default"),
    ("GET", "/chat/calls/c1/signal", "default"),
    ("POST", "/chat/calls/c1/accept", "default"),
    ("POST", "/chat/calls/c1/ice", "default"),
    ("POST", "/chat/calls//signal", "default"),
    ("POST", "/chat/calls/c1/x/signal", "default"),
    ("POST", "/chat/rooms/c1/signal", "default"),
    ("POST", "/chat/conversations/c1/messages", "default"),
    # The call class takes nothing from another class: those come first.
    ("POST", "/auth/calls/c1/signal", "auth"),
    ("POST", "/auth/login", "auth"),
    ("POST", "/vaults/v/uploads", "upload"),
    ("PUT", "/vaults/v/uploads/s/chunks/0", "upload_chunk"),
    ("GET", "/vaults/v/files/f/download", "download"),
])
def test_only_a_calls_signalling_and_keep_alive_are_the_call_class(method, path, expected):
    assert classify_api_rate_limit(method, path) == expected


def test_the_health_check_is_not_counted_but_a_body_sent_to_it_is(send):
    """Bodies begun there and never finished, as many as somebody liked, ended a small vault in half a minute.
    Mutation: the path not counted whatever the method: caught."""
    for method in ("GET", "HEAD"):
        assert {send(method, "/health") for _ in range(DEFAULT[0] + 1)} == {200}
    assert [send("POST", "/health") for _ in range(DEFAULT[0] + 1)] == [200] * DEFAULT[0] + [429]


def test_the_call_class_is_registered_with_settings_of_its_own():
    from app.api import api_server
    from app.core import rate_limit_settings

    assert "call" in API_RATE_LIMIT_CLASSES and "call" in api_server._RATE_LIMIT_API_CATEGORIES
    for key in ("rate_limit_api_call", "rate_limit_api_call_window"):
        assert key in rate_limit_settings.OVERRIDE_KEYS and rate_limit_settings.SINCE[key] == "0.40.0"
    defaults = {name: RateLimitRule(10, 60) for name in API_RATE_LIMIT_CLASSES}
    policy = resolve_api_rate_limit_policy(defaults, {"rate_limit_api_call": 307, "rate_limit_api_call_window": 30})
    assert policy["call"] == RateLimitRule(307, 30) and policy["default"] == RateLimitRule(10, 60)


def test_two_accounts_behind_one_address_do_not_share_a_budget(send):
    assert [send("GET", "/users/me", "ann") for _ in range(DEFAULT[0])] == [200] * DEFAULT[0]
    assert send("GET", "/users/me", "ann") == 429
    assert send("GET", "/users/me", "bob") == 200                        # the same address
    assert send("GET", "/users/me") == 200                               # nor the address itself, signed out


def test_one_account_has_one_budget_from_many_addresses(send):
    for i in range(DEFAULT[0]):
        assert send("GET", "/users/me", "ann", ip=f"203.0.113.{i % 250 + 1}") == 200
    assert send("GET", "/users/me", "ann", ip="192.0.2.200") == 429
    for i in range(CALL[0]):
        assert send("POST", SIGNAL, "ann", ip=f"2001:db8:{i}::1") == 200
    assert send("POST", SIGNAL, "ann", ip="2001:db8:ffff::1") == 429


def test_a_request_without_a_valid_sign_in_is_counted_by_address_in_the_default_class(send):
    # A call route without a valid token gets the default budget of its address, not the call class's.
    statuses = [send("POST", SIGNAL, ip="198.51.100.20", bad=i % 2 == 1) for i in range(DEFAULT[0] + 1)]
    assert statuses == [200] * DEFAULT[0] + [429]
    assert send("GET", "/users/me", ip="198.51.100.20") == 429           # the same budget as any other request
    assert send("POST", SIGNAL, ip="198.51.100.21") == 200               # another address has its own
    assert send("POST", SIGNAL, "ann", ip="198.51.100.20") == 200        # a signed-in person behind it too
    assert not [key for key in send.counter.counts if key[0] == "rate_limit:api:call" and key[1].startswith("ip:")]


def test_a_token_signed_with_another_key_or_expired_gets_the_default_class_of_its_address(send_verified, monkeypatch):
    from app.core.security import create_access_token, verify_access_token

    with monkeypatch.context() as other_key:
        other_key.setattr(settings, "jwt_secret_key", "w" * 64)
        forged = create_access_token({"sub": "ann"})                       # a real token, of another server's key
    expired = create_access_token({"sub": "ann"}, expires_delta=timedelta(minutes=-5))
    valid = create_access_token({"sub": "ann"})
    assert verify_access_token(forged) is None and verify_access_token(expired) is None
    assert verify_access_token(valid)["sub"] == "ann"
    # Each names ann; neither is valid, so both are counted by their address, in the default class.
    statuses = [send_verified("POST", SIGNAL, ip="198.51.100.30", token=(forged, expired)[i % 2])
                for i in range(DEFAULT[0] + 1)]
    assert statuses == [200] * DEFAULT[0] + [429]
    assert send_verified("GET", "/users/me", ip="198.51.100.30") == 429
    counted = send_verified.counter.counts
    assert {prefix for prefix, who in counted if not who.startswith("user:")} == {"rate_limit:api:default"}
    # ann's valid token from that same address has the call class, and her own budget in it.
    assert send_verified("POST", SIGNAL, ip="198.51.100.30", token=valid) == 200
    assert counted[("rate_limit:api:call", "user:ann")] == 1


def test_a_six_person_group_call_is_not_refused_at_the_defaults(send):
    """Six people behind one address (an office) in one group call, each one's first minute: for each of the other
    five, a negotiation at joining and three more (camera, screen, a network change), each a description, fourteen
    candidates (two networks, two relay addresses) and their end; a keep-alive of each kind every 15 seconds; and the
    page's other requests as it is used."""
    people = ["p%d" % i for i in range(6)]
    signals = 5 * 4 * (1 + 14 + 1)
    for person in people:
        statuses = [send("POST", SIGNAL, person) for _ in range(signals)]
        statuses += [send("POST", "/chat/group-calls/c1/alive", person) for _ in range(4)]
        statuses += [send("POST", "/chat/calls/c2/alive", person) for _ in range(4)]
        assert statuses == [200] * len(statuses), (person, statuses.count(429))
        # The rest of the page draws on the default budget, which the call left whole.
        assert [send("GET", "/chat/conversations", person) for _ in range(DEFAULT[0])] == [200] * DEFAULT[0]
    assert signals + 8 > DEFAULT[0]                                       # what the default class refused
    assert CALL[0] >= 2 * (signals + 8)                                    # with room to spare
