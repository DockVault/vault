"""Pure contracts for the general API rate-limit classifier and policy cache."""

import pytest
from starlette.requests import Request

from app.core.rate_limiter import (
    API_RATE_LIMIT_MAX_REQUESTS,
    API_RATE_LIMIT_MAX_WINDOW_SECONDS,
    ApiRateLimitPolicyCache,
    RateLimitMiddleware,
    RateLimitRule,
    classify_api_rate_limit,
    resolve_api_rate_limit_policy,
)


pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("method", "path", "expected"),
    [
        ("POST", "/auth/login", "auth"),
        ("GET", "/auth/session", "auth"),
        ("POST", "/auth/temp-credentials", "auth"),
        ("POST", "/api/logout", "auth"),
        ("POST", "/vaults/v/files", "upload"),
        ("POST", "/vaults/v/uploads", "upload"),
        # A per-chunk PUT is its own high-volume class, NOT the operation-level 'upload' bucket —
        # otherwise a large multi-chunk upload throttles itself mid-transfer.
        ("PUT", "/vaults/v/uploads/s/chunks/0", "upload_chunk"),
        ("POST", "/vaults/v/uploads/s/complete", "upload"),
        ("GET", "/vaults/v/files/f/download", "download"),
        # Polled reads (security metrics, notifications, audit, monitor) draw their own budget.
        ("GET", "/notifications", "poll"),
        ("GET", "/notifications/unread-count", "poll"),
        ("GET", "/api/security/metrics", "poll"),
        ("GET", "/audit/events", "poll"),
        # A person's profile photo, one request for each person shown; never a change of one.
        ("GET", "/people/p/photo/v", "photo"),
        ("DELETE", "/people/p/photo/v", "default"),
        ("GET", "/people/p/photo", "default"),
        ("PUT", "/account/photo", "default"),
        ("GET", "/vaults/v/files", "default"),
        ("DELETE", "/vaults/v/uploads/s", "default"),
        ("GET", "/api/dashboard/stats", "default"),
        # poll is GET-only; a POST to a poll path is still 'default'.
        ("POST", "/notifications", "default"),
    ],
)
def test_classifier_has_one_deterministic_class(method, path, expected):
    assert classify_api_rate_limit(method, path) == expected


def test_classifier_precedence_and_method_are_explicit():
    assert classify_api_rate_limit("POST", "/auth/files/f/download") == "auth"
    assert classify_api_rate_limit("POST", "/vaults/v/files/f/download") == "default"
    assert classify_api_rate_limit("GET", "/vaults/v/uploads") == "default"


def _defaults():
    return {
        "default": RateLimitRule(100, 60),
        "auth": RateLimitRule(10, 60),
        "upload": RateLimitRule(20, 60),
        "upload_chunk": RateLimitRule(3000, 60),
        "download": RateLimitRule(50, 60),
        "poll": RateLimitRule(600, 60),
        "call": RateLimitRule(1000, 60),
    }


def test_zero_and_invalid_stored_values_fall_back_per_field():
    policy = resolve_api_rate_limit_policy(
        _defaults(),
        {
            "rate_limit_api_default": 107,
            "rate_limit_api_default_window": 0,
            "rate_limit_api_auth": True,
            "rate_limit_api_auth_window": "5",
            "rate_limit_api_upload": -1,
            "rate_limit_api_upload_window": 9,
            "rate_limit_api_download": API_RATE_LIMIT_MAX_REQUESTS + 1,
            "rate_limit_api_download_window": API_RATE_LIMIT_MAX_WINDOW_SECONDS + 1,
        },
    )
    assert policy["default"] == RateLimitRule(107, 60)
    assert policy["auth"] == RateLimitRule(10, 60)
    assert policy["upload"] == RateLimitRule(20, 9)
    assert policy["download"] == RateLimitRule(50, 60)


def test_policy_cache_is_bounded_and_replace_is_immediate():
    now = [100.0]
    loads = []
    stored = {"rate_limit_api_default": 109}

    def load():
        loads.append(now[0])
        return dict(stored)

    cache = ApiRateLimitPolicyCache(
        _defaults(),
        load,
        ttl_seconds=5,
        clock=lambda: now[0],
    )
    assert cache.get()["default"].limit == 109
    assert cache.get()["default"].limit == 109
    assert loads == [100.0]

    cache.replace({"rate_limit_api_default": 104, "rate_limit_api_auth_window": 12})
    assert cache.get()["default"].limit == 104
    assert cache.get()["auth"].window == 12
    assert loads == [100.0]

    stored["rate_limit_api_default"] = 111
    now[0] += 6
    assert cache.get()["default"].limit == 111
    assert loads == [100.0, 106.0]


def test_policy_cache_keeps_last_known_policy_when_reload_fails():
    now = [0.0]
    fail = [False]

    def load():
        if fail[0]:
            raise RuntimeError("database unavailable")
        return {"rate_limit_api_download": 63}

    cache = ApiRateLimitPolicyCache(
        _defaults(),
        load,
        ttl_seconds=2,
        clock=lambda: now[0],
    )
    assert cache.get()["download"].limit == 63
    fail[0] = True
    now[0] = 3.0
    assert cache.get()["download"].limit == 63


def _request(*, authorization=None):
    headers = []
    if authorization is not None:
        headers.append((b"authorization", authorization.encode()))
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/users/me",
            "headers": headers,
            "client": ("192.0.2.10", 1234),
            "scheme": "https",
            "server": ("vault.example", 443),
        }
    )


def test_identity_uses_authenticated_user_and_unauthenticated_ip(monkeypatch):
    middleware = object.__new__(RateLimitMiddleware)
    monkeypatch.setattr("app.core.security.verify_access_token", lambda _token: {"sub": "user-123"})
    monkeypatch.setattr("app.core.net_utils.client_ip", lambda _request: "198.51.100.9")

    assert middleware._get_client_identifier(_request(authorization="Bearer valid")) == "user:user-123"
    assert middleware._get_client_identifier(_request()) == "ip:198.51.100.9"


class _Counts:
    """The limiter, counting in memory: for each bucket and caller, refused over the limit."""

    def __init__(self):
        self.counts = {}

    def check_rate_limit(self, identifier, limit, window, prefix="rate_limit", **_):
        key = (prefix, identifier)
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key] <= limit, max(0, limit - self.counts[key]), 0

    def get_rate_limit_headers(self, limit, remaining, reset_time):
        return {}


def test_a_page_with_many_people_leaves_what_the_page_reads_on_a_timer_alone(monkeypatch):
    """Photos have a budget of their own, 600 a minute for each account: 300 people on a page use nothing of the poll
    limit, and over their own budget photos alone are refused."""
    from starlette.responses import Response
    from _async_run import run_coroutine
    limiter = _Counts()
    # The administrator's limits do not reach it: a low one for everything else is no limit on photos, nor a raise.
    low = {name: RateLimitRule(5, 60) for name in ("default", "auth", "poll", "photo")}
    middleware = RateLimitMiddleware(None, limiter, policy_provider=lambda: low)

    async def through(_request):
        return Response("ok")

    def ask(path, user="ana"):
        request = Request({"type": "http", "method": "GET", "path": path, "headers": [], "query_string": b"",
                           "client": ("198.51.100.9", 1), "scheme": "https", "server": ("vault.example", 443),
                           "state": {"user_id": user} if user else {}})
        return run_coroutine(middleware.dispatch(request, through)).status_code
    assert {ask(f"/people/p{n}/photo/v") for n in range(300)} == {200}
    assert limiter.counts == {("rate_limit:api:photo", "user:ana"): 300}
    assert [ask("/notifications") for _ in range(6)] == [200] * 5 + [429]
    assert [ask(f"/people/p{n}/photo/v") for n in range(301)] == [200] * 300 + [429]
    assert ask("/people/p/photo/v", "bob") == 200
    # Without a session, by address, at the budget of any other such request.
    assert [ask("/people/p/photo/v", None) for _ in range(6)] == [200] * 5 + [429]
