"""ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS: where the administration may be reached from.

On every surface that serves the administration (combined here), a request from outside the rule gets, for every
administration route, the answer a deployment without that route gives: 404 like a path that does not exist, or the
405 or redirect the remaining routes make. Inside the rule nothing changes, and with both lists empty nothing changes
at all. One Activity row per source in a window records an attempt.
"""
import asyncio
import json
import uuid
from pathlib import Path

import pytest
from starlette.routing import compile_path

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as api  # noqa: E402
from app.core import admin_access, surfaces  # noqa: E402
from app.core.config import RuntimeBootstrapError, Settings, _validate_runtime_settings, settings  # noqa: E402
from _route_walk import served_routes  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
INSIDE, OUTSIDE = "192.0.2.10", "198.51.100.7"


@pytest.fixture
def rule(monkeypatch):
    """Set the two lists for this test; no Activity row is written unless a test asks."""
    written = []
    monkeypatch.setattr(admin_access, "record", lambda *a: written.append(a) or True)

    def set_rule(networks="", hosts=""):
        monkeypatch.setattr(settings, "admin_allowed_networks", networks)
        monkeypatch.setattr(settings, "admin_allowed_hosts", hosts)
        return written
    return set_rule


def _call(method, path, *, client=INSIDE, host="testserver", headers=()):
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path,
                 "raw_path": path.encode(), "query_string": b"", "root_path": "",
                 "headers": [(b"host", host.encode()), (b"content-type", b"application/json"), *headers],
                 "client": (client, 40000), "server": ("testserver", 80), "scheme": "http"}
        answered = asyncio.Event()
        handed = False

        async def receive():
            # The body once, then nothing until the client leaves, as a server does: a file response
            # waits on receive() for that disconnect while it streams, and a second http.request there
            # is refused by the middleware in between.
            nonlocal handed
            if not handed:
                handed = True
                return {"type": "http.request", "body": b"{}", "more_body": False}
            await answered.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                answered.set()

        await api.app(scope, receive, send)

    run_coroutine(drive(), timeout=60)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body").decode()
    headers = {k.decode().lower(): v.decode() for k, v in start.get("headers", [])}
    return start["status"], body, headers


def _sample(template):
    path = template
    while "{" in path:
        start = path.index("{")
        end = path.index("}", start)
        name = path[start + 1:end].split(":")[0]
        path = path[:start] + (str(uuid.uuid4()) if name.endswith("id") else "sample") + path[end + 1:]
    return path


def _walk():
    return [(path, route, [surfaces.ROUTES.get(k) for k in surfaces.route_keys(route, path)])
            for path, route in served_routes(api.app.routes)]


# --- reading the lists ------------------------------------------------------------------------------------------

def _refused(**values):
    try:
        _validate_runtime_settings(Settings(**values))
    except RuntimeBootstrapError as refused:
        return refused.safe_message
    return None


@pytest.mark.parametrize("networks", ["", "192.0.2.0/24", "192.0.2.10", "2001:db8::/32, 10.0.0.0/8", "::1",
                                      " 192.0.2.0/24 , , 10.1.2.3 "])
def test_the_networks_it_takes(networks):
    assert _refused(admin_allowed_networks=networks) is None


@pytest.mark.parametrize("networks, said", [
    ("nonsense", "'nonsense' is not an address or a range"),
    ("10.0.0.1/8", "'10.0.0.1/8' has host bits set: write 10.0.0.0/8"),
    ("fe80::1%eth0", "names an interface"),
    ("::ffff:10.0.0.0/104", "an IPv4 range written as IPv6"),
    ("192.0.2.0/24, typo", "'typo' is not an address or a range")])
def test_an_entry_it_cannot_read_stops_the_start_so_a_list_never_quietly_allows_any(networks, said):
    assert said in _refused(admin_allowed_networks=networks)


@pytest.mark.parametrize("hosts", ["", "admin.example.com", "Admin.Example.COM.", "*.example.com",
                                   "admin.example.com:8443, other.example.org"])
def test_the_hosts_it_takes(hosts):
    assert _refused(admin_allowed_hosts=hosts) is None


@pytest.mark.parametrize("hosts, said", [
    ("*", "allows any host"), ("https://admin.example.com", "is not a host name"),
    ("[::1]", "is an address"), ("10.0.0.1", "is an address"), ("bad_name.example", "is not a host name"),
    ("a.*.example", "is not a host name")])
def test_a_host_it_cannot_read_stops_the_start(hosts, said):
    assert said in _refused(admin_allowed_hosts=hosts)


def test_an_administration_host_the_host_check_would_refuse_stops_the_start():
    said = _refused(allowed_hosts="vault.example.com", admin_allowed_hosts="admin.example.com")
    assert "'admin.example.com' is not in ALLOWED_HOSTS" in said
    assert _refused(allowed_hosts="vault.example.com,admin.example.com", admin_allowed_hosts="admin.example.com") is None
    assert _refused(allowed_hosts="*.example.com", admin_allowed_hosts="admin.example.com") is None


def test_the_env_example_and_the_defaults():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "# ADMIN_ALLOWED_NETWORKS=" in text and "# ADMIN_ALLOWED_HOSTS=" in text
    assert Settings().admin_allowed_networks == "" and Settings().admin_allowed_hosts == ""


# --- who is inside --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("address, inside", [
    ("192.0.2.10", True), ("192.0.2.255", True), ("192.0.3.1", False), ("::ffff:192.0.2.10", True),
    ("2001:db8::5", True), ("2001:db9::5", False), ("unknown", False), (None, False), ("fe80::1%eth0", False)])
def test_who_is_inside_the_networks(address, inside, monkeypatch):
    monkeypatch.setattr(admin_access, "_gateways", lambda: ())
    rule_ = admin_access._parse("192.0.2.0/24, 2001:db8::/32", "")
    assert admin_access.address_allowed(rule_.networks, address) is inside


def test_a_range_never_covers_the_containers_gateway(monkeypatch):
    import ipaddress
    monkeypatch.setattr(admin_access, "_gateways", lambda: (ipaddress.ip_address("172.17.0.1"),))
    assert not admin_access.address_allowed(admin_access._parse("172.17.0.0/16", "").networks, "172.17.0.1")
    assert admin_access.address_allowed(admin_access._parse("172.17.0.0/16", "").networks, "172.17.0.5")
    assert admin_access.address_allowed(admin_access._parse("172.17.0.1", "").networks, "172.17.0.1")


@pytest.mark.parametrize("host, inside", [
    ("admin.example.com", True), ("ADMIN.example.com", True), ("admin.example.com:8443", True),
    ("admin.example.com.", True), ("x.ops.example.org", True), ("ops.example.org", False),
    ("evil.example.com", False), ("", False), ("[::1]:8000", False), ("admin.example.com.evil", False)])
def test_who_is_inside_the_hosts(host, inside):
    rule_ = admin_access._parse("", "admin.example.com, *.ops.example.org")
    headers = [(b"host", host.encode())] if host else []
    assert admin_access.host_allowed(rule_.hosts, admin_access.request_host(headers)) is inside


# --- the gate on the real app ---------------------------------------------------------------------------------------

def test_every_administration_route_is_wrapped_once():
    admin = [(path, route) for path, route, classes in _walk() if surfaces.ADMIN in classes or None in classes]
    assert len(admin) >= sum(1 for c in surfaces.ROUTES.values() if c == surfaces.ADMIN)
    assert all(getattr(route.matches, "_hides_from_refused", False) for _path, route in admin)
    assert admin_access.hide_from_refused(api.app) == 0                 # again: nothing wrapped twice
    others = [route for _path, route, classes in _walk() if surfaces.ADMIN not in classes and None not in classes]
    assert not any(getattr(route.matches, "_hides_from_refused", False) for route in others)


def test_from_outside_every_administration_route_answers_as_where_it_is_not_registered(rule):
    """Generated from the table: from outside the networks, each administration route answers what a path that does
    not exist answers, or 405 where a route that is not the administration's takes the same path; inside, none
    answers as a missing path."""
    written = rule(networks="192.0.2.0/24")
    nothing = _call("GET", "/no-such-path-" + uuid.uuid4().hex, client=OUTSIDE)
    assert nothing[:2] == (404, '{"detail":"Not Found"}')
    served_others = [compile_path(path)[0] for path, _route, classes in _walk() if surfaces.ADMIN not in classes]
    admin = [key for key, cls in surfaces.ROUTES.items() if cls == surfaces.ADMIN]
    shared = []
    for key in admin:
        method, template = key.split(" ", 1)
        sample = _sample(template)
        status, body, _headers = _call(method, sample, client=OUTSIDE)
        if any(p.match(sample) for p in served_others):
            shared.append(key)
            assert status == 405, key
        else:
            assert (status, body) == nothing[:2], key
    assert sorted(shared) == ["DELETE /invites/{invite_id}", "POST /api/user-management/users/{user_id}/temp-credentials"]
    for key in admin[:40]:                                                    # inside: the routes are there
        method, template = key.split(" ", 1)
        assert _call(method, _sample(template), client=INSIDE)[:2] != nothing[:2], key
    assert len(written) == len(admin)        # each attempt asks to be recorded (the throttle is record's)


def test_the_answer_from_outside_carries_what_a_missing_paths_answer_carries(rule):
    rule(networks="192.0.2.0/24")
    status, body, headers = _call("GET", "/settings", client=OUTSIDE)
    # Short: a part as long as a link's token is masked in the log and sends no address on, whoever answers it.
    missing = _call("GET", "/settings-" + uuid.uuid4().hex[:8], client=OUTSIDE)
    assert (status, body) == missing[:2] == (404, '{"detail":"Not Found"}')
    drop = {"x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "date"}
    assert {k: v for k, v in headers.items() if k not in drop} == {k: v for k, v in missing[2].items() if k not in drop}


def test_a_browser_from_outside_gets_the_answer_of_an_address_that_does_not_exist(rule):
    rule(networks="192.0.2.0/24")
    browser = [(b"accept", b"text/html,application/xhtml+xml,*/*;q=0.8")]
    hidden = _call("GET", "/settings", client=OUTSIDE, headers=browser)
    missing = _call("GET", "/settings-" + uuid.uuid4().hex[:8], client=OUTSIDE, headers=browser)
    assert hidden[:2] == missing[:2] and hidden[0] == 404 and "Page not found" in hidden[1]
    drop = {"x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "date"}
    assert {k: v for k, v in hidden[2].items() if k not in drop} == {
        k: v for k, v in missing[2].items() if k not in drop}


def test_no_redirect_or_method_answer_names_an_administration_route_from_outside(rule):
    rule(networks="192.0.2.0/24")
    assert _call("GET", "/settings/", client=INSIDE)[0] == 307                  # inside: the router's redirect
    assert _call("GET", "/settings/", client=OUTSIDE)[:2] == (404, '{"detail":"Not Found"}')
    assert _call("DELETE", "/settings", client=INSIDE)[0] == 405
    assert _call("DELETE", "/settings", client=OUTSIDE)[:2] == (404, '{"detail":"Not Found"}')


def test_the_users_own_routes_answer_from_anywhere(rule):
    written = rule(networks="192.0.2.0/24")
    for method, path in (("GET", "/users/me"), ("GET", "/health"), ("GET", "/vaults")):
        assert _call(method, path, client=OUTSIDE)[:2] == _call(method, path, client=INSIDE)[:2], path
    # /info answers both alike but for what serves the page: outside the rule no administration route answers.
    outside, inside = _call("GET", "/info", client=OUTSIDE), _call("GET", "/info", client=INSIDE)
    assert outside[0] == inside[0] == 200
    said_outside, said_inside = json.loads(outside[1]), json.loads(inside[1])
    assert (said_outside.pop("surface"), said_inside.pop("surface")) == ("user", "combined")
    assert said_outside == said_inside
    assert written == []


def test_the_host_rule(rule):
    written = rule(hosts="admin.example.com")
    assert _call("GET", "/settings", client=OUTSIDE, host="vault.example.com")[0] == 404
    assert _call("GET", "/settings", client=OUTSIDE, host="Admin.Example.com:443")[0] != 404
    assert written == [(admin_access.HOST, "/settings", OUTSIDE, "GET")]
    written.clear()
    rule(networks="192.0.2.0/24", hosts="admin.example.com")                     # both must hold
    assert _call("GET", "/settings", client=OUTSIDE, host="admin.example.com")[0] == 404
    assert _call("GET", "/settings", client=INSIDE, host="vault.example.com")[0] == 404
    assert _call("GET", "/settings", client=INSIDE, host="admin.example.com")[0] != 404
    assert written == [(admin_access.NETWORK, "/settings", OUTSIDE, "GET"),
                       (admin_access.HOST, "/settings", INSIDE, "GET")]


def test_a_forwarded_address_counts_only_from_a_trusted_proxy(rule, monkeypatch):
    from app.core import net_utils
    written = rule(networks="192.0.2.0/24")
    forged = ((b"x-forwarded-for", INSIDE.encode()),)
    assert _call("GET", "/settings", client=OUTSIDE, headers=forged)[0] == 404   # no trusted proxy: ignored
    monkeypatch.setattr(settings, "trusted_proxies", "203.0.113.5/32")
    net_utils._trusted_networks.cache_clear()
    try:
        assert _call("GET", "/settings", client="203.0.113.5", headers=forged)[0] != 404
        assert _call("GET", "/settings", client="203.0.113.5",
                     headers=((b"x-forwarded-for", OUTSIDE.encode()),))[0] == 404
        # the row names the client the proxy forwarded, never the proxy
        assert written[-1] == (admin_access.NETWORK, "/settings", OUTSIDE, "GET")
    finally:
        monkeypatch.setattr(settings, "trusted_proxies", "")
        net_utils._trusted_networks.cache_clear()


def test_with_both_lists_empty_nothing_is_marked(rule, monkeypatch):
    rule()
    seen = []
    original = admin_access.refusal
    monkeypatch.setattr(admin_access, "refusal", lambda *a: seen.append(a) or original(*a))
    assert _call("GET", "/settings", client=OUTSIDE)[0] != 404
    assert seen == []                                                          # not even asked


# --- the router's order, which the hiding relies on ------------------------------------------------------------

def test_no_administration_route_comes_before_another_route_that_takes_the_same_request():
    """Hiding an administration route lets the router go on to the next one. That is right only if no route that is
    not the administration's is behind an administration route for the same request: then hiding never uncovers a
    route the router would not have reached anyway. Checked on every route's own request."""
    walked = _walk()
    patterns = [(compile_path(path)[0], getattr(route, "methods", None) or {"WS"}, classes)
                for path, route, classes in walked]
    for path, route, classes in walked:
        if surfaces.ADMIN in classes:
            continue
        sample = _sample(path)
        for method in getattr(route, "methods", None) or {"WS"}:
            first = next(c for p, methods, c in patterns if p.match(sample) and method in methods)
            assert surfaces.ADMIN not in first, (method, path)


def test_no_websocket_route_is_the_administrations_and_no_template_starts_with_a_parameter():
    assert not [k for k, c in surfaces.ROUTES.items() if k.startswith("WS ") and c == surfaces.ADMIN]
    assert not [k for k in surfaces.ROUTES if k.split(" ", 1)[1].startswith("/{")]


# --- the Activity row ------------------------------------------------------------------------------------------

class _Limiter:
    def __init__(self, answers):
        self.answers, self.asked = list(answers), []

    def check_rate_limit(self, **kw):
        self.asked.append(kw)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer, 0, 0


@pytest.fixture
def written_rows(monkeypatch):
    import contextlib
    from app.core import database, rate_limiter
    rows = []

    class Logger:
        def __init__(self, db):
            pass

        def log_action(self, **kw):
            rows.append(kw)

    @contextlib.contextmanager
    def no_database():
        yield None
    monkeypatch.setattr(database, "get_db_context", no_database)
    monkeypatch.setattr("app.services.audit_logger.AuditLogger", Logger)

    def limiter(*answers):
        stand_in = _Limiter(answers)
        monkeypatch.setattr(rate_limiter, "rate_limiter", stand_in)
        return stand_in
    return rows, limiter


def test_an_attempt_is_recorded_once_per_source_in_a_window(written_rows):
    rows, limiter = written_rows
    asked = limiter(True, True)
    assert admin_access.record(admin_access.NETWORK, "/settings", "::ffff:198.51.100.7", "GET")
    assert rows == [dict(action="admin_access_refused_outside", status="failure", user=None,
                         ip_address="198.51.100.7", method="GET", endpoint="/settings", resource_type="route",
                         details={"reason": "network", "surface": surfaces.current_surface()})]
    assert asked.asked == [
        dict(identifier="network:198.51.100.7", limit=1, window=300, prefix="admin_access_refused_outside",
             fail_open=False),
        dict(identifier="deployment", limit=20, window=3600, prefix="admin_access_refused_outside", fail_open=False)]


@pytest.mark.parametrize("answers", [(False,), (True, False), (ConnectionError("no redis"),)])
def test_no_row_past_the_throttle_or_when_it_cannot_be_asked(written_rows, answers):
    rows, limiter = written_rows
    limiter(*answers)
    assert admin_access.record(admin_access.NETWORK, "/settings", "198.51.100.7", "GET") is False
    assert rows == []


def test_an_ipv6_source_is_counted_by_its_64(written_rows):
    rows, limiter = written_rows
    asked = limiter(True, True)
    admin_access.record(admin_access.HOST, "/settings", "2001:db8:1:2:3:4:5:6", "GET")
    assert asked.asked[0]["identifier"] == "host:2001:db8:1:2::/64"


def test_the_catalogue_labels_the_row_as_a_security_record():
    from app.core.audit_catalog import lookup
    entry = lookup("admin_access_refused_outside")
    assert entry is not None and entry.category == "security" and not entry.automatic


# --- what the start says ------------------------------------------------------------------------------------------

def test_the_start_warns_where_the_address_or_the_host_could_be_chosen_by_the_client(monkeypatch):
    import ipaddress
    monkeypatch.setattr(admin_access, "_gateways", lambda: (ipaddress.ip_address("172.18.0.1"),))
    said = admin_access.warnings(Settings(admin_allowed_networks="10.1.0.0/16", trust_all_proxies=True))
    assert any("TRUST_ALL_PROXIES=true" in s for s in said)
    # any range of proxies, inside the allowed networks or not: each of its hosts can name an allowed address
    said = admin_access.warnings(Settings(admin_allowed_networks="192.0.2.0/24", trusted_proxies="172.18.0.0/16"))
    assert any("TRUSTED_PROXIES=172.18.0.0/16: every host in that range is believed" in s for s in said)
    said = admin_access.warnings(Settings(admin_allowed_networks="172.18.0.1"))
    assert any("lists the container's gateway (172.18.0.1)" in s and "WEB_BIND=127.0.0.1" in s for s in said)
    said = admin_access.warnings(Settings(admin_allowed_hosts="admin.example.com"))
    assert any("Host header is chosen by the client" in s for s in said)
    assert admin_access.warnings(Settings(admin_allowed_networks="192.0.2.0/24", trusted_proxies="203.0.113.5")) == []
    assert admin_access.warnings(Settings(trusted_proxies="172.18.0.0/16")) == []      # no rule: nothing to say


def test_the_mark_goes_on_the_requests_own_scope_and_comes_off_after(rule):
    """The request's context (app/core/request_context.py) reads the matched route from the scope it was given: the
    mark rides on that same scope, never a copy, and is gone once the request is done."""
    rule(networks="192.0.2.0/24")
    seen = {}

    async def inner(scope, receive, send):
        seen["marked"] = admin_access.MARK in scope
        scope["route"] = "matched"

    async def drive(client):
        scope = {"type": "http", "method": "GET", "path": "/settings", "headers": [(b"host", b"testserver")],
                 "client": (client, 1), "query_string": b"", "root_path": ""}
        await admin_access.AdminAccessMiddleware(inner)(scope, None, None)
        return scope

    outside = run_coroutine(drive(OUTSIDE))
    assert seen["marked"] and outside["route"] == "matched" and admin_access.MARK not in outside
    inside = run_coroutine(drive(INSIDE))
    assert not seen["marked"] and inside["route"] == "matched"


# --- no administrator power from outside ------------------------------------------------------------------------

class _Account:
    def __init__(self, role):
        from app.core.models import RoleEnum
        self.id, self.role = uuid.uuid4(), getattr(RoleEnum, role)


def _through_the_gate(client, check):
    """Run ``check`` inside the gate for a request from ``client``, in the request's own task and in a thread it hands
    work to (as the app's offloads do, with the context): what each says."""
    import asyncio
    said = {}

    async def inner(scope, receive, send):
        said["here"] = check()
        said["thread"] = await asyncio.to_thread(check)

    async def drive():
        scope = {"type": "http", "method": "GET", "path": "/vaults", "headers": [(b"host", b"testserver")],
                 "client": (client, 1), "query_string": b"", "root_path": ""}
        await admin_access.AdminAccessMiddleware(inner)(scope, None, None)

    run_coroutine(drive())
    return said


def test_from_outside_an_administrator_acts_as_a_user_on_every_route(rule):
    """The user surface's answer: no administrator power applies to a request from outside the rule. The checks
    every route asks (acts_as_admin, effective_role, and administration_served_here, which an auditor's right asks
    too) answer for an administrator's account as on the user surface, in the request and in a thread it hands work
    to; inside the rule, and after the request, as before."""
    from app.core.admin_power import acts_as_admin, administration_served_here, effective_role
    from app.core.models import RoleEnum
    rule(networks="192.0.2.0/24")
    admin = _Account("ADMIN")
    outside = _through_the_gate(OUTSIDE, lambda: (acts_as_admin(admin), administration_served_here(),
                                                  effective_role(admin)))
    assert outside == {"here": (False, False, RoleEnum.USER), "thread": (False, False, RoleEnum.USER)}
    inside = _through_the_gate(INSIDE, lambda: (acts_as_admin(admin), administration_served_here(),
                                                effective_role(admin)))
    assert inside == {"here": (True, True, RoleEnum.ADMIN), "thread": (True, True, RoleEnum.ADMIN)}
    assert acts_as_admin(admin) and not admin_access.request_refused()     # after the request: as before


def test_the_account_a_request_from_outside_signed_in_with_carries_it():
    """Also where a hop to another thread does not carry the request's context: set on the account the request
    resolved, after the temporary credential's own flag."""
    import inspect
    source = inspect.getsource(api._user_for_token)
    tail = source[source.index("attach_scope(db, user, temp_cred)"):]
    assert "if _access.request_refused():\n        user._admin_power_withheld = True" in tail


def test_the_live_activity_signal_reaches_no_socket_from_outside(monkeypatch):
    from app.core import auditor_rights, database

    class Db:
        def query(self, *_a):
            return self

        def filter(self, *_a):
            return self

        def first(self):
            return admin

        def close(self):
            pass
    admin = _Account("ADMIN")
    monkeypatch.setattr(database, "SessionLocal", Db)
    monkeypatch.setattr(auditor_rights, "auditor_live", lambda db, user, now=None: type("S", (), {"live": True})())
    assert api._ws_sees_activity(str(admin.id), False) is True
    assert api._ws_sees_activity(str(admin.id), False, True) is False
    import inspect
    endpoint = inspect.getsource(api.websocket_monitor_endpoint)
    assert "_refused_outside = _access.request_refused()" in endpoint
    # Asked with the mark at connect, and at each re-check with the mark the socket carries (app/core/live_feed.py).
    assert endpoint.count("_ws_sees_activity, user_id, is_temporary, _refused_outside)") == 1
    assert "sees_activity=_ws_sees_activity" in endpoint and "refused_outside=_refused_outside" in endpoint
    from app.core import live_feed
    assert inspect.getsource(live_feed._viewer_key).rstrip().endswith(
        'return member.claims["sub"], member.claims["is_temporary"], member.refused_outside')


def test_a_socket_from_outside_carries_the_mark_for_its_whole_life(rule):
    rule(networks="192.0.2.0/24")
    seen = []

    async def inner(scope, receive, send):
        seen.append((admin_access.MARK in scope, admin_access.request_refused()))
        await send({"type": "websocket.close", "code": 1000})

    async def drive(client):
        scope = {"type": "websocket", "path": "/ws/monitor", "headers": [(b"host", b"testserver")],
                 "client": (client, 1), "query_string": b"", "root_path": "", "subprotocols": []}

        async def receive():
            return {"type": "websocket.connect"}

        async def send(message):
            pass
        await admin_access.AdminAccessMiddleware(inner)(scope, receive, send)

    run_coroutine(drive(OUTSIDE))
    run_coroutine(drive(INSIDE))
    assert seen == [(True, True), (False, False)]


# --- only an attempt on the administration is recorded ----------------------------------------------------------

def test_a_request_a_users_route_answered_is_never_recorded(rule):
    """Generated from the table: every route that is not the administration's, asked from outside, answers as it
    does inside and writes no row, including one whose path an administration route also takes."""
    written = rule(networks="192.0.2.0/24")
    for key, cls in surfaces.ROUTES.items():
        if cls == surfaces.ADMIN or key.startswith("WS "):
            continue
        method, template = key.split(" ", 1)
        sample = _sample(template)
        assert _call(method, sample, client=OUTSIDE)[0] == _call(method, sample, client=INSIDE)[0], key
    for method, path in (("GET", "/invites/abc"), ("GET", "/invites/abc/"), ("HEAD", "/users/me")):
        assert _call(method, path, client=OUTSIDE)[0] == _call(method, path, client=INSIDE)[0], path
    assert written == []


@pytest.mark.parametrize("method, path, template", [
    ("GET", "/settings", "/settings"),                 # the route would have taken it
    ("DELETE", "/settings", "/settings"),              # its path alone, and nothing else answered: 404
    ("GET", "/settings/", "/settings"),                # the redirect would have named it
    ("POST", "/email/templates", "/email/templates")])
def test_an_attempt_on_the_administration_is_recorded_with_its_route(rule, method, path, template):
    written = rule(networks="192.0.2.0/24")
    assert _call(method, path, client=OUTSIDE)[:2] == (404, '{"detail":"Not Found"}')
    assert written == [(admin_access.NETWORK, template, OUTSIDE, method)]


def test_a_route_the_table_does_not_know_is_hidden_from_outside_too(rule):
    """The documentation pages a development start adds are in no table: fail closed, as on the user surface."""
    from fastapi import FastAPI
    rule(networks="192.0.2.0/24")
    app = FastAPI()                                    # /openapi.json, /docs, /redoc

    @app.get("/users/me")
    def me():
        return {}
    assert admin_access.hide_from_refused(app) == 4    # the three pages and the redirect /docs/oauth2-redirect
    wrapped = {r.path for r in app.routes if getattr(r.matches, "_hides_from_refused", False)}
    assert wrapped == {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}
