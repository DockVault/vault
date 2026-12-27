"""Every per-address budget counts a client under one throttle subject, offline.

A per-address budget (the API limiter, the route limits, the sign-in limits, the SFTP key-offer limit,
SFTP admission and the rest) must key on ``sign_in_lockout.source_of(address)``, never on the raw
address: an IPv6 client has a whole /64 to pick addresses from, so a budget keyed on the full address
gives it a fresh allowance per address, and an IPv4 client written as IPv6 (``::ffff:a.b.c.d``) would
count apart from the same client written as IPv4. The smart lockout and the socket limiter have keyed
this way since 0.33.0; this file holds every other budget to the same subject.

Two halves:
- a source scan over app/ that flags a throttle key built from a raw address (with a control that
  proves the scan flags one), and pins every known per-address site as keyed on the subject;
- behaviour: for each budget, two addresses in one /64 meet the same bucket, an address in another
  /64 does not, and ``::ffff:198.51.100.7`` counts as ``198.51.100.7``.
"""
import ast
import pathlib
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

pytestmark = pytest.mark.unit

ROOT = pathlib.Path(__file__).resolve().parents[1]

SAME_A, SAME_B = "2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:fffe"   # one /64
OTHER = "2001:db8:1:3::1"                                                 # the next /64
MAPPED, PLAIN = "::ffff:198.51.100.7", "198.51.100.7"


# --------------------------------------------------------------------------------------------------
# The source scan
# --------------------------------------------------------------------------------------------------

# Calls that count a budget, and where their key is (a keyword, else the first positional argument).
SINKS = {"check_rate_limit": "identifier", "_db_throttle_hit": "identifier",
         "_db_throttle_charge": "identifier", "_windowed_count": "redis_key"}
# A call that returns the client's raw address, and parameter names that carry one.
RAW_CALLS = {"get_client_ip", "client_ip", "_client_ip"}
RAW_NAMES = {"ip", "ip_address", "client_ip", "peer", "peer_ip", "address", "addr", "remote_ip"}
# Both give the subject: source_of of an address in hand, throttle_subject of the request's (app/core/addresses.py).
SUBJECT = {"source_of", "throttle_subject"}


def _call_name(node):
    f = node.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _own_nodes(fn):
    """The nodes of a function's body, not those of the functions defined inside it."""
    stack = list(fn.body)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                stack.append(child)


class _Env:
    """What a name inside one function can hold: its parameters, its assignments and its loop targets."""

    def __init__(self, fn):
        a = fn.args
        self.params = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
        self.values = {}
        for node in _own_nodes(fn):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._bind(target, node.value)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self._bind(node.target, node.value)
            elif isinstance(node, ast.For):
                if isinstance(node.iter, (ast.Tuple, ast.List)):
                    for elt in node.iter.elts:
                        self._bind(node.target, elt)

    def _bind(self, target, value):
        if isinstance(target, ast.Name):
            self.values.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts):
                for t, v in zip(target.elts, value.elts):
                    self._bind(t, v)


class _Scanner:
    def __init__(self, sources):
        """``sources``: {label: source text}."""
        self.trees = {label: ast.parse(text) for label, text in sources.items()}
        self.functions = {}
        for tree in self.trees.values():
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions.setdefault(node.name, []).append(node)

    def raw(self, expr, env, seen=None, within=frozenset()):
        """The raw-address sources ``expr`` is built from, outside any source_of(...) call.

        ``seen`` is as in ``subject``: every helper and every name followed for this one question, so each is followed
        once and a source is told by the first way it is reached. ``within`` holds the helpers on the way here: one
        that calls itself is judged by what it is given.
        """
        seen = set() if seen is None else seen
        if isinstance(expr, ast.Call):
            name = _call_name(expr)
            if name in SUBJECT:
                return []
            if name in RAW_CALLS:
                return [f"{name}(...)"]
            if name in self.functions and name not in SINKS and name not in within:
                if name in seen:
                    return []
                seen.add(name)
                found = []
                seen.add(name)
                for helper in self.functions[name]:
                    helper_env = _Env(helper)
                    for node in _own_nodes(helper):
                        if isinstance(node, ast.Return) and node.value is not None:
                            found += [f"{name} -> {r}" for r in self.raw(node.value, helper_env, seen,
                                                                               within | {name})]
                return found
            parts = list(expr.args) + [k.value for k in expr.keywords]
            if isinstance(expr.func, ast.Attribute):
                parts.append(expr.func.value)
            return [r for p in parts for r in self.raw(p, env, seen, within)]
        if isinstance(expr, ast.Attribute):
            if expr.attr == "host" and isinstance(expr.value, ast.Attribute) and expr.value.attr == "client":
                return ["request.client.host"]
            return self.raw(expr.value, env, seen, within)
        if isinstance(expr, ast.Name):
            if (env, expr.id) in seen:
                return []
            if expr.id in env.values:
                seen.add((env, expr.id))
                return [r for v in env.values[expr.id] for r in self.raw(v, env, seen, within)]
            if expr.id in env.params and expr.id in RAW_NAMES:
                return [expr.id]
            return []
        return [r for child in ast.iter_child_nodes(expr) for r in self.raw(child, env, seen, within)]

    def keys(self):
        """[(label, function, sink, raw sources, keyed on the subject)] for every budget counted."""
        out = []
        for label, tree in self.trees.items():
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                env = _Env(fn)
                for node in _own_nodes(fn):
                    if not (isinstance(node, ast.Call) and _call_name(node) in SINKS):
                        continue
                    kw = {k.arg: k.value for k in node.keywords}
                    key = kw.get(SINKS[_call_name(node)]) or (node.args[0] if node.args else None)
                    if key is None:
                        continue
                    out.append((label, fn.name, _call_name(node), self.raw(key, env),
                                self.subject(key, env)))
        return out

    def subject(self, expr, env, seen=None):
        """Whether a source_of(...) call is reachable from ``expr`` (through names and helpers).

        ``seen`` holds every helper and every name already followed for this one question, not only
        those on the current path. Whether source_of is reachable does not depend on the way a helper
        was reached, so following each once gives the same answer, and keeps the scan linear where
        methods of one name call one another (following every path took longer than a test may).
        A name is keyed on its ``_Env`` itself, which the set keeps alive, so no id is reused.
        """
        seen = set() if seen is None else seen
        for node in ast.walk(expr):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name in SUBJECT:
                    return True
                if name in self.functions and name not in seen:
                    seen.add(name)
                    for helper in self.functions[name]:
                        helper_env = _Env(helper)
                        for ret in _own_nodes(helper):
                            if isinstance(ret, ast.Return) and ret.value is not None and \
                                    self.subject(ret.value, helper_env, seen):
                                return True
            if isinstance(node, ast.Name) and (env, node.id) not in seen and node.id in env.values:
                seen.add((env, node.id))
                if any(self.subject(v, env, seen) for v in env.values[node.id]):
                    return True
        return False


def _app_sources():
    return {str(p.relative_to(ROOT)).replace("\\", "/"): p.read_text(encoding="utf-8")
            for p in sorted((ROOT / "app").rglob("*.py"))}


@pytest.fixture(scope="module")
def scanned():
    return _Scanner(_app_sources()).keys()


def test_no_budget_is_keyed_on_a_raw_address(scanned):
    raw = [f"{label}:{fn} {sink}: {sources}" for label, fn, sink, sources, _ in scanned if sources]
    assert not raw, ("a per-address budget is keyed on the raw address; key it on "
                     "addresses.throttle_subject(address):\n" + "\n".join(raw))


# Every per-address budget known when this file was written, by (file, function, sink). A site that
# stops reaching source_of fails here even if the scan's raw-address rules no longer see it.
KEYED_ON_THE_SUBJECT = {
    ("app/api/api_server.py", "get_invite", "check_rate_limit"),
    ("app/api/api_server.py", "_accept_invite", "check_rate_limit"),                # accept_invite's body
    ("app/api/api_server.py", "forgot_password", "check_rate_limit"),
    ("app/api/api_server.py", "get_reset", "check_rate_limit"),
    ("app/api/api_server.py", "do_reset", "check_rate_limit"),
    ("app/api/api_server.py", "_self_signup", "check_rate_limit"),                  # self_signup's body
    ("app/api/api_server.py", "second_factor_login_verify", "check_rate_limit"),
    ("app/api/api_server.py", "second_factor_step_up", "check_rate_limit"),
    ("app/api/api_server.py", "redeem_note_link", "check_rate_limit"),
    ("app/api/api_server.py", "_publiclink_open", "check_rate_limit"),
    ("app/api/api_server.py", "_serve_public_link_download", "check_rate_limit"),   # download_public_link's body
    ("app/api/api_server.py", "_receiver_admit", "check_rate_limit"),
    ("app/core/rate_limiter.py", "dispatch", "check_rate_limit"),
    ("app/core/rate_limiter.py", "wrapper", "check_rate_limit"),
    ("app/services/auth_service.py", "_redis_rate_limit", "check_rate_limit"),
    ("app/services/auth_service.py", "_db_fallback_rate_limit", "_db_throttle_charge"),
    ("app/services/security_monitor.py", "record_failed_login", "_windowed_count"),
    ("app/sftp/sftp_server.py", "_sftp_key_throttled", "check_rate_limit"),
    ("app/sftp/sftp_server.py", "_sftp_key_throttled", "_db_throttle_hit"),
}


def test_every_known_per_address_budget_reaches_the_subject(scanned):
    keyed = {(label, fn, sink) for label, fn, sink, _raw, subject in scanned if subject}
    missing = sorted(KEYED_ON_THE_SUBJECT - keyed)
    assert not missing, f"these per-address budgets no longer key on source_of: {missing}"
    # Each route with a per-(address, token) bucket keys BOTH of its address buckets on the subject.
    counts = {}
    for label, fn, sink, _raw, subject in scanned:
        if subject and fn in ("redeem_note_link", "_publiclink_open", "_receiver_admit"):
            counts[fn] = counts.get(fn, 0) + 1
    assert counts == {"redeem_note_link": 2, "_publiclink_open": 2, "_receiver_admit": 2}


CONTROL = '''
def get_client_ip(request): ...
def source_of(a): ...
def keyed(ip): return f"k:{ip}"
def route(request, token):
    client_ip = get_client_ip(request)
    for ident, pfx in ((client_ip, "a"), (token, "b")):
        _rl.check_rate_limit(identifier=ident, limit=1, window=1, prefix=pfx)
    _rl.check_rate_limit(identifier=f"{client_ip}:{token}", limit=1, window=1)
    _rl.check_rate_limit(keyed(client_ip), 1, 1)
    bucket, entry = f"x:{request.client.host}", 1
    _rl.check_rate_limit(bucket, 1, 1)
def svc(self, ip_address):
    self._db_throttle_charge(ip_address, "a", 1, 1)
def fine(request, token, ip_address):
    s = source_of(get_client_ip(request))
    _rl.check_rate_limit(identifier=s, limit=1, window=1)
    _rl.check_rate_limit(identifier=f"{source_of(ip_address)}:{token}", limit=1, window=1)
    _rl.check_rate_limit(identifier=str(token), limit=1, window=1)
'''


def test_the_scan_flags_a_raw_address_control():
    """The instrument, checked: every raw shape in CONTROL is flagged, and none of the subject ones."""
    found = _Scanner({"control.py": CONTROL}).keys()
    flagged = [(fn, bool(raw)) for _label, fn, _sink, raw, _subject in found]
    assert flagged == [("route", True), ("route", True), ("route", True), ("route", True),
                       ("svc", True), ("fine", False), ("fine", False), ("fine", False)], flagged


# --------------------------------------------------------------------------------------------------
# Behaviour: each budget, two addresses in one /64
# --------------------------------------------------------------------------------------------------

def _request(address, path="/x"):
    from starlette.requests import Request
    return Request({"type": "http", "method": "POST", "path": path, "raw_path": path.encode(),
                    "query_string": b"", "headers": [], "client": (address, 40000),
                    "server": ("testserver", 80), "scheme": "http", "root_path": ""})


def test_source_of_groups_a_64_and_maps_ipv4():
    from app.core.sign_in_lockout import source_of
    assert source_of(SAME_A) == source_of(SAME_B) == "2001:db8:1:2::/64"
    assert source_of(OTHER) != source_of(SAME_A)
    assert source_of(MAPPED) == source_of(PLAIN) == PLAIN


def test_the_api_limiter_keys_one_subject_per_client():
    from app.core.rate_limiter import RateLimitMiddleware
    mw = RateLimitMiddleware(app=lambda *a: None, rate_limiter=None)
    key = lambda a: mw._get_client_identifier(_request(a))  # noqa: E731
    assert key(SAME_A) == key(SAME_B) == "ip:2001:db8:1:2::/64"
    assert key(OTHER) == "ip:2001:db8:1:3::/64"
    assert key(MAPPED) == key(PLAIN) == "ip:198.51.100.7"


def test_the_route_decorator_keys_one_subject_per_client(monkeypatch):
    from app.core import rate_limiter as RL
    seen = []

    class _Fake:
        def __init__(self, _redis):
            pass

        def check_rate_limit(self, identifier, limit, window, prefix="rate_limit", **_kw):
            seen.append(identifier)
            return True, limit, 0

    monkeypatch.setattr(RL, "RateLimiter", _Fake)

    @RL.rate_limit(limit=5, window=60)
    async def endpoint(request):
        return "ok"

    for a in (SAME_A, SAME_B, OTHER, MAPPED, PLAIN):
        assert run_coroutine(endpoint(request=_request(a))) == "ok"
    assert seen == ["ip:2001:db8:1:2::/64"] * 2 + ["ip:2001:db8:1:3::/64"] + ["ip:198.51.100.7"] * 2


class _Recorder:
    """A limiter that records each bucket it is asked to count and refuses (so a route stops at it)."""

    def __init__(self, allow=True):
        self.calls, self.allow = [], allow

    def check_rate_limit(self, identifier, limit, window, prefix="rate_limit", fail_open=True, entry_id=None):
        self.calls.append((prefix, identifier))
        return self.allow, 0, 0


def test_the_sign_in_limits_key_one_subject_per_client(monkeypatch):
    from app.core import rate_limiter as RL
    from app.services.auth_service import AuthService
    rec = _Recorder()
    monkeypatch.setattr(RL, "rate_limiter", rec)
    svc = AuthService(db=None)
    for a in (SAME_A, SAME_B, OTHER, MAPPED, PLAIN):
        svc._check_rate_limit("someone", a)
    users = [i for p, i in rec.calls if i.startswith("login_user:")]
    ips = [i for p, i in rec.calls if i.startswith("login_ip:")]
    assert ips == ["login_ip:2001:db8:1:2::/64"] * 2 + ["login_ip:2001:db8:1:3::/64"] + \
        ["login_ip:198.51.100.7"] * 2
    assert users[0] == users[1] != users[2] and users[3] == users[4] and users[0].endswith("|2001:db8:1:2::/64")


def test_the_sign_in_limits_durable_fallback_keys_one_subject_per_client(monkeypatch):
    from app.core import rate_limiter as RL
    from app.services.auth_service import AuthService

    class _Down:
        def check_rate_limit(self, *a, **kw):
            raise RL.RateLimiterUnavailable("down")

    charged = []
    monkeypatch.setattr(RL, "rate_limiter", _Down())
    monkeypatch.setattr(AuthService, "_db_throttle_charge",
                        lambda self, ident, action, limit, window: (charged.append((action, ident)) or
                                                                    (True, 0, (action, ident))))
    svc = AuthService(db=None)
    for a in (SAME_A, SAME_B, MAPPED, PLAIN):
        svc._check_rate_limit("someone", a)
    ips = [i for action, i in charged if action == "login_ip"]
    users = [i for action, i in charged if action == "login_user"]
    assert ips == ["2001:db8:1:2::/64"] * 2 + ["198.51.100.7"] * 2
    assert users[0] == users[1] and users[2] == users[3] and users[0] != users[2]


def test_the_failed_sign_in_alert_counts_one_subject_per_client(monkeypatch):
    from app.services.security_monitor import SecurityMonitor
    keys = []
    mon = SecurityMonitor.__new__(SecurityMonitor)
    mon._login_attempts = __import__("collections").defaultdict(__import__("collections").deque)
    mon.failed_login_window_minutes = 15
    mon.failed_login_threshold = 10 ** 6

    def _count(self, redis_key, window_seconds, fallback, amount=1):
        keys.append(redis_key)
        return 1

    monkeypatch.setattr(SecurityMonitor, "_windowed_count", _count)
    for a in (SAME_A, SAME_B, MAPPED, PLAIN):
        try:
            mon.record_failed_login("someone", a, "wrong password")
        except Exception:
            pass  # only the counter's key matters here
    assert len(keys) == 4 and keys[0] == keys[1] and keys[2] == keys[3] and keys[0] != keys[2]
    assert keys[0].endswith(":2001:db8:1:2::/64") and keys[2].endswith(":198.51.100.7")


def test_the_sftp_key_offer_limit_keys_one_subject_per_client(monkeypatch):
    from app.core import rate_limiter as RL
    from app.core.name_keys import name_key
    from app.sftp import sftp_server as S
    rec = _Recorder()
    monkeypatch.setattr(RL, "rate_limiter", rec)
    for a in (SAME_A, SAME_B, OTHER, MAPPED, PLAIN):
        assert S._sftp_key_throttled(a, "alice") is False
    alice = name_key("alice")
    assert [i for _p, i in rec.calls] == [f"sftp_pk:2001:db8:1:2::/64:{alice}"] * 2 + \
        [f"sftp_pk:2001:db8:1:3::/64:{alice}"] + [f"sftp_pk:198.51.100.7:{alice}"] * 2
    # The name is its keyed stand-in, in the cache key and in the durable fallback's row, never as typed.
    assert not [i for _p, i in rec.calls if "alice" in i] and "alice" not in S._sftp_key_subject(PLAIN, "alice")
    S._sftp_key_throttled(PLAIN, "bob")
    assert rec.calls[-1][1] == f"sftp_pk:198.51.100.7:{name_key('bob')}" != rec.calls[-2][1], "each name has its own"


def test_the_sftp_key_offer_limit_fallback_and_clear_use_the_same_subject(monkeypatch):
    from app.core import rate_limiter as RL
    from app.core.name_keys import name_key
    from app.core import database, redis_guard
    from app.sftp import sftp_server as S

    class _Down:
        def check_rate_limit(self, *a, **kw):
            raise RL.RateLimiterUnavailable("down")

    hits, deleted, filtered = [], [], []
    monkeypatch.setattr(RL, "rate_limiter", _Down())
    monkeypatch.setattr(S.AuthService, "_db_throttle_hit",
                        staticmethod(lambda ident, action, limit, window: (hits.append(ident) or (True, 0))))
    monkeypatch.setattr(database, "redis_client", SimpleNamespace(delete=lambda key: deleted.append(key)))
    monkeypatch.setattr(redis_guard, "best_effort", lambda _name, fn, *a, **kw: fn())

    class _Query:
        def filter(self, *conds):
            filtered.extend(str(c.right.value) for c in conds if hasattr(c, "right") and
                            getattr(c.left, "key", "") == "identifier")
            return self

        def delete(self, **_kw):
            return 0

    class _Db:
        def query(self, _model):
            return _Query()

    class _Ctx:
        def __enter__(self):
            return _Db()

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(database, "get_db_context", lambda: _Ctx())
    S._sftp_key_throttled(SAME_A, "alice")
    S._sftp_key_clear(SAME_B, "alice")
    alice = name_key("alice")
    assert hits == [f"2001:db8:1:2::/64:{alice}"]
    assert deleted == [f"rate_limit:sftp_pk:2001:db8:1:2::/64:{alice}"], "the cache key cleared is the one charged"
    assert filtered == [f"2001:db8:1:2::/64:{alice}"], "the durable row cleared is the one charged"


def test_sftp_admission_counts_one_subject_per_client():
    from app.sftp.sftp_server import _ConnectionAdmission
    adm = _ConnectionAdmission(max_total=0, max_per_ip=1, max_authenticated_per_ip=1)
    assert adm.admit(SAME_A) is True
    assert adm.admit(SAME_B) is False, "a second address in the same /64 shares the pre-auth cap"
    assert adm.admit(OTHER) is True, "another /64 has its own"
    assert adm.admit(PLAIN) is True and adm.admit(MAPPED) is False, "IPv4 written as IPv6 is the same client"
    assert adm.authenticated(SAME_B) is True        # moves the /64's connection to the session count
    assert adm.admit(SAME_A) is True                # which frees the /64's pre-auth slot
    assert adm.authenticated(SAME_A) is False, "the /64 shares the authenticated cap too"
    adm.release(SAME_B, authenticated=True)         # released under another address of the /64
    assert adm.authenticated(SAME_A) is True
    adm.release(SAME_A, authenticated=True)
    adm.release(MAPPED)
    assert adm.admit(PLAIN) is True, "a release under the mapped form frees the IPv4 slot"


# The public routes with a per-address budget: (function, extra arguments, the bucket prefixes keyed by
# address). Each is called with a limiter that refuses, so it stops at its limit before any other work.
def _routes():
    from app.api import api_server as A
    user = SimpleNamespace(id="u-1", _is_temp_session=False)
    return [
        (A.get_invite, {"token": "t" * 40}, ["invite_lookup"]),
        (A.accept_invite, {"token": "t" * 40, "payload": A.InviteAccept(password="p" * 12)}, ["invite_accept_ip"]),
        (A.forgot_password, {"body": A.ForgotPasswordRequest(identifier="x")}, ["forgot_password_ip"]),
        (A.get_reset, {"token": "t" * 40}, ["reset_lookup_ip"]),
        (A.do_reset, {"token": "t" * 40, "body": A.ResetPasswordRequest(new_password="p" * 12)}, ["reset_do_ip"]),
        (A.self_signup, {"payload": A.SignupRequest.model_construct(username="newbie", password="p" * 12,
                                                                    email=None)}, ["signup_ip"]),
        (A.second_factor_login_verify, {"body": A.SecondFactorVerifyRequest(), "principal": (user, None)},
         ["sf_login_verify"]),
        (A.second_factor_step_up, {"body": A.SecondFactorStepUpRequest(action="public_link.create"),
                                   "current_user": user}, ["sf_step_up"]),
        (A.redeem_note_link, {"token": "t" * 40, "payload": A.NoteLinkRedeem()},
         ["notelink_redeem", "notelink_redeem_ip"]),
        (A.redeem_public_link, {"token": "t" * 40, "payload": A.PublicLinkRedeem()},
         ["publiclink_redeem", "publiclink_redeem_ip"]),
        (A.download_public_link, {"token": "t" * 40, "file_id": "f", "x_download_grant": "g"},
         ["publiclink_download_ip"]),
        (A.receiver_upload_page_info, {"token": "t" * 40}, ["receiver_page"]),
        (A.open_receiver_upload_session,
         {"token": "t" * 40, "payload": A.ReceiverUploadOpen(filename="a", total_size=1, total_chunks=1)},
         ["receiver_open", "receiver_open_ip"]),
        (A.finish_sign_in, {"body": A.SignInFinishRequest(code="c" * 43, verifier="v" * 43)}, ["sign_in_finish"]),
        (A.finish_quiet_sign_in, {"body": A.SignInFinishRequest(code="c" * 43, verifier="v" * 43)}, ["sso_quiet_finish"]),
        # Passkeys: the challenge anyone may ask for, the challenge for a session's or a pending sign-in's own keys,
        # and the second step met by a passkey (the budget of the second step whatever the factor).
        (A.passkey_sign_in_options, {"body": A.PasskeySignInOptionsRequest()}, ["passkey_challenge"]),
        (A.passkey_step_up_options, {"current_user": user}, ["passkey_challenge_session"]),
        (A.passkey_second_factor_options, {"principal": (user, SimpleNamespace(attempts=0))},
         ["passkey_challenge_session"]),
        (A.passkey_second_factor_verify,
         {"body": A.PasskeyAssertionRequest(challenge_id="c" * 32, credential={}), "principal": (user, None)},
         ["sf_login_verify"]),
        # A lookup of a person by username (app/core/contacts.py): its address's budget beside its account's.
        (A.lookup_contact, {"username": "bob", "current_user": user}, ["contact_lookup_ip"]),
    ]


# The budgets kept for a place and an account together, whose key names no address (api_server._second_factor_subject).
NAMES_NO_ADDRESS = {"sf_login_verify", "sf_step_up"}


# A budget that sits in a helper is tested through every route that calls the helper.
HELPERS = {"_serve_public_link_download": {"download_public_link"},
           "_publiclink_open": {"redeem_public_link"},
           "_receiver_admit": {"open_receiver_upload_session"},
           "_accept_invite": {"accept_invite"},
           "_self_signup": {"self_signup"},
           "_passkey_limit_challenge": {"passkey_sign_in_options"},
           "_redeem_a_sign_in_code": {"finish_sign_in", "finish_quiet_sign_in"},
           "_passkey_challenge_for": {"passkey_step_up_options", "passkey_second_factor_options"},
           # GET /users/search outside prefix charges the same budgets (search_users is kept per account below).
           "_charge_lookup": {"lookup_contact", "search_users"}}
# Budgets of a signed-in account kept per account, not per client: each has its own test.
# (The code that confirms an account's own address: tests/test_email_confirmation_admin.py; a contact request's hour
# and day: tests/test_contacts.py; tries at an address, kept per account or per invitation:
# tests/test_email_change_answers.py; the proofs a passkey's registration and its switch ask for:
# tests/test_passkey_routes.py and tests/test_passkey_offer.py; the look-ups before a note is sent:
# tests/test_notes_sent_encrypted.py.)
PER_ACCOUNT = {"search_users", "_count_a_try_at_a_passkey", "_email_confirmation_limit", "_charge_contact_request",
               "_count_address_try", "note_public_keys"}


def _route_keys(monkeypatch, fn, kwargs, address):
    from fastapi import HTTPException
    from app.core import rate_limiter as RL
    rec = _Recorder(allow=False)
    monkeypatch.setattr(RL.rate_limiter, "check_rate_limit", rec.check_rate_limit)
    with pytest.raises(HTTPException) as refused:
        run_coroutine(fn(request=_request(address), db=None, **kwargs))
    assert refused.value.status_code == 429, (fn.__name__, refused.value.status_code, refused.value.detail)
    return dict(rec.calls)


def test_every_public_route_budget_keys_one_subject_per_client(monkeypatch):
    for fn, kwargs, prefixes in _routes():
        a, b, other = (_route_keys(monkeypatch, fn, kwargs, x) for x in (SAME_A, SAME_B, OTHER))
        m, p = (_route_keys(monkeypatch, fn, kwargs, x) for x in (MAPPED, PLAIN))
        for prefix in prefixes:
            assert prefix in a, (fn.__name__, prefix, a)
            assert a[prefix] == b[prefix], f"{fn.__name__} {prefix}: one /64 must share the bucket"
            assert a[prefix] != other[prefix], f"{fn.__name__} {prefix}: another /64 has its own"
            assert SAME_A not in a[prefix] and m[prefix] == p[prefix], (fn.__name__, prefix, m, p)
            if prefix in NAMES_NO_ADDRESS:
                assert not [k for k in (a, m) if "2001:db8" in k[prefix] or "198.51.100" in k[prefix]], (prefix, a, m)
            else:
                assert "2001:db8:1:2::/64" in a[prefix] and "198.51.100.7" in p[prefix], (fn.__name__, prefix, a, p)


def test_a_second_factors_count_is_the_places_own_and_names_neither_place_nor_other_accounts():
    """Ten answers in five minutes from one place for one account: the place is a keyed stand-in made for the
    account, so the key names no address and does not tell which accounts were used from one place. It stays a count
    of the place: somebody with a person's password, or a session taken from them, who uses up a count of their own
    leaves the person's own place its ten."""
    from app.api import api_server as A
    ann, ben = SimpleNamespace(id="u-ann"), SimpleNamespace(id="u-ben")
    subject = A._second_factor_subject
    assert subject(ann, SAME_A) == subject(ann, SAME_B) and subject(ann, MAPPED) == subject(ann, PLAIN)
    assert len({subject(ann, PLAIN), subject(ann, OTHER), subject(ann, SAME_A)}) == 3, "each place has its own count"
    place, account = subject(ann, PLAIN).split(":")
    assert account == "u-ann" and len(place) == 32 and set(place) <= set("0123456789abcdef")
    assert place != subject(ben, PLAIN).split(":")[0], "one place has another stand-in for each account"


def test_every_public_route_budget_answers_503_while_the_limiter_cannot_count(monkeypatch):
    """Each of these budgets fails closed: while the limiter cannot count (Redis down, or its breaker open), the
    route refuses with 503 and goes no further, never with 500. The second-factor sign-in step and the step-up let
    the limiter's own error through, which the server answered with 500."""
    from fastapi import HTTPException
    from app.core import rate_limiter as RL

    def _cannot_count(*a, **kw):
        # As the real limiter does: a budget that fails open lets the request through while it cannot count.
        if kw.get("fail_open", True):
            return True, 0, 0
        raise RL.RateLimiterUnavailable("down")

    monkeypatch.setattr(RL.rate_limiter, "check_rate_limit", _cannot_count)
    routes = _routes()
    # The table is every route of the server with a fail-closed budget, but the ones kept per signed-in account
    # (a budget in a helper is listed under the routes that call it).
    tree = ast.parse((ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8"))
    closed = {fn.name for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
              and any(isinstance(k, ast.keyword) and k.arg == "fail_open" and getattr(k.value, "value", None) is False
                      for k in ast.walk(fn))}
    assert PER_ACCOUNT <= closed and set(HELPERS) <= closed, sorted(closed)
    closed = set().union(*(HELPERS.get(name, {name}) for name in closed))
    assert closed - PER_ACCOUNT == {fn.__name__ for fn, _k, _p in routes}, sorted(closed)
    for fn, kwargs, _prefixes in routes:
        with pytest.raises(HTTPException) as refused:
            run_coroutine(fn(request=_request(PLAIN), db=None, **kwargs))
        assert refused.value.status_code == 503, (fn.__name__, refused.value.status_code, refused.value.detail)


# The budgets that fail closed outside the server's main module, by the function that keeps each, and what it does
# while the limiter cannot count: 503 for a route of the web app; the provider's logout answers the provider its own
# code for a logout that failed; the count of refused logouts writes nothing.
OTHER_MODULES = {
    "calendar_router.py": {"_charge": 503},
    "chat_router.py": {"_charge": 503},
    "email_studio_router.py": {"_rate_limit": 503},
    "person_card_router.py": {"_charge": 503},
    "profile_photos_router.py": {"_charge": 503},
    "push_router.py": {"_charge": 503},
    "rooms_router.py": {"_charge": 503, "_public_charge": 503},
    "sso_router.py": {"_limit_start": 503, "_limit_quiet_start": 503, "_invitation_for_start": 503, "_claim_handover": 503,
                      "backchannel_logout": "its own answer", "_note_refused_logout": "writes nothing"},
}


def _fail_closed_functions(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {fn.name for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(isinstance(k, ast.keyword) and k.arg == "fail_open" and getattr(k.value, "value", None) is False
                    for k in ast.walk(fn))}


def test_every_budget_outside_the_main_module_that_fails_closed_answers_503_too(monkeypatch):
    """The same rule for every other module of routes: a budget that fails closed refuses with 503 while the limiter
    cannot count, never with 500. The table is every such function under app/api but the main module's, read from
    the source, so a new one fails here until it is listed and answers so."""
    from fastapi import HTTPException
    from app.core import rate_limiter as RL
    found = {}
    for path in sorted((ROOT / "app" / "api").glob("*.py")):
        if path.name != "api_server.py":
            names = _fail_closed_functions(path)
            if names:
                found[path.name] = names
    assert found == {name: set(table) for name, table in OTHER_MODULES.items()}, found

    def _cannot_count(*a, **kw):
        if kw.get("fail_open", True):
            return True, 0, 0
        raise RL.RateLimiterUnavailable("down")
    monkeypatch.setattr(RL.rate_limiter, "check_rate_limit", _cannot_count)
    from app.api import calendar_router as CA
    from app.api import chat_router as CH
    from app.api import email_studio_router as E
    from app.api import person_card_router as PC
    from app.api import profile_photos_router as PP
    from app.api import push_router as PU
    from app.api import rooms_router as RM
    from app.api import sso_router as S
    monkeypatch.setattr(E._rate_limiter, "check_rate_limit", _cannot_count)
    monkeypatch.setattr(S, "_api", lambda: SimpleNamespace(
        get_client_ip=lambda request: PLAIN, _invite_pepper=lambda: "pepper"))
    body = SimpleNamespace(code="c" * 43, verifier="v" * 43)
    calls = {
        ("calendar_router.py", "_charge"): lambda: CA._charge(SimpleNamespace(id="u-1"), (1, 60, "x")),
        ("chat_router.py", "_charge"): lambda: CH._charge(SimpleNamespace(id="u-1"), (1, 60, "x")),
        ("email_studio_router.py", "_rate_limit"):
            lambda: E._rate_limit("admin-1", limit=1, window=60, prefix="x", detail="too many"),
        ("person_card_router.py", "_charge"): lambda: PC._charge(SimpleNamespace(id="u-1")),
        ("profile_photos_router.py", "_charge"): lambda: PP._charge(SimpleNamespace(id="u-1")),
        ("push_router.py", "_charge"): lambda: PU._charge(SimpleNamespace(id="u-1"), (1, 60, "x")),
        ("rooms_router.py", "_charge"): lambda: RM._charge(SimpleNamespace(id="u-1"), (1, 60, "x")),
        ("rooms_router.py", "_public_charge"): lambda: RM._public_charge(_request(PLAIN), "t" * 43),
        ("sso_router.py", "_limit_start"): lambda: S._limit_start(PLAIN),
        ("sso_router.py", "_limit_quiet_start"): lambda: S._limit_quiet_start(PLAIN, "a-note"),
        ("sso_router.py", "_invitation_for_start"): lambda: S._invitation_for_start(None, "t" * 43, PLAIN),
        ("sso_router.py", "_claim_handover"):
            lambda: S._claim_handover(None, _request(PLAIN), SimpleNamespace(id="u-1"), body, purpose="link"),
    }
    for module, table in OTHER_MODULES.items():
        for name, answer in table.items():
            if answer != 503:
                continue
            with pytest.raises(HTTPException) as refused:
                calls[(module, name)]()
            assert refused.value.status_code == 503, (module, name, refused.value.status_code, refused.value.detail)
    # The count of refused logouts: nothing is written, and nothing is raised.
    written = []
    monkeypatch.setattr(S, "_audit", lambda *a, **k: written.append(a))
    assert S._note_refused_logout(None, "provider-1", "source", PLAIN, reason="busy") is None and written == []


def test_every_compliance_step_up_counts_one_subject_per_client(monkeypatch):
    """The steps of compliance access are earned at the same step-up route as any other action, on the same
    budget: two addresses in one /64 share it and another /64 has its own, for each of the steps."""
    from app.api import api_server as A
    from app.core import second_factor_actions as acts
    user = SimpleNamespace(id="u-1", _is_temp_session=False)
    assert len(acts.COMPLIANCE_STEP_UPS) >= 8
    for action in acts.COMPLIANCE_STEP_UPS:
        kwargs = {"body": A.SecondFactorStepUpRequest(action=action), "current_user": user}
        a, b, other = (_route_keys(monkeypatch, A.second_factor_step_up, kwargs, x) for x in (SAME_A, SAME_B, OTHER))
        assert a["sf_step_up"] == b["sf_step_up"], (action, a, b)
        assert a["sf_step_up"] != other["sf_step_up"], (action, a, other)
        assert a["sf_step_up"].endswith(":u-1") and "2001:db8" not in a["sf_step_up"], (action, a)
