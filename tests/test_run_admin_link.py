"""A temporary administrator's one-time link (app/core/run_admins.py; the reset routes of app/api/api_server.py),
offline on a real database: tests/test_run_admins.py's world, a throwaway SQLite database holding every table, the
account made by the host command itself (admin-account make), and each request sent through the application.

The host gives the link once, as ``/#reset=<token>``: a fragment, which no server, proxy or access gate sees. The page
reads it when it loads and sends the token in a request's body, to POST /reset/check and POST /reset/use, which answer
as GET and POST /reset/{token} do, with the same throttles. The link sets the account's password once, at the
administration while the run it was made for is the one served there."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _insert, _person, _rows, world  # noqa: E402,F401
from test_run_admins import _record, running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import admin_run, rate_limiter, surfaces  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

UNKNOWN = {"detail": "This reset link is invalid or has expired."}
CHOSEN = "Run-Admin-Passw0rd!42"
ADDRESS = "203.0.113.9"


@pytest.fixture
def linked(running, monkeypatch):
    """The world of an on-demand deployment whose administration runs, with every throttle the reset routes ask
    recorded (and let through) instead of kept in Redis."""
    w = running
    w.throttled = []

    def check_rate_limit(identifier, limit, window, prefix="rate_limit", fail_open=True, **_kw):
        w.throttled.append({"identifier": identifier, "limit": limit, "window": window, "prefix": prefix,
                            "fail_open": fail_open})
        return True, limit, 0
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", check_rate_limit)
    for name in ("_current", "_stop_reason", "_record_closed"):
        monkeypatch.setattr(admin_run, name, getattr(admin_run, name))
    w.run = _record(w)
    return w


def _serve_the_administration(w, run=None):
    """This process is the administration on demand's, serving ``run`` (the open one by default)."""
    value = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]
    until = datetime.strptime(value["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    surfaces.serve_as(surfaces.ADMIN)
    admin_run.serve(admin_run.Run(id=run or w.run, until=until, boot="b" * 32, run_dir="/nowhere"))


def _serve_the_web_address():
    """This process is the web address's: the user surface, which serves no run."""
    surfaces.serve_as(surfaces.USER)
    admin_run.serve(None)


def _made(capsys):
    """A temporary administrator made from the host for the open run: (its name, its link's token)."""
    answer, code, _err = _host(capsys, "admin-account", "make")
    assert code == 0, answer
    assert answer["path"].startswith("/#reset=")
    return answer["username"], answer["path"][len("/#reset="):]


def _ask(w, method, path, body=None, headers=()):
    """(status, answer) of one request through the application, on the world's database, with ``headers`` (pairs
    of strings) besides its content type. ``path`` may carry a query (``?limit=5``)."""
    factory = w.factory
    path, _, query = path.partition("?")

    def db_dep():
        session = factory()
        try:
            yield session
        finally:
            session.close()
    out = {}

    async def drive():
        payload = json.dumps(body).encode() if body is not None else b""
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": query.encode(), "headers": [(b"content-type", b"application/json"),
                                                  *((k.lower().encode(), v.encode()) for k, v in headers)],
                 "client": (ADDRESS, 1234), "server": ("testserver", 80), "scheme": "https"}
        chunks = []

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
        await api.app(scope, receive, send)
        out["body"] = json.loads(b"".join(chunks) or b"null")
    api.app.dependency_overrides[api.get_db] = db_dep
    try:
        run_coroutine(drive(), timeout=60)
    finally:
        api.app.dependency_overrides.pop(api.get_db, None)
    return out["status"], out["body"]


def _check(w, token):
    return _ask(w, "POST", "/reset/check", {"token": token})


def _use(w, token, password=CHOSEN):
    return _ask(w, "POST", "/reset/use", {"token": token, "new_password": password})


def _account(w, name):
    (row,) = _rows(w, "users", username=name)
    return row


def _link_of(w, user_id):
    return _rows(w, "password_reset_tokens", user_id=user_id)


def _signs_in_with(w, name, password):
    from app.core.security import verify_password
    return verify_password(password, _account(w, name)["password_hash"])


def _nobody_knows(w, name):
    from app.core import password_origin
    with w.factory() as db:
        return password_origin.nobody_knows(db.query(m.User).filter(m.User.username == name).one())


# --------------------------------------------------------------------------- the link at the administration

def test_the_link_sets_a_password_once(linked, capsys):
    """At the administration, during its run: the page asks whether the link is good (the account's name comes
    back) and sets the password with it. The password is the account's own: the server's operator made the link,
    so it was made by no other account, and nobody knew the password before. The link is spent: a second use, and
    a second look, answer as an unknown link, and nothing changes."""
    w = linked
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _check(w, token) == (200, {"username": name})
    assert _nobody_knows(w, name)
    assert _use(w, token) == (200, {"ok": True})
    assert _signs_in_with(w, name, CHOSEN) and not _nobody_knows(w, name)
    row = _account(w, name)
    assert (row["password_set_by"], row["password_set_by_other_at"], row["is_active"]) == (None, None, True)
    (link,) = _link_of(w, row["id"])
    assert link["consumed_at"] is not None
    (done,) = _rows(w, "audit_logs", action="password_reset_completed")
    assert (done["user_id"], done["details"]) == (row["id"], {"link_made_by_other": False})
    assert _use(w, token, "Another-Passw0rd!43") == (404, UNKNOWN)
    assert _check(w, token) == (404, UNKNOWN)
    assert _signs_in_with(w, name, CHOSEN)
    assert len(_rows(w, "audit_logs", action="password_reset_completed")) == 1


def test_a_used_link_is_refused(linked, capsys):
    """Spent by its use, a link answers as one that never existed, at the look and at the use alike, and is not
    taken for a refusal (no row says it was refused)."""
    w = linked
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})
    before = _account(w, name)
    for asked in (_check(w, token), _use(w, token, "Another-Passw0rd!43")):
        assert asked == (404, UNKNOWN)
    assert _account(w, name) == before
    assert _rows(w, "audit_logs", action="password_reset_link_refused") == []


def test_an_expired_link_is_refused(linked, capsys):
    """Past its end, the link answers as an unknown one, and the password stays one nobody knows."""
    w = linked
    name, token = _made(capsys)
    _serve_the_administration(w)
    t = w.md.tables["password_reset_tokens"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.user_id == _account(w, name)["id"]).values(
            expires_at=datetime.utcnow() - timedelta(seconds=1)))
    assert _check(w, token) == (404, UNKNOWN)
    assert _use(w, token) == (404, UNKNOWN)
    assert _nobody_knows(w, name) and _account(w, name)["password_set_by"] is None


# --------------------------------------------------------------------------- the routes that take the token in a body

def _a_persons_link(w):
    """A reset link the server's operator made for a person, as the host's and an administrator's links are made."""
    uid = _person(w, "ann", email="ann@example.com")
    with w.factory() as db:
        link = api._mint_reset_link(db, db.get(m.User, uid), "https://vault.example", created_by_id=None)
    return link.split("?reset=")[1]


@pytest.mark.parametrize("surface", ["web address", "administration"])
def test_the_body_routes_answer_as_the_path_routes(linked, capsys, surface):
    """POST /reset/check answers as GET /reset/{token}, and POST /reset/use as POST /reset/{token}: the same answer
    for a good link, an unknown one and a spent one, the same refusal of a password too short (``new_password``,
    the path route's own field), and the same throttles, asked under the same names, so the two forms of a route
    share one budget. Served at the web address and at the administration alike."""
    w = linked
    if surface == "administration":
        _serve_the_administration(w)
    else:
        _serve_the_web_address()
    token = _a_persons_link(w)
    unknown = uuid.uuid4().hex

    def asked(call):
        w.throttled.clear()
        answer = call()
        return answer, list(w.throttled)

    for path_route, body_route in (
            (lambda: _ask(w, "GET", f"/reset/{token}"), lambda: _check(w, token)),
            (lambda: _ask(w, "GET", f"/reset/{unknown}"), lambda: _check(w, unknown)),
            (lambda: _ask(w, "POST", f"/reset/{unknown}", {"new_password": CHOSEN}), lambda: _use(w, unknown))):
        assert asked(path_route) == asked(body_route)
    (by_path, throttled_by_path), (by_body, throttled_by_body) = (
        asked(lambda: _ask(w, "POST", f"/reset/{token}", {"new_password": "short"})),
        asked(lambda: _use(w, token, "short")))
    assert by_path[0] == by_body[0] == 422 and by_path[1]["detail"][0]["loc"] == by_body[1]["detail"][0]["loc"] == [
        "body", "new_password"]
    # Refused before the route was reached, as both are: only the application's own throttle was asked.
    assert throttled_by_path == throttled_by_body and [t["prefix"] for t in throttled_by_body] == [
        "rate_limit:api:default"]
    answer, throttled = asked(lambda: _use(w, token))
    assert answer == (200, {"ok": True}) and _signs_in_with(w, "ann", CHOSEN)
    assert [(t["prefix"], t["fail_open"]) for t in throttled] == [
        ("rate_limit:api:default", True), ("reset_do_ip", False), ("reset_do_prefix", False)]
    assert asked(lambda: _ask(w, "POST", f"/reset/{token}", {"new_password": CHOSEN})) == asked(lambda: _use(w, token))
    assert asked(lambda: _use(w, token))[0] == (404, UNKNOWN)
    # The token is the body's: a request with none, or with the field the path route takes alone, is refused.
    assert _ask(w, "POST", "/reset/use", {"new_password": CHOSEN})[0] == 422
    assert _ask(w, "POST", "/reset/check", {})[0] == 422


# --------------------------------------------------------------------------- the link outside its run

def _refused(w):
    return [(row["resource_id"], row["details"]["reason"], row["details"]["target_username"], row["status"])
            for row in _rows(w, "audit_logs", action="password_reset_link_refused")]


def _spent_outside(w, name, token, route):
    """The link is asked for where it may not be used: it answers as an unknown link, is gone, and its refusal is
    recorded once; the password stays one nobody knows."""
    uid = _account(w, name)["id"]
    assert route(w, token) == (404, UNKNOWN)
    assert _link_of(w, uid) == []
    assert _refused(w) == [(str(uid), "outside_its_run", name, "failure")]
    assert _nobody_knows(w, name)
    assert route(w, token) == (404, UNKNOWN)            # gone: an unknown link, refused once
    assert len(_refused(w)) == 1


@pytest.mark.parametrize("route", [_check, _use, lambda w, token: _ask(w, "GET", f"/reset/{token}"),
                                   lambda w, token: _ask(w, "POST", f"/reset/{token}", {"new_password": CHOSEN})],
                         ids=["check", "use", "path look", "path use"])
def test_the_link_outside_its_run_is_revoked_and_recorded(linked, capsys, route):
    """At the web address, which serves no run, a temporary administrator's link is refused by every route that
    takes one: revoked, recorded (``outside_its_run``) and answered as an unknown link, so that whoever holds it learns
    nothing and cannot try it again at the administration."""
    w = linked
    name, token = _made(capsys)
    _serve_the_web_address()
    _spent_outside(w, name, token, route)


def test_a_link_ends_with_its_run(linked, capsys):
    """At the administration, the link of an account made for another run is refused (a run's link is the run's
    alone), and so is the account's own link once the run's record is closed, or once the account is no longer
    active. Each is revoked and recorded; a person's link at the same administration is not touched."""
    w = linked
    name, token = _made(capsys)
    # Served for another run: the link is not this run's.
    _serve_the_administration(w, run="e" * 32)
    _spent_outside(w, name, token, _check)
    # Its own run, after the record closed.
    name, token = _made(capsys)
    _serve_the_administration(w)
    admin_run._record_closed = True
    uid = _account(w, name)["id"]
    assert _use(w, token) == (404, UNKNOWN)
    assert _link_of(w, uid) == [] and _nobody_knows(w, name)
    assert [r[:2] for r in _refused(w)][-1] == (str(uid), "outside_its_run")
    # Its own run, open, the account switched off.
    admin_run._record_closed = False
    name, token = _made(capsys)
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.username == name).values(is_active=False))
    uid = _account(w, name)["id"]
    assert _check(w, token) == (404, UNKNOWN)
    assert _link_of(w, uid) == []
    assert [r[:2] for r in _refused(w)][-1] == (str(uid), "outside_its_run")
    assert len(_refused(w)) == 3
    # A person's link is the person's: the run does not judge it.
    person = _a_persons_link(w)
    assert _check(w, person) == (200, {"username": "ann"})
    assert len(_refused(w)) == 3


def test_may_use_reads_the_run_this_process_serves_and_the_account():
    """``may_use`` is true only on the administration on demand, serving the run the account was made for, with its
    record not closed, for an active account: from memory and the account, without the database."""
    from types import SimpleNamespace
    from app.core import run_admins
    run = "a" * 32

    def account(**kw):
        return SimpleNamespace(**{"admin_run_id": run, "is_active": True, **kw})

    def judged(*, serves=True, current=run, closed=False, user=None):
        saved = (admin_run._current, admin_run._record_closed)
        try:
            admin_run._current = (admin_run.Run(id=current, until=datetime.now(timezone.utc) + timedelta(hours=1),
                                                boot="b" * 32, run_dir="/nowhere") if current else None)
            admin_run._record_closed = closed
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(admin_run, "signs_in_managers_only", lambda: serves)
                return run_admins.may_use(user if user is not None else account())
        finally:
            admin_run._current, admin_run._record_closed = saved

    assert judged() is True
    assert judged(serves=False) is False
    assert judged(current=None) is False
    assert judged(current="c" * 32) is False
    assert judged(closed=True) is False
    assert judged(user=account(is_active=False)) is False
    assert judged(user=account(admin_run_id=None)) is False
    assert run_admins.OUTSIDE_ITS_RUN == "outside_its_run"


# --------------------------------------------------------------------------- the host's list

def test_list_says_whether_the_link_was_used(linked, capsys):
    """``admin-account list`` says ``link_used`` false while the link waits, true once it set the password, and
    false for a link refused outside its run: spent, but no password was set with it, so nobody knows one."""
    w = linked
    used, used_token = _made(capsys)
    waiting, _waiting_token = _made(capsys)
    refused, refused_token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, used_token) == (200, {"ok": True})
    _serve_the_web_address()
    assert _check(w, refused_token) == (404, UNKNOWN)
    answer, code, _err = _host(capsys, "admin-account", "list")
    assert code == 0, answer
    by_name = {a["username"]: a["link_used"] for a in answer["accounts"]}
    assert by_name == {used: True, waiting: False, refused: False}


def _a_session(w, user_id):
    """A session of ``user_id`` at the administration."""
    from app.core.session_hash_utils import hash_session_token
    return _insert(w, "active_sessions", session_token=hash_session_token(uuid.uuid4().hex), user_id=user_id,
                   ip_address=ADDRESS, is_active=True, revoked=False, surface="admin")


def test_a_link_taken_by_someone_else_is_removed_and_recorded(linked, capsys):
    """The operator finds the link used when they come to use it (list says link_used: someone else set the
    password): ``remove --link-taken`` removes the account, whoever holds it now, its session ended, and records it
    twice: the account's removed row with ``link_taken`` as its reason, and a row of its own for the link taken, as
    the host operator's. Its link is gone with it."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})                    # someone else, before the operator
    uid = _account(w, name)["id"]
    session = _a_session(w, uid)                                      # and signed in with it
    taken = {a["username"]: a["link_used"] for a in _host(capsys, "admin-account", "list")[0]["accounts"]}
    assert taken == {name: True}
    answer, code, _err = _host(capsys, "admin-account", "remove", "--username", name, "--confirm-username", name,
                               "--link-taken")
    assert (code, answer) == (0, {"ok": True, "removed": 1, "disabled": 0, "kept": 0, "not_removed": 0, "left_over": 0,
                                  "kept_current": 0})
    assert _rows(w, "users", username=name) == [] and _link_of(w, uid) == []
    assert [c["session_id"] for c in w.closed].count(str(session)) == 1
    (row,) = _rows(w, "audit_logs", action="run_administrator_link_taken")
    assert (row["username"], row["user_id"], row["status"], row["resource_type"], row["resource_id"]) == (
        "operator@host", None, "success", "user", str(uid))
    assert row["details"] == {"run_id": w.run, "target_username": name, "by": "host operator"}
    (removed,) = _rows(w, "audit_logs", action="run_administrator_removed")
    assert (removed["details"]["outcome"], removed["details"]["reason"]) == ("deleted", "link_taken")
    assert row["timestamp"] <= removed["timestamp"]
    # Without a name there is no account to say it of: refused before anything is read.
    answer, code, _err = _host(capsys, "admin-account", "remove", "--link-taken")
    assert (code, answer) == (2, {"ok": False, "error": "--link-taken goes with --username only. Nothing was done."})


# --------------------------------------------------------------------------- the page (static/js/app.js), run as shipped
#
# The reset section of app.js (from _RESET_GENERIC_ERROR to the end of _resetDone) runs under Node against a small
# stand-in page: an address, a history that records each replaceState, a fetch that records each request and answers
# as the scenario says, and the reset card. The live counterparts, in a browser against a running vault, are listed
# as left for the live lane.

import os  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
from pathlib import Path  # noqa: E402

APP = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")
DRAWN_NAME = "run-admin-0123456789abcdef0123"
LOST = ("The vault did not answer. Your password may be set already: try signing in with it before you use this link "
        "again.")
GENERIC = UNKNOWN["detail"]
NEW_TAB = "Open the link in a new tab."


def _reset_section() -> str:
    start = APP.index("const _RESET_GENERIC_ERROR")
    done = APP.index("\nfunction _resetDone(", start)
    named = [APP.index("\nfunction " + name + "(") for name in ("passkeysInWords", "myPasskeysThatStay", "parseServerTime")]
    return "".join([APP[start:APP.index("\n}\n", done) + 3], *(APP[at:APP.index("\n}\n", at) + 3] for at in named)])


RESET_PAGE = r"""
const [scenario, answers] = JSON.parse(process.argv[1]);
const API_BASE = 'https://vault.test';
const out = { fetched: [], replaced: [], timers: [], reloads: 0, screens: [], removed: [] };
let address = { pathname: '/', search: '', hash: '' };
const location = {
    get pathname() { return address.pathname; }, get search() { return address.search; },
    get hash() { return address.hash; },
    get href() { return API_BASE + address.pathname + address.search + address.hash; },
};
function go(url) { const u = new URL(url, API_BASE); address = { pathname: u.pathname, search: u.search, hash: u.hash }; }
const history = { replaceState(_s, _t, url) { out.replaced.push(String(url)); go(String(url)); } };
class El {
    constructor(tag) { this.tagName = tag; this.children = []; this.textContent = ''; this.style = {}; this.listeners = {};
        this.disabled = false; this.value = ''; this.className = ''; this.attrs = {}; }
    appendChild(c) { this.children.push(c); return c; }
    replaceChildren(...c) { this.children = c; }
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
    setAttribute(k, v) { this.attrs[k] = v; }
    focus() {}
}
const card = new El('div');
const document = {
    getElementById(id) { return id === 'reset-card-body' ? card : null; },
    createTextNode(t) { return { textContent: t, children: [] }; },
    documentElement: { removeAttribute(a) { out.removed.push(a); } },
};
function _el(tag, cls, t) { const e = new El(tag); if (cls) e.className = cls; if (t != null) e.textContent = t; return e; }
function showScreen(id) { out.screens.push(id); }
function _reloadToSignIn() { out.reloads += 1; }
const window = {};
function setTimeout(fn, ms) { out.timers.push([fn === _reloadToSignIn, ms]); }
async function fetch(url, opts) {
    const path = String(url).slice(API_BASE.length);
    out.fetched.push({ path, method: (opts && opts.method) || 'GET',
                       body: opts && opts.body ? JSON.parse(opts.body) : null });
    const a = answers[path];
    if (a === undefined || a === 'lost') throw new TypeError('Failed to fetch');
    return { ok: a.status < 300, status: a.status,
             json: async () => { if (a.json === undefined) throw new SyntaxError('not JSON'); return a.json; } };
}
function text(node) {
    return node.children && node.children.length ? node.children.map(text).join('') : (node.textContent || '');
}
function find(node, test) {
    if (test(node)) return node;
    for (const c of node.children || []) { const f = find(c, test); if (f) return f; }
    return null;
}
async function submit(password) {
    const form = find(card, (n) => n.tagName === 'form');
    find(form, (n) => n.tagName === 'input').value = password;
    for (const f of form.listeners.submit) await f({ preventDefault() {} });
    const err = find(form, (n) => /alert-error/.test(n.className || ''));
    const btn = find(form, (n) => n.tagName === 'button');
    out.error = err && err.style.display !== 'none' ? err.textContent : null;
    out.button = btn ? { text: btn.textContent, disabled: btn.disabled } : null;
}
"""

RESET_SCENARIOS = r"""
(async () => {
    const [where] = scenario.split(' ');
    go(where);
    out.token = _takeResetLink();
    out.address = location.href;
    if (out.token) {
        await initResetFlow(out.token);
        out.form = text(card);
        if (find(card, (n) => n.tagName === 'form')) await submit('Chosen-Passw0rd!');
        out.card = text(card);
        const go2 = find(card, (n) => n.tagName === 'button' && n.textContent === 'Go to sign in');
        out.timersBeforeClick = out.timers.slice();
        if (go2) { for (const f of go2.listeners.click || []) f({}); }
    }
    console.log(JSON.stringify(out));
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
"""

TOKEN = "Tok_en-0123456789abcdefghijklmnopqrstuvwxyzAB"
CHECKED = {"status": 200, "json": {"username": "ann"}}
USED = {"status": 200, "json": {"ok": True}}


def _page(where, answers):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    script = RESET_PAGE + _reset_section() + RESET_SCENARIOS
    result = subprocess.run([node, "-e", script, json.dumps([where, answers])], capture_output=True, text=True,
                            timeout=30, check=False, encoding="utf-8", env={**os.environ, "LC_ALL": "en_US.UTF-8", "TZ": "UTC"})
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("where", [f"/#reset={TOKEN}", f"/?reset={TOKEN}"], ids=["fragment", "query"])
def test_the_page_reads_the_link_from_a_fragment_at_load(where):
    """As the page loads, the link is read from ``#reset=`` (the host's link) as from ``?reset=``, and the address is
    cleared at once, before anything is asked: the token is in memory only. It is sent in the body of POST
    /reset/check and POST /reset/use, never in an address."""
    got = _page(where, {"/reset/check": CHECKED, "/reset/use": USED})
    assert (got["token"], got["address"], got["replaced"][:1]) == (TOKEN, "https://vault.test/", ["/"])
    assert got["fetched"] == [
        {"path": "/reset/check", "method": "POST", "body": {"token": TOKEN}},
        {"path": "/reset/use", "method": "POST", "body": {"token": TOKEN, "new_password": "Chosen-Passw0rd!"}}]
    assert all(TOKEN not in f["path"] for f in got["fetched"]) and all(TOKEN not in r for r in got["replaced"])
    assert got["screens"] == ["reset-screen"] and "For the account ann." in got["form"]
    assert "Password updated" in got["card"]


@pytest.mark.parametrize("where,taken,address", [
    ("/", "", "https://vault.test/"),
    ("/#activity?q=x", "", "https://vault.test/#activity?q=x"),
    ("/#reset=", "", "https://vault.test/"),
])
def test_the_page_takes_only_a_reset_link_out_of_the_address(where, taken, address):
    """A load with no reset link leaves the address as it is (the hash of a copied link is the sign-in's); an empty
    ``#reset=`` is taken out too, and starts nothing."""
    got = _page(where, {})
    assert (got["token"], got["address"], got["fetched"]) == (taken, address, [])


def test_the_page_starts_the_reset_flow_only_as_it_loads():
    """The startup reads the link (_takeResetLink) once, after it has dropped a hash a step through history or a
    signed-out page brought, and nothing else in the page starts the reset flow or reads the address for a link."""
    start = APP.index("document.addEventListener('DOMContentLoaded', () => {\n    // Drop any saved zero-knowledge")
    startup = APP[start:APP.index("\n});\n", start)]
    dropped = startup.index("if (location.hash && (navType === 'back_forward' || signedOutNote !== null)) {")
    taken = startup.index("const resetToken = _takeResetLink();")
    assert dropped < taken < startup.index("initResetFlow(resetToken);")
    assert APP.count("initResetFlow(") == 2           # its definition and the startup's call
    assert APP.count(".get('reset')") == 1 and APP.count("#reset=") >= 1
    reader = APP[APP.index("\nfunction _takeResetLink("):]
    assert ".get('reset')" in reader[:reader.index("\n}\n")]


@pytest.mark.parametrize("use,said", [
    ("lost", LOST),
    ({"status": 404, "json": {"detail": GENERIC}}, GENERIC),
    ({"status": 502}, GENERIC),
    ({"status": 400, "json": {"detail": "Password must be at least 12 characters long."}},
     "Password must be at least 12 characters long."),
    ({"status": 422, "json": {"detail": [{"loc": ["body", "new_password"], "msg": "too short"}]}}, GENERIC),
], ids=["no answer", "refused", "an answer with no body", "the policy", "a list of problems"])
def test_a_lost_answer_says_the_password_may_be_set(use, said):
    """POST /reset/use that never answers (the request failed, no answer was read) may have set the password before
    the answer was lost: the page says so, and to try signing in with it before using the link again. An answer that
    refuses keeps the generic sentence, or the server's own when it gives one; the button can be pressed again."""
    got = _page(f"/#reset={TOKEN}", {"/reset/check": CHECKED, "/reset/use": use})
    assert got["error"] == said
    assert got["button"] == {"text": "Set password", "disabled": False}
    assert "Password updated" not in got["card"] and got["timers"] == []


def test_a_lost_answer_to_the_look_keeps_the_generic_sentence():
    """Only the use can have set a password: a look whose answer is lost says the generic sentence, as before."""
    got = _page(f"/#reset={TOKEN}", {"/reset/check": "lost"})
    assert got["card"] == GENERIC and [f["path"] for f in got["fetched"]] == ["/reset/check"]


def test_the_done_screen_names_a_temporary_administrator():
    """When the look answered with a temporary administrator's name (the drawn form), the done screen names the
    account, to type at the sign-in, and says a code follows; it does not leave by itself, only by its button."""
    got = _page(f"/#reset={TOKEN}", {"/reset/check": {"status": 200, "json": {"username": DRAWN_NAME}},
                                     "/reset/use": USED})
    assert got["card"] == (f"Password setSign in as {DRAWN_NAME}, with this password, then a code.Go to sign in")
    assert got["timersBeforeClick"] == [] and got["reloads"] == 1          # its button, and only its button
    assert got["removed"] == ["data-reset"] and got["replaced"][-1] == "/"


@pytest.mark.parametrize("name", ["ann", "run-admin-0123456789ABCDEF0123", "run-admin-0123456789abcdef012",
                                  None], ids=["a person", "upper case", "too short", "no name"])
def test_the_done_screen_of_a_persons_account_is_as_before(name):
    """Any other account, a name only like the drawn form included, sees the screen it always saw, which leaves
    for the sign-in by itself after a moment."""
    got = _page(f"/#reset={TOKEN}", {"/reset/check": {"status": 200, "json": {"username": name}}, "/reset/use": USED})
    assert got["card"] == ("Password updatedYour password has been changed. Sign in with your new password to "
                           "continue.Go to sign in")
    assert got["timersBeforeClick"] == [[True, 2500]]


@pytest.mark.parametrize("name,before", [
    ("ann", "Password updatedYour password has been changed. Sign in with your new password to continue."),
    (DRAWN_NAME, f"Password setSign in as {DRAWN_NAME}, with this password, then a code.")],
    ids=["a person", "a temporary administrator"])
@pytest.mark.parametrize("keys,says,said", [
    ([{"label": "Mac", "created_at": "2026-12-03T09:00:00Z"}],
     "The next sign-in asks for it. If it is not yours, tell an administrator at once.",
     "Your account keeps 1 passkey: \u201cMac\u201d (added on December 3, 2026). The next sign-in asks for it. If it "
     "is not yours, tell an administrator at once."),
    ([{"label": "Mac", "created_at": "2026-12-03T09:00:00Z"}, {"label": None, "created_at": None}],
     "They still sign you in without the password.",
     "Your account keeps 2 passkeys: \u201cMac\u201d (added on December 3, 2026) and one without a name. They still "
     "sign you in without the password."),
], ids=["one", "two"])
def test_the_done_screen_names_the_passkeys_the_account_keeps_and_stays(name, before, keys, says, said):
    """A new password does not touch a passkey somebody made with the old one. The person who has just set it reads
    which there are and, in the vault's own words, what to do about one that is not theirs: whether the next sign-in
    asks for it is the vault's to know. The screen waits for them: it leaves by its button alone."""
    got = _page(f"/#reset={TOKEN}", {"/reset/check": {"status": 200, "json": {"username": name}},
                                     "/reset/use": {"status": 200, "json": {"ok": True, "passkeys_that_stay": keys,
                                                                            "passkeys_say": says}}})
    assert got["card"] == before + said + "Go to sign in"
    assert got["timersBeforeClick"] == [] and got["reloads"] == 1


# --------------------------------------------------------------------------- a link that arrives after the load

from test_hash_left_by_history_steps import HARNESS as HISTORY_HARNESS  # noqa: E402
from test_hash_left_by_history_steps import _section as _history_section  # noqa: E402

ARRIVES = r"""
const screens = { active: authToken ? 'dashboard-screen' : 'login-screen' };
document.querySelector = (sel) => (sel === '.screen.active' ? { id: screens.active } : null);
let started = 0;
function initResetFlow() { started += 1; }
const RESET = ORIGIN + '/#reset=TOK123';
const out = {};
if (scenario === 'pasted') {
    link('/#reset=TOK123', 'push');
} else if (scenario === 'replaced') {
    link('/#reset=TOK123', 'replace');
} else if (scenario === 'stepped') {
    entries = [{ url: RESET, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    step(-1, true);
} else if (scenario === 'marked') {
    // Even an entry that carries this page's mark (the page never writes one with a reset link) is not used.
    entries = [{ url: RESET, state: dvHistoryState({}) }, { url: ORIGIN + '/', state: null }];
    at = 1;
    step(-1, true);
}
out.href = location.href;
out.ours = ours();
out.started = started;
out.said = said;
if (!authToken) {
    authToken = 'token';
    _openOnlyTheHashThePageCameWith();
    out.afterSignIn = location.href;
}
console.log(JSON.stringify(out));
"""


def _arrives(with_navigation_api, signed_in, scenario):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    script = HISTORY_HARNESS + _history_section() + ARRIVES
    result = subprocess.run([node, "-e", script, json.dumps([with_navigation_api, signed_in, scenario])],
                            capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("scenario", ["pasted", "replaced", "stepped", "marked"])
@pytest.mark.parametrize("signed_in", [True, False], ids=["signed in", "signed out"])
@pytest.mark.parametrize("with_navigation_api", [True, False], ids=["navigation api", "none"])
def test_a_link_arriving_by_a_change_of_fragment_is_not_used(with_navigation_api, signed_in, scenario):
    """A ``#reset=`` that reaches a page already loaded (pasted into the tab, followed in it, or reached by Back or
    Forward) leaves the address at once and is never used: no reset starts, it is not kept for the sign-in nor marked
    as the page's own, and the page says to open the link in a new tab, where it loads (on the sign-in screen in its
    note, in the app as a toast)."""
    got = _arrives(with_navigation_api, signed_in, scenario)
    told = ["toast", NEW_TAB, "warning"] if signed_in else ["sign-in note", NEW_TAB]
    expected = {"href": "https://vault.test/", "ours": False, "started": 0, "said": [told]}
    if not signed_in:
        expected["afterSignIn"] = "https://vault.test/"
    assert got == expected
