"""What the web app learns about the surface that serves it, and what it does with that.

GET /info says what serves the page to the request (``surface``): ``combined`` (everything), ``admin`` (the
administration's own process) or ``user`` (people's own work only: the user surface of an on_demand deployment, and on
any surface a request from outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS, which no administration route
answers). GET /auth/session tells an administrator's account why the administration is not served to it
(``administration_elsewhere``) and, on the user surface, the administration's own address when ADMIN_SURFACE_URL names
one; nobody else is told either. A scoped temporary credential's sections are judged as its requests are: an
administrator's account where the administration is not served holds the user role's defaults.

The web app (static/js/app.js, the section "Which surface serves this page") asks GET /info once, counts the page as
the user surface until it answers and when it does not, and acts with an administrator's account as a user there, so
no check of the role in the app shows the administration; a grant of a group of the administration is no entry there
either. Its functions run in Node on tests/js/mini_dom.js.
"""
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as api  # noqa: E402
from app.config.branding import branding  # noqa: E402
from app.core import admin_access, admin_power, surfaces  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.models import RoleEnum, User, UserEndpointPermission  # noqa: E402
from app.routers import info as info_router  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
INSIDE, OUTSIDE = "192.0.2.10", "198.51.100.7"


@pytest.fixture
def mode(monkeypatch):
    """ADMIN_SURFACE for this test, with no surface declared by the process unless the test declares one."""
    monkeypatch.setattr(surfaces, "_declared", None)

    def set_mode(value, declared=None):
        monkeypatch.setattr(settings, "admin_surface", value)
        monkeypatch.setattr(surfaces, "_declared", declared)
    return set_mode


@pytest.fixture
def outside():
    """The request in progress came from outside the administration's access rule (as the gate marks it)."""
    token = admin_access._REFUSED.set(admin_access.Refused(admin_access.NETWORK))
    yield
    admin_access._REFUSED.reset(token)


# --------------------------------------------------------------------------- GET /info

@pytest.mark.parametrize("value, declared, said", [
    ("combined", None, "combined"),
    ("combined", surfaces.ADMIN, "combined"),
    ("on_demand", None, "user"),
    ("on_demand", surfaces.USER, "user"),
    ("on_demand", surfaces.ADMIN, "admin"),
])
def test_the_page_is_told_the_surface_of_its_process(mode, value, declared, said):
    mode(value, declared)
    assert admin_power.surface_for_the_page() == said


@pytest.mark.parametrize("value, declared", [("combined", None), ("on_demand", surfaces.ADMIN)])
def test_a_request_from_outside_the_access_rule_is_told_the_user_surface(mode, outside, value, declared):
    mode(value, declared)
    assert admin_power.surface_for_the_page() == "user"


def _info(client, monkeypatch):
    """GET /info through the whole app (its middleware, the access rule's gate included), from ``client``."""
    monkeypatch.setattr(info_router, "get_effective_branding", lambda db: branding)   # no database to read
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": "GET", "path": "/info", "raw_path": b"/info",
                 "query_string": b"", "root_path": "", "headers": [(b"host", b"testserver")],
                 "client": (client, 40000), "server": ("testserver", 80), "scheme": "http"}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        await api.app(scope, receive, send)

    run_coroutine(drive(), timeout=60)
    assert next(m["status"] for m in sent if m["type"] == "http.response.start") == 200
    return json.loads(b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"))


def test_info_says_the_surface_and_the_access_rule_makes_it_the_users(monkeypatch):
    monkeypatch.setattr(admin_access, "record", lambda *a: True)
    monkeypatch.setattr(settings, "admin_allowed_networks", "")
    assert _info(OUTSIDE, monkeypatch)["surface"] == "combined", "no rule: everything is served to everyone"
    monkeypatch.setattr(settings, "admin_allowed_networks", "192.0.2.0/24")
    assert _info(INSIDE, monkeypatch)["surface"] == "combined"
    answer = _info(OUTSIDE, monkeypatch)
    assert answer["surface"] == "user", "outside the rule no administration route answers"
    assert answer["app"]["name"] == branding.app_name, "the rest of the answer is as it was"


# --------------------------------------------------------------------------- GET /auth/session

@pytest.fixture
def db():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'surface.db'}")
        for model in (User, UserEndpointPermission):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def _person(db, name, role=RoleEnum.USER):
    user = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=role,
                is_active=True)
    db.add(user)
    db.commit()
    return user


def _session(db, user):
    return run_coroutine(api.get_session_access(current_user=user, db=db))


def test_an_administrator_on_the_user_surface_is_told_the_administration_runs_elsewhere(db, mode, monkeypatch):
    ada = _person(db, "ada", RoleEnum.ADMIN)
    mode("on_demand")
    monkeypatch.setattr(settings, "admin_surface_url", "")
    answer = _session(db, ada)
    assert answer["administration_elsewhere"] == "own_address"
    assert "admin_surface_url" not in answer, "no address is named when none is set"
    monkeypatch.setattr(settings, "admin_surface_url", "https://admin.example.com")
    assert _session(db, ada)["admin_surface_url"] == "https://admin.example.com"


def test_nobody_else_is_told_and_no_address_is_named_to_them(db, mode, monkeypatch):
    monkeypatch.setattr(settings, "admin_surface_url", "https://admin.example.com")
    bob = _person(db, "bob")
    mode("on_demand")
    assert _session(db, bob)["administration_elsewhere"] is None
    assert "admin_surface_url" not in _session(db, bob), "the address is said to administrators only"
    ada = _person(db, "ada", RoleEnum.ADMIN)
    ada._is_temp_session = True
    answer = _session(db, ada)
    assert answer["administration_elsewhere"] is None and "admin_surface_url" not in answer, \
        "a temporary credential never administers, and learns no address"


def test_where_the_administration_is_served_nothing_is_said(db, mode):
    ada = _person(db, "ada", RoleEnum.ADMIN)
    mode("combined")
    assert _session(db, ada)["administration_elsewhere"] is None
    mode("on_demand", surfaces.ADMIN)
    assert _session(db, ada)["administration_elsewhere"] is None


def test_outside_the_access_rule_an_administrator_is_told_why_with_no_address(db, mode, monkeypatch):
    # The route runs in a worker here (run_coroutine), where the gate's mark of the request is not seen: its answer
    # is set instead (the gate itself is the /info test's above).
    monkeypatch.setattr(admin_access, "request_refused", lambda: True)
    monkeypatch.setattr(settings, "admin_surface_url", "https://admin.example.com")
    ada = _person(db, "ada", RoleEnum.ADMIN)
    mode("combined")
    answer = _session(db, ada)
    assert answer["administration_elsewhere"] == "not_from_here"
    assert "admin_surface_url" not in answer
    mode("on_demand")
    answer = _session(db, ada)
    assert answer["administration_elsewhere"] == "own_address", "on the user surface that is the reason, anywhere"
    assert answer["admin_surface_url"] == "https://admin.example.com"


def _scoped(user):
    user._is_temp_session = True
    user._temp_scope = {"pages": ["dashboard", "vaults", "temp_creds"], "caps": [], "temp": {"view": True}}
    return user


def test_a_scoped_credential_of_an_administrator_off_the_administration_holds_the_users_defaults(db, mode):
    """Its sections are judged as its requests are (holds_groups): the user role's defaults, though the account keeps
    no grant rows of its own; where the administration is served, every section its scope names."""
    ada = _scoped(_person(db, "ada", RoleEnum.ADMIN))
    mode("on_demand")
    assert _session(db, ada)["accessible_sections"] == ["dashboard", "vaults", "temp-creds"]
    mode("combined")
    assert _session(db, ada)["accessible_sections"] == ["dashboard", "vaults", "temp-creds"]


def test_a_scoped_credential_of_a_user_holds_what_its_maker_was_granted(db, mode):
    bob = _scoped(_person(db, "bob"))
    mode("on_demand")
    assert _session(db, bob)["accessible_sections"] == []
    for group in ("DASHBOARD_VIEW", "SYSTEM_HEALTH"):
        db.add(UserEndpointPermission(id=uuid.uuid4(), user_id=bob.id, endpoint_group=group))
    db.commit()
    assert _session(db, bob)["accessible_sections"] == ["dashboard"]


# --------------------------------------------------------------------------- the web app, in Node

def _section() -> str:
    start = APP.index("// ---- Which surface serves this page")
    end = APP.index("// ---- end of the surface", start)
    perm = APP.index("function hasPermission(groupName) {")
    return APP[start:end] + APP[perm:APP.index("\n}\n", perm) + 3]


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const API_BASE = 'https://vault.test';
let currentUser = null;
let userPermissions = [];
let authToken = null;
const authHeaders = (token) => ({ 'X-DV-Session': token });
const fetched = [], sentWith = [];
let fetchAnswers = [];
global.fetch = async (url, options) => {
    fetched.push(url);
    sentWith.push(options.headers['X-DV-Session'] || null);
    const next = fetchAnswers.shift();
    if (next instanceof Error) throw next;
    return { ok: next.ok !== false, status: next.status || 200, headers: { get: () => '30' },
             json: async () => next.body };
};
const page = document.createElement('div'); page.id = 'dashboard-section'; document.body.appendChild(page);
const title = document.createElement('h1'); page.appendChild(title);
const actions = document.createElement('div'); actions.id = 'dashboard-quick-actions'; page.appendChild(actions);
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + _section() + "\n(async () => {\n" + body + "\n})().catch((e) => "
                          "{ console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_page_reads_the_surface_and_fails_closed():
    got = _node("""
out({ user: surfaceFromInfo({ surface: 'user' }), admin: surfaceFromInfo({ surface: 'admin' }),
      combined: surfaceFromInfo({ surface: 'combined' }), older: surfaceFromInfo({ app: {} }),
      unknown: surfaceFromInfo({ surface: 'everything' }), nothing: surfaceFromInfo(null),
      before: pageSurface, offered: administrationOnThisPage() });
""")
    assert got == {"user": "user", "admin": "admin", "combined": "combined", "older": "combined",
                   "unknown": "user", "nothing": "user", "before": None, "offered": False}


def test_the_page_asks_once_and_twice_at_most_then_counts_as_the_user_surface():
    got = _node("""
fetchAnswers = [new Error('offline'), { body: { surface: 'combined' } }];
const first = await askPageSurface();
const again = await askPageSurface();
const asked = fetched.slice();
pageSurfaceAsked = null; pageSurface = null; fetched.length = 0;
fetchAnswers = [new Error('offline'), { ok: false, body: {} }];
const none = await askPageSurface();
const noneAsked = fetched.length;
const offeredNone = administrationOnThisPage();
fetchAnswers = [{ body: { surface: 'combined' } }];
const later = await askPageSurface();          // the next sign-in asks again, and an answer is kept
out({ first, again, asked, none, noneAsked, offered: offeredNone, later, laterAsked: fetched.length,
      kept: await askPageSurface(), keptAsked: fetched.length });
""")
    assert got == {"first": "combined", "again": "combined", "asked": ["https://vault.test/info"] * 2,
                   "none": "user", "noneAsked": 2, "offered": False, "later": "combined", "laterAsked": 3,
                   "kept": "combined", "keptAsked": 3}


def test_refused_because_many_open_the_page_it_is_asked_with_the_session_at_the_sign_in():
    """Refused by the address's budget, it is not asked again at once; the sign-in that follows asks for its account,
    which has a budget of its own, so an administrator does not find the administration missing."""
    got = _node("""
const real = setTimeout; const waits = [];
global.setTimeout = (fn, ms) => { waits.push(ms); return 1; };
fetchAnswers = [{ ok: false, status: 429, body: {} }, { body: { surface: 'combined' } }];
const refused = await askPageSurface();
const askedOnce = fetched.length;
authToken = 'a-session';
const signedIn = await askPageSurface();
global.setTimeout = real;
out({ refused, askedOnce, signedIn, sentWith, waits: waits.filter((ms) => ms >= 30000 && ms <= 50000).length });
""")
    assert got == {"refused": "user", "askedOnce": 1, "signedIn": "combined", "sentWith": [None, "a-session"],
                   "waits": 1}


def test_the_app_acts_with_the_account_as_the_page_offers_it_everywhere_it_takes_one():
    """Every place the app takes the account (the stored one at load, the password sign-in, a restored or second-factor
    sign-in) passes it through actingAccount, after the surface is known; the line comes from the session's answer
    and goes at sign-out; the role shown is the one held; and the Compliance and Activity pages ask the
    administration's routes only where it is offered."""
    assert APP.count("if (currentUser) currentUser = actingAccount(currentUser);") == 1
    login = APP.index("currentUser = actingAccount(data.user);")
    assert APP.rindex("await askPageSurface();", 0, login) > login - 400
    restore = APP.index("currentUser = actingAccount(user);")
    assert APP.rindex("await askPageSurface();", 0, restore) > restore - 300
    assert "currentUser = data.user" not in APP and "currentUser = user;" not in APP
    assert APP.count("if (asked === _sessionsEnded) {\n        showAdministrationElsewhere(sessionAccess);") == 1
    signed_out = APP.index("showAdministrationElsewhere(null);")
    assert APP.rindex("currentUser = null;", 0, signed_out) > signed_out - 600
    account = (ROOT / "static" / "js" / "account-window.js").read_text(encoding="utf-8")
    assert APP.count("user.held_role || user.role") >= 2 and "currentUser.held_role || currentUser.role" in account
    compliance = (ROOT / "static" / "js" / "compliance.js").read_text(encoding="utf-8")
    asks = compliance.index("me = await cmp('/compliance/me')")
    assert "if (user && here)" in compliance[asks - 200:asks]
    activity = (ROOT / "static" / "js" / "activity.js").read_text(encoding="utf-8")
    assert activity.index("if (!offered) { block('admin'); return false; }") < activity.index("await auditorLive()")


def test_an_administrators_account_acts_as_a_user_where_the_page_offers_no_administration():
    got = _node("""
const ada = { id: 'a', username: 'ada', role: 'admin' };
const bob = { id: 'b', username: 'bob', role: 'user' };
pageSurface = 'user';
const off = actingAccount(ada);
const bobOff = actingAccount(bob);
currentUser = off; userPermissions = ['USER_VIEW', 'VAULT_VIEW'];
const offPerms = { users: hasPermission('USER_VIEW'), manage: hasPermission('USER_MANAGE'),
                   vaults: hasPermission('VAULT_VIEW'), creds: hasPermission('TEMP_CREDS_VIEW') };
pageSurface = 'combined';
const on = actingAccount(off);            // the stored account, acted with again once the page says combined
currentUser = on;
const onPerms = { users: hasPermission('USER_VIEW'), creds: hasPermission('TEMP_CREDS_VIEW') };
pageSurface = 'admin';
out({ off, bobOff, offPerms, on, onPerms, adminSurface: actingAccount(ada).role, same: actingAccount(bob) === bob });
""")
    assert got["off"] == {"id": "a", "username": "ada", "role": "user", "held_role": "admin"}
    assert got["bobOff"] == {"id": "b", "username": "bob", "role": "user"}
    assert got["offPerms"] == {"users": False, "manage": False, "vaults": True, "creds": False}, \
        "a grant of the administration's groups is no entry where it is not offered; the user's own groups stay"
    assert got["on"] == {"id": "a", "username": "ada", "role": "admin", "held_role": "admin"}
    assert got["onPerms"] == {"users": True, "creds": True}
    assert got["adminSurface"] == "admin" and got["same"] is True


def test_a_grant_holder_keeps_the_administrations_groups_only_where_it_is_offered():
    got = _node("""
currentUser = { id: 'c', username: 'cy', role: 'user' };
userPermissions = ['USER_VIEW', 'VAULT_VIEW'];
pageSurface = 'user';
const off = [hasPermission('USER_VIEW'), hasPermission('VAULT_VIEW')];
pageSurface = 'combined';
out({ off, on: [hasPermission('USER_VIEW'), hasPermission('VAULT_VIEW')] });
""")
    assert got == {"off": [False, True], "on": [True, True]}


def test_the_line_for_an_administrator_comes_from_the_server_and_goes_with_them():
    got = _node("""
const line = () => document.getElementById('administration-elsewhere');
const read = () => line() ? { text: line().textContent, role: line().getAttribute('role'),
    links: Array.from(line().querySelectorAll('a'), (a) => [a.getAttribute('href'), a.getAttribute('rel'),
        a.textContent]),
    before: page.childNodes.indexOf(line()) === page.childNodes.indexOf(actions) - 1 } : null;
const ADDRESS = 'https://admin.example.com';
showAdministrationElsewhere({ administration_elsewhere: 'own_address', admin_surface_url: ADDRESS });
const own = read();
showAdministrationElsewhere({ administration_elsewhere: 'own_address', admin_surface_url: 'javascript:alert(1)' });
const script = read();
showAdministrationElsewhere({ administration_elsewhere: 'not_from_here', admin_surface_url: ADDRESS });
const network = read();
const count = document.querySelectorAll('#administration-elsewhere').length;
showAdministrationElsewhere({ administration_elsewhere: null });
const user = read();
showAdministrationElsewhere({ administration_elsewhere: 'own_address' });
showAdministrationElsewhere(null);
out({ own, script, network, count, user, signedOut: read(), unknown: (showAdministrationElsewhere({
      administration_elsewhere: 'toString' }), read()) });
""")
    assert got["own"]["text"].startswith("You are an administrator. This address serves your own vaults and files")
    assert got["own"]["role"] == "note" and got["own"]["before"] is True
    assert got["own"]["links"] == [["https://admin.example.com", "noreferrer", "Open the administration"]]
    assert got["script"]["links"] == [], "only a web address is made a link"
    assert got["network"]["text"].startswith("You are an administrator, but the administration is not offered")
    assert got["network"]["links"] == [], "the address is offered only where the page is the user surface"
    assert got["count"] == 1, "one line, never two"
    assert got["user"] is None and got["signedOut"] is None and got["unknown"] is None
