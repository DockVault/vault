"""Activity's "Online now" says where each person's sessions were signed in.

GET /activity/now's who-is-online list (app/services/activity_summary.py, who_is_online) gives each person the
surfaces of their live sessions (``surfaces``: user, admin, combined, in that order; a session from before sessions
kept it is left out), and the Activity page (static/js/activity.js, renderOnlinePop) says it in plain words, on a
line of its own that wraps, only where the deployment serves the administration apart (surfaces_split): "Signed in
on the user surface", "on the administration", "on the shared address" for a session from before the split; where
one address serves everything nothing is said. Only an administrator's own session reads GET /activity/now. The server's
part runs on a throwaway SQLite database, the page's in Node on tests/js/mini_dom.js.
"""
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core.models import ActiveSession, RoleEnum, TemporaryCredential, User  # noqa: E402
from app.services import activity_summary  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
ACTIVITY = (ROOT / "static" / "js" / "activity.js").read_text(encoding="utf-8")
NOW = datetime(2026, 12, 4, 12, 0, 0)


@pytest.fixture
def db():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'online.db'}")
        for model in (User, TemporaryCredential, ActiveSession):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def _person(db, name):
    user = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=RoleEnum.USER,
                is_active=True)
    db.add(user)
    db.commit()
    return user


def _session(db, user, surface, minutes_ago=1, ip="192.0.2.1"):
    db.add(ActiveSession(id=uuid.uuid4(), session_token=uuid.uuid4().hex, user_id=user.id, ip_address=ip,
                         started_at=NOW - timedelta(minutes=30), last_activity=NOW - timedelta(minutes=minutes_ago),
                         is_active=True, revoked=False, surface=surface))
    db.commit()


def test_each_person_carries_the_surfaces_of_their_live_sessions(db, monkeypatch):
    from app.core import surfaces
    from app.core.config import settings
    ada, bob, cy, di, eve = (_person(db, n) for n in ("ada", "bob", "cy", "di", "eve"))
    _session(db, ada, "admin", 2)
    _session(db, ada, "user", 3)
    _session(db, ada, "user", 4)
    _session(db, bob, "combined", 5)
    _session(db, cy, None, 6)                       # signed in before sessions kept their surface
    _session(db, di, "elsewhere", 7)                # a value no surface has: left out
    for surface in ("combined", "admin", "user"):     # a deployment that changed its way of serving meanwhile
        _session(db, eve, surface, 8)
    people = {p["username"]: p for p in activity_summary.who_is_online(db, NOW)["online_people"]}
    assert people["ada"]["surfaces"] == ["user", "admin"]
    assert people["ada"]["sessions"] == 3
    assert {n: p["user_id"] for n, p in people.items()} == {u.username: str(u.id) for u in (ada, bob, cy, di, eve)}
    assert people["bob"]["surfaces"] == ["combined"]
    assert people["cy"]["surfaces"] == [] and people["di"]["surfaces"] == []
    assert people["eve"]["surfaces"] == ["user", "admin", "combined"], "always in one order"
    monkeypatch.setattr(settings, "admin_surface", surfaces.COMBINED)
    assert activity_summary.who_is_online(db, NOW)["surfaces_split"] is False, "one address serves everything"
    monkeypatch.setattr(settings, "admin_surface", surfaces.ON_DEMAND)
    assert activity_summary.who_is_online(db, NOW)["surfaces_split"] is True


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls;
    if (text != null) n.textContent = text; return n; }
function button(cls, text) { const b = el('button', cls, text); return b; }
const nf = (n) => String(n);
const toDate = (iso) => (iso ? new Date(iso) : null);
const ago = () => '1 min ago';
const focusKeyIn = () => null;
const refocus = () => {};
const setState = () => {};
const closeOnline = () => {};
const S = { now: null };
let onlinePop = document.createElement('div');
document.body.appendChild(onlinePop);
const out = (v) => console.log(JSON.stringify(v));
"""


def _section() -> str:
    start = ACTIVITY.index("    const SURFACE_WORDS = {")
    head = ACTIVITY.index("    function renderOnlinePop() {", start)
    return ACTIVITY[start:ACTIVITY.index("\n    }\n", head) + 7]


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + _section() + "\n" + body, capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_page_says_where_each_person_is_signed_in_in_plain_words():
    got = _node("""
const shown = (split) => {
    S.now.surfaces_split = split;
    renderOnlinePop();
    return Array.from(onlinePop.querySelectorAll('.act-pop-row'), (r) => Array.from(r.querySelectorAll('.act-pop-meta'),
        (m) => [m.className, m.textContent]));
};
S.now = { online_total: 5, temp_in_use: [], online_people: [
    { username: 'ada', sessions: 2, last_active: '2026-12-04T11:59:00Z', ip_address: '192.0.2.1',
      surfaces: ['user', 'admin'] },
    { username: 'bob', sessions: 1, last_active: null, ip_address: null, surfaces: ['combined'] },
    { username: 'cy', sessions: 1, last_active: null, ip_address: null, surfaces: [] },
    { username: 'di', sessions: 1, last_active: null, ip_address: null },
    { username: 'eve', sessions: 1, last_active: null, ip_address: null, surfaces: ['admin', 'nowhere'] } ] };
out({ split: shown(true), together: shown(false), older: shown(undefined) });
""")
    meta, surface = "act-pop-meta", "act-pop-meta act-pop-surface"
    assert got["split"] == [
        [[meta, "2 sessions · active 1 min ago · 192.0.2.1"],
         [surface, "Signed in on the user surface and the administration"]],
        [[meta, "1 session"], [surface, "Signed in on the shared address"]],     # left over from before the split
        [[meta, "1 session"]], [[meta, "1 session"]],
        [[meta, "1 session"], [surface, "Signed in on the administration"]]]
    plain = [[[meta, "2 sessions · active 1 min ago · 192.0.2.1"]]] + [[[meta, "1 session"]]] * 4
    assert got["together"] == plain, "where one address serves everything, no surface is said"
    assert got["older"] == plain, "a server that does not say whether it splits them says nothing either"
