"""The dashboard's counts of accounts and active temporary credentials (static/js/app.js loadDashboardCounts).

An administrator's come from GET /dashboard/summary, counted by the database, so the dashboard loads neither the
accounts nor the temporary credentials to show two numbers. Anyone else is shown their own active temporary
credentials from their own list, never asks for the summary (the administrators'), and is shown no count of
accounts. An answer that comes back after the session a draw began for has ended is not written. Run in Node.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

APP = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _js_function(name: str) -> str:
    start = APP.index(f"async function {name}(")
    start = APP.rindex("\n", 0, start) + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def _draw(role, *, ends_meanwhile=False, summary_refused=False, offered=True):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = r"""
const shown = { 'dashboard-users-count': '-', 'dashboard-temp-creds-count': '-' };
global.document = { getElementById: (id) => (id in shown
    ? { set textContent(v) { shown[id] = String(v); }, get textContent() { return shown[id]; } } : null) };
let authToken = 'token-of-the-person';
const currentUser = { role: ROLE };
function _dashboardSessionGone(who) { return !who || authToken !== who; }
function tempCredsOfferedKnown() { return Promise.resolve(OFFERED); }
const errorKind = () => '';
const asked = [];
async function apiRequest(path) {
    asked.push(path);
    if (ENDS_MEANWHILE) authToken = null;
    if (path === '/dashboard/summary' && SUMMARY_REFUSED) throw Object.assign(new Error('refused'), { status: 403 });
    if (path === '/dashboard/summary') return { users: 7, temporary_credentials_active: 3, invitations_pending: 2 };
    if (path === '/temp-creds/list') return [{ is_active: true }, { is_active: false }, { is_active: true }];
    throw Object.assign(new Error('not stubbed: ' + path), { status: 404 });
}
""".replace("ROLE", json.dumps(role)).replace("ENDS_MEANWHILE", json.dumps(ends_meanwhile)) \
        .replace("SUMMARY_REFUSED", json.dumps(summary_refused)).replace("OFFERED", json.dumps(offered)) \
        + _js_function("loadDashboardCounts") + r"""
loadDashboardCounts(authToken).then((went_on) => {
    console.log(JSON.stringify({ went_on, asked, shown }));
}, (e) => { console.error(e); process.exit(1); });
"""
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_an_administrators_counts_are_the_summarys_and_no_list_is_loaded():
    drawn = _draw("admin")
    assert drawn["asked"] == ["/dashboard/summary"], "neither the accounts nor the credentials are loaded"
    assert drawn["shown"] == {"dashboard-users-count": "7", "dashboard-temp-creds-count": "3"}
    assert drawn["went_on"] is True


def test_anyone_else_counts_their_own_credentials_and_never_asks_for_the_summary():
    drawn = _draw("user")
    assert drawn["asked"] == ["/temp-creds/list"]
    assert drawn["shown"] == {"dashboard-users-count": "-", "dashboard-temp-creds-count": "2"}


def test_an_answer_after_the_session_ended_is_not_written():
    for role in ("admin", "user"):
        drawn = _draw(role, ends_meanwhile=True)
        assert drawn["went_on"] is False, role
        assert drawn["shown"] == {"dashboard-users-count": "-", "dashboard-temp-creds-count": "-"}, role


def test_the_dashboard_draw_reads_its_counts_through_the_one_function():
    start = APP.index("async function loadDashboardStats() {")
    body = APP[start:APP.index("\n}\n", start)]
    assert "if (!(await loadDashboardCounts(who))) return;" in body
    assert not re.search(r"apiRequest\('/(users|temp-creds/list)'", body), "no list is loaded for a count"


def test_an_administrator_the_summary_refuses_counts_their_own_credentials_and_no_accounts():
    """An administrator's temporary credential: the summary is an interactive session's, and refuses it."""
    drawn = _draw("admin", summary_refused=True)
    assert drawn["asked"] == ["/dashboard/summary", "/temp-creds/list"]
    assert drawn["shown"] == {"dashboard-users-count": "-", "dashboard-temp-creds-count": "2"}


def test_where_temporary_credentials_are_not_offered_none_are_counted_or_asked_for():
    """A personal deployment offers none (GET /features): the card is hidden, and its list is not asked for."""
    drawn = _draw("user", offered=False)
    assert drawn["asked"] == []
    assert drawn["shown"] == {"dashboard-users-count": "-", "dashboard-temp-creds-count": "-"}
    assert drawn["went_on"] is True
