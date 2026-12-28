"""Extend in the administrators' lists of everyone's links (static/js/app.js).

The server lets an administrator move anyone's note link, public link or upload link later, within the link's type's
ceiling (POST /note-links|public-links|receivers/{id}/extend). The administrators' lists in Settings offer it as the
maker's own lists do:

  * Extend shows on a link that expires and whose type leaves room (its ``extend_ceiling`` at least a minute after
    its expiry, or no ceiling at all), and only while the link could still be extended (active; an upload link also
    when its maker paused it); never on a link already at its ceiling, one that never expires, or one revoked,
    expired or used up;
  * it opens the same dialog, titled for whose link it is, told the link's expiry as it is now (said, and a week past
    it suggested), that offers no date past the ceiling, and sends the same request as the maker's own Extend; a
    date past the ceiling is refused in the server's words and the dialog stays; a date within it closes the dialog
    and the list is asked for again.

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against a stand-in for the
server that refuses past the ceiling as the server does (the server's side: tests/test_extend_expiry_rules.py,
tests/test_api_extend_expiry.py).
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "static" / "js" / "app.js"

_FUNCTIONS = ("parseServerTime", "formatServerTime", "_fmtLinkExpiry", "_rcExpiryText", "_fromLocalInputValue",
              "_toLocalInputValue", "_canExtendExpiry", "_adminExtendButton", "openExtendExpiry", "saveExtendExpiry",
              "_linkFormStands", "closeAnswered",
              "_nlEl", "_pflEl", "_rcEl", "_mbFromBytes", "loadAdminNoteLinks", "renderAdminNoteLinks",
              "loadAdminPublicLinks", "renderAdminPublicLinks", "loadAdminReceivers", "renderAdminReceivers",
              "adminPauseReceiver", "howMany")
_CONSTANTS = ("_EXTEND_PATHS", "_NOTE_LINK_STATUS_LABEL", "_PFL_STATUS_LABEL", "_RC_STATUS_LABEL")
# The table helpers the lists draw with, as the page defines them, taken as the runs of source they sit in.
_RUNS = (("function _svgIcon(", "async function loadShared("),
         ("function _pflExpiryText(", "function renderMyPublicLinks("))


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    assert found, name
    start = found.start() + 1
    line = js[start:js.index("\n", start) + 1]
    if line.count("{") and line.count("{") == line.count("}"):
        return line                     # a function written on one line
    return js[start:js.index("\n}\n", start) + 3]


def _constant(js, name):
    found = re.search(rf"\nconst {re.escape(name)} = .*?;\n", js, re.S)
    assert found, name
    return found.group(0)


def _run_of(js, start, end):
    a = js.index("\n" + start) + 1
    return js[a:js.index("\n" + end, a) + 1]


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const mk = (tag, id) => { const e = document.createElement(tag); e.id = id; document.body.appendChild(e); return e; };
['nl-admin-links', 'nl-admin-summary', 'pfl-admin-links', 'pfl-admin-summary', 'rc-admin-links', 'rc-admin-summary',
 'extend-expiry-title', 'extend-expiry-current', 'extend-expiry-error'].forEach((id) => mk('div', id));
const until = mk('input', 'extend-expiry-until');
const saveButton = mk('button', 'extend-expiry-save');
const state = {};
let _extendPending = null;
const _MB = 1024 * 1024;
const People = {
    chip: (p) => { const s = document.createElement('span'); s.textContent = p.username; return s; },
    time: (iso) => { const t = document.createElement('time'); t.textContent = iso || ''; return t; },
};
const opened = [];
let closed = 0;
const toasts = [];
const dialog = mk('div', 'extend-expiry-modal');
function openModal(id) { opened.push(id); document.getElementById(id).classList.add('active'); }
function clearCredentialInputsOnClose() { closed += 1; }
function showSuccess(m) { toasts.push(m); }
function showError(m) { toasts.push('error: ' + m); }
const asked = [];
let server = () => new Error('Not arranged');
global.apiRequest = async (path, options) => {
    const method = (options || {}).method || 'GET';
    const body = options && options.body ? JSON.parse(options.body) : null;
    asked.push({ method, path, body });
    const got = server(method, path, body);
    if (got instanceof Error) throw got;
    return got;
};
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const settle = async () => { for (let i = 0; i < 20; i++) await tick(); };
const out = (value) => console.log(JSON.stringify(value));
const NOW = Date.now();
const DAY = 86400000;
// The server's form: UTC, to the second, with no zone.
const iso = (ms) => new Date(ms).toISOString().slice(0, 19);
const KINDS = {
    note: { render: (rows) => renderAdminNoteLinks({ links: rows }), host: 'nl-admin-links', list: '/admin/note-links',
            key: 'links', path: '/note-links/', what: 'note link' },
    public: { render: (rows) => renderAdminPublicLinks({ links: rows }), host: 'pfl-admin-links',
              list: '/admin/public-links', key: 'links', path: '/public-links/', what: 'public link' },
    receiver: { render: (rows) => renderAdminReceivers({ receivers: rows }), host: 'rc-admin-links',
                list: '/admin/receivers', key: 'receivers', path: '/receivers/', what: 'upload link' },
};
const row = (more) => Object.assign({ id: 'x', status: 'active', owner: 'mia', owner_id: 'u1', tag_name: 'Restricted',
                                      title: 'Minutes', label: 'Signed pages', target_type: 'file', secret_kind: 'none',
                                      use_count: 0, download_count: 0, view_count: 0, upload_count: 0,
                                      created_at: iso(NOW - DAY), expires_at: iso(NOW + DAY),
                                      extend_ceiling: iso(NOW + 14 * DAY) }, more);
// The buttons of each row of the list drawn in `host`, in the order of the rows.
const buttons = (host) => {
    const seen = [];
    document.getElementById(host).querySelectorAll('tbody tr').forEach((tr) => {
        const names = [];
        tr.querySelectorAll('button').forEach((b) => names.push(b.textContent));
        seen.push(names);
    });
    return seen;
};
const extendOf = (host, index) => document.getElementById(host).querySelectorAll('tbody tr')[index]
    .querySelectorAll('button').find((b) => b.textContent === 'Extend');
"""


def page_node(scenario: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_run_of(js, a, b) for a, b in _RUNS)
              + "".join(_constant(js, n) for n in _CONSTANTS) + "".join(_function(js, n) for n in _FUNCTIONS)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="Europe/Athens"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_extend_shows_where_the_links_type_leaves_room_and_nowhere_else():
    got = page_node(r"""
const rows = [
    row({ id: 'room' }),
    row({ id: 'no-ceiling', extend_ceiling: null }),
    row({ id: 'at-ceiling', extend_ceiling: iso(NOW + DAY) }),
    row({ id: 'under-a-minute-left', extend_ceiling: iso(NOW + DAY + 30000) }),
    row({ id: 'never-expires', expires_at: null, extend_ceiling: null }),
    row({ id: 'revoked', status: 'revoked' }),
    row({ id: 'expired', status: 'expired', expires_at: iso(NOW - DAY) }),
    row({ id: 'used-up', status: 'exhausted' }),
    row({ id: 'paused', status: 'paused' }),
];
const seen = {};
for (const [kind, k] of Object.entries(KINDS)) {
    k.render(rows);
    seen[kind] = buttons(k.host);
}
out(seen);
""")
    # A note link or a public link is extended only while active.
    for kind in ("note", "public"):
        assert got[kind] == [["Extend", "Revoke"], ["Extend", "Revoke"], ["Revoke"], ["Revoke"], ["Revoke"],
                             [], [], [], []], kind
    # An upload link also while its maker paused it, and it is revoked from every state but revoked.
    assert got["receiver"] == [["Extend", "Revoke"], ["Extend", "Revoke"], ["Revoke"], ["Revoke"], ["Revoke"],
                               [], ["Revoke"], ["Revoke"], ["Extend", "Revoke"]]


def test_who_does_not_end_somebodys_upload_link_is_offered_to_pause_it():
    """may_revoke false, said to a temporary administrator on a personal deployment: Pause in place of Revoke, on a link
    that takes uploads, with what it does said first; the request is the revoke's, which the server answers by pausing.
    Mutation: Revoke still offered, whose question says the files are deleted: caught."""
    got = page_node(r"""
const kept = (more) => row(Object.assign({ may_revoke: false, may_extend: false }, more));
let questions = [];
let yes = false;
global.showConfirm = async (message, title, _input, label) => {
    questions.push([title, message, label].join(' | '));
    return yes;
};
renderAdminReceivers({ receivers: [kept({ id: 'a' }), kept({ status: 'paused' }), kept({ status: 'expired' }),
                                   kept({ status: 'exhausted' }), kept({ status: 'revoked' }), row({})] });
const offered = buttons('rc-admin-links');
const pause = document.getElementById('rc-admin-links').querySelectorAll('tbody button')[0];
let paused = true;
server = (method, path) => (method === 'POST' ? { ok: true, revoked: false, paused } : { receivers: [], total: 0 });
asked.length = 0; toasts.length = 0;
pause.click(); await settle();
const declined = asked.length;
yes = true;
pause.click(); await settle();
paused = false;
pause.click(); await settle();
out({ offered, questions, declined, posts: asked.filter((a) => a.method === 'POST').map((a) => a.path),
      said: toasts.slice() });
""")
    assert got["offered"] == [["Pause"], [], [], [], [], ["Extend", "Revoke"]]
    assert set(got["questions"]) == {"Pause this upload link? | It takes no more uploads until its owner resumes it. "
                                     "The files it received stay as they are. | Pause"}
    assert got["declined"] == 0 and got["posts"] == ["/admin/receivers/a/revoke"] * 2
    assert got["said"] == ["Upload link paused", "The upload link had ended already"]


def test_extend_from_an_administrators_list_sends_the_makers_request_and_stops_at_the_types_ceiling():
    got = page_node(r"""
const ceiling = NOW + 14 * DAY;
const seen = {};
for (const [kind, k] of Object.entries(KINDS)) {
    const id = kind + '-1';
    const firstExpiry = iso(NOW + DAY);
    let expiry = firstExpiry;
    // As the server answers an administrator: past the ceiling refused in words; within it, the id, the expiry and
    // the ceiling; the list as it is now.
    server = (method, path, body) => {
        if (method === 'GET' && path === k.list) {
            const listed = [row({ id, expires_at: expiry, extend_ceiling: iso(ceiling) })];
            return { [k.key]: listed, total: 1, active_count: 1 };
        }
        if (method === 'POST' && path === k.path + id + '/extend') {
            if (new Date(body.expires_at).getTime() > ceiling) {
                const refused = new Error("This " + k.what
                                          + "'s type allows an expiry no later than 22 Dec, 10:00 UTC.");
                refused.status = 400;
                return refused;
            }
            expiry = iso(new Date(body.expires_at).getTime());
            return { id, expires_at: expiry, ceiling: iso(ceiling) };
        }
        return new Error('Not arranged: ' + method + ' ' + path);
    };
    k.render([row({ id, expires_at: firstExpiry, extend_ceiling: iso(ceiling) }),
              row({ id: kind + '-2', owner: null, owner_id: null })]);
    opened.length = 0; asked.length = 0; toasts.length = 0; closed = 0;
    const s = {};
    // Whose link it is, in the title; no owner named: "this".
    extendOf(k.host, 1).click();
    s.title_without_owner = document.getElementById('extend-expiry-title').textContent;
    opened.length = 0;
    extendOf(k.host, 0).click();
    s.opened = opened.slice();
    s.title = document.getElementById('extend-expiry-title').textContent;
    const current = document.getElementById('extend-expiry-current').textContent;
    s.says_ceiling = current.indexOf('Its type allows no later than') !== -1;
    s.max_is_ceiling = until.max === _toLocalInputValue(new Date(ceiling));
    s.suggested_within = _fromLocalInputValue(until.value).getTime() <= ceiling;
    // The dialog is told the link's expiry as it is now: it says it, and suggests a week past it (within the
    // ceiling here), not a week from now.
    s.current = current;
    s.current_expected = 'Expires now: ' + formatServerTime(firstExpiry) + '. Its type allows no later than '
        + formatServerTime(iso(ceiling)) + '.';
    s.suggested = until.value;
    s.a_week_past_the_expiry = _toLocalInputValue(new Date(parseServerTime(firstExpiry).getTime() + 7 * DAY));
    s.a_week_from_now = _toLocalInputValue(new Date(NOW + 7 * DAY));
    // A day past the ceiling: sent, refused in the server's words, the dialog stays and the list is not asked again.
    until.value = _toLocalInputValue(new Date(ceiling + DAY));
    saveButton.click();
    await settle();
    const error = document.getElementById('extend-expiry-error');
    s.refused = { error: error.hidden ? null : error.textContent, closed, asked: asked.slice() };
    asked.length = 0;
    // Three days from now: within the ceiling; the dialog closes and the list is asked for again.
    until.value = _toLocalInputValue(new Date(NOW + 3 * DAY));
    saveButton.click();
    await settle();
    s.extended = { closed, toast: toasts.filter((t) => t.indexOf('Extended to') === 0).length,
                   asked: asked.slice(), sent: asked[0] && asked[0].body ? asked[0].body.expires_at : null };
    s.redrawn_with_extend = buttons(k.host);
    seen[kind] = s;
}
out(seen);
""")
    for kind, path, list_path, what in (("note", "/note-links/", "/admin/note-links", "note link"),
                                        ("public", "/public-links/", "/admin/public-links", "public link"),
                                        ("receiver", "/receivers/", "/admin/receivers", "upload link")):
        s = got[kind]
        assert s["opened"] == ["extend-expiry-modal"], (kind, s)
        assert s["title"] == f"Extend the {what} of mia", (kind, s)
        assert s["title_without_owner"] == f"Extend this {what}", (kind, s)
        assert s["says_ceiling"] and s["max_is_ceiling"] and s["suggested_within"], (kind, s)
        # The link's current expiry reaches the dialog: said, and a week past it suggested.
        assert s["current"] == s["current_expected"], (kind, s)
        assert s["current"].startswith("Expires now: "), (kind, s)
        assert s["suggested"] == s["a_week_past_the_expiry"] != s["a_week_from_now"], (kind, s)
        # The maker's own request: the same path, the picked date; refused past the ceiling, nothing redrawn.
        refused = s["refused"]
        assert refused["error"] == f"This {what}'s type allows an expiry no later than 22 Dec, 10:00 UTC.", (kind, s)
        assert refused["closed"] == 0, (kind, s)
        assert [(a["method"], a["path"]) for a in refused["asked"]] == [("POST", f"{path}{kind}-1/extend")], (kind, s)
        extended = s["extended"]
        assert extended["closed"] == 1 and extended["toast"] == 1, (kind, s)
        assert [(a["method"], a["path"]) for a in extended["asked"]] == [
            ("POST", f"{path}{kind}-1/extend"), ("GET", list_path)], (kind, s)
        assert extended["sent"] and extended["sent"].endswith("Z"), (kind, s)
        # Redrawn from the list the server gave: the link still has room, so Extend is still offered.
        assert s["redrawn_with_extend"] == [["Extend", "Revoke"]], (kind, s)
