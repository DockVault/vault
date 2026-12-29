"""The Users page lists the administrator roles a provider's sign-in asked for (GET /admin/sso/admin-requests).

A provider that maps a group to the administrator role does not grant it at a sign-in: the sign-in raises a request
that waits seven days for an administrator's approval, and the administrators' notice sends them to the Users page.
The page shows the waiting requests, with Approve where the administrator may approve one, Deny where they may deny
it (a request that can no longer be approved may still be denied), and the reason in place of Approve for one they may
not approve, and the decided ones (the last fifty) folded away. An approval that took back a
password someone else had set hands its reset link over as a promotion does. Nothing shows when there is nothing.

Driven in Node against the page's own functions, on the small document of tests/js/mini_dom.js.
tests/test_ui_sso_admin_requests.py drives the same card in a browser.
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
_SHIPPED = ("parseServerTime", "formatServerTime", "_el", "loadSsoAdminRequests", "_ssoAdminDecidedText",
            "renderSsoAdminRequests", "decideSsoAdminRequest", "serverSaid", "passkeysInWords", "passkeysAtPromotion",
            "addedMeanwhileChoice", "beforeAPromotion", "confirmPromotion")


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    assert found, name
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


PRELUDE = r"""
const _RealDate = Date, _FIXED_NOW = _RealDate.parse('2026-06-15T12:00:00Z');
globalThis.Date = class extends _RealDate {
  constructor(...a) { super(...(a.length ? a : [_FIXED_NOW])); }
  static now() { return _FIXED_NOW; }
};
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
// A name with a card, as people.js gives it: here its text and the account it is asked about.
global.People = { name: (username, id) => { const node = document.createElement('span');
    node.textContent = username; if (id) node.dataset.cardName = id; return node; } };
var currentUser = { id: 'me', username: 'alice', role: 'admin' };
var isScopedTemp = false;
const asked = [], confirms = [], toasts = [], links = [], reloads = [];
let answers = {};
let confirmAnswer = true;
global.apiRequest = async (path, options) => {
    asked.push({ path, method: (options || {}).method || 'GET', body: (options || {}).body });
    const answer = Object.prototype.hasOwnProperty.call(answers, path) ? answers[path] : new Error('Not arranged.');
    if (answer instanceof Error) throw answer;
    return answer;
};
const choices = [];
const showConfirm = async (message, title, input, label, choice) => {
    confirms.push([message, title, label || null]);
    choices.push(choice || null);
    if (choice && untick) choice.querySelectorAll('input')[0].checked = false;
    return confirmAnswer;
};
let untick = false;
const showSuccess = (m) => toasts.push(['success', m]);
const showError = (m) => toasts.push(['error', m]);
const _showResetLinkModal = (link, username, ttl) => links.push([link, username, ttl]);
const loadUsers = async () => { reloads.push(1); };
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const make = (tag, id, parent) => { const el = document.createElement(tag); el.id = id; (parent || document.body).appendChild(el); return el; };
const block = make('div', 'sso-admin-requests');
const list = make('div', 'sso-admin-requests-list', block);
const decidedBox = make('details', 'sso-admin-requests-decided', block);
const decidedList = make('div', 'sso-admin-requests-decided-list', decidedBox);
const PATH = '/admin/sso/admin-requests';
const HELD = [
    { id: 'r-1', username: 'bob', provider: 'Contoso', provider_group: 'vault-admins', requested_at: '2026-06-14T09:00:00Z',
      expires_at: '2026-06-21T09:00:00Z', state: 'held', decided_by: null, decided_at: null, you_may_decide: true,
      you_may_deny: true, refusal: null },
    { id: 'r-2', username: 'carol', provider: 'Contoso', provider_group: 'vault-admins',
      requested_at: '2026-06-13T09:00:00Z', expires_at: '2026-06-20T09:00:00Z', state: 'held', decided_by: null,
      decided_at: null, you_may_decide: false, you_may_deny: false,
      refusal: "You made or approved a change to this account's sign-in details in the last 14 days." }];
// One that can no longer be approved (its mapping was removed) and may still be denied.
const GONE = { id: 'r-5', username: 'gus', provider: 'Contoso', provider_group: 'vault-admins',
    requested_at: '2026-06-14T10:00:00Z', expires_at: '2026-06-21T10:00:00Z', state: 'held', decided_by: null,
    decided_at: null, you_may_decide: false, you_may_deny: true,
    refusal: 'The group is no longer mapped to the administrator role.' };
const DECIDED = [
    { id: 'r-3', username: 'dan', provider: 'Contoso', provider_group: 'vault-admins', requested_at: '2026-06-01T09:00:00Z',
      expires_at: '2026-06-08T09:00:00Z', state: 'approved', decided_by: 'erin', decided_at: '2026-06-02T09:00:00Z',
      you_may_decide: false, refusal: null },
    { id: 'r-4', username: 'fay', provider: 'Contoso', provider_group: 'vault-admins', requested_at: '2026-05-01T09:00:00Z',
      expires_at: '2026-05-08T09:00:00Z', state: 'expired', decided_by: null, decided_at: '2026-06-10T09:00:00Z',
      you_may_decide: false, refusal: null }];
const rows = (host) => host.querySelectorAll('.credential-request-row').map((row) => ({
    id: row.getAttribute('data-request-id'),
    text: row.children[0].children.map((c) => c.textContent),
    actions: row.children[1].children.map((c) => [c.localName, c.textContent, c.getAttribute('aria-label')]) }));
// A request's button by its accessible name, as a person using a screen reader finds it.
const button = (label) => list.querySelectorAll('button').find((b) => b.getAttribute('aria-label') === label);
const when = (v) => new Date(v).toLocaleString();
const out = (value) => console.log(JSON.stringify(value));
"""


def _node(scenario):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_function(js, n) for n in _SHIPPED) + "(async () => {\n" + scenario
              + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_card_lists_the_waiting_requests_and_the_decided_ones():
    got = _node(r"""
answers[PATH] = { held: HELD, decided: DECIDED };
await loadSsoAdminRequests();
out({ shown: block.style.display || '', held: rows(list), decided: rows(decidedList),
      decidedShown: decidedBox.style.display || '',
      times: [HELD[0].requested_at, HELD[0].expires_at, HELD[1].requested_at, HELD[1].expires_at,
              DECIDED[0].decided_at, DECIDED[1].expires_at].map(when) });
""")
    t = got["times"]
    assert got["shown"] == "" and got["decidedShown"] == ""
    bob, carol = got["held"]
    assert bob == {"id": "r-1", "text": ["bob signed in through Contoso in the group vault-admins, which is mapped to "
                                         "the administrator role.", f"Requested {t[0]} · expires {t[1]}"],
                   "actions": [["button", "Approve", "Approve bob"], ["button", "Deny", "Deny bob"]]}
    # One this administrator may neither approve nor deny: the reason in place of the buttons.
    assert carol == {"id": "r-2", "text": ["carol signed in through Contoso in the group vault-admins, which is "
                                           "mapped to the administrator role.", f"Requested {t[2]} · expires {t[3]}"],
                     "actions": [["span", "You made or approved a change to this account's sign-in details in the "
                                          "last 14 days.", None]]}
    dan, fay = got["decided"]
    assert dan["text"] == ["dan, through Contoso (group vault-admins)", f"Approved by erin, {t[4]}."]
    assert fay["text"] == ["fay, through Contoso (group vault-admins)",
                           f"Expired {t[5]}: nobody decided within 7 days."]
    assert dan["actions"] == [] and fay["actions"] == []


def test_a_request_that_can_no_longer_be_approved_may_still_be_denied():
    """Approve follows you_may_decide and Deny follows you_may_deny: the server answers them apart."""
    got = _node(r"""
answers[PATH] = { held: [GONE], decided: [] };
answers[PATH + '/r-5/deny'] = { request: Object.assign({}, GONE, { state: 'denied' }) };
await loadSsoAdminRequests();
const shown = rows(list);
button('Deny gus').click();
await tick(); await tick(); await tick();
out({ shown, approve: !!button('Approve gus'), posts: asked.filter((a) => a.method === 'POST').map((a) => a.path),
      toasts });
""")
    (gus,) = got["shown"]
    assert gus["id"] == "r-5"
    assert gus["actions"] == [["span", "The group is no longer mapped to the administrator role.", None],
                              ["button", "Deny", "Deny gus"]]
    assert got["approve"] is False
    assert got["posts"] == ["/admin/sso/admin-requests/r-5/deny"]
    assert got["toasts"] == [["success", "gus was not made an administrator; they are told."]]


def test_whoever_makes_an_administrator_reads_which_passkeys_the_account_has():
    """A passkey somebody else added to an ordinary account opens an administrator's from the promotion on. Before it,
    on the page of an account and at a group's request, the administrator reads how many there are, and since when.
    Mutations: the passkeys left out of the question; a passkey that is of no use counted; nothing said when they
    could not be read."""
    got = _node(r"""
answers['/users/u-1/passkeys'] = { passkeys: [
    { label: 'Mac', created_at: '2026-06-03T09:00:00Z', usable: true, asked_after_password: false },
    { label: 'Old phone', created_at: '2025-06-03T09:00:00Z', usable: false },
    { label: '', created_at: '2026-06-14T09:00:00Z', usable: true, asked_after_password: true }] };
answers['/users/u-2/passkeys'] = { passkeys: [{ label: 'Mac', created_at: '2026-06-03T09:00:00Z', usable: true }] };
answers['/users/u-3/passkeys'] = { passkeys: [] };
answers[PATH] = { held: [Object.assign({ user_id: 'u-1' }, HELD[0])], decided: [] };
for (const id of ['u-1', 'u-3']) answers[`/users/${id}/promotion`] = { password_reset: false, says: '', added: [] };
await loadSsoAdminRequests();
button('Approve bob').click();
await tick(); await tick(); await tick();
const group = confirms.splice(0);
const done = [];
done.push(await confirmPromotion({ id: 'u-1', username: 'bob' }));
answers['/users/u-2/promotion'] = { password_reset: true, says: "bob's password was set by erin.", added: [] };
done.push(await confirmPromotion({ id: 'u-2', username: 'bob' }));
done.push(await confirmPromotion({ id: 'u-3', username: 'bob' }));
delete answers['/users/unread/promotion'];
done.push(await confirmPromotion({ id: 'unread', username: 'bob' }));
confirmAnswer = false;
done.push(await confirmPromotion({ id: 'u-1', username: 'bob' }));
out({ group, one: confirms, done });
""")
    two = "2 passkeys: “Mac” (added on June 3, 2026) and one without a name (added on June 14, 2026)."
    ((message, title, label),) = got["group"]
    assert title == "Approve the administrator role?" and f"bob has {two}" in message and "Old phone" not in message
    assert "Each of them can be used to sign in as this administrator." in message
    plain, both, unread, refused = [m for m, _t, _l in got["one"]]                    # none of them: nothing asked
    assert plain == (f"bob has {two} Each of them can be used to sign in as this administrator. Ask bob if they are all "
                     "theirs. If one is not, remove it first, on their row in Users.")
    assert both == ("bob's password was set by erin. bob has 1 passkey: “Mac” (added on June 3, 2026). It can be used "
                    "to sign in as this administrator. Ask bob if it is theirs. If it is not, remove it first, on "
                    "their row in Users.")
    assert unread == ("Whether somebody else knows the password of bob could not be read. If so, it stops working, and "
                      "what was added to the account meanwhile is removed. Which passkeys bob has could not be read. "
                      "Look at them on their row in Users.")
    assert refused == plain and got["done"] == [{}, {}, {}, {}, False]


def test_what_was_added_meanwhile_is_named_with_one_tick_and_the_answer_goes_with_the_promotion():
    """The server says what came to the account while somebody else may have known its password. The question lists it
    under one tick, set by itself; the answer goes with the promotion, from the page of an account and for a group's
    request. A passkey named there is not named a second time. Mutations: no tick; the tick not set; its answer not
    sent; the passkey said twice."""
    got = _node(r"""
answers['/users/u-1/passkeys'] = { passkeys: [
    { id: 'k-1', label: 'Mac', created_at: '2026-06-03T09:00:00Z', usable: true },
    { id: 'k-2', label: 'Old', created_at: '2026-01-03T09:00:00Z', usable: true }] };
answers['/users/u-1/promotion'] = { password_reset: true, says: 'The password goes.', added: [
    { kind: 'passkey', id: 'k-1', says: 'passkey "Mac" (3 June 2026)' },
    { kind: 'ssh_key', id: 's-1', says: 'SSH key "<b>laptop</b>" (4 June 2026)' }] };
answers[PATH] = { held: [Object.assign({ user_id: 'u-1' }, HELD[0])], decided: [] };
answers[PATH + '/r-1/approve'] = { username: 'bob', handed_over: null };
const done = [];
for (untick of [false, true]) {
    done.push(await confirmPromotion({ id: 'u-1', username: 'bob' }));
    await loadSsoAdminRequests();
    button('Approve bob').click();
    for (let i = 0; i < 6; i++) await tick();
}
const shown = choices[0];
out({ done, confirms: confirms.map((c) => c[0]), bodies: asked.filter((a) => a.method === 'POST').map((a) => a.body),
      items: shown.querySelectorAll('li').map((li) => li.textContent), boxes: choices.map((c) => c
          .querySelectorAll('input').length), label: shown.querySelectorAll('label')[0].textContent });
""")
    assert got["done"] == [{"remove_added": True}, {"remove_added": False}]
    assert [json.loads(b) for b in got["bodies"]] == [{"remove_added": True}, {"remove_added": False}]
    assert got["items"] == ['passkey "Mac" (3 June 2026)', 'SSH key "<b>laptop</b>" (4 June 2026)']
    assert got["boxes"] == [1, 1, 1, 1] and got["label"] == "Remove them too"
    for said in got["confirms"]:
        assert "The password goes. bob has 1 passkey: “Old”" in said and "Mac" not in said


def test_the_form_of_an_account_sends_the_answer_and_stops_when_it_is_declined():
    form = APP_JS.read_text(encoding="utf-8")
    form = form[form.index("const promotion = u && role === 'admin' && u.role !== 'admin' ? await "
                           "confirmPromotion(u) : {};"):]
    assert form.split("\n")[1].strip() == "if (!promotion) return;" and "...promotion };" in form[:1200]
    # Shown again only where the server says the link still waits, and by its own route.
    app = APP_JS.read_text(encoding="utf-8")
    row = app[app.index("${u.promotion_link_waits\n"):]
    assert "promotion-link-btn" in row[:200] and "Show their link again" in row[:300]
    assert "+ '/promotion/link', { method: 'POST' });" in app


def test_the_page_shows_approve_and_deny_by_their_own_answers():
    js = APP_JS.read_text(encoding="utf-8")
    render = _function(js, "renderSsoAdminRequests")
    assert "if (req.you_may_decide) {" in render and "if (req.you_may_deny) {" in render
    assert render.index("'Approve'") < render.index("if (req.you_may_deny) {") < render.index("'Deny'")


def test_nothing_shows_when_nothing_was_asked_or_the_list_cannot_be_read():
    got = _node(r"""
answers[PATH] = { held: [], decided: [] };
await loadSsoAdminRequests();
const empty = block.style.display;
answers[PATH] = { held: HELD, decided: [] };
await loadSsoAdminRequests();
const held = [block.style.display || '', decidedBox.style.display];
answers[PATH] = new Error('Admin privileges required');
await loadSsoAdminRequests();
const failed = block.style.display;
currentUser = { id: 'me', username: 'alice', role: 'user' };
const before = asked.length;
await loadSsoAdminRequests();
out({ empty, held, failed, user: block.style.display, askedByUser: asked.length - before });
""")
    assert got == {"empty": "none", "held": ["", "none"], "failed": "none", "user": "none", "askedByUser": 0}


def test_an_approval_is_confirmed_first_and_hands_a_reset_link_over():
    got = _node(r"""
answers[PATH] = { held: HELD, decided: [] };
answers[PATH + '/r-1/approve'] = { request: Object.assign({}, HELD[0], { state: 'approved' }), username: 'bob',
    handed_over: { emailed: false, reset_link: '/reset-password?token=abc', expires_in_minutes: 30 } };
await loadSsoAdminRequests();
confirmAnswer = false;
button('Approve bob').click();
await tick(); await tick();
const declined = asked.filter((a) => a.method === 'POST').length;
confirmAnswer = true;
button('Approve bob').click();
await tick(); await tick(); await tick();
out({ declined, confirm: confirms[1], posts: asked.filter((a) => a.method === 'POST').map((a) => a.path), toasts,
      links, reloads: reloads.length });
""")
    assert got["declined"] == 0
    assert got["confirm"] == ["Make bob an administrator? Their sign-in through Contoso put them in a group mapped to "
                              "the administrator role. They and the other administrators are told.",
                              "Approve the administrator role?", "Approve"]
    assert got["posts"] == ["/admin/sso/admin-requests/r-1/approve"]
    assert got["toasts"] == [["success", "bob is now an administrator."]]
    assert got["links"] == [["/reset-password?token=abc", "bob", 30]]
    assert got["reloads"] == 1


def test_an_approval_that_emailed_the_link_or_could_make_none_says_so():
    got = _node(r"""
answers[PATH] = { held: HELD, decided: [] };
await loadSsoAdminRequests();
const said = {};
for (const [name, handed] of [['emailed', { emailed: true, reset_link: null, expires_in_minutes: null }],
                              ['none', { emailed: false, reset_link: null, expires_in_minutes: null }],
                              ['own', null]]) {
    answers[PATH + '/r-1/approve'] = { username: 'bob', handed_over: handed };
    toasts.length = 0;
    button('Approve bob').click();
    await tick(); await tick(); await tick();
    said[name] = toasts.slice();
}
out(said);
""")
    assert got["emailed"] == [["success", "bob is now an administrator."],
                              ["success", "Their password was reset: a link to choose a new one was emailed to them."]]
    assert got["none"] == [["success", "bob is now an administrator."],
                           ["error", "Their password was reset, and no reset link could be made: set a new password "
                                     "for them."]]
    assert got["own"] == [["success", "bob is now an administrator."]]


def test_a_denial_is_confirmed_and_a_refused_decision_is_said_in_the_servers_words():
    got = _node(r"""
answers[PATH] = { held: HELD, decided: [] };
answers[PATH + '/r-1/deny'] = { request: Object.assign({}, HELD[0], { state: 'denied' }) };
await loadSsoAdminRequests();
button('Deny bob').click();
await tick(); await tick(); await tick();
const denied = { confirm: confirms[0], toasts: toasts.slice() };
toasts.length = 0;
answers[PATH + '/r-1/approve'] = Object.assign(new Error('The request changed meanwhile; look again.'), { status: 409 });
button('Approve bob').click();
await tick(); await tick(); await tick();
out({ denied, refused: toasts, posts: asked.filter((a) => a.method === 'POST').map((a) => a.path),
      reloads: reloads.length });
""")
    assert got["denied"]["confirm"] == ["bob stays as they are, and is told the administrator role was not granted.",
                                        "Deny the administrator role?", "Deny"]
    assert got["denied"]["toasts"] == [["success", "bob was not made an administrator; they are told."]]
    assert got["refused"] == [["error", "The request changed meanwhile; look again."]]
    assert got["posts"] == ["/admin/sso/admin-requests/r-1/deny", "/admin/sso/admin-requests/r-1/approve"]
    assert got["reloads"] == 2                 # the list is read again after each, decided or refused
