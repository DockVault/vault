"""The web app for a person whose account does not include public links (static/js/app.js).

GET /receiver-policy, /note-link-policy and /public-link-policy answer such a person with no link type, ``entitled``
false and a ``reason``; their links stay theirs to see, shown paused (``paused_by_plan``), and nobody else's request
reaches them.

  * the Upload links item stays in the menu for whoever still has links there (their GET /receivers lists any), and
    for nobody who may make none and has none; only the "New upload link" control follows the link types they may use,
    and the reason the server gave is said beside it;
  * the note's Public tile is not offered to such a person, and says the server's reason; the create dialogs say it
    where they would offer a type, and so does the greyed "Public link" in the menu of a file;
  * a link paused because of the account shows "Paused" with the reason on its status, keeps Revoke and Delete, and is
    offered no control the server refuses for it (Extend, a new address).

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against a stand-in for the
server (the server's side: tests/test_account_entitlements.py).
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
_FUNCTIONS = ("_el", "_publicLinkHint", "refreshReceiverAvailability", "_askReceiverPolicy",
              "_showReceiverCreateControl", "openNoteShare", "_pausedByPlanTip", "_noteLinkCard", "_noteName",
              "renderReceiverVaults", "renderMyReceivers", "_rcEl", "_mbFromBytes", "_mbShown", "_rcExpiryText")
_CONSTANTS = ("_NOTE_LINK_STATUS_LABEL", "_RC_STATUS_LABEL")
NOT_INCLUDED = "Your account does not include public links."
REASON = NOT_INCLUDED + " The links you made stay paused, and work again if it does."
TIP = "Paused: your account does not include public links. It works again if it does."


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


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const mk = (tag, id, text) => { const e = document.createElement(tag); e.id = id; if (text) e.textContent = text;
                                document.body.appendChild(e); return e; };
const nav = mk('a', 'nav-uploadlinks');
const newButton = mk('button', 'receiver-new-btn', 'New upload link');
const why = mk('p', 'receiver-new-reason'); why.hidden = true;
const pubTile = mk('button', 'note-share-public');
const tileNote = mk('p', 'note-share-public-disabled', 'Public links are turned off on this deployment.');
tileNote.hidden = true;
mk('div', 'receivers-vaults'); mk('div', 'receivers-list');
let authToken = 'token-of-bob';
const state = {};
let _receiverPolicyAsking = null;
let _accountHasKeypair = true;
const _MB = 1024 * 1024;
const rcSessionUrls = Object.create(null);
const decided = [];
function navDecided(section) { decided.push(section); }
function navShow(section, shown) { if (section === 'uploadlinks') nav.style.display = shown ? '' : 'none'; }
function dashboardAfterLateAnswer() {}
function askAgainForSession(name, got) { return !!got && got.reason === 'busy'; }     // app.js: only the busy answer
// app.js: the button waits for the answer, which is all that is asked here.
async function knownFor(place, button, path) { button.disabled = true; return apiRequest(path); }
function openModal() {}
function _canExtendExpiry() { return true; }
function _fmtLinkExpiry() { return 'Expires soon'; }
const asked = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const method = (options || {}).method || 'GET';
    asked.push(method + ' ' + path);
    const key = method + ' ' + path;
    const answer = Object.prototype.hasOwnProperty.call(answers, key) ? answers[key]
        : new Error('Not arranged: ' + key);
    if (answer instanceof Error) throw answer;
    return answer;
};
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const settle = async () => { for (let i = 0; i < 20; i++) await tick(); };
const out = (value) => console.log(JSON.stringify(value));
const buttons = (host) => host.querySelectorAll('button').map((b) => b.textContent);
const TAG = { id: 't1', name: 'Drop' };
const ask = async (policy, receivers) => {
    asked.length = 0; decided.length = 0;
    answers = { 'GET /receiver-policy': policy };
    if (receivers !== undefined) answers['GET /receivers'] = receivers;
    const made = await refreshReceiverAvailability();
    return { made, nav: nav.style.display, newHidden: newButton.hidden, why: why.hidden ? null : why.textContent,
             asked: asked.slice(), decided: decided.slice() };
};
"""


def page_node(scenario: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_constant(js, n) for n in _CONSTANTS) + "".join(_function(js, n) for n in _FUNCTIONS)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_upload_links_item_stays_for_whoever_still_has_links_there():
    got = page_node(r"""
const seen = {};
seen.may_make = await ask({ enabled: true, tags: [TAG], entitled: true, reason: null });
seen.not_included = await ask({ enabled: true, tags: [], entitled: false, reason: '""" + REASON + r"""' },
                              { receivers: [{ id: 'r1' }] });
seen.not_included_none = await ask({ enabled: true, tags: [], entitled: false, reason: '""" + NOT_INCLUDED + r"""' },
                                   { receivers: [] });
seen.switched_off_with_links = await ask({ enabled: false, tags: [], entitled: true,
                                           reason: 'Upload links are turned off on this deployment.' },
                                         { receivers: [{ id: 'r1' }] });
seen.switched_off_none = await ask({ enabled: false, tags: [], entitled: true,
                                     reason: 'Upload links are turned off on this deployment.' }, { receivers: [] });
seen.older_server_no_types = await ask({ enabled: true, tags: [] }, { receivers: [] });
seen.nothing_answers = await ask(new Error('down'));
seen.busy = await ask(Object.assign(new Error('busy'), { status: 503, reason: 'busy' }));
out(seen);
""")
    assert got["may_make"] == {"made": True, "nav": "", "newHidden": False, "why": None,
                               "asked": ["GET /receiver-policy"], "decided": ["uploadlinks"]}
    # Not included: the page stays, with its links and drop vaults; no new link; the reason said. With no link there
    # is nothing on it for them.
    assert got["not_included"] == {"made": False, "nav": "", "newHidden": True, "why": REASON,
                                   "asked": ["GET /receiver-policy", "GET /receivers"], "decided": ["uploadlinks"]}
    assert got["not_included_none"] == {**got["not_included"], "nav": "none", "why": NOT_INCLUDED}
    assert got["switched_off_with_links"]["nav"] == "" and got["switched_off_with_links"]["newHidden"] is True
    assert got["switched_off_with_links"]["asked"] == ["GET /receiver-policy", "GET /receivers"]
    assert got["switched_off_with_links"]["why"] == "Upload links are turned off on this deployment."
    for case in ("switched_off_none", "older_server_no_types", "nothing_answers"):
        assert got[case]["nav"] == "none" and got[case]["newHidden"] is True and got[case]["made"] is False, case
        assert got[case]["decided"] == ["uploadlinks"], case
    assert got["older_server_no_types"]["why"] is None, "no reason given, none said"
    # The vault was busy: not known, which is not "switched off". Nothing is decided until it is asked again.
    assert got["busy"]["decided"] == [] and got["busy"]["asked"] == ["GET /receiver-policy"]
    assert "made" not in got["busy"], got["busy"]


def test_the_greyed_public_link_of_a_file_names_the_account_and_no_setting():
    got = page_node(r"""
const hint = (policy) => { state._pflPolicy = policy; return _publicLinkHint(); };
out({ not_included: hint({ enabled: true, tags: [], entitled: false, reason: '""" + REASON + r"""' }),
      no_type: hint({ enabled: true, tags: [], entitled: true, reason: null }), not_known: hint(null) });
""")
    assert got["not_included"] == REASON
    assert got["no_type"] == got["not_known"] and "Settings" in got["no_type"], got


def test_the_notes_public_tile_is_not_offered_and_says_why():
    got = page_node(r"""
const seen = {};
for (const [name, policy] of Object.entries({
        not_included: { enabled: true, tags: [], entitled: false, reason: '""" + REASON + r"""' },
        included: { enabled: true, tags: [TAG], entitled: true, reason: null },
        switched_off_older_server: { enabled: false, tags: [] } })) {
    answers = { 'GET /note-link-policy': policy };
    openNoteShare('n1');
    await settle();
    seen[name] = { disabled: pubTile.disabled, note: tileNote.hidden ? null : tileNote.textContent };
}
out(seen);
""")
    assert got["not_included"] == {"disabled": True, "note": REASON}
    assert got["included"] == {"disabled": False, "note": None}
    assert got["switched_off_older_server"] == {"disabled": True,
                                                "note": "Public links are turned off on this deployment."}


def test_a_link_paused_by_the_account_shows_paused_and_why_and_keeps_only_what_the_server_allows():
    got = page_node(r"""
const seen = {};
const note = (more) => Object.assign({ id: 'l1', status: 'active', title: 'Minutes', view_count: 0, max_uses: null,
                                       secret_kind: 'none', expires_at: '2030-01-01T00:00:00', has_token_copy: true }, more);
for (const [name, link] of Object.entries({ paused: note({ status: 'paused', paused_by_plan: true }),
                                            active: note({ paused_by_plan: false }) })) {
    const card = _noteLinkCard(link);
    const badge = card.querySelectorAll('span').find((s) => (s.className || '').indexOf('badge') !== -1);
    seen['note_' + name] = { status: badge.textContent, tip: badge.title, buttons: buttons(card) };
}
const upload = (more) => Object.assign({ id: 'r1', status: 'active', label: 'Signed pages', vault_id: 'v1',
                                         expires_at: '2030-01-01T00:00:00', max_total_bytes: 1048576, stored_bytes: 0,
                                         has_token_copy: false, paused: false }, more);
for (const [name, r] of Object.entries({ paused: upload({ status: 'paused', paused_by_plan: true }),
                                         active: upload({ paused_by_plan: false }) })) {
    renderReceiverVaults([r]);
    const card = document.getElementById('receivers-vaults');
    const badge = card.querySelectorAll('span').find((s) => (s.className || '').indexOf('badge') !== -1);
    renderMyReceivers([r]);
    const tds = document.getElementById('receivers-list').querySelectorAll('td');
    seen['upload_' + name] = { status: badge.textContent, tip: badge.title, buttons: buttons(card),
                               row_status: tds[2].textContent, row_tip: tds[2].title };
}
out(seen);
""")
    assert got["note_paused"] == {"status": "Paused", "tip": TIP, "buttons": ["View", "Revoke", "Delete"]}
    assert got["note_active"]["status"] == "Active" and got["note_active"]["tip"] == ""
    assert got["note_active"]["buttons"] == ["View", "Show link again", "Extend", "Revoke", "Delete"]
    paused = got["upload_paused"]
    assert (paused["status"], paused["tip"], paused["row_status"], paused["row_tip"]) == ("Paused", TIP, "Paused", TIP)
    assert sorted(paused["buttons"]) == ["Info", "Open vault"], "no new address, no expiry moved"
    assert sorted(got["upload_active"]["buttons"]) == ["Extend", "Info", "Open vault", "Replace link"]
    assert got["upload_active"]["tip"] == "" and got["upload_active"]["row_tip"] == ""


def test_the_create_dialogs_say_the_servers_reason_where_they_would_offer_a_type():
    js = APP_JS.read_text(encoding="utf-8")
    for name, said in (("openNotePublicLink", "policy.reason"), ("openReceiverCreate", "policy.reason"),
                       ("showPflTypes", "state._pflPolicy.reason")):
        body = _function(js, name)
        empty = body[body.index("if (!tags.length) {"):body.index("} else {", body.index("if (!tags.length) {"))]
        assert said in empty and ".disabled = true" in empty, name
