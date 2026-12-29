"""Where a person's limits and extras, and accounts, come from the host (DEPLOYMENT_PROFILE=personal).

The server refuses an administrator's change of a person's limits or extras (PATCH /users/{id}: 403
LIMITS_FROM_HOST) and any account made in the app (POST /users: ACCOUNTS_FROM_HOST). The web app follows GET
/settings' ``deployment_profile``: the edit dialog offers no storage quota control there and says the managing
operator sets a person's limits; its save never sends one, so its other changes (email, role, active) still save; and
"Create User" is not offered (hidden until the settings are known; a server that reports no profile makes accounts,
as every release before it did). While the settings cannot be read, the dialog offers no limit either and its save
sends none, as "Create User" is hidden; a line in the limit's place says it could not be loaded and to open the
dialog again, which reads the settings again. The page's functions run in Node on tests/js/mini_dom.js.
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
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")


def _function(name: str) -> str:
    start = APP.index(f"function {name}(")
    start = APP.rindex("\n", 0, start) + 1
    return APP[start:APP.index("\n}\n", start) + 3]


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
let currentSettings = {};
const asked = [];
let answers = {};
async function apiRequest(path) {
    asked.push(path);
    if (!(path in answers)) throw new Error('Not arranged: ' + path);
    return answers[path];
}
function formatBytes(n) { return n + ' B'; }
function _gbFromBytes(n) { return n / 1024 ** 3; }
const make = (tag, id, parent) => { const e = document.createElement(tag); e.id = id; (parent || document.body)
    .appendChild(e); return e; };
const group = make('div', 'edit-user-storage-quota');
const mode = make('select', 'edit-user-quota-mode', group);
const gb = make('input', 'edit-user-quota-gb', group);
const help = make('small', 'edit-user-quota-help', group);
const note = make('p', 'edit-user-limits-from-host'); note.hidden = true;
const unread = make('p', 'edit-user-limit-unknown'); unread.hidden = true;
const modal = make('div', 'edit-user-modal');
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = PRELUDE + "".join(_function(n) for n in ("limitsFromHost", "limitsSetHere", "accountsMadeHere",
                                                     "settingsKnown", "showEditUserModal", "_editAddressAllowed",
                                                     "renderUserQuotaField", "addQuotaChange", "saySeesNothing"))
    done = subprocess.run([node, "-"], input=code + "\n(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_dialog_offers_no_limit_where_the_host_sets_them_and_says_who_does():
    got = _node("""
currentSettings = { deployment_profile: 'personal', invite_enabled: false };
answers = { '/users/u1/storage': { allocated_bytes: 0, effective_quota_bytes: null } };
renderUserQuotaField({ id: 'u1', storage_quota_bytes: 2 * 1024 ** 3 });
await new Promise((r) => setTimeout(r, 0));
const personal = { group: group.hidden, note: note.hidden, unread: unread.hidden, asked: asked.slice(),
                   described: modal.getAttribute('aria-describedby') };
currentSettings = { deployment_profile: 'standard', invite_enabled: false };
renderUserQuotaField({ id: 'u1', storage_quota_bytes: null });
await new Promise((r) => setTimeout(r, 0));
const standard = { group: group.hidden, note: note.hidden, unread: unread.hidden, asked: asked.slice(),
                   described: modal.getAttribute('aria-describedby') };
currentSettings = { invite_enabled: false };          // a server that reports no profile
renderUserQuotaField({ id: 'u1', storage_quota_bytes: null });
await new Promise((r) => setTimeout(r, 0));
const older = { group: group.hidden, note: note.hidden, unread: unread.hidden,
                described: modal.getAttribute('aria-describedby') };
out({ personal, standard, older, olderFromHost: limitsFromHost() });
""")
    assert got["personal"] == {"group": True, "note": False, "unread": True, "asked": [],
                               "described": "edit-user-limits-from-host"}, \
        "no control, the line saying who sets limits (read with the dialog), and no storage read for it"
    assert got["standard"] == {"group": False, "note": True, "unread": True, "asked": ["/users/u1/storage"],
                               "described": None}
    assert got["older"] == {"group": False, "note": True, "unread": True, "described": None}, \
        "settings read from a server that reports no profile are known: the control, and no line"
    assert got["olderFromHost"] is False, "a server that reports no profile sets limits in the app, as before"


def test_create_user_is_offered_only_once_the_settings_say_accounts_are_made_here():
    got = _node("""
const said = [];
currentSettings = {}; said.push(accountsMadeHere());
currentSettings = { deployment_profile: 'personal' }; said.push(accountsMadeHere());
currentSettings = { deployment_profile: 'standard' }; said.push(accountsMadeHere());
currentSettings = { invite_enabled: true }; said.push(accountsMadeHere());      // a server that reports no profile
currentSettings = null; said.push(accountsMadeHere());
out(said);
""")
    assert got == [False, False, True, True, False]


@pytest.mark.parametrize("before", ["{}", "null"])
def test_while_the_settings_cannot_be_read_the_dialog_offers_no_limit_and_sends_none(before):
    """GET /settings fails (here: answers nothing arranged, so the read throws): the dialog cannot tell whether the
    host sets a person's limits, so it offers no control, reads no storage usage, says nothing of who sets them, and
    its save sends no limit, even one set in the control; the rest of the dialog saves as usual. One line in the
    limit's place says it could not be loaded, and it is the dialog's description while shown, so it is read with
    the dialog when the dialog opens."""
    got = _node("""
currentSettings = %s;
await settingsKnown();
renderUserQuotaField({ id: 'u1', storage_quota_bytes: 2 * 1024 ** 3 });
await new Promise((r) => setTimeout(r, 0));
const shown = { group: group.hidden, note: note.hidden, unread: unread.hidden, asked: asked.slice(),
                described: modal.getAttribute('aria-describedby') };
mode.value = 'unlimited';
out({ shown, changes: addQuotaChange({ email: null, role: 'user', is_active: true }) });
""" % before)
    assert got["shown"] == {"group": True, "note": True, "unread": False, "asked": ["/settings"],
                            "described": "edit-user-limit-unknown"}, \
        "no control, no line of who sets limits, no storage read, and the line saying the limit could not be loaded"
    assert got["changes"] == {"email": None, "role": "user", "is_active": True}, "no limit is sent"


def test_opening_the_dialog_again_reads_the_settings_again_and_the_limit_takes_the_line_s_place():
    """The line says to close the dialog and open it again: opening it again reads the settings again
    (showEditUserModal, settingsKnown), and once they are read the control is back and the line is gone."""
    got = _node("""
for (const id of ['edit-user-id', 'edit-user-username', 'edit-user-email', 'edit-user-role']) make('input', id, modal);
make('input', 'edit-user-active', modal);
make('small', 'edit-user-role-rooms-off', modal);
const errors = [];
function showError(message) { errors.push(message); }
const settle = async () => { for (let i = 0; i < 3; i++) await new Promise((r) => setTimeout(r, 0)); };
const look = () => ({ open: modal.classList.contains('active'), group: group.hidden, unread: unread.hidden,
                      described: modal.getAttribute('aria-describedby') });
answers = { '/users/u1': { id: 'u1', username: 'ann', email: null, role: 'user', is_active: true,
                           storage_quota_bytes: null } };
showEditUserModal('u1'); await settle();
const failed = look();
modal.classList.remove('active');                                            // closed
answers['/settings'] = { deployment_profile: 'standard' };
answers['/users/u1/storage'] = { allocated_bytes: 0, effective_quota_bytes: null };
showEditUserModal('u1'); await settle();
out({ failed, reopened: look(), asked, errors });
""")
    assert got["failed"] == {"open": True, "group": True, "unread": False, "described": "edit-user-limit-unknown"}
    assert got["reopened"] == {"open": True, "group": False, "unread": True, "described": None}, \
        "opened again with the settings read: the control, and no line"
    assert got["asked"] == ["/users/u1", "/settings", "/users/u1", "/settings", "/users/u1/storage"]
    assert got["errors"] == []


def test_the_dialog_reads_the_settings_when_the_page_has_none():
    got = _node("""
answers = { '/settings': { deployment_profile: 'personal' } };
await settingsKnown();
const first = [currentSettings.deployment_profile, asked.length];
await settingsKnown();
out({ first, again: asked.length, personal: limitsFromHost() });
""")
    assert got == {"first": ["personal", 1], "again": 1, "personal": True}


def test_the_save_never_sends_a_limit_where_the_host_sets_them_and_the_rest_still_saves():
    got = _node("""
const saved = {};
const user = { id: 'u1', storage_quota_bytes: null };
for (const profile of ['standard', 'personal']) {
    currentSettings = { deployment_profile: profile };
    answers = { '/users/u1/storage': { allocated_bytes: 0, effective_quota_bytes: null } };
    renderUserQuotaField(user);
    const asLoaded = addQuotaChange({ role: 'user' });
    mode.value = 'custom'; gb.value = '6';
    saved[profile] = { asLoaded, changed: addQuotaChange({ role: 'user' }) };
}
out(saved);
""")
    assert got["standard"] == {"asLoaded": {"role": "user"}, "changed": {"role": "user", "storage_quota_gb": 6}}
    assert got["personal"] == {"asLoaded": {"role": "user"}, "changed": {"role": "user"}}, \
        "no limit is sent where the host sets them, even one changed in the dialog"
    save = APP[APP.index("const changes = { email: email.trim() ? email.trim() : null, role, is_active: isActive, "
                         "...promotion };"):]
    assert "addQuotaChange(changes);" in save[:400] and save.index("addQuotaChange(changes);") < \
        save.index("JSON.stringify(changes)")
    opens = _function("showEditUserModal")
    assert "await settingsKnown();" in opens and opens.index("await settingsKnown();") < \
        opens.index("renderUserQuotaField(user);")
    gate = APP[APP.index("// Create User"):]
    assert "!scoped && hasPermission('USER_MANAGE') && accountsMadeHere());" in gate[:400]


def test_the_page_carries_the_line_hidden():
    line = re.search(r'<p class="form-help" id="edit-user-limits-from-host" role="note" hidden>(.*?)</p>', INDEX,
                     re.S)
    assert line, "the line is in the edit dialog, hidden until the host sets limits"
    words = " ".join(line.group(1).split())
    assert words == ("This person's storage, vaults, largest file and extras are set by the managing operator, not "
                     "here. Your other changes save as usual.")
    dialog = INDEX.index('id="edit-user-modal"')
    assert dialog < INDEX.index('id="edit-user-limits-from-host"') < INDEX.index('id="edit-user-id"', dialog), \
        "first in the dialog's body"


def test_the_line_for_settings_not_read_stands_where_the_limit_would_be():
    line = re.search(r'<p class="form-help" id="edit-user-limit-unknown" hidden>(.*?)</p>', INDEX, re.S)
    assert line, "the line is in the edit dialog, hidden until the settings could not be read"
    assert " ".join(line.group(1).split()) == ("The storage limit could not be loaded. Close and reopen this dialog "
                                               "to try again.")
    dialog = INDEX.index('id="edit-user-modal"')
    footer = INDEX.index('class="modal-footer"', dialog)
    assert dialog < line.start() < footer, "in the edit dialog's body"
    after = INDEX[line.end():]
    assert after.lstrip().startswith('<div class="form-group" id="edit-user-storage-quota">'), \
        "just before the limit, outside it (the limit is hidden while the line is shown)"


def test_the_line_is_hidden_alike_in_both_skins():
    """The line is a help line (.form-help), a class both skins' sheets style; the console skin's gives it display:
    block, which beats the browser's own rule for the hidden attribute. What hides the line in both is the rule in
    utilities.css, a sheet the page loads whichever skin is on, and no sheet gives the line a display that outranks
    that rule. That the line is drawn in both skins is a browser's to show: tests/test_ui_user_editor_limit_line.py."""
    css = ROOT / "static" / "css"
    for skin in ("redesign.css", "ui-v2.css"):
        assert re.search(r"(^|[\s,}])\.form-help\s*[,{]", (css / skin).read_text(encoding="utf-8"), re.M), skin
    assert "[hidden] { display: none !important; }" in (css / "utilities.css").read_text(encoding="utf-8")
    links = re.findall(r"<link [^>]*>", INDEX[:INDEX.index("</head>")])
    utilities = [tag for tag in links if "/static/css/utilities.css" in tag]
    assert len(utilities) == 1 and "skin-" not in utilities[0] and "disabled" not in utilities[0], \
        "loaded with either skin"
    for sheet in sorted(css.glob("*.css")):
        text = sheet.read_text(encoding="utf-8")
        assert not re.search(r"(form-help|edit-user-limit-unknown)[^{}]*\{[^}]*display\s*:[^;}]*!important", text), \
            sheet.name
