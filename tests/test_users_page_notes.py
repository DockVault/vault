"""The notes in an account's details on the Users page say what is true of that account, and what the
administrator reading them can do about it.

An address the vault has not confirmed is one a provider that links by email does not find the account by. Who
typed it is not known (an account an administrator made before addresses were confirmed starts unconfirmed too),
so the note does not say; and whether the person can confirm it themselves depends on whether the vault sends
email, which the page reads from GET /settings after it has drawn the list, so the notes are filled again then.

The page's own functions are run by Node on the small document of tests/js/mini_dom.js.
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
_SHIPPED = ("parseServerTime", "formatDayMonth", "formatServerTime", "_el", "credentialChangeNoteText",
            "_ssoStanding", "_ssoStandingNote", "fillCredentialChangeNotes")


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    assert found, name
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


def _const(js, name):
    start = js.index(f"\nconst {name} = {{") + 1
    return js[start:js.index("\n};\n", start) + 4]


PRELUDE = r"""
const _RealDate = Date, _FIXED_NOW = _RealDate.parse('2026-06-15T12:00:00Z');
globalThis.Date = class extends _RealDate {
  constructor(...a) { super(...(a.length ? a : [_FIXED_NOW])); }
  static now() { return _FIXED_NOW; }
};
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
var currentUser = { id: 'me', username: 'alice', role: 'admin' };
var currentSettings = {};
var isScopedTemp = false;
const carol = { id: 'u-carol', username: 'carol', role: 'user', groups: [], is_active: true, email: 'carol@example.test' };
var usersView = { users: [carol], groups: [], expanded: new Set() };
const asked = [], confirms = [], toasts = [];
let answers = {};
global.apiRequest = async (path, options) => {
    asked.push({ path, method: (options || {}).method || 'GET' });
    const answer = Object.prototype.hasOwnProperty.call(answers, path) ? answers[path] : new Error('Not arranged.');
    if (answer instanceof Error) throw answer;
    return answer;
};
const showConfirm = async (message, title, input, label) => { confirms.push([message, title, label || null]); return false; };
const showSuccess = (m) => toasts.push(['success', m]);
const showError = (m) => toasts.push(['error', m]);
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const note = document.createElement('div');
note.className = 'credential-change-note';
note.setAttribute('data-user-id', 'u-carol');
document.body.appendChild(note);
const lines = () => (note.hidden ? null : note.children.map((c) => c.textContent));
const out = (value) => console.log(JSON.stringify(value));
"""


def _node(scenario, more=()):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + _const(js, "_CHANGE_MADE") + "".join(_function(js, n) for n in _SHIPPED + tuple(more))
              + "(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


# --------------------------------------------------------------------------- an address not confirmed

UNCONFIRMED = "Email address not confirmed, so your organisation’s sign-in does not find this account by it."


def test_an_unconfirmed_address_says_who_can_confirm_it_on_this_vault():
    got = _node(r"""
carol.email_confirm_wanted = true;
const seen = {};
for (const [name, settings] of [['mail', { smtp_configured: true }], ['none', { smtp_configured: false }],
                                ['unknown', {}]]) {
    currentSettings = settings;
    fillCredentialChangeNotes();
    seen[name] = lines();
}
out(seen);
""")
    assert got["mail"] == [UNCONFIRMED + " They can confirm it under Your account with a code sent to it, or you "
                                         "can, with Confirm address."]
    assert got["none"] == [UNCONFIRMED + " This vault sends no email, so they cannot confirm it themselves; you can, "
                                         "with Confirm address."]
    assert got["unknown"] == [UNCONFIRMED + " You can confirm it with Confirm address."]
    for said in got.values():
        assert "typed it themselves" not in said[0]


def test_an_address_changed_while_somebody_else_knew_the_password_is_said_to_be_that():
    """The person may have confirmed it with a code, which says no more. An administrator's that waits keeps its own
    words. Mutation: it is called not confirmed, and the person is said to be able to confirm it: caught."""
    got = _node(r"""
Object.assign(carol, { email_confirm_wanted: true, email_confirmed: true });
currentSettings = { smtp_configured: true };
fillCredentialChangeNotes();
const theirs = lines();
carol.email_waits = {};
fillCredentialChangeNotes();
out({ theirs, waits: lines() });
""")
    assert got["theirs"] == [
        "They changed their email address themselves while somebody else may have known their password, so your "
        "organisation\u2019s sign-in does not find this account by it. Ask them in person whether it is theirs; "
        "then you can confirm it with Confirm address."]
    assert got["waits"][0].startswith("Email address not confirmed, so the vault sends this administrator no link")


def test_the_notes_are_filled_again_once_the_page_knows_whether_the_vault_sends_email():
    """The list is drawn (and its notes filled) before GET /settings answers: the notes are filled again after."""
    got = _node(r"""
carol.email_confirm_wanted = true;
answers['/users?limit=50&skip=0'] = { users: [carol], total: 1 };          // the first page, no filter
Object.assign(usersView, { skip: 0, asked: 0, total: 0, filtered: false });
globalThis.USERS_PAGE = 50;
globalThis.USERS_SORT_COLUMNS = {};                                        // no column sorted by
answers['/groups'] = [];
answers['/settings'] = { smtp_configured: true };
const noop = () => {};
globalThis.populateUsersGroupFilter = noop; globalThis.updateActionButtonPermissions = noop;
globalThis.loadInvites = noop; globalThis.loadCredentialRequests = noop; globalThis.loadSsoAdminRequests = noop;
globalThis.renderUsersTable = () => fillCredentialChangeNotes();      // as attachUserListeners does
const list = document.createElement('div');
list.id = 'users-list';
document.body.appendChild(list);
await loadUsers();
out({ lines: lines(), asked: asked.map((a) => a.path) });
""", ("loadUsers", "usersPageQuery", "usersSort"))
    assert got["lines"] == [UNCONFIRMED + " They can confirm it under Your account with a code sent to it, or you "
                                          "can, with Confirm address."]
    assert got["asked"][-1] == "/settings"


# --------------------------------------------------------------------------- the passkey requirement lifted

def test_an_account_the_passkey_requirement_was_lifted_for_says_so_and_when_it_ends():
    """The mark stands until the account adds a passkey, its role changes or the operator puts it back; a change of
    the passkey settings leaves it. The note says what the mark does, which stays true then, and never that the
    role must hold a passkey now: after Passkeys is set to Optional, no setting requires one."""
    got = _node(r"""
globalThis.iconSvg = () => ''; globalThis.escapeHtml = (s) => String(s); globalThis.groupChip = () => '';
globalThis.People = { placeholder: () => '', whenPlaceholder: () => '', cardMarks: () => '' };
const day = new Date('2026-05-02T09:00:00Z').toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
const before = { lines: (fillCredentialChangeNotes(), lines()), badge: renderUserRow(carol).includes('Passkey requirement lifted') };
carol.passkey_requirement_cleared_at = '2026-05-02T09:00:00Z';
fillCredentialChangeNotes();
out({ before, lines: lines(), badge: renderUserRow(carol).includes('Passkey requirement lifted'), day });
""", ("signInMethods", "signInMethodBadges", "_holdsAFactor", "_passkeysCounted", "_passkeysHeld", "_passkeysShownFor",
      "renderUserDetail", "renderUserRow"))
    assert got["before"] == {"lines": None, "badge": False}
    assert got["lines"] == [f"The server’s operator lifted the passkey requirement for this account on {got['day']}: it "
                            "is not asked for a passkey, even while its role is listed in “Roles that must have a "
                            "passkey” (Settings, Sign-in). That ends when the account adds a passkey, when its role "
                            "changes, or when the server’s operator puts it back."]
    assert "must hold one" not in got["lines"][0]
    assert got["badge"] is True


# --------------------------------------------------------------------------- a password for an account that never had one

NEVER = ("carol was made at its first sign-in through Okta and has never had a password. With one, this account "
         "keeps a password from now on, also if Okta later stops letting the accounts it makes set one.")

TWO = ("For at least 14 days you two cannot approve for each other. Whoever runs the server can approve a sign-in "
       "change, an auditor, a case or a legal hold.")

_DIALOG = r"""
for (const id of ['change-password-user-id', 'change-password-new', 'change-password-confirm', 'change-password-modal',
                  'change-password-note', 'change-password-approvals']) {
    const el = document.createElement(['change-password-note', 'change-password-approvals'].includes(id) ? 'p' : 'input');
    el.id = id;
    document.body.appendChild(el);
}
const shown = (id) => { const n = document.getElementById(id || 'change-password-note');
    return { text: n.textContent, hidden: n.hidden, display: n.style.display || '' }; };
"""


def test_the_change_password_dialog_says_what_a_password_means_for_an_account_that_never_had_one():
    got = _node(_DIALOG + r"""
const dave = { id: 'u-dave', username: 'dave', role: 'user', groups: [] };
usersView.users.push(dave);
carol.password_set_note = '""" + NEVER + r"""';
showChangePasswordModal('u-carol');
const withNote = shown();
showChangePasswordModal('u-dave');
out({ withNote, without: shown(), open: document.getElementById('change-password-modal').classList.contains('active') });
""", ("showChangePasswordModal",))
    assert got["withNote"] == {"text": NEVER, "hidden": False, "display": ""}
    assert got["without"] == {"text": "", "hidden": True, "display": "none"}
    assert got["open"] is True


def test_the_change_password_dialog_says_when_two_administrators_stop_approving_for_each_other():
    """Before anything is saved, for the account the server says it of, and gone again for the next one."""
    got = _node(_DIALOG + r"""
usersView.users.push({ id: 'u-bob', username: 'bob', role: 'admin', groups: [], approvals_note: '""" + TWO + r"""' });
showChangePasswordModal('u-bob');
const [bob, rest] = [shown('change-password-approvals'), shown()];
showChangePasswordModal('u-carol');
out({ bob, rest, carol: shown('change-password-approvals'), asked });
""", ("showChangePasswordModal",))
    assert got["bob"] == {"text": TWO, "hidden": False, "display": ""}
    assert got["rest"]["hidden"] is True
    assert got["carol"] == {"text": "", "hidden": True, "display": "none"}
    assert got["asked"] == []


def _edit_forms_save():
    js = APP_JS.read_text(encoding="utf-8")
    start = js.index("        editUserForm.addEventListener('submit', async (e) => {")
    return js[start:js.index("\n        });\n", start) + len("\n        });\n")]


_CHANGES = r"""
usersView.users.push({ id: 'u-bob', username: 'bob', role: 'admin', groups: [], is_active: true, email: 'bob@example.test',
                       approvals_note: '""" + TWO + r"""' });
global._passkeysShownFor = () => false;          // the choice about their passkeys is asked in a file of its own
const window = {}, addQuotaChange = () => {}, closeModal = () => {}, loadUsers = async () => {};
for (const u of usersView.users) for (const cls of ['copy-reset-link-btn', 'send-reset-link-btn']) {
    const b = document.createElement('button');
    b.className = cls;
    b.id = cls + u.id;
    b.setAttribute('data-user-id', u.id);
    b.setAttribute('data-username', u.username);
    document.body.appendChild(b);
}
for (const id of ['edit-user-id', 'edit-user-email', 'edit-user-role', 'edit-user-active']) {
    const field = document.createElement('input');
    field.id = id;
    document.body.appendChild(field);
}
attachUserListeners();
const typed = { id: 'users', querySelector: (s) => ({ value: s.includes('ssh-key-name') ? 'laptop' : 'ssh-ed25519 AAAA' }) };
let save;
const editUserForm = { addEventListener: (_what, f) => { save = f; } };
""" + _edit_forms_save() + r"""
const changes = {
    copied: (u) => { document.getElementById('copy-reset-link-btn' + u.id).click(); },
    sent: (u) => { document.getElementById('send-reset-link-btn' + u.id).click(); },
    factor: (u) => resetUserSecondFactor(u.id),
    key: (u) => addSshKey(u.id, typed),
    key_gone: (u) => deleteSshKey(u.id, 'k1', 'laptop', typed),
    address: (u, now = 'new@example.test') => {
        for (const [id, value] of [['id', u.id], ['email', now], ['role', u.role]])
            document.getElementById('edit-user-' + id).value = value;
        document.getElementById('edit-user-active').checked = true;
        return save({ preventDefault() {} });
    },
    same_address: (u) => changes.address(u, u.email),
};
const seen = {};
for (const u of usersView.users) for (const [what, change] of Object.entries(changes)) {
    asked.length = confirms.length = 0;
    await change(u);
    await tick();
    seen[u.username + ' ' + what] = { said: confirms.map((c) => c[0]), title: (confirms[0] || [])[1], sent: asked.length };
}
out(seen);
"""


def test_whatever_changes_how_the_other_administrator_signs_in_says_it_first():
    """Every change that stops the two of them approving for each other, asked about before it is sent (each question
    was declined here). An address or a key that changes nothing between them is saved without a question, as before;
    taking a key away is no change to how somebody signs in that the vault counts, and says nothing of it."""
    seen = _node(_CHANGES, ("_changedBy", "pendingApproval", "askFirst", "confirmCredentialChange", "fillSsoStandingBadges",
                            "attachUserListeners", "_passkeysCounted", "_passkeysHeld", "_resetEnds",
                            "resetUserSecondFactor", "askForResetLink", "_resetLinkRequest", "_passkeysStay", "_allInOneChange", "failedTo",
                            "addSshKey", "deleteSshKey"))
    for what in ("copied", "sent", "factor", "key", "address"):
        bob, carol = seen[f"bob {what}"], seen[f"carol {what}"]
        (said,) = bob["said"]
        assert said.endswith(" " + TWO) and "bob" in said and bob["title"] and bob["sent"] == 0, what
        assert not any(TWO in c for c in carol["said"]), what
        assert (carol["said"] == [], carol["sent"]) == ((True, 1) if what in ("key", "address") else (False, 0)), what
    assert TWO not in seen["bob key_gone"]["said"][0]
    assert seen["bob same_address"] == {"said": [], "sent": 1}


def test_the_new_password_field_is_described_by_the_note_and_the_password_rule():
    """The dialog puts the keyboard in New Password when it opens (static/js/dialogs.js), so a screen reader says that
    field and what describes it, not the lines above it. The note on what a password means for an account that never
    had one, the note for two administrators, and the password rule under the field, describe it. The notes are emptied
    for any other account (the tests above), so there they add nothing."""
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    start = html.index('id="change-password-modal"')
    dialog = html[start:html.index("</form>", start)]
    field = re.search(r'<input\b[^>]*\bid="change-password-new"[^>]*>', dialog)
    assert field, "the Change Password dialog has no New Password field"
    described = re.search(r'\baria-describedby="([^"]*)"', field.group(0))
    assert described, field.group(0)
    assert described.group(1).split() == ["change-password-note", "change-password-approvals", "change-password-hint"]
    for name in described.group(1).split():
        assert f'id="{name}"' in dialog, name


def test_a_reset_link_for_an_account_that_never_had_a_password_says_what_the_password_it_sets_means():
    got = _node(r"""
carol.password_set_note = '""" + NEVER + r"""';
for (const cls of ['copy-reset-link-btn', 'send-reset-link-btn']) {
    const b = document.createElement('button');
    b.className = cls;
    b.setAttribute('data-user-id', 'u-carol');
    b.setAttribute('data-username', 'carol');
    document.body.appendChild(b);
}
currentUser = { id: 'me', username: 'alice', role: 'user' };          // one who manages users, and resets no factor
attachUserListeners();
document.querySelector('.copy-reset-link-btn').click();
await tick();
document.querySelector('.send-reset-link-btn').click();
await tick();
// A change that will wait for another administrator says it too.
carol.credential_change = { by: 'bob', at: '2026-06-13T10:00:00Z', window_ends: '2026-06-27T10:00:00Z' };
document.querySelector('.copy-reset-link-btn').click();
await tick();
// Nor does a new password end the person's passkeys.
carol.credential_change = null;
carol.passkey_count = 2;
document.querySelector('.copy-reset-link-btn').click();
await tick();
carol.passkey_count = 1;
document.querySelector('.send-reset-link-btn').click();
await tick();
out({ confirms: confirms.slice(0, 3), stay: confirms.slice(3).map((c) => c[0]), asked: asked.map((a) => a.path) });
""", ("_changedBy", "pendingApproval", "confirmCredentialChange", "fillSsoStandingBadges", "_passkeysStay",
      "attachUserListeners", "askForResetLink", "_passkeysShownFor"))
    copy, send, held = got["confirms"]
    assert copy[0].startswith("Create a one-time password-reset link for carol? Anyone with the link can set a new "
                              "password for this account.")
    assert copy[0].endswith(" " + NEVER) and copy[1:] == ["Create reset link", None]
    assert send[0] == "Email a password-reset link to carol? " + NEVER
    assert held[0].endswith("This link is created only when another administrator approves it. " + NEVER)
    two, one = got["stay"]
    assert two.endswith("everywhere. Their 2 passkeys stay valid: resetting the second factor ends them too. " + NEVER)
    assert one == "Email a password-reset link to carol? Their passkey stays valid: resetting the second factor ends " \
                  "it too. " + NEVER
    assert got["asked"] == []            # each confirmation was declined: nothing was sent
