"""An administrator sets somebody's password, or makes them a reset link, and can take their passkeys and other second
factors away in the same change (static/js/app.js, factorsTooChoice, askForResetLink).

The step names every passkey the account holds, by name and day, says which are new, what ends with them, that the two
are one change, and that a lock throws a stranger out at once. It is never ticked by itself, and stands only before an
administrator, for somebody else's account. The page is driven in Node against the shipped functions, on the small
document of tests/js/mini_dom.js.
"""
import re

import pytest

from test_users_page_passkeys import ROOT, _node

pytestmark = pytest.mark.unit

# What asks and what sends; the rest is lifted by the file above.
_CHOICE = ("factorsTooChoice", "factorsGone", "askForResetLink", "_resetLinkRequest", "_passkeysStay", "_lockNow",
           "attachUserListeners", "fillCredentialChangeNotes", "fillSsoStandingBadges",
           "credentialChangeNoteText")

_SETUP = r"""
globalThis.NEW_PASSKEY_DAYS = 30;
const sent = [];
const read = global.apiRequest;
global.apiRequest = (path, options) => {
    if (options && options.method === 'POST') sent.push([path, options.body || null]);
    return read(path, options);
};
// The dialog, with the choice in it: ticked when the scenario says so.
let tick_it = false, choice = null;
showConfirm = async (message, title, input, label, extra) => {
    confirms.push([message, title, label || null]);
    choice = extra || null;
    await tick(); await tick();
    if (choice) seen.push({ ticked: !!choice.querySelector('.factors-too-box').checked, said: said(choice) });
    if (choice && tick_it) choice.querySelector('.factors-too-box').checked = true;
    return confirmAnswer;
};
const seen = [];
const said = (el) => el.children.filter((c) => !c.hidden).map((c) => c.textContent);
const key = (label, created_at) => ({ id: label, label, created_at, usable: true });
const day = (v) => new Date(v).toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
for (const cls of ['copy-reset-link-btn', 'send-reset-link-btn']) {
    const b = document.createElement('button');
    b.className = cls;
    b.setAttribute('data-user-id', 'u-carol');
    b.setAttribute('data-username', 'carol');
    document.body.appendChild(b);
}
globalThis._showResetLinkModal = (link) => toasts.push(['link', link]);
attachUserListeners();
const press = async (cls) => { document.querySelector(cls).click(); for (let i = 0; i < 6; i++) await tick(); };
"""


def _page(scenario):
    import test_users_page_passkeys as page
    prelude = page.PRELUDE.replace("const showConfirm =", "let showConfirm =")
    before, page.PRELUDE = page.PRELUDE, prelude
    try:
        return _node(_SETUP + scenario, _CHOICE)
    finally:
        page.PRELUDE = before


def test_the_step_names_every_passkey_says_what_ends_and_is_never_ticked_by_itself():
    """Mutations: ticked for a new passkey; a passkey that cannot be used now not named; no word of the lock."""
    got = _page(r"""
carol.second_factor_enabled = true;
answers['/users/u-carol/passkeys'] = { passkeys: [key('Linux computer', '2026-06-14T10:00:00Z'),
    Object.assign(key('yubikey', '2026-01-10T10:00:00Z'), { usable: false })] };
const both = factorsTooChoice(carol);
await tick(); await tick();
const box = both.el.querySelector('.factors-too-box');
const first = { said: said(both.el), ticked: both.wanted(), described: box.getAttribute('aria-describedby').split(' ')
    .every((id) => both.el.children.some((c) => c.id === id)) };
box.checked = true;
const wanted = both.wanted();
carol.second_factor_enabled = false;
answers['/users/u-carol/passkeys'] = { passkeys: [key('yubikey', '2026-01-10T10:00:00Z')] };
const old = factorsTooChoice(carol);
answers['/users/u-carol/passkeys'] = { passkeys: [] };
const none = factorsTooChoice(Object.assign({}, carol, { is_locked: true }));
await tick(); await tick();
answers['/users/u-carol/passkeys'] = new Error('no answer');
const unread = factorsTooChoice(carol, true);
await tick(); await tick();
out({ first, wanted, old: said(old.el).length, none: said(none.el), unread: said(unread.el),
      days: [day('2026-06-14T10:00:00Z'), day('2026-01-10T10:00:00Z')] });
""")
    new, old = got["days"]
    ends = ("It is one change, together with the new password. All of them stop working at once, and every sign-in of "
            "carol ends, on the web and over SFTP. They set up a new second factor when they sign in again. SSH keys, "
            "registered devices and temporary credentials stay.")
    lock = "If a stranger may be signed in, lock the account first. That throws them out at once."
    assert got["first"] == {"ticked": False, "described": True, "said": [
        "Also remove their passkeys and other second factors",
        f"carol has 2 passkeys: “Linux computer” (added on {new}) and “yubikey” (added on {old}), and an authenticator "
        "app.",
        "“Linux computer” was added in the last 30 days. If carol does not know it, tick this. A new password alone "
        "does not remove a passkey.", ends, lock]}
    assert got["wanted"] is True
    assert got["old"] == 4, "an old passkey is no reason to warn"
    assert got["none"][1] == "carol has no passkey and no other second factor now."
    assert got["none"][-1] == "This account is locked. Unlock it when carol can sign in again."
    assert got["unread"][1] == "Which passkeys carol has could not be read. You can tick this all the same."
    assert got["unread"][2] == (ends.replace("new password", "link")
                                + " The old password still works until the link is used.")


def test_a_reset_link_takes_them_only_when_it_is_ticked_and_says_so_after():
    """Then the list is read again: the row still says which second factors the account has.
    Mutations: the choice not sent; sent when it was not ticked; nothing said of the old password; the list left."""
    got = _page(r"""
answers['/users/u-carol/passkeys'] = { passkeys: [key('Linux computer', '2026-06-14T10:00:00Z')] };
answers['/users/u-carol/reset-link'] = { reset_link: 'https://v/?reset=x', username: 'carol', expires_in_minutes: 15 };
answers['/users/u-carol/send-reset-link'] = { email_sent: true };
await press('.copy-reset-link-btn');
await press('.send-reset-link-btn');
const plain = { sent: sent.splice(0), toasts: toasts.splice(0) };
const rows = [reloads.length];
tick_it = true;
for (const path of ['reset-link', 'send-reset-link']) answers['/users/u-carol/' + path].second_factors_removed = true;
await press('.copy-reset-link-btn');
rows.push(reloads.length);
await press('.send-reset-link-btn');
rows.push(reloads.length);
const ticked = { sent: sent.splice(0), toasts: toasts.splice(0) };
answers['/users/u-carol/send-reset-link'] = { email_sent: false, second_factors_removed: true };
await press('.send-reset-link-btn');
const unsent = toasts.splice(0);
confirmAnswer = false;
sent.length = 0;
await press('.copy-reset-link-btn');
out({ plain, ticked, unsent, declined: sent, ticks: seen.map((s) => s.ticked), read: rows });
""")
    copy, send = "/users/u-carol/reset-link", "/users/u-carol/send-reset-link"
    assert got["plain"] == {"sent": [[copy, None], [send, None]],
                            "toasts": [["link", "https://v/?reset=x"], ["success", "Reset link sent to carol."]]}
    gone = ("The passkeys and other second factors of carol are removed, and every sign-in has ended. The old password "
            "still works until the link is used.")
    asked = '{"remove_second_factors":true}'
    assert got["ticked"] == {"sent": [[copy, asked], [send, asked]], "toasts": [
        ["link", "https://v/?reset=x"], ["success", gone, 15000],
        ["success", "Reset link sent to carol. " + gone, 15000]]}
    assert got["unsent"] == [["error", "Could not send the reset link (check email configuration). " + gone
                              + " If a stranger may be signed in, lock the account now. That throws them out at once."]]
    assert got["declined"] == [] and got["ticks"] == [False] * 6
    assert got["read"] == [0, 1, 2]


def test_only_an_administrator_is_asked_and_never_about_their_own_account():
    got = _page(r"""
answers['/users/u-carol/passkeys'] = { passkeys: [] };
answers['/users/u-carol/reset-link'] = { reset_link: 'https://v/?reset=x' };
const asks = async () => { choice = null; await press('.copy-reset-link-btn'); return !!choice; };
const found = { administrator: await asks() };
currentUser = { id: 'me', username: 'alice', role: 'user' };
found.manager = await asks();
currentUser = { id: 'u-carol', username: 'carol', role: 'admin' };
found.own = await asks();
currentUser = { id: 'me', username: 'alice', role: 'admin' };
isScopedTemp = true;
found.temporary = await asks();
out({ found, sent });
""")
    assert got["found"] == {"administrator": True, "manager": False, "own": False, "temporary": False}
    assert [body for _path, body in got["sent"]] == [None] * 4


def test_the_note_on_an_account_says_what_the_last_change_took():
    got = _page(r"""
globalThis._CHANGE_MADE = { password: 'New password set' };
const c = { kind: 'password', by: 'bob', at: '2026-06-10T10:00:00Z', window_ends: '2026-06-24T10:00:00Z' };
out([credentialChangeNoteText(c), credentialChangeNoteText({ ...c, second_factors_removed: true })]);
""")
    assert got[0].startswith("New password set by bob on ")
    assert got[1].startswith("New password set, with the passkeys and other second factors removed, by bob on ")


_DIALOG = re.search(r"\n    const changePasswordForm = document\.getElementById\('change-password-form'\);\n"
                    r".*?\n    \}\n",
                    (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8"), re.S).group(0)


_SHOW = re.search(r"\nfunction showChangePasswordModal\(.*?\n\}\n",
                  (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8"), re.S).group(0)


def test_the_password_dialog_sends_the_tick_and_says_what_went():
    """Then the list is read again. Mutations: the tick not sent; sent when it was not ticked; the old choice kept for
    the next person; the list left as it was."""
    got = _page(r"""
globalThis.usersView = { users: [carol] };
globalThis.window = globalThis;
globalThis.showModal = globalThis.closeModal = () => {};
globalThis.changePasswordFactors = null;
for (const id of ['change-password-user-id', 'change-password-new', 'change-password-confirm', 'change-password-form',
                  'change-password-factors', 'change-password-modal']) {
    const el = document.createElement('div');
    el.id = id; el.reset = () => {}; document.body.appendChild(el);
}
""" + _SHOW + _DIALOG + r"""
const asked = [];
globalThis.apiRequest = async (path, options) => {
    if (!options || !options.method) return { passkeys: [key('Linux computer', '2026-06-14T10:00:00Z')] };
    asked.push([path, JSON.parse(options.body)]);
    return answers.change;
};
const box = () => document.getElementById('change-password-factors').querySelector('.factors-too-box');
const send = async (tick) => {
    showChangePasswordModal('u-carol');
    const before = !!(box() && box().checked);
    if (tick) box().checked = true;
    for (const id of ['new', 'confirm']) document.getElementById('change-password-' + id).value = 'Chosen-8x!';
    document.getElementById('change-password-form').dispatch('submit');
    for (let i = 0; i < 6; i++) await tick_();
    return before;
};
const tick_ = tick;
answers.change = { username: 'carol', second_factors_removed: true };
const first = await send(true);
const rows = reloads.length;
answers.change = { username: 'carol' };
const second = await send(false);
currentUser = { id: 'me', username: 'alice', role: 'user' };
showChangePasswordModal('u-carol');
out({ asked, toasts, ticked: [first, second], other: !!box(), read: [rows, reloads.length] });
""")
    assert got["asked"] == [["/users/u-carol", {"password": "Chosen-8x!", "remove_second_factors": True}],
                            ["/users/u-carol", {"password": "Chosen-8x!"}]]
    assert got["toasts"] == [["success", "Password changed. The passkeys and other second factors of carol are "
                                         "removed, and every sign-in has ended.", 15000],
                             ["success", "Password changed successfully"]]
    assert got["ticked"] == [False, False] and got["other"] is False and got["read"] == [1, 1]
