"""What the administration's pages offer a temporary administrator on a personal deployment
(app/core/run_admins.py, kept_from_people): the server says why it may not change an account's sign-in details
(sign_in_details_refused, on GET /users and GET /users/{id}), and the Users page then offers none of those changes and
shows that sentence in the account's details and under the address in the Edit user dialog; and the lists of links say
"Not shown" where the server left out the words a person wrote (words_shown false) and offer no Extend where the
server says it is not this administrator's to decide (may_extend false). Without those fields the pages are as before.

The page's own functions run in Node on tests/js/mini_dom.js, through the harnesses of the tests of each page."""
import pytest

import test_admin_link_lists_extend as links
import test_limits_from_host_page as dialog
import test_users_page_passkeys as users

pytestmark = pytest.mark.unit

WHY = "The person can, under Your account."


def test_the_account_offers_no_change_of_its_sign_in_details_and_says_why():
    got = users._node(r"""
Object.assign(carol, { email: 'carol@example.test', second_factor_enabled: true, email_confirm_wanted: true });
const note = document.createElement('div');
note.className = 'credential-change-note';
note.setAttribute('data-user-id', 'u-carol');
document.body.appendChild(note);
const CONTROLS = ['change-password-btn', 'send-reset-link-btn', 'copy-reset-link-btn', 'reset-second-factor-btn',
                  'confirm-email-btn'];
const KEPT = ['edit-user-btn', 'lock-user-btn', 'terminate-user-sessions-btn', 'delete-user-btn', 'user-passkeys-list'];
const seen = () => {
    const html = renderUserDetail(carol);
    renderUserPasskeys('u-carol', KEYS.passkeys);
    fillCredentialChangeNotes();
    return { controls: CONTROLS.filter((c) => html.includes(c)), kept: KEPT.filter((c) => html.includes(c)),
             keys: host.querySelectorAll('.user-passkey-item').length,
             removes: host.querySelectorAll('.user-passkey-remove-btn').length,
             notes: note.children.map((c) => c.textContent) };
};
const before = seen();
carol.sign_in_details_refused = 'WHY';
out({ before, refused: seen(), CONTROLS, KEPT });
""".replace("WHY", WHY), ("fillCredentialChangeNotes", "_ssoStanding", "_ssoStandingNote", "formatServerTime"))
    before, refused = got["before"], got["refused"]
    assert (before["controls"], before["kept"], before["removes"]) == (got["CONTROLS"], got["KEPT"], 2)
    assert len(before["notes"]) == 1 and "Confirm address" in before["notes"][0]
    assert (refused["controls"], refused["kept"]) == ([], got["KEPT"])
    assert (refused["keys"], refused["removes"]) == (2, 0), "the passkeys stay listed, with no Remove"
    assert refused["notes"] == [WHY], "the sentence, and no advice to use a control that is not there"


def test_the_edit_dialogs_address_is_read_only_with_the_sentence_under_it():
    got = dialog._node(r"""
const field = make('input', 'edit-user-email');
const why = make('small', 'edit-user-email-refused');
make('small', 'edit-user-role-rooms-off');
for (const id of ['edit-user-id', 'edit-user-username', 'edit-user-role', 'edit-user-active']) make('input', id);
currentSettings = { deployment_profile: 'personal' };
const open = async (extra) => {
    answers = { '/users/u1': Object.assign({ id: 'u1', username: 'carol', email: 'c@example.test', role: 'user' },
                                             extra),
                '/users/u1/storage': {} };
    showEditUserModal('u1');
    for (let i = 0; i < 10; i++) await new Promise((r) => setTimeout(r, 0));
    return { value: field.value, readOnly: !!field.readOnly, why: why.textContent, hidden: why.hidden,
             described: field.getAttribute('aria-describedby') };
};
out([await open({ sign_in_details_refused: 'WHY' }), await open({ sign_in_details_refused: null }), await open({})]);
""".replace("WHY", WHY))
    refused, allowed, older = got
    assert refused == {"value": "c@example.test", "readOnly": True, "why": WHY, "hidden": False,
                       "described": "edit-user-email-refused"}
    assert allowed == older == {"value": "c@example.test", "readOnly": False, "why": "", "hidden": True,
                                "described": None}
    assert 'id="edit-user-email-refused" hidden' in dialog.INDEX


def test_the_lists_of_links_say_not_shown_and_offer_no_extend():
    got = links.page_node(r"""
const seen = {};
for (const [kind, k] of Object.entries(KINDS)) {
    const draw = (more) => {
        k.render([row(more)]);
        const cells = [];
        document.getElementById(k.host).querySelectorAll('tbody td').forEach((td) => cells.push(td.textContent));
        return { cells, buttons: buttons(k.host)[0] };
    };
    seen[kind] = { shown: draw({}), kept: draw({ title: null, label: null, message: null, words_shown: false,
                                                 may_extend: false }),
                   untitled: draw({ title: '', label: '' }) };
}
out(seen);
""")
    words = {"note": "Minutes", "receiver": "Signed pages"}
    for kind, seen in got.items():
        assert seen["shown"]["buttons"] == ["Extend", "Revoke"] and seen["kept"]["buttons"] == ["Revoke"], (kind, seen)
        assert "Not shown" not in seen["shown"]["cells"] + seen["untitled"]["cells"]
        if kind in words:
            assert words[kind] in seen["shown"]["cells"] and "Not shown" in seen["kept"]["cells"], (kind, seen)
            assert words[kind] not in seen["kept"]["cells"] and "Untitled note" not in seen["kept"]["cells"]
    assert "Untitled note" in got["note"]["untitled"]["cells"]
