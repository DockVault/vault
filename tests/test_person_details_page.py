"""The forms of a person's full name and phone number (static/js/person-details.js), in Node on tests/js/mini_dom.js.

  * "Your account" asks the server for them each time it opens, and is not editable before the answer;
  * Save rests until something is changed;
  * only what was changed is sent, an emptied field as null, so a form left open puts nothing old back;
  * a value a sign-in provider gave says so;
  * the values the server gave are not something typed, so the dialog still closes with a press beside it;
  * a sign-out empties both forms, and an answer that comes after it is drawn for nobody;
  * the browser's storage keeps neither value.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
JS = ROOT / "static" / "js"

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const fs = require('fs'), vm = require('vm');
const add = (tag, id) => { const n = document.createElement(tag); n.id = id; document.body.appendChild(n); return n; };
const form = add('form', 'us-details-form');
for (const p of ['us-', 'edit-user-']) for (const f of ['full-name', 'phone']) {
    add('input', p + f); const line = add('small', p + f + '-from'); line.hidden = true;
}
add('button', 'us-details-save');
const said = [], sent = [];
global.window.AccountWindow = global.AccountWindow = {
    says: (id, m) => { if (m) said.push('error: ' + m); }, wrong: () => false, allWrong: () => false, mark() {},
};
global.showSuccess = (m) => said.push(m);
global.showToast = (m) => { said.push('toast: ' + m); return null; };
let me = { full_name: 'Ada', full_name_from: 'provider', phone: '142', phone_from: 'person' };
let hold = null, fail = null, sentence = null;
global.apiRequest = async (path, options) => {
    sent.push([path, options.method || 'GET', options.body ? JSON.parse(options.body) : null]);
    if (hold) await hold;
    if (fail) throw Object.assign(new Error(fail), sentence ? { sentence } : {});
    if (options.method === 'PATCH') me = Object.assign({}, me, JSON.parse(options.body));
    return me;
};
vm.runInThisContext(fs.readFileSync('static/js/account-saves.js', 'utf8'));
global.AccountSaves = window.AccountSaves;
vm.runInThisContext(fs.readFileSync('static/js/person-details.js', 'utf8'));
const D = window.PersonDetails;
const el = (id) => document.getElementById(id);
const values = (p) => [el(p + 'full-name').value, el(p + 'phone').value];
const type = (id, value) => { el(id).value = value; for (const fn of form.listeners.input) fn({ target: el(id) }); };
const locked = () => [el('us-full-name').disabled, el('us-phone').disabled, el('us-details-save').disabled];
const submit = async () => { for (const fn of form.listeners.submit) await fn({ preventDefault() {} }); };
const out = (v) => console.log(JSON.stringify(v));
"""


# The two fields are open and Save rests, as nothing is changed.
RESTING = [False, False, True]


def _node(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_form_opens_on_what_the_server_holds_now():
    got = _node("""
let go; hold = new Promise((r) => { go = r; });
const opening = D.open();
const before = [values('us-'), locked()];
go(); await opening;
out([before, sent, values('us-'), locked(), el('us-full-name-from').hidden, el('us-full-name-from').textContent,
     el('us-phone-from').hidden]);
""")
    assert got[0] == [["", ""], [True] * 3]
    assert got[1] == [["/users/me", "GET", None]]
    assert got[2:4] == [["Ada", "142"], RESTING]
    assert got[4] is False and "sign-in provider" in got[5] and got[6] is True


def test_only_what_changed_is_sent_and_an_emptied_field_is_removed():
    got = _node("""
await D.open(); sent.length = 0;
await submit();
el('us-phone').value = '  '; await submit();
el('us-full-name').value = ' Ada Lovelace '; await submit();
out([sent, said, values('us-'), locked()]);
""")
    assert got[0] == [["/users/me", "PATCH", {"phone": None}], ["/users/me", "PATCH", {"full_name": "Ada Lovelace"}]]
    assert got[1] == ["No changes", "Details saved", "Details saved"]
    assert got[2:] == [["Ada Lovelace", ""], RESTING]


def test_save_rests_until_something_is_changed_and_again_when_it_is_put_back():
    got = _node("""
const seen = [], note = () => seen.push([locked()[2], D.unsaved()]);
await D.open(); note();
type('us-phone', '143'); note();
type('us-phone', ' 142 '); note();
type('us-phone', '143'); D.forget(); note();
out([seen, values('us-')]);
""")
    assert got == [[[True, False], [False, True], [True, False], [True, False]], ["", ""]]
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert " disabled" in re.search(r'<button[^>]*id="us-details-save"[^>]*>', page).group(0)


def test_ones_own_card_is_asked_for_again_once_they_are_saved():
    got = _node("""
me.id = 'me'; const forgot = []; window.PersonCard = { forget: (id) => forgot.push([id, sent.length]) };
await D.open(); sent.length = 0;
fail = 'down'; el('us-phone').value = '143'; await submit(); const refused = forgot.length;
fail = null; await submit();
out([refused, forgot]);
""")
    assert got == [0, [["me", 2]]]


def test_an_administrator_they_are_kept_from_gets_empty_fields_that_are_off_with_why():
    """The Edit user dialog where the vault keeps them back (details_kept, GET /users/{id}): nothing to change, so
    nothing of them is sent; and the next account's, or this dialog after a sign-out, is as ever."""
    got = _node("""
const edit = () => [values('edit-user-'), el('edit-user-full-name').disabled, el('edit-user-phone').disabled,
    el('edit-user-full-name-from').hidden, el('edit-user-full-name-from').textContent,
    el('edit-user-phone-from').textContent, D.editChanges()];
D.fillEdit({ full_name: null, phone: null, details_kept: 'Kept back.' }); const kept = edit();
D.fillEdit(me); const shown = edit();
D.fillEdit({ details_kept: 'Kept back.' }); D.reset(); const out_ = edit();
await D.open(); const own = [values('us-'), locked()];
out([kept, shown, out_, own]);
""")
    assert got[0] == [["", ""], True, True, False, "Kept back.", "Kept back.", {}]
    assert got[1][:4] == [["Ada", "142"], False, False, False] and "sign-in provider" in got[1][4]
    assert got[2][:4] == [["", ""], False, False, True]
    assert got[3] == [["Ada", "142"], RESTING]


def test_a_refusal_keeps_what_was_typed_and_a_failed_opening_locks_the_form():
    got = _node("""
await D.open(); el('us-phone').value = 'x'; fail = 'A phone number is wrong.'; await submit();
const refused = [said.slice(), values('us-'), locked()];
await D.open();
out([refused, said[1], locked()]);
""")
    assert got[0] == [["error: A phone number is wrong."], ["Ada", "x"], [False] * 3]
    assert "could not be loaded" in got[1] and got[2] == [True] * 3


def test_a_refusal_is_the_servers_own_sentence_without_the_name_of_the_field():
    got = _node("""
await D.open(); el('us-phone').value = 'x';
fail = 'phone: Value error, A phone number is wrong.'; sentence = 'A phone number is wrong.'; await submit();
out(said);
""")
    assert got == ["error: A phone number is wrong."]


def test_what_the_server_gave_is_nothing_typed_and_what_is_typed_elsewhere_in_the_dialog_still_is():
    got = _node("""
const modal = add('div', 'user-settings-modal'); modal.className = 'modal active';
modal.appendChild(form);
for (const id of ['us-full-name', 'us-phone', 'us-details-save']) form.appendChild(el(id));
const secret = add('input', 'us-new-pw'); modal.appendChild(secret);
const opened = new Map();
global.Dialogs = window.Dialogs = { retake: (dialog, some) => {
    if (dialog !== modal) throw new Error('another dialog');
    some.forEach((input) => opened.set(input.id, input.value)); } };
secret.value = 'half a password';
await D.open();
const first = Object.fromEntries(opened);
el('us-phone').value = '143'; await submit();
out([first, Object.fromEntries(opened)]);
""")
    assert got == [{"us-full-name": "Ada", "us-phone": "142"}, {"us-full-name": "Ada", "us-phone": "143"}]


def test_a_sign_out_empties_the_forms_and_a_late_answer_is_dropped():
    got = _node("""
await D.open(); D.fillEdit(me);
let go; hold = new Promise((r) => { go = r; });
const late = D.open(); D.reset(); go(); await late;
out([values('us-'), values('edit-user-'), locked()]);
""")
    assert got == [["", ""], ["", ""], [True] * 3]


def test_details_saved_and_answered_after_a_sign_out_are_not_put_into_the_next_persons_form():
    got = _node("""
await D.open(); el('us-phone').value = '143';
let go; hold = new Promise((r) => { go = r; });
const saving = submit(); D.reset();
hold = null; me = { full_name: 'Bob', full_name_from: 'person', phone: '200', phone_from: 'person' };
await D.open();                                                          // the next person's own
me = { full_name: 'Ada', full_name_from: 'provider', phone: '143', phone_from: 'person' };
go(); await saving;
out([values('us-'), locked(), said]);
""")
    assert got == [["Bob", "200"], RESTING, []]


def test_the_edit_dialog_sends_only_what_was_changed():
    got = _node("""
D.fillEdit(me); const untouched = D.editChanges();
el('edit-user-full-name').value = 'Countess'; const one = D.editChanges();
el('edit-user-phone').value = ''; out([untouched, one, D.editChanges(), el('edit-user-full-name-from').hidden]);
""")
    assert got == [{}, {"full_name": "Countess"}, {"full_name": "Countess", "phone": None}, False]


def test_the_browser_stores_neither_value_nor_the_address_and_the_last_sign_in():
    app = (JS / "app.js").read_text(encoding="utf-8")
    kept = re.findall(r"storage\.setItem\('currentUser', (.*)\);", app)
    assert len(kept) == 4 and all(what.startswith("_accountToKeep(") for what in kept), kept
    body = app[app.index("function _accountToKeep(user) {"):]
    body = body[:body.index("\n}\n") + 2]
    done = subprocess.run([shutil.which("node"), "-e", body + "console.log(_accountToKeep({username: 'ada', full_name: "
                           "'A', full_name_from: 'person', phone: '142', phone_from: 'person', email: 'ada@example.org', last_login: "
                           "'2026-12-04T11:59:00'}));"],
                          capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert json.loads(done.stdout) == {"username": "ada"}


def test_the_forms_that_set_them_are_these():
    """The two inputs stand in the four forms, none of them filled in by the browser with the administrator's own."""
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    for prefix, fill in (("us", "name"), ("edit-user", "off"), ("new", "off"), ("invite", "off")):
        name = re.search(rf'<input type="text" id="{prefix}-full-name"[^>]*>', page).group(0)
        phone = re.search(rf'<input type="tel" id="{prefix}-phone"[^>]*>', page).group(0)
        assert 'maxlength="100"' in name and 'maxlength="32"' in phone
        assert f'autocomplete="{fill}"' in name and f'autocomplete="{"tel" if fill == "name" else "off"}"' in phone
        # What a number may be stands at each of them, before one is refused.
        assert f"{prefix}-phone-help" in re.search(r'aria-describedby="([^"]+)"', phone).group(1).split()
        assert re.search(rf'<small class="form-help" id="{prefix}-phone-help">Digits, spaces and a \+ in front\.</small>',
                         page), prefix


def test_the_forms_say_the_servers_sentence_alone_where_it_gave_one():
    app = (JS / "app.js").read_text(encoding="utf-8")
    before = "Could not create the invitation: "
    assert len(re.findall(rf"showError\((err|error)\.sentence \|\| '{before}' \+ \1\.message\);", app)) == 1, before
    # "Failed to ...: " and the server's sentence, or that sentence alone where the server cannot tell (failedTo).
    for what in ("create user", "update user"):
        assert len(re.findall(rf"showError\((err|error)\.sentence \|\| failedTo\('{what}', \1\)\);", app)) == 1, what
