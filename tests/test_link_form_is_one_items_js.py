"""A link form is the form of one item: the answer to what was asked for in it is shown there, and never in the form of
the item that is open by the time it comes. For a note's link, a file's or folder's, an upload link, and the errors of
the temporary credential's form. The page's own scripts run under Node (tests/js/whole_page.js) against a server the
test stands in for, whose answers wait until the test lets them go. In browsers: test_ui_link_of_the_right_item.py."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PAGE = r"""
(async () => {
const { document, print } = require('./tests/js/whole_page.js').load();
const $ = (id) => document.getElementById(id);
const sent = [], said = [], held = [], copies = [];
let hold = () => false, refuse = null, saved = true;
const rest = () => new Promise((done) => setTimeout(done, 20));
const go = async (n = 0) => { held.splice(n, 1)[0](); await rest(); };
const wait = () => new Promise((done) => held.push(done));
currentUser = { id: 'me' };
const TAG = { id: 'tag', name: 'Any', min_token_len: 22, require_secret: 'none', targets: ['file', 'folder'] };
global.apiRequest = async (path, options) => {
    const method = (options && options.method) || 'GET', body = options && options.body && JSON.parse(options.body);
    const whose = body && (body.note_id || body.target_file_id || body.target_folder_id || body.label);
    if (method !== 'GET') sent.push([path, whose, body && body.message, body && body.pin]);
    const no = refuse;
    if (hold(method, path)) await wait();
    if (no || refuse) throw Object.assign(new Error(no || refuse), { status: 400 });
    if (path.endsWith('-policy')) return { enabled: true, tags: [TAG] };
    if (path.endsWith('/replace-link')) return { token: 'again', url_path: '/u/again' };
    return { id: 'link-' + whose, token: 'of-' + whose };
};
global.showToast = (m, kind) => { said.push(kind + ': ' + m); };
global.showSuccess = (m) => global.showToast(m, 'success');
global.showError = (m) => global.showToast(m, 'error');
global.showConfirm = async () => true;
global.openModal = (id) => { global.closeModal(); $(id).classList.add('active'); };
global.closeModal = () => { DIALOGS.forEach((id) => $(id).classList.remove('active')); };
const DIALOGS = ['note-public-link-modal', 'public-file-link-modal', 'receiver-create-modal'];
Object.assign(state, { notes: [{ id: 'one', title: 'One' }, { id: 'two', title: 'Two' }], notesReceived: [] });
global._saveLinkReCopy = async (kind, link) => { copies.push(link.id); return { saved }; };
const keep = global._keepLinkReCopy;
global._keepLinkReCopy = (where, ...link) => { copies.push(where); return keep(where, ...link); };
global.loadNotes = global.loadMyReceivers = async () => {};
const KIND = {
    note: { p: 'note-public', open: async (id) => { state._noteLinkPolicy = { enabled: true, tags: [TAG] }; openNotePublicLink(id); },
        send: () => submitNotePublicLink() },
    file: { p: 'pfl', open: (id) => openPublicFileLink('vault', id === 'one' ? 'file' : 'folder', id, id + '.txt'),
        send: () => submitPublicFileLink() },
    upload: { p: 'rc', open: async (id) => { await openReceiverCreate(); $('rc-label').value = id; },
        send: () => { $('rc-max-total-mb').value = '5'; return submitReceiver(); } },
}['WHICH'];
const p = KIND.p;
document.createElement('div').appendChild($(p + '-tag'));       // beside it stands what could not be loaded
const shown = () => ({ link: $(p + '-result').hidden ? null : $(p + '-link-value').value,
    error: $(p + '-error').hidden ? null : $(p + '-error').textContent, ready: !$(p + '-create').disabled,
    typed: [$(p + '-pin').value, $(p + '-password').value, $(p + '-message').value],
    open: DIALOGS.filter((id) => $(id).classList.contains('active')).length });
// A <select> takes its first choice by itself; this one is an <input>.
const make = (secret) => { $(p + '-tag').value = 'tag'; $(p + '-secret').value = secret || 'none';
    return KIND.send(); };
const type = () => { $(p + '-pin').value = '4829'; $(p + '-password').value = 'secret 1';
    $(p + '-message').value = 'for Ben'; };
const out = {};
BODY
print(JSON.stringify({ ...out, sent, said, copies }));
process.exit(0);
})().catch((e) => { process.stdout.write('FAILED ' + e.stack); process.exit(1); });
"""


def _page(which, body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PAGE.replace("WHICH", which).replace("BODY", body), capture_output=True,
                          text=True, encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


CLEAN = {"link": None, "error": None, "ready": True, "typed": ["", "", ""], "open": 1}
NAME = {"note": 'The link for the note "One"', "file": 'The link for the file "one.txt"',
        "upload": 'The upload link "one"'}
WHERE = {"note": "on the Notes page, under Shared", "file": "in its vault, under Public links",
         "upload": "under Upload links"}
KINDS = pytest.mark.parametrize("which", ["note", "file", "upload"])
LEFT = r"""
await KIND.open('one'); type();
hold = (method, path) => method === 'POST';
make('pin'); await rest(); closeModal();
"""


@KINDS
def test_a_late_link_is_not_shown_in_the_form_of_the_next_item(which):
    """Mutations: the answer shown wherever the form is, the fields left as they were, the wrong link's copy saved:
    each caught."""
    got = _page(which, LEFT + r"""
    await KIND.open('two'); out.before = shown(); await go(); out.then = shown();
    hold = () => false; await make(); await rest(); out.own = shown();
    """)
    assert got["before"] == got["then"] == CLEAN
    assert got["own"]["link"].endswith("/of-two")
    assert [s[1:] for s in got["sent"]] == [["one", "for Ben", "4829"], ["two", None, None]]
    assert got["said"] == [f"success: {NAME[which]} was made. You find it {WHERE[which]}."]
    assert [c for c in got["copies"] if c.startswith("link-")] == ["link-one", "link-two"]


@KINDS
def test_a_link_whose_form_was_closed_stays_closed_and_is_said(which):
    got = _page(which, LEFT + "await go(); out.then = shown();")
    assert got["then"]["open"] == 0 and got["then"]["link"] is None
    assert got["said"] == [f"success: {NAME[which]} was made. You find it {WHERE[which]}."]


@pytest.mark.parametrize("which", ["note", "file"])
def test_a_late_link_with_no_copy_for_its_maker_says_that_its_address_is_gone(which):
    got = _page(which, LEFT + "saved = false; await go();")
    assert got["said"] == [f"warning: {NAME[which]} was made. You find it {WHERE[which]}, but its address can no "
                           "longer be shown. Delete it there and make a new one."]


@KINDS
def test_a_late_refusal_says_which_link_and_leaves_the_next_form_as_it_is(which):
    got = _page(which, LEFT + "await KIND.open('two'); refuse = 'No more links'; await go(); out.then = shown();")
    assert got["then"] == CLEAN and got["said"] == [f"error: {NAME[which]} was not made: No more links"]


@KINDS
def test_a_form_that_is_still_there_shows_its_answer(which):
    got = _page(which, r"""
    await KIND.open('one'); refuse = 'Too long'; await make(); out.refused = shown();
    refuse = null; await make(); await rest(); out.made = shown();
    type(); closeModal(); await KIND.open('two'); out.next = shown();
    """)
    assert got["refused"] == {**CLEAN, "error": "Too long"} and got["said"] == []
    assert got["made"]["link"].endswith("/of-one") and got["next"] == CLEAN
    assert any(c.endswith("-result") for c in got["copies"])


@pytest.mark.parametrize("which", ["file", "upload"])
def test_the_form_asked_for_last_is_the_one_that_opens(which):
    """Both wait for what may be made here (a note's form does not: the button that leads to it does). Mutation: the
    wait's end not looked at: caught."""
    got = _page(which, r"""
    hold = (method, path) => path.endsWith('-policy');
    KIND.open('one'); KIND.open('two'); await rest();
    await go(held.length - 1); out.last = shown().open;
    $(p + '-tag').value = 'tag'; $(p + '-token-len').value = '40'; $(p + '-message').value = 'typed since';
    while (held.length) await go(0);
    out.kept = [$(p + '-token-len').value, $(p + '-message').value];
    hold = () => false; if (p === 'rc') $('rc-label').value = 'two';
    await make();
    """)
    assert got["last"] == 1 and got["kept"] == ["40", "typed since"] and got["sent"][0][1] == "two"


@KINDS
def test_the_copy_of_one_link_saved_late_says_nothing_in_the_form_of_the_next(which):
    got = _page(which, r"""
    global._saveLinkReCopy = async () => { await wait(); return { saved: true }; };
    const note = () => $(p + '-result').querySelector('.link-recopy-note').textContent;
    await KIND.open('one'); make(); await rest(); closeModal();
    await KIND.open('two'); out.cancel = !$(p + '-cancel').hidden; make(); await rest();
    await go(); out.first = note(); await go(); out.second = note();
    """)
    assert got["cancel"] is True and got["first"].startswith("Saving a copy")
    assert got["second"] == ("You can see this link again " + ("on the Notes page, under Shared." if which == "note"
                             else "in its vault, under Public links." if which == "file" else "under Upload links."))


def test_the_copy_of_an_upload_link_that_was_left_says_nothing_under_the_next():
    """The next link stands there, with what is said of its own copy. Mutation: every copy told there: caught."""
    got = _page("upload", LEFT + r"""
    const note = () => $('rc-result').querySelector('.link-recopy-note').textContent;
    hold = () => false; await KIND.open('two'); await make(); await rest(); out.own = note();
    saved = false; await go(); out.then = note(); out.link = shown().link;
    """)
    assert got["own"] == got["then"] == "You can see this link again under Upload links."
    assert got["link"].endswith("/of-two")


COPIED = r"""
const board = [];
Object.defineProperty(global, 'navigator', { configurable: true, value: { clipboard: {
    writeText: async (text) => { board.push(text); } } } });
global.zkEnsureUnlocked = async () => 'key';
global.eccLib = () => ({ unwrapLinkTokenV2: async (sealed) => { if (sealed === 'of-bad') throw new Error('no');
    return sealed; } });
global.askKnown = async (path) => { const id = path.split('/')[2]; await wait();
    return { known: id === 'none' ? {} : { token_enc: 'of-' + id } }; };
"""


@pytest.mark.parametrize("first", ["one", "bad", "none"])
def test_the_link_asked_for_last_is_the_one_in_the_clipboard(first):
    """Whichever answer comes first, and of any kind. Mutations: each look at which was asked last: caught."""
    got = _page("note", COPIED + rf"""
    _showLinkAgain('note', '{first}', '/l/'); _showLinkAgain('public', 'two', '/p/'); await rest();
    await go(1); await go(0); out.board = board.splice(0);
    _showLinkAgain('note', '{first}', '/l/'); _showLinkAgain('receiver', 'two', '/u/'); await rest();
    await go(0); await go(0); out.again = board;
    """)
    assert got["board"] == ["https://vault.example/p/of-two"] and got["again"] == ["https://vault.example/u/of-two"]
    assert got["said"] == ["success: Link copied"] * 2


@pytest.mark.parametrize("how", ["copy", "cut", "button", None])
def test_what_was_copied_while_a_link_was_on_its_way_stays_in_the_clipboard(how):
    """The link is shown, to be copied from there. Copied with the keyboard, or by another button of the page.
    Mutations: the link put into the clipboard all the same; only the keyboard counted: each caught."""
    got = _page("note", COPIED + rf"""
    const how = {json.dumps(how)}, toCopy = [], why = [];
    global.showLinkToCopy = (url, because) => {{ toCopy.push(url); why.push(because); }};
    _countCopies();                                     // the browser has its clipboard before the page is loaded
    _showLinkAgain('note', 'one', '/l/'); await rest();
    if (how === 'button') await navigator.clipboard.writeText('words');
    else if (how) document.listeners[how].at(-1)();
    await go(); out.board = board; out.shown = toCopy; out.why = why;
    """)
    link = "https://vault.example/l/of-one"
    if how:
        assert got["board"] == (["words"] if how == "button" else []) and got["shown"] == [link] and not got["said"]
        assert got["why"] == ["You copied something else meanwhile, and that stays copied."]   # not the browser's doing
    else:
        assert got["board"] == [link] and got["shown"] == [] and got["said"] == ["success: Link copied"]


@pytest.mark.parametrize("what", ["key", "locked", "opened", "fails", "copied"])
def test_a_link_asked_for_while_the_one_before_is_opened_takes_its_place(what):
    """The older one waits for the passphrase, for its opening, or for the clipboard."""
    got = _page("note", COPIED + rf"""
    const what = '{what}'; let slow = true;
    const late = (name, back) => async (...with_) => {{ if (slow && what === name) {{ slow = false; await wait(); }}
        return back(...with_); }};
    global.askKnown = async (path) => ({{ known: {{ token_enc: 'of-' + path.split('/')[2] }} }});
    const no = () => {{ if (what === 'locked') throw new Error('Cancelled'); return 'key'; }};
    global.zkEnsureUnlocked = () => (slow ? late(what === 'locked' ? 'locked' : 'key', no)() : 'key');
    global.eccLib = () => ({{ unwrapLinkTokenV2: late(what === 'fails' ? 'fails' : 'opened', (sealed) => {{
        if (what === 'fails' && sealed === 'of-one') throw new Error('no'); return sealed; }}) }});
    navigator.clipboard.writeText = late('copied', () => {{}});
    const write = navigator.clipboard.writeText;
    navigator.clipboard.writeText = (text) => {{ board.push(text); return write(text); }};
    _showLinkAgain('note', 'one', '/l/'); await rest(); await _showLinkAgain('note', 'two', '/l/'); await rest();
    await go(); out.board = board;
    """)
    assert got["board"][-1] == "https://vault.example/l/of-two" and got["said"] == ["success: Link copied"]
    assert len(got["board"]) == (2 if what == "copied" else 1)


def test_an_answer_about_a_sent_note_closes_its_own_form_only():
    """The form was left and opened for somebody else: that one stays, and is told whom the answer is about. Mutation:
    whatever dialog stands there closed: caught."""
    got = _page("note", r"""
    DIALOGS.push('note-send-modal');
    global.Dialogs = { unsaved() {} };                    // held by tests/test_ui_a_click_beside_keeps_what_was_typed.py
    const send = (id, to, name) => { openSendNote(id); Object.assign(state.noteSendForm, { to, name });
        $('note-send-confirm').disabled = false; return confirmSendNote(); };
    const open = () => $('note-send-modal').classList.contains('active');
    hold = (method, path) => path.endsWith('/send');
    send('one', 'b', 'Ben'); await rest(); closeModal(); openSendNote('one'); await go(); out.stays = open();
    send('one', 'c', 'Cleo'); await rest(); closeModal(); openSendNote('two'); refuse = 'Too many'; await go();
    out.kept = open();
    refuse = null; hold = () => false; await send('two', 'b', 'Ben'); out.closed = !open();
    refuse = 'Too many'; await send('two', 'b', 'Ben'); out.refused = [open(), $('note-send-confirm').disabled];
    """)
    assert got["stays"] and got["kept"] and got["closed"] and got["refused"] == [True, False]
    assert got["said"] == ["success: The note was sent to Ben.", "error: The note was not sent to Cleo: Too many",
                           "success: Note sent", "error: Too many"]


def test_a_replaced_upload_address_is_not_shown_in_the_form_of_another_link():
    got = _page("upload", r"""
    hold = (method, path) => path.endsWith('/replace-link');
    rcReplaceLink({ id: 'r', label: 'Old' }); await rest();
    await KIND.open('two'); await go(); out.then = shown(); out.kept = rcSessionUrls.r;
    hold = (method, path) => path === '/receivers'; make(); await rest(); closeModal();
    await rcReplaceLink({ id: 'r', label: 'Old' }); await go(); out.free = shown();
    """)
    assert got["then"] == CLEAN and got["kept"].endswith("/u/again")
    assert got["said"] == ['success: The new address of "Old" is ready. Copy it from its card.',
                           'success: The upload link "two" was made. You find it under Upload links.']
    assert got["free"]["link"].endswith("/u/again") and got["free"]["open"] == 1


def test_a_late_answer_to_a_temporary_credential_says_which_one_it_is_for():
    """The credential has its own dialog, and is shown once: it stays shown. A refusal is no refusal of the next one."""
    got = _page("note", r"""
    const shows = [], inForm = [], button = {}, ready = [], opens = () => { _tcModalLoadSeq += 1; };
    const find = document.querySelector;
    document.querySelector = (what) => (what.startsWith('#generate-temp-creds-form') ? button
        : find.call(document, what));
    global.closeTempCredsModal = () => {};
    global.Dialogs = { build: ({ body }) => { shows.push(body.innerHTML.includes('you asked for before'));
        return { modal: { querySelectorAll: () => [], querySelector: () => null }, saved() {},
            buttons: [{ classList: { add() {} } }] }; } };
    global._tcShowError = (m) => inForm.push(m);
    global.loadTempCreds = async () => {};
    hold = (method, path) => path === '/auth/temp-credentials';
    for (const again of [false, true]) for (const no of [null, 'Wrong password']) {
        refuse = no; opens(); generateTempCreds(); await rest(); if (again) opens(); await go();
        ready.push(!button.disabled);
    }
    Object.assign(out, { shows, inForm, ready });
    """)
    assert got["shows"] == [False, True] and got["inForm"] == ["Failed to generate credentials: Wrong password"]
    assert got["ready"] == [True, True, False, False], "the next form's button waits for what that form loads"
    assert got["said"] == ["error: The temporary credential you asked for before was not made: Wrong password"]
