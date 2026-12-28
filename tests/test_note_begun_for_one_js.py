"""What is begun for one note is done for that note, and never for the one that is open by the time an answer comes: an
encrypted link, an editor, reading, sending, deleting (the forms for links: test_link_form_is_one_items_js.py). The
page's own scripts run under Node (tests/js/whole_page.js) against a server the test stands in for, whose answers wait
until the test lets them go."""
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
const sent = [], said = [], held = [], deleted = [];
let hold = () => false, refuse = null;
const rest = () => new Promise((done) => setTimeout(done, 20));
const go = async (n = 0) => { held.splice(n, 1)[0](); await rest(); };
const looked = () => new Promise((done) => setTimeout(done, GRANT_LOOK_MS + 100));      // at a code just put up
const wait = () => new Promise((done) => held.push(done));
currentUser = { id: 'me' };
// What app.js asks of static/js/notes-encrypted-page.js, for readable notes; a test makes one of them wait.
const NotesPage = global.NotesPage = { sealsNew: () => false, mayWrite: async () => true, sealsLink: () => false,
    whoReadsLink: () => '', whoReadsCopy: () => '', whatHolds: async () => {}, heardWhy() {}, sayWhoReads() {},
    readable: async (n) => n, wordsBeforeEdit: () => '', accept() {}, drawn() {} };
global.EncryptedNotes = { view: (n) => ({ ...n, sealedState: '', older: '' }),
    deleted: (...who) => deleted.push(who) };
global.apiRequest = async (path, options) => {
    const method = (options && options.method) || 'GET', body = options && options.body && JSON.parse(options.body);
    if (method !== 'GET') sent.push([method, path, body && (body.note_id || body.recipient_user_id), body
        && body.message]);
    if (hold(method, path)) await wait();
    if (refuse) throw Object.assign(new Error(refuse), { status: 400 });
    if (path === '/note-links') return method === 'POST' ? { id: 'link-' + body.note_id, token: 'of-' + body.note_id }
        : { links: [] };
    if (path === '/notes') return { notes: state.notes };
    if (path === '/notes/received') return { notes: state.notesReceived };
    return {};
};
global.showSuccess = (m) => { said.push('ok: ' + m); };
global.showToast = (m, kind) => { said.push(kind + ': ' + m); };
global.showError = (m) => { said.push('error: ' + m); };
global.showConfirm = async () => true;
global.Dialogs = { unsaved() {} };                    // held by tests/test_ui_a_click_beside_keeps_what_was_typed.py
global.openModal = (id) => { global.closeModal(); $(id).classList.add('active'); };
global.closeModal = () => { DIALOGS.forEach((id) => $(id).classList.remove('active')); };
const DIALOGS = ['note-public-link-modal', 'note-editor-modal', 'note-view-modal', 'note-send-modal'];
const open = () => DIALOGS.filter((id) => $(id).classList.contains('active')).join();
const one = { id: 'one', title: 'one', body: 'first', revision: 1 }, two = { ...one, id: 'two', title: 'two' };
state._noteLinkPolicy = { enabled: true, tags: [{ id: 'tag', name: 'Any', min_token_len: 22, require_secret: 'none' }] };
Object.assign(state, { notes: [one, two], notesReceived: [{ ...one, id: 'got', title: 'got' }] });
const editor = () => $('note-editor-title-input').value;
const read = () => $('note-view-title').textContent;
const shown = () => ({ link: $('note-public-result').hidden ? null : $('note-public-link-value').value,
    error: $('note-public-error').hidden ? null : $('note-public-error').textContent,
    ready: !$('note-public-create').disabled });
global._saveLinkReCopy = async (kind, link) => { sent.push(['copy', link.id]); return { saved: true }; };
global.loadNotes = async () => {};
// A <select> takes its first choice by itself; this one is an <input>.
const make = () => { $('note-public-tag').value = 'tag'; $('note-public-secret').value = 'none';
    return submitNotePublicLink(); };
const to = (id) => Object.assign(state.noteSendForm, { to: id, name: id });
const out = {};
BODY
print(JSON.stringify({ ...out, sent, said }));
process.exit(0);
})().catch((e) => { process.stdout.write('FAILED ' + e.stack); process.exit(1); });
"""


def _page(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PAGE.replace("BODY", body), capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_what_comes_late_for_one_link_does_nothing_to_the_form_of_the_next():
    """Nothing was made after all, and the other link is being made: its button rests. Mutation: the button of the form
    that is there let go: caught."""
    got = _page(r"""
    NotesPage.sealsLink = () => true;
    NotesPage.sealLink = async () => { await wait(); return null; };
    await openNotePublicLink('one'); make(); await rest();
    await openNotePublicLink('two'); make(); await rest();
    await go(); out.making = shown().ready; await go(); out.over = shown().ready;
    """)
    assert (got["making"], got["over"]) == (False, True) and got["sent"] == []


def test_what_a_lock_needs_to_know_is_kept():
    """NotesPage.keyLocked goes by these: what the editor began with, whether a question names a note, and whether the
    link in the form is an encrypted one, also where that shows only while it is made. Mutations: each left out, a
    question over still taken for open: each caught."""
    got = _page(r"""
    openNoteEditor(one); out.began = state.noteEdited.began;
    const ask = [];
    global.showConfirm = async (text) => { ask.push([text.includes('one'), !!state.noteQuestion]);
        return false; };
    await deleteNoteItem('one', 'one'); out.ask = [ask, !!state.noteQuestion];
    await editNote({ ...one, older: true }); out.older = ask.pop()[1];
    await openNotePublicLink('one'); out.form = [state.noteLinkForm.sealed];
    NotesPage.sealsLink = () => true;
    NotesPage.sealLink = async () => ({ id: 'link-one', sealed: {}, key: 'k' });
    await make(); out.form.push(state.noteLinkForm.sealed);
    await openNotePublicLink('two'); out.form.push(state.noteLinkForm.sealed);
    """)
    assert got["began"] == ["one", "first"] and got["ask"] == [[[True, True]], False] and got["older"] is True
    assert got["form"] == [False, True, True]


def test_an_editor_that_had_to_wait_does_not_open_over_another_ones_text():
    got = _page(r"""
    NotesPage.sealsNew = () => true;
    NotesPage.mayWrite = async () => { await wait(); return true; };
    editNote(one); await rest(); editNote(two); await rest();
    await go(1); out.open = editor(); $('note-editor-title-input').value = 'typed'; await go();
    out.then = [editor(), state.noteEdited.id];
    """)
    assert got["open"] == "two" and got["then"] == ["typed", "two"]


def test_an_older_version_that_waits_for_a_yes_does_not_either():
    got = _page(r"""
    global.showConfirm = async () => { await wait(); return true; };
    editNote({ ...one, older: true }); await rest(); await editNote(two); $('note-editor-title-input').value = 'typed';
    await go(); out.then = [editor(), state.noteEdited.id];
    """)
    assert got["then"] == ["typed", "two"]


def test_the_note_that_was_asked_for_last_is_read_from_its_own_list():
    """Mutations: the list set before the wait, the first answer taken: each caught."""
    got = _page(r"""
    one.encrypted = true;
    NotesPage.readable = async () => { await wait(); return true; };
    openNoteView('one', 'mine'); await rest(); await openNoteView('got', 'received');
    out.first = read(); await go(); out.then = [read(), state.noteViewSource, open()];
    """)
    assert got["first"] == "got" and got["then"] == ["got", "received", "note-view-modal"]


def test_until_a_note_is_opened_the_one_before_it_stays():
    """The page is drawn again meanwhile. Mutation: the other list taken before the note is open: caught."""
    got = _page(r"""
    await openNoteView('two', 'mine');
    state.notesReceived[0].encrypted = true;
    NotesPage.readable = async () => { await wait(); return null; };
    openNoteView('got', 'received'); await rest(); renderNoteView(); out.waiting = read();
    await go(); renderNoteView(); out.refused = read();
    """)
    assert got["waiting"] == "two" and got["refused"] == "two"


def test_an_answer_closes_no_dialog_but_its_own():
    """An editor opened meanwhile holds text. Mutation: whatever is open closed: caught."""
    got = _page(r"""
    hold = (method) => method === 'POST';
    openSendNote('one'); to('ben'); confirmSendNote(); await rest();
    openNoteEditor(two); await go(); out.after = open();
    openSendNote('one'); to('ben'); confirmSendNote(); await rest();
    openSendNote('two'); await go(); out.other = open();
    to('ann'); confirmSendNote(); await rest(); await go(); out.own = open();
    await openNoteView('got', 'received');
    $('note-view-actions').children[0].click(); await rest();
    openNoteEditor(two); await go(); out.adopted = open();
    state.notesReceived = ['got', 'more'].map((id) => ({ ...one, id, title: id }));
    await openNoteView('got', 'received');
    $('note-view-actions').children[0].click(); await rest();
    $('note-view-rail').children[1].click(); await rest(); await go(); out.next = [open(), read()];
    """)
    assert got["next"] == ["note-view-modal", "more"], "the one read by then stays open"
    assert (got["after"], got["other"], got["own"], got["adopted"]) == (
        "note-editor-modal", "note-send-modal", "", "note-editor-modal")
    assert [one[1:3] for one in got["sent"]] == [["/notes/one/send", "ben"], ["/notes/one/send", "ben"],
                                                 ["/notes/two/send", "ann"]] + [["/notes/got/adopt", None]] * 2


def test_a_note_that_could_not_be_sent_gives_no_button_to_the_next():
    got = _page(r"""
    hold = (method) => method === 'POST';
    openSendNote('one'); to('ben'); confirmSendNote(); await rest();
    openSendNote('two'); refuse = 'No'; await go(); out.ready = !$('note-send-confirm').disabled;
    """)
    assert got["ready"] is False, "nobody is chosen for this one yet"


def test_a_deletion_is_remembered_for_the_person_who_asked_for_it():
    got = _page(r"""
    hold = (method) => method === 'DELETE';
    deleteNoteItem('one', 'one'); await rest(); currentUser = null; await go(); out.deleted = deleted;
    """)
    assert got["deleted"] == [["one", "me"]] and got["said"] == ["ok: Note deleted"]


def test_who_cannot_get_an_encrypted_copy_is_shown_with_the_reason_and_not_chosen():
    """Mutations: whoever has no key can be chosen, the name of the search shown beside the key of the look, a note
    that administrators can read held back too: each caught."""
    got = _page(r"""
    state.notes = [{ ...one, encrypted: true }, two];
    const looks = [];
    global.searchPeopleToShareWith = async () => [{ id: 'a', username: 'ann' }, { id: 'b', username: 'ben' }];
    global.SentNotes = {
        look: async (ids) => { looks.push(ids); return new Map([['a', { id: 'a', name: 'ann', point: null }],
            ['b', { id: 'b', name: 'Benedict', point: 'key' }]]); },
        whyNot: (person, name) => (person.point ? '' : name + ' has no key'),
        drawPerson: async (box, person) => { box.append('code of ' + person.name); return true; } };
    const rows = () => $('note-send-results').children;
    const find = async (id) => { openSendNote(id); await _noteRecipientSearch.look(); };
    const chosen = () => [state.noteSendForm.to, state.noteSendForm.name, (state.noteSendForm.person || {}).point,
        !$('note-send-confirm').disabled];
    await find('one'); out.closed = Array.from(rows(), (row) => row.getAttribute('aria-disabled'));
    out.reason = rows()[0].textContent;
    rows()[0].click(); out.first = chosen(); rows()[1].click(); await looked(); out.second = chosen();
    out.drawn = $('note-send-chosen').textContent;
    await find('two'); rows()[0].click(); out.readable = chosen(); out.looks = looks;
    """)
    assert got["closed"] == ["true", None] and "ann has no key" in got["reason"]
    assert got["first"] == [None, "", None, False] and got["second"] == ["b", "Benedict", "key", True]
    assert "Benedict" in got["drawn"] and "code of Benedict" in got["drawn"]
    assert got["readable"] == ["a", "ann", None, True] and got["looks"] == [["a", "b"]]


def test_an_encrypted_copy_is_sent_once_the_code_of_whoever_gets_it_was_there_to_be_seen():
    """As a vault is shared. Mutations: Send on as soon as somebody is chosen; on without the code; on with the code,
    with no time to look at it; the code of somebody who was chosen before counts for the next: each caught."""
    got = _page(r"""
    state.notes = [{ ...one, encrypted: true }, two];
    const codes = {}, can = () => !$('note-send-confirm').disabled, a = { id: 'a', name: 'ann', point: 'A' };
    const b = { id: 'b', name: 'ben', point: 'B' };
    global.SentNotes = { look: async () => new Map(), whyNot: () => '',
        drawPerson: (box, person) => new Promise((done) => { codes[person.id] = done; }) };
    const choose = (look) => _noteRecipient({ id: look.id, username: look.name, look });
    openSendNote('one');
    choose(a); out.chosen = can(); codes.a(true); await rest(); out.there = can(); await looked(); out.seen = can();
    choose(a); codes.a(false); await looked(); out.without = can();
    choose(a); codes.a(true); choose(b); await looked(); out.another = can(); codes.b(true); await looked();
    out.its = can(); choose(a); codes.a(true); openSendNote('one'); choose(b); await looked(); out.anew = can();
    openSendNote('two'); _noteRecipient({ id: 'a', username: 'ann' }); out.readable = can();
    """)
    assert {name: got[name] for name in ("chosen", "there", "seen", "without", "another", "its", "anew",
                                         "readable")} == {
        "chosen": False, "there": False, "seen": True, "without": False, "another": False, "its": True, "anew": False,
        "readable": True}


def test_a_note_only_its_owner_can_read_goes_and_comes_through_the_browser_alone():
    """The page's own requests send and add a readable note only. Mutations: the encrypted one sent, or added, by the
    request for a readable one: caught."""
    got = _page(r"""
    const mine = { ...one, encrypted: true }, came = { ...one, id: 'got', title: 'got', encrypted: true };
    Object.assign(state, { notes: [mine, two], notesReceived: [came] });
    global.isCodedCryptoError = () => false;
    out.asked = [];
    global.SentNotes = { send: async (form) => { out.asked.push(['send', form.id, form.to]); return true; },
        add: async (note) => { out.asked.push(['add', note.id]); return out.asked.length > 2; } };
    openSendNote('one'); to('ben'); await confirmSendNote();
    out.no = await adoptNote('got'); out.yes = await adoptNote('got');
    openSendNote('two'); to('ben'); await confirmSendNote();
    """)
    assert got["asked"] == [["send", "one", "ben"], ["add", "got"], ["add", "got"]]
    assert (got["no"], got["yes"]) == (False, True)
    assert got["said"] == ["ok: Note sent", "ok: Added to your notes", "ok: Note sent"]
    assert [one[1:3] for one in got["sent"]] == [["/notes/two/send", "ben"]]


def test_a_note_that_was_added_is_not_drawn_among_what_others_sent_until_the_lists_are_here_again():
    """What is drawn is opened, and what was opened is known as one that only its owner could read. Mutations: it stands
    there until then, every note goes, one that was not added goes: each caught."""
    got = _page(r"""
    const came = { ...one, id: 'got', title: 'got', encrypted: true };
    state.notesReceived = [came, { ...came, id: 'other' }];
    const there = () => state.notesReceived.map((n) => n.id);
    let answer = false;
    global.SentNotes = { add: async () => answer };
    global.loadNotes = async () => { out.meanwhile.push(there()); };
    out.meanwhile = [];
    await adoptNote('got'); out.no = there();
    answer = 'already'; await adoptNote('got');
    """)
    assert got["no"] == ["got", "other"] and got["meanwhile"] == [["other"]]


def test_a_note_is_added_once_however_often_it_is_pressed():
    """Mutation: a second press asks again: caught."""
    got = _page(r"""
    hold = (method) => method === 'POST';
    const twice = [adoptNote('got'), adoptNote('got')]; await rest(); await go(); out.done = await Promise.all(twice);
    adoptNote('got'); await rest(); await go();
    """)
    assert got["done"] == [True, False] and [one[1] for one in got["sent"]] == ["/notes/got/adopt"] * 2


def test_nobody_else_is_chosen_while_a_note_is_on_its_way():
    """The answer is about the person the dialog names. Mutations: the list left open, an answer that comes meanwhile
    drawn, the field still held for the next note: each caught."""
    got = _page(r"""
    hold = (method) => method === 'POST';
    let slow = false;
    global.searchPeopleToShareWith = async () => { if (slow) await wait(); return [{ id: 'cleo', username: 'cleo' }]; };
    openSendNote('one'); _noteRecipient({ id: 'ben', username: 'ben' }); await _noteRecipientSearch.look();
    const can = () => [$('note-send-search'), $('note-send-chosen').querySelector('.chip-remove')]
        .map((el) => !el.disabled).concat($('note-send-results').children.length);
    out.before = can(); slow = true; _noteRecipientSearch.look(); await rest();
    confirmSendNote(); await rest(); await go(); out.meanwhile = can();
    refuse = 'No'; await go(); out.after = can();
    refuse = null; confirmSendNote(); await rest(); openSendNote('two'); out.next = !$('note-send-search').disabled;
    await go();
    """)
    assert (got["before"], got["meanwhile"], got["after"]) == ([True, True, 1], [False, False, 0], [True, True, 0])
    assert got["next"] is True
