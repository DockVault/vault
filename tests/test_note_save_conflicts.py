"""A note saved in two windows: the page says which text its save began from, and loses nothing that was typed.

The page's own scripts run under Node (tests/js/whole_page.js) against a server the test stands in for; a browser sees
the same in tests/test_ui_note_save_conflicts.py, and the server's side is in tests/test_api_notes.py and
tests/test_note_save_conflicts_pg.py."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError

from _bare_api_env import set_bare_api_env

set_bare_api_env()

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PAGE = r"""
(async () => {
const { document, print } = require('./tests/js/whole_page.js').load(
    { scripts: ['notes-encrypted.js', 'notes-encrypted-page.js', 'follow.js'] });
const $ = (id) => document.getElementById(id);
const copy = (v) => JSON.parse(JSON.stringify(v));
const notes = new Map([['n1', { id: 'n1', title: 'plan', body: 'one', revision: 1 }]]);
const sent = [], said = [], asked = [], answers = [], sure = [];
let fails = null, wait = null, offline = false;
const refusal = (status, reason) => Object.assign(new Error('refused'), { status, reason });
global.apiRequest = async (path, options) => {
    const method = (options && options.method) || 'GET', body = options && options.body && JSON.parse(options.body);
    if (path === '/zk-enabled') return {};
    if (method === 'GET' && offline) throw refusal(503, 'busy');
    if (path === '/notes' && method === 'GET') return { notes: copy([...notes.values()]) };
    if (path === '/notes/received') return { notes: [] };
    if (path === '/note-links') return { links: [] };
    if (path === '/ecc/keypair') throw refusal(404);
    if (method !== 'GET') { sent.push([method, copy(body)]); if (wait) await wait; }
    if (fails === method) { fails = null; throw refusal(503, 'busy'); }
    if (method === 'POST') {
        const made = { id: 'n' + (notes.size + 5), ...body, revision: 1 };
        notes.set(made.id, made);
        return copy(made);
    }
    const note = notes.get(path.split('/')[2]);
    if (!note) throw refusal(404);
    if (method === 'PATCH') {
        if (body.revision !== undefined && body.revision !== note.revision) throw refusal(409, 'note_changed');
        Object.assign(note, { title: body.title, body: body.body, revision: note.revision + 1 });
    }
    return copy(note);
};
global.showSuccess = (m) => { said.push('ok: ' + m); };
global.showError = (m) => { said.push('error: ' + m); };
global.showConfirm = async (m) => { asked.push(m); return sure.shift(); };
let open = false;
global.openModal = () => { open = true; };
global.closeModal = () => { open = false; };
global.Dialogs = { retake() {}, guard() {}, build: ({ title, body, actions }) => {
    asked.push([title, actions.map((a) => a.label)]);
    const press = answers.shift();
    return { result: Promise.resolve(press ? actions.find((a) => a.label === press).value : null) };
} };
const another = (body) => { const n = notes.get('n1'); n.body = body; n.revision += 1; };
const write = (title, body) => { $('note-editor-title-input').value = title;
    $('note-editor-body-input').value = body; };
const editor = () => ({ open, title: $('note-editor-title-input').value, body: $('note-editor-body-input').value,
    rests: !!$('note-editor-body-input').readOnly });
const all = () => [...notes.values()].map((n) => [n.title, n.body, n.revision]);
await loadNotes();
const edit = () => openNoteEditor(state.notes.find((n) => n.id === 'n1'));
const KEEP = 'Keep mine as a new note', SHOW = 'Show the other version', BACK = 'Go back to writing';
const out = {};
BODY
print(JSON.stringify({ ...out, sent, said, asked, notes: all(), editor: editor() }));
process.exit(0);
})().catch((e) => { process.stdout.write('FAILED ' + e.stack); process.exit(1); });
"""
KEEP, SHOW, BACK = "Keep mine as a new note", "Show the other version", "Go back to writing"
CHANGED = ["This note was changed meanwhile", [BACK, SHOW, KEEP]]
DELETED = ["This note was deleted meanwhile", [BACK, KEEP]]


def _page(body):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PAGE.replace("BODY", body), capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_a_save_says_the_revision_the_editor_was_opened_with_whatever_the_list_read_since():
    """Mutation: the revision taken from the list as it is at the save: the other window's text is gone."""
    got = _page(r"""
    edit(); write('plan', 'mine'); another('theirs');
    await loadNotes();
    out.list = state.notes[0].revision;
    await saveNote();
    """)
    assert got["list"] == 2 and got["sent"] == [["PATCH", {"title": "plan", "body": "mine", "revision": 1}]]
    assert got["asked"] == [CHANGED] and got["notes"] == [["plan", "theirs", 2]]
    assert got["editor"] == {"open": True, "title": "plan", "body": "mine", "rests": False}


def test_the_next_change_begins_from_the_revision_the_save_was_answered_with():
    got = _page(r"""
    edit(); write('plan', 'two'); const held = state.noteEdited; await saveNote();
    out.after = [held.id, held.revision, state.notes[0].revision];
    edit(); write('plan', 'three'); await saveNote();
    openNoteEditor(null); write('new', 'text'); await saveNote();
    """)
    assert got["after"] == ["n1", 2, 2]
    assert [one[1].get("revision") for one in got["sent"]] == [1, 2, None]
    assert got["notes"] == [["plan", "three", 3], ["new", "text", 1]] and not got["asked"]


def test_the_next_change_begins_there_too_when_the_list_could_not_be_read_again():
    got = _page(r"""
    offline = true;
    edit(); write('plan', 'two'); await saveNote();
    edit(); out.opened = editor().body; write('plan', 'three'); await saveNote();
    """)
    assert got["opened"] == "two" and got["notes"] == [["plan", "three", 3]] and not got["asked"]


def test_mine_is_kept_as_a_new_note_beside_the_other_version():
    got = _page(r"""
    answers.push(KEEP); state.notesQuery = 'nothing';
    edit(); write('plan', 'mine'); another('theirs'); await saveNote();
    out.query = state.notesQuery;
    """)
    assert got["notes"] == [["plan", "theirs", 2], ["plan", "mine", 1]] and not got["editor"]["open"]
    assert got["query"] == "", "a search may hide one of the two"


def test_a_new_note_that_could_not_be_saved_leaves_the_text_in_the_editor():
    got = _page(r"""
    answers.push(KEEP); fails = 'POST';
    edit(); write('plan', 'mine'); another('theirs'); await saveNote();
    """)
    assert got["editor"] == {"open": True, "title": "plan", "body": "mine", "rests": False}
    assert got["notes"] == [["plan", "theirs", 2]] and "still in the editor" in got["said"][-1]


def test_the_other_version_is_shown_only_to_somebody_who_was_told_what_is_lost():
    """Mutation: the question left out: the text goes with one press."""
    got = _page(r"""
    answers.push(SHOW, SHOW); sure.push(false, true);
    edit(); write('my title', 'mine'); another('theirs');
    const confirm = global.showConfirm;
    global.showConfirm = (m) => { out.first = out.first || editor(); return confirm(m); };
    await saveNote();
    out.shown = editor();
    write('plan', 'theirs, and more'); await saveNote();
    """)
    told = got["asked"][1]
    assert "my title" in told and "is lost" in told
    assert got["asked"] == [CHANGED, told, CHANGED, told], "a no asks again, with the text still there"
    assert got["first"]["body"] == "mine"
    assert got["shown"] == {"open": True, "title": "plan", "body": "theirs", "rests": False}
    assert got["sent"][-1][1]["revision"] == 2 and got["notes"] == [["plan", "theirs, and more", 3]]


@pytest.mark.parametrize("choice", [BACK, KEEP])
def test_a_note_deleted_meanwhile_takes_no_text_with_it(choice):
    got = _page("answers.push(" + json.dumps(choice) + r""");
    edit(); write('plan', 'mine'); notes.clear(); await saveNote();
    """)
    assert got["asked"] == [DELETED]
    if choice == BACK:
        assert got["editor"] == {"open": True, "title": "plan", "body": "mine", "rests": False} and not got["notes"]
    else:
        assert got["notes"] == [["plan", "mine", 1]] and not got["editor"]["open"]


def test_a_note_deleted_while_the_choice_was_open_is_said_to_be():
    got = _page(r"""
    answers.push(SHOW); edit(); write('plan', 'mine'); another('theirs');
    const build = Dialogs.build;
    Dialogs.build = (what) => { notes.clear(); return build(what); };
    await saveNote();
    """)
    assert got["asked"] == [CHANGED, DELETED] and got["editor"]["body"] == "mine"


def test_a_save_whose_answer_was_lost_is_no_conflict_with_itself():
    got = _page(r"""
    edit(); write(' plan ', 'mine'); Object.assign(notes.get('n1'), { title: 'plan', body: 'mine', revision: 2 });
    await saveNote();
    """)
    assert not got["asked"] and got["said"] == ["ok: Note saved"] and got["notes"] == [["plan", "mine", 2]]


def test_save_pressed_twice_sends_once_and_the_editor_stays_until_the_answer():
    """Mutation: the second press sent too: it is refused for the first, as if somebody else had written."""
    got = _page(r"""
    let go; wait = new Promise((done) => { go = done; });
    edit(); write('plan', 'mine');
    const first = saveNote(), second = saveNote();
    _closeNoteEditor(); out.meanwhile = editor(); out.stays = _noteIsBeingSaved();
    go(); await first; await second;
    """)
    assert len(got["sent"]) == 1 and not got["asked"] and got["notes"] == [["plan", "mine", 2]]
    assert got["meanwhile"]["open"] and got["meanwhile"]["rests"] and got["stays"]
    assert not got["editor"]["open"] and not got["editor"]["rests"]


@pytest.mark.parametrize("given, taken", [(1, True), (2147483647, True), (None, True), (0, False), (-1, False),
                                          (2147483648, False), (True, False), ("1", False), (1.0, False)])
def test_a_revision_is_a_whole_number_a_note_can_have(given, taken):
    from app.api.api_server import NoteUpdate
    asked = json.dumps({"body": "x", "revision": given})
    if taken:
        assert NoteUpdate.model_validate_json(asked).revision == given
    else:
        with pytest.raises(ValidationError):
            NoteUpdate.model_validate_json(asked)
