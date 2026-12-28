"""Where the key of an encrypted note link goes: behind an address the page made itself, into the clipboard, the
form's own field or the window for a link that was not copied, and nowhere else. The page's own scripts run under Node
(test_note_begun_for_one_js.py, whose stand-ins for the server these use), against a server that answers with addresses
of its own."""
import re
from pathlib import Path

import pytest

from test_note_begun_for_one_js import _page

pytestmark = pytest.mark.unit

KEY = "k" * 64
START = r"""
const KEY = 'k'.repeat(64), HERE = window.location.origin, copied = [], by_hand = [];
global.showLinkToCopy = (url) => { by_hand.push(url); };
NotesPage.sealsLink = () => true;
NotesPage.readableLink = async () => true;
let made, open_ = KEY, clipboard = async (text) => { copied.push(text); };
NotesPage.sealLink = async () => ({ id: 'sealed', key: KEY, sealed: {} });
global.EncryptedLinks = { keyOf: () => open_ };
const asked = global.apiRequest;
global.apiRequest = async (path, options) => (path === '/note-links' && options && options.method === 'POST' ? made
    : path.endsWith('/token-copy') ? { token_enc: 'copy' } : asked(path, options));
Object.defineProperty(navigator, 'clipboard',
    { configurable: true, value: { writeText: (text) => clipboard(text) } });
global.zkEnsureUnlocked = async () => 'mine';
let token = 'Tok3n9';
global.eccLib = () => ({ unwrapLinkTokenV2: async () => token });
const LINK = { id: 'sealed', encrypted: true };
$('note-public-link-value').select = () => {};
const again = async (link = LINK) => {
    said.length = 0; await _showNoteLinkAgain(link); await rest(); return [...said]; };
"""


def _run(body):
    return _page(START + body)


@pytest.mark.parametrize("answer", [
    {"url_path": "@evil.example/l/x"}, {"url_path": ".evil.example/l/x"}, {"url_path": "//evil.example/l/x"}])
def test_the_server_does_not_say_where_the_key_goes(answer):
    """Mutation: `url_path` taken for the address."""
    got = _run(f"made = {{ id: 'sealed', token: 'Tok3n9', ...{answer} }};"
               "await openNotePublicLink('one'); await make(); out.shown = shown(); out.here = HERE;")
    assert got["shown"]["link"] == f"{got['here']}/l/Tok3n9#{KEY}"


@pytest.mark.parametrize("token", ["", "short", "x." + "y" * 9, "Tok3n9\\nhttps://evil.example/?", "a" * 65,
                                   "Tok3n9/..", "Tok3n9%0a", "Tok3n9@evil"])
def test_a_token_no_vault_makes_goes_into_no_address(token):
    """When a link is made, and when it is shown again from the copy that the server keeps. Mutations: either check left
    out, the end of the text not looked at."""
    got = _run(f"token = '{token}'; made = {{ id: 'sealed', token, url_path: '/l/' + token }};"
               "await openNotePublicLink('one'); await make(); out.shown = shown(); closeModal();"
               "out.again = await again(); out.copied = copied; out.open = open();")
    assert got["shown"]["link"] is None and got["shown"]["error"] == (
        "No clear answer came. Look under Shared first.")
    assert got["again"] == [
        "error: The saved copy of this link does not open with your encryption key. Create a new link."]
    assert got["copied"] == [] and got["open"] == ""


def test_an_address_that_cannot_be_copied_is_shown_in_the_window_for_it():
    """In the window that a lock empties and closes, never in a message, which would stay behind it. Mutations: the
    address in a message, the key left off, the note's form opened for it."""
    got = _run(r"""
    out.here = HERE;
    out.copies = await again(); out.copied = copied;
    clipboard = async () => { throw new Error('no'); };
    out.refused = await again();
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    out.none = await again(); out.plain = await again({ id: 'old' });
    out.by_hand = by_hand; out.open = open();
    """)
    address = f"{got['here']}/l/Tok3n9#{KEY}"
    assert got["copies"] == ["ok: Link copied"] and got["copied"] == [address]
    assert got["refused"] == got["none"] == got["plain"] == [] and got["open"] == ""
    assert got["by_hand"] == [address, address, f"{got['here']}/l/Tok3n9"]


def test_a_lock_while_the_address_is_made_shows_none():
    got = _run(r"""
    clipboard = async () => { open_ = ''; throw new Error('no'); };
    out.first = await again(); out.second = await again(); out.open = open(); out.by_hand = by_hand;
    """)
    assert got["first"] == [] and got["open"] == "" and got["by_hand"] == []
    assert got["second"] == ["error: Your encryption key was locked. Unlock it and try again."]


@pytest.mark.parametrize("status, told", [("active", True), ("paused", True), ("revoked", False), ("expired", False),
                                          ("unread", True)])
def test_who_deletes_a_note_is_told_that_its_links_stay(status, told):
    """The server does not keep which note a link was made of. Mutations: said of links that are over, not said where
    the links could not be read."""
    unread = str(status == "unread").lower()
    got = _run(f"state.noteLinks = [{{ id: 'l', status: '{status}' }}]; state.noteLinksMissing = {unread};"
               "out.asked = [];"
               "global.showConfirm = async (...said) => { out.asked.push(said); return false; };"
               "await deleteNoteItem('one', 'one');")
    assert got["asked"] == [["This cannot be undone." + (
        " If you shared it by a public link, that link stays open until you revoke it under Shared." if told else ""),
        'Delete the note "one"?', None, "Delete"]]


def test_a_second_question_of_a_note_is_not_taken_for_answered_by_the_first():
    """A lock takes back the question that is open. Mutation: one flag for both."""
    got = _run(r"""
    const answers = [];
    global.showConfirm = () => new Promise((done) => answers.push(done));
    const first = deleteNoteItem('one', 'one'); deleteNoteItem('two', 'two');
    answers[0](false); await first; out.open = !!state.noteQuestion;
    answers[1](false); await rest(); out.closed = !!state.noteQuestion;
    """)
    assert (got["open"], got["closed"]) == (True, False)


def test_what_the_pages_themselves_have_to_say():
    """Mutations: one of them taken out of its page."""
    static = Path(__file__).resolve().parents[1] / "static"
    page = (static / "index.html").read_text(encoding="utf-8")
    (address,) = re.findall(r'<input[^>]*id="note-public-link-value"[^>]*>', page)
    assert 'autocomplete="off"' in address, "a browser would offer the address, with its key, to who comes next"
    for field in ("note-editor-title-input", "note-editor-body-input", "note-public-message"):
        (tag,) = re.findall(rf'<(?:input|textarea)[^>]*id="{field}"[^>]*>', page)
        assert 'autocomplete="off"' in tag, f"a browser would keep what was typed in {field} on the disk"
    (button,) = re.findall(r'<button[^>]*id="notes-go-on"[^>]*>', page)
    assert " hidden" in button
    assert "<noscript>" in (static / "note-link.html").read_text(encoding="utf-8")
