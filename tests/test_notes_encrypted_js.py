"""What the web app keeps of notes it opened (static/js/notes-encrypted.js), run in Node by
tests/js/notes_encrypted.js with the page's own crypto library."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

HARNESS = Path(__file__).parent / "js" / "notes_encrypted.js"
FAILED = {"title": "", "body": "", "sealedState": "failed"}


def _id(i: int) -> str:
    return f"{i:08d}-aaaa-4000-8000-000000000000"


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, timeout=120, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_a_closed_note_shows_none_of_the_servers_words(seen):
    """The words the server keeps in the old columns are for an older page; this one says itself what is closed."""
    assert seen["closed"] == {"id": _id(1), "encrypted": True, "revision": 3, "title": "", "body": "",
                              "is_favorite": True, "sealedState": "closed", "older": ""}


def test_a_list_opens_in_its_order_eight_at_a_time_and_once(seen):
    """Mutations: more at once, another order, the revision left out of what is held."""
    assert seen["opened"] == {
        "most": 8, "order": True, "told": 30, "all": True, "row": "Encrypted note",
        "first": {"title": "title 1", "body": "text 1", "sealedState": "", "older": "", "star": True},
        "readable": {"title": "plain", "body": "words", "sealedState": ""}}
    assert seen["again"] == {"none": 0, "laterClosed": True, "shown": "", "later": "title 1, later"}


def test_an_older_version_from_the_server_is_told(seen):
    """And reading it does not make the browser forget the later one."""
    assert seen["seen"] == {"count": 30, "first": [_id(1), 3], "mark": True}
    assert seen["older"] == {"older": "older", "title": "title 1", "still": 4}


def test_another_text_under_the_same_number_is_told_until_the_person_takes_it(seen):
    """Two devices or a restored backup can give one number to two texts. Mutations: only the number compared, only
    the revision asked for what is held, a yes that keeps the higher number."""
    assert seen["other"] == {"closed": True, "told": "other", "accepted": ["", "", 3], "unopened": False}


def test_a_note_that_does_not_open_is_no_browser_that_cannot(seen):
    assert seen["failed"] == [{**FAILED, "failed": code} for code in (
        "WRAP_FAILED", "CONTENT_INVALID", "CONTENT_INVALID")]
    assert seen["failedSeen"] is False      # a number that came with a note that does not open says nothing
    assert seen["otherKey"] == [False, True]        # named only where the server says that it was another key
    assert seen["trouble"] == {"refused": "CRYPTO_UNAVAILABLE", "closed": "closed"}


def test_a_suite_of_a_later_page_is_not_called_damage(seen):
    """Mutation: openParts() not saying which suite the wrap names."""
    assert seen["laterSuites"] == ["WRAP_UNSUPPORTED"] * 2


def test_a_note_is_named_for_the_key_that_encrypted_it(seen):
    """Named for another one, nobody could open it. Mutation: the name of the key the page holds afterwards."""
    assert seen["keyChanged"] is True


def test_a_lock_takes_every_opened_text_away_also_in_the_middle_of_opening(seen):
    assert seen["afterLock"] == "closed"
    assert seen["lockedMeanwhile"] == {"begun": True, "heard": 0, "open": 0}
    assert seen["stillWrites"] is True      # with the private key again, not without
    assert seen["saved"]["locked"] == "closed"      # a save whose answer came after the lock


def test_what_was_saved_is_open_under_its_own_revision_alone(seen):
    assert seen["saved"] == {"shown": "as typed", "hash": True, "otherRevision": "closed", "otherText": "closed",
                             "seen": [_id(60), 7], "lower": [2, ""], "locked": "closed"}
    assert seen["deleted"] is False and seen["deletedLocked"] is False


def test_a_note_made_readable_is_known_as_encrypted_again_by_a_later_number_alone(seen):
    """A list from before still has it encrypted, and it is opened from there once more. Another text under its number
    is told as ever. Mutations: only forgotten, never known again: each caught."""
    encrypted, readable = [True, True, "readable"], [False, False, ""]
    assert seen["madeReadable"] == [encrypted, readable, readable, "", "other", encrypted]


def test_nothing_is_written_without_a_key_the_unlock_checked(seen):
    refused = {"refused": "Unlock your encryption key first."}
    assert seen["before"] == {"can": False, "seal": refused} and seen["locked"] == refused
    assert seen["made"] == {"parts": ["key", "key_sha384", "text"], "key": True, "hash": True}


def test_a_text_is_kept_as_a_readable_note_would_keep_it(seen):
    lock = "\U0001f512"
    assert seen["cleaned"] == [
        {"gave": {"title": "ab\ufffd", "body": "x\ufffd"}},
        {"refused": "A note needs a title or some text"},
        {"refused": "Title is too long (max 255 characters)"},
        {"gave": {"title": "", "body": lock * 10}},
        {"refused": "Note is too long (max 10 characters)"},
        {"gave": {"title": "", "body": "y"}},
    ]


def test_the_numbers_are_bounded_and_a_store_that_fails_stops_nothing(seen):
    assert seen["bounded"] == {"count": 5000, "gone": True, "used": 2, "last": True}
    assert seen["fullStore"] == "kept all the same"
    assert seen["badStore"] == [[_id(9002), 1]]
    assert seen["listOrder"] is True, "of a list, the notes at its end are forgotten first"


def test_a_yes_is_for_the_notes_there_were_with_their_words(seen):
    """Not for the same letters shared out another way between title and text, not for another note, not for one known
    as encrypted until the person says that this is right. Signed out, the yes stays without a hash."""
    assert seen["yes"] == [False, 0, True, False, 1, 1, 0, "readable", 1, ""]
    assert seen["toDo"] == [1, 0], "a note that waits for a yes of its own is not said to be encrypted by itself"
    assert seen["yesHere"] == [False, 0], "where the browser keeps nothing, it is over with the sign-out"
    assert seen["yesAfter"] == ['{"old":[],"later":""}', False]


def test_no_hash_of_anybodys_words_stays_where_nobody_is_signed_in(seen):
    """Also of a session that ended while no page was open: the sign-in screen clears them. Mutations: only the last
    person's, one that cannot be read ending it, the screen not doing it: each caught."""
    assert seen["nobody"] == ['{"old":[],"later":""}'] * 3 and seen["nobodyElse"] == ["ff", True]
    js = (HARNESS.parents[2] / "static" / "js" / "app.js").read_text(encoding="utf-8")
    start = js.index("function showScreen(")
    page = """
const did = [], _pageEnded = false, window = { dispatchEvent() {} };
let _appShown, _signingIn;
class CustomEvent {}
const _signInHoldEnd = () => {}, EncryptedNotes = { nobodyHere: () => did.push('cleared') };
const SideMenu = { pageShown() {} };
const document = { querySelectorAll: () => [], getElementById: (id) => ({ classList: { add: () => did.push(id) } }) };
%s
showScreen('dashboard-screen'); showScreen('login-screen');
process.stdout.write(JSON.stringify(did));
"""
    done = subprocess.run([shutil.which("node"), "-"], input=page % js[start:js.index("\n}\n", start) + 3],
                          capture_output=True, text=True, timeout=60, encoding="utf-8")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == ["dashboard-screen", "cleared", "login-screen"]


def test_signing_out_leaves_numbers_and_nothing_else(seen):
    assert seen["signedOut"] == {"can": False, "account": None, "numbers": 1}
    assert seen["somebodyElse"] == {"mine": 0, "theirs": [[_id(1), 1]]}
    assert seen["changedPerson"] == "closed"
