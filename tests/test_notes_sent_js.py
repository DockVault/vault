"""Encrypted notes that go from one person to another, as the page makes and opens them (static/js/notes-sent.js), run
in Node by tests/js/notes_sent.js with the page's own crypto library. What the server takes is in
tests/test_notes_sent_encrypted.py, and both together in a browser in tests/test_ui_notes_sent.py."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

HARNESS = Path(__file__).parent / "js" / "notes_sent.js"
ANN, BOB, CAROL = (f"{str(i) * 8}-0000-4000-8000-000000000000" for i in (1, 2, 3))
COPY = "bbbbbbbb-0000-4000-8000-000000000000"
UNCHECKED = "This note could not be checked, so it is not shown."
NOT_SHOWN = {"title": "", "body": "", "state": "failed", "from": None, "of": None, "words": UNCHECKED}
READABLE = "Administrators will be able to read this note."


@pytest.fixture(scope="module")
def did() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, timeout=180, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_a_copy_goes_out_for_that_person_alone(did):
    """With an id of its own, for the key that was looked up and not the name the server gives it. Mutations: the
    note's own id for the copy; the server's name of the key; the sender's own key in place of the recipient's."""
    assert did["a_copy_goes_out_for_that_person_alone"] == {
        "done": True, "to": BOB, "reads": ["secret title", "secret words"], "revision": 4, "leaks": False,
        "parts": [["id", "revision", "sealed", "sender_key_sha384"], ["key", "key_sha384", "text"]], "other": True,
        "keys": [True, True], "passphrases": []}


def test_who_cannot_get_one_is_told_before_the_press(did):
    """Mutations: the missing key not said; somebody out of reach told apart from somebody without a key."""
    assert did["who_cannot_get_one_is_told_before_the_press"] == {
        "asked": {"people": [BOB, CAROL]}, "known": [BOB], "ann": "",
        "bob": 'Bob has not set up an encryption key yet. Ask them to do it in their menu, under "Encryption key". '
               'Until then, you can only send them notes that administrators can read.',
        "carol": "You cannot send a note to carol."}


def test_only_who_was_asked_for_is_in_the_answer(did):
    assert did["somebody_else_in_the_answer_is_nobody_who_was_asked_for"] == [[BOB, "bob"]]
    assert did["many_people_are_asked_for_in_parts"] == {"found": 110, "parts": [50, 50, 10]}


def test_the_person_is_shown_with_their_code_and_a_warning_where_one_is_due(did):
    code = ("Security code: ABCD 1234. To be sure it is really them, compare this code with them by phone. They find "
            'it in their menu, under "Encryption key".')
    shown = did["the_person_is_shown_with_their_code_and_a_warning"]
    assert shown["plain"] == [True, code]
    assert shown["flagged"][:2] == [True, code]
    assert shown["flagged"][2].startswith("This code was made within 14 days after an administrator changed this ")
    assert shown["without"] == [False, "The security code of this person could not be shown. Choose them again before "
                                "you send.", shown["flagged"][2]]


def test_the_way_is_closed_where_the_vault_takes_none(did):
    """[whether the button is dead, whether the reason is hidden]. A readable note goes as before."""
    assert did["the_way_is_closed_where_the_vault_takes_none"] == {
        "while_asked": True, "on": [False, True], "off": [True, False], "readable": [False, True]}


def test_a_lost_answer_sends_no_second_copy(did):
    """The id is chosen once for a person, so a second try says whether the first arrived. Mutations: another id at
    each try; the taken id read as sent although every answer came."""
    assert did["a_lost_answer_sends_no_second_copy"] == {
        "first": ["refused", "no answer"], "second": ["gave", True], "other": ["refused", "no answer"], "copies": 2}
    assert did["an_id_that_is_somebody_elses_is_not_a_copy_that_went"] == {
        "first": ["refused", "note_id_taken"], "second": ["refused", "note_id_taken"], "ids": 2}


def test_nothing_goes_out_of_a_note_the_server_calls_readable(did):
    """Its words would be the server's, and go out as the sender's."""
    assert did["nothing_goes_out_of_a_note_the_server_calls_readable"] == {
        "readable": ["refused", "Administrators can read this note now. Close this and look at it before you send it."],
        "deleted": ["refused", "This note was deleted."], "sent": 0}


def test_nothing_goes_out_when_the_key_stays_locked(did):
    assert did["nothing_goes_out_when_the_key_stays_locked"] == {
        "said": ["refused", "Unlock cancelled."], "sent": 0,
        "passphrases": ["Enter your encryption passphrase to send this note."]}


def test_an_older_version_is_sent_only_after_a_yes(did):
    assert did["an_older_version_is_sent_only_after_a_yes"] == {
        "no": ["gave", False], "yes": ["gave", True], "asked": ["Send this version?"] * 2, "sent": [5, 4]}


def test_one_that_came_opens_with_the_key_of_who_is_shown(did):
    """And the name shown comes with that key. Mutations: the name taken from the row; the key a lock leaves."""
    shown = did["one_that_came_opens_with_the_key_of_who_is_shown"]
    closed = {"title": "", "body": "", "state": "closed", "from": "the name on the row", "of": BOB, "words": ""}
    assert shown["closed"] == shown["locked"] == closed
    assert shown["open"] == {"title": "secret title", "body": "secret words", "state": "", "from": "bob", "of": BOB,
                             "words": ""}


def test_another_note_of_ones_own_does_not_go_in_its_place(did):
    """The server chooses what it answers, and that note opens under its own id. Mutation: the id not compared."""
    another = ["refused", "The vault answered with another note than the one asked for."]
    assert did["another_note_of_ones_own_does_not_go_in_its_place"] == {"sending": another, "link": another, "sent": 0}


def test_what_is_ones_own_goes_on_opening_without_the_senders(did):
    """Links, and notes that come later. Mutations: the links after the notes in one attempt; nothing opened any more
    once the senders could not be looked up."""
    assert did["what_is_ones_own_goes_on_opening_without_the_senders"] == {
        "link": "the link", "own": "mine", "received": "closed", "asked": 1}


def test_what_was_added_already_is_among_ones_notes(did):
    """Mutation: the refusal passed on as one that saved nothing."""
    assert did["added_already_is_no_failure"] == ["gave", "already"]


def test_a_yes_whose_answer_was_lost_is_no_alarm_later(did):
    """One that was refused is not readable by that yes. Mutation: forgotten before the answer."""
    assert did["a_yes_whose_answer_was_lost_is_no_alarm_later"] == {"before": True, "after": False, "refused": True}


def test_the_way_to_keep_it_for_oneself_comes_with_the_note(did):
    """[of the buttons under "Administrators can read 1 note that only you could read before"]. Mutation: drawn anew
    only when their number changes."""
    assert did["the_way_to_keep_it_for_oneself_comes_with_the_note"] == {"sent": 1, "own": 2}


def test_one_that_somebody_else_made_is_not_shown_and_names_nobody(did):
    """Mutations: the recipient's own key where the sender's is missing; the row's name left beside the refusal."""
    assert did["one_that_somebody_else_made_is_not_shown"] == {
        "under_another_name": NOT_SHOWN, "account_gone": NOT_SHOWN, "key_gone": NOT_SHOWN}
    assert did["who_sent_it_changed_on_the_row_and_it_is_checked_again"] == {
        "first": "bob", "then": "closed", "now": NOT_SHOWN}


def test_a_list_does_not_make_a_note_ones_own_or_somebody_elses(did):
    """What somebody sent never stands among one's own as if one had written it, nor the other way round. Mutation:
    how a note is opened decided by its own header and not by the list it came in, or by whether its sender has a key.
    """
    moved = did["a_list_does_not_make_a_note_ones_own_or_somebody_elses"]
    assert moved["mine_as_sent"] == moved["mine_as_sent_by_nobody"] == NOT_SHOWN
    assert (moved["copy_as_mine"]["state"], moved["copy_as_mine"]["title"]) == ("failed", "")
    assert moved["copy_as_mine"]["words"].startswith("This note does not open.")


def test_one_from_a_later_version_says_so(did):
    assert did["one_from_a_later_version_says_so"]["words"].startswith(
        "This note was saved by a newer version of DockVault than this page.")


def test_ones_own_open_where_the_senders_cannot_be_asked_for(did):
    """One question at each visit, and a line on the page in place of a message at each drawing."""
    assert did["ones_own_open_where_the_senders_cannot_be_asked_for"] == {
        "without": {"views": ["", "closed"], "said": [],
                    "line": "The vault could not say who sent you some notes. Open Notes again to try again."},
        "times": 1, "then": ["", ""], "line": True}


def test_a_lock_while_the_senders_are_asked_for_keeps_nothing(did):
    assert did["a_lock_while_the_senders_are_asked_for_keeps_nothing"] == "closed"


def test_added_it_is_written_anew_for_oneself(did):
    """Under a key of its own, for the next revision, with the hash of the very text that was opened, and without a
    question. Mutation: the sealed copy sent back as it came."""
    assert did["added_it_is_written_anew_for_oneself"] == {
        "done": True, "parts": ["revision", "sealed", "was_sha256"], "reads": ["secret title", "secret words"],
        "revision": 1, "hash": True, "key": False, "asked": [], "held": "secret title", "leaks": False}


def test_added_readable_only_after_a_yes(did):
    """And then the page does not warn that it could once only be read by them. Mutation: no question."""
    assert did["added_readable_only_after_a_yes"] == {
        "no": [False, 0], "yes": True, "asked": [[READABLE, "Add it to your notes?"]] * 2,
        "body": {"revision": 1, "was_sha256": True, "title": "secret title", "body": "secret words"},
        "remembered": False}


def test_whoever_chose_to_keep_their_notes_to_themselves_is_told_before_one_is_added_readable(did):
    """The vault says that it is not possible; the choice was made in this browser. Mutation: the plain question:
    caught."""
    assert did["whoever_chose_otherwise_here_is_told_so"] == [False, 0, [[
        "You chose here that only you can read your notes. The vault says otherwise now. " + READABLE,
        "Add it to your notes?"]]]


def test_what_was_chosen_on_another_device_since_decides(did):
    assert did["what_the_vault_has_been_told_since_decides"] == [True, ["revision", "sealed", "was_sha256"], []]


def test_one_that_could_not_be_checked_is_not_added(did):
    assert did["one_that_could_not_be_checked_is_not_added"] == [["refused", UNCHECKED], 0]


def test_one_that_does_not_open_is_not_sent(did):
    """Nor the words that stand in its place. Mutation: what the page shows sent as it is."""
    (how, why), sent = did["one_that_does_not_open_is_not_sent"]
    assert (how, sent) == ("refused", 0) and why.startswith("This note does not open.")


def test_another_version_than_the_one_seen_is_added_only_after_a_yes(did):
    """Mutation: no question."""
    assert did["another_version_than_the_one_seen_is_added_only_after_a_yes"] == {
        "no": [False, 0], "yes": [True, 1], "asked": ["Add this version?"] * 2}


def test_an_answer_about_something_else_is_not_taken_for_an_added_note(did):
    """Another note, or another revision. Mutation: any answer taken for a yes."""
    unclear = "No clear answer came. Reload the page to see whether the note is among yours."
    assert did["an_answer_about_something_else_is_not_taken_for_an_added_note"] == [["refused", unclear]] * 2
