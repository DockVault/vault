"""What the notes page does with encrypted notes (static/js/notes-encrypted-page.js), run in Node by
tests/js/notes_encrypted_page.js against a server in memory. The whole page is in tests/test_ui_notes_encrypted.py."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

HARNESS = Path(__file__).parent / "js" / "notes_encrypted_page.js"
FOR_NOTES = "Enter your encryption passphrase to open your notes."
FOR_SAVING = "Enter your encryption passphrase to save this note."
FOR_ALL = "Enter your encryption passphrase to keep your notes for yourself."
NOT_THESE = "Administrators can still read copies and public links you made before, and backups made before."
LEFT_OUT = " 1 note could not be changed, so administrators can still read it: \u201cnote 2\u201d."
QUESTION = "Keep your notes for yourself?"
ONLY_YOU = "Only you can read this note."


@pytest.fixture(scope="module")
def did() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS)], capture_output=True, text=True, timeout=180, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_a_new_note_goes_out_encrypted(did):
    assert did["a_new_note_goes_out_encrypted"] == {
        "may": True, "sent": ["POST", "/notes", ["id", "sealed"]], "leaks": False,
        "kept": ["secret title", "secret text", 1], "passphrases": [FOR_SAVING],
        "cards": ["open: secret title|secret text"]}


def test_an_edit_goes_out_for_the_next_revision(did):
    assert did["an_edit_goes_out_for_the_next_revision"] == {
        "sent": ["revision", "sealed", "was_sha256"], "kept": ["secret two", "y", 4], "leaks": False}


def test_an_encrypted_note_stays_so_whatever_was_chosen(did):
    """The offer is off and the person said "Not now": the encrypted note stays encrypted, the readable one readable."""
    assert did["an_encrypted_note_stays_so_whatever_was_chosen"] == {
        "kept": ["secret two", "", 2], "plain": "plain two", "leaks": False}


def test_a_readable_note_becomes_encrypted_when_saved(did):
    assert did["a_readable_note_becomes_encrypted_when_saved"] == {
        "before": 0, "passphrases": [FOR_SAVING], "kept": ["secret", "secret", 5], "leaks": False}


def test_nothing_goes_out_readable_when_the_key_stays_locked(did):
    assert did["nothing_goes_out_readable_when_the_key_stays_locked"] == {
        "may": False, "error": "Unlock cancelled.", "sent": 0, "said": []}


def test_the_passphrase_is_asked_for_once(did):
    """Closed, that dialog does not come again by itself in this tab; the button brings it, and locks again."""
    got = did["the_passphrase_is_asked_for_once"]
    assert got["closed"] == {"cards": ["closed: |"] * 2, "lock": "lock Unlock",
                             "state": "2 notes are locked. Unlock them to read and search them."}
    assert got["times"] == 1 and got["said"] == []
    assert got["open"] == {"cards": ["open: one|x", "open: two|y"], "hidden": True, "lock": "unlock Lock"}
    assert got["locked"] == ["closed: |"] * 2


def test_nobody_without_an_encrypted_note_is_asked(did):
    assert did["nobody_without_an_encrypted_note_is_asked"] == {
        "passphrases": 0, "asked": [], "lock": True, "state": True, "sent": {"title": "another", "body": ""}}


def test_a_lock_leaves_no_text_behind(did):
    assert did["a_lock_leaves_no_text_behind"] == {
        "open": ["open: secret one|secret text"], "dialog": False, "drawn": True, "left": False, "again": None,
        "said": []}


def test_an_open_editor_asks_for_the_passphrase_at_the_save(did):
    """Writing needs the private key, which a lock took away. Given up there, nothing is sent and the editor keeps what
    was typed (static/js/app.js saveNote)."""
    assert did["an_open_editor_saves_after_a_lock"] == {
        "passphrases": 2, "kept": ["secret two", "typed before the lock", 2], "leaks": False}
    assert did["a_save_the_person_gives_up_at_the_passphrase"] == {
        "error": "Unlock cancelled.", "sent": 0, "passphrases": 2}


def test_what_does_not_read_back_is_not_sent(did):
    assert did["what_does_not_read_back_is_not_sent"] == {"error": True, "sent": 0}


def test_another_text_under_the_same_number_is_not_saved_over(did):
    """Mutations: the hash left out of the save, the number alone compared."""
    assert did["another_text_under_the_same_number_is_not_saved_over"] == {
        "error": "note_changed", "kept": ["one of another device", "x", 1],
        "shown": "open: one of another device|xThis is another version of this note than the one you last opened "
                 "here.",
        "after": ["open: one of another device|x"]}


def test_a_save_whose_answer_was_lost_is_looked_for_before_the_next(did):
    """Mutations: not asked for, the number alone or the text alone compared, taken as saved with other words typed
    since, the late one not looked for."""
    assert did["an_edit_whose_answer_was_lost"] == {
        "error": "No answer from the server", "again": [2, 0], "kept": ["secret four", "", 4], "leaks": False}
    assert did["an_edit_that_never_arrived"] == {"error": "note_changed", "kept": ["theirs", "", 3]}
    assert did["an_edit_that_arrived_late"] == {"kept": ["two, and more", "", 3]}
    assert did["a_readable_save_whose_answer_was_lost"] == {"once": [1, 2], "title": "three"}


def test_a_note_changed_meanwhile_is_refused_and_can_be_read(did):
    assert did["a_note_changed_meanwhile_is_refused_and_can_be_read"] == {
        "error": "note_changed", "there": ["other", "theirs"], "kept": ["other", "theirs", 2]}


def test_only_the_very_save_is_taken_for_it(did):
    """Mutations: the number, the key, the text's hash, the title or the text not compared: each caught."""
    changed = "note_changed"
    assert did["what_is_not_that_save_is_not_taken_for_it"] == {
        "nothing": None, "key": changed, "text": changed, "readable": None, "number": changed, "title": changed,
        "body": changed}


def test_an_error_of_the_server_leaves_open_what_became_of_a_save_and_a_refusal_does_not(did):
    """Mutations: only a missing answer looked for, a refusal looked for too, what was found not kept as open."""
    assert did["an_error_of_the_server_leaves_open_what_became_of_a_save"] == {
        "revision": 2, "sent": 1, "shown": "two", "opens": 0, "error": "note_changed", "lost": False}


def test_an_editor_goes_on_from_what_it_saved(did):
    """Mutation: the hash of the saved text not kept: the second save is refused as one over another text."""
    assert did["an_editor_goes_on_from_what_it_saved"] == ["three", "", 3]


def test_a_new_note_whose_answer_was_lost_is_not_made_twice(did):
    assert did["a_new_note_whose_answer_was_lost"] == {
        "error": "No answer from the server", "notes": 1, "kept": ["secret new", "x, and more", 2]}


def test_a_note_encrypted_while_its_editor_was_open(did):
    assert did["encrypted_in_the_background_while_edited"] == {
        "kept": ["now", "", 2], "last": ["revision", "sealed"]}


def test_an_older_version_is_told(did):
    assert did["an_older_version_is_told"] == {
        "latest": ["open: two|second"],
        "card": "open: one|firstThis is an older version of this note than the one you last opened here. This one was "
                "saved on ..."}


def test_a_note_that_does_not_open_says_why(did):
    assert did["a_note_that_does_not_open"] == {"cards": [
        "failed: |This note does not open. It is damaged, or it was saved before you set up your passphrase anew.",
        "open: two|y",
        "failed: |This note was saved by a newer version of DockVault than this page. Reload the page or update the "
        "DockVault desktop app."], "state": True, "said": []}


def test_who_locked_it_is_not_asked_at_once(did):
    """Mutation: the passphrase asked for at the next drawing: caught."""
    assert did["who_locked_it_is_not_asked_at_once"] == {"asked": 0, "button": "lock Unlock"}


def test_why_a_note_does_not_open_is_not_guessed(did):
    """Only the server says which key a note was made for."""
    assert did["why_a_note_does_not_open_is_not_guessed"] == [
        "This note does not open. The vault says that it was saved before you set up your passphrase anew.",
        "This note is damaged or somebody changed it, so it does not open.",
        "This note does not open. It is damaged, or it was saved before you set up your passphrase anew."]


def test_a_browser_that_cannot_is_told_once(did):
    assert did["a_browser_that_cannot_is_told_once"] == {
        "said": [["error", "CRYPTO_UNAVAILABLE"]], "cards": ["closed: |"],
        "state": "Some notes could not be opened in this browser."}


def test_the_rows_on_the_screen_open_first_where_they_stand(did):
    """Nothing is drawn whole for it, so the keyboard stays on the card it was on."""
    assert did["those_on_the_screen_open_first_and_keep_the_keyboard"] == {
        "order": [8, 9, 10, 0, 1, 2, 3, 4, 5, 6, 7, 11], "draws": 0, "keyboard": "open: n3|"}


def test_a_search_finds_what_is_open(did):
    assert did["a_search_finds_what_is_open"] == {"closed": [], "open": ["open: alpha|"]}


def test_the_question_is_asked_once_and_the_answer_kept(did):
    """Closed without an answer it is not asked again in this visit; "Not now" is kept on the account."""
    assert did["the_question_is_asked_once_and_kept"] == {
        "closed": {"asked": 1, "sent": 0}, "asked": [QUESTION] * 2, "choice": "later", "passphrases": 0}


def test_a_recovery_key_comes_first_where_wanted(did):
    assert did["a_recovery_key_comes_first_where_wanted"] == {"said": [["key page"]], "sent": 0, "asked": 2}


def test_yes_starts_with_the_notes_there_are(did):
    assert did["yes_starts_with_the_notes_there_are"] == {
        "choice": "on", "passphrases": [FOR_ALL], "asked": [QUESTION],
        "said": [["success", "From now on only you can read the notes you write"], ["tasks", "unlock"]],
        "words": "Administrators can then no longer read them. This also goes for the note you have: plain Something "
                 "here you did not write? Look at it before you go on. From then on, a note counts as written by you. "
                 f"{NOT_THESE} If you lose your passphrase and your recovery file, your notes are lost.",
        "agreed": ["11111111-0000-4000-8000-000000000000"]}


def test_a_lock_takes_the_dialogs_with_words_away(did):
    """What a person typed stays, and nothing else of an encrypted note. Without a lock, a dialog that is closed keeps
    nothing. Mutations: the editor left, one with changes taken, a closed one's text left, the question left or another
    one taken, the link's form, its code or its address left, the search left, one emptied for nobody: each caught."""
    kept = [True, "secret", "text", True]
    assert did["a_lock_takes_the_dialogs_with_words_away"] == {
        "same": [False, "", "", False], "typed": [True, "secret", "text and more", True], "saving": kept,
        "another": kept, "readable": kept, "closed": [False, "", "", False],
        "underWay": ["secret", ""], "shut": [""] * 7 + [False], "stands": ["secret", "typed"] + ["secret"] * 5 + [True],
        "other": [True, 'Delete note "secret"?', 0], "question": [False, "", [["taken back"]]],
        "link": [False, "", "", "", "", "", None], "search": [["secret"] * 2, ["", ""], ["closed: |"]]}


def test_a_yes_is_for_the_list_that_was_shown(did):
    """A note the server adds while the question stands would come out as written by the person. Mutations: the list
    asked for again after the answer, the yes noted only after the start: each caught."""
    got = did["a_yes_is_for_the_list_that_was_shown"]
    assert "This also goes for the note you have: mine" in got["first"].pop("words")
    assert got["first"] == {"yes": ["11111111-0000-4000-8000-000000000000"], "atStart": 1}
    assert got["second"] == {"yes": [0, 1], "atStart": 2}


def test_a_question_that_cannot_be_asked_now_is_asked_later(did):
    """Mutations: the lists looked at while the key is locked, asked over another dialog, not asked again in this tab:
    each caught."""
    assert did["a_question_that_cannot_be_asked_now_is_asked_later"] == {
        "locked": {"asked": 0, "lists": 1}, "under": 0, "after": ["Keep 1 more note for yourself?"]}


def test_a_note_found_later_waits_for_a_yes_of_its_own(did):
    """What was there at the yes goes on without a word. Mutations: all of them started, what was put off asked again
    in each visit, put off for ever though its words changed: each caught."""
    got = did["a_note_found_later_waits_for_a_yes_of_its_own"]
    assert got["first"] == 1 and got["left"] == {"asked": 1, "tasks": 2}
    assert got["closed"]["asked"] == ["Keep 1 more note for yourself?"] and got["closed"]["agreed"] == 1
    assert got["closed"]["words"] == (
        "Administrators can read this note: found Something here you did not write? Look at it before you go on. From "
        f"then on, a note counts as written by you. {NOT_THESE}")
    assert got["later"] == {"asked": 3, "agreed": 1}
    assert got["yes"] == {"asked": 4, "agreed": 2, "tasks": 2}
    assert got["signedOut"] == [], "a yes, and no hash of a readable note"


def test_the_key_page_encrypts_the_rest_by_name(did):
    got = did["the_key_page_encrypts_the_rest_by_name"]
    assert got["before"] == (
        "Only you can read the notes you write from now on, and 1 note you have. Administrators can still read 7 "
        "notes.")
    first, every = ["note 1", "note 2", "note 3", "note 4", "note 5"], [f"note {i}" for i in range(1, 8)]
    assert got["words"].count("|".join(first)) == 1 and "note 6" not in got["words"]
    assert got["all"] == {"label": "Show all 7 titles", "titles": every}
    assert got["agreed"] == 7 and got["tasks"] == [["tasks", "unlock"]]


def test_the_key_page_asks_the_same_question(did):
    assert did["the_key_page_asks_the_same_question"] == {
        "none": None, "asked": [QUESTION], "agreed": ["11111111-0000-4000-8000-000000000000"], "choice": "on"}


def test_an_encrypted_note_that_comes_back_readable_is_told_and_left(did):
    """Mutations: shown without a word, told only while the key is open, encrypted again from the key page."""
    got = did["an_encrypted_note_that_comes_back_readable_is_told"]
    told = "Administrators can read this note. Only you could read it before."
    assert got["shown"] == {
        "card": f"open: the account is|XX99{told}", "hidden": False, "asked": [], "older": "readable",
        "box": "Administrators can read 1 note that only you could read before. That is right if you changed this on "
               "another device, or if the vault was put back to an older backup. If neither is so, do not trust what "
               "is in it.I looked at it, keep it for myself again Leave it as it is",
        "edit": f"{told} If you change and save it, you go on from what stands here."}
    assert got["again"] == "readable" and got["tasks"] == 0
    assert got["said"] == [["warning", "What is left was yours alone before. On the Notes page you can look at it "
                                        "and keep it for yourself again."]]
    assert got["after"] == ["open: the account is|XX99"] and got["hidden"] is True


def test_notes_of_a_restored_backup_are_encrypted_again_once_looked_at(did):
    """Mutations: a yes kept though the key stayed locked, the memory of the notes left as it was, the choice not made
    again, the button shown where the server offers it no more: each caught."""
    got = did["notes_that_came_back_readable_are_encrypted_again"]
    assert got["both"].startswith("Administrators can read 2 notes that only you could read before. ")
    assert got["refused"] == {"yes": [], "hidden": False, "choice": "later"}
    assert got["yes"] == {"agreed": True, "hidden": True, "choice": "on", "asked": [], "tasks": [["tasks", "unlock"]]}
    assert got["offered"] == ["I looked at it, keep it for myself again", "Leave it as it is"]
    assert got["labels"] == ["Leave it as it is"], "also for the very same note, once it is offered no more"


def test_a_list_from_before_a_note_was_encrypted_is_no_alarm(did):
    """The other way round it would be told of a server that did nothing, each time a list is slow. Mutations: the time
    of the request not looked at, a row of no known time taken for an old one, the page's own row left as it was: each
    caught."""
    got = did["a_list_asked_for_before_a_note_was_encrypted_is_no_alarm"]
    quiet = [True, ["", ""]]
    assert got["own"] == {"same": True, "told": quiet, "cards": ["open: one|x", "open: two|y"], "open": True,
                          "state": "Administrators can still read 1 note. This changes by itself while the page is "
                                   "open."}
    assert got["lateOne"] == {"told": quiet, "yes": [True], "late": [True, False],
                              "rows": [True]}, "not encrypted a second time"
    assert got["after"] == [False, ["readable", ""], 0] and got["unknown"] == "readable"
    assert got["other"] == [False, False]


def test_the_page_says_how_many_are_left(did):
    """Mutations: what could not be encrypted counted, the line kept after encryption was turned off: each caught."""
    still, by_itself = "Administrators can still read", " This changes by itself while the page is open."
    assert did["how_many_are_still_to_be_encrypted_is_said"] == {
        "none": "", "open": f"{still} 3 notes.{by_itself}", "lock": False, "one": f"{still} 2 notes.{by_itself}",
        "without": f"{still} 1 note.{by_itself}" + LEFT_OUT,
        "stopped": "1 note is locked. Unlock it to read and search it.",
        "locked": f"1 note is locked. Unlock it to read and search it. {still} 2 notes. Unlock to change that."}


def test_what_is_said_of_the_work_follows_it(did):
    """It goes on by itself only where it does; where it stands, there is a button. Mutations: said all the same, the
    page not told when it stops, the button shown while the key is locked or left at sign-out: each caught."""
    left = "Administrators can still read 2 notes."
    by_itself = left + " This changes by itself while the page is open."
    assert did["what_is_said_of_the_work_follows_it"] == {
        "seen": [[by_itself, True], [left, False], [by_itself, True], [left + " Unlock to change that.", True],
                 ["", True]],
        "pressed": [[["tasks", "unlock"]], ["PUT /notes/encryption-choice"]]}


def test_a_note_the_server_lists_as_encrypted_is_so_on_the_page(did):
    """Mutations: the row left as it was, drawn when nothing changed: each caught."""
    assert did["a_note_the_server_lists_as_encrypted_is_so_on_the_page"] == {
        "text": [True] * 3, "open": ["open: secret|words", "open: two|y"], "locked": ["closed: |", "open: two|y"],
        "kept": ["two"], "idle": True, "waits": [False, "closed", True], "came": ["open: secret|words", "open: two|y"]}


def test_a_person_can_look_at_the_notes_before_they_say_yes(did):
    """Both questions name the notes. Who looks first has said nothing yet. Mutations: taken for a yes or for "Not now",
    not asked again, asked over the list they were brought to: each caught."""
    got = did["a_person_can_look_at_the_notes_before_they_say_yes"]
    assert "This also goes for the 7 notes you have: note 1|note 2|note 3|note 4|note 5 Show all 7 titles Something" \
        in got["words"]
    assert got["first"] == {"said": [], "choice": None, "yes": None, "asked": 1} and got["again"] == 2
    there = [["closed"], ["to", "notes"]]
    assert got["elsewhere"] == {"said": there, "asked": 3, "others": there}
    assert got["more"] == ["Keep 7 more notes for yourself?"] and got["yes"] == [] and got["last"] == 0


def test_asked_again_the_answer_counts_again(did):
    """Mutations: "Not now" leaving an earlier yes, a question that could not be asked taken for asked: each caught."""
    assert did["asked_again_the_answer_counts_again"] == {
        "first": True, "failed": [], "asked": [QUESTION], "choice": "later", "yes": False}


def test_what_was_made_readable_here_is_no_surprise(did):
    assert did["made_readable_here_is_no_surprise"] == {
        "cards": ["open: one|x"], "hidden": True, "asked": ["Let administrators read your notes?"], "yes": None}


def test_a_list_from_before_the_notes_were_readable_is_no_alarm(did):
    """What is drawn is opened, and what was opened is known as encrypted. Mutations: a note only forgotten when it was
    made readable, one whose answer was lost still known: each caught."""
    got = did["a_list_from_before_the_notes_were_readable_is_no_alarm"]
    assert got["readable"] == [True, True] and got["hidden"] is True
    assert got["cards"] == ["open: one|x", "open: two|y"] and got["said"] == ["error"]


def test_a_note_goes_out_readable_only_with_the_persons_word(did):
    """Whatever the server says of their choice. Asked once. Mutation: the server's word taken: caught."""
    for name, why in (("later", "This was turned off, which is right if you did so on another device."),
                      ("off", "That is not possible here at the moment.")):
        assert did["a_note_goes_out_readable_only_with_their_word"][name] == {
            "before": ONLY_YOU,
            "now": "Administrators can read this note.",
            "error": "Nothing was saved. What you typed is still in the editor.", "sent": 0,
            "asked": ["Save this note so that administrators can read it?"] * 2, "notes": 2,
            "words": f"You chose that only you can read your notes. {why} Saved now, administrators can read this "
                     "note."}


def test_an_answer_about_something_else_is_none(did):
    """The number an answer names does not lower what this browser remembers."""
    unclear = "No clear answer came. Save again: the page looks first whether the note is saved."
    assert did["an_answer_about_something_else_is_none"] == {
        "number": unclear, "other": unclear, "revision": 4, "older": "older"}


UNCLEAR = "No clear answer came. Save again: the page looks first whether the note is saved."


def test_an_id_in_capitals_is_not_remembered(did):
    """The library opens a note by it all the same, and an older version would then come without a word."""
    assert did["an_answer_with_an_id_in_capitals_is_none"] == {
        "error": UNCLEAR, "plain": UNCLEAR, "remembered": None,
        "orderly": [True, True, False, False, False, False]}


def test_what_could_not_be_encrypted_is_named(did):
    got = did["what_could_not_be_encrypted_is_named"]
    closed = "1 note does not open and was left as it is. Tell your administrator."
    names = ", ".join(f"\u201cplan {i}\u201d" for i in range(1, 6))
    assert got == {"none": True, "two": "1 note could not be changed, so administrators can still read it: "
                                        f"\u201cplan 1\u201d. {closed}",
                   "all": f"7 notes could not be changed, so administrators can still read them: {names} and 2 more. "
                          + closed}


def test_the_question_waits_for_an_open_dialog_and_for_notes(did):
    assert did["the_question_waits_for_an_open_dialog_and_for_notes"] == {
        "without": 0, "under": 0, "asked": [QUESTION]}


def test_notes_are_made_readable_again_and_what_is_left_is_said(did):
    got = did["made_readable_again"]
    assert got["before"].startswith("Only you can read your notes.")
    assert got["without"] == 0                          # not before the person said yes
    assert got["choice"] == "later" and got["one"] == ["one", "x", False, 2] and got["bad"] is True
    assert got["after"].startswith(
        "Only you can read 1 note. Administrators can read the notes you write from now on.")
    assert got["said"] == [["warning",
                            "1 note stays as it is: it could not be opened or was changed meanwhile."]]


def test_the_keys_page_says_what_is_left_once_the_work_ended(did):
    """It was opened while the notes were encrypted behind it. Mutations: it stays as it was drawn; it is drawn again
    after it was closed: each caught."""
    got = did["the_keys_page_says_what_is_left_once_the_work_ended"]
    assert "Administrators can still read 1 note." in got["before"]
    assert "Keep the other note for myself" in got["before"]
    assert got["after"].startswith("Only you can read your notes.") and "still read" not in got["after"]
    assert got["closed"] is True


def test_a_press_on_the_keys_page_is_not_offered_again_before_it_is_done(did):
    """Mutation: the end of the work behind it draws the page anew whatever is going on there: caught."""
    got = did["a_press_on_the_keys_page_is_not_offered_again_before_it_is_done"]
    assert got["seen"] == [False, False, False]
    assert got["after"].startswith("Administrators can read your notes.")


def test_an_older_version_is_never_made_readable(did):
    got = did["an_older_version_is_never_made_readable"]
    assert got["sealed"] is True and got["said"][0][0] == "warning"


def test_a_browser_that_cannot_work_out_the_key_still_unlocks(did):
    assert did["a_browser_that_cannot_work_out_the_key_still_unlocks"] == {
        "unlocked": True, "cards": ["closed: |"], "said": "Some notes could not be opened in this browser.",
        "may": False, "error": "This browser cannot open or save notes that only you can read.", "sent": 0}


def test_a_text_too_long_is_told_before_it_is_sent(did):
    assert did["a_text_too_long_is_told_here"] == {"error": "Note is too long (max 5 characters)", "sent": 0}


def test_a_save_goes_by_the_answer_not_by_when_it_arrives(did):
    """Pressed while the yes was still on its way, a save went out readable without a word. Mutations: a save that does
    not wait for the answer; one that goes on where the answer was lost, or before the server said what was chosen; one
    that goes by what this tab last heard. Turned off in that second, it is refused, and then asked about."""
    got = did["a_save_goes_by_the_answer_not_by_when_it_arrives"]
    nothing = "Nothing was saved. What you typed is still in the editor."
    assert got["slow"] == {"waited": True, "error": None, "readable": False, "kept": [True]}
    assert got["lost"] == {"waited": True, "error": f"Your answer about your notes could not be saved. {nothing}",
                           "readable": False, "kept": []}
    assert got["unheard"] == {"error": None, "readable": False, "kept": [True]}
    assert got["unsaid"] == {"error": f"The vault did not say who can read your notes. {nothing}",
                             "readable": False, "kept": []}
    assert got["elsewhere"] == {"error": None, "readable": False, "kept": [True]}
    question = "Save this note so that administrators can read it?"
    assert got["off"] == ["notes_encryption_off", [], nothing, [question], False, 1]
    assert got["link"] == [None, "The vault did not say who can read your notes. No link was made."]


def test_a_note_that_another_tab_encrypted_leaves_no_words_here(did):
    """Its words stood in this tab's list and in its memory, also after a lock, until the page was read again.
    Mutations: the lock that does not look; the word of the other tab not heard, or heard for any other; the open editor
    that says still that administrators can read what it saves; the viewer that keeps the text."""
    got = did["another_tab_encrypts_a_note_that_stands_here"]
    assert got["lock"] == [[1, 1], [0, 0]]
    shown, other, told, sealed, who, viewed, again, second, locked = got["told"]
    assert shown == other == [1, 1] and told == [0, 0] == locked
    assert sealed is True and who == ONLY_YOU and viewed is True
    assert again == [1, 0] and second.startswith("open: other|words")
    assert got["followed"] == [[1, 1], 1, 0, 0]


def test_a_link_is_made_of_what_the_note_is_now(did):
    """The note is read again, and an encrypted link holds the message too. Mutations: the row of the list shared; an
    older version shared without a word; a note that does not open shared as an empty one."""
    got = did["a_link_is_a_copy_of_what_the_note_is_now"]
    assert got["seals"] == [True, True] and got["off"] == [False, True] and got["sent"] == 0
    assert got["made"] == ["secret two", "secret later", "for you"] and got["plain"] == ["plain", "words", ""]
    assert got["older"] == [None, ["Keep 1 more note for yourself?", "Share this version?"],
                            ["secret one", "secret text", ""]]
    assert "This note does not open." in got["broken"] and got["gone"] == "This note was deleted."
    assert got["words"] == ["Only people who have the whole link can read this copy. The browser that opens it keeps "
                            "the link in its history: for a shared computer, set a PIN, an end date or a number of "
                            "views.",
                            "Administrators can read this copy."]


def test_another_note_does_not_stand_in_for_the_one_asked_for(did):
    """The server answers with another note of the same person: it opens under its own id, and its words would go into
    the link. Mutation: the id of the answer not compared: "shared: secret one"."""
    assert did["another_note_does_not_stand_in_for_the_one_asked_for"] == (
        "The vault answered with another note than the one asked for.")


def test_a_lock_takes_the_links_away_too(did):
    """Mutations: the copy, the address or an open dialog left on the page behind a lock."""
    got = did["a_lock_takes_the_links_away_too"]
    assert got["cancelled"] == [None, []]                           # they closed the prompt themselves
    assert got["before"][:3] == ["secret"] * 3 and "#" in got["before"][3] and got["before"][5] == 2
    assert got["after"] == ["", "", "", "", "", 0]
    assert got["wrong"][0] is None and "This link does not open any more." in got["wrong"][1][-1][1]
    assert got["button"][0] is False
