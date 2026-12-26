"""What a person sees and is asked when their account key has a post-quantum key beside it.

``tests/js/zk_hybrid_page.js`` runs the page's own functions whole in Node: those of ``static/js/app.js`` that unlock,
set up, change, export and restore the account key, with the set-up's window (``static/js/key-set-up.js``; its drawing
is a stand-in here), ``static/js/zk-hybrid-page.js`` and the page's cryptography, against the server of
``tests/js/zk_hybrid_keys.js``. Without a running deployment. The order of the requests is
``tests/test_zk_hybrid_keys_js.py``'s.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import _page_files as pf

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
CHANGE = ["ask: Change passphrase", "ask: New passphrase", "ask: Confirm new passphrase"]
RESTORE = ["ask: Restore access", "ask: New passphrase", "ask: Confirm new passphrase"]
# The steps of the set-up's window, each time the person had something to do in one.
FIRST, EARLY, AGAIN, FINISH = "passphrase", "post-quantum choice", "post-quantum again", "post-quantum finish"
SAVED, LATER = ["file new", "file saved", "done"], ["file new", "done"]
EXPORT = "file export"
NEWER, KNOWN = "confirm: You have a newer recovery file", "confirm: Do you know your current passphrase?"
LOSS = "confirm: Restore and lose access?"
NO_HELP = ("Giving it up does not shut out somebody who has a copy of it: they can still open what it opens "
           "now.")
HAVE_FILE, GO_ON = "confirm: Do you have a recovery file?", "confirm: Go on and lose access?"
UNLOCK_AGAIN = "ask: Unlock encryption key"
REMINDER = "Your encryption key has a post-quantum key beside it. Save a new recovery file"
PLACE = "in the account menu at the top right, under Encryption key"
# With the month in letters: 1/2/2027 is two days.
DAY = r"[A-Z][a-z]{2} \d{1,2}, \d{4}"


def _run(*names) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.fail("Node.js is required: this is the web app's own code")
    # It ends by itself where something never ends, so it has no limit of its own beside every test's (pytest.ini).
    done = subprocess.run([node, str(ROOT / "tests/js/zk_hybrid_page.js")], input=json.dumps({"run": names}),
                          capture_output=True, text=True, encoding="utf-8", cwd=ROOT)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def page() -> dict:
    return _run("setUp", "unlock", "change", "restore", "exported", "window", "names", "unanswered",
                "later", "working", "finish")


def _undated(text: str) -> str:
    return re.sub(DAY, "DAY", text)


def test_no_private_key_outlives_what_it_was_opened_for(page):
    left = {f"{part}: {name}": got["left"] for part in ("setUp", "unlock", "change", "restore", "exported")
            for name, got in page[part].items() if got["left"]}
    assert left == {} and page["names"]["left"] == page["names"]["kept"] == 0


@pytest.mark.parametrize("name, steps, rows, files, acknowledged", [
    ("made at once", [FIRST, *SAVED], ["1 active"], 1, True),
    ("the answer about the key is lost", [FIRST, *SAVED], ["1 active"], 1, True),
    ("refused once", [FIRST, *SAVED], ["1 active"], 1, True),
    ("made by another tab", [FIRST, *SAVED], ["1 active"], 1, True),
    ("chosen early", [FIRST, EARLY, *SAVED], ["1 active"], 1, True),
    ("no recovery key now", [FIRST, *LATER], ["1 active"], 0, False),
    ("file not found again", [FIRST, *SAVED], ["1 active"], 1, False),
    ("not chosen", [FIRST, EARLY, *LATER], [], 0, False),
    ("off", [FIRST, *LATER], [], 0, False),
    ("older server", [FIRST, *LATER], [], 0, False),
])
def test_a_set_up_asks_for_the_new_key_only_where_there_can_be_one(page, name, steps, rows, files, acknowledged):
    got = page["setUp"][name]
    assert (got["got"], got["unlocked"], got["steps"], got["rows"]) == ("done", True, steps, rows)
    assert (len(got["files"]), got["acknowledged"], got["told"], got["corner"]) == (files, acknowledged, [], [])
    assert got["format"] == ("v2" if rows else "earlier")
    assert got["kit"] == (2 if files else None)
    # The last step names what there is and what there is not.
    parts = {"key": "done", "file": "done" if acknowledged else "given" if files else "later"}
    assert got["parts"] == (parts if name in ("off", "older server")
                            else {**parts, "post-quantum": "done" if rows else "later"})


def test_nothing_is_chosen_beforehand_and_pressing_on_without_a_choice_says_so(page):
    got = page["setUp"]["neither chosen"]
    assert got["steps"] == [FIRST, EARLY, EARLY, *LATER] and got["wrong"] == [["choice", "Choose one of the two."]]
    assert (got["rows"], got["parts"]["post-quantum"]) == ([], "later")


@pytest.mark.parametrize("name, says, begun", [
    ("without the library", "This page could not load a part it needs for encryption.", False),
    ("refused", "Not made here now.", True), ("refused at the end", "Not made here now.", True),
    ("the check of the key cannot be read", "The server's check of it could not be read.", True),
    ("the server cannot, before the key", "The vault cannot do this right now.", True),
    ("the server cannot, at the end", "The vault cannot do this right now.", True),
    ("busy for long, not made", "busy", True),
])
def test_an_account_key_stands_when_the_post_quantum_key_is_not_made_and_the_step_says_so(page, name, says, begun):
    """Why, with what is stored all the same, and a button to try again. (mutation: do not look at what the server has
    after a failure -> red.)"""
    got = page["setUp"][name]
    assert (got["got"], got["unlocked"], got["files"], got["corner"]) == ("done", True, [], [])
    assert got["steps"] == [FIRST, AGAIN, *LATER]
    assert len(got["told"]) == 1 and got["told"][0].startswith(says)
    state = {"key": "done", "file": "later", "post-quantum": "begun" if begun else "later"}
    assert (got["stands"], got["parts"]) == ([state], state)
    if not begun:
        assert (got["format"], got["rows"]) == ("earlier", []), "the newer envelope is stored for no key"


@pytest.mark.parametrize("name", ["a part does not work", "a part does not work, offered early"])
def test_a_browser_that_cannot_make_the_key_is_not_asked_to_try_again(page, name):
    """The last step says why, beside what works."""
    got = page["setUp"][name]
    assert (got["got"], got["unlocked"], got["rows"], got["format"]) == ("done", True, [], "earlier")
    assert (got["steps"], got["told"], got["corner"]) == ([FIRST, *LATER], [], [])
    assert got["parts"]["post-quantum"] == "cannot"
    assert got["why"].startswith("A part it needs does not work here, so nothing was changed.")


def test_a_key_that_was_made_though_the_answer_was_lost_is_there(page):
    got = page["setUp"]["busy for long, made"]
    assert (got["got"], got["rows"], got["steps"], got["told"]) == ("done", ["1 active"], [FIRST, *LATER], [])
    assert got["parts"]["post-quantum"] == "done"


@pytest.mark.parametrize("name, noted", [
    ("made at once", []), ("off", []), ("refused", ["pq-key-writes-off HTTP 409"]),
    ("without the library", ["library"]),
    ("a part does not work", ["cannotMake, from CRYPTO_UNAVAILABLE provider.reserved"]),
])
def test_the_console_is_told_why_a_key_was_not_made(page, name, noted):
    """In names of the program's own, which help whoever looks into it, and never a text."""
    assert page["setUp"][name]["console"] == [f"post-quantum key set-up: {what}" for what in noted]


NO_ANSWER = "The vault did not answer. Nothing is lost: press the button again."
NOT_KNOWN = "The vault did not answer, so DockVault does not know yet whether your {} key was {}."
LOOKS_FIRST = " Press the button again: it looks first."


@pytest.mark.parametrize("name, steps, told, sent, opens", [
    # The server has it: the page looks, and goes on.
    ("the answer about the account key is lost", [FIRST], [], [1, 1], "old"),
    # It has nothing: the same passphrase sends the same key again, so that a late arrival is no other one.
    ("the account key does not arrive", [FIRST, FIRST], [NO_ANSWER], [2, 1], "old"),
    ("it had not, and another passphrase is entered", [FIRST, FIRST], [NO_ANSWER], [2, 2], "new"),
    # It has the first one, which could not be seen at once: the page looks before it sends another, that one stands,
    # and the person is told.
    ("it had arrived, and another passphrase is entered", [FIRST, FIRST],
     [NOT_KNOWN.format("encryption", "set up") + LOOKS_FIRST,
      "Your encryption key was made with the passphrase you entered before this one, so that is the one to "
      f"use. You can change it {PLACE}."], [1, 1], "old"),
    # The vault said that it lost its database as it stored, and cannot tell: the same, never "not set up".
    ("it may have arrived, and another passphrase is entered", [FIRST, FIRST],
     [NOT_KNOWN.format("encryption", "set up") + LOOKS_FIRST,
      "Your encryption key was made with the passphrase you entered before this one, so that is the one to "
      f"use. You can change it {PLACE}."], [1, 1], "old"),
    # A page that something in between sent, such as a proxy's sign-in, is no answer, whatever its status says.
    ("a page in place of the account key", [FIRST, FIRST], [NO_ANSWER], [2, 1], "old"),
    ("the account key stored, and a page for an answer", [FIRST], [], [1, 1], "old"),
])
def test_an_answer_that_never_comes_makes_no_second_key_and_no_wrong_passphrase(page, name, steps, told, sent, opens):
    """(mutations: make a new pair at each try, keep the passphrase that was typed last, send before the look at the
    next press, or take any answer for the vault's -> red.)"""
    got = page["setUp"][name]
    assert (got["got"], got["unlocked"], got["steps"], got["told"]) == ("done", True, [*steps, *LATER], told)
    assert got["opensWith"] == [opens] and got["sent"] == sent


@pytest.mark.parametrize("route, sent", [("/ecc/keys/register/challenge", 1), ("/ecc/keys/register", 2)])
def test_a_busy_answer_to_the_account_keys_set_up_waits_for_the_person(page, route, sent):
    """The vault's own words are shown, and nothing is sent again before the button is pressed again: then the same key
    pair is. The page only looks, once, at whether the key is there. (mutations: go round the loop after a 503, or send
    what is not stored again after the look -> red.)"""
    got = page["setUp"][f"busy at {route}"]
    assert (got["got"], got["steps"], got["told"]) == (
        "done", [FIRST, FIRST, *LATER], ["The vault is busy with this right now. Try again in a moment."])
    assert got["opensWith"] == ["old"] and got["sent"] == [sent, 1]


NOT_KNOWN_ADDED = NOT_KNOWN.format("post-quantum", "added") + LOOKS_FIRST


@pytest.mark.parametrize("name, tries, proofs", [
    ("no answer at all, then one", 1, 1), ("no answer at all, twice, then one", 2, 1),
    ("no answer at all, locked there", 2, 1), ("no answer at all, begun and not finished", 1, 2),
])
def test_what_the_vault_did_not_say_is_not_said_either(page, name, tries, proofs):
    """Neither the last answer about the post-quantum key came nor one to the question after it: the window says that
    this is not known, lists nothing from before, and looks at the next press before it does anything. (mutations: keep
    what was known before, say "not added", or make it anew at the press without a look -> red.)"""
    got = page["setUp"][name]
    assert (got["got"], got["steps"][:1 + tries]) == ("done", [FIRST, *[AGAIN] * tries])
    assert got["told"][:tries] == [NOT_KNOWN_ADDED] * tries and len(got["told"]) == tries
    assert [one["post-quantum"] for one in got["stands"]] == ["unsure"] * tries and set(got["days"]) == {None}
    assert (got["proofs"], got["rows"], got["parts"]["post-quantum"]) == (proofs, ["1 active"], "done")


def test_whoever_goes_on_meanwhile_finds_it_as_not_known_in_the_list(page):
    got = page["setUp"]["no answer at all, then later"]
    assert (got["steps"], got["parts"]["post-quantum"]) == ([FIRST, AGAIN, *LATER], "unsure")


@pytest.mark.parametrize("name", ["no answer at all, after the file", "added on another device after the file"])
def test_a_file_from_before_a_key_the_window_did_not_see_come_is_an_old_one(page, name):
    """The list said "Everything is ready" for a file without the post-quantum key. (mutation: only a key made here
    makes it old -> red.)"""
    got = page["setUp"][name]
    assert (got["got"], len(got["files"]), got["rows"]) == ("done", 1, ["1 active"])
    assert (got["parts"]["post-quantum"], got["parts"]["file"]) == ("done", "old")


def test_a_file_made_with_the_key_before_the_window_knew_of_it_holds_it(page):
    """(mutation: every file that nobody has confirmed is an old one -> red.)"""
    got = page["setUp"]["no answer at all, the file after it"]
    assert (got["steps"], got["kit"]) == ([FIRST, AGAIN, "file new", "file saved", "done", "done"], 2)
    assert (got["parts"]["post-quantum"], got["parts"]["file"]) == ("done", "given")


def test_a_change_nobody_could_look_at_is_told_in_words_for_the_set_up(page):
    """The flows' own sentence speaks of a changed passphrase and of recovery files, and there is neither yet."""
    got = page["setUp"]["the change cannot be looked at"]
    assert got["told"] == ["DockVault could not check what was saved. Press the button again: it looks first. Your "
                           "passphrase stays the same."]
    assert (got["got"], got["steps"][:2], got["rows"], got["parts"]["file"]) == (
        "done", [FIRST, AGAIN], ["1 active"], "done")


def test_a_key_that_another_tab_set_up_meanwhile_stands(page):
    got = page["setUp"]["another tab made one"]
    assert (got["got"], got["unlocked"], got["steps"]) == ("done", False, [FIRST, EXPORT, "done"])
    assert got["told"] == ["Your encryption key was set up in another tab, with the passphrase you chose there."]
    assert got["parts"]["file"] == "unknown", "whether that tab saved a file"


def test_a_saved_file_whose_note_is_lost_is_still_good(page):
    """The step says so and tries again at the next press; the file is not made anew."""
    for name, noted in (("the note of the file is lost", False), ("the note of the file is lost once", True),
                        ("a page in place of the note of the file", True)):
        got = page["setUp"][name]
        assert (got["got"], got["steps"]) == ("done", [FIRST, "file new", "file saved", "file saved", "done"])
        assert got["told"] == ["Your recovery file is good. The vault did not answer, so DockVault does not know yet "
                               "whether it was noted that you saved it. You can press the button again."]
        assert (got["acknowledged"], len(got["files"]), got["parts"]["file"]) == (noted, 1, "done")


def test_the_file_can_be_had_once_more(page):
    got = page["setUp"]["the file once more"]
    assert (got["steps"], len(got["files"]), got["acknowledged"]) == (
        [FIRST, "file new", "file saved", "file saved", "done"], 2, True)
    assert got["told"] == ["Your browser was given the file once more."]


def test_the_page_says_which_formats_it_opens_to_the_key_routes_and_to_no_other(page):
    assert all(got["named"] for got in page["setUp"].values())
    assert page["window"]["elsewhere"] == [["/vaults", True]]


@pytest.mark.parametrize("name", ["held", "the wait goes on", "none is made", "older server"])
def test_an_unlock_with_nothing_wrong_says_nothing(page, name):
    got = page["unlock"][name]
    assert (got["got"], got["unlocked"], got["warned"], got["console"]) == ("done", True, [], 0)
    assert got["rows"] == (["1 active"] if name == "held" else [])
    assert got["writes"] == [], "a key was begun where the server makes none now"


@pytest.mark.parametrize("name", ["no post-quantum key", "a set-up broke off", "a set-up broke off before the answer"])
def test_an_unlock_makes_the_key_that_is_due_and_finishes_one_that_broke_off(page, name):
    """Without a question: the person is in the middle of something else. The recovery file is spoken of once."""
    got = page["unlock"][name]
    assert (got["got"], got["unlocked"], got["rows"], got["console"]) == ("done", True, ["1 active"], 0)
    assert got["titles"] == [] and [w[:len(REMINDER)] for w in got["warned"]] == [REMINDER]


@pytest.mark.parametrize("name, noted", [
    ("refused", 1), ("busy", 1), ("no answer about the key", 0), ("no answer about the wait", 0),
    ("no answer to the challenge", 0),
])
def test_a_key_that_cannot_be_made_at_an_unlock_leaves_the_unlock_alone(page, name, noted):
    """The unlock does not wait for it either: a server that never answers holds up nothing."""
    got = page["unlock"][name]
    assert (got["got"], got["atOnce"], got["unlocked"], got["rows"]) == ("done", True, True, [])
    assert (got["titles"], got["warned"], got["console"]) == ([], [], noted)


def test_the_missing_recovery_key_file_is_spoken_of_once_for_a_sign_in(page):
    got = page["unlock"]["no file noted, twice"]
    assert got["titles"] == [UNLOCK_AGAIN] and [w[:len(REMINDER)] for w in got["warned"]] == [REMINDER]


@pytest.mark.parametrize("name, file", [
    ("missing", "restore from the recovery file you saved on DAY."),
    ("missing, no file saved", "restore from a recovery file saved after that key was made, on DAY."),
])
def test_an_unlock_without_the_key_in_use_unlocks_and_says_where_it_is(page, name, file):
    got = page["unlock"][name]
    assert got["got"] == "done" and got["unlocked"] and len(got["warned"]) == 1
    said = _undated(got["warned"][0])
    assert "no longer holds your post-quantum key" in said and file in said
    assert "If you have no such file, change your passphrase there" in said, "the way on for whoever has none"


def test_the_next_unlock_after_a_lock_looks_again(page):
    got = page["unlock"]["missing, after a lock"]
    assert got["got"] == "done" and got["unlocked"] and len(got["warned"]) == 2 and got["left"] == 0


@pytest.mark.parametrize("operation", ["setUp", "setUp, held back", "unlock", "change", "exported", "restore"])
def test_without_a_post_quantum_key_no_answer_about_one_changes_anything(page, operation):
    """A question the server need not know of ends and says nothing, whatever comes back: every operation goes as on a
    server that never heard of such keys. One that never comes holds up nothing."""
    got = {name.split(": ")[1]: got for name, got in page["unanswered"].items() if name.startswith(f"{operation}: ")
           and "without" not in name and "newer server" not in name and "somebody" not in name}
    assert len(got) == (11 if operation == "restore" else 9)
    here = got.pop("none here")
    assert (here["got"], here["warned"], here["waits"], here["releases"], here["format"], here["console"]) == (
        "done", [], [], 0, "earlier", 0)
    # The set-up's window looks for the key again at each step, and notes in the console why it could not.
    window = bool(here["steps"])
    apart = {"asked": 1, **({"console": 0, "waits": []} if window else {})}
    for name, other in got.items():
        assert {**other, **apart} == {**here, **apart}, name
        assert other["asked"] <= (6 if window else 2), name


UNKNOWN = "DockVault could not find out about your post-quantum key, so nothing was changed."
NOT_KNOWN_YET = "Your account has a post-quantum key, and this page does not know of it yet. Nothing was changed."


@pytest.mark.parametrize("operation", ["change", "exported", "restore"])
def test_a_key_that_is_there_is_never_dropped_for_want_of_an_answer(page, operation):
    """The stored key says that there is one, or the server does when an older form is about to replace it."""
    ways = {name.split(": ")[1]: name for name in page["unanswered"] if name.startswith(f"{operation}, has one: ")
            and "without" not in name}
    assert len(ways) == 8
    for how, name in ways.items():
        got = page["unanswered"][name]
        if operation == "exported":     # in the window, whose step it is again; "never ends": it waits for the server
            assert (got["got"], got["warned"]) == ("never ends" if how == "no answer" else "done", []), name
            assert [text[:len(UNKNOWN)] for text in got["told"]] == [UNKNOWN] * (how != "no answer"), name
        elif how != "no answer":
            assert got["got"].startswith(UNKNOWN), name
            assert got["warned"] == ["The server is busy. Trying again."] * (2 if how == "busy for a moment" else 0)
        assert (got["same"], got["rows"], got["titles"], got["files"]) == (True, ["1 active"], [], 0), name
        alone = page["unanswered"][name.replace("has one", "has one, alone")]
        assert (alone["same"], alone["rows"]) == (True, ["1 active"]), name
        assert operation == "exported" or alone["got"].startswith(NOT_KNOWN_YET), name


@pytest.mark.parametrize("answer", ["refused by a firewall", "busy", "cannot", "no answer"])
def test_a_restore_while_the_stored_key_is_held_back_does_not_hang_on_the_question_about_another(page, answer):
    """Forgotten passphrase, new sign-in details, a recovery file: the way back is not closed by a question whose
    answer the server gives itself when it stores the key. It refuses the file that would lose a post-quantum key."""
    got = page["restore"][f"early file, held back, {answer}"]
    assert (got["got"], got["titles"], got["rows"], got["format"]) == ("done", RESTORE, [], "earlier")
    assert (got["opensWithNew"], got["warned"], got["releases"]) == (True, [], 0)
    has = page["restore"][f"early file, held back, has one, {answer}"]
    assert has["got"].startswith(NOT_KNOWN_YET), "never without a word about what is there"
    assert (has["same"], has["rows"], has["format"]) == (True, ["1 active"], "v2")


@pytest.mark.parametrize("name", ["early file, no post-quantum key, the question fails",
                                  "early file, no post-quantum key, server known",
                                  "early file, the stored key never comes"])
def test_a_restore_names_what_it_replaces_and_waits_for_nothing(page, name):
    got = page["restore"][name]
    assert (got["got"], got["titles"], got["format"], got["opensWithNew"]) == ("done", RESTORE, "earlier", True)


@pytest.mark.parametrize("flow, titles", [("change", CHANGE), ("restore", RESTORE)])
@pytest.mark.parametrize("name, says", [
    ("no second factor given", "This action needs an extra confirmation."),
    ("no second factor to give", "This asks for two-factor authentication."),
])
def test_a_second_factor_not_given_is_said_as_it_is(page, flow, titles, name, says):
    """Nothing was stored, so nothing is said to be in doubt."""
    got = page[flow][name]
    assert says in got["got"] and "could not check" not in got["got"]
    assert (got["titles"], got["same"], got["rows"], got["opensWithNew"]) == (titles, True, ["1 active"], False)


CANNOT = "The vault cannot do this right now."


@pytest.mark.parametrize("name, asked", [("the server cannot list the keys", 0), ("the server cannot store it", 3)])
def test_a_server_that_cannot_encrypt_is_not_said_to_be_busy(page, name, asked):
    got = page["change"][name]
    assert (got["got"], got["titles"], got["same"]) == (CANNOT, CHANGE[:asked], True)
    assert (got["waits"], got["warned"]) == ([], []), "sent once"


@pytest.mark.parametrize("name, written", [("none is made any more", 1), ("one is made later", 1),
                                           ("the server cannot", 1),
                                           ("refused for no reason given", 3)])
def test_a_server_that_makes_no_new_key_is_not_tried_at_every_unlock(page, name, written):
    """Each try writes the stored key anew, and the writes of a quarter of an hour are counted."""
    got = page["unlock"][f"{name}, three times"]
    assert (got["got"], got["unlocked"], got["rows"], got["warned"]) == ("done", True, [], [])
    assert got["writes"].count("PUT /ecc/keys/private") == written


def test_a_page_that_cannot_finish_a_key_begins_none_and_says_so_once(page):
    got = page["unlock"]["a part does not work, three times"]
    assert (got["got"], got["unlocked"], got["rows"], got["writes"], got["format"]) == ("done", True, [], [], "earlier")
    assert got["warned"] == ["DockVault could not make your post-quantum key. A part it needs does not work here, so "
                             "nothing was changed. Try another browser, or ask your administrator to update DockVault. "
                             "Your encryption key works as before."]


def test_no_file_is_saved_that_lacks_a_key_made_meanwhile(page):
    """(mutation: do not look at the stored key again before the file is made -> red.)"""
    got = page["exported"]["made meanwhile, after it is read"]
    assert got["told"] == ["Your encryption key was changed meanwhile, so no recovery file was saved. Try again."]
    assert (got["got"], got["files"], got["steps"]) == ("done", 0, [EXPORT, EXPORT])
    holds = page["exported"]["made meanwhile, before it is read"]
    assert (holds["files"], holds["kit"], holds["told"]) == (1, 2, [])
    same = page["exported"]["nothing made meanwhile"]
    assert (same["got"], same["files"], same["kit"]) == ("done", 1, 1)
    # A server that knows no such keys can have none made meanwhile, and is not asked twice.
    assert page["exported"]["older server"]["looks"] == 1


def test_a_changed_passphrase_says_which_ways_to_unlock_went_with_it(page):
    got = page["change"]["another way to unlock goes"]
    assert (got["got"], got["titles"], got["opensWithNew"]) == ("done", CHANGE, True)
    assert got["warned"] == ["Other ways to unlock your key went with the old passphrase. Set them up again."]


def test_what_goes_on_beside_an_unlock_waits_without_a_word(page):
    got = page["unlock"]["busy for a moment"]
    assert (got["rows"], [w[:len(REMINDER)] for w in got["warned"]]) == (["1 active"], [REMINDER])


def test_a_key_another_tab_finished_first_still_asks_for_a_file(page):
    got = page["unlock"]["another tab finishes it first"]
    assert (got["rows"], got["writes"]) == (["1 active"], [])
    assert [w[:len(REMINDER)] for w in got["warned"]] == [REMINDER]


def test_an_early_file_is_not_restored_over_a_key_nobody_could_ask_about(page):
    names = [name for name in page["unanswered"] if name.startswith("restore, has one, early file: ")]
    assert len(names) == 7
    for name in names:
        got = page["unanswered"][name]
        assert got["got"].startswith(UNKNOWN) and got["same"] and got["titles"] == RESTORE[:1], name


@pytest.mark.parametrize("lacks", ["page", "keys"])
def test_a_page_without_one_of_the_two_files_needs_it_only_for_such_a_key(page, lacks):
    for operation in ("setUp", "unlock", "change", "exported", "restore"):
        got = page["unanswered"][f"{operation}: without {lacks}"]
        same = page["unanswered"][f"{operation}: none here"]
        assert {**got, "asked": 0} == {**same, "asked": 0}, operation
        if operation != "setUp":
            got = page["unanswered"][f"{operation}, has one: without {lacks}"]
            said = got["told"] if operation == "exported" else [got["got"]]
            assert said == ["Part of this page did not load, and your encryption key needs it. Reload the "
                            "page."], operation
            assert (got["titles"], got["same"], got["files"], got["unlocked"]) == ([], True, 0, False)
    assert page["unanswered"][f"setUp: without {lacks}, newer server"]["got"] == "done"
    assert page["unanswered"][f"window: without {lacks}"] == "done"


@pytest.mark.parametrize("name", ["setUp, held back: newer server", "setUp, held back: newer server, offered"])
def test_a_first_key_asks_for_no_code_and_warns_of_nothing(page, name):
    """After an administrator changed the sign-in details the server holds the key back for a while."""
    got = page["unanswered"][name]
    assert (got["got"], got["releases"], got["warned"], got["rows"], got["unlocked"]) == ("done", 0, [], [], True)
    assert (got["steps"], got["titles"], got["told"]) == ([FIRST, *LATER], [], [])


def test_the_server_is_asked_once_in_a_sign_in(page):
    """At the first unlock, not at the next one after a lock, and again for whoever signs in then."""
    assert page["unanswered"]["counts"] == [1, 1, 2]


def test_the_key_of_somebody_else_is_not_kept(page):
    got = page["unanswered"]["unlock: the key of somebody else"]
    assert "does not match this account" in got["got"] and not got["unlocked"]


@pytest.mark.parametrize("flow, name", [
    ("change", "changed"), ("change", "no post-quantum key"), ("restore", "newest file"),
    ("restore", "early file, no post-quantum key"),
])
def test_the_key_kept_after_a_new_passphrase_locks_when_idle_and_no_script_can_read_it(page, flow, name):
    got = page[flow][name]
    assert (got["unlocked"], got["script"], got["armed"]) == (True, False, 1)


def test_a_key_that_could_not_be_looked_for_is_not_said_to_be_missing(page):
    got = page["unlock"]["the list does not come"]
    assert (got["got"], got["unlocked"], got["warned"], got["console"]) == ("done", True, [], 1)


def test_an_unlock_with_a_wrong_passphrase_says_so(page):
    got = page["unlock"]["wrong passphrase"]
    assert got["got"].startswith("Incorrect passphrase") and not got["unlocked"]


@pytest.mark.parametrize("name, fmt, releases", [
    ("changed", "v2", 0), ("held back", "v2", 1), ("busy for a moment", "v2", 0),
    ("no post-quantum key", "earlier", 0), ("no post-quantum key, older server", "earlier", 0),
])
def test_a_changed_passphrase(page, name, fmt, releases):
    got = page["change"][name]
    assert (got["got"], got["titles"], got["format"], got["releases"]) == ("done", CHANGE, fmt, releases)
    assert got["opensWithNew"] and got["unlocked"]
    busy = name == "busy for a moment"
    assert got["waits"] == ([7000] if busy else []), "the wait the server asked for"
    assert got["warned"] == (["The server is busy. Trying again."] if busy else []), "said while it waits"


def test_a_key_given_up_is_no_hindrance_to_the_next_change(page):
    """The server lists the new key alone."""
    got = page["change"]["again after a key was given up"]
    assert (got["got"], got["titles"], got["rows"]) == ("done", CHANGE, ["1 retired", "2 active"])
    assert got["opensWithNew"] and got["unlocked"]


def test_a_lock_is_not_the_end_of_the_pages_flows(page):
    got = page["change"]["after a lock"]
    assert (got["got"], got["titles"], got["opensWithNew"], got["left"]) == ("done", CHANGE, True, 0)


@pytest.mark.parametrize("flow, name, titles", [
    ("change", "no post-quantum key, changed elsewhere meanwhile", CHANGE),
    ("restore", "early file, no post-quantum key, changed elsewhere meanwhile", RESTORE),
])
def test_an_older_key_changed_elsewhere_meanwhile_is_not_written_over(page, flow, name, titles):
    got = page[flow][name]
    assert (got["got"], got["titles"]) == ("envelope-changed", titles)
    assert not got["opensWithNew"] and not got["unlocked"]


@pytest.mark.parametrize("name, says, asked", [
    ("wrong passphrase", "Incorrect current passphrase", 1),
    ("cancelled", "Cancelled.", 2),
    ("locked meanwhile", "Your encryption key was locked before this was finished.", 3),
    ("a request it could not read", "This page sent a request the server could not read.", 3),
    ("older server", "Your encryption key was saved by a newer version of DockVault", 0),
])
def test_a_passphrase_that_is_not_changed(page, name, says, asked):
    got = page["change"][name]
    assert got["got"].startswith(says) and got["titles"] == CHANGE[:asked]
    assert got["same"] and not got["opensWithNew"] and not got["unlocked"]


SHORT = "The passphrase is too short."
DIFFERENTLY = "The two entries do not match. Enter the passphrase again."
THE_SAME = "The passphrase must be different from the one you have now."
ASKED, ONCE_MORE = CHANGE[1:]


@pytest.mark.parametrize("name, questions, reasons", [
    ("refused by the rule", [ASKED, ASKED, ONCE_MORE], [SHORT]),
    ("the same passphrase", [ASKED, ASKED, ONCE_MORE], [THE_SAME]),
    ("typed differently", [ASKED, ONCE_MORE, ASKED, ONCE_MORE], [DIFFERENTLY]),
    ("three times", [ASKED, ASKED, ASKED, ASKED, ONCE_MORE, ASKED, ONCE_MORE],
     [SHORT, SHORT, THE_SAME, DIFFERENTLY]),
])
def test_a_new_passphrase_that_will_not_do_is_asked_for_again_with_the_reason(page, name, questions, reasons):
    """The window comes back; the person does not begin all over. An empty field, as after a double click, leaves the
    reason as it is. (mutation: end it at the first bad entry -> red.)"""
    got = page["change"][name]
    assert (got["got"], got["titles"]) == ("done", [CHANGE[0], *questions])
    assert got["again"] == [["New passphrase", why] for why in reasons]
    assert got["opensWithNew"] and got["unlocked"] and got["warned"] == []


@pytest.mark.parametrize("name, questions", [
    ("refused by the rule", [ASKED, ASKED]), ("the same passphrase", [ASKED, ASKED]),
    ("typed differently", [ASKED, ONCE_MORE, ASKED]),
])
def test_cancel_in_the_window_that_came_back_changes_nothing(page, name, questions):
    got = page["change"][f"{name}, then cancelled"]
    assert (got["got"], got["titles"]) == ("Cancelled.", [CHANGE[0], *questions])
    assert got["same"] and not got["opensWithNew"] and not got["unlocked"] and got["warned"] == []


@pytest.mark.parametrize("name, wrong", [
    ("refused by the rule", ["new", SHORT]), ("typed differently", ["again", "The two entries are not the same."]),
])
def test_the_first_set_up_asks_again_too(page, name, wrong):
    """The reason stands under its field, and nothing in the corner."""
    got = page["setUp"][name]
    assert (got["got"], got["unlocked"], got["steps"]) == ("done", True, [FIRST, FIRST, *LATER])
    assert (got["wrong"], got["told"], got["corner"]) == ([wrong], [], [])
    left = page["setUp"]["refused by the rule, then cancelled"]
    assert (left["got"], left["unlocked"], left["steps"]) == ("done", False, [FIRST] * 2)
    assert (left["format"], left["told"], left["corner"]) == (None, [], []), "a key was stored, or something said"


THE_SAME_TWICE = ["new", "The recovery passphrase must be different from your encryption passphrase."]


def test_a_set_up_does_not_end_without_a_file_because_a_passphrase_was_used_twice(page):
    """The file is the only way back."""
    got = page["setUp"]["one passphrase for both"]
    assert (got["got"], got["steps"], got["wrong"]) == ("done", [FIRST, "file new", *SAVED], [THE_SAME_TWICE])
    assert (len(got["files"]), got["acknowledged"], got["corner"]) == (1, True, [])


def test_whoever_ends_a_set_up_without_a_file_sees_that_none_is_saved(page):
    got = page["setUp"]["one passphrase for both, then later"]
    assert (got["got"], got["unlocked"], got["rows"], got["files"]) == ("done", True, ["1 active"], [])
    assert (got["steps"], got["parts"]["file"], got["corner"]) == ([FIRST, "file new", *LATER], "later", [])


def test_a_passphrase_is_changed_without_the_post_quantum_key_only_after_both_questions(page):
    """The way on for a person whose stored key lacks the key in use and who has no file with it."""
    got = page["change"]["key in use missing, goes on"]
    assert (got["got"], got["rows"], got["format"]) == ("done", ["1 retired", "2 active"], "v2")
    # The new key is made, and the window asks for a file that holds it.
    assert (got["titles"], got["steps"]) == ([CHANGE[0], HAVE_FILE, GO_ON, *CHANGE[1:]], SAVED)
    assert got["opensWithNew"] and got["unlocked"]
    first, second = (_undated(text) for text in got["read"][:2])
    assert "saved after that key was made, on DAY, holds it. If you have one, cancel and restore from it." in first
    assert NO_HELP in first
    assert second.startswith("Your stored encryption key does not hold your post-quantum key.")
    assert second.endswith("This cannot be undone. [LOSE ACCESS] <Go on anyway>")
    for name, titles in (("has a file", [CHANGE[0], HAVE_FILE]), ("not confirmed", [CHANGE[0], HAVE_FILE, GO_ON])):
        got = page["change"][f"key in use missing, {name}"]
        assert (got["got"], got["titles"], got["same"], got["rows"]) == ("Cancelled.", titles, True, ["1 active"])


@pytest.mark.parametrize("name, titles, rows, fmt", [
    ("newest file", RESTORE, ["1 active"], "v2"),
    ("while the stored key is held back", RESTORE, ["1 active"], "v2"),
    ("stored key damaged", RESTORE, ["1 active"], "v2"),
    ("early file, no post-quantum key", RESTORE, [], "earlier"),
    ("early file, no post-quantum key, held back", RESTORE, [], "earlier"),
    ("early file, older server", RESTORE, [], "earlier"),
    ("early file, older server, held back", RESTORE, [], "earlier"),
    ("early file, given up", [RESTORE[0], NEWER, KNOWN, LOSS, *RESTORE[1:]], ["1 retired", "2 active"], "v2"),
])
def test_a_restore(page, name, titles, rows, fmt):
    got = page["restore"][name]
    assert (got["got"], got["titles"], got["rows"], got["format"]) == ("done", titles, rows, fmt)
    assert got["steps"] == (SAVED if name == "early file, given up" else []), "the window is for a new key alone"
    assert got["opensWithNew"] and got["unlocked"] and got["warned"] == [] and got["releases"] == 0


@pytest.mark.parametrize("state", ["waiting", "off"])
def test_a_restore_where_the_server_never_knew_the_files_post_quantum_key(page, state):
    got = page["restore"][f"newest file, a key the server never knew, {state}"]
    assert (got["got"], got["titles"], got["rows"], got["format"]) == ("done", RESTORE, [], "earlier")
    assert got["opensWithNew"] and got["unlocked"] and len(got["warned"]) == 1
    assert "was left out: this server does not know it. Keep the file." in str(got["warned"][0])


def test_the_same_person_later_gets_a_key_of_their_own_and_the_old_file_still_restores(page):
    """Once the server makes such keys. The file is never called broken, invalid or somebody else's."""
    later = page["later"]
    assert [(name, got["got"], got["rows"], got["format"]) for name, got in later.items()] == [
        ("restored", "done", [], "earlier"), ("back", "done", ["1 active"], "v2"),
        ("again", "done", ["1 active"], "v2"),
        ("sameFile", "done", ["1 retired", "2 active"], "v2"), ("end", "done", ["1 retired", "2 active"], "v2")]
    assert all(got["unlocked"] and got["left"] == 0 and got["console"] == 0 for got in later.values())
    # Nothing is asked at an unlock, and of the file only what a file from before the key is always asked.
    assert later["back"]["titles"] == later["end"]["titles"] == ["ask: Unlock encryption key"]
    assert later["sameFile"]["titles"] == [RESTORE[0], KNOWN, *RESTORE[1:]]
    assert [got["steps"] for got in later.values()] == [[], [], [], LATER, []]
    said = " ".join(text for got in later.values() for text in got["said"])
    assert "a file from before that key was made does not hold it" in said
    assert not re.search(r"corrupt|invalid|damaged|not a valid|different account|does not match|could not", said), said


@pytest.mark.parametrize("name, titles", [
    ("early file, newer one is there", [RESTORE[0], NEWER]),
    ("early file, passphrase known", [RESTORE[0], NEWER, KNOWN]),
    ("early file, not confirmed", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("one link alone", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("no file in what is lost", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("a whole vault without a file", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("one file", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("not counted anywhere", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("counted in part", [RESTORE[0], NEWER, KNOWN, LOSS]),
])
def test_a_restore_that_would_give_a_key_up_stops_at_any_answer_that_is_not_yes(page, name, titles):
    got = page["restore"][name]
    assert (got["got"], got["titles"], got["same"], got["rows"]) == ("Cancelled.", titles, True, ["1 active"])


def test_giving_a_key_up_is_not_said_to_shut_anybody_out(page):
    assert NO_HELP in page["restore"]["early file, passphrase known"]["known"]


def test_the_recovery_passphrase_does_not_become_the_passphrase_of_the_key(page):
    got = page["restore"]["the recovery passphrase again"]
    assert got["again"] == [["New passphrase", "The passphrase must be different from your recovery passphrase."]]
    assert (got["got"], got["titles"], got["opensWithNew"]) == ("done", [*RESTORE[:2], *RESTORE[1:]], True)


def test_what_is_lost_is_named_and_must_be_typed(page):
    """With the way to lose nothing first: which files hold the key."""
    said = {name: _undated(got["asked"]) for name, got in page["restore"].items() if got.get("asked")}
    starts = ("This recovery file does not hold your post-quantum key. The recovery file you saved on DAY does. Any "
              "recovery file saved after that key was made, on DAY, holds it. Look for one first: with it you "
              "lose nothing. If you go on, ")
    ends = " This cannot be undone. [LOSE ACCESS] <Restore anyway>"
    assert said["early file, not confirmed"] == (
        starts + "you lose for good what is in: Papers (all of it); Photos (a part of it); a vault without a name "
        "(all of it). 15 files may be lost for everybody, because DockVault knows of no other manager of the vault "
        "who can open them: 12 in Papers; 3 in a vault without a name. 2 saved link addresses can no longer be "
        "shown." + ends)
    assert said["no file in what is lost"] == (
        starts + "you lose for good what is in: Photos (a part of it). There are no files in what you would "
        "lose." + ends)
    assert said["a whole vault without a file"] == (
        starts + "you lose for good what is in: Papers (all of it). There are no files in what you would lose." + ends)
    assert said["one file"] == (
        starts + "you lose for good what is in: Papers (all of it). 1 file may be lost for everybody, because "
        "DockVault knows of no other manager of the vault who can open it: 1 in Papers." + ends)
    # Other members, whom the server does not count, may be able to open what is lost.
    assert not [one for one in said.values() if "nobody else can" in one or "omebody else can" in one]
    assert said["not counted anywhere"] == (
        starts + "you lose for good what is in: Papers (all of it). DockVault could not count the files in: "
        "Papers." + ends)
    assert said["counted in part"] == (
        starts + "you lose for good what is in: Papers (all of it); Photos (a part of it); a vault without a name "
        "(all of it); a vault this page has no name for (all of it). 14 files may be lost for everybody, because "
        "DockVault knows of no other manager of the vault who can open them: 12 in Papers; 2 in a vault this page has "
        "no name for. DockVault could not count the files in: Photos; a vault without a name." + ends)
    assert said["one link alone"] == starts + "1 saved link address can no longer be shown." + ends


def test_a_sealed_name_is_opened_for_the_question_and_what_cannot_be_opened_is_described(page):
    """The page's key is locked at a restore. The one from the file still opens the names of the older vaults."""
    got = page["names"]
    assert got["got"] == "Cancelled."
    said = _undated(got["read"][-1])
    assert said.count("Papers (all of it); Family (a part of it); Box 7, made on DAY, 5 MB (all of it); a vault made "
                      "on DAY, 5 MB (a part of it); Shared (all of it); a vault this page has no name for (a part of "
                      "it).") == 1
    assert "4 in Papers; 2 in Box 7." in said and "the files in: a vault made on DAY." in said
    assert "Secret" not in said, "a name nobody gave this page the key to"


def test_every_question_before_a_loss_says_which_files_avert_it(page):
    """Finding one is cheaper than anything that follows, so it is said each time and with the date."""
    newer, known, loss = (_undated(text) for text in page["names"]["read"])
    assert "You saved a newer recovery file on DAY." in newer and "restore from the newer file" in newer
    for text in (known, loss, _undated(page["change"]["key in use missing, has a file"]["read"][0])):
        assert "Any recovery file saved after that key was made, on DAY, holds it." in text


def test_a_newer_file_is_not_taken_by_an_older_server(page):
    got = page["restore"]["newest file, older server"]
    assert got["got"].startswith("This recovery file was written by a newer version") and got["same"]
    assert got["titles"] == []


@pytest.mark.parametrize("name, kit, acknowledged, file", [
    ("saved", 2, True, "done"), ("held back", 2, True, "done"), ("not saved", 2, False, "given"),
    ("no post-quantum key", 1, False, "done"), ("older server", 1, False, "done"),
    ("key in use missing", 2, False, "old"),
])
def test_an_exported_recovery_key(page, name, kit, acknowledged, file):
    got = page["exported"][name]
    assert (got["got"], got["steps"], got["files"]) == ("done", [EXPORT, "file saved", "done"], 1)
    assert (got["kit"], got["acknowledged"], got["parts"]["file"], got["warned"]) == (kit, acknowledged, file, [])
    assert [w[:59] for w in got["told"]] == (
        ["This recovery file does not hold your post-quantum key, bec"] if name == "key in use missing" else [])


@pytest.mark.parametrize("name, wrong", [
    ("one passphrase for both", [THE_SAME_TWICE]),
    ("wrong passphrase", [["current", "This is not your encryption passphrase. Try again."]]),
    ("wrong passphrase, no post-quantum key", [["current", "This is not your encryption passphrase. Try again."]]),
])
def test_an_export_asks_again_in_its_step(page, name, wrong):
    """A recovery key never has the passphrase of the key itself: whoever learned the one would have the other, and a
    passphrase that is forgotten would lose both."""
    got = page["exported"][name]
    assert (got["got"], got["steps"], got["files"]) == ("done", [EXPORT, EXPORT, "file saved", "done"], 1)
    assert (got["wrong"], got["told"], got["warned"]) == (wrong, [], [])


def test_an_export_with_nothing_entered_names_each_field_and_one_put_off_leaves_nothing(page):
    empty, later = page["exported"]["nothing entered"], page["exported"]["not now"]
    assert empty["wrong"] == [["current", "Enter your encryption passphrase."],
                              ["new", "The recovery passphrase is too short."]]
    assert (later["got"], later["steps"], later["files"], later["warned"]) == ("done", [EXPORT], 0, [])


def test_what_the_key_window_says(page):
    said = page["window"]
    assert said["set"], "the badge, or a gap where nothing is said"
    assert said["in use"] == ["Your post-quantum key is active."]
    assert said["no file saved"][1:] == [
        "Save a recovery file: one from before this key was made does not hold it."]
    assert said["waiting"] == said["not begun"] == said["older server"] == said["no answer"] == []


def test_the_key_window_says_when_the_key_comes_by_itself_above_the_button_that_adds_it_now(page):
    """(mutation: "Your post-quantum key can be made on ..." above "Add it now" again -> red.)"""
    now = " If you use only the browser, you can add it now."
    said = page["window"]
    assert said["offered"] == [
        "DockVault adds your post-quantum key by itself, on Jan 24, 2027 at the earliest." + now, "Add it now"]
    assert said["offered, no day yet"] == ["DockVault adds your post-quantum key by itself later." + now, "Add it now"]


WORKING = "Adding your post-quantum key. This takes a few seconds."
STANDS = "Your encryption key is set up and active."


def _made(got, first):
    """What the window says from the event ``first`` to the last request of the key's making, and before and after."""
    at = [event for event, *_ in got["seen"]]
    begin, end = at.index(first), at.index("POST /ecc/keys/hybrid/pop") + 1
    return got["seen"][begin:end], got["seen"][:begin], got["seen"][end:]


@pytest.mark.parametrize("name, first", [("chosen", "POST /ecc/account/challenge"),
                                         ("due already", "POST /ecc/keys/private/challenge")])
def test_the_key_window_says_that_a_key_is_being_made(page, name, first):
    """From the press on, or from where a key that is due is begun, until the next question: that, to a screen reader
    too, and no button to set a key up."""
    got = page["working"][name]
    made, before, after = _made(got, first)
    since = next(i for i, (_, said, *_) in enumerate(before) if said == [WORKING])
    if name == "chosen":
        pressed = [event for event, *_ in before].index(f"step: {EARLY}") + 1
        # Before it, at most the end of the look the window had begun when the question came.
        assert {event for event, *_ in before[pressed:since]} <= {"GET /ecc/keys/hybrid", "GET /ecc/keys/envelope-wait"}
    else:
        assert "POST /ecc/keys/register" in [event for event, *_ in before[:since]], "the account key comes first"
    made, before = before[since:] + made, before[:since]
    assert len(made) > 5, "it is said from the beginning"
    assert [said for _, said, *_ in made] == [[WORKING]] * len(made)
    assert [(roles, button) for *_, roles, button in made] == [(["status"], "none")] * len(made)
    assert "step: file new" in [event for event, *_ in after]
    assert all(WORKING not in said for _, said, *_ in before)
    # Once the key is made the window asks what is so now. It keeps its words until it has the whole answer: emptied for
    # that moment, it shrank and grew again under the pointer.
    asks = {"GET /ecc/keys/public", "GET /ecc/keys/hybrid", "GET /ecc/keys/envelope-wait"}
    kept = [event for event, said, *_ in after if said == [WORKING]]
    assert asks <= set(kept) <= asks | {"step: file new"} and len(kept) == len(set(kept)), kept
    assert [said for _, said, *_ in after[len(kept):]] == [[STANDS]] * (len(after) - len(kept)), "and then the answer"
    assert (got["got"], got["end"], got["rows"], got["warned"]) == ("done", [STANDS], ["1 active"], [])


@pytest.mark.parametrize("name", ["opened again", "opened at the question"])
def test_the_key_window_says_it_when_it_is_opened_while_a_key_is_being_made(page, name):
    """Also where the window asked for the key's status before the work began and gets the answer in the middle."""
    got = page["working"][name]
    made, _, after = _made(got, "POST /ecc/account/statements")
    assert "GET /ecc/keys/public" in [event for event, *_ in made] and "step: file new" in [
        event for event, *_ in after]
    assert [said for _, said, *_ in made] == [[WORKING]] * len(made)
    assert (got["end"], got["rows"]) == ([STANDS], ["1 active"])


@pytest.mark.parametrize("name, says, rows", [
    ("refused", "Not made here now.", []), ("the choice is refused", "Not taken now.", []),
    ("no answer at the end", "busy", ["1 pending-pop"]),
])
def test_after_a_key_that_was_not_made_the_window_says_what_is_true(page, name, says, rows):
    """The encryption key stands, and the post-quantum key comes later."""
    got = page["working"][name]
    assert any(said == [WORKING] for _, said, *_ in got["seen"])
    assert (got["got"], got["end"], got["rows"], got["warned"]) == ("done", [STANDS], rows, [])
    assert got["told"] == [says], "in the set-up's own window"


@pytest.mark.parametrize("name", ["not chosen", "off", "older server"])
def test_the_key_window_says_nothing_of_a_key_that_is_not_made(page, name):
    got = page["working"][name]
    assert got["seen"] and all(WORKING not in said for _, said, *_ in got["seen"])
    assert (got["got"], got["end"], got["rows"], got["warned"]) == ("done", [STANDS], [], [])
    if name == "not chosen":   # what the window itself asks, and nothing for a key that comes later
        asked = [event for event, *_ in got["seen"]]
        assert set(asked[asked.index(f"step: {EARLY}") + 1:]) == {
            "GET /ecc/keys/public", "GET /ecc/keys/hybrid", "GET /ecc/keys/envelope-wait",
            *(f"step: {step}" for step in LATER)}


def test_the_key_window_says_it_to_the_person_who_waits_and_to_nobody_else(page):
    """Not to the next person on the tab, and not where an unlock makes the key beside the person's work."""
    assert page["working"]["somebodyElse"] == [STANDS]
    unlock = page["working"]["unlock"]
    assert (unlock["said"], unlock["rows"]) == ([[STANDS]], ["1 active"])


ACTIVE = "Your post-quantum key is active."
SAVE_ONE = "Save a recovery file: one from before this key was made does not hold it."
NOT_FINISHED = ["Your post-quantum key is not finished yet. Your encryption key works as before.", "Finish it now"]


def test_the_key_window_offers_to_finish_a_key_that_was_begun(page):
    """(mutation: say nothing for a stored key in the newer format -> red.)"""
    assert page["window"]["not finished"] == NOT_FINISHED


def test_the_key_window_offers_nothing_while_an_unlock_finishes_the_key(page):
    """And says by itself that it is there, in a window whose top stays. (mutations: do not ask whether an unlock is at
    it, do not write the line again after it, or do not hold the window's top before that -> red.)"""
    adding = ["DockVault is adding your post-quantum key now. This takes a few seconds."]
    assert page["working"]["unlock"]["lines"] == [adding, [ACTIVE, SAVE_ONE]]
    assert adding in page["working"]["unlock"]["held"]


@pytest.mark.parametrize("name, says, steps", [
    ("finished", [ACTIVE], [FINISH, *SAVED]), ("held back", [ACTIVE], [FINISH, *SAVED]),
    ("no recovery key now", [ACTIVE, SAVE_ONE], [FINISH, "file new"]),
    ("finished in another tab meanwhile", [ACTIVE, SAVE_ONE], [FINISH, "file new"]),
    ("wrong passphrase, then right", [ACTIVE, SAVE_ONE], [FINISH, FINISH, "file new"]),
])
def test_the_button_opens_the_set_up_at_that_step_and_the_passphrase_finishes_the_key(page, name, says, steps):
    """The server may hold the stored key back until its code is entered: asked for first."""
    got = page["finish"][name]
    assert (got["got"], got["rows"], got["warned"], got["left"]) == (None, ["1 active"], [], 0)
    assert (got["says"], got["files"], got["steps"], got["titles"]) == (says, SAVED[1] in steps, steps, [])
    assert got["releases"] == (name == "held back")
    # The step stands there while the work goes on, with the steps before and after it.
    assert got["busy"][0] == FINISH and got["first"] == ["passphrase", "post-quantum", "file", "done"]


@pytest.mark.parametrize("name, wrong, told, noted", [
    ("wrong passphrase", [["current", "This is not your encryption passphrase. Try again."]], [],
     "elsewhere, from AUTH_FAILED"),
    ("refused again", [], ["Forbidden"], "HTTP 403"),
    ("no answer again", [], [NO_ANSWER], "TypeError"),
    ("the stored key does not come", [], [NO_ANSWER], "HTTP 500"),
])
def test_where_the_button_does_not_finish_the_key_the_step_says_why_and_the_person_may_try_again(
        page, name, wrong, told, noted):
    """(mutations: tell a wrong passphrase as a change in another tab, or leave the button as it was -> red.)"""
    got = page["finish"][name]
    assert (got["rows"], got["same"], got["says"], got["again"]) == (["1 pending-pop"], True, NOT_FINISHED, True)
    assert (got["steps"], got["wrong"], got["told"], got["warned"]) == ([FINISH, FINISH], wrong, told, [])
    assert len(got["console"]) == 1 and got["console"][0].startswith(f"post-quantum key set-up: {noted}")


@pytest.mark.parametrize("name, steps, wrong, told", [
    ("later", [FINISH], [], []),
    ("nothing entered", [FINISH, FINISH], [["current", "Enter your encryption passphrase."]], []),
    ("locked at the field", [FINISH, FINISH], [], ["Your encryption key was locked. Enter your passphrase to go on."]),
])
def test_the_button_is_there_again_when_the_person_does_not_give_the_passphrase(page, name, steps, wrong, told):
    got = page["finish"][name]
    assert (got["steps"], got["wrong"], got["told"], got["warned"], got["console"]) == (steps, wrong, told, [], [])
    assert (got["rows"], got["same"], got["says"], got["again"]) == (["1 pending-pop"], True, NOT_FINISHED, True)


def test_the_key_window_opened_twice_at_once_says_everything_once(page):
    """The badge and the line about the post-quantum key, and the fingerprint between them where there is one."""
    assert page["working"]["twice"] == [2, 3]


@pytest.mark.parametrize("name, least, uses", [("setUp", 54, 38), ("unlock", 4, 6), ("finish", 15, 19),
                                               ("finishNow", 34, 22),
                                               ("change", 19, 18), ("goOn", 60, 48), ("exported", 24, 16),
                                               ("restore", 60, 48)])
def test_a_sign_out_at_any_moment_ends_it_there(name, least, uses):
    """No later question, request, key, file or sentence: the next person on the tab sees nothing of it. At each
    dialog, step and request, and while the library is at work between them. (mutation: let the set-up's window say
    something once its run is over -> red.)"""
    got = _run(f"signedOut {name}")[f"signedOut {name}"]
    assert len(got["steps"]) >= least and got["uses"] >= uses
    assert got["wrong"] == []


def test_the_page_loads_both_files_before_the_code_that_uses_them():
    index = (ROOT / "static/index.html").read_text(encoding="utf-8")
    at = [pf.at(index, f"/static/js/{name}.js") for name in ("zk-hybrid-keys", "zk-hybrid-page", "app")]
    assert at == sorted(at)
