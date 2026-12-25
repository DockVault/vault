"""The page and the lists that may be long: a folder's, the notes', the shares', the dashboard's.

A long list takes the server as long as it has rows, and a busy server answers 503 with Retry-After until it has room.
The page waits for it; this is what it does meanwhile and after:

- the watch of the open folder rests ten times as long as its own last answer took, at most two minutes; a question
  that failed and the list read after a change do not count, coming back to the tab asks at once, and a change it saw
  is read again until its list came;
- a list nobody waits for any more (another folder, another page, the same page opened again) is given up: nothing more
  is asked of it, and a request still on its way is cut off;
- at the first busy answer the place of the list says that it is still coming; a list that did not come is said to be
  missing, never taken for an empty one, and in words a person reads: never the browser's or a parser's;
- follow.js reads the shares as the page does.

The page's own scripts run under Node (tests/js/whole_page.js) with a server stood in for and a clock the scenario moves
(tests/js/long_lists_page.js)."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
RAW = ("Unterminated", "JSON", "network error", "Failed to fetch", "Server error", "Unexpected", "is not a function")


def _scenario(name: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the shipped code must not be skipped"
    done = subprocess.run([node, "tests/js/long_lists_page.js", name], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", timeout=240)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def _function(name: str, js: str = APP) -> str:
    start = re.search(r"^(async )?function " + re.escape(name) + r"\(", js, re.M).start()
    return js[start:js.index("\n}\n", start) + 3]


# ---- the watch of the open folder ----------------------------------------------------------------------------------

def test_the_watch_rests_at_most_two_minutes_after_a_slow_answer():
    out = _scenario("watch_rest_is_bounded")
    # (mutation: no bound -> a minute's answer leaves the folder alone for ten minutes.) Two minutes, not less.
    assert out["next_after_s"] is not None and 120 <= out["next_after_s"] <= 126


def test_a_question_that_failed_does_not_lengthen_the_rest():
    out = _scenario("watch_failure_does_not_count")
    # (mutation: a failure counted as an answer -> the change is seen ten minutes after the network came back.)
    assert out["seen_after_s"] <= 12


def test_the_list_read_after_a_change_is_not_part_of_the_rest():
    out = _scenario("watch_reload_does_not_count")
    assert out["shows"] == ["b.txt"]
    # The watch's own answer took 7 s: it rests 70 s, whatever the list it then read waited for.
    assert 70 <= out["next_after_s"] <= 77


def test_coming_back_to_the_tab_asks_at_once_unless_an_answer_just_came():
    out = _scenario("watch_focus")
    assert out["ten_seconds_after"] == 1, "back to the tab: asked at once, not after the rest"
    assert out["a_moment_after_an_answer"] == 0, "an answer of a moment ago is not asked for again"


def test_a_change_whose_list_did_not_come_is_read_again():
    out = _scenario("watch_change_kept_until_read")
    # (mutation: the new signature noted though the list failed -> the change is never shown.)
    assert out["shows"] == ["a.txt", "b.txt"]


def test_the_rest_after_a_slow_answer_holds_nothing_else_back():
    out = _scenario("watch_keeps_its_promises")
    assert out["while_one_waits"] == 1, "no second question while one waits"
    assert out["own_change"] == ["a.txt", "c.txt"], "what the person does shows at once, rest or not"
    assert out["while_busy"] == ["a.txt", "c.txt"], "a busy answer keeps the list that is shown"
    assert out["other_folder_seen_after_s"] <= 13, "the rest is for the folder that took long only"


# ---- what nobody waits for any more ---------------------------------------------------------------------------------

def test_folders_left_are_given_up_and_their_requests_cut_off():
    out = _scenario("abandoned_folders")
    assert out["shows"] == ["a.txt"] and out["said"] == []
    assert out["asked_after_leaving"] == 0
    assert out["cut_off"] >= 1, "the request on its way is aborted: the server stops making what nobody reads"


def test_a_page_left_gives_up_its_lists():
    out = _scenario("page_left")
    assert out["asked_after_leaving"] == 0 and out["cut_off"] == 3


def test_a_page_opened_again_gives_up_what_it_asked_before():
    notes = _scenario("notes_opened_again")
    # Five openings of three lists, and the waits of the last one only (77 when each kept asking).
    assert notes["asked"] <= 30 and notes["said"] == []
    assert notes["key"] == 5, "whether the account has a key is asked once for each opening"
    assert _scenario("dashboard_opened_again")["asked"] <= 10


def test_an_older_answer_never_stands_over_a_newer_one():
    out = _scenario("older_answers")
    assert out["share_shown"] is True
    assert out["notes"].startswith("Kept note"), out["notes"]
    assert out["vaults"] == ["Atlas", "Birch"], "the vaults the newer answer gave stay the page's"
    assert out["opening"] == ["Atlas", "Birch", "Cedar"], "an answer overtaken while its names were opened is not kept"


def test_nothing_is_asked_after_a_sign_out_and_its_lists_are_given_up():
    out = _scenario("signed_out")
    assert out["asked_after"] == 0 and out["said"] == []
    logout = strip_comments(_function("logout"))
    assert logout.index("_sessionsEnded += 1;") < logout.index("giveUpListQuestions(null);")


# ---- what the page says meanwhile and after -------------------------------------------------------------------------

def test_the_dashboard_says_what_is_still_coming_and_what_could_not_be_loaded():
    out = _scenario("dashboard_busy")
    assert out["meanwhile"] == ["Still coming: the vault is busy."] * 4
    assert out["in_the_end"] == ["This could not be loaded."] * 4
    waiting, attention, favourites, recent = out["some"]
    assert waiting == "What was shared with you could not be loaded."
    assert attention == "Could not be loaded: your shares, your note links."
    assert favourites == recent == "Your vaults could not be loaded."


def test_a_folder_says_at_the_first_busy_answer_that_its_list_is_still_coming():
    out = _scenario("folder_still_coming")
    assert out["meanwhile"] == "The vault is busy. The list is still coming."
    assert out["shows"] == ["one.txt"]


def test_a_vault_opened_while_the_server_is_busy_says_so_at_once():
    said = _scenario("vault_opened_busy")["said"]
    assert said == [[20, "showInfo", "The vault is busy. The list is still coming."]]


def test_no_words_of_the_browser_or_of_a_parser_reach_a_person():
    out = _scenario("words_of_a_failure")
    for name, seen in out.items():
        shown = " ".join(seen["shows"]) if isinstance(seen["shows"], list) else seen["shows"]
        assert "could not be loaded" in shown, (name, shown)
        assert not any(raw in shown for raw in RAW), (name, shown)
    # A cut list is asked for once more, after a pause.
    for name in ("notes cut", "notes empty"):
        assert len(out[name]["asked_s"]) == 2 and out[name]["asked_s"][1] >= 2, (name, out[name])
    picker = strip_comments((ROOT / "static" / "js" / "chat-picker.js").read_text(encoding="utf-8"))
    assert not re.search(r"message\([^;]*\be(\s*&&\s*e)?\.message", picker), "the picker shows the server's words only"


def test_an_answer_with_no_list_in_it_is_no_list():
    assert _scenario("empty_folder_body")["shows"] == ["a.txt", "b.txt"]
    follow = _scenario("follow_shares")
    assert follow["empty body"] == {"asked": 1, "shows": "AtlasWhole vaultOpen", "kept": 1}


def test_follow_reads_the_shares_as_the_page_does():
    out = _scenario("follow_shares")["busy once"]
    assert out["asked"] == 2 and "Birch" in out["shows"] and out["kept"] == 2


def test_the_sentences_about_the_public_links_of_notes_are_true():
    out = _scenario("follow_notes_links_come")
    assert out["first"] == "Your public links could not be loaded. Reload the page to try again."
    assert out["then"].startswith("No public links yet."), out["then"]
    kept = _scenario("notes_links_kept")["shows"]
    assert kept.startswith("Your public links could not be loaded again. These are the ones you saw before.")
    assert "Link 1" in kept


def test_a_tab_of_notes_pressed_early_is_never_said_to_be_empty_and_its_list_is_drawn_once():
    out = _scenario("notes_tab_pressed_early")
    # (mutation: the lists drawn before they were read -> "Notes other people send you will appear here.")
    assert out["before"] == ""
    # (mutation: the account's key asked after the lists -> the list is drawn, and drawn again under the pointer.)
    assert out["shows"] is True and out["drawn_again"] is False, out
    assert out["lists_there"] == "" or out["lists_there"].startswith("For you"), out
    assert out["busy"] == "The vault is busy. The list is still coming."
    assert out["failed"] == "Your notes could not be loaded. Not now."


def test_a_finished_upload_does_not_wait_for_the_list_while_it_holds_a_place():
    manager = APP[APP.index("const uploadManager = {"):]
    manager = strip_comments(manager[:manager.index("\n};")])
    # Each place where an upload ends asks through the one function that neither waits nor gives a list up.
    assert manager.count("filesAfterUpload(it.vaultId)") == 5
    assert "loadVaultFiles(" not in manager


@pytest.mark.parametrize("name, takes, most, least_drawn", [
    ("uploads_fast", 0.04, 62, 50), ("uploads_1s", 1, 34, 25), ("uploads_3s", 3, 14, 8)])
def test_uploads_give_up_no_list_and_the_last_one_is_shown(name, takes, most, least_drawn):
    """Three lanes of small files, half a second each, for a minute; every list asked for comes and is drawn."""
    out = _scenario(name)
    assert out["given_up"] == 0, out
    assert least_drawn <= out["drawn_times"] and out["requests"] <= most, out
    # Between two lists a rest as long as the last one took: at least a second, at most ten.
    assert out["longest_gap_s"] <= max(2 * takes, takes + 1) + 0.2, out
    assert out["shown_afterwards"] == out["there"], "the last upload is shown"


def test_a_finished_upload_does_not_end_the_unlocking_of_a_covered_vault():
    out = _scenario("uncover_and_upload")
    assert out == {"took": True, "shows": ["a.txt"], "still_open": True, "cut_off": 0}


def test_a_plain_list_takes_the_answer_of_one_asked_with_a_password_typed_just_now():
    out = _scenario("typed_password_and_upload")
    assert out == {"took": True, "shows": ["a.txt"], "still_open": True, "cut_off": 0, "said": []}


def test_a_list_the_vault_can_never_make_is_said_and_asked_for_again_only_by_the_person():
    said = "This folder holds more files than this vault can list at once."
    out = _scenario("too_long")
    assert out["by_the_watch"] == {"asked": 1, "says": said}, out
    # Neither the watch (by the clock or on focus) nor a finished upload asks again: each question costs seconds.
    assert out["unasked"] == 0, out
    assert out["while_finding"] == said, "a search in the folder keeps the sentence, never an empty folder"
    assert out["opened_again"] == {"asked": 1, "says": said}, out
    assert out["after_opening"] == 0, out
    assert out["fits"] == ["a.txt", "b.txt"] and out["watch_again"], "once it fits, the folder is watched again"
    assert out["whole_asked"] == 1 and out["whole_says"] == said and out["whole_too_long"], out
    # A folder opened by the person: the sentence in the list's place, no toast, and nothing asks it again by itself.
    assert out["opened"] == {"took": False, "says": said, "path": "big"}, out
    assert out["big_unasked"] == 0, out
    assert out["other_413"] is False, "a 413 of another kind is not this"
    assert out["said"] == [], out


def test_a_folder_being_opened_is_not_given_up_for_a_finished_upload():
    out = _scenario("folder_and_upload")
    assert out == {"ok": True, "after_ms": 3000, "shows": ["b.txt"]}


def test_the_lists_of_shares_wait_for_a_busy_server():
    out = _scenario("shares_wait")
    assert out["meanwhile"] == ["The vault is busy. The list is still coming."] * 2
    assert "Atlas" in out["then"][0] and "Birch" in out["then"][1]


def test_the_dashboard_waits_for_its_answer_and_draws_each_part_of_it():
    out = _scenario("dashboard_waits")
    assert 'Note link "Plan" expires within a day' in out["attention"]
    assert "Link to an encrypted note expires within a day" in out["attention"]
    assert "Share of Dogwood expires within a day" in out["attention"], "the server's clock decides what ends soon"
    assert "Cedar" in out["waiting"] and "Atlas" in out["favourites"] and "Birch" in out["recent"]


def test_the_picker_of_the_chat_waits_for_the_list_of_vaults():
    out = _scenario("picker_waits")
    assert "The vault is busy. The list is still coming." in out["meanwhile"]
    assert "Atlas" in out["then"]


def test_the_list_of_vaults_waits_and_says_it_is_still_coming():
    out = _scenario("vaults_wait")
    assert out["meanwhile"].startswith("The vault is busy. The list is still coming."), out["meanwhile"]
    assert out["then"] == ["Atlas", "Birch"]


def test_the_picker_of_the_chat_waits_for_the_files_of_a_vault():
    out = _scenario("picker_files_wait")
    assert "The vault is busy. The list is still coming." in out["meanwhile"]
    assert "paper.pdf" in out["then"]
