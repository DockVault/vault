"""What a person sees and is asked when their account key has a post-quantum key beside it.

``tests/js/zk_hybrid_page.js`` runs the page's own functions whole in Node: those of ``static/js/app.js`` that unlock,
set up, change, export and restore the account key, with ``static/js/zk-hybrid-page.js`` and the page's cryptography,
against the server of ``tests/js/zk_hybrid_keys.js``. Without a running deployment. The order of the requests is
``tests/test_zk_hybrid_keys_js.py``'s.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
CHANGE = ["ask: Change passphrase", "ask: New passphrase", "ask: Confirm new passphrase"]
RESTORE = ["ask: Restore access", "ask: New passphrase", "ask: Confirm new passphrase"]
KIT = ["ask: Recovery passphrase", "ask: Confirm recovery passphrase"]
FILE = "confirm: Check the file"
OFFER = "confirm: Save a recovery key"
EARLY = "confirm: Do you use DockVault only in the browser?"
NEWER, KNOWN = "confirm: You have a newer recovery key", "confirm: Do you know your current passphrase?"
LOSS = "confirm: Restore and lose access?"


def _run(*names) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.fail("Node.js is required: this is the web app's own code")
    done = subprocess.run([node, str(ROOT / "tests/js/zk_hybrid_page.js")], input=json.dumps({"run": names}),
                          capture_output=True, text=True, encoding="utf-8", timeout=300, cwd=ROOT)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def page() -> dict:
    return _run("setUp", "unlock", "change", "restore", "exported", "window")


def test_no_private_key_outlives_what_it_was_opened_for(page):
    left = {f"{part}: {name}": got["left"] for part in ("setUp", "unlock", "change", "restore", "exported")
            for name, got in page[part].items() if got["left"]}
    assert left == {}


@pytest.mark.parametrize("name, titles, rows, files, acknowledged", [
    ("made at once", [OFFER, *KIT, FILE], ["1 active"], 1, True),
    ("chosen early", [EARLY, OFFER, *KIT, FILE], ["1 active"], 1, True),
    ("no recovery key now", [OFFER], ["1 active"], 0, False),
    ("file not found again", [OFFER, *KIT, FILE], ["1 active"], 1, False),
    ("not chosen", [EARLY], [], 0, False),
    ("off", [], [], 0, False),
    ("older server", [], [], 0, False),
])
def test_a_set_up_asks_for_the_new_key_only_where_there_can_be_one(page, name, titles, rows, files, acknowledged):
    got = page["setUp"][name]
    assert (got["got"], got["unlocked"], got["titles"], got["rows"]) == ("done", True, titles, rows)
    assert (len(got["files"]), got["acknowledged"], got["warned"]) == (files, acknowledged, [])
    assert got["format"] == ("v2" if rows else "earlier")
    assert got["kit"] == (2 if files else None)


@pytest.mark.parametrize("name, says", [
    ("without the library", "This page could not load a part it needs for encryption."),
    ("refused", "Not made here now."),
])
def test_an_account_key_stands_when_the_post_quantum_key_cannot_be_made_and_the_person_is_told(page, name, says):
    got = page["setUp"][name]
    assert (got["got"], got["unlocked"], got["rows"], got["files"]) == ("done", True, [], [])
    assert len(got["warned"]) == 1 and says in got["warned"][0]
    assert got["warned"][0].startswith("Your encryption key is ready, but a post-quantum key could not be added")


def test_a_saved_file_whose_note_is_lost_is_still_good(page):
    got = page["setUp"]["the note of the file is lost"]
    assert got["got"] == "done" and got["acknowledged"] is False
    assert [w.split(",")[0] for w in got["warned"]] == ["Your recovery key file is good"]


def test_the_page_says_which_formats_it_opens_to_the_key_routes_and_to_no_other(page):
    assert all(got["named"] for got in page["setUp"].values())
    assert page["window"]["elsewhere"] == [["/vaults", True]]


@pytest.mark.parametrize("name", ["held", "no post-quantum key", "older server"])
def test_an_unlock_with_nothing_wrong_says_nothing(page, name):
    got = page["unlock"][name]
    assert (got["got"], got["unlocked"], got["warned"], got["console"]) == ("done", True, [], 0)


@pytest.mark.parametrize("name, file", [
    ("missing", "the recovery key you saved on "), ("missing, no file saved", "your newest recovery key."),
])
def test_an_unlock_without_the_key_in_use_unlocks_and_says_where_it_is(page, name, file):
    got = page["unlock"][name]
    assert got["got"] == "done" and got["unlocked"] and len(got["warned"]) == 1
    assert "no longer holds your post-quantum key" in got["warned"][0] and file in got["warned"][0]


def test_the_next_unlock_after_a_lock_looks_again(page):
    got = page["unlock"]["missing, after a lock"]
    assert got["got"] == "done" and got["unlocked"] and len(got["warned"]) == 2 and got["left"] == 0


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
    assert got["waits"] == ([7000] if name == "busy for a moment" else []), "the wait the server asked for"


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
    ("typed differently", "Passphrases do not match.", 3),
    ("refused by the rule", "The passphrase is too short.", 2),
    ("cancelled", "Cancelled.", 2),
    ("locked meanwhile", "Your encryption key was locked before this was finished.", 3),
    ("a request it could not read", "This page sent a request the server could not read.", 3),
    ("older server", "Your encryption key was saved by a newer version of DockVault", 0),
])
def test_a_passphrase_that_is_not_changed(page, name, says, asked):
    got = page["change"][name]
    assert got["got"].startswith(says) and got["titles"] == CHANGE[:asked]
    assert got["same"] and not got["opensWithNew"] and not got["unlocked"]


@pytest.mark.parametrize("name, titles, rows, fmt", [
    ("newest file", RESTORE, ["1 active"], "v2"),
    ("while the stored key is held back", RESTORE, ["1 active"], "v2"),
    ("stored key damaged", RESTORE, ["1 active"], "v2"),
    ("early file, no post-quantum key", RESTORE, [], "earlier"),
    ("early file, no post-quantum key, held back", RESTORE, [], "earlier"),
    ("early file, older server", RESTORE, [], "earlier"),
    ("early file, given up", [RESTORE[0], NEWER, KNOWN, LOSS, *RESTORE[1:], OFFER, *KIT, FILE],
     ["1 retired", "2 active"], "v2"),
])
def test_a_restore(page, name, titles, rows, fmt):
    got = page["restore"][name]
    assert (got["got"], got["titles"], got["rows"], got["format"]) == ("done", titles, rows, fmt)
    assert got["opensWithNew"] and got["unlocked"] and got["warned"] == [] and got["releases"] == 0


@pytest.mark.parametrize("name, titles", [
    ("early file, newer one is there", [RESTORE[0], NEWER]),
    ("early file, passphrase known", [RESTORE[0], NEWER, KNOWN]),
    ("early file, not confirmed", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("one link alone", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("nobody else loses a file", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("one file", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("not counted anywhere", [RESTORE[0], NEWER, KNOWN, LOSS]),
    ("counted in part", [RESTORE[0], NEWER, KNOWN, LOSS]),
])
def test_a_restore_that_would_give_a_key_up_stops_at_any_answer_that_is_not_yes(page, name, titles):
    got = page["restore"][name]
    assert (got["got"], got["titles"], got["same"], got["rows"]) == ("Cancelled.", titles, True, ["1 active"])


def test_what_is_lost_is_named_and_must_be_typed(page):
    said = {name: re.sub(r"The one you saved on \S+ does\.", "The one you saved on DAY does.", got["asked"])
            for name, got in page["restore"].items() if got.get("asked")}
    starts = "This recovery key does not hold your post-quantum key. The one you saved on DAY does. "
    ends = " This cannot be undone. [LOSE ACCESS] <Restore anyway>"
    assert said["early file, not confirmed"] == (
        starts + "You lose for good what is in: Papers (all of it); Photos (a part of it); 1 more vault whose name "
        "this page cannot show. 15 files are lost for everybody, because nobody else can open them: 12 in Papers; 3 in "
        "the vault whose name this page cannot show. 2 saved link addresses can no longer be shown." + ends)
    assert said["nobody else loses a file"] == (
        starts + "You lose for good what is in: Photos (a part of it). Somebody else can still open every file in "
        "there." + ends)
    assert said["one file"] == (
        starts + "You lose for good what is in: Papers (all of it). 1 file is lost for everybody, because nobody else "
        "can open it: 1 in Papers." + ends)
    assert said["not counted anywhere"] == (
        starts + "You lose for good what is in: Papers (all of it). DockVault could not find out whether anybody else "
        "can still open the files in: Papers." + ends)
    assert said["counted in part"] == (
        starts + "You lose for good what is in: Papers (all of it); Photos (a part of it); 2 more vaults whose names "
        "this page cannot show. 14 files are lost for everybody, because nobody else can open them: 12 in Papers; 2 in "
        "the vaults whose names this page cannot show. DockVault could not find out whether anybody else can still "
        "open the files in: Photos; a vault whose name this page cannot show." + ends)
    assert said["one link alone"] == starts + "1 saved link address can no longer be shown." + ends


def test_a_newer_file_is_not_taken_by_an_older_server(page):
    got = page["restore"]["newest file, older server"]
    assert got["got"].startswith("This recovery key file was written by a newer version") and got["same"]
    assert got["titles"] == []


@pytest.mark.parametrize("name, titles, kit, acknowledged", [
    ("saved", [*KIT, FILE], 2, True), ("not saved", [*KIT, FILE], 2, False),
    ("no post-quantum key", KIT, 1, False), ("older server", KIT, 1, False),
    ("key in use missing", KIT, 2, False),
])
def test_an_exported_recovery_key(page, name, titles, kit, acknowledged):
    got = page["exported"][name]
    assert (got["got"], got["titles"], got["files"]) == ("done", ["ask: Export recovery key", *titles], 1)
    assert (got["kit"], got["acknowledged"]) == (kit, acknowledged)
    assert [w[:59] for w in got["warned"]] == (
        ["This recovery key does not hold your post-quantum key, beca"] if name == "key in use missing" else [])


def test_a_recovery_key_never_has_the_passphrase_of_the_key_itself(page):
    """Whoever learned the one would have the other, and a passphrase that is forgotten would lose both."""
    got = page["exported"]["one passphrase for both"]
    assert got["got"].endswith("The recovery passphrase must be different from your encryption passphrase."), got
    assert (got["titles"], got["files"]) == (["ask: Export recovery key", "ask: Recovery passphrase"], 0)


def test_what_the_key_window_says(page):
    said = page["window"]
    assert said["in use"] == ["Your post-quantum key is active."]
    assert said["no file saved"][1:] == [
        "Export a recovery key: a file from before this key was made does not hold it."]
    assert said["waiting"] == said["older server"] == said["no answer"] == []


@pytest.mark.parametrize("name, least, uses", [("setUp", 34, 30), ("unlock", 4, 6), ("change", 14, 14),
                                               ("exported", 14, 12), ("restore", 40, 38)])
def test_a_sign_out_at_any_moment_ends_it_there(name, least, uses):
    """No later question, request, key, file or sentence: the next person on the tab sees nothing of it. At each
    dialog and request, and while the library is at work between them."""
    got = _run(f"signedOut {name}")[f"signedOut {name}"]
    assert len(got["steps"]) >= least and got["uses"] >= uses
    assert got["wrong"] == []


def test_the_page_loads_both_files_before_the_code_that_uses_them():
    index = (ROOT / "static/index.html").read_text(encoding="utf-8")
    at = [index.index(f'<script src="/static/js/{name}.js?v=') for name in ("zk-hybrid-keys", "zk-hybrid-page", "app")]
    assert at == sorted(at)
