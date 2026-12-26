"""The page's steps with a post-quantum key end as they must, whatever the server answers and in whatever order.

``static/js/zk-hybrid-keys.js`` decides what the web app sends to make a person's post-quantum key, to change the
passphrase of the envelope that holds it, to write a recovery kit and to restore from one.
``tests/js/zk_hybrid_keys.js`` runs it in Node against a server made from what the routes promise: with the page's own
cryptography for the whole way, and with a stand-in for it where every order of two tabs and every break is run. Without
a running deployment.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
LOOK = ["GET /ecc/keys/public", "GET /ecc/keys/private", "GET /ecc/keys/hybrid", "GET /ecc/keys/envelope-wait"]
STORE = ["POST /ecc/keys/private/challenge", "PUT /ecc/keys/private", "GET /ecc/keys/private"]
SHOW = ["POST /ecc/keys/hybrid/challenge", "POST /ecc/keys/hybrid/pop"]

MADE = {"state": "active", "made": True, "kitSavedAt": None}


def _run(*names, **env) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.fail("Node.js is required: these flows are the web app's own code")
    done = subprocess.run([node, str(ROOT / "tests/js/zk_hybrid_keys.js")], input=json.dumps({"run": names}),
                          capture_output=True, text=True, encoding="utf-8", timeout=300, cwd=ROOT,
                          env={**os.environ, **env})
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def toy() -> dict:
    return _run("setUp", "broken", "startingPoints", "shownAgain", "cost", "passphrase", "restore", "kit", "early",
                "unlock", "concerns", "status", "sentences", "answers", "late", "meanwhile", "between", "without",
                "reasons", "overtaken", "tooLong", "seedsAtTheEnd", "almost", "cannot", "notFinished")


@pytest.fixture(scope="module")
def real() -> dict:
    return _run("wholeWay", "gaveUp", "withoutTheLibrary", "uses", "aPartIsMissing")


def test_the_whole_way_with_the_pages_own_cryptography(real):
    way = real["wholeWay"]
    assert way["may"] is True and way["setUp"] == MADE and way["rows"] == ["1 active"]
    assert way["acknowledged"] and way["changed"] and way["restored"] and way["sameKey"]
    assert way["unlocked"]
    assert way["oldRefused"] == "AUTH_FAILED" and way["after"] == "held"
    assert way["gone"] == "KEY_UNUSABLE", "a key given back still works"
    statement = ["POST /ecc/account/challenge", "POST /ecc/account/statements"]
    assert way["log"] == [*statement, *STORE[:2], "POST /ecc/keys/hybrid", *SHOW, *statement, *STORE[:2], *STORE[:2]]


def test_a_key_given_up_by_name_is_followed_by_a_new_one(real):
    assert real["gaveUp"] == {"gaveUp": True, "again": MADE,
                              "rows": ["1 retired", "2 active"]}


def test_without_the_library_nothing_is_sent_that_changes_anything(real):
    got = real["withoutTheLibrary"]
    assert (got["failed"], got["same"], got["rows"]) == ("library", True, 0)


def test_the_page_looks_at_every_part_the_way_to_a_key_uses(real):
    """The list it goes by before it begins, against what the way itself was seen to use."""
    used = {use: sorted(set(families) - {"writable"}) for use, families in real["uses"]["ways"].items()}
    # The envelope there before is only opened: the unlock has done it already.
    assert used.pop("envelope") == ["aead"]
    assert used == real["uses"]["listed"]
    assert real["uses"]["rows"] == ["retired", "active"]


def test_a_page_that_cannot_take_every_step_to_a_key_takes_none(real):
    assert len(real["aPartIsMissing"]) == 24
    for part, got in real["aPartIsMissing"].items():
        # Without this one it cannot name the stored envelope either, so it stops at its first look.
        failed = "CRYPTO_UNAVAILABLE" if part == "proof.key-update, reserved" else "cannotMake"
        assert (got.get("failed"), got["same"], got["rows"], got["wrote"]) == (failed, True, 0, 0), part


def test_the_page_makes_a_key_from_the_day_its_answer_to_the_server_is_in_use():
    """With the registry as it is: a suite that is reserved keeps the page from the first write to the last."""
    suites = json.loads((ROOT / "docs/crypto-suites.json").read_text(encoding="utf-8"))["suites"]
    status = next(s["status"] for s in suites if s["id"] == "0x0705")
    got = _run("asItIs", DV_SUITES_AS_SHIPPED="1")["asItIs"]
    assert got == ({"got": "active", "same": False, "rows": ["active"]} if status == "allowed"
                   else {"got": "cannotMake", "same": True, "rows": []}), status


def test_a_page_that_cannot_make_a_key_stores_nothing_for_one(toy):
    can = toy["cannot"]
    said = ("A part it needs does not work here, so nothing was changed. Try another browser, or ask your "
            "administrator to update DockVault.")
    for name in ("setUp", "early", "waits"):
        assert (can[name].get("said"), can[name]["same"], can[name]["wrote"]) == (said, True, 0), name
    assert (can["offline"]["failed"], can["offline"]["same"], can["offline"]["wrote"]) == ("library", True, 0)
    assert "failed" not in can["notOffered"] and can["hasOne"]["state"] == "active"
    # A restore brings the account key back all the same, in the older format wherever that may still be written.
    versions = {name: can[name]["version"] for name in ("restore", "restoreNewer", "restoreOver", "able")}
    assert versions == {"restore": 1, "restoreNewer": 1, "restoreOver": 2, "able": 2}
    assert all(can[name]["pem"] == "private" for name in versions)
    assert can["restoreNewer"]["leftOut"] and not can["restore"]["leftOut"]


def test_a_changed_passphrase_that_meets_an_unfinished_key_says_what_to_do(toy):
    says = {"change": "Your post-quantum key is not finished yet, so nothing was changed. Reload the page and unlock "
                      "your encryption key, which finishes it. Then try again.",
            "restore": "This page sent a request the server could not read. Reload the page and try again."}
    for name in says:
        got = toy["notFinished"][name]
        assert (got["said"], got["same"], got["then"], got["rows"]) == (says[name], True, "active", ["active"]), name


def test_the_envelope_is_stored_and_read_back_before_the_server_hears_of_the_key(toy):
    assert toy["setUp"]["log"] == [*LOOK, *STORE, "POST /ecc/keys/hybrid", *SHOW]
    assert toy["setUp"]["left"] == 0


def test_two_tabs_end_with_one_key_that_the_stored_envelope_holds():
    got = _run("twoTabs")["twoTabs"]
    assert got["orders"] == 11 * 2 ** 10
    assert (got["unsound"], got["unfinished"], got["twoActive"], got["failed"]) == ([], [], 0, {})
    assert got["tries"] <= 60


def test_two_tabs_that_both_have_to_try_again_end_with_one_key_too():
    """In a few orders one tab runs out of tries just as the other finishes the key: it reports a failure, and the key
    is there all the same."""
    got = _run("twoTabsAgain")["twoTabsAgain"]
    assert got["orders"] == 11 * 2 ** 8 and got["tries"] <= 60
    assert (got["unsound"], got["unfinished"], got["twoActive"]) == ([], [], 0)
    assert set(got["failed"]) <= {"pop-challenge-unavailable"} and sum(got["failed"].values()) < 50


def test_a_set_up_that_broke_off_anywhere_is_finished_by_the_next(toy):
    assert len(toy["broken"]) == 33
    for name, got in toy["broken"].items():
        assert got["between"] and got["sound"], name
        assert (got["again"], got["rows"], got["records"]) == ("active", ["1 active"], [1]), name
        how, at = name.split()
        if how != "closed" and int(at) >= 8:
            assert got["first"] == "active", f"{name}: a lost answer after the key was stored ended the set-up"


@pytest.mark.parametrize("name, state, rows, records", [
    ("older server", "none", [], []),
    ("waiting", "waiting", [], []),
    ("off", "off", [], []),
    ("active already", "active", ["1 active"], [1]),
    ("waiting key in the envelope", "active", ["1 active"], [1]),
    ("waiting key lost", "active", ["1 retired", "2 active"], [2]),
    ("waiting key under the right number is another", "active", ["1 retired", "2 active"], [1, 2]),
    ("seed stored and never registered", "active", ["1 active"], [1]),
    ("several seeds nobody registered", "active", ["1 retired", "2 active"], [1, 2]),
    ("stored seed gives no key", "active", ["1 active"], [1]),
    ("stored seed has a number already used", "active", ["1 retired", "2 retired", "3 active"], [1, 3]),
    ("busy twice", "active", ["1 active"], [1]),
    ("busy at the answer", "active", ["1 active"], [1]),
    ("the database lost at the key", "active", ["1 active"], [1]),
    ("the database lost at the answer", "active", ["1 active"], [1]),
    ("stored otherwise than sent", "active", ["1 active"], [1]),
    ("the answer about the key is lost", "active", ["1 active"], [1]),
    ("a wait without a time", "active", ["1 active"], [1]),
    ("one of the two routes", "none", [], []),
    ("active already, with a kit", "active", ["1 active"], [1]),
])
def test_a_set_up_goes_on_from_what_is_stored(toy, name, state, rows, records):
    got = toy["startingPoints"][name]
    assert (got["got"]["state"], got["rows"], got["records"], got["sound"]) == (state, rows, records, True)
    assert got["left"] == 0, "a private key outlived the set-up"
    if state == "active":
        assert got["got"]["made"] is not name.startswith("active already"), "a recovery kit is owed for a key just made"
        assert got["got"]["kitSavedAt"] == ("a day" if name.endswith("with a kit") else None)


def test_what_is_stored_already_is_used_and_not_written_again(toy):
    for name in ("waiting key in the envelope", "active already", "waiting", "off", "older server"):
        assert not [line for line in toy["startingPoints"][name]["log"] if line.startswith("PUT")], name


def test_an_older_format_is_never_put_back_over_the_newer_one(toy):
    """A server refuses that, so the envelope is sent once more: it holds everything the one before held."""
    once, twice = (toy["startingPoints"][f"stored otherwise {name}"] for name in ("than sent", "twice"))
    assert once["log"].count(STORE[1]) == 2 and once["sound"]
    assert twice["got"]["failed"] == "unconfirmed" and twice["rows"] == [] and twice["left"] == 0
    assert twice["log"].count(STORE[1]) == 2


def test_a_seed_nobody_registered_never_becomes_the_persons_key(toy):
    """Whoever knew an earlier passphrase may have put it in the envelope, and a new passphrase keeps every record."""
    for name, planted in (("seed stored and never registered", ["a"]), ("several seeds nobody registered", ["a", "b"])):
        got = toy["startingPoints"][name]
        assert not set(planted) & set(got["seeds"]) and got["seeds"][-1].startswith("seed "), name


def test_a_new_passphrase_leaves_behind_what_an_earlier_one_may_have_planted(toy):
    assert toy["passphrase"]["a waiting key held"]["seeds"] == ["a"]
    assert toy["passphrase"]["a seed nobody registered"]["seeds"] == ["z", "a"]
    assert toy["restore"]["a kit with a waiting key and a seed nobody registered"]["seeds"] == ["a"]


def test_one_more_key_always_fits(toy):
    """An envelope holds 16 records. The oldest seeds of keys given up make room, and only as many as are needed."""
    records = {name: toy["startingPoints"][name]["records"]
               for name in ("room for one more", "an envelope that is full", "full with a stray seed")}
    assert records == {"room for one more": [*range(1, 16)], "an envelope that is full": [*range(2, 17)],
                       "full with a stray seed": [*range(1, 16)]}
    assert all(toy["startingPoints"][name]["got"]["state"] == "active" for name in records)


def test_a_set_up_of_a_held_envelope_asks_for_no_code(toy):
    """The person has just made their key. The next unlock asks for the code, and the key is made then."""
    got = toy["startingPoints"]["held back from the start"]
    assert (got["got"], got["releases"], got["rows"]) == ({"state": "held"}, 0, [])
    assert not [line for line in got["log"] if not line.startswith("GET")]


def test_the_code_of_a_held_envelope_is_asked_for_once(toy):
    got = toy["passphrase"]["held back for good"]
    assert (got["got"]["failed"], got["releases"]) == ("zk-envelope-hold", 1)


@pytest.mark.parametrize("name, failed, said", [
    ("wrong passphrase", "elsewhere", None),
    ("a key type of a later release", "ENVELOPE_UNSUPPORTED", None),
    ("busy for good", "busy", "busy"),
    ("a long wait", "slow", "slow"),
    ("a proof always refused", "key-check-failed", None),
    ("an answer nobody knows", "something-new", "A sentence of the server."),
    ("an older page", "zk-key-proof-malformed", "Not understood. Reload the page and try again."),
    ("a request it could not read", "unreadable",
     "This page sent a request the server could not read. Reload the page and try again."),
])
def test_a_set_up_that_cannot_go_on_says_so(toy, name, failed, said):
    got = toy["startingPoints"][name]
    assert got["got"]["failed"] == failed and got["left"] == 0
    assert said is None or got["got"]["said"] == said


def test_nothing_is_tried_more_than_three_times(toy):
    logs = {name: got["log"] for name, got in toy["startingPoints"].items()}
    assert logs["a proof always refused"].count(SHOW[1]) == 3
    assert logs["an answer nobody knows"].count(SHOW[1]) == 1
    assert logs["an answer it could not read"].count(SHOW[1]) == 1
    assert logs["busy for good"].count(STORE[0]) == 3
    assert logs["a long wait"].count(STORE[0]) == 1
    assert toy["startingPoints"]["busy twice"]["pauses"] == [1000, 1000]
    assert toy["startingPoints"]["a wait without a time"]["pauses"] == [2000]
    assert logs["busy at the answer"].count(SHOW[0]) == 2, "a challenge was used again after a wait"
    assert toy["passphrase"]["proof always refused"]["log"].count(STORE[1]) == 2
    assert toy["restore"]["the server names another list for good"]["puts"] == 3


@pytest.mark.parametrize("when", ["a new key", "an unlock"])
@pytest.mark.parametrize("how, failed, code, operation", [
    ("the cryptography fails", "CRYPTO_OPERATION_FAILED", "CRYPTO_OPERATION_FAILED", "answerPossession.decapsulate"),
    ("the challenge does not open", "WRAP_FAILED", "WRAP_FAILED", "answerPossession.open"),
    ("an error page", "Server error: 403 Forbidden", None, None),
    ("no answer", "Failed to fetch", None, None),
])
def test_a_stored_key_that_could_not_be_shown_is_shown_again(toy, when, how, failed, code, operation):
    """Nothing says why it failed, the seed is stored and the server has the key: a further try changes neither."""
    writes = (1, 1) if when == "a new key" else (0, 0)
    for times, breaths in ((1, [300]), (2, [300, 1000]), (99, [300, 1000])):
        got = toy["shownAgain"][f"{how}, {when}, {times}"]
        assert (got["log"].count(STORE[1]), got["log"].count("POST /ecc/keys/hybrid")) == writes, times
        assert (got["breaths"], got["pauses"], got["records"], got["sound"], got["left"]) == (
            breaths, [], [1], True, 0), times
        if times < 3:
            assert (got["got"], got["rows"]) == (MADE, ["1 active"]), times
        else:
            assert (got["got"]["failed"], got["failed"], got["rows"]) == (failed, 3, ["1 pending-pop"])
            assert (got["code"], got["operation"]) == (code, operation), "the page cannot say what failed"


def test_a_lock_ends_the_wait_before_the_next_try(toy):
    got = toy["shownAgain"]["locked"]
    assert (got["got"]["failed"], got["breaths"], got["after"]) == ("locked", [300], 0)
    assert (got["rows"], got["left"]) == (["1 pending-pop"], 0)


def test_the_wait_before_the_next_try_needs_nothing_of_the_page(toy):
    got = toy["shownAgain"]["byItself"]
    assert got["got"] == MADE and got["waited"] >= 290


@pytest.mark.parametrize("reason", ["crypto-unavailable", "no reason"])
@pytest.mark.parametrize("at, route", [("the envelope", STORE[1]), ("the key", "POST /ecc/keys/hybrid"),
                                       ("the answer", SHOW[1])])
def test_a_server_that_names_no_wait_is_not_asked_again(toy, reason, at, route):
    got = toy["startingPoints"][f"{reason} at {at}"]
    assert got["got"]["said"] == "It cannot be done here now." and got["left"] == 0
    assert (got["log"].count(route), got["pauses"]) == (1, [])


def test_the_work_factor_is_the_servers_from_the_floor_to_the_ceiling_and_never_bent(toy):
    cost = toy["cost"]
    assert [cost[k] for k in ("undefined", "null", "1", "600000", "700000", "10000000")] == [
        600000, 600000, 600000, 600000, 700000, 10000000]
    for asked in ("10000001", "0", "-5", "1.5", "700000 as text", "NaN"):
        assert cost[asked]["failed"] == "cost", asked
    assert (cost["written"], cost["noAnswer"]) == (800000, 600000)
    assert cost["refused"] == "cost" and cost["untouched"]


@pytest.mark.parametrize("name, failed, opens_with, records, rows", [
    ("changed", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("a waiting key lost", None, "new", [1, 2], ["2 active", "3 retired"]),
    ("a waiting key held", None, "new", [2], ["2 active", "3 retired"]),
    ("a seed nobody registered", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("answer lost, stored", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("held back at the read", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("held back at the read-back", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("changed by another tab first", None, "new", [2], ["1 retired", "2 active"]),
    ("first proof refused", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("request lost", "unconfirmed", "old", [1, 2], ["1 retired", "2 active"]),
    ("error page of a proxy, stored", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("error page of a proxy, not stored", "unconfirmed", "old", [1, 2], ["1 retired", "2 active"]),
    ("the database lost, stored", None, "new", [1, 2], ["1 retired", "2 active"]),
    ("the database lost, not stored", "unconfirmed", "old", [1, 2], ["1 retired", "2 active"]),
    ("wrong passphrase", "AUTH_FAILED", "old", [1, 2], ["1 retired", "2 active"]),
    ("locked, and then refused", "locked", "old", [1, 2], ["1 retired", "2 active"]),
    ("older server", "ENVELOPE_UNSUPPORTED", "old", [1, 2], ["1 retired", "2 active"]),
    ("proof always refused", "Proof of possession failed", "old", [1, 2], ["1 retired", "2 active"]),
    ("changed by another tab after", "elsewhere", "theirs", [2], ["1 retired", "2 active"]),
    ("the answer lost, changed by another tab after", "elsewhere", "theirs", [2], ["1 retired", "2 active"]),
    ("another passphrase meanwhile", "elsewhere", "theirs", [2], ["1 retired", "2 active"]),
    ("stored otherwise than sent, a waiting key given up", "putBack", "old", [1, 2], ["2 active", "3 retired"]),
    ("stored otherwise than sent", "putBack", "old", [1, 2], ["1 retired", "2 active"]),
    ("stored otherwise twice", "unconfirmed", "old", [1, 2], ["1 retired", "2 active"]),
    ("read-back impossible", "unconfirmed", "new", [1, 2], ["1 retired", "2 active"]),
])
def test_a_new_passphrase(toy, name, failed, opens_with, records, rows):
    got = toy["passphrase"][name]
    assert (got["got"].get("failed"), got["opensWith"], got["records"], got["rows"]) == (
        failed, opens_with, records, rows)
    assert got["left"] == 0


def test_an_envelope_that_was_not_replaced_is_the_one_from_before_to_the_byte(toy):
    for name in ("request lost", "older server", "proof always refused",
                 "stored otherwise than sent", "stored otherwise than sent, a waiting key given up"):
        assert toy["passphrase"][name]["same"], name


def test_an_envelope_put_back_does_not_claim_the_key_given_up_with_the_first_write(toy):
    assert toy["passphrase"]["stored otherwise than sent, a waiting key given up"]["named"] == ["2 active"]


def test_the_new_passphrase_is_asked_for_once_and_only_when_the_current_one_opened_the_key(toy):
    asked = {name: got["asked"] for name, got in toy["passphrase"].items()}
    # The last one asks another question first.
    never = ("wrong passphrase", "older server", "held back for good", "key in use missing")
    assert asked == {name: 0 if name in never else 1 for name in asked}


def _asked(got) -> list:
    return [a if isinstance(a, str) else a[0] for a in got["asked"]]


@pytest.mark.parametrize("name, asked, gave_up, rows", [
    ("a kit with the key", ["newPassphrase"], False, ["1 active"]),
    ("while the envelope is held back", ["newPassphrase"], False, ["1 active"]),
    ("no envelope is stored", ["newPassphrase"], False, ["1 active"]),
    ("no envelope is stored, an earlier kit", ["knowsPassphrase", "loss", "newPassphrase"], True, ["1 retired"]),
    ("an envelope is stored meanwhile", ["newPassphrase"], False, ["1 active"]),
    ("an envelope is stored meanwhile, an earlier kit", ["knowsPassphrase", "loss", "newPassphrase"], True,
     ["1 retired"]),
    ("a waiting key the kit lacks", ["newPassphrase"], False, ["1 active", "2 retired"]),
    ("a kit with a waiting key and a seed nobody registered", ["newPassphrase"], False, ["1 active", "2 retired"]),
    ("an earlier kit", ["knowsPassphrase", "loss", "newPassphrase"], True, ["1 retired"]),
    ("a kit with another key under the number", ["knowsPassphrase", "loss", "newPassphrase"], True, ["1 retired"]),
    ("an earlier kit, the newer one is gone", ["newerKit", "knowsPassphrase", "loss", "newPassphrase"], True,
     ["1 retired"]),
    ("an earlier kit, nothing is lost", ["knowsPassphrase", "newPassphrase"], True, ["1 retired"]),
    ("the list changes after it was confirmed", ["knowsPassphrase", "loss", "newPassphrase", "loss"], True,
     ["1 retired"]),
    ("others leave a vault meanwhile", ["knowsPassphrase", "loss", "newPassphrase", "loss"], True, ["1 retired"]),
    ("a file is added meanwhile", ["knowsPassphrase", "loss", "newPassphrase"], True, ["1 retired"]),
    ("no longer counted", ["knowsPassphrase", "loss", "newPassphrase", "loss"], True, ["1 retired"]),
    ("not counted", ["knowsPassphrase", "loss", "newPassphrase"], True, ["1 retired"]),
    ("a part becomes all", ["knowsPassphrase", "loss", "newPassphrase", "loss"], True, ["1 retired"]),
    ("another version is lost", ["knowsPassphrase", "loss", "newPassphrase", "loss"], True, ["1 retired"]),
])
def test_a_restore_asks_what_it_must_and_nothing_else(toy, name, asked, gave_up, rows):
    got = toy["restore"][name]
    assert _asked(got) == asked
    assert got["got"].get("gaveUp") is gave_up, got["got"]
    assert (got["rows"], got["opensWith"], got["sound"], got["left"]) == (rows, "new", True, 0)
    assert got["fromKit"], "the writer was not told that it writes from a kit"


def test_a_write_says_when_nothing_was_stored(toy):
    """The signed request that gives up a key always has the field, null then; any other write leaves it out."""
    assert toy["restore"]["no envelope is stored"]["replaced"] == ["left out"]
    assert toy["restore"]["no envelope is stored, an earlier kit"]["replaced"] == [None]
    for name, first in (("", "left out"), (", an earlier kit", None)):
        one, other = toy["restore"][f"an envelope is stored meanwhile{name}"]["replaced"]
        assert one == first and len(other) == 64, name


@pytest.mark.parametrize("name, puts, left_out, form", [
    ("a key the server never knew, waiting", 1, True, 1),
    ("a key the server never knew, off", 1, True, 1),
    ("a key the server never knew, off, held back", 1, True, 1),
    ("a key the server never knew, waiting by the time of the write", 2, True, 1),
    ("a key the server never knew, off by the time of the write", 2, True, 1),
    ("a newer kit without a key, waiting", 1, False, 1),
    ("a key the server never knew, ready", 1, True, 2),
    ("a key given up before, waiting", 1, False, 2),
    ("a key given up before, off", 1, False, 2),
])
def test_a_server_that_never_knew_the_kits_key_lets_its_person_in(toy, name, puts, left_out, form):
    """Its data may come from a backup older than the kit. While it takes no first envelope of the newer format, the
    account key goes in alone, in the older one, and the page can say what was left out."""
    got = toy["restore"][name]
    assert _asked(got) == ["newPassphrase"]
    assert (got["got"].get("leftOut"), got["got"].get("gaveUp")) == (left_out, False), got["got"]
    assert (got["opensWith"], got["puts"], got["format"], got["left"]) == ("new", puts, form, 0)
    assert got["records"] == ([1] if "given up before" in name else [])


def test_an_envelope_of_the_older_format_that_does_not_open_is_not_sent(toy):
    got = toy["restore"]["a key the server never knew, badly written"]
    assert (got["got"]["failed"], got["puts"], got["same"]) == ("notPrepared", 0, True)


def test_the_question_names_every_vault_that_is_lost(toy):
    asked = [a[1] for a in toy["restore"]["the list changes after it was confirmed"]["asked"] if a[0] == "loss"]
    assert [[v["vault_id"] for v in a["vaults"]] for a in asked] == [["v2", "v1"], ["v2", "v1", "v3"]]
    assert asked[0]["links_lost"] == 3 and [v["files"] for v in asked[0]["vaults"]] == [2, 0]
    assert asked[0]["kitSavedAt"] is None
    newer = [a[1] for a in toy["restore"]["an earlier kit, the newer one is gone"]["asked"] if a[0] == "loss"]
    assert [a["kitSavedAt"] for a in newer] == ["2026-12-01T00:00:00Z"]
    uncounted = next(a[1] for a in toy["restore"]["not counted"]["asked"] if a[0] == "loss")
    assert [v["files"] for v in uncounted["vaults"]] == [None, None], "a number nobody sent is not 0"


@pytest.mark.parametrize("name", [
    "no answer about the loss", "the answer about the loss takes too long", "the server cannot say",
    "a server without the question", "an answer without vaults", "an answer without links",
])
def test_no_restore_gives_up_a_key_while_nobody_can_say_what_is_lost(toy, name):
    got = toy["restore"][name]
    assert (_asked(got), got["got"]["failed"]) == (["knowsPassphrase"], "lossUnknown")
    assert "could not find out what you would lose" in got["got"]["said"]
    assert got["same"] and got["rows"] == ["1 active"] and got["puts"] == 0 and got["left"] == 0


def test_a_list_of_keys_this_page_does_not_understand_decides_nothing(toy):
    lists = toy["almost"]["lists"]
    assert len(lists) == 9
    for name, flows in lists.items():
        # The key in use has a type of its own then, and is not called lost.
        why = "ENVELOPE_UNSUPPORTED" if name == "a type of a later release" else "notUnderstood"
        for flow, got in flows.items():
            if flow == "concerns" and why == "notUnderstood":
                assert got["got"]["failed"] == "keysUnknown", name
            elif flow == "window":
                assert got["got"] == {"active": None, "wait": None}, name
            else:
                assert got["got"]["failed"] == why, (name, flow)
            assert got["same"] and got["rows"] == ["1 active"] and got["left"] == 0, (name, flow)


def test_no_key_is_given_up_on_an_answer_that_is_not_the_promised_one(toy):
    losses = toy["almost"]["losses"]
    assert len(losses) == 17
    for name, got in losses.items():
        assert got["got"]["failed"] == "lossUnknown", name
        assert got["same"] and got["rows"] == ["1 active"] and got["left"] == 0, name


def test_a_write_that_gives_up_a_key_names_what_the_server_listed(toy):
    """The signed body is one text: the id first, then the versions, and the vaults in the order of their ids."""
    named = '[{"vault_id":"v1","generations":[3]},{"vault_id":"v2","epochs":[1,2,10]}]'
    assert toy["restore"]["an earlier kit"]["lostNamed"] == named
    assert toy["restore"]["another version is lost"]["lostNamed"] == named.replace("[3]", "[2,3]")
    assert toy["restore"]["an earlier kit, nothing is lost"]["lostNamed"] == "[]"


def test_the_frozen_losses_are_named_as_their_vectors_name_them():
    vectors = json.loads((ROOT / "tests/fixtures/crypto/pq-registration-v1/pq-registration-v1.json").read_text("utf-8"))
    cases = [c for c in vectors["cases"] if c["kind"] == "envelope-retire"]
    # The frozen write of this kind comes with the routes' contract.
    assert len(cases) >= 2 or not (ROOT / "docs/pq-key-routes-v1.json").exists()
    got = _run("frozenLosses")["frozenLosses"]
    assert set(got) == {c["name"] for c in cases}
    for case in cases:
        frozen = bytes.fromhex("".join(case["body"])).decode("utf-8")
        assert list(json.loads(got[case["name"]])) == list(json.loads(frozen))
        if json.loads(frozen)["gives_up"]:
            lost = frozen[frozen.index('"lost_vaults"'):frozen.index(',"gives_up"')]
            assert lost in got[case["name"]] and case["loss"], case["name"]


@pytest.mark.parametrize("what", ["restore", "change"])
def test_a_loss_too_long_for_one_request_is_not_sent(toy, what):
    fits, over = toy["tooLong"][what]["fits"], toy["tooLong"][what]["over"]
    assert (fits["bytes"], fits["gaveUp"], fits["rows"]) == (1024 * 1024, True, ["1 retired"])
    assert (over["bytes"], over["same"], over["rows"], over["left"]) == (None, True, ["1 active"], 0)
    assert over["asked"] == 0, "a challenge was asked for"
    assert over["said"].startswith(f"This {what} would lose more vaults than one confirmation can name. Nothing was")


@pytest.mark.parametrize("what", ["restore", "change"])
def test_a_loss_the_server_calls_too_long_ends_there(toy, what):
    """It names no vaults then. Only that very answer says so; any other without vaults says nothing of the loss."""
    said = toy["tooLong"][what]["said"]
    assert said["said"] == toy["tooLong"][what]["over"]["said"]
    assert (said["same"], said["asked"], said["questions"], said["rows"], said["left"]) == (
        True, 0, [], ["1 active"], 0)
    for name in ("both", "neither", "another"):
        got = toy["tooLong"][what][name]
        assert (got["failed"], got["same"], got["asked"], got["questions"]) == ("lossUnknown", True, 0, []), name


def test_a_server_busy_with_other_losses_is_asked_again(toy):
    got = toy["restore"]["the server is busy with other losses"]
    assert got["got"]["gaveUp"] is True and got["ownTime"] is True


def test_what_another_tab_stored_since_is_not_written_over(toy):
    """The earlier key is put back only where the server says that what is stored now is what it made of the write."""
    for name, got in toy["almost"]["writes"].items():
        assert (got["got"]["failed"], got["opens"], got["sound"]) == ("elsewhere", "theirs", True), name


def test_a_step_of_a_set_up_is_done_when_the_server_says_so(toy):
    steps = toy["almost"]["steps"]
    for name in ("the key is there, and the answer says nothing", "the key is there, and the answer does not name it",
                 "the key is active, and the answer says nothing"):
        assert steps[name]["got"] == MADE and steps[name]["rows"] == ["1 active"], name
    got = steps["the check is not over"]
    assert "could not read the server's answer" in got["got"]["said"] and got["begun"]
    assert got["rows"] == ["1 pending-pop"] and got["left"] == 0


def test_the_question_what_is_lost_waits_for_a_limited_time(toy):
    assert set(toy["restore"]["an earlier kit"]["limited"]) == {"/ecc/keys/loss?for=restore"}


@pytest.mark.parametrize("name, asked, failed", [
    ("an earlier kit, a newer one is there", ["newerKit"], "Cancelled."),
    ("an earlier kit, the passphrase is known", ["knowsPassphrase"], "Cancelled."),
    ("an earlier kit, not confirmed", ["knowsPassphrase", "loss"], "Cancelled."),
    ("wrong recovery passphrase", [], "AUTH_FAILED"),
    ("older server", [], "ENVELOPE_UNSUPPORTED"),
    ("the server names another list for good", ["knowsPassphrase", "loss", "newPassphrase"], "loss-list-differs"),
])
def test_a_restore_that_stops_changes_nothing(toy, name, asked, failed):
    got = toy["restore"][name]
    assert (_asked(got), got["got"]["failed"]) == (asked, failed)
    assert got["same"] and got["rows"] == ["1 active"] and got["left"] == 0


def test_a_restore_put_back_says_that_the_key_stays_given_up(toy):
    got = toy["restore"]["given up, and stored otherwise"]
    assert (got["got"]["failed"], got["rows"], got["opensWith"]) == ("putBackWithout", ["1 retired"], "forgotten")
    assert "stays given up" in got["got"]["said"] and "Nothing has changed" not in got["got"]["said"]


def test_a_restore_that_was_stored_otherwise_says_to_keep_the_kit(toy):
    got = toy["restore"]["stored otherwise than sent, held back"]["got"]
    assert got["failed"] == "notStored" and "keep your recovery file" in got["said"]


def test_a_kit_is_reported_saved_only_when_the_page_says_so_and_only_for_the_key_it_holds(toy):
    kept = toy["kit"]["kept"]
    assert (kept["before"], kept["said"], kept["statements"], kept["acknowledged"], kept["named"]) == (
        0, "said", 1, [True], [True])
    assert kept["asked"] == 1 and toy["kit"]["a higher cost"]["cost"] == 800000
    for name in ("key in use missing", "no key yet", "older server"):
        got = toy["kit"][name]
        assert (got.get("failed"), got["offered"], got["statements"]) == (None, False, 0), name
        assert got["opensWith"] == "recovery", name
    assert [name for name, got in toy["kit"].items() if got.get("lacks")] == ["key in use missing"]


def test_what_is_noted_of_a_kit_is_read_and_not_guessed_from_the_answer(toy):
    assert toy["kit"]["the note arrives, its answer does not"]["said"] == "said"
    for name in ("the note does not arrive", "the note does not arrive, an earlier one did"):
        assert toy["kit"][name]["said"]["failed"] == "Failed to fetch", name


@pytest.mark.parametrize("name, may, got, after", [
    ("offered", True, "chosen", "active"),
    ("answer lost", True, "chosen", "active"),
    ("answer busy, chosen", True, "chosen", "active"),
    ("offered after the wait", False, None, "active"),
    ("not offered", False, None, "waiting"),
    ("off", False, None, "off"),
    ("older server", False, None, "none"),
])
def test_the_early_choice(toy, name, may, got, after):
    seen = toy["early"][name]
    assert (seen["may"], seen["got"], seen["after"]) == (may, got, after)


def test_an_early_choice_that_never_arrived_is_not_taken_for_one(toy):
    seen = toy["early"]["request lost"]
    assert seen["got"]["failed"] == "Failed to fetch" and (seen["after"], seen["rows"]) == ("waiting", [])


@pytest.mark.parametrize("name, state, held", [
    ("held", "held", 1), ("missing", "missing", 0), ("another key under the number", "missing", 0),
    ("the key under another number", "missing", 0),
    ("waiting", "waiting", 0), ("none", "none", 0), ("older server", "none", 0),
    ("none, and the wait goes on", "none", 0), ("none, and none is made", "none", 0),
])
def test_what_an_unlock_finds(toy, name, state, held):
    got = toy["unlock"][name]
    assert (got["pem"], got["state"], got["held"], got["heldAfterwards"]) == ("private", state, held, 0)
    assert got.get("kitSavedAt") == ("a day" if name == "missing" else None)
    assert got.get("madeAt") == ("2026-12-01T12:00:00Z" if state == "missing" else None)
    if state in ("waiting", "none"):
        assert got["ready"] is (name in ("waiting", "none")), "a set-up would be tried in vain, or never taken up"


def test_a_flow_that_ends_leaves_the_key_an_unlock_gave(toy):
    assert toy["unlock"]["beside"] == {"still": True, "then": True}


ANSWERS = ["delivered twice", "busy", "busy for long", "too many requests", "a timeout of a proxy", "a plain 500",
           "a proxy refuses", "no JSON", "no answer"]


@pytest.mark.parametrize("flow, rows", [("change", ["1 active"]), ("giveUp", ["1 retired"]),
                                        ("restore", ["1 retired"]), ("setUp", ["1 active"])])
def test_a_write_that_was_stored_is_never_said_to_have_failed(toy, flow, rows):
    """What is stored says whether a write was carried out, and not the answer to it. What the caller does next hangs
    on it: the passphrase that counts, a new key in place of the one given up, a recovery kit for a key just made."""
    for name in ANSWERS:
        got = toy["answers"][f"{flow}: {name}"]
        assert (got["done"], got["rows"], got["sound"], got["left"]) == (True, rows, True, 0), name
        assert got["opensWith"] == ("old" if flow == "setUp" else "new"), name
        assert got.get("gaveUp") is {"change": False, "giveUp": True, "restore": True}.get(flow), name
        assert got.get("made") is (True if flow == "setUp" else None), name


@pytest.mark.parametrize("flow", ["change", "giveUp", "restore", "setUp"])
def test_a_write_that_may_still_arrive_is_not_said_to_have_failed_either(toy, flow):
    for name in ("a timeout of a proxy", "a plain 500", "no JSON", "no answer"):
        got = toy["answers"][f"{flow}: {name}, not stored"]
        assert (got["failed"], got["opensWith"]) == ("unconfirmed", "old"), name
        assert "use the one from before" in got["said"]
    for name in ("delivered twice", "busy", "too many requests"):
        assert toy["answers"][f"{flow}: {name}, not stored"]["done"], name
    for name, failed in (("busy for long", "busy"), ("a proxy refuses", "Forbidden")):
        assert toy["answers"][f"{flow}: {name}, not stored"]["failed"] == failed


def test_a_write_that_arrives_late_is_recognised_as_this_pages_own(toy):
    change, restore = toy["late"]["change"], toy["late"]["restore"]
    assert (change["got"].get("failed"), change["opensWith"], change["rows"]) == (None, "new", ["1 active"])
    assert (restore["got"].get("gaveUp"), restore["opensWith"], restore["rows"]) == (True, "new", ["1 retired"])


@pytest.mark.parametrize("name, asked, rows, puts", [
    ("change, asked", ["newPassphrase"], ["1 active"], 1),
    ("change, written", ["newPassphrase"], ["1 active"], 2),
    ("restore, asked", ["newPassphrase"], ["1 active"], 1),
    ("restore, written", ["newPassphrase"], ["1 active"], 2),
    ("restore from an early kit, asked", ["newPassphrase", "knows", "loss"], ["1 retired"], 1),
    ("restore from an early kit, written", ["newPassphrase", "knows", "loss"], ["1 retired"], 2),
    ("another key in use, restore", ["knows", "loss", "newPassphrase", "knows", "loss"], ["1 retired", "2 retired"], 2),
    ("another key in use, change", ["goOnWithout", "loss", "newPassphrase", "goOnWithout", "loss"],
     ["1 retired", "2 retired"], 2),
])
def test_a_key_that_comes_into_use_meanwhile_is_given_up_only_by_consent(toy, name, asked, rows, puts):
    """The page looks again after the last answer; between that look and the write the server refuses."""
    got = toy["meanwhile"][name]
    assert (got["asked"], got["rows"], got["puts"], got["opensWith"]) == (asked, rows, puts, "new")
    assert got["sound"] and got["left"] == 0 and got["got"]["gaveUp"] is ("retired" in rows[-1])


def test_a_key_made_between_two_reads_is_not_missing(toy):
    got = toy["between"]
    assert got["change"]["got"].get("failed") is None and got["change"]["records"] == [1]
    assert got["kit"]["got"]["lacksKeyInUse"] is got["kit, after the question"]["got"]["lacksKeyInUse"] is False
    assert got["unlock"]["got"] == got["unlock, held back"]["got"] == {"state": "changed"}
    assert all(g["sound"] and g["left"] == 0 for g in got.values())


def test_a_person_whose_stored_key_lacks_the_one_in_use_can_go_on_without_it(toy):
    got = toy["without"]["goes on"]
    assert [a[0] for a in got["asked"]] == ["goOnWithout", "loss", "new"]
    assert got["asked"][0][1] == {"kitSavedAt": "2026-12-02T00:00:00Z", "madeAt": "2026-12-01T12:00:00Z"}
    about = got["asked"][1][1]
    assert about["fromFile"] is False and about["identityPem"] == "private" and about["vaults"][0]["vault_id"] == "v1"
    assert got["got"]["gaveUp"] and got["again"] == MADE and got["left"] == 0
    assert (got["rows"], got["records"]) == (["1 retired", "2 retired", "3 active"], [1, 3])
    assert [a[0] for a in toy["without"]["nothing is lost"]["asked"]] == ["goOnWithout", "new"]


@pytest.mark.parametrize("name, asked, failed", [
    ("has a file", ["goOnWithout"], "Cancelled."), ("not confirmed", ["goOnWithout", "loss"], "Cancelled."),
    ("nobody can say", ["goOnWithout"], "lossUnknown"),
])
def test_going_on_without_the_key_stops_at_any_answer_that_is_not_yes(toy, name, asked, failed):
    got = toy["without"][name]
    assert ([a[0] for a in got["asked"]], got["got"]["failed"], got["same"]) == (asked, failed, True)
    assert got["rows"] == ["1 retired", "2 active"] and got["left"] == 0


def test_a_passphrase_changed_elsewhere_while_a_question_waits_is_not_called_wrong(toy):
    assert toy["without"]["another passphrase meanwhile"]["got"]["failed"] == "elsewhere"
    assert toy["kit"]["another passphrase meanwhile"]["failed"] == "elsewhere"


def test_a_refusal_that_says_the_picture_is_old_starts_a_fresh_look(toy):
    reload = {"zk-key-proof-malformed", "zk-key-proof-required", "zk-envelope-client-too-old", "replaces-required",
              "not-own-component"}
    assert len(toy["reasons"]) == 21
    for reason, got in toy["reasons"].items():
        assert got == ("Refused. Reload the page and try again." if reason in reload else "active"), reason


def test_keys_that_begin_to_wait_before_the_registration_end_in_one_key_or_one_sentence(toy):
    got = toy["overtaken"]
    assert len(got) == 8
    for name, one in got.items():
        assert one["left"] == 0 and one["sound"], name
        assert one["puts"] == one["registrations"] <= 3, f"{name}: tried without end"
        assert one["again"]["state"] == "active", name
        assert [row.split()[1] for row in one["after"]].count("active") == 1, name
        assert not any("pending-pop" in row for row in one["after"]), name
    # Its seed is stored nowhere: it goes by name with the next write, and the page's own key takes the next number.
    assert got["1, its envelope lost"]["rows"] == ["1 retired", "2 active"]
    assert got["2, its envelope lost"]["rows"] == ["1 retired", "2 retired", "3 active"]
    for times in (3, 99):
        assert got[f"{times}, its envelope lost"]["got"]["failed"] == "waiting-exists"
    # Its seed is in the stored envelope: the page finishes that key.
    for times in (1, 2, 3, 99):
        one = got[f"{times}, its envelope stored"]
        assert (one["rows"], one["seeds"], one["puts"]) == (["1 active"], ["other 1"], 1)


def test_no_seed_and_no_key_is_left_wherever_a_lock_finds_a_flow(toy):
    got = toy["seedsAtTheEnd"]
    assert got["left"] == []
    assert got["stops"] == {"unlock": 1, "missing": 2, "setUp": 10, "finish": 6, "change": 11, "kit": 8,
                            "restore": 13, "early": 6}
    assert got["calls"] == {"unlock": 2, "missing": 2, "setUp": 2, "finish": 2, "change": 5, "kit": 5, "restore": 3,
                            "early": 1}


def test_the_seeds_an_unlock_found_go_with_a_lock_and_with_the_next_unlock(toy):
    assert toy["unlock"]["seeds"] == {"before": 1, "after": 1, "again": 1, "unlocked": 0}
    assert toy["unlock"]["locked"] == "locked", "a key that was not looked for is said to be missing"


def test_what_the_key_window_is_told(toy):
    assert toy["status"] == {"in use": [1, "converted"], "not shown yet": [None, "ready"],
                             "waiting": [None, "waiting"], "older server": [None, None]}


def test_which_changes_of_the_envelope_are_these_flows(toy):
    assert toy["concerns"] == {
        "version 1, no key": "known, as before", "version 2": "known, here",
        "version 1 with a key in use": "known, here", "version 2 on an older server": "older, here",
        "version 1 on an older server": "older, as before", "a kit of version 2": "known, here",
        "damaged": "ENVELOPE_INVALID", "a kit, damaged": "known, as before",
        "a kit, damaged with a key in use": "known, here", "a kit, of a later release": "ENVELOPE_UNSUPPORTED",
        "a kit of version 1": "known, as before", "a kit of version 1, version 2 held back": "known, here",
    }


def test_what_a_person_is_told_of_the_wait(toy):
    said = toy["sentences"]
    assert said["waiting"] == [
        "Your post-quantum key can be made on 2027-01-10 at the earliest.",
        "Desktop 0.2 cannot open it yet. It last used your key on 2026-12-11.",
        "An app without a name cannot open it yet. It last used your key on 2026-12-12."]
    assert said["none"] == said["ready"] == said["fresh"] == []
