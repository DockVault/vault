"""The page seals and opens the calendar's texts as the document says: static/js/calendar_keys.js run in Node with the
vault's own library (tests/js/calendar_keys.js), which wraps each text's key for each of its people. What the vectors
hold is opened here, and what is written here the reference opens (tests/calendar_reference.py).
"""
import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import calendar_reference as ref
import crypto_reference_vectors as vectors

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "tests" / "fixtures" / "crypto" / "calendar-v1"
TEXTS = {one["kind"]: one for one in vectors.load_unreleased_vector(FOLDER / "calendar-v1.json")["sealed"]}
WRAPS = vectors.load_unreleased_vector(FOLDER / "calendar-v1-wraps.json")
NOT_OPENED = vectors.load_unreleased_vector(FOLDER / "calendar-v1-refusals.json")["sealed"]
SAID = {"unsupported": {"why": "later"}, "damaged": {"why": "damaged"}}
KEYS = WRAPS["keys"]
OF = {"wrap-event": "event", "wrap-answer": "note", "wrap-book": "own", "wrap-roster": "list"}
WRITTEN_BY = {"event": "ada", "note": "bob", "own": "ada", "list": "ada"}
READ_BY = {"event": ("ada", "bob"), "note": ("bob", "ada"), "own": ("ada",), "list": ("ada",)}


def _hex(value) -> bytes:
    return bytes.fromhex("".join(value) if isinstance(value, list) else value)


def _b64(raw) -> str:
    return base64.b64encode(raw).decode()


def _words(kind):
    return json.loads("".join(TEXTS[kind]["words"]))


def _person(name, id_=None):
    return {"id": id_ or KEYS[name]["id"], "scalar": _hex(KEYS[name]["private_scalar"]).hex(),
            "point": _hex(KEYS[name]["public_point"]).hex()}


def _place(kind, **other):
    text = TEXTS[kind]
    return {"owner": text["vault_id"], "subject": text["object_id"], "number": text["epoch"],
            "copies": text["copies"], "savedAt": text["saved_at"], **other}


def _to_open(case, **changed):
    case = {**case, **changed}
    return {"name": case["name"], "kind": OF[case["kind"]], "reader": _person(case["recipient"], case["recipient_id"]),
            "item": {"text": _b64(_hex(TEXTS[case["sealed_text"]]["sealed"])), "key": case["wrap"],
                     "sender": _b64(_hex(KEYS[case["sender"]]["public_point"]))},
            "place": _place(OF[case["kind"]], subject=case["subject_id"], number=case["revision"])}


def _with_its_key(case):
    """A sealed text to open with its own key, as where the vault hands one out: no wrap stands before it."""
    text = {**TEXTS[case["of"]], **case}
    sealed, key, place = _hex(text["sealed"]), _hex(text["key"]), (text["vault_id"], text["object_id"], text["epoch"])
    if "grown" in case:
        how = dict(case["grown"])
        sha384 = how.pop("sha384")
        sealed = ref.grown_text(key, ref.open_text(key, sealed, *place), *place, **how)
        assert hashlib.sha384(sealed).digest() == _hex(sha384)
    return {"name": case["name"], "kind": case["of"], "reader": _person("bob"),
            "item": {"text": _b64(sealed), "copy": _b64(_hex(text["key"]))},
            "place": {**_place(case["of"]), "owner": text["vault_id"], "subject": text["object_id"],
                      "number": text["epoch"]}}


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    cases = {case["name"]: case for case in WRAPS["cases"]}
    given = {
        "people": {name: _person(name) for name in ("ada", "bob")},
        "wraps": [_to_open(case) for case in cases.values()] + [
            _to_open(cases[one["case"]], name=one["name"], wrap=one["wrap"]) for one in WRAPS["also"]],
        "refusals": [_to_open(cases[one["case"]], **{k: v for k, v in one.items() if k != "case"})
                     for one in WRAPS["refusals"]] + [_with_its_key(one) for one in NOT_OPENED],
        "seal": {kind: {"by": WRITTEN_BY[kind], "people": READ_BY[kind], "words": _words(kind), "place": _place(kind)}
                 for kind in TEXTS}}
    done = subprocess.run([node, str(ROOT / "tests" / "js" / "calendar_keys.js")], input=json.dumps(given),
                          capture_output=True, text=True, encoding="utf-8", timeout=100)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_the_page_opens_every_frozen_wrap_and_text(seen):
    cases = {case["name"]: case for case in WRAPS["cases"]}
    for case in [*WRAPS["cases"], *({**cases[one["case"]], **one} for one in WRAPS["also"])]:
        text = TEXTS[case["sealed_text"]]
        assert seen["opened"][case["name"]] == ["".join(text["words"]), text["copies"], text["saved_at"],
                                                _hex(text["sha384"]).hex()], case["name"]


def test_what_does_not_open_is_damaged_or_of_a_later_page_as_the_document_says(seen):
    """Mutations: the page takes chunks of another size, and calls a later content format damaged; both caught."""
    refused = [*WRAPS["refusals"], *NOT_OPENED]
    assert seen["refused"] == {one["name"]: SAID[one["answer"]] for one in refused}
    assert len(seen["refused"]) == len(refused)


def test_a_wrap_for_another_key_is_told_as_a_newer_pages_by_its_first_bytes(seen):
    """The vault's own library looks at them before it uses a key. Mutation: a suite nobody knows is damaged there, and
    a person is told that an event is lost where loading the page again would open it: caught."""
    assert seen["from_later"] == {"today": False, "version": True, "suite": True, "longer": True, "purpose": False}


@pytest.mark.parametrize("kind", TEXTS)
def test_what_the_page_seals_the_reference_opens_for_each_person(seen, kind):
    got, text, by = seen["sealed"][kind], TEXTS[kind], WRITTEN_BY[kind]
    sealed = base64.b64decode(got["text"], validate=True)
    assert got["sha384"] == hashlib.sha384(sealed).hexdigest()
    assert set(got["keys"]) == {KEYS[name]["id"] for name in READ_BY[kind]}
    keys = set()
    for name in READ_BY[kind]:
        wrap = got["keys"][KEYS[name]["id"]]
        assert wrap["key_sha384"] == hashlib.sha384(_hex(KEYS[name]["public_point"])).hexdigest()
        keys.add(ref.open_wrap(next(k for k, v in OF.items() if v == kind), wrap["key"], sealed,
                               subject=text["object_id"], recipient_id=KEYS[name]["id"], number=text["epoch"],
                               own=_hex(KEYS[name]["private_scalar"]), sender=_hex(KEYS[by]["public_point"])))
    key, = keys
    block = ref.open_text(key, sealed, text["vault_id"], text["object_id"], text["epoch"])
    assert ref.read_block(kind, block) == {"words": _words(kind), "copies": text["copies"],
                                           "saved_at": text["saved_at"]}
    # The key goes beside a text that says the server has one, and beside no other.
    assert got["key"] == (_b64(key) if text["copies"] == 1 else None)
    assert key != _hex(text["key"])


def test_one_more_person_gets_the_key_of_the_text_as_it_stands(seen):
    text, bob = TEXTS["event"], KEYS["bob"]
    assert list(seen["more"]) == [bob["id"]]
    sealed = base64.b64decode(seen["sealed"]["event"]["text"])
    key = ref.open_wrap("wrap-event", seen["more"][bob["id"]]["key"], sealed, subject=text["object_id"],
                        recipient_id=bob["id"], number=text["epoch"], own=_hex(bob["private_scalar"]),
                        sender=_hex(KEYS["ada"]["public_point"]))
    assert _b64(key) == seen["sealed"]["event"]["key"]


def test_a_text_the_vault_opened_for_somebody_without_a_key(seen):
    assert seen["by_copy"] == json.dumps(_words("event"), ensure_ascii=False, separators=(",", ":"))
    assert seen["closed"]["by_copy"] == 1


def test_a_public_key_is_looked_at_as_it_will_be_used(seen):
    point = _hex(KEYS["bob"]["public_point"])
    assert seen["look"] == {"point": _b64(point), "sha384": hashlib.sha384(point).hexdigest(),
                            "fingerprint": "-----BEGIN PUBLIC KEY-----"}
    mine = _hex(KEYS["ada"]["public_point"])
    assert seen["own"] == {"point": _b64(mine), "sha384": hashlib.sha384(mine).hexdigest()}


def test_ones_own_calendar_and_the_list_of_people_are_wrapped_for_nobody_else(seen):
    """Not even where a page asks for it. Mutation: 'anybody' for either kind in the library."""
    assert seen["for_others"] == {"own": "INVALID_INPUT", "list": "INVALID_INPUT"}


def test_a_person_whose_key_was_not_found_gets_no_wrap(seen):
    """Never one for the writer in their place. Mutation: the writer's own point where a person has none."""
    assert seen["no_point"] == "INVALID_INPUT"


def test_nothing_is_handed_over_that_does_not_open_again_or_while_the_key_is_closed(seen):
    assert seen["not_read_back"] == seen["not_what_was_meant"] == {"why": "damaged"}
    assert seen["closed"]["own"] is None
    assert seen["no_half"] == {"why": "locked"}
    assert seen["closed"]["open"] == seen["closed"]["seal"] == {"why": "locked"}


def test_no_key_of_a_text_stays_where_the_page_had_it(seen):
    """Mutations: seal() or open() leaves the bytes of the key as they were."""
    assert seen["keys_held"] == [False, False]


def test_a_browser_without_cryptography_is_no_damage(seen):
    assert seen["no_cryptography"] == [None, "CRYPTO_UNAVAILABLE"]


def test_a_key_nobody_can_use_says_why(seen):
    """An error without a reason would end the reading of every other event of the page."""
    assert seen["odd_key"] == [{"why": "damaged"}] * 4


def test_a_new_key_of_the_same_person_is_seen_without_loading_the_page_again(seen):
    assert seen["another_key"] is True


def test_a_key_that_locks_in_the_middle_is_told_as_locked(seen):
    """Never as damage, which reads as if the event were lost. Mutation: the library gets a key that is not there."""
    assert len(seen["locks"]) > 6 and all(one == {"why": "locked"} for one in seen["locks"]), seen["locks"]
