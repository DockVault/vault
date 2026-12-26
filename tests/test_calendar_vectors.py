"""The calendar's encrypted texts: the frozen vectors, the reference, the document, the page's code and the server's
agree.

``docs/design/vault-calendar-encryption-v1.md`` defines them. The reference (tests/calendar_reference.py) was written
from it and imports nothing of the application; the vectors in tests/fixtures/crypto/calendar-v1/ are made with it and
pinned by hash.
"""
import base64
import functools
import hashlib
import json
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import calendar_reference as ref  # noqa: E402
import crypto_reference_vectors as vectors  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import crypto_policy  # noqa: E402
from app.core.crypto_suites import REGISTRY  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "tests" / "fixtures" / "crypto" / "calendar-v1"
DOCUMENT = (ROOT / "docs" / "design" / "vault-calendar-encryption-v1.md").read_text(encoding="utf-8")
PAGE = ROOT / "static" / "js" / "calendar_text.js"


@functools.cache
def _load(name):
    return vectors.load_unreleased_vector(FOLDER / f"calendar-v1{name}.json")


GOOD, REFUSED, WRAPS = _load("")["cases"], _load("-refusals")["cases"], _load("-wraps")
NOT_OPENED = _load("-refusals")["sealed"]
SEALED = {entry["kind"]: entry for entry in _load("")["sealed"]}


def _hex(value) -> bytes:
    return bytes.fromhex("".join(value) if isinstance(value, list) else value)


def _raw(case) -> bytes:
    if "words_hex" in case:
        return _hex(case["words_hex"])
    return "".join(p if isinstance(p, str) else p[0] * p[1] if len(p) == 2 else "".join(
        p[0].replace("%08x", f"{n:08x}") for n in range(p[1], p[2] + 1)) for p in case["words"]).encode("utf-8")


def _block(case) -> bytes:
    """The bytes a case describes, put together here a second time."""
    raw = _raw(case)
    first = _hex(case["first"]) if "first" in case else ref.TEXTS[case["kind"]].magic + bytes(28)
    block = (first + bytes([case["copies"]]) + case["saved_at"].to_bytes(8, "big")
             + case.get("length", len(raw)).to_bytes(4, "big") + raw + _hex(case.get("after", "")))
    block = block.ljust(case["size"], b"\0")
    assert len(block) == case["size"] and hashlib.sha256(block).hexdigest() == case["sha256"], case["name"]
    return block


def _in_the_page(work: str, given):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = ("globalThis.window = globalThis;\n" + PAGE.read_text(encoding="utf-8")
              + "\nconst given = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
              + f"const work = {work};\n"
              + "const out = given.map((one) => { try { return work(one); } catch (e) { return e.code; } });\n"
              + "console.log(JSON.stringify(out));")
    done = subprocess.run([node, "-e", script], input=json.dumps(given), capture_output=True, text=True,
                          encoding="utf-8", timeout=100)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


# The text as part of a larger buffer, as an opened one is.
READ = """({ kind, block }) => {
    const bytes = Buffer.from(block, 'base64');
    const larger = new Uint8Array(bytes.length + 20).fill(7);
    larger.set(bytes, 9);
    const got = CalendarText.read(kind, larger.subarray(9, 9 + bytes.length));
    return [JSON.stringify(got.words), got.copies, got.savedAt];
}"""


def _read_by_the_page(cases):
    return _in_the_page(READ, [{"kind": c["kind"], "block": base64.b64encode(_block(c)).decode()} for c in cases])


# --------------------------------------------------------------------------- the files

def test_the_vectors_are_the_ones_that_were_frozen():
    manifest = json.loads((FOLDER / "manifest.json").read_text(encoding="utf-8"))
    assert {entry["path"] for entry in manifest["vectors"]} == {p.name for p in FOLDER.iterdir()} - {"manifest.json"}
    for entry in manifest["vectors"]:
        assert hashlib.sha256((FOLDER / entry["path"]).read_bytes()).hexdigest() == entry["sha256"], entry["path"]
    names = [case["name"] for case in (*GOOD, *REFUSED, *_load("")["plans"], *NOT_OPENED, *WRAPS["cases"],
                                       *WRAPS["also"], *WRAPS["refusals"], *WRAPS["copies"])]
    assert len(set(names)) == len(names)


def test_the_reference_reads_what_the_vectors_say():
    for case in GOOD:
        read = ref.read_block(case["kind"], _block(case))
        assert (ref.spell(read["words"]), read["copies"], read["saved_at"]) == (
            _raw(case), case["copies"], case["saved_at"]), case["name"]
    for case in REFUSED:
        with pytest.raises(ref.Unsupported if case["answer"] == "unsupported" else ref.Damaged):
            ref.read_block(case["kind"], _block(case))


# --------------------------------------------------------------------------- the page

def test_the_page_opens_every_good_text():
    for case, got in zip(GOOD, _read_by_the_page(GOOD), strict=True):
        assert got == [_raw(case).decode("utf-8"), case["copies"], case["saved_at"]], case["name"]


def test_the_page_says_of_every_other_one_what_the_document_says():
    codes = {"unsupported": "CONTENT_UNSUPPORTED", "damaged": "CONTENT_INVALID"}
    for case, got in zip(REFUSED, _read_by_the_page(REFUSED), strict=True):
        assert got == codes[case["answer"]], case["name"]


def test_the_page_writes_the_same_bytes_and_no_block_larger_than_it_needs():
    written = [case for case in GOOD if not case.get("reader_only")]
    work = """({ kind, words, copies, savedAt }) => Buffer.from(
        CalendarText.block(kind, words, { copies, savedAt })).toString('base64')"""
    given = [{"kind": c["kind"], "words": dict(reversed(json.loads(_raw(c)).items())), "copies": c["copies"],
              "savedAt": c["saved_at"]} for c in written]
    for case, got in zip(written, _in_the_page(work, given), strict=True):
        assert got == base64.b64encode(_block(case)).decode(), case["name"]
    assert {case["size"] for case in written} == {512, 1024, 2048, 4096, 8192, 12288, 16384, 28672, 434176}
    others = [case for case in GOOD if case.get("reader_only")]
    given = [{"kind": c["kind"], "words": json.loads(_raw(c)), "copies": c["copies"], "savedAt": c["saved_at"]}
             for c in others]
    made = {case["name"]: got for case, got in zip(others, _in_the_page(work, given), strict=True)}
    smaller = "a note in a larger block than it needs"
    assert len(base64.b64decode(made.pop(smaller))) == 512 < next(c["size"] for c in others if c["name"] == smaller)
    assert len(made) == 19 and set(made.values()) == {"INVALID_INPUT"}, made


# --------------------------------------------------------------------------- the server

def _beside(kind, words, case):
    """What was sent beside a text that says ``words``."""
    entry = SEALED[kind]
    if kind == "note":
        return {"event": uuid.UUID(entry["object_id"]), "person": uuid.UUID(entry["vault_id"]),
                "number": entry["epoch"], "revision": words["revision"], "answer": words["answer"],
                "time": words["time"], "suggests": words["proposes"] is not None,
                "readers": "server" if case["copies"] else "nobody"}
    start = datetime(1970, 1, 1)
    return {"organiser": uuid.UUID(entry["vault_id"]), "id": uuid.UUID(entry["object_id"]), "revision": entry["epoch"],
            "readers": "server" if case["copies"] else "nobody",
            "people": {uuid.UUID(one) for one in reversed(words["people"] or [])}, "all_day": words["all_day"],
            "times": [] if words["months"] else [
                (start + timedelta(seconds=a), start + timedelta(seconds=b), what) for a, b, what in words["times"]],
            "months": words["months"] and tuple(words["months"]), "state": words["state"],
            "vote_ends": None if words["vote_ends"] is None else start + timedelta(seconds=words["vote_ends"]),
            "people_visible": words["people_visible"], "series": words["series"] and uuid.UUID(words["series"]),
            "asked": words["asked"],
            "replaces": None if words["replaces"] is None else start + timedelta(seconds=words["replaces"])}


def _refused_by_the_server(case, beside):
    kind, entry = case["kind"], SEALED[case["kind"]]
    key = _hex(entry["key"])
    sealed = ref.seal_text(key, _block(case), entry["vault_id"], entry["object_id"], entry["epoch"],
                           blob_id=_hex(entry["blob_id"]), nonce=_hex(entry["nonce"]))
    try:
        (cf.open_event if kind == "event" else cf.open_note)(key, sealed, beside)
    except cf.DoesNotFit as why:
        return str(why)
    return None


def test_the_server_opens_every_good_text_and_finds_what_was_sent_beside_it():
    for case in GOOD:
        if case["kind"] in ("event", "note"):
            assert _refused_by_the_server(case, _beside(case["kind"], json.loads(_raw(case)), case)) is None, case[
                "name"]


# What the server was not told it does not look at: a page's reader refuses these, and a page reads back what it wrote.
NOT_LOOKED_AT = {
    "a name in when it does not know", "a name in a rule it does not know", "a rule it does not know",
    "a title that is a number", "an icon with a capital", "an icon with a digit", "an icon of 21 letters",
    "an icon that is null", "an icon with a new line after it", "an icon that is a list",
    "nothing in when", "an empty entry in when", "an entry that is no object",
    "an entry in another order", "a clock there is not", "an entry of whole days in an event of hours",
    "a rule without an end", "a rule with two ends", "a fifth Monday", "two entries in a planned event",
    "a week without days", "an eighth day of the week", "a week that starts on day 0", "a rule for no times",
    "every 0 weeks", "a rule whose word is a list", "an eighth weekday", "the 32nd of a month",
    "the 13th month of a year", "a clock with one digit", "minutes below nothing", "nothing in the days left out",
    "two names in one, in an entry", "a proposal that ends before it begins", "a proposal before 1970",
    "a series that goes on as False", "a series that goes on as '2028-03-15'", "a series that goes on as 1",
    "a series that goes on, and no day so far", "a series that goes on, before the day so far",
    "a proposal after 2199", "no time that was answered to", "a time that was answered to and ends before it begins",
    "a time that was answered to and ends after 2199", "a time that was answered to and has a third value",
    "beside it: nothing said of what is beside it", "beside it: one word twice",
    "beside it: two words in another order", "beside it: a word with a capital", "beside it: no word",
    "beside it: a word of 21 letters", "beside it: a word with a new line after it",
    "beside it: a hash one digit short", "beside it: a word alone", "beside it: a third value",
    "a day with a new line after it", "a clock with a new line after it", "a day in Arabic digits",
    "a clock in Arabic digits", "a word for a day", "a word for a day left out", "a zone that is a number",
    "a zone that is null", "a name of a rule in an entry", "a name of an entry in a rule",
    "goesOn as null, where the rule is wrong as well", "goesOn after count", "a word for the last day",
    "a year without its month", "the 0th of a month", "a month by its date and by its weekday",
    "days of a week in a rule by the month", "a text that is null", "a place that is a list",
    "a note whose words are null"}


def test_the_server_refuses_every_other_one_but_for_what_it_was_never_told():
    seen = set()
    for case in REFUSED:
        if case["kind"] not in ("event", "note"):
            continue
        beside = _beside(case["kind"], json.loads(SEALED[case["kind"]]["words"][0]), {"copies": 1})
        why = _refused_by_the_server(case, beside)
        seen |= {case["name"]} if why is None else set()
    assert not seen - NOT_LOOKED_AT, seen - NOT_LOOKED_AT
    assert not NOT_LOOKED_AT - seen, NOT_LOOKED_AT - seen


def test_the_sealed_texts_are_the_content_format_with_the_documents_slots():
    slots = {"event": 3, "note": 5, "own": 7, "list": 4}
    kinds = {"event": cf.EVENT, "note": cf.NOTE, "own": cf.BOOK, "list": cf.LIST}
    for kind, entry in SEALED.items():
        sealed, block = _hex(entry["sealed"]), None
        assert hashlib.sha384(sealed).digest() == _hex(entry["sha384"]) and entry["epoch"] == slots[kind]
        assert cf.text_sha384(sealed) == _hex(entry["sha384"]).hex()
        block = ref.open_text(_hex(entry["key"]), sealed, entry["vault_id"], entry["object_id"], entry["epoch"])
        assert ref.read_block(kind, block)["words"] == json.loads(_raw(entry)) and len(sealed) == len(block) + 56
        cf.check_text(kinds[kind], sealed)


def test_a_sealed_text_that_does_not_open_is_refused_by_the_reference_and_the_server():
    """The page's answers are in tests/test_calendar_keys_js.py."""
    entry = SEALED["note"]
    words = json.loads(_raw(entry))
    for case in NOT_OPENED:
        if "grown" in case:
            continue
        now = {**entry, **case}
        text = _hex(now["sealed"])
        with pytest.raises(ref.Unsupported if case["answer"] == "unsupported" else ref.Damaged):
            ref.open_text(_hex(entry["key"]), text, now["vault_id"], now["object_id"], now["epoch"])
        with pytest.raises((cf.ShapeError, cf.DoesNotFit)):
            cf.check_text(cf.NOTE, text)                    # as every text that comes in, before it is opened
            cf.open_note(_hex(entry["key"]), text, _beside("note", words, entry) | {
                "event": uuid.UUID(now["object_id"]), "person": uuid.UUID(now["vault_id"]), "number": now["epoch"]})
    assert {case["answer"] for case in NOT_OPENED} == {"unsupported", "damaged"} and len(NOT_OPENED) == 27


def _grown(case) -> bytes:
    entry, how = SEALED[case["of"]], dict(case["grown"])
    place, sha384 = (entry["vault_id"], entry["object_id"], entry["epoch"]), how.pop("sha384")
    text = ref.grown_text(_hex(entry["key"]), ref.open_text(_hex(entry["key"]), _hex(entry["sealed"]), *place), *place,
                          **how)
    assert hashlib.sha384(text).digest() == _hex(sha384)
    return text


def test_a_text_that_grew_into_two_chunks_is_a_later_pages_and_not_a_damaged_one():
    """Unless it is one. Mutation: the reference takes one chunk alone, which would be "damaged"; caught."""
    cases, entry = [one for one in NOT_OPENED if "grown" in one], SEALED["event"]
    assert [case["answer"] for case in cases] == ["unsupported"] * 2 + ["damaged"] * 5
    for case in cases:
        text = _grown(case)
        with pytest.raises(cf.ShapeError):
            cf.check_text(cf.EVENT, text)
        if case["answer"] == "damaged":
            with pytest.raises(ref.Damaged):
                ref.open_text(_hex(entry["key"]), text, entry["vault_id"], entry["object_id"], entry["epoch"])
            continue
        block = ref.open_text(_hex(entry["key"]), text, entry["vault_id"], entry["object_id"], entry["epoch"])
        assert len(block) == 1024 * 1024 + 4096
        with pytest.raises(ref.Unsupported):
            ref.read_block("event", block)


def test_the_servers_own_copy_of_a_key_is_the_one_the_document_describes(monkeypatch):
    from app.core import calendar_settings, readers, security
    assert {case["kind"] for case in WRAPS["copies"]} == {calendar_settings.EVENT, calendar_settings.ANSWER}
    for case in WRAPS["copies"]:
        entry = SEALED[case["sealed_text"]]
        key, sealed = _hex(entry["key"]), _hex(entry["sealed"])
        assert ref.open_copy(case["deployment_key"].encode(), case["copy"], sealed, kind=case["kind"],
                             item=case["item_id"], number=case["revision"]) == key
        monkeypatch.setattr(security.settings, "encryption_key", case["deployment_key"])
        monkeypatch.setattr(security.secrets, "token_bytes", lambda n, case=case: bytes.fromhex(case["nonce"]))
        its = {"kind": case["kind"], "item_id": uuid.UUID(case["item_id"]), "number": case["revision"],
               "holder": readers.SERVER}
        assert security.seal_item_key(key, sealed, **its) == case["copy"]
        assert security.open_item_key(case["copy"], sealed, **its) == key


# --------------------------------------------------------------------------- the wraps

def test_the_wraps_open_as_the_document_says_and_no_other_way():
    keys, cases = WRAPS["keys"], {case["name"]: case for case in WRAPS["cases"]}

    def opened(case):
        return ref.open_wrap(case["kind"], case["wrap"], _hex(SEALED[case["sealed_text"]]["sealed"]),
                             subject=case["subject_id"], recipient_id=case["recipient_id"], number=case["revision"],
                             own=_hex(keys[case["recipient"]]["private_scalar"]),
                             sender=_hex(keys[case["sender"]]["public_point"]))
    for case in cases.values():
        assert opened(case) == _hex(case["key"]) == _hex(SEALED[case["sealed_text"]]["key"]), case["name"]
    for other in WRAPS["also"]:
        assert opened({**cases[other["case"]], "wrap": other["wrap"]}) == _hex(cases[other["case"]]["key"])
        assert cf.wrap_of(cf.EVENT, other["wrap"]) == other["wrap"]
    for other in WRAPS["refusals"]:
        with pytest.raises(ref.Unsupported if other["answer"] == "unsupported" else ref.Damaged):
            opened({**cases[other["case"]], **{k: v for k, v in other.items() if k not in ("name", "case", "answer")}})
        # The server does not work with the point: it is the reader who finds out that it is none.
        if "wrap" in other and not other["name"].endswith(("the last bit", "past the prime, made so", "of noughts",
                                                           "not on the curve")):
            with pytest.raises(cf.ShapeError):              # the server takes the eight bytes and the length of today
                cf.wrap_of({"wrap-event": cf.EVENT, "wrap-answer": cf.NOTE, "wrap-book": cf.BOOK,
                            "wrap-roster": cf.LIST}[cases[other["case"]]["kind"]], other["wrap"])
    swapped = [other["name"] for other in WRAPS["refusals"] if other["name"].endswith("the other one of the two")]
    assert len(swapped) == 2


def test_the_server_knows_a_wrap_by_its_eight_bytes_and_its_length():
    kinds = {"wrap-event": cf.EVENT, "wrap-answer": cf.NOTE, "wrap-book": cf.BOOK, "wrap-roster": cf.LIST}
    headers = {"wrap-event": "44565a32040a0281", "wrap-answer": "44565a32040b0291", "wrap-book": "44565a32040c02a1",
               "wrap-roster": "44565a32041102b1"}
    for case in WRAPS["cases"]:
        raw = base64.b64decode(case["wrap"])
        assert raw[:8].hex() == headers[case["kind"]] == WRAPS["suites"][case["kind"]]["header"] and len(raw) == 165
        for kind, of_the_server in kinds.items():
            if kind == case["kind"]:
                assert cf.wrap_of(of_the_server, case["wrap"]) == case["wrap"]
            else:
                with pytest.raises(cf.ShapeError):
                    cf.wrap_of(of_the_server, case["wrap"])
        for at in range(9):
            with pytest.raises(cf.ShapeError):
                cf.wrap_of(kinds[case["kind"]], base64.b64encode(
                    raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:]).decode())
        for wrong in (raw[:-1], raw + b"\0", b""):
            with pytest.raises(cf.ShapeError):
                cf.wrap_of(kinds[case["kind"]], base64.b64encode(wrong).decode())
        with pytest.raises(cf.ShapeError):
            cf.wrap_of(kinds[case["kind"]], case["wrap"] + "\n")


# --------------------------------------------------------------------------- the document

def test_the_registry_holds_the_four_wraps_under_the_same_numbers_and_names():
    """The web app's library reads and makes them; no page writes one before the calendar's texts are saved, and both
    are said in one release."""
    held = {suite.kind: suite for suite in REGISTRY.suites if suite.kind in ref.WRAPS}
    assert {kind: (int(suite.id, 16), suite.name, suite.key_suite, suite.status) for kind, suite in held.items()} == {
        kind: (wrap.suite, wrap.name, "dv-key-p384", "allowed") for kind, wrap in ref.WRAPS.items()}
    assert {kind: (suite.params["purpose"], suite.params["hkdf_info"].encode(), suite.params["length"])
            for kind, suite in held.items()} == {
        kind: (wrap.purpose, wrap.label, 165) for kind, wrap in ref.WRAPS.items()}
    assert set(crypto_policy.CALENDAR_KINDS) == set(ref.WRAPS)
    assert crypto_policy.CALENDAR_WRITER is cf.READY
    level = REGISTRY.wrap_level("calendar-p384-v4")
    assert set(level.suites) == {wrap.name for wrap in ref.WRAPS.values()}
    assert level.name not in crypto_policy.wrap_levels(), "a setting of a vault can name the calendar's wraps"


def test_the_document_names_the_same_numbers_labels_fields_and_sizes():
    for kind, wrap in ref.WRAPS.items():
        assert (f"| `{kind}` | `0x{wrap.purpose:02x}` | `0x{wrap.suite:04x}` `{wrap.name}` | "
                f"`{wrap.label.decode()}` |") in DOCUMENT
    for kind, text in ref.TEXTS.items():
        assert f"`{text.magic.decode()}`" in DOCUMENT and f"{text.most:,}" in DOCUMENT
        section = DOCUMENT.split({"event": "### 3.1", "note": "### 3.2", "own": "### 3.3", "list": "### 3.4"}[kind])[1]
        section = section.split("\n### ")[0]
        table = section.split("|---|---|---|\n")[1].split("\n\n")[0]
        named = [name for line in table.splitlines() for name in re.findall(r"`([a-z_]+)`", line.split("|")[1])]
        assert tuple(named) == text.fields, kind
    assert (cf.EVENT_FIELDS, cf.NOTE_FIELDS) == (ref.TEXTS["event"].fields, ref.TEXTS["note"].fields)
    assert {cf.MAGIC[k]: cf.MOST[k] for k in cf.MOST} == {t.magic: t.most for t in ref.TEXTS.values()}
