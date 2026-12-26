"""The frozen vectors of a call, ``tests/fixtures/crypto/call-v1/``: the page gives them back byte for byte.

``static/js/call_keys.js`` is given the random values of the file and makes its halves, its secrets, its sealed secret
and its number, once with the functions the page has (``static/js/call_primitives.js``) and once with those written for
the tests; ``static/js/call_frames.worker.js`` opens every frame and seals the ones it can count to. The files are
made by the second implementation (``tests/fixtures/crypto/tools/gen_call.py``), which
``tests/test_crypto_vector_generators.py`` runs again. A change here is a change of the format: calls between two pages
of different versions would no longer open each other's frames.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
from pathlib import Path

import pytest

import crypto_reference_vectors as vectors
from test_call_frames import attach, frames, hears, out, run, sends, tell
from test_call_keys import Page

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "crypto" / "call-v1"
SOURCES = {0: ("mic", "microphone"), 1: ("camera", "camera"), 2: ("screen", "screen")}


@functools.cache
def _doc() -> dict:
    return vectors.load_unreleased_vector(FIXTURE / "call-v1.json")


def raw(value) -> bytes:
    return bytes.fromhex("".join(value) if isinstance(value, list) else value)


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def test_the_file_is_the_pinned_one():
    manifest = json.loads((FIXTURE / "manifest.json").read_text(encoding="utf-8"))
    assert [v["path"] for v in manifest["vectors"]] == ["call-v1.json"]
    assert hashlib.sha256((FIXTURE / "call-v1.json").read_bytes()).hexdigest() == manifest["vectors"][0]["sha256"]


@pytest.fixture(params=["page", "tests"])
def page(request):
    page = Page([request.param])
    yield page
    page.close()


@pytest.fixture
def tabs(page):
    doc = _doc()
    joined = {}
    for tab in doc["tabs"]:
        joined[tab["tab"]] = page.join(tab["tab"], doc["call"], tab["seed_hex"])
        assert joined[tab["tab"]].name == tab["name"]
        assert base64.b64decode(joined[tab["tab"]].public_key) == raw(tab["public_key_hex"])
    return joined


def make_pair(page, tabs, pair):
    """The two tabs make this pair again, each with its own random values."""
    first, second = pair["first"], pair["second"]
    a, b = tabs[first["by"]], tabs[second["by"]]
    # A tab counts its connections: the ones before this one are to somebody else.
    for tab, half in ((a, first), (b, second)):
        while tab.do("count") < half["number"] - 1:
            tab.offer(tabs["cam"])

    def values(half):
        page.do("random", values=[raw(half["value_hex"]).hex(), raw(half["kem_randomness_hex"]).hex()])

    values(first)
    offer = a.offer(b, pair["kind"])
    values(second)
    heard = b.offered(a, offer, pair["kind"])
    done = a.answered(b, heard["answer"], pair["kind"])
    return offer, heard, done


@pytest.mark.parametrize("at", [0, 1], ids=["direct", "server"])
def test_the_page_makes_the_halves_and_the_secret_of_a_pair(page, tabs, at):
    pair = _doc()["pairs"][at]
    offer, heard, done = make_pair(page, tabs, pair)
    for message, half in ((offer, pair["first"]), (heard["answer"], pair["second"])):
        assert message["number"] == half["number"]
        assert message["half"] == b64(raw(half["kem_output_hex"]) + raw(half["sealed_hex"]))
        assert ("certificate" in half) == (pair["kind"] == "direct")
        if "certificate" in half:
            assert f"a=fingerprint:{half['certificate']}\r\n" in message["sdp"]
    assert heard["secret"] == done["secret"] == pair["secret_hex"]


def test_the_page_makes_and_opens_the_sealed_secret(page, tabs):
    doc = _doc()
    [case] = doc["secrets"]
    make_pair(page, tabs, next(p for p in doc["pairs"] if p["name"] == case["pair"]))
    keeper, receiver = tabs[case["keeper"]], tabs[case["receiver"]]
    page.do("random", values=[case["secret_hex"], case["nonce_hex"]])
    made = keeper.do("make", message={"number": case["number"], "people": case["people"]})
    assert (made["list"], made["secret"], made["mark"]) == (raw(case["list_sha384_hex"]).hex(), case["secret_hex"],
                                                            case["mark"])
    sent = keeper.do("sealFor", to=receiver.public_key)
    assert sent == {"number": case["number"], "sealed": case["sealed"]}
    got = receiver.do("take", message={**sent, "people": case["people"], "keeper": keeper.name})
    assert (got["secret"], got["mark"]) == (case["secret_hex"], case["mark"])


def test_the_page_comes_to_the_numbers_of_the_check(page, tabs):
    case = _doc()["check"]
    for one in case["tabs"]:
        page.do("random", values=[base64.urlsafe_b64decode(one["value"] + "=").hex()])
        tabs[one["tab"]].do("listed", people=case["people"])
        begun = tabs[one["tab"]].do("begin", round=case["round"])
        assert begun == {"promise": one["promise"]}
    codes = []
    for what, field in (("promised", "promise"), ("showed", "value")):
        for one in case["tabs"]:
            for other in case["tabs"]:
                if one is not other:
                    answer = tabs[one["tab"]].do(what, name=tabs[other["tab"]].name, value=other[field])
                    codes += [answer["codes"]] if "codes" in answer else []
    assert codes == [{tabs[one["tab"]].name: one["code"] for one in case["tabs"]}] * 3


# ---- Frames ---------------------------------------------------------------------------------------------------------

def secret_of(kind: str, me: str, peer: str):
    """The worker's message that gives a tab this kind's secret of the file."""
    doc = _doc()
    names = {tab["tab"]: tab["name"] for tab in doc["tabs"]}
    if kind == "direct":
        return tell("secret", kind="direct", line="line", secret={"hex": doc["pairs"][0]["secret_hex"]},
                    me=names[me], peer=names[peer])
    [case] = doc["secrets"]
    return tell("secret", kind="server", line="line", secret={"hex": case["secret_hex"]}, me=names[me],
                call=doc["call"], number=case["number"], list={"hex": raw(case["list_sha384_hex"]).hex()},
                names=list(names.values()))


@pytest.mark.parametrize("case", _doc()["frames"], ids=lambda case: case["name"])
def test_the_worker_opens_the_frame(case):
    """A later picture plays only behind a whole one, so the whole one goes first."""
    ada = _doc()["tabs"][0]["name"]
    before = [c for c in _doc()["frames"] if case["source"] == c["source"] == 1 and c["kind"] == case["kind"]
              and c["counter"] < case["counter"]]
    media = "audio" if case["source"] == 0 else "video"
    results = run(secret_of(case["kind"], "ben", "ada"), hears(media=media, line="line", frm=ada), attach("in"),
                  frames("in", *[raw(c["sealed_hex"]) for c in [*before, case]]))
    assert out(results[-1]) == [raw(c["frame_hex"]) for c in [*before, case]]


@pytest.mark.parametrize("kind", ["direct", "server"])
def test_the_worker_seals_the_frames_it_counts_to(kind):
    """Its counters begin at 0, so these are the first frames of each stream."""
    cases = [c for c in _doc()["frames"] if c["kind"] == kind]
    for source, count in ((0, 1), (1, 2)):
        stream, name = SOURCES[source]
        wanted = [c for c in cases if c["source"] == source][:count]
        assert [c["counter"] for c in wanted] == list(range(count))
        results = run(secret_of(kind, "ada", "ben"), sends(stream, name, line="line"), attach(stream),
                      frames(stream, *[raw(c["frame_hex"]) for c in wanted]))
        assert out(results[-1]) == [raw(c["sealed_hex"]) for c in wanted]


def test_the_worker_does_not_play_the_refused_frames():
    doc = _doc()
    ada, sound = doc["tabs"][0]["name"], doc["frames"][0]
    assert len(doc["refused"]) == 6
    results = run(secret_of("direct", "ben", "ada"), hears(line="line", frm=ada), attach("in"),
                  frames("in", *[raw(c["sealed_hex"]) for c in doc["refused"]], raw(sound["sealed_hex"])),
                  tell("alive"))
    assert out(results[-2]) == [None] * 6 + [raw(sound["frame_hex"])]
    assert results[-1]["streams"]["in"]["dropped"] == {"length": 6}
