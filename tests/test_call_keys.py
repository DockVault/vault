"""The keys of a call: the secret of two tabs, the shared secret of a call through a media server, and the check.

``static/js/call_keys.js`` runs here on Node (``tests/js/call_keys.js``), with noble's hybrid KEM and the platform's
cryptography. ``tests/call_keys_reference.py`` is a second implementation on the server's library, and the two are held
to each other, both ways. Whoever carries the messages is the attacker in these tests: they change, swap, repeat, keep
back and make up what passes. Each such test then goes on with the real message, so that a tab that refuses everything
fails here too.
"""

from __future__ import annotations

import base64
import itertools
import json
import re
import shutil
import struct
import subprocess
import threading
from pathlib import Path

import pytest

import call_keys_reference as ref
from _js_source import strip_comments

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "static" / "js" / "call_keys.js"
HARNESS = ROOT / "tests" / "js" / "call_keys.js"

CALL = "3f2b8c1e-5d47-4a90-8e6b-0c9d1a2b3c4d"
OTHER_CALL = "3f2b8c1e-5d47-4a90-8e6b-0c9d1a2b3c4e"
OLD = {"result": "old"}
SAME = {"result": "same"}
BOTH_KINDS = pytest.mark.parametrize("kind", ["direct", "server"])


def refused(why):
    return {"result": "refused", "why": why}


# ---- Driving the module ---------------------------------------------------------------------------------------------

class Page:
    """One process with as many tabs as a test wants."""

    def __init__(self):
        node = shutil.which("node")
        assert node, "these tests need Node"
        self.process = subprocess.Popen([node, str(HARNESS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True, encoding="utf-8")
        self.timer = threading.Timer(120, self.process.kill)
        self.timer.start()

    def do(self, what, **step):
        self.process.stdin.write(json.dumps({"do": what, **step}) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        assert line, "the process ended"
        answer = json.loads(line)
        assert "error" not in answer, answer["error"]
        return answer["result"]

    def join(self, tab, call=CALL, seed=None):
        return PageTab(self, tab, **self.do("join", tab=tab, call=call, seed=seed))

    def close(self):
        self.timer.cancel()
        self.process.stdin.close()
        self.process.wait(20)
        self.process.stdout.close()


class PageTab:
    def __init__(self, page, tab, publicKey, name):
        self.page, self.tab, self.public_key, self.name = page, tab, publicKey, name

    def do(self, what, **step):
        return self.page.do(what, tab=self.tab, **step)

    def offer(self, to, kind="direct"):
        return self.do("offer", to=to.public_key, kind=kind)

    def offered(self, by, message, kind="direct"):
        return self.do("offered", to=by.public_key, kind=kind, message=message)

    def answered(self, by, message, kind="direct"):
        return self.do("answered", to=by.public_key, kind=kind, message=message)


@pytest.fixture
def page():
    page = Page()
    yield page
    page.close()


def agree(first, second, kind="direct"):
    """Both sides' secret of a new connection of two tabs of the page."""
    offer = first.offer(second, kind)
    heard = second.offered(first, offer, kind)
    done = first.answered(second, heard["answer"], kind)
    assert (heard["result"], done["result"]) == ("new", "new")
    assert heard["secret"] == done["secret"]
    assert len(heard["secret"]) == 64
    return done["secret"]


def changed(half: str, at: int) -> str:
    raw = bytearray(base64.b64decode(half))
    raw[at] ^= 1
    return ref.b64(bytes(raw))


# ---- Two tabs -------------------------------------------------------------------------------------------------------

@BOTH_KINDS
def test_two_tabs_come_to_one_secret_and_each_connection_to_its_own(page, kind):
    ada, ben = page.join("ada"), page.join("ben")
    secrets = [agree(ada, ben, kind), agree(ben, ada, kind), agree(ada, ben, kind)]
    assert len(set(secrets)) == 3


@BOTH_KINDS
def test_the_page_speaks_first_to_the_second_implementation(page, kind):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    secret, answer = ben.offered(kind, ada.public_key, ada.offer(ben, kind))
    assert ada.answered(ben, answer, kind) == {"result": "new", "secret": secret.hex()}


@BOTH_KINDS
def test_the_second_implementation_speaks_first_to_the_page(page, kind):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    heard = ada.offered(ben, ben.offer(kind, ada.public_key), kind)
    assert ben.answered(heard["answer"]).hex() == heard["secret"]


def test_the_key_and_the_name_of_a_tab(page):
    seed = bytes(range(32))
    ada, ben = page.join("ada", seed=seed.hex()), ref.Tab.new(CALL, seed)
    assert (ada.public_key, ada.name) == (ben.public_key, ben.name)
    assert len(base64.b64decode(ada.public_key)) == 1665
    assert re.fullmatch(r"[A-Za-z0-9_-]{64}", ada.name)
    assert page.join("again").name != page.join("and again").name


FIRST_FIELDS = ["format", "kind", "call", "first", "second", "number"]


@BOTH_KINDS
@pytest.mark.parametrize("field", range(len(FIRST_FIELDS)), ids=FIRST_FIELDS)
def test_the_first_half_opens_only_as_what_it_was_sealed_for(page, kind, field):
    """Ben's half is sealed as if one thing about the connection were another."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    others = [b"\2", b"server" if kind == "direct" else b"direct", OTHER_CALL.encode(), ref.unurl(ada.name),
              ref.unurl(ben.name), struct.pack(">I", 2)]
    context = ref.about(kind, CALL, ben.name, ada.name, 1)
    raw = base64.b64decode(ada.public_key)
    wrong = [*context[:field], others[field], *context[field + 1:]]
    assert wrong != context
    half = ref.b64(ref.seal_half(raw, wrong, b"\1" * 32))
    assert ada.offered(ben, {"number": 1, "half": half}, kind) == refused("not opened")
    good = ref.b64(ref.seal_half(raw, context, b"\1" * 32))
    assert ada.offered(ben, {"number": 1, "half": good}, kind)["result"] == "new"


SECOND_FIELDS = [*FIRST_FIELDS, "their number", "the first half"]


@pytest.mark.parametrize("field", range(len(SECOND_FIELDS)), ids=SECOND_FIELDS)
def test_the_second_half_opens_only_as_what_it_was_sealed_for(page, field):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    offer = ada.offer(ben)
    first_half = base64.b64decode(offer["half"])
    context = ref.about_both(ref.about("direct", CALL, ada.name, ben.name, 1), 1, first_half)
    others = [b"\2", b"server", OTHER_CALL.encode(), ref.unurl(ben.name), ref.unurl(ada.name), struct.pack(">I", 2),
              struct.pack(">I", 2), ref.sha384(b"another half")]
    raw = base64.b64decode(ada.public_key)
    wrong = [*context[:field], others[field], *context[field + 1:]]
    assert wrong != context
    half = ref.b64(ref.seal_half(raw, wrong, b"\1" * 32))
    assert ada.answered(ben, {"number": 1, "half": half}) == refused("not opened")
    good = ref.b64(ref.seal_half(raw, context, b"\1" * 32))
    assert ada.answered(ben, {"number": 1, "half": good})["result"] == "new"


def test_a_first_half_is_no_second_half_and_the_other_way(page):
    """Sent back to whoever made it, or passed off as the answer: nothing opens, on either side."""
    ada, ben, cam = page.join("ada"), page.join("ben"), page.join("cam")
    from_ada, from_ben = ada.offer(ben), ben.offer(ada)
    assert ada.answered(ben, from_ada) == refused("not opened")
    assert ada.offered(ben, from_ada) == refused("not opened")
    assert ada.answered(ben, from_ben) == refused("not opened")
    assert ben.answered(ada, from_ada) == refused("not opened")
    heard = ben.offered(ada, from_ada)
    assert cam.offered(ada, from_ada) == refused("not opened")
    assert cam.offered(ben, heard["answer"]) == refused("not opened")
    assert ada.answered(ben, heard["answer"]) == {"result": "new", "secret": heard["secret"]}


def test_a_half_does_not_open_for_the_other_kind_of_connection(page):
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben, "server")
    assert ben.offered(ada, offer, "direct") == refused("not opened")
    assert ben.offered(ada, offer, "server")["result"] == "new"


@pytest.mark.parametrize("at", [0, 1567, 1568, 1664, 1665, 1696, 1697, 1712])
def test_a_changed_half_does_not_open(page, at):
    """In the ML-KEM part, in the point, in the sealed value, in the tag. The answer to the good one after it is the
    first that is given: a half that did not open leaves nothing behind."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    assert ben.offered(ada, {**offer, "half": changed(offer["half"], at)}) == refused("not opened")
    heard = ben.offered(ada, offer)
    assert heard["answer"]["number"] == 1
    answer = heard["answer"]
    assert ada.answered(ben, {**answer, "half": changed(answer["half"], at)}) == refused("not opened")
    assert ada.answered(ben, answer)["secret"] == heard["secret"]


@pytest.mark.parametrize("value", [b"", b"\1" * 31, b"\1" * 33])
def test_a_half_of_another_length_is_refused(page, value):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    context = ref.about("direct", CALL, ben.name, ada.name, 1)
    half = ref.b64(ref.seal_half(base64.b64decode(ada.public_key), context, value))
    assert ada.offered(ben, {"number": 1, "half": half}) == refused("malformed")


def test_messages_that_are_not_well_formed(page):
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    good = offer["half"]
    raw = base64.b64decode(good)
    halves = [None, 7, "", good[:-4], good + "AAAA", good.replace("A", "-"), " " + good[1:], good[:-1] + "\n",
              ref.b64(raw[:-1]), [good]]
    for half in halves:
        assert ben.offered(ada, {"number": 1, "half": half}) == refused("malformed"), half and half[:8]
    for number in [None, 0, -1, 1.5, "1", 2 ** 31, 1e300, True]:
        assert ben.offered(ada, {"number": number, "half": good}) == refused("malformed"), number
    assert ben.offered(ada, None) == refused("malformed")
    answer = ben.offered(ada, offer)["answer"]
    for bad in [None, {}, {**answer, "number": 0}, {**answer, "half": answer["half"][:-4]}, {**answer, "half": None}]:
        assert ada.answered(ben, bad) == refused("malformed")
    assert ada.answered(ben, answer)["result"] == "new"


def test_a_half_has_one_text(page):
    """1,713 bytes are 2,284 characters of base64 with nothing left over, so no bit of the text goes unread."""
    ada, ben = page.join("ada"), page.join("ben")
    assert len(ada.offer(ben)["half"]) == 2284


# ---- One message after another --------------------------------------------------------------------------------------

def test_an_offer_heard_twice_has_the_same_answer(page):
    """It came again because the answer was lost. A new answer would leave the two with different secrets."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    first = ben.offered(ada, offer)
    assert ben.offered(ada, offer) == {"result": "same", "answer": first["answer"]}
    assert ben.do("again", to=ada.public_key) == first["answer"]
    assert ada.do("again", to=ben.public_key) == offer
    assert ada.answered(ben, first["answer"])["secret"] == first["secret"]
    assert ada.answered(ben, first["answer"]) == SAME


def test_an_offer_heard_twice_at_once_has_one_answer(page):
    ada, ben = page.join("ada"), page.join("ben")
    step = {"do": "offered", "tab": "ben", "to": ada.public_key, "kind": "direct", "message": ada.offer(ben)}
    first, second = page.do("together", steps=[step, step])
    assert (first["result"], second["result"]) == ("new", "same")
    assert first["answer"] == second["answer"]


def test_a_number_has_one_half(page):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    first = ben.offer("direct", ada.public_key)
    ben.number = 0
    second = ben.offer("direct", ada.public_key)
    assert ada.offered(ben, first)["result"] == "new"
    assert ada.offered(ben, second) == refused("number")
    assert ada.offered(ben, first)["result"] == "same"


def test_an_offer_from_before_is_left(page):
    ada, ben = page.join("ada"), page.join("ben")
    old, new = ada.offer(ben), ada.offer(ben)
    heard = ben.offered(ada, new)
    assert ben.offered(ada, old) == OLD
    assert ada.answered(ben, heard["answer"])["secret"] == heard["secret"]


def test_a_number_that_did_not_open_does_not_push_the_real_one_out(page):
    """Else one made-up message with the highest number would end every later connection."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    assert ben.offered(ada, {**offer, "number": 2 ** 31 - 1}) == refused("not opened")
    assert ben.offered(ada, offer)["result"] == "new"


def test_an_answer_only_to_an_offer_and_only_once(page):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    assert ada.answered(ben, {"number": 1, "half": "A" * 2284}) == refused("no offer")
    offer = ada.offer(ben)
    _, first = ben.offered("direct", ada.public_key, offer)
    _, second = ben.offered("direct", ada.public_key, offer)
    assert ada.answered(ben, first)["result"] == "new"
    ben.number = 0
    _, other = ben.offered("direct", ada.public_key, offer)
    assert ada.answered(ben, other) == refused("number")
    assert second["number"] == 2


def test_a_second_answer_to_one_offer_does_not_change_the_secret(page):
    """Ben never makes two. Were a second one taken, whoever sends it could move Ada to another secret in a running
    connection, whose frames count from 0 again."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    offer = ada.offer(ben)
    _, first = ben.offered("direct", ada.public_key, offer)
    _, second = ben.offered("direct", ada.public_key, offer)
    assert ada.answered(ben, first)["result"] == "new"
    assert ada.answered(ben, second) == refused("answered")


def test_an_answer_to_an_offer_that_was_replaced(page):
    ada, ben = page.join("ada"), page.join("ben")
    first = ada.offer(ben)
    late = ben.offered(ada, first)["answer"]
    second = ada.offer(ben)
    assert ada.answered(ben, late) == refused("not opened")
    heard = ben.offered(ada, second)
    assert ada.answered(ben, heard["answer"])["secret"] == heard["secret"]


def test_two_that_speak_at_once_end_with_one_secret(page):
    """The page decides whose offer counts; that one is heard, and the other side's own offer is dropped by it."""
    ada, ben = page.join("ada"), page.join("ben")
    from_ada, from_ben = ada.offer(ben), ben.offer(ada)
    heard = ben.offered(ada, from_ada)
    assert ada.answered(ben, heard["answer"])["secret"] == heard["secret"]
    assert ben.answered(ada, heard["answer"]) == refused("no offer")
    assert from_ben["number"] == 1 and heard["answer"]["number"] == 2


def test_an_offer_repeated_after_the_connection_is_gone_has_a_new_secret(page):
    """The counters of the frames start at 0 on a new connection, so an old secret must not come back."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    first = ben.offered(ada, offer)
    ben.do("close", to=ada.public_key)
    assert ben.do("again", to=ada.public_key) is None
    second = ben.offered(ada, offer)
    assert second["result"] == "new"
    assert second["secret"] != first["secret"]
    assert second["answer"]["number"] == 2
    assert ben.do("again", to=ada.public_key) == second["answer"]
    assert ada.answered(ben, second["answer"])["secret"] == second["secret"]


def test_the_numbers_go_up_over_all_connections_of_a_tab(page):
    ada, ben, cam = page.join("ada"), page.join("ben"), page.join("cam")
    numbers = [ada.offer(ben)["number"], ada.offer(cam)["number"], ada.offer(ben, "server")["number"],
               ada.offered(ben, ben.offer(ada))["answer"]["number"]]
    assert numbers == [1, 2, 3, 4]


def test_whose_key_is_taken(page):
    ada, ben, cam = page.join("ada"), page.join("ben"), page.join("cam")

    def meets(key, name=None, kind="direct"):
        step = {"key": key, "kind": kind}
        return ada.do("meet", **step, **({} if name is None else {"name": name}))

    assert meets(ben.public_key) == ben.name
    assert meets(ben.public_key, ben.name) == ben.name
    assert meets(ben.public_key, cam.name) is None
    assert meets(ada.public_key) is None
    raw = base64.b64decode(ben.public_key)
    for key in [None, 5, "", "A" * 10, ref.b64(raw[:-1]), ref.b64(raw + b"\0"), ben.public_key.replace("A", "_")]:
        assert meets(key) is None, key


def test_a_key_that_is_no_key_ends_in_an_error_and_not_in_a_secret(page):
    ada = page.join("ada")
    with pytest.raises(AssertionError, match="(?i)publickey|modulus|point|invalid|encaps"):
        ada.do("offer", to=ref.b64(b"\xff" * 1665), kind="direct")


@pytest.mark.parametrize("call", ["", "call", CALL.upper(), CALL + " ", None, 7])
def test_only_the_id_of_a_call(page, call):
    with pytest.raises(AssertionError, match="the id of a call"):
        page.join("ada", call=call)


# ---- A call through a media server ----------------------------------------------------------------------------------

def people(*tabs):
    return [{"person": f"person-{i}", "name": tab.name} for i, tab in enumerate(tabs)]


@pytest.fixture
def room(page):
    """Ada keeps the keys; Ben and Cam have a pair secret with her."""
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    agree(ada, ben, "server")
    agree(cam, ada, "server")
    return ada, ben, cam


def make(keeper, number, members):
    return keeper.do("make", message={"number": number, "people": members})


def seal_for(keeper, member):
    return keeper.do("sealFor", to=member.public_key)


def take(member, keeper, members, sent, **more):
    return member.do("take", message={**sent, "people": members, "keeper": keeper.name, **more})


def test_everybody_has_the_keepers_secret(room):
    ada, ben, cam = room
    members = people(ada, ben, cam)
    made = make(ada, 1, members)
    assert made["result"] == "new"
    assert made["list"] == ref.list_hash(members).hex()
    assert made["mark"] == ref.mark(bytes.fromhex(made["secret"]), CALL, 1, ref.list_hash(members))
    assert sorted(made["names"]) == sorted(one["name"] for one in members)
    for member in (ben, cam):
        got = take(member, ada, list(reversed(members)), seal_for(ada, member))
        assert {**got, "names": sorted(got["names"])} == {**made, "names": sorted(made["names"])}


def test_each_number_has_a_new_secret(room):
    ada, ben, cam = room
    first, second = make(ada, 1, people(ada, ben, cam)), make(ada, 2, people(ada, ben))
    assert first["secret"] != second["secret"]
    assert first["mark"] != second["mark"]
    assert seal_for(ada, cam) is None
    assert take(ben, ada, people(ada, ben), seal_for(ada, ben))["secret"] == second["secret"]


def test_the_second_implementation_keeps_and_receives(page):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    heard = ada.offered(ben, ben.offer("server", ada.public_key), "server")
    pair = ben.answered(heard["answer"])
    members = people(ada, ben)
    listed = ref.list_hash(members)
    made = make(ada, 1, members)
    sent = seal_for(ada, ben)
    assert ref.open_secret(ref.wrap_key(pair, CALL, 1, listed, ada.name, ben.name), sent["sealed"]).hex() \
        == made["secret"]
    sealed = ref.seal_secret(ref.wrap_key(pair, CALL, 2, listed, ben.name, ada.name), b"\5" * 32)
    got = take(ada, ben, members, {"number": 2, "sealed": sealed})
    assert got["secret"] == (b"\5" * 32).hex()
    assert got["mark"] == ref.mark(b"\5" * 32, CALL, 2, listed)


@pytest.mark.parametrize("field", ["call", "number", "list", "keeper", "receiver", "pair"])
def test_a_sealed_secret_opens_only_as_what_it_was_sealed_for(page, field):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    heard = ada.offered(ben, ben.offer("server", ada.public_key), "server")
    members = people(ada, ben)
    right = {"pair": ben.answered(heard["answer"]), "call": CALL, "number": 1, "list": ref.list_hash(members),
             "keeper": ben.name, "receiver": ada.name}
    other = {"pair": b"\1" * 32, "call": OTHER_CALL, "number": 2, "list": ref.list_hash(people(ben, ada)),
             "keeper": ada.name, "receiver": ben.name}

    def sealed(values):
        key = ref.wrap_key(*(values[n] for n in ("pair", "call", "number", "list", "keeper", "receiver")))
        return {"number": 1, "sealed": ref.seal_secret(key, b"\5" * 32)}

    assert right[field] != other[field]
    assert take(ada, ben, members, sealed({**right, field: other[field]})) == refused("not opened")
    assert take(ada, ben, members, sealed(right))["result"] == "new"


def test_a_sealed_secret_on_its_way(room):
    ada, ben, cam = room
    members = people(ada, ben, cam)
    make(ada, 5, members)
    sent = seal_for(ada, ben)
    for at in (0, 11, 12, 43, 44, 59):
        assert take(ben, ada, members, {**sent, "sealed": changed(sent["sealed"], at)}) == refused("not opened"), at
    for sealed in (None, "", sent["sealed"][:-4], sent["sealed"] + "AAAA", 5):
        assert take(ben, ada, members, {**sent, "sealed": sealed}) == refused("malformed"), sealed
    for number in (None, 0, "5", 5.5, 2 ** 31):
        assert take(ben, ada, members, {**sent, "number": number}) == refused("malformed"), number
    assert take(ben, ada, members, {**sent, "number": 6}) == refused("not opened")
    assert take(cam, ada, members, sent) == refused("not opened")
    assert take(ben, ada, people(ben, ada, cam), sent) == refused("not opened"), "another list"
    assert take(ben, cam, members, sent) == refused("no pair")
    assert take(ben, ben, members, sent) == refused("malformed")
    assert take(ben, ada, people(ada, cam), sent) == refused("malformed"), "without the one who reads it"
    assert take(ben, ada, people(cam, ben), sent) == refused("malformed"), "without the keeper"
    assert take(ben, ada, members, sent)["result"] == "new"


def test_a_number_has_one_secret_ever(page):
    """A second one, even from the keeper: the frames under that number would be sealed twice with one counter."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    heard = ada.offered(ben, ben.offer("server", ada.public_key), "server")
    pair = ben.answered(heard["answer"])
    members = people(ada, ben)

    def secret(number, value, listed=members):
        key = ref.wrap_key(pair, CALL, number, ref.list_hash(listed), ben.name, ada.name)
        return take(ada, ben, listed, {"number": number, "sealed": ref.seal_secret(key, value * 32)})

    assert secret(2, b"\1")["result"] == "new"
    assert secret(2, b"\1") == SAME
    assert secret(2, b"\2") == refused("number")
    assert secret(2, b"\1", people(ben, ada)) == refused("number")
    assert secret(1, b"\3") == OLD
    assert secret(3, b"\3")["result"] == "new"
    assert secret(2, b"\1") == OLD
    assert make(ada, 3, members) == refused("number")
    assert make(ada, 2, members) == refused("number")
    assert make(ada, 4, members)["result"] == "new"


def test_only_what_this_tab_drew_is_sealed_for_others(room):
    ada, ben, cam = room
    members = people(ada, ben, cam)
    assert seal_for(ada, ben) is None, "nothing drawn yet"
    agree(ben, cam, "server")
    make(ada, 1, members)
    take(ben, ada, members, seal_for(ada, ben))
    assert seal_for(ben, cam) is None, "Ben has the secret, and does not keep it"


def test_a_direct_pair_does_not_carry_a_call_secret(page):
    ada, ben = page.join("ada"), page.join("ben")
    agree(ada, ben)
    members = people(ada, ben)
    make(ada, 1, members)
    assert seal_for(ada, ben) is None
    assert ada.do("sealFor", to=ben.public_key, kind="direct") is None
    agree(ada, ben, "server")
    assert take(ben, ada, members, seal_for(ada, ben))["result"] == "new"


def test_a_new_pair_secret_takes_the_place_of_the_old_one(room):
    ada, ben, cam = room
    members = people(ada, ben, cam)
    make(ada, 1, members)
    late = seal_for(ada, ben)
    agree(ben, ada, "server")
    assert take(ben, ada, members, late) == refused("not opened")
    assert take(ben, ada, members, seal_for(ada, ben))["result"] == "new"


def test_the_newest_pair_secret_is_the_one_in_use(page):
    """Held to the second implementation: two tabs of the page would agree on a wiped one too."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    pairs = []
    for _ in range(2):
        heard = ada.offered(ben, ben.offer("server", ada.public_key), "server")
        pairs.append(ben.answered(heard["answer"]))
    members = people(ada, ben)
    made = make(ada, 1, members)
    key = ref.wrap_key(pairs[1], CALL, 1, ref.list_hash(members), ada.name, ben.name)
    assert ref.open_secret(key, seal_for(ada, ben)["sealed"]).hex() == made["secret"]


def test_a_closed_pair_seals_and_opens_nothing(room):
    ada, ben, cam = room
    members = people(ada, ben, cam)
    make(ada, 1, members)
    sent = seal_for(ada, ben)
    for one, other in ((ada, ben), (ben, ada)):
        one.do("close", to=other.public_key, kind="server")
    assert seal_for(ada, ben) is None
    assert take(ben, ada, members, sent) == refused("no pair")


def test_the_hash_of_a_list(page):
    ada, ben, cam = page.join("ada"), page.join("ben"), page.join("cam")
    members = people(ada, ben, cam)

    def hashed(value, which="listHash"):
        return page.do("hash", which=which, people=value)

    for order in itertools.permutations(members):
        assert hashed(list(order)) == ref.list_hash(members).hex()
    others = [members[:2], [{**members[0], "person": "person-9"}, *members[1:]], people(ben, ada, cam)]
    assert len({hashed(one) for one in [members, *others]}) == 4
    shown = [{**one, "shown": f"Zoë 🙂 {i}"} for i, one in enumerate(members)]
    assert hashed(shown, "peopleHash") == ref.people_hash(shown).hex() != hashed(shown)
    assert hashed([{**shown[0], "shown": "Zoe"}, *shown[1:]], "peopleHash") != hashed(shown, "peopleHash")
    half = json.loads('"\\ud83d"')
    for bad in [None, [], {}, "ada", [None], [members[0], members[0]], [{**members[0], "person": half}],
                [{**members[0], "name": members[0]["name"][:-1]}], [{**members[0], "name": "!" * 64}],
                [{"person": "a"}], [{"name": ada.name}], [{**members[0], "person": 7}]]:
        assert hashed(bad) is None, bad
    assert hashed([{**shown[0], "shown": half}], "peopleHash") is None
    assert hashed(members, "peopleHash") is None, "without what the page shows"


def test_two_lists_never_give_the_same_bytes():
    """Each value is behind its length, so a name does not run into the next one."""
    a, b = ref.url(b"\1" * 48), ref.url(b"\2" * 48)
    assert ref.people_hash([{"person": "ab", "shown": "c", "name": a}]) \
        != ref.people_hash([{"person": "a", "shown": "bc", "name": a}])
    assert ref.list_hash([{"person": "x", "name": a}, {"person": "y", "name": b}]) \
        != ref.list_hash([{"person": "y", "name": a}, {"person": "x", "name": b}])


# ---- What stays in memory -------------------------------------------------------------------------------------------

def test_what_was_drawn_is_wiped_once_it_is_used(page):
    ada, ben = page.join("ada"), page.join("ben")
    agree(ada, ben, "server")
    assert page.do("zeroed") == [2, 2]
    ada.offer(ben, "server")
    assert page.do("zeroed") == [2, 3], "only the half of the offer that waits is still there"
    ada.do("close", to=ben.public_key, kind="server")
    assert page.do("zeroed") == [3, 3]
    agree(ada, ben, "server")
    make(ada, 1, people(ada, ben))
    take(ben, ada, people(ada, ben), seal_for(ada, ben))
    make(ada, 2, people(ada, ben))
    assert page.do("zeroed") == [6, 7], "only the secret in use is still there"
    assert page.do("keysLeft") == 0
    agree(ada, ben)
    assert [ada.do("holds", to=ben.public_key, kind=kind) for kind in ("server", "direct")] == [True, False]
    assert ada.do("leave") == 0
    assert page.do("zeroed") == [9, 9]
    assert ada.do("meet", key=ben.public_key, kind="direct") is None


# ---- The check ------------------------------------------------------------------------------------------------------

def shown(*tabs):
    return [{**one, "shown": f"Person {i}"} for i, one in enumerate(people(*tabs))]


def begin(tab, number, members):
    """This tab's promise, or None."""
    begun = tab.do("begin", round=number, people=members)
    return begun and begun["promise"]


def tell_all(tabs, what, values):
    """Everybody hears everybody's value; the last answer of each."""
    last = {}
    for tab in tabs:
        for other in tabs:
            if other is not tab:
                last[tab] = tab.do(what, name=other.name, value=values[other])
    return last


def check(tabs, number, members=None):
    members = members or shown(*tabs)
    promises = {tab: begin(tab, number, members) for tab in tabs}
    values = {tab: answer["value"] for tab, answer in tell_all(tabs, "promised", promises).items()}
    return {tab: answer["code"] for tab, answer in tell_all(tabs, "showed", values).items()}, promises, values


@pytest.mark.parametrize("count", [2, 3, 6])
def test_everybody_reads_the_same_number(page, count):
    tabs = [page.join(f"tab {i}") for i in range(count)]
    codes, promises, values = check(tabs, 4)
    assert len(set(codes.values())) == 1
    members = shown(*tabs)
    listed = ref.people_hash(members)
    raw = {tab.name: ref.unurl(value) for tab, value in values.items()}
    assert codes[tabs[0]] == ref.code(CALL, 4, listed, raw)
    assert re.fullmatch(r"\d{4} \d{4}", codes[tabs[0]])
    for tab, value in raw.items():
        assert next(p for t, p in promises.items() if t.name == tab) == ref.promise(CALL, 4, tab, listed, value)


def test_the_number_is_made_of_all_of_it(page):
    a, b = ref.url(b"\1" * 48), ref.url(b"\2" * 48)
    right = (CALL, 1, b"\3" * 48, {a: b"\4" * 32, b: b"\5" * 32})
    others = [(OTHER_CALL, *right[1:]), (CALL, 2, *right[2:]), (CALL, 1, b"\6" * 48, right[3]),
              (*right[:3], {a: b"\7" * 32, b: b"\5" * 32}), (*right[:3], {a: b"\5" * 32, b: b"\4" * 32})]
    assert len({ref.code(*values) for values in [right, *others]}) == 6
    ada, ben = page.join("ada"), page.join("ben")
    codes = [check([ada, ben], n)[0][ada] for n in (1, 2, 3)]
    assert len(set(codes)) == 3


def test_nobody_shows_a_value_before_everybody_has_promised(page):
    """Else the vault, in the middle, could try keys until both sides have the same number."""
    tabs = ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    members = shown(*tabs)
    promises = {tab: begin(tab, 1, members) for tab in tabs}
    assert ada.do("promised", name=ben.name, value=promises[ben]) == {"result": "new"}
    assert ada.do("promised", name=ben.name, value=promises[ben]) == SAME
    # Ben shows his value although nobody is that far: it is kept, and does not bring out Ada's.
    for other in (ada, cam):
        value = ben.do("promised", name=other.name, value=promises[other]).get("value")
    assert ada.do("showed", name=ben.name, value=value) == {"result": "new"}
    last = ada.do("promised", name=cam.name, value=promises[cam])
    assert last["result"] == "new" and ref.promise(CALL, 1, ada.name, ref.people_hash(members),
                                                   ref.unurl(last["value"])) == promises[ada]
    assert "code" not in last


def test_a_value_that_was_not_promised_gives_no_number(page):
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    begin(ada, 1, members)
    promise = begin(ben, 1, members)
    ada.do("promised", name=ben.name, value=promise)
    assert ada.do("showed", name=ben.name, value=ref.url(b"\1" * 32)) == refused("not what was promised")
    assert ada.do("showed", name=ben.name, value=ref.url(b"\1" * 32)) == refused("over")


def test_an_early_value_that_was_not_promised_keeps_the_own_one_back(page):
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    begin(ada, 1, members)
    promise = begin(ben, 1, members)
    ada.do("showed", name=ben.name, value=ref.url(b"\1" * 32))
    assert ada.do("promised", name=ben.name, value=promise) == refused("not what was promised")


@pytest.mark.parametrize("what, why", [("promised", "two promises"), ("showed", "two values")])
def test_nobody_says_two_things(page, what, why):
    tabs = ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    begin(ada, 1, shown(*tabs))
    size = 48 if what == "promised" else 32
    assert ada.do(what, name=ben.name, value=ref.url(b"\1" * size)) == {"result": "new"}
    assert ada.do(what, name=ben.name, value=ref.url(b"\2" * size)) == refused(why)
    assert ada.do(what, name=cam.name, value=ref.url(b"\1" * size)) == refused("over")


def test_what_does_not_belong_to_the_round(page):
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    begin(ada, 1, shown(ada, ben))
    for what, size in (("promised", 48), ("showed", 32)):
        assert ada.do(what, name=cam.name, value=ref.url(b"\1" * size)) == refused("malformed")
        for value in (None, "", 5, ref.url(b"\1" * (size - 1)), ref.url(b"\1" * (size + 1)), "!" * (size * 4 // 3)):
            assert ada.do(what, name=ben.name, value=value) == refused("malformed"), value
    assert ada.do("showed", name=ada.name, value=ref.url(b"\1" * 32)) == refused("two values")


def test_a_value_has_one_text(page):
    """32 bytes in base64url leave two bits of the last character over. They must be zero."""
    ada, ben = page.join("ada"), page.join("ben")
    begin(ada, 1, shown(ada, ben))
    good = ref.url(b"\1" * 32)
    other = good[:-1] + chr(ord(good[-1]) + 1)
    assert ref.unurl(good) == ref.unurl(other)
    assert ada.do("showed", name=ben.name, value=other) == refused("malformed")
    assert ada.do("showed", name=ben.name, value=good) == {"result": "new"}


def test_somebody_in_the_middle_shows_in_the_number(page):
    """The vault gave Ada and Ben each a key of its own for the other. It can follow every rule, and then the lists
    differ, and so do the numbers they read to each other."""
    ada, ben, to_ada, to_ben = (page.join(n) for n in ("ada", "ben", "to ada", "to ben"))
    one = check([ada, to_ada], 1)[0]
    two = check([to_ben, ben], 1)[0]
    assert one[ada] != two[ben]


def test_another_name_on_a_tile_shows_in_the_number(page):
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    begin(ada, 1, members)
    promise = begin(ben, 1, [{**members[0], "shown": "Somebody else"}, members[1]])
    value = ada.do("promised", name=ben.name, value=promise)["value"]
    assert value
    shows = ben.do("promised", name=ada.name, value=ref.url(b"\1" * 48))["value"]
    assert ada.do("showed", name=ben.name, value=shows) == refused("not what was promised")


def test_a_round_ends_when_the_list_changes(page):
    tabs = ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    begin(ada, 1, shown(ada, ben))
    codes, _, _ = check(tabs, 2)
    assert len(set(codes.values())) == 1
    begin(ada, 3, shown(ada, ben))
    ada.do("stop")
    assert ada.do("promised", name=ben.name, value=ref.url(b"\1" * 48)) == refused("over")


def test_rounds_only_go_up_and_a_call_has_ten(page):
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    assert begin(ada, 5, members)
    for number in (5, 4, 0, None, "6", 6.5):
        assert begin(ada, number, members) is None, number
    assert ada.do("promised", name=ben.name, value=ref.url(b"\1" * 48))["result"] == "new", "the round goes on"
    for number in range(6, 15):
        assert begin(ada, number, members), number
    assert begin(ada, 15, members) is None


def test_a_round_needs_a_good_list_with_this_tab_and_another(page):
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    for number, members in enumerate([shown(ada), shown(ben, cam), [], None, people(ada, ben), shown(ada, ada)], 1):
        assert begin(ada, number, members) is None, members
    assert begin(ada, 7, shown(ada, ben))


def test_rounds_that_do_not_finish_are_told(page):
    """The vault sees the number before the people do, and could break a round off until one suits it."""
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    told = []
    for number in (1, 2, 3):
        begin(ada, number, members)
        ada.do("stop")
        ada.do("stop")
        told.append(ada.do("suspicious"))
    assert told == [False, False, True]
    check([ada, ben], 4)
    assert ada.do("suspicious") is False
    for number in (5, 6, 7, 8):
        begin(ada, number, members)
    assert ada.do("suspicious") is True, "a new round breaks off the one before"


def test_rounds_that_begin_at_once_are_each_counted(page):
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    begun = page.do("together", steps=[{"do": "begin", "tab": "ada", "round": n, "people": members}
                                       for n in (1, 2, 3, 4)])
    assert all(begun)
    assert ada.do("suspicious") is True


# ---- What the file promises about itself ----------------------------------------------------------------------------

def test_the_module_has_no_cryptography_and_no_way_out_of_its_own():
    code = strip_comments(MODULE.read_text(encoding="utf-8"))
    assert "primitives.sealTo" in code, "the comments went, the code did not"
    for word in ("crypto", "Math.random", "fetch", "WebSocket", "postMessage", "localStorage", "sessionStorage",
                 "indexedDB", "document", "window", "console", "eval", "Date"):
        assert not re.search(rf"\b{re.escape(word)}\b", code), word


def test_the_labels_are_all_different_and_only_in_one_place():
    code = strip_comments(MODULE.read_text(encoding="utf-8"))
    labels = re.findall(r"'(dv-call-[^']*)'", code)
    assert len(labels) == len(set(labels)) == 8
    assert code.count("dv-call-") == 8
