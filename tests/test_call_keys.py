"""The keys of a call: the secret of two tabs, the shared secret of a call through a media server, and the check.

``static/js/call_keys.js`` runs here on Node (``tests/js/call_keys.js``), with the functions the page gives it
(``static/js/call_primitives.js``). Each test runs twice: with those for every tab, and with every second tab on
functions written for these tests alone, so that each opens what the other sealed. ``tests/call_keys_reference.py`` is a
second implementation on the server's library, and it and the page are held to each other, both ways. Whoever carries the messages is the attacker in these tests: they change, swap, repeat, keep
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
from cryptography.exceptions import InvalidTag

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
    """One process with as many tabs as a test wants. ``computed``: whose functions the tabs have, in turn."""

    def __init__(self, computed=("page",)):
        self.computed = itertools.cycle(computed)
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
        return PageTab(self, tab, **self.do("join", tab=tab, call=call, seed=seed, **{"with": next(self.computed)}))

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

    def mine(self, kind):
        """The certificate of this tab, for a direct connection."""
        return {"mine": ref.fingerprint(self.name)} if kind == "direct" else {}

    def sent(self, message, kind):
        """The message as it leaves: in a direct connection behind the session text of this tab."""
        text = {"sdp": ref.session(*[ref.fingerprint(self.name)] * 2)} if kind == "direct" else {}
        return message and {**message, **text}

    def offer(self, to, kind="direct"):
        return self.sent(self.do("offer", to=to.public_key, kind=kind, **self.mine(kind)), kind)

    def again(self, to, kind="direct"):
        return self.sent(self.do("again", to=to.public_key, kind=kind), kind)

    def offered(self, by, message, kind="direct"):
        heard = self.do("offered", to=by.public_key, kind=kind, message=message, **self.mine(kind))
        return {**heard, "answer": self.sent(heard["answer"], kind)} if "answer" in heard else heard

    def answered(self, by, message, kind="direct"):
        return self.do("answered", to=by.public_key, kind=kind, message=message)


@pytest.fixture(params=[("page",), ("page", "tests")], ids=["the page's functions", "and the tests' own"])
def page(request):
    page = Page(request.param)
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


FIRST_FIELDS = ["format", "kind", "call", "first", "second", "number", "certificate of the first"]
CERTIFICATE = ref.sha384(ref.fingerprint("another certificate").encode())


def in_a_text(tab, kind, half):
    """A half as a tab of the second implementation sends it with number 1."""
    tab.number = 1
    return tab.message(kind, half)


@pytest.mark.parametrize("kind, field", [
    pytest.param(kind, at, id=f"{kind}, {name}") for kind in ("direct", "server")
    for at, name in enumerate(FIRST_FIELDS) if kind == "direct" or "certificate" not in name])
def test_the_first_half_opens_only_as_what_it_was_sealed_for(page, kind, field):
    """Ben's half is sealed as if one thing about the connection were another."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    others = [b"\2", b"server" if kind == "direct" else b"direct", OTHER_CALL.encode(), ref.unurl(ada.name),
              ref.unurl(ben.name), struct.pack(">I", 2), CERTIFICATE]
    context = ref.about(kind, CALL, ben.name, ada.name, 1, ben.certificate(kind))
    assert len(context) == (7 if kind == "direct" else 6)
    raw = base64.b64decode(ada.public_key)
    wrong = [*context[:field], others[field], *context[field + 1:]]
    assert wrong != context
    half = ref.seal_half(raw, wrong, b"\1" * 32)
    assert ada.offered(ben, in_a_text(ben, kind, half), kind) == refused("not opened")
    good = ref.seal_half(raw, context, b"\1" * 32)
    assert ada.offered(ben, in_a_text(ben, kind, good), kind)["result"] == "new"


SECOND_FIELDS = [*FIRST_FIELDS, "their number", "the first half", "certificate of the second"]


@pytest.mark.parametrize("field", range(len(SECOND_FIELDS)), ids=SECOND_FIELDS)
def test_the_second_half_opens_only_as_what_it_was_sealed_for(page, field):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    offer = ada.offer(ben)
    first_half = base64.b64decode(offer["half"])
    first = ref.about("direct", CALL, ada.name, ben.name, 1, ref.fingerprint(ada.name))
    context = ref.about_both(first, 1, first_half, ben.certificate("direct"))
    others = [b"\2", b"server", OTHER_CALL.encode(), ref.unurl(ben.name), ref.unurl(ada.name), struct.pack(">I", 2),
              CERTIFICATE, struct.pack(">I", 2), ref.sha384(b"another half"), CERTIFICATE]
    raw = base64.b64decode(ada.public_key)
    wrong = [*context[:field], others[field], *context[field + 1:]]
    assert wrong != context and len(context) == len(others)
    half = ref.seal_half(raw, wrong, b"\1" * 32)
    assert ada.answered(ben, in_a_text(ben, "direct", half)) == refused("not opened")
    good = ref.seal_half(raw, context, b"\1" * 32)
    assert ada.answered(ben, in_a_text(ben, "direct", good))["result"] == "new"


# ---- The certificates of a direct connection ------------------------------------------------------------------------

def with_certificate(message, *names):
    return {**message, "sdp": ref.session(*[ref.fingerprint(name) for name in names])}


def test_whoever_puts_in_their_own_certificate_stops_the_connection(page):
    """The browser's own encryption would end with them: they would not hear the call, but could see sizes and times,
    and say that somebody is muted who is not."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    assert ben.offered(ada, with_certificate(offer, "vault")) == refused("not opened")
    heard = ben.offered(ada, offer)
    assert ada.answered(ben, with_certificate(heard["answer"], "vault")) == refused("not opened")
    assert ada.answered(ben, heard["answer"])["secret"] == heard["secret"]


def test_nor_can_they_later_in_a_text_for_the_same_connection(page):
    """The network changes and the text comes again, with the same half and the same certificate."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    answer = ben.offered(ada, offer)["answer"]
    assert ada.answered(ben, answer)["result"] == "new"
    assert ben.offered(ada, with_certificate(offer, "vault")) == refused("number")
    assert ada.answered(ben, with_certificate(answer, "vault")) == refused("number")
    assert ben.offered(ada, offer)["result"] == "same"
    assert ada.answered(ben, answer) == SAME


@pytest.mark.parametrize("wrong", [None, 7, "", ref.session(), ref.session(ref.fingerprint("a"), ref.fingerprint("b"))],
                         ids=["none", "a number", "nothing", "without one", "two different ones"])
def test_a_text_without_one_certificate_is_refused(page, wrong):
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    assert ben.offered(ada, {**offer, "sdp": wrong}) == refused("certificate")
    heard = ben.offered(ada, offer)
    assert ada.answered(ben, {**heard["answer"], "sdp": wrong}) == refused("certificate")
    assert ada.answered(ben, heard["answer"])["secret"] == heard["secret"]


def test_the_fingerprint_in_a_text(page):
    one, two = ref.fingerprint("one"), ref.fingerprint("two")
    line = f"a=fingerprint:{one}\r\n"
    good = [ref.session(one), ref.session(one, one), ref.session(one).replace("\r\n", "\n"),
            ref.session(one.replace("sha-256", "SHA-256").lower())]
    bad = [ref.session(two, one), ref.session(one) + "a=fingerprint:sha-1 " + ":".join(["AB"] * 20) + "\r\n",
           ref.session(one) + f"a=x\ra=fingerprint:{two}\r\n", ref.session(one) + f" a=fingerprint:{two}\r\n",
           ref.session(one) + f"a=Fingerprint:{two}\r\n", ref.session(one[:-3]), ref.session(one + ":AB"),
           ref.session(one + " "), ref.session(one.replace(":", "-")), line.replace("a=", "b="), "", None]
    got = page.do("fingerprints", texts=[*good, *bad], values=[one, one.lower(), one + "\n", two[8:], None])
    assert got["texts"] == [one] * len(good) + [None] * len(bad)
    assert got["values"] == [one, one, None, None, None]


def test_the_page_must_say_its_own_certificate(page):
    ada, ben = page.join("ada"), page.join("ben")
    for mine in ({}, {"mine": "sha-256 AB"}, {"mine": None}):
        with pytest.raises(AssertionError, match="own certificate"):
            ada.do("offer", to=ben.public_key, kind="direct", **mine)
        with pytest.raises(AssertionError, match="own certificate"):
            ada.do("offered", to=ben.public_key, kind="direct", message=ben.offer(ada), **mine)
    assert ada.do("offer", to=ben.public_key, kind="server")["number"] == 1, "nothing was counted, and none is needed"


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
    assert ben.offered(ada, ada.sent(offer, "direct"), "direct") == refused("not opened")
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
    context = ref.about("direct", CALL, ben.name, ada.name, 1, ben.certificate("direct"))
    half = ref.seal_half(base64.b64decode(ada.public_key), context, value)
    assert ada.offered(ben, in_a_text(ben, "direct", half)) == refused("malformed")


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
    assert ben.again(ada) == first["answer"]
    assert ada.again(ben) == offer
    assert ada.answered(ben, first["answer"])["secret"] == first["secret"]
    assert ada.answered(ben, first["answer"]) == SAME


def test_an_offer_heard_twice_at_once_has_one_answer(page):
    ada, ben = page.join("ada"), page.join("ben")
    step = {"do": "offered", "tab": "ben", "to": ada.public_key, "kind": "direct", "message": ada.offer(ben),
            **ben.mine("direct")}
    heard = page.do("together", steps=[step, step])
    # Whichever of the two was worked on first: nothing promises that it is the first of them.
    assert sorted(one["result"] for one in heard) == ["new", "same"]
    assert heard[0]["answer"] == heard[1]["answer"]
    assert ben.do("count") == 1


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
    assert ada.answered(ben, {**ben.message("direct", b""), "number": 1, "half": "A" * 2284}) \
        == refused("no offer")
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
    assert ada.answered(ben, second) == {**refused("answered"), "startOver": True}


@BOTH_KINDS
def test_when_the_other_side_had_given_up_both_end_with_one_new_secret(page, kind):
    """Ben closed the pair and heard the same offer again. He has a new secret, and Ada the old one: there would be no
    sound, and no word about it. She sees it by the second answer, and offers a new connection."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben, kind)
    first = ben.offered(ada, offer, kind)
    assert ada.answered(ben, first["answer"], kind)["result"] == "new"
    ben.do("close", to=ada.public_key, kind=kind)
    second = ben.offered(ada, ada.again(ben, kind), kind)
    assert second["result"] == "new" and second["secret"] != first["secret"]
    assert ada.answered(ben, second["answer"], kind) == {**refused("answered"), "startOver": True}
    assert ada.again(ben, kind) == offer, "refused: nothing has changed yet"
    anew = ada.offer(ben, kind)
    assert anew["number"] == offer["number"] + 1 and anew["half"] != offer["half"]
    heard = ben.offered(ada, anew, kind)
    done = ada.answered(ben, heard["answer"], kind)
    assert (heard["result"], done["result"]) == ("new", "new")
    assert heard["secret"] == done["secret"]
    assert len({first["secret"], second["secret"], done["secret"]}) == 3


def test_starting_over_has_a_limit_for_each_person(page):
    """Whoever carries the messages can repeat an answer, and make one up that opens. Each new start takes a connection
    down, so there is one in 5 seconds at most."""
    ada, ben, cam = page.join("ada"), ref.Tab.new(CALL), ref.Tab.new(CALL)

    def second_answer(other):
        offer = ada.offer(other)
        answers = [other.offered("direct", ada.public_key, offer)[1] for _ in range(3)]
        assert ada.answered(other, answers[0])["result"] == "new"
        return answers[1:]

    def start_over(other, answer):
        said = ada.answered(other, answer)
        assert said["why"] == "answered"
        return said["startOver"]

    second, third = second_answer(ben)
    assert [start_over(ben, one) for one in (second, second, third)] == [True, False, False]
    assert start_over(cam, second_answer(cam)[0]) is True, "each has their own"
    page.do("pass", ms=4999)
    second, _ = second_answer(ben)
    assert start_over(ben, second) is False, "also for the next connection"
    page.do("pass", ms=1)
    assert [start_over(ben, second), start_over(ben, second)] == [True, False]


def test_only_an_answer_to_this_offer_starts_over(page):
    """Else any message at all would take a running connection down."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    offer = ada.offer(ben)
    _, first = ben.offered("direct", ada.public_key, offer)
    _, second = ben.offered("direct", ada.public_key, offer)
    assert ada.answered(ben, first)["result"] == "new"
    for bad in ({**second, "half": changed(second["half"], 1700)}, {**second, "number": 9},
                with_certificate(second, "vault"), ben.offer("direct", ada.public_key)):
        assert ada.answered(ben, bad) == refused("not opened")
    assert ada.answered(ben, second)["startOver"] is True, "and they did not use up the one in 5 seconds"
    assert page.do("openedZeroed") == [2, 2]


def test_an_old_answer_is_no_answer_to_a_new_offer(page):
    """'same' would say that the new connection has its secret."""
    ada, ben = page.join("ada"), page.join("ben")
    answer = ben.offered(ada, ada.offer(ben))["answer"]
    assert ada.answered(ben, answer)["result"] == "new"
    offer = ada.offer(ben)
    assert ada.answered(ben, answer) == refused("number")
    heard = ben.offered(ada, offer)
    assert ada.answered(ben, heard["answer"])["secret"] == heard["secret"]


def test_an_answer_that_comes_back_as_an_offer_is_none(page):
    """'same' would have Ada's page answer it with her own offer."""
    ada, ben = page.join("ada"), page.join("ben")
    answer = ben.offered(ada, ada.offer(ben))["answer"]
    assert ada.answered(ben, answer)["result"] == "new"
    assert ada.offered(ben, answer) == refused("not opened")
    assert ada.answered(ben, answer) == SAME, "and the connection there is stays"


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
    assert page.do("zeroed") == [3, 3], "also what was drawn for the offer that does not count"


def test_an_offer_repeated_after_the_connection_is_gone_has_a_new_secret(page):
    """The counters of the frames start at 0 on a new connection, so an old secret must not come back."""
    ada, ben = page.join("ada"), page.join("ben")
    offer = ada.offer(ben)
    first = ben.offered(ada, offer)
    ben.do("close", to=ada.public_key)
    assert ben.again(ada) is None
    second = ben.offered(ada, offer)
    assert second["result"] == "new"
    assert second["secret"] != first["secret"]
    assert second["answer"]["number"] == 2
    assert ben.again(ada) == second["answer"]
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


@pytest.mark.parametrize("at", [slice(0, 1568), slice(1568, 1665)], ids=["the ML-KEM part", "the point"])
def test_a_key_that_is_no_key_gets_no_half(page, at):
    """The library checks both parts: FIPS 203, section 7.2, and a point that is on the curve."""
    ada, real = page.join("ada"), ref.Tab.new(CALL)
    raw = bytearray(base64.b64decode(real.public_key))
    raw[at] = b"\xff" * len(raw[at])
    raw = bytes(raw)

    class Nobody:
        public_key, name = ref.b64(raw), ref.url(ref.sha384(raw))

    assert ada.do("meet", key=Nobody.public_key, kind="direct") == Nobody.name
    assert ada.offer(Nobody) is None
    assert ada.again(Nobody) is None
    certificate = ref.fingerprint("nobody")
    half = ref.seal_half(base64.b64decode(ada.public_key),
                         ref.about("direct", CALL, Nobody.name, ada.name, 1, certificate), b"\1" * 32)
    message = {"number": 1, "half": ref.b64(half), "sdp": ref.session(certificate)}
    assert ada.offered(Nobody, message) == refused("not opened")
    zeros, drawn = page.do("zeroed")
    assert zeros == drawn == 2
    assert page.do("openedZeroed") == [1, 1], "nor is their value kept"
    assert ada.offer(real)["half"]


@pytest.mark.parametrize("call", ["", "call", CALL.upper(), CALL + " ", 7])
def test_only_the_id_of_a_call(page, call):
    with pytest.raises(AssertionError, match="the id of a call"):
        page.join("ada", call=call)
    ada = page.join("ada", call=None)
    with pytest.raises(AssertionError, match="the id of a call"):
        ada.do("begins", call=call)


def test_a_call_that_has_no_id_yet(page):
    """Whoever starts a call has their keys before the vault gives the call an id. Nothing is made of them until then,
    and the id is not changed after."""
    ada, ben, other = page.join("ada", call=None), page.join("ben"), page.join("cam", call=OTHER_CALL)
    for to_or_from in (lambda: ada.offer(ben), lambda: ada.offered(ben, ben.offer(ada))):
        with pytest.raises(AssertionError, match="no call yet"):
            to_or_from()
    with pytest.raises(AssertionError, match="the id of a call"):
        ada.do("begins", call=None)
    ada.do("begins", call=CALL)
    for call in (OTHER_CALL, CALL):
        with pytest.raises(AssertionError, match="this tab has a call"):
            ada.do("begins", call=call)
        with pytest.raises(AssertionError, match="this tab has a call"):
            ben.do("begins", call=call)
    agree(ada, ben)
    agree(ben, ada)
    assert other.offered(ada, ada.offer(other)) == refused("not opened")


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
    assert made["list"] == ref.list_hash(members, ada.name).hex()
    assert made["mark"] == ref.mark(bytes.fromhex(made["secret"]), CALL, 1, ref.list_hash(members, ada.name))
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
    listed, by_ben = ref.list_hash(members, ada.name), ref.list_hash(members, ben.name)
    made = make(ada, 1, members)
    sent = seal_for(ada, ben)
    assert ref.open_secret(ref.wrap_key(pair, CALL, 1, listed, ada.name, ben.name), sent["sealed"]).hex() \
        == made["secret"]
    sealed = ref.seal_secret(ref.wrap_key(pair, CALL, 2, by_ben, ben.name, ada.name), b"\5" * 32)
    got = take(ada, ben, members, {"number": 2, "sealed": sealed})
    assert got["secret"] == (b"\5" * 32).hex()
    assert got["mark"] == ref.mark(b"\5" * 32, CALL, 2, by_ben)
    assert got["list"] == by_ben.hex() != made["list"], "who keeps the secret is in the hash of the list"


@pytest.mark.parametrize("field", ["call", "number", "list", "keeper in the list", "keeper", "receiver", "pair"])
def test_a_sealed_secret_opens_only_as_what_it_was_sealed_for(page, field):
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    heard = ada.offered(ben, ben.offer("server", ada.public_key), "server")
    members = people(ada, ben)
    right = {"pair": ben.answered(heard["answer"]), "call": CALL, "number": 1, "list": people(ada, ben),
             "keeper in the list": ben.name, "keeper": ben.name, "receiver": ada.name}
    other = {"pair": b"\1" * 32, "call": OTHER_CALL, "number": 2, "list": people(ben, ada),
             "keeper in the list": ada.name, "keeper": ada.name, "receiver": ben.name}

    def sealed(values):
        listed = ref.list_hash(values["list"], values["keeper in the list"])
        key = ref.wrap_key(values["pair"], values["call"], values["number"], listed, values["keeper"],
                           values["receiver"])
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
    assert take(ben, ben, members, sent) == refused("keeper"), "nobody seals for themselves"
    assert take(ben, ada, people(ada, cam), sent) == refused("list"), "without the one who reads it"
    assert take(ben, ada, people(cam, ben), sent) == refused("keeper"), "without the keeper"
    assert take(ben, ada, members, sent)["result"] == "new"


def test_a_keeper_nobody_sees_is_refused(room):
    """The vault makes a tab of its own the keeper, which pairs with everybody as it should and keeps every rule. It
    would hold the secret of the whole call, and be on no screen."""
    ada, ben, cam = room
    ghost = ref.Tab.new(CALL)
    heard = ben.offered(ghost, ghost.offer("server", ben.public_key), "server")
    pair = ghost.answered(heard["answer"])
    members = people(ada, ben, cam)
    for listed in (members, [*members, {"person": "ghost", "name": ghost.name}]):
        key = ref.wrap_key(pair, CALL, 1, ref.list_hash(listed, ghost.name), ghost.name, ben.name)
        sent = {"number": 1, "sealed": ref.seal_secret(key, b"\5" * 32)}
        assert take(ben, ghost, members, sent) == refused("keeper")
    assert take(ben, ghost, listed, sent)["result"] == "new", "the control: shown on the screen, it may keep"


def test_a_second_key_under_somebodys_name_is_refused(room):
    """Else the vault puts a tab of its own on the list as Ben once more, and makes that one the keeper."""
    ada, ben, cam = room
    ghost = ref.Tab.new(CALL)
    pair = ghost.answered(ben.offered(ghost, ghost.offer("server", ben.public_key), "server")["answer"])
    members = people(ada, ben, cam)
    twice = [*members, {"person": members[0]["person"], "name": ghost.name}]
    key = ref.wrap_key(pair, CALL, 1, ref.list_hash(twice, ghost.name), ghost.name, ben.name)
    sent = {"number": 1, "sealed": ref.seal_secret(key, b"\5" * 32)}
    assert take(ben, ghost, twice, sent) == refused("list")
    assert make(ben, 1, twice) == refused("list")
    assert take(ben, ghost, [*members, {"person": "eve", "name": ghost.name}], sent) == refused("not opened")


def test_more_people_than_a_call_has(page):
    ada = page.join("ada")
    others = [{"person": f"other {i}", "name": ref.url(ref.sha384(b"%d" % i))} for i in range(50)]
    assert make(ada, 1, [*people(ada), *others]) == refused("list")
    assert make(ada, 1, [*people(ada), *others[:49]])["result"] == "new"


@pytest.mark.parametrize("number", [None, 0, "1", 1.5, 2 ** 31])
def test_a_secret_is_only_drawn_for_a_number(page, number):
    ada, ben = page.join("ada"), page.join("ben")
    assert make(ada, number, people(ada, ben)) == refused("malformed")


def test_a_number_has_one_secret_ever(page):
    """A second one, even from the keeper: the frames under that number would be sealed twice with one counter."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    heard = ada.offered(ben, ben.offer("server", ada.public_key), "server")
    pair = ben.answered(heard["answer"])
    members = people(ada, ben)

    def secret(number, value, listed=members):
        key = ref.wrap_key(pair, CALL, number, ref.list_hash(listed, ben.name), ben.name, ada.name)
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


@pytest.mark.parametrize("lost", ["the offer", "the answer", "the secret", "nothing"])
def test_what_was_lost_comes_with_the_same_half_again(page, lost):
    """After 2 seconds without a secret Ben says the same half again, for he cannot know what was lost. Ada answers
    as before and seals her newest secret for him once more."""
    ada, ben = page.join("ada"), page.join("ben")
    members = people(ada, ben)
    made = make(ada, 1, members)
    offer = ben.offer(ada, "server")
    heard = {}
    if lost != "the offer":
        heard = ada.offered(ben, offer, "server")
        sent = seal_for(ada, ben)
        if lost != "the answer":
            assert ben.answered(ada, heard["answer"], "server")["result"] == "new"
        if lost == "nothing":
            assert take(ben, ada, members, sent)["result"] == "new"
    drawn = page.do("zeroed")[1]
    again = ben.again(ada, "server")
    assert again == offer
    heard_again = ada.offered(ben, again, "server")
    if heard:
        assert heard_again == {"result": "same", "answer": heard["answer"]}, "and no secret, for it was given before"
        assert page.do("zeroed")[1] == drawn, "nothing new was drawn"
    done = ben.answered(ada, heard_again["answer"], "server")
    assert done["result"] == ("new" if lost in ("the offer", "the answer") else "same")
    assert ("secret" in done) == (done["result"] == "new")
    got = take(ben, ada, members, seal_for(ada, ben))
    assert got == SAME if lost == "nothing" else got["secret"] == made["secret"]


@pytest.mark.parametrize("why", ["not opened", "answered"])
def test_when_the_same_half_cannot_help_a_new_one_does(page, why):
    """The answer was spoiled on its way, or Ada had closed the pair: with the same half it would be so for ever."""
    ada, ben = page.join("ada"), page.join("ben")
    members = people(ada, ben)
    made = make(ada, 1, members)
    answer = ada.offered(ben, ben.offer(ada, "server"), "server")["answer"]
    if why == "answered":
        assert ben.answered(ada, answer, "server")["result"] == "new"
        ada.do("close", to=ben.public_key, kind="server")
        answer = ada.offered(ben, ben.again(ada, "server"), "server")["answer"]
        assert take(ben, ada, members, seal_for(ada, ben)) == refused("not opened"), "they have two pair secrets"
    else:
        answer = {**answer, "half": changed(answer["half"], 1700)}
    assert ben.answered(ada, answer, "server")["why"] == why
    heard = ada.offered(ben, ben.offer(ada, "server"), "server")
    assert ben.answered(ada, heard["answer"], "server")["result"] == "new"
    assert take(ben, ada, members, seal_for(ada, ben))["secret"] == made["secret"]


def test_the_newest_secret_is_sealed_again_for_one_person(room):
    """Each time with another nonce, and always the newest: an older one would bring back who has left."""
    ada, ben, cam = room
    make(ada, 1, people(ada, ben, cam))
    first = seal_for(ada, ben)
    second = seal_for(ada, ben)
    assert first["number"] == second["number"] == 1
    assert base64.b64decode(first["sealed"])[:12] != base64.b64decode(second["sealed"])[:12]
    newest = make(ada, 2, people(ada, ben))
    last = seal_for(ada, ben)
    assert last["number"] == 2
    assert take(ben, ada, people(ada, ben), last)["secret"] == newest["secret"]
    assert take(ben, ada, people(ada, ben), seal_for(ada, ben)) == SAME


def test_the_pair_keeps_its_secret_when_the_page_overwrites_the_one_it_got(page):
    """Else the secret of the call is sealed with a key made of zeros. The page of these tests overwrites each secret as
    soon as it has it. Held to the second implementation: two tabs of the page would agree on zeros too."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    pair = ben.answered(ada.offered(ben, ben.offer("server", ada.public_key), "server")["answer"])
    members = people(ada, ben)
    made = make(ada, 1, members)
    key = ref.wrap_key(pair, CALL, 1, ref.list_hash(members, ada.name), ada.name, ben.name)
    for _ in range(2):
        assert ref.open_secret(key, seal_for(ada, ben)["sealed"]).hex() == made["secret"]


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
    key = ref.wrap_key(pairs[1], CALL, 1, ref.list_hash(members, ada.name), ada.name, ben.name)
    assert ref.open_secret(key, seal_for(ada, ben)["sealed"]).hex() == made["secret"]


@pytest.mark.parametrize("meanwhile", ["paired anew", "closed"])
def test_a_library_that_reads_late_does_not_seal_with_zeros(page, meanwhile):
    """The pair's own secret is overwritten while the key for the secret of the call is made of it. Read then, it is all
    zeros, and the vault can make the same key: it knows everything else that goes in."""
    ada, ben = page.join("ada"), ref.Tab.new(CALL)
    heard = ada.offered(ben, ben.offer("server", ada.public_key), "server")
    pair = ben.answered(heard["answer"])
    members = people(ada, ben)
    made = make(ada, 1, members)
    to_ben = {"tab": "ada", "to": ben.public_key, "kind": "server"}
    ends = {"do": "offered", "message": ben.offer("server", ada.public_key), **to_ben} if meanwhile == "paired anew" \
        else {"do": "close", **to_ben}
    page.do("hold")
    sent, _ = page.do("together", steps=[{"do": "sealFor", **to_ben},
                                         {"do": "inTurn", "steps": [{"do": "held"}, ends, {"do": "letGo"}]}])
    listed = ref.list_hash(members, ada.name)
    with pytest.raises(InvalidTag):
        ref.open_secret(ref.wrap_key(bytes(32), CALL, 1, listed, ada.name, ben.name), sent["sealed"])
    key = ref.wrap_key(pair, CALL, 1, listed, ada.name, ben.name)
    assert ref.open_secret(key, sent["sealed"]).hex() == made["secret"]
    assert page.do("keysLeft") == 0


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

    def hashed(value, which="listHash", keeper=ada.name):
        return page.do("hash", which=which, people=value, keeper=keeper)

    for order in itertools.permutations(members):
        assert hashed(list(order)) == ref.list_hash(members, ada.name).hex()
    others = [members[:2], [{**members[0], "person": "person-9"}, *members[1:]], people(ben, ada, cam)]
    assert len({*[hashed(one) for one in [members, *others]], hashed(members, keeper=ben.name)}) == 5
    for keeper in (None, 7, "", page.join("dan").name):
        assert hashed(members, keeper=keeper) is None
    shown = [{**one, "shown": f"Zoë 🙂 {i}"} for i, one in enumerate(members)]
    assert hashed(shown, "peopleHash") == ref.people_hash(shown).hex() != hashed(shown)
    assert hashed([{**shown[0], "shown": "Zoe"}, *shown[1:]], "peopleHash") != hashed(shown, "peopleHash")
    half = json.loads('"\\ud83d"')
    for bad in [None, [], {}, "ada", [None], [members[0], members[0]], [{**members[0], "person": half}],
                [members[0], {**members[1], "person": members[0]["person"]}],
                [members[0], {**members[1], "name": members[0]["name"]}],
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
    assert ref.list_hash([{"person": "x", "name": a}, {"person": "y", "name": b}], a) \
        != ref.list_hash([{"person": "y", "name": a}, {"person": "x", "name": b}], a)


# ---- What stays in memory -------------------------------------------------------------------------------------------

def test_what_was_drawn_is_wiped_once_it_is_used(page):
    ada, ben = page.join("ada"), page.join("ben")
    agree(ada, ben, "server")
    assert page.do("zeroed") == page.do("openedZeroed") == [2, 2]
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
    assert ada.do("leave") == {"left": 0, "forgotten": True}
    assert page.do("zeroed") == [9, 9]
    assert ada.do("meet", key=ben.public_key, kind="direct") is None


# ---- The check ------------------------------------------------------------------------------------------------------

def shown(*tabs):
    return [{**one, "shown": f"Person {i}"} for i, one in enumerate(people(*tabs))]


def begin(tab, number, members):
    """This tab's promise, or None. The page tells who is in the call at every change; here before each round."""
    tab.do("listed", people=members)
    begun = tab.do("begin", round=number)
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
    return {tab: answer["codes"] for tab, answer in tell_all(tabs, "showed", values).items()}, promises, values


@pytest.mark.parametrize("count", [2, 3, 6])
def test_everybody_sees_the_same_numbers_and_each_reads_their_own(page, count):
    tabs = [page.join(f"tab {i}") for i in range(count)]
    codes, promises, values = check(tabs, 4)
    assert all(codes[tab] == codes[tabs[0]] for tab in tabs)
    assert len(set(codes[tabs[0]].values())) == count, "no two people read the same one"
    members = shown(*tabs)
    listed = ref.people_hash(members)
    raw = {tab.name: ref.unurl(value) for tab, value in values.items()}
    assert codes[tabs[0]] == {tab.name: ref.code(CALL, 4, listed, raw, tab.name) for tab in tabs}
    assert all(re.fullmatch(r"\d{4} \d{4}", code) for code in codes[tabs[0]].values())
    for tab, value in raw.items():
        assert next(p for t, p in promises.items() if t.name == tab) == ref.promise(CALL, 4, tab, listed, value)


def test_the_number_is_made_of_all_of_it(page):
    a, b = ref.url(b"\1" * 48), ref.url(b"\2" * 48)
    right = (CALL, 1, b"\3" * 48, {a: b"\4" * 32, b: b"\5" * 32}, a)
    others = [(OTHER_CALL, *right[1:]), (CALL, 2, *right[2:]), (CALL, 1, b"\6" * 48, *right[3:]),
              (*right[:3], {a: b"\7" * 32, b: b"\5" * 32}, a), (*right[:3], {a: b"\5" * 32, b: b"\4" * 32}, a),
              (*right[:4], b)]
    assert len({ref.code(*values) for values in [right, *others]}) == 7
    ada, ben = page.join("ada"), page.join("ben")
    codes = [check([ada, ben], n)[0][ada][ada.name] for n in (1, 2, 3)]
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
    assert "codes" not in last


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
    assert not set(one[ada].values()) & set(two[ben].values())


def test_another_name_on_a_tile_shows_in_the_number(page):
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    begin(ada, 1, members)
    promise = begin(ben, 1, [{**members[0], "shown": "Somebody else"}, members[1]])
    value = ada.do("promised", name=ben.name, value=promise)["value"]
    assert value
    shows = ben.do("promised", name=ada.name, value=ref.url(b"\1" * 48))["value"]
    assert ada.do("showed", name=ben.name, value=shows) == refused("not what was promised")


def test_a_round_ends_when_somebody_comes_or_goes(page):
    ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    begin(ada, 1, shown(ada, ben))
    ada.do("listed", people=shown(ada, ben))
    assert ada.do("promised", name=ben.name, value=ref.url(b"\1" * 48))["result"] == "new", "the same list again"
    ada.do("listed", people=shown(ada, ben, cam))
    assert ada.do("showed", name=ben.name, value=ref.url(b"\1" * 32)) == refused("over")


def test_a_list_that_is_refused_ends_the_round(page):
    ada, ben = page.join("ada"), page.join("ben")
    begin(ada, 1, shown(ada, ben))
    assert ada.do("listed", people=None) == refused("list")
    assert ada.do("promised", name=ben.name, value=ref.url(b"\1" * 48)) == refused("over")


def test_no_number_for_a_list_that_changed_while_the_last_value_was_worked_on(page):
    """Cam comes at that very moment, or a little before or after it. No press counts for the list without him."""
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    members, more = shown(ada, ben), shown(ada, ben, cam)
    between = 0
    for number, moments in enumerate((0, 0, 1, 2, 3, 4, 6, 8), 1):
        promises = {tab: begin(tab, number, members) for tab in (ada, ben)}
        values = {tab: answer["value"] for tab, answer in tell_all((ada, ben), "promised", promises).items()}
        last = {"do": "showed", "tab": "ada", "name": ben.name, "value": values[ben]}
        wait = [{"do": "hash", "which": "peopleHash", "people": members}] * moments
        said, _ = page.do("together", steps=[last, {"do": "inTurn", "steps": [
            *wait, {"do": "listed", "tab": "ada", "people": more}]}])
        between += said == refused("over")
        assert heard(ada, number, ben, True) == refused("over"), moments
        assert ada.do("state")["round"] is None
    assert between, "at least once it came in between"


def test_people_who_come_and_go_do_not_make_a_check_suspicious(page):
    """Three broken rounds in a row say that the call is not to be taken as private. In a busy call that would come
    by chance. What a vault gains with made-up comings and goings is bounded by the number of rounds in a call."""
    ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    for number in range(1, 7):
        assert begin(ada, number, shown(ada, ben))
        ada.do("listed", people=shown(ada, ben, cam))
    assert ada.do("suspicious") is False
    for number in (7, 8, 9):
        begin(ada, number, shown(ada, ben))
        ada.do("stop")
    assert ada.do("suspicious") is True


def test_rounds_only_go_up_and_a_call_has_thirty(page):
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    assert begin(ada, 5, members)
    for number in (5, 4, 0, None, "6", 6.5):
        assert begin(ada, number, members) is None, number
    assert ada.do("promised", name=ben.name, value=ref.url(b"\1" * 48))["result"] == "new", "the round goes on"
    for number in range(6, 35):
        assert ada.do("state")["roundsLeft"] == 35 - number
        assert begin(ada, number, members), number
    assert ada.do("state")["roundsLeft"] == 0
    assert begin(ada, 35, members) is None


def test_after_the_highest_number_no_round_is_left(page):
    """Else the page would offer a check that can never begin."""
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    assert begin(ada, 2 ** 31 - 2, members)
    assert ada.do("state")["roundsLeft"] == 29
    assert begin(ada, 2 ** 31 - 1, members)
    assert ada.do("state")["roundsLeft"] == 0
    assert begin(ada, 2 ** 31, members) is None


def test_a_round_needs_a_good_list_with_this_tab_and_another(page):
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    assert ada.do("begin", round=1) is None, "before the page said who is there"
    two_keys = [*shown(ada, ben), {**shown(cam)[0], "person": "person-1"}]
    no_name = [*shown(ada, ben), {"person": "person-2", "shown": "Person 2", "name": cam.name[:-1]}]
    bad = [shown(ben, cam), [], None, people(ada, ben), shown(ada, ada), two_keys, no_name]
    for members in bad:
        assert ada.do("listed", people=members) == refused("list")
        assert ada.do("begin", round=1) is None, members
        assert ada.do("state")["people"] == []
    assert begin(ada, 1, shown(ada)) is None
    assert begin(ada, 1, shown(ada, ben)), "none of them was a round"


def test_a_round_that_begins_with_a_change_is_over_the_list_after_it(page):
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    ada.do("listed", people=shown(ada, ben))
    page.do("together", steps=[{"do": "listed", "tab": "ada", "people": shown(ada, ben, cam)},
                               {"do": "begin", "tab": "ada", "round": 1}])
    assert ada.do("promised", name=cam.name, value=ref.url(b"\1" * 48))["result"] == "new"


def test_no_check_with_more_than_six(page):
    tabs = [page.join(f"tab {i}") for i in range(7)]
    assert begin(tabs[0], 1, shown(*tabs)) is None
    assert tabs[0].do("listed", people=shown(*tabs)) == {"result": "new"}
    assert begin(tabs[0], 1, shown(*tabs[:6]))


# ---- What people heard ----------------------------------------------------------------------------------------------

def stands(tab, *others):
    """The state of the call, then that of each of these."""
    state = tab.do("state")
    each = {one["name"]: one["is"] for one in state["people"]}
    assert set(each) == {other.name for other in others}
    return [state["call"], *[each[other.name] for other in others]]


def heard(tab, number, other, fits):
    """This person listened to the other one's number in that round, and says whether it was the one on the tile."""
    return tab.do("heard", round=number, name=other.name, fits=fits)


def differs(tab, number, other):
    """It was another one, and still when it was read again."""
    assert heard(tab, number, other, False)["result"] == "new"
    assert heard(tab, number, other, False) == {"result": "new", "is": "wrong"}


def test_a_call_is_checked_once_everybody_was_heard(page):
    """Ada and Ben see the same numbers although Tom's real page took no part: the vault played Tom towards both.
    Tom says nothing, so nobody confirms him, and the call is not checked."""
    tabs = ada, ben, tom = [page.join(n) for n in ("ada", "ben", "tom")]
    check(tabs, 1)
    assert stands(ada, ben, tom) == ["not checked"] * 3
    assert heard(ada, 1, ben, True) == {"result": "new", "is": "right"}
    assert stands(ada, ben, tom) == ["not checked", "right", "not checked"]
    heard(ada, 1, tom, True)
    assert stands(ada, ben, tom) == ["checked", "right", "right"]
    assert stands(ben, ada, tom) == ["not checked"] * 3, "what others pressed counts for nothing"


def test_a_wrong_number_stays_until_that_person_leaves(page):
    tabs = ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    moved, dan = page.join("ben again"), page.join("dan")
    check(tabs, 1)
    heard(ada, 1, cam, True)
    differs(ada, 1, ben)
    assert stands(ada, ben, cam) == ["wrong", "wrong", "right"]
    heard(ada, 1, ben, True)
    assert stands(ada, ben, cam) == ["wrong", "wrong", "right"], "it is not pressed away"
    check([ada, ben, cam, dan], 2)
    heard(ada, 2, ben, True)
    assert stands(ada, ben, cam, dan) == ["wrong", "wrong", "right", "not checked"], "nor by somebody who comes"
    ada.do("listed", people=shown(ada, moved, cam))
    assert stands(ada, moved, cam) == ["wrong", "wrong", "right"], "nor by going to another window"
    ada.do("listed", people=None)
    assert ada.do("state")["call"] == "wrong"
    ada.do("listed", people=[shown(ada, ben, cam)[at] for at in (0, 2)])
    assert stands(ada, cam)[0] == "not checked", "a list that was in no order ended what was heard"


def test_what_was_said_of_one_number_does_not_count_for_the_next(page):
    """Ada listens to Ben, which takes seconds. Meanwhile the vault puts in a key of its own as Ben's and plays another
    round, in which it knows the numbers. Her press was for what she heard, and that number is gone."""
    ada, ben, vault = (page.join(n) for n in ("ada", "ben", "vault"))
    assert ada.do("state")["round"] is None
    before = check([ada, ben], 1)[0][ada][ben.name]
    assert ada.do("state")["round"] == 1
    after = check([ada, vault], 2)[0][ada][vault.name]
    assert ada.do("state")["round"] == 2, "by this the page knows that the numbers changed"
    assert before != after
    for number in (1, 3, None, "2"):
        for fits in (True, False):
            assert heard(ada, number, vault, fits) == refused("over")
    assert stands(ada, vault) == ["not checked", "not checked"]
    assert heard(ada, 2, vault, True) == {"result": "new", "is": "right"}, "the control"
    ada.do("listed", people=shown(ada, ben))
    assert ada.do("state")["round"] is None
    begin(ada, 3, shown(ada, ben))
    assert ada.do("state")["round"] is None, "no numbers yet"


def test_a_number_that_is_another_one_is_read_again_first(page):
    """One slip of the ear must not turn a call red for good. Until it was read again that person is not checked."""
    ada, ben = page.join("ada"), page.join("ben")
    check([ada, ben], 1)
    assert heard(ada, 1, ben, True)["is"] == "right"
    assert heard(ada, 1, ben, False) == {"result": "new", "is": "again"}
    assert stands(ada, ben) == ["not checked", "again"], "also when it had been right"
    assert heard(ada, 1, ben, True)["is"] == "right", "it was a slip"
    assert stands(ada, ben) == ["checked", "right"]
    assert heard(ada, 1, ben, False) == {"result": "new", "is": "wrong"}, "the second time for this number"
    assert stands(ada, ben) == ["wrong", "wrong"]


def test_a_second_time_is_for_the_same_person(page):
    tabs = ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    check(tabs, 1)
    heard(ada, 1, ben, True)
    assert [heard(ada, 1, other, False)["is"] for other in (ben, cam)] == ["again", "again"]
    check(tabs, 2)
    assert stands(ada, ben, cam) == ["not checked"] * 3, "another number, and what was right before did not come back"
    assert heard(ada, 2, cam, True)["is"] == "right"
    assert heard(ada, 2, ben, False)["is"] == "wrong"
    assert stands(ada, ben, cam) == ["wrong", "wrong", "right"]


def shown_as(members, at=1, **other):
    return [{**one, **other} if i == at else one for i, one in enumerate(members)]


@pytest.mark.parametrize("first, then", [(None, "again"), (False, "wrong"), ("taken back", "again")])
@pytest.mark.parametrize("what", ["round", "unfinished", "comes", "none", "leaves", "window", "person", "shown"])
def test_the_vault_cannot_keep_the_second_time_away(page, what, first, then):
    """It would only have to do any of these after each time somebody hears another number."""
    ada, ben, cam, again = (page.join(n) for n in ("ada", "ben", "cam", "ben again"))
    members, now, tabs = shown(ada, ben), shown(ada, ben), [ada, ben]
    check(tabs, 1)
    if first is not None:
        assert heard(ada, 1, ben, False)["is"] == "again"
    if first == "taken back":
        assert heard(ada, 1, ben, True)["is"] == "right"
    if what == "unfinished":
        assert begin(ada, 2, members)
    elif what in ("comes", "none", "leaves"):
        between = {"comes": shown(ada, ben, cam), "none": None, "leaves": shown(ada, cam)}[what]
        for people_now in (between, members):
            ada.do("listed", people=people_now)
    elif what == "window":
        now, tabs = shown_as(members, name=again.name), [ada, again]
    elif what in ("person", "shown"):
        now = shown_as(members, **{what: "Maria"})
    ada.do("listed", people=now)
    other = tabs[1]
    if what != "round":
        assert stands(ada, other) == (["checked", "right"] if first == "taken back" and what in ("unfinished", "comes")
                                      else ["not checked"] * 2)
    check(tabs, 3, now)
    assert ada.do("state")["earlier"] is False, "it has not been read again"
    assert heard(ada, 3, other, False) == {"result": "new", "is": then}
    assert ada.do("state")["earlier"] is (then == "wrong")


def test_only_the_right_number_of_that_person_takes_another_one_back(page):
    tabs = ada, ben, cam = [page.join(n) for n in ("ada", "ben", "cam")]
    check(tabs, 1)
    assert heard(ada, 1, ben, False)["is"] == "again"
    check(tabs, 2)
    assert heard(ada, 2, cam, True)["is"] == "right"
    assert heard(ada, 1, ben, True) == refused("over"), "nor does a press for a number that is gone"
    check(tabs, 3)
    assert heard(ada, 3, ben, False)["is"] == "wrong"
    assert heard(ada, 3, cam, False)["is"] == "again"


def test_the_right_number_with_another_key_takes_back_only_what_was_said_of_the_person(page):
    """Somebody who went to another window and was heard there must not turn red by one slip: nobody could ever take
    back what was said of a key that is gone. The key itself stays in doubt, whoever it is shown as."""
    ada, ben, again = (page.join(n) for n in ("ada", "ben", "ben again"))
    members, moved = shown(ada, ben), shown_as(shown(ada, ben), name=again.name)
    check([ada, ben], 1)
    assert heard(ada, 1, ben, False)["is"] == "again"
    check([ada, again], 2, moved)
    assert heard(ada, 2, again, True)["is"] == "right"
    check([ada, again], 3, moved)
    assert heard(ada, 3, again, False)["is"] == "again"
    assert heard(ada, 3, again, True)["is"] == "right"
    check([ada, ben], 4, shown_as(members, person="person-9"))
    assert heard(ada, 4, ben, False)["is"] == "wrong"


def test_the_key_is_taken_back_when_it_is_heard_with_the_same_person(page):
    ada, ben, again = (page.join(n) for n in ("ada", "ben", "ben again"))
    members, moved = shown(ada, ben), shown_as(shown(ada, ben), name=again.name)
    check([ada, ben], 1)
    heard(ada, 1, ben, False)
    for number, (tab, now) in enumerate(((again, moved), (ben, members)), 2):
        check([ada, tab], number, now)
        assert heard(ada, number, tab, True)["is"] == "right"
    check([ada, ben], 4, members)
    assert heard(ada, 4, ben, False)["is"] == "again"


def test_two_who_change_keys_and_back_do_not_lose_what_was_said(page):
    """The vault shows Ben with a key of its own, is found out once, shows everybody as they are until all were heard,
    and does it again."""
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    members = shown(ada, ben, cam)
    swapped = shown_as(shown_as(members, 1, name=cam.name), 2, name=ben.name)
    check([ada, ben, cam], 1, members)
    assert heard(ada, 1, ben, False)["is"] == "again"
    check([ada, ben, cam], 2, swapped)
    for tab in (ben, cam):
        assert heard(ada, 2, tab, True)["is"] == "right"
    assert stands(ada, ben, cam) == ["checked", "right", "right"]
    check([ada, ben, cam], 3, members)
    assert heard(ada, 3, cam, False)["is"] == "again", "of this key and this person nothing was said"
    assert heard(ada, 3, ben, False)["is"] == "wrong"


@pytest.mark.parametrize("pressed", [False, True])
def test_who_was_wrong_and_comes_back_is_wrong_at_the_first_time(page, pressed):
    """Also when the right number was read while they were red: it did not take the red away either."""
    ada, ben = page.join("ada"), page.join("ben")
    check([ada, ben], 1)
    differs(ada, 1, ben)
    if pressed:
        assert heard(ada, 1, ben, True)["is"] == "wrong"
    ada.do("listed", people=shown(ada))
    check([ada, ben], 2)
    assert stands(ada, ben) == ["not checked", "not checked"]
    assert heard(ada, 2, ben, False)["is"] == "wrong"
    ada.do("listed", people=shown(ada))
    check([ada, ben], 3)
    assert heard(ada, 3, ben, True)["is"] == "right"
    check([ada, ben], 4)
    assert heard(ada, 4, ben, False)["is"] == "again", "taken back once they were not red"


def test_that_a_number_was_another_one_is_known_for_the_whole_call(page):
    """Who leaves is the vault's word. The one who was just caught must not take the warning along."""
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    check([ada, ben, cam], 1)
    heard(ada, 1, cam, True)
    heard(ada, 1, ben, False)
    assert ada.do("state")["earlier"] is False, "not before it was read again"
    differs(ada, 1, ben)
    assert ada.do("state")["earlier"] is True
    ada.do("listed", people=[shown(ada, ben, cam)[at] for at in (0, 2)])
    assert stands(ada, cam) == ["checked", "right"], "true of who is there now"
    assert ada.do("state")["earlier"] is True
    for members in (None, shown(ada), shown(ada, ben, cam)):
        ada.do("listed", people=members)
        assert ada.do("state")["earlier"] is True
    assert cam.do("state")["earlier"] is False


def test_somebody_new_ends_a_check_and_somebody_who_leaves_does_not(page):
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    check([ada, ben], 1)
    heard(ada, 1, ben, True)
    assert stands(ada, ben) == ["checked", "right"]
    ada.do("listed", people=shown(ada, ben, cam))
    assert stands(ada, ben, cam) == ["not checked", "right", "not checked"]
    ada.do("listed", people=shown(ada, ben))
    assert stands(ada, ben) == ["checked", "right"]


def test_the_same_person_with_another_key_has_not_been_heard(page):
    """Another window, or somebody who stole Ben's session."""
    ada, ben, again = (page.join(n) for n in ("ada", "ben", "ben again"))
    check([ada, ben], 1)
    heard(ada, 1, ben, True)
    ada.do("listed", people=shown(ada, again))
    assert stands(ada, again) == ["not checked", "not checked"]
    ada.do("listed", people=shown(ada, ben))
    assert stands(ada, ben) == ["not checked", "not checked"], "and what was heard before does not come back"


def test_a_right_number_does_not_pass_to_another_person_with_the_key(page):
    """In one change the vault says that Ben left and that Maria came, with the key Ben had. Nobody heard Maria."""
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    check([ada, ben], 1)
    heard(ada, 1, ben, True)
    others = {"person": "person-3", "shown": "Maria"}, {"shown": "Maria"}, {"person": "person-3"}
    for number, other in enumerate(others, 2):
        ada.do("listed", people=[members[0], {**members[1], **other}])
        assert stands(ada, ben) == ["not checked", "not checked"], other
        ada.do("listed", people=members)
        assert stands(ada, ben) == ["not checked", "not checked"], "and it does not come back"
        check([ada, ben], number)
        heard(ada, number, ben, True)
        assert stands(ada, ben) == ["checked", "right"], "the control"


def test_two_people_who_change_places_have_not_been_heard(page):
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    members = shown(ada, ben, cam)
    for number, what in enumerate(("name", "shown", "person"), 1):
        check([ada, ben, cam], number, members)
        for other in (ben, cam):
            heard(ada, number, other, True)
        assert stands(ada, ben, cam) == ["checked", "right", "right"]
        ada.do("listed", people=[members[0], {**members[1], what: members[2][what]},
                                 {**members[2], what: members[1][what]}])
        assert stands(ada, ben, cam) == ["not checked"] * 3, what


@pytest.mark.parametrize("other", [{"person": "person-3"}, {"shown": "Maria"},
                                   {"person": "person-3", "shown": "Maria"}], ids=["person", "shown", "both"])
def test_a_wrong_number_stays_on_a_key_shown_as_somebody_else(page, other):
    """The number was right once and then another one. The vault says that the key is somebody else's: the red must not
    go, and the green from before must not come out from under it."""
    ada, ben = page.join("ada"), page.join("ben")
    members = shown(ada, ben)
    for number, fits in ((1, True), (2, False)):
        check([ada, ben], number)
        heard(ada, number, ben, True) if fits else differs(ada, number, ben)
    assert stands(ada, ben) == ["wrong", "wrong"]
    ada.do("listed", people=[members[0], {**members[1], **other}])
    assert stands(ada, ben) == ["wrong", "wrong"]


@pytest.mark.parametrize("fits", [True, False])
def test_who_comes_back_with_the_same_key_begins_anew(page, fits):
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    check([ada, ben], 1)
    heard(ada, 1, ben, True) if fits else differs(ada, 1, ben)
    assert stands(ada, ben)[0] == ("checked" if fits else "wrong")
    ada.do("listed", people=shown(ada))
    assert stands(ada) == ["not checked"]
    ada.do("listed", people=shown(ada, ben))
    assert stands(ada, ben) == ["not checked", "not checked"]


def test_what_a_check_says_is_what_was_heard_in_any_order(page):
    """3,000 calls of 40 steps: people come, go, come back, change places, and get another key, id or name; lists that
    are none; rounds that finish and rounds that do not; presses at any time, also for the round before. After each step
    the module must say what follows from everything that happened."""
    played = page.do("orders", runs=3000, seed=1)
    assert played["wrong"] == 0, json.dumps(played["first"], indent=1)
    assert all(played["seen"][value] > 3000 for value in ("checked", "wrong", "right", "again", "not checked"))


def test_what_was_read_counts_only_while_the_list_is_the_one_it_was_read_for(page):
    """The numbers are on the screen, somebody joins, and only then people press."""
    ada, ben, cam = (page.join(n) for n in ("ada", "ben", "cam"))
    assert heard(ada, 1, ben, True) == refused("over")
    check([ada, ben], 1)
    ada.do("listed", people=shown(ada, ben, cam))
    ada.do("listed", people=shown(ada, ben))
    assert heard(ada, 1, ben, True) == refused("over")
    check([ada, ben], 2)
    begin(ada, 3, shown(ada, ben))
    assert heard(ada, 2, ben, True) == refused("over"), "nor once a new round has begun"
    check([ada, ben], 4)
    for other, fits in ((ada, True), (cam, True), (ben, "yes"), (ben, None)):
        assert heard(ada, 4, other, fits) == refused("malformed")
    assert heard(ada, 4, ben, True) == {"result": "new", "is": "right"}
    assert stands(ada, ben) == ["checked", "right"]


def test_a_call_with_nobody_else_is_not_checked(page):
    ada = page.join("ada")
    assert ada.do("state")["call"] == "not checked"
    ada.do("listed", people=shown(ada))
    assert stands(ada) == ["not checked"]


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
    ada.do("listed", people=members)
    begun = page.do("together", steps=[{"do": "begin", "tab": "ada", "round": n} for n in (1, 2, 3, 4)])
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
