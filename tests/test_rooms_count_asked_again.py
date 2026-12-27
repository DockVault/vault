"""The count of what is new in one's rooms (static/js/rooms.js, GET /rooms/unread), on the page's own code in Node
(tests/js/rooms_count_page.js).

Everybody in a room is told of a message at the same moment. The pages of a large room ask for their count after a
random wait that grows with its people, so that they do not all ask at once; a room in front of the person, a small
room and one the page knows nothing of ask after 0.4 s, as before. A count the vault did not give, too busy or without
a connection, is asked for again after 2 to 4 seconds, then twice that, five times at most, and never beside a question
already planned. What is new is told once.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
FIRST = 400
AGAIN = 2000


def _scenario(*said: str, page: str = "rooms_count_page.js") -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the shipped code must not be skipped"
    done = subprocess.run([node, f"tests/js/{page}", *said], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", timeout=240)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def _waits_again(at: list) -> list:
    """The waits between the questions after the first, against the range each may take (2-4 s, then twice that)."""
    return [(b - a, AGAIN * 2 ** n, 2 * AGAIN * 2 ** n) for n, (a, b) in enumerate(zip(at, at[1:]))]


def test_the_pages_of_a_large_room_ask_for_their_count_spread_over_its_people():
    out = _scenario("spread")
    waits = out["waits"]
    assert len(waits) == 200 and min(waits) >= 0, "three messages at once are one question, each time"
    # A room of 100: 40 ms for each, from 0.4 s to 4 s, spread over the whole of it.
    assert FIRST <= min(waits) and max(waits) <= 100 * 40, (min(waits), max(waits))
    assert sum(1 for w in waits if w < 1300) >= 30 and sum(1 for w in waits if w > 3100) >= 30, sorted(waits)
    assert out["small"] == [[FIRST]] * 20, "a room of six asks after 0.4 s, as before"
    assert out["unknown"] == [FIRST], "a room the page knows nothing of asks after 0.4 s, as before"
    huge = out["huge"]
    assert len(huge) == 40 and max(huge) <= 8000 and max(huge) > 6000, "a room of 400 waits at most 8 s"


def test_a_page_that_never_opened_rooms_spreads_by_what_the_count_says():
    """The count's answer says how many people each room has: the dashboard, a vault and the chats know it too."""
    out = _scenario("never_opened")
    assert out["first"] == 1, "asked once at sign-in"
    large = out["large"]
    assert len(large) == 100 and FIRST <= min(large) and max(large) <= 100 * 40, large
    assert sum(1 for w in large if w < 1300) >= 10 and sum(1 for w in large if w > 3100) >= 10, sorted(large)
    assert out["small"] == [FIRST] * 10
    assert out["unknown"] == [FIRST] * 10, "a room the answer does not name asks after 0.4 s once it has come"


def test_before_the_first_answer_a_page_that_knows_nothing_waits_up_to_three_seconds():
    out = _scenario("before_first_answer")
    before = out["before"]
    assert len(before) == 40 and FIRST <= min(before) and max(before) <= 3000, before
    assert max(before) - min(before) > 1500, "spread, not all at one moment"
    assert len(out["answered"]) == 1 and out["answered"][0] <= 3000, out
    assert out["small"] == [FIRST] * 10 and out["unknown"] == [FIRST] * 10, out
    assert max(out["large"]) > 3000, "then as the answer says"


def test_the_room_in_front_asks_at_once_and_behind_it_waits_for_its_people():
    out = _scenario("in_front")
    assert out["opened"] == 1 and out["here"] == [FIRST], out
    # A long wait planned for a large room that is not open: a message in the room in front brings it forward.
    assert out["sooner"] is not None and len(out["sooner"]) == 1 and out["sooner"][0] <= 100 + FIRST + 1, out
    behind = out["behind"]
    # The open room has 200 people now, the list said 100: the open room's own number counts.
    assert len(behind) == 40 and FIRST <= min(behind) and max(behind) <= 200 * 40, behind
    assert max(behind) > 100 * 40, "the open room's people are known: its count is spread over all of them"


def test_a_count_the_vault_was_too_busy_to_give_is_asked_for_again_and_told_once():
    out = _scenario("one_busy")
    assert len(out["at"]) == 2 and out["at"][0] == FIRST, out
    assert all(lo <= w <= hi for w, lo, hi in _waits_again(out["at"])), _waits_again(out["at"])
    assert out["told"] == 2, "one line and one sound for the one new message, never twice"


def test_five_busy_answers_are_each_asked_again_later_and_then_the_next_change_asks():
    out = _scenario("five_busy")
    assert len(out["five"]) == 6, out
    assert all(lo <= w <= hi for w, lo, hi in _waits_again(out["five"])), _waits_again(out["five"])
    assert len(out["never"]) == 6, "five times again at most"
    assert all(lo <= w <= hi for w, lo, hi in _waits_again(out["never"])), _waits_again(out["never"])
    assert len(out["anew"]) == 6, "the next change after the last try is asked again as often"
    assert out["after"] == 1, "a change after the last try asks anew"


def test_a_lost_connection_is_asked_again_and_a_refusal_is_not():
    out = _scenario("no_connection")
    assert len(out["lost"]) == 2 and all(lo <= w <= hi for w, lo, hi in _waits_again(out["lost"])), out
    assert out["refused"] == 1, out


def test_changes_while_a_count_is_waited_for_plan_no_second_question():
    out = _scenario("no_second_question")
    assert len(out["at"]) == 2, out
    assert len(out["during"]) == 2, "changes while the busy answer was on its way: no third question"


def test_messages_all_the_while_do_not_hurry_a_count_asked_for_again():
    at = _scenario("steady")["at"]
    assert at[0] == FIRST and len(at) >= 4, at
    assert all(lo <= w <= hi for w, lo, hi in _waits_again(at[:3])), _waits_again(at[:3])
    assert all(b - a >= 1999 for a, b in zip(at[2:], at[3:])), "then at most one every 2 s, as before"


def test_signing_out_while_a_count_waits_asks_nothing_for_the_next_person():
    assert _scenario("signed_out") == {"before": 1, "after": 1}


def test_a_channel_read_here_while_its_count_waits_is_not_new_when_it_comes():
    out = _scenario("read_while_waiting")
    assert out["read"] == {"told": 0, "asked": 1}, out
    assert out["unread"] == {"told": 2, "asked": 2}, "the same message unread is told"


@pytest.mark.parametrize("people", [2, 50, 500])
def test_a_channel_read_and_left_is_not_new_while_its_read_waits_to_be_told(people):
    """What is read after the first message waits to be told (static/js/chat.js sayUpTo). Another page of the vault in
    front of the channel meanwhile: its number does not come back, and what was read is not told of again. Mutations:
    the count asked with the read untold (leftUntold), or what it says of that channel believed (readCounts): caught,
    each."""
    out = _scenario(str(people), page="rooms_read_later.js")
    assert out["here"] and out["before"] == ["read 6"], "the second waits"
    assert out["news"] == [] and set(out["numbers"]) == {0}, out
    assert out["sent"][0] == "read 7" and out["sent"].count("read 7") == 1, "told before the next count, and once"


@pytest.mark.parametrize("people", [2, 500])
@pytest.mark.parametrize("to", ["list", "room", "phone"])
def test_a_list_drawn_after_a_channel_was_read_does_not_show_that_as_new(to, people):
    """The rooms' cards, the channels of a room opened again, and a phone's list of them. Mutation: they show the
    numbers the vault gave with them (ownCounts, asked by each): caught, each."""
    out = _scenario(str(people), to, page="rooms_read_later.js")
    assert out["here"] and out["cards"] == [""] and out["news"] == [], out


def test_a_read_the_vault_keeps_not_taking_does_not_have_the_numbers_asked_for_all_the_while():
    """Mutation: a channel is among leftUntold as long as its read is said again: caught (a count every two seconds)."""
    out = _scenario("2", "busy", page="rooms_read_later.js")
    assert out["sent"].count("read 7") > 2, "said again, and again"
    assert out["sent"].count("count") <= 4, out["sent"]
