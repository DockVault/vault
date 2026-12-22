"""The numbered list of a group call and the choice of who makes its secret (app/core/call_list.py), on a clock of the
test's own, without a database.

  * every change has the next number, whatever brought it about, and several at once are one change; nothing changed, no
    number;
  * the order: the last secret confirmed first, then not confirmed, then passed over; the longest held key first; the
    keeper and the next stay until they leave, move or are passed over;
  * asks: a silent keeper goes on one ask, a sending one on two pages' or on one page's once in 30 seconds in the whole
    call; never two changes for asks within 2 seconds;
  * a keeper that sends is changed ever more slowly, and a page that changed two and still hears nothing counts no
    more, unless most of the call is like it; a silent keeper always goes;
  * who is not heard from for 35 seconds, and whose page has stopped, makes no secret while somebody else can;
  * tags: a page with another mark is out of step and gets a new number once; out of step under two keepers it is the
    cause; a keeper most others differ from goes;
  * people who keep joining neither hide a silent keeper nor make a good one look silent;
  * a next in line that sleeps is replaced only by somebody better;
  * the rounds of a check: numbered, joined within 10 seconds, five for each person;
  * the largest change and the largest list are within the sizes the pages are built for.
"""
import json
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import call_list as cl  # noqa: E402

pytestmark = pytest.mark.unit

RIGHT, OTHER = "R" * 21 + "A", "W" * 21 + "A"


def name(who):
    return (who + "_" * 64)[:64]


class Room:
    """A call and its places, as the rows are, with a clock that only ``wait`` moves."""

    def __init__(self, *people, path=cl.SERVER):
        self.now = datetime(2026, 1, 1, 12, 0, 0)
        self.call = SimpleNamespace(number=None, path=path, round=None, **{f: None for f in cl._CALL})
        self.places, self.mute = {}, set()       # those muted are not heard from while the clock moves
        for who in people:
            self.join(who)
            self.wait(0.01)

    def wait(self, seconds):
        self.now += timedelta(seconds=seconds)
        for who, place in self.places.items():
            if who not in self.mute:
                place.seen_at = self.now

    def settle(self, **how):
        return cl.settle(self.call, list(self.places.values()), self.now, **how)

    def join(self, who, key=None, settle=True):
        place = self.places.setdefault(who, SimpleNamespace(user_id="id-" + who, shown=who, rounds_begun=None,
                                                            out_cause=None, stopped=None, seen_at=self.now,
                                                            **{f: None for f in cl._PLACE if f != "shown"}))
        cl.place_key(place, "full key of " + (key or who), name(key or who), self.now)
        return self.settle() if settle else None

    def leave(self, *who):
        for w in who:
            del self.places[w]
        return self.settle()

    def tag(self, who, value=RIGHT, n=None):
        out = cl.tag(self.call, list(self.places.values()), self.places[who], n or self.call.number, value, self.now)
        return out.change, {k.rstrip("_"): v for k, v in out.steps}

    def ask(self, who, n=None):
        return self.asks(who, n)[0]

    def asks(self, who, n=None):
        out = cl.ask(self.call, list(self.places.values()), self.places[who], n or self.call.number, self.now)
        return out.change, {k.rstrip("_"): v for k, v in out.steps}

    def stop(self, who):
        return cl.stopped(self.call, list(self.places.values()), self.places[who], self.now)

    def secret(self, *who, n=None, wait=0.1):
        """The keeper seals a new secret, and ``who`` (everyone, when none are named) confirm it."""
        n = n or self.call.number
        cl.sent(self.call, n, self.now)
        self.wait(wait)
        for w in [self.keeper] + [w for w in (who or self.places) if w != self.keeper]:
            self.tag(w, n=n)

    @property
    def keeper(self):
        return self.call.keeper and self.call.keeper.rstrip("_")

    @property
    def next(self):
        return self.call.next_keeper and self.call.next_keeper.rstrip("_")


# --------------------------------------------------------------------------- numbers

def test_every_change_has_the_next_number_and_nothing_changed_has_none():
    r = Room()
    first = r.join("ada")
    assert (first["n"], first["left"], first["keeper"], first["next"]) == (1, [], name("ada"), None)
    assert first["joined"] == [["id-ada", "ada", name("ada")]]
    assert first["keys"] == {name("ada"): "full key of ada"}
    assert r.settle() is None and r.call.number == 1
    r.wait(1)
    second = r.join("ben")
    assert (second["n"], second["keeper"], second["next"]) == (2, name("ada"), name("ben"))
    assert second["keys"] == {name("ben"): "full key of ben"}            # the new next in line only
    r.wait(1)
    third = r.join("cy")
    assert third["n"] == 3 and third["keys"] == {}                       # cy makes no secret: no full key goes round
    gone = r.leave("cy")
    assert (gone["n"], gone["joined"], gone["left"]) == (4, [], [name("cy")])


def test_several_changes_in_one_request_are_one_change():
    r = Room("ada", "ben", "cy", "dee")
    n = r.call.number
    r.wait(1)
    del r.places["ben"], r.places["cy"]                                  # two gone silent, and somebody new
    out = r.join("eve")
    assert out["n"] == n + 1
    assert out["left"] == [name("ben"), name("cy")] and [p[0] for p in out["joined"]] == ["id-eve"]


def test_moving_to_another_window_is_out_and_in_with_one_number_and_a_new_place_at_the_end():
    r = Room("ada", "ben", "cy")
    n = r.call.number
    r.wait(1)
    r.places["ada"].shown = "Ada as she joined"
    out = r.join("ada", key="ada2")
    assert out["n"] == n + 1 and out["left"] == [name("ada")]
    assert out["joined"] == [["id-ada", "Ada as she joined", name("ada2")]]     # the name shown stays
    assert (r.keeper, r.next) == ("ben", "cy")


def test_an_empty_call_has_no_keeper_and_the_next_to_come_is_it():
    r = Room("ada")
    out = r.leave("ada")
    assert (out["n"], out["keeper"], out["next"]) == (2, None, None) and r.call.keeper_since is None
    assert r.join("ben")["keeper"] == name("ben")


# --------------------------------------------------------------------------- the order

def test_keeper_and_next_stay_whatever_the_order_becomes():
    r = Room("ada", "ben", "cy", "dee")
    r.secret("cy", "dee")                                                # ben, the next, has not confirmed yet
    assert r.settle() is None and (r.keeper, r.next) == ("ada", "ben")
    r.leave("dee")
    assert (r.keeper, r.next) == ("ada", "ben")


def test_when_the_keeper_leaves_the_next_takes_over_and_the_order_names_a_new_one():
    r = Room("ada", "ben", "cy", "dee")
    r.secret("ben", "dee")                                               # cy sleeps
    r.wait(6)
    out = r.leave("ada")
    assert (r.keeper, r.next) == ("ben", "dee")                          # dee confirmed, cy joined before
    assert out["keys"] == {name("dee"): "full key of dee"}               # ben's went round when he became the next


def test_the_next_takes_over_also_when_others_confirmed_sooner():
    r = Room("ada", "ben", "cy", "dee")
    r.secret("cy", "dee")                                                # ben's mark is still on its way
    r.leave("ada")
    assert (r.keeper, r.next) == ("ben", "cy")                           # everyone is paired with ben already


def test_a_reload_begins_anew_whatever_the_tab_before_was():
    r = Room("ada", "ben", "cy", "dee")
    r.tag("ada")
    r.tag("dee", OTHER)
    r.places["dee"].passed_at, r.places["dee"].out_cause = r.now, True
    r.join("dee", key="dee2")
    kept = {k: v for k, v in vars(r.places["dee"]).items() if v is not None}
    assert set(kept) == {"user_id", "seen_at", "shown", "key", "key_name", "key_at"} and kept["key_at"] == r.now


def test_when_keeper_and_next_leave_together_both_full_keys_go_round():
    r = Room("ada", "ben", "cy", "dee")
    r.secret()
    out = r.leave("ada", "ben")
    assert (r.keeper, r.next) == ("cy", "dee")
    assert out["keys"] == {name("cy"): "full key of cy", name("dee"): "full key of dee"}


def test_phones_asleep_that_joined_first_are_not_chosen():
    r = Room("ada", "p1", "p2", "p3", "p4", "ben", "cy")
    r.secret("ben", "cy")
    r.wait(cl.NEXT_SECONDS - 0.2)
    assert r.settle() is None and r.next == "p1"
    r.wait(0.3)
    out = r.settle()
    assert out["next"] == name("ben") and out["keys"] == {name("ben"): "full key of ben"}
    r.secret("ben", "cy")
    r.leave("ada")
    assert (r.keeper, r.next) == ("ben", "cy")


def test_a_phone_found_asleep_comes_after_a_newcomer():
    r = Room("ada", "p1", "ben")
    r.secret("ben")
    r.wait(cl.NEXT_SECONDS)
    r.join("dee")
    assert r.next == "ben"
    r.leave("ben")
    assert r.next == "dee"                                               # and not p1, who joined first


def test_a_next_that_sleeps_stays_when_nobody_is_better():
    r = Room("ada", "p1", "p2")
    r.secret("ada")
    for _ in range(5):
        r.wait(60)
        assert r.settle() is None                                        # not one after another for ever
    assert r.next == "p1"


def test_somebody_who_came_after_the_last_secret_is_not_taken_for_asleep():
    r = Room("ada")
    r.secret("ada")
    r.wait(30)
    r.join("ben")
    r.join("cy")
    assert r.next == "ben" and r.settle() is None


@pytest.mark.parametrize("seconds, nxt", [(cl.NEXT_SECONDS - 0.1, "cy"), (cl.NEXT_SECONDS + 0.1, "p1")])
def test_while_a_new_secret_goes_round_the_one_before_counts(seconds, nxt):
    r = Room("ada", "ben", "p1", "cy")
    r.secret("ben", "cy")
    r.join("dee")
    r.tag("ada")                                                         # the others' tags are on their way
    r.wait(seconds)
    r.leave("ada")
    assert (r.keeper, r.next) == ("ben", nxt)                            # not a phone that never confirmed anything


def test_those_passed_over_come_last_the_longest_ago_first():
    r = Room("ada", "ben", "cy", "dee")
    for who, at in (("ada", 3), ("ben", 1), ("cy", 2)):
        r.places[who].passed_at = r.now - timedelta(seconds=10 - at)
    got = [p.shown for p in cl.order(r.call, r.places.values(), r.now)]
    assert got == ["dee", "ben", "cy", "ada"]


# --------------------------------------------------------------------------- asks

def test_a_silent_keeper_goes_on_one_ask_after_two_seconds():
    r = Room("ada", "ben", "cy")
    r.secret()
    r.wait(60)
    r.join("dee")
    r.wait(1.9)
    assert r.ask("cy") is None and r.keeper == "ada"
    r.wait(0.2)
    out = r.ask("cy")
    assert out["n"] == r.call.number and (r.keeper, r.next) == ("ben", "cy")
    assert r.call.lone_ask_at is None                                    # the one lone ask is not used up
    assert r.places["ada"].passed_at == r.now


def test_a_new_keeper_does_not_inherit_the_silence_of_the_one_before():
    r = Room("ada", "ben", "cy")
    r.wait(60)                                                           # ada never sent anything, and leaves
    r.leave("ada")
    r.wait(1)
    assert r.ask("cy") is None and r.keeper == "ben"


def test_a_keeper_alone_that_marked_its_secret_owes_nothing_until_somebody_joins():
    r = Room("ada")
    r.tag("ada")
    r.wait(60)
    r.join("ben")
    r.wait(1)
    assert r.ask("ben") is None and r.keeper == "ada"


def test_a_keeper_that_answered_an_older_list_still_owes_the_newest():
    r = Room("ada", "ben", "cy")
    r.call.lone_ask_at = r.now
    r.wait(1.5)
    cl.sent(r.call, r.call.number - 1, r.now)
    r.wait(1.9)
    assert r.ask("cy") is None                                           # counted anew from what it sent
    r.wait(0.2)
    assert r.ask("cy") is not None                                       # and then it is silent


def test_after_keepers_that_are_gone_the_fourth_is_named_before_ten_seconds():
    r = Room("p1", "p2", "p3", "ben", "cy")
    r.wait(4)
    r.ask("cy")
    r.wait(2.5)
    r.ask("cy")
    r.wait(2.5)
    r.ask("cy")
    assert r.keeper == "ben"


def test_a_sending_keeper_needs_two_pages_that_ask():
    r = Room("ada", "ben", "cy", "dee")
    r.call.lone_ask_at = r.now                                           # the lone ask was used a moment ago
    r.secret("ben")
    r.wait(4)
    assert r.ask("cy") is None and r.ask("cy") is None                   # the same page twice is one page
    assert r.keeper == "ada"
    assert r.ask("dee")["keeper"] == name("ben")


def test_one_page_alone_changes_a_sending_keeper_once_in_thirty_seconds():
    r = Room("ada", "ben", "cy", "dee")
    changes = 0
    for _ in range(60):                                                  # dee asks all the time, for a minute
        r.secret("ada", "ben", "cy")
        r.wait(0.9)
        changes += r.ask("dee") is not None
    assert changes == 2
    r = Room("ada", "ben", "cy", "dee")
    for _ in range(28):
        r.secret("ada", "ben", "cy")
        r.wait(0.9)
        changes += r.ask("dee") is not None
    assert changes == 3


def test_pairing_counts_as_sending_for_five_seconds_only():
    r = Room("ada", "ben", "cy")
    r.secret()
    r.wait(60)
    r.join("dee")
    r.call.lone_ask_at = r.now
    r.wait(1)
    r.call.keeper_paired_at = r.now
    r.wait(3)
    assert r.ask("cy") is None                                           # at work: one ask is not enough
    r.wait(1.1)
    assert r.ask("cy") is not None                                       # but not for ever


def test_pairing_before_the_change_says_nothing():
    r = Room("ada", "ben", "cy")
    r.secret()
    r.call.keeper_paired_at = r.now
    r.wait(60)
    r.join("dee")
    r.wait(2.1)
    assert r.ask("cy") is not None


def test_asks_that_count_for_nothing():
    r = Room("ada", "ben", "cy", "dee")
    r.secret("ben", "cy")
    r.wait(4)
    n = r.call.number
    assert r.ask("ada") is None and r.places["ada"].asked is None        # the keeper itself
    assert r.ask("cy") is None and r.places["cy"].asked is None          # it confirmed that very secret
    assert r.ask("dee", n=n + 1) is None and r.places["dee"].asked is None
    r.leave("ada")
    r.wait(4)
    assert r.ask("dee", n=n) is None and r.places["dee"].asked is None   # for the keeper before


def test_a_keeper_cannot_ask_itself_away():
    r = Room("ada", "ben", "cy")
    r.wait(10)
    assert r.ask("ada") is None and r.keeper == "ada"


def test_an_ask_about_the_keeper_before_is_not_one_of_two_about_this_one():
    r = Room("ada", "ben", "cy", "dee")
    r.call.lone_ask_at = r.now
    r.secret("ben")
    r.wait(4)
    r.ask("cy")
    r.leave("ada")
    r.secret("ben")
    r.wait(4)
    assert r.ask("dee") is None and r.keeper == "ben"
    assert r.ask("cy") is not None


def test_an_ask_that_was_answered_meanwhile_is_not_one_of_two():
    r = Room("ada", "ben", "cy", "dee")
    r.call.lone_ask_at = r.now
    r.secret("ben")
    r.wait(4)
    r.ask("cy")
    r.tag("cy")                                                          # it came after all
    assert r.ask("dee") is None


def test_no_two_keepers_within_two_seconds_for_asks():
    r = Room("ada", "ben", "cy", "dee")
    r.secret("ben")
    r.wait(4)
    r.ask("cy")
    assert r.ask("dee") is not None or r.keeper == "ben"
    n = r.call.number
    r.secret("ben")
    r.wait(1.5)
    assert r.ask("cy") is None and r.ask("dee") is None and r.call.number == n
    r.wait(1)
    assert r.ask("dee") is not None


def test_pages_that_hear_nothing_change_two_keepers_each_at_most():
    r = Room("ada", "ben", "cy", "dee", "eve", "fay", "gus")
    hear, told, changes = ("ada", "ben", "cy", "dee", "eve"), [], []
    for second in range(180):                                            # three minutes, asking every second
        r.secret(*hear)
        r.wait(0.9)
        for who in ("fay", "gus"):
            change, steps = r.asks(who)
            changes += [second] if change else []
            told += steps.items()
    assert len(changes) == 3 and changes[-1] < 40                        # one of them alone, twice; once together
    assert told == [("fay", "cause"), ("gus", "cause")]                  # each once
    r.secret()                                                           # both hear it now
    r.wait(4)
    assert r.asks("fay")[0] is None                                      # it has the secret
    r.join("hal")
    r.secret(*hear)
    r.wait(4)
    assert r.ask("fay") is not None                                      # and a later loss counts again


def test_a_page_whose_asks_are_used_up_still_changes_a_silent_keeper():
    r = Room("ada", "ben", "cy", "dee")
    r.secret("ben", "cy")
    r.places["dee"].asks_spent = cl.ASKS_EACH
    r.call.lone_ask_at = r.now
    r.wait(60)
    r.join("eve")
    r.wait(2.1)
    change, steps = r.asks("dee")
    assert change["keeper"] == name("ben") and steps == {}
    assert r.places["dee"].asks_spent == cl.ASKS_EACH and r.call.turns is None       # and it cost nothing


def test_when_most_of_the_call_has_no_secret_their_asks_count_whatever_they_used_up():
    r = Room("ada", "ben", "cy", "dee", "eve")
    for who in ("cy", "dee", "eve"):
        r.places[who].asks_spent = cl.ASKS_EACH
    r.call.lone_ask_at = r.now
    r.secret("ben")
    r.wait(4)
    assert r.asks("cy") == (None, {"cy": "cause"}) and r.asks("dee") == (None, {"dee": "cause"})    # two of four
    assert r.ask("eve")["keeper"] == name("ben")                         # three of four


def test_a_keeper_that_sends_is_changed_ever_more_slowly_until_a_minute_went_by():
    everyone = "abcdefghij"
    r = Room(*everyone)
    r.wait(100)

    def ask():
        """Two pages never get a secret, and ask; as if they had come in anew, so their asks are never used up."""
        for who in "ij":
            r.places[who].asks_spent = r.places[who].out_under = r.places[who].out_cause = None
        return any([r.ask(who) for who in "ij"])

    def change_after():
        r.secret(*[who for who in everyone[:8] if who != r.keeper])
        for tenths in range(1, 700):
            r.wait(0.1)
            if ask():
                return tenths / 10
    r.secret(*everyone[1:8])
    r.wait(4)
    assert ask()
    waits = [change_after() for _ in range(5)]
    assert waits == [pytest.approx(w - 0.1, abs=0.11) for w in (2.5, 5, 10, 20, 40)]
    r.secret(*[who for who in everyone[:8] if who != r.keeper])
    r.wait(61)
    assert ask() and r.call.turns == 1


def test_a_silent_keeper_goes_at_once_however_often_others_were_changed():
    r = Room("ada", "ben", "cy", "dee")
    r.secret()
    r.wait(20)
    r.call.turns, r.call.took_over_at = 4, r.now                         # a sending one would now stay for 20 s
    r.wait(1)
    r.join("eve")
    r.wait(2.1)
    assert r.ask("cy")["keeper"] == name("ben") and r.call.turns == 4


def test_the_keeper_after_a_silent_one_has_two_seconds():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.wait(4)
    assert r.ask("cy")["keeper"] == name("ben")
    r.secret("eve")                                                      # it sends, and these two hear nothing
    r.wait(1.8)
    assert r.ask("cy") is None and r.ask("dee") is None
    r.wait(0.2)
    assert r.ask("dee")["keeper"] == name("cy")


def test_a_page_out_of_step_is_braked_as_an_ask_is():
    r = Room("ada", "ben", "cy", "dee")
    r.secret()
    r.wait(100)
    r.join("eve")
    r.call.turns, r.call.took_over_at = 3, r.now                         # the third change was just now: 10 s
    r.wait(9)
    r.tag("ada")
    assert r.tag("dee", OTHER)[0] is None
    r.wait(1.1)
    assert r.tag("eve", OTHER)[0] is not None


# --------------------------------------------------------------------------- not heard from, and stopped

def test_phones_that_fell_asleep_with_the_secret_make_none_for_the_others():
    r = Room("ada", "ben", "cy", "dee", "eve", "fay")
    r.secret()                                                           # all six confirmed it
    r.mute = {"ada", "ben", "cy", "dee"}
    r.wait(34.9)
    assert r.settle() is None                                            # it may only be a late word, or one lost
    r.wait(0.2)
    change = r.settle()                                                  # the next stands by again, the keeper owes
    assert (change["keeper"], change["next"]) == (name("ada"), name("eve"))      # nothing and stays
    assert r.settle() is None
    r.wait(3)
    assert r.leave("dee")["keeper"] == name("eve") and r.next == "fay"   # now a secret is owed
    r.mute = set()
    r.wait(1)
    assert r.settle() is None and r.keeper == "eve"                      # back, and nothing changes for it


def test_a_silent_keeper_goes_also_when_somebody_only_comes():
    r = Room("ada", "ben", "cy")
    r.secret()
    r.mute = {"ada"}
    r.wait(40)
    assert r.settle() is None and r.keeper == "ada"
    assert r.join("dee")["keeper"] == name("ben")


def test_the_order_ends_with_the_silent_and_after_them_the_stopped():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.places["ada"].stopped = True
    r.places["cy"].passed_at = r.now
    r.mute = {"ben"}
    r.wait(35)
    assert [p.shown for p in cl.order(r.call, r.places.values(), r.now)] == ["dee", "eve", "cy", "ben", "ada"]


def test_when_nobody_is_heard_from_nobody_is_replaced():
    r = Room("ada", "ben", "cy")
    r.secret()
    r.mute = {"ada", "ben", "cy"}
    r.wait(40)
    assert r.settle() is None
    change = r.leave("cy")
    assert (change["keeper"], change["next"]) == (name("ada"), name("ben"))


def test_the_time_the_server_could_not_hear_is_nobodys_silence():
    r = Room("ada", "ben", "cy")
    r.secret()
    r.mute = {"ada", "ben"}
    r.wait(50)
    assert r.settle(since=r.now - timedelta(seconds=34)) is None
    assert r.settle(since=r.now - timedelta(seconds=35))["next"] == name("cy")


def test_a_page_that_has_stopped_makes_no_secret_and_keeps_its_place():
    r = Room("ada", "ben", "cy", "dee")
    r.secret()
    r.wait(100)
    change = r.stop("ben")
    assert (change["next"], change["left"]) == (name("cy"), []) and r.keeper == "ada"
    change = r.stop("ada")
    assert (change["keeper"], change["next"], change["left"]) == (name("cy"), name("dee"), [])
    assert r.stop("cy")["keeper"] == name("dee")
    r.wait(5)
    n = r.call.number
    assert r.asks("ben") == (None, {}) and r.places["ben"].asked is None and r.call.number == n


def test_after_all_have_stopped_the_first_who_joins_again_makes_the_secret_at_once():
    r = Room("ada", "ben", "cy")
    r.secret()
    r.wait(100)
    for who in ("ada", "ben", "cy"):
        r.stop(who)
    n = r.call.number
    r.wait(5)
    assert r.settle() is None and r.stop("ada") is None and r.call.number == n   # nobody can: no number for nothing
    change = r.join("ben", key="ben2")
    assert change["n"] == n + 1 and change["keeper"] == name("ben2")
    assert r.places["ben"].stopped is None
    r.wait(1)
    assert r.join("dee")["next"] == name("dee")                          # and not ada or cy


def test_those_who_stopped_are_not_among_the_others_that_most_is_counted_of():
    r = Room("ada", "ben", "cy", "dee", "eve", "fay")
    for who in ("dee", "eve", "fay"):
        r.places[who].stopped = True
    r.call.lone_ask_at = r.now
    r.wait(100)
    r.call.lone_ask_at = r.now
    r.tag("ada")
    r.tag("ben", OTHER)
    assert r.tag("cy", OTHER)[0] is not None                             # two of the two others


def test_alone_nothing_is_changed():
    r = Room("ada", "ben")
    r.leave("ben")
    r.wait(10)
    assert r.ask("ada") is None and r.tag("ada") == (None, {})


def test_two_people_whose_keeper_is_silent_swap_places():
    r = Room("ada", "ben")
    r.wait(4)
    r.ask("ben")
    assert (r.keeper, r.next) == ("ben", "ada")
    r.wait(4)
    r.ask("ada")
    assert (r.keeper, r.next) == ("ada", "ben")


# --------------------------------------------------------------------------- while people keep joining

def test_a_keeper_that_answers_a_list_a_moment_old_is_not_silent():
    r = Room("ada", "ben", "cy")
    r.secret()
    for i in range(50):                                                  # five join a second, for ten seconds
        r.join(f"j{i}")
        r.wait(0.2)
        if i % 5 == 4:
            assert cl.current(r.call, r.call.number - 1)
            cl.sent(r.call, r.call.number - 1, r.now)
        if i == 40:
            assert cl.silent(r.call, r.now) is not True
    assert r.keeper == "ada"


def test_a_silent_keeper_is_found_while_people_keep_joining():
    r = Room("ada", "ben", "cy")
    r.secret()
    for i in range(10):
        r.join(f"j{i}")
        r.wait(0.2)
    r.wait(0.1)
    assert r.ask("j0", n=r.call.number - 3)["keeper"] == name("ben")


# --------------------------------------------------------------------------- tags

@pytest.mark.parametrize("keeper_first", [True, False])
def test_a_page_with_another_mark_is_out_of_step_and_gets_a_new_number(keeper_first):
    r = Room("ada", "ben", "cy", "dee", "eve")
    n = r.call.number
    if keeper_first:
        assert r.tag("ada") == (None, {})
        change, steps = r.tag("dee", OTHER)
    else:
        assert r.tag("dee", OTHER) == (None, {})                         # nothing to compare with yet
        change, steps = r.tag("ada")
    assert steps == {"dee": "out"}
    assert change["n"] == n + 1 and (r.keeper, r.next) == ("ben", "cy")
    r.secret("ada", "ben", "cy", "eve")
    assert [x.rstrip("_") for x in cl.listed(r.call, r.places.values())["out"]] == ["dee"]
    assert r.tag("dee") == (None, {"dee": "in"})
    assert cl.listed(r.call, r.places.values())["out"] == []


def test_a_mark_that_agrees_with_the_keepers_is_noted_the_same_without_looking_at_the_others():
    """``agrees`` is the short way for what ``tag`` does then, in calls gone through at random; where it is not that,
    it writes nothing."""
    import copy
    import random
    seen = {True: 0, False: 0}
    for seed in range(60):
        rnd = random.Random(seed)
        r = Room("ada", "ben", "cy", "dee", "eve")
        for _ in range(40):
            who, n = rnd.choice(list(r.places)), max(1, r.call.number - rnd.choice((0, 0, 0, 1, 3)))
            keeper = next(w for w, p in r.places.items() if p.key_name == r.call.keeper)
            what = rnd.random()
            if what < 0.5:
                value = RIGHT if rnd.random() < 0.85 else OTHER
                before, by_tag = copy.deepcopy((vars(r.call), r.places)), copy.deepcopy(r)
                short = cl.agrees(r.call, r.places[keeper], r.places[who], n, value)
                seen[short] += 1
                if short:
                    told = by_tag.tag(who, value, n)
                    if told[0] is None:                      # else another page's mark, there before, was due by now
                        assert told == (None, {}) and vars(by_tag.call) == vars(r.call)
                        assert by_tag.places == r.places
                else:
                    assert (vars(r.call), r.places) == before
                    r.tag(who, value, n)
            elif what < 0.7:
                r.tag(keeper, n=n)
            elif what < 0.8:
                r.ask(who, n)
            elif what < 0.85:
                r.stop(who)
            elif what < 0.95:
                r.join(who, key=who + str(rnd.random())[2:8])
            r.wait(rnd.choice((0.1, 1, 3)))
    assert min(seen.values()) > 100


def test_out_of_step_under_two_keepers_the_page_is_the_cause_and_no_keeper_goes_for_it_again():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.secret("ada", "ben", "cy", "eve")
    r.tag("dee", OTHER)
    assert r.keeper == "ben"
    r.wait(40)
    r.secret("ada", "ben", "cy", "eve")
    assert r.tag("dee", OTHER) == (None, {"dee": "cause"}) and r.keeper == "ben"
    for _ in range(3):
        r.wait(40)
        r.join("x")
        r.secret("ada", "ben", "cy", "eve")
        assert r.tag("dee", OTHER) == (None, {}) and r.keeper == "ben"


def test_a_page_out_of_step_uses_up_the_one_lone_change():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.secret("ada", "ben", "cy", "dee")
    r.tag("eve", OTHER)
    assert r.keeper == "ben"
    r.wait(5)
    r.secret("ada", "ben", "cy", "eve")
    assert r.tag("dee", OTHER) == (None, {"dee": "out"}) and r.keeper == "ben"      # shown, but no third keeper
    r.wait(4)
    assert r.ask("dee") is None                                          # nor for its ask, until the 30 seconds end
    r.wait(21.5)
    assert r.ask("dee") is not None


def test_marks_that_came_too_soon_for_another_keeper_count_when_they_are_said_again():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.wait(4)
    r.ask("cy")
    r.ask("dee")                                                         # ben is the keeper now, and it is the first
    assert r.keeper == "ben"
    r.wait(0.3)                                                          # whose secret is another one for everybody
    r.tag("ben")
    marks = {who: letter * 21 + "A" for who, letter in (("ada", "a"), ("cy", "c"), ("dee", "d"), ("eve", "e"))}
    for who, mark in marks.items():
        assert r.tag(who, mark) == (None, {who: "out"})
    r.wait(2)
    assert r.settle() is None and r.keeper == "ben"
    assert r.tag("ada", "x" * 21 + "A") == (None, {}) and r.places["ada"].tag == marks["ada"]    # only the same mark
    change, steps = r.tag("ada", marks["ada"])
    assert change["keeper"] == name("cy") and set(steps.values()) == {"in"}


def test_one_page_out_of_step_is_mended_when_the_lone_change_is_there_again():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.wait(100)
    r.call.lone_ask_at = r.now
    r.join("fay")
    r.secret("ben", "cy", "dee", "eve")
    assert r.tag("fay", OTHER) == (None, {"fay": "out"})
    r.wait(29)
    assert r.tag("fay", OTHER) == (None, {}) and r.keeper == "ada"
    r.wait(1)
    assert r.tag("fay", OTHER)[0]["keeper"] == name("ben")
    assert r.tag("ben") == (None, {})


def test_nobody_becomes_keeper_on_their_own_word_alone():
    for people in (("ada", "ben", "cy"), ("ada", "ben", "cy", "dee", "eve", "fay")):
        r = Room(*people)
        r.wait(100)
        r.join("gus")
        r.secret(*[p for p in people if p != "ben"])
        r.wait(4)
        assert r.next == "ben"
        assert r.ask("ben")["keeper"] == name("cy") and r.next != "ben"
    r = Room("ada", "ben")                                               # with nobody else to do it, they do
    r.secret("ada")
    r.wait(4)
    assert r.ask("ben")["keeper"] == name("ben")


def test_the_brake_does_not_hold_when_most_of_the_call_has_no_secret():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.call.turns, r.call.took_over_at = 5, r.now                         # one page alone would wait 40 s
    r.secret("ada")
    r.wait(1.8)
    assert not any([r.ask(who) for who in ("ben", "cy", "dee", "eve")])
    r.wait(0.2)
    assert r.ask("ben") is not None


def test_nor_when_most_of_the_call_holds_another_secret_than_the_keeper():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.call.turns, r.call.took_over_at = 5, r.now
    r.tag("ada", OTHER), r.tag("ben"), r.tag("cy")
    r.wait(1.9)
    assert r.tag("dee")[0] is None and r.keeper == "ada"
    r.wait(0.1)
    assert r.tag("dee")[0] is not None and r.keeper == "ben"


def test_pages_that_stopped_outvote_nobody():
    r = Room("ada", "ben", "cy", "dee", "eve", "fay", "hal")
    r.secret()
    r.wait(100)
    r.join("gus")
    r.call.lone_ask_at = r.now
    r.tag("eve", OTHER), r.tag("fay", OTHER)
    r.stop("eve"), r.stop("fay"), r.stop("hal")
    r.tag("ada")
    assert r.tag("hal", OTHER) == (None, {}) and r.places["hal"].tag_n != r.call.number
    assert r.tag("dee", OTHER)[0] is None and r.keeper == "ada"          # one of four, not three with the stopped


def test_stopping_takes_back_what_the_page_said_before():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.secret("ada", "ben", "cy")
    r.places["dee"].asked = r.call.number
    r.stop("dee"), r.stop("cy")
    assert (r.places["dee"].asked, r.places["cy"].confirmed) == (None, None)


def test_a_right_mark_ends_being_the_cause():
    r = Room("ada", "ben", "cy", "dee")
    r.places["dee"].out_under, r.places["dee"].out_cause = "somebody", True
    r.tag("ada")
    assert r.tag("dee") == (None, {"dee": "in"})
    assert r.places["dee"].out_cause is None and r.places["dee"].out_under is None


def test_the_way_back_to_the_browsers_clears_what_no_one_there_could():
    r = Room("ada", "ben", "cy", "dee")
    r.secret()
    r.wait(100)
    r.join("eve")
    r.tag("ada")
    r.tag("dee", OTHER)
    r.ask("cy")
    r.settle(path=cl.MESH)
    assert cl.listed(r.call, r.places.values())["out"] == []
    for place in r.places.values():
        kept = {k for k, v in vars(place).items() if v is not None}
        assert kept == {"user_id", "seen_at", "shown", "key", "key_name", "key_at"}
    assert {f for f in cl._CALL if getattr(r.call, f) is not None} <= {"told_names", "path", "number"}


def test_a_keeper_that_owed_a_secret_while_the_server_was_away_gets_its_two_seconds():
    r = Room("ada", "ben", "cy")
    r.wait(60)
    back = r.now
    r.wait(1.9)
    places = list(r.places.values())
    assert cl.ask(r.call, places, r.places["cy"], r.call.number, r.now, back).change is None
    r.wait(0.1)
    assert cl.ask(r.call, places, r.places["cy"], r.call.number, r.now, back).change["keeper"] == name("ben")


def test_out_of_step_is_told_once_while_it_lasts():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.call.lone_ask_at = r.now
    r.tag("ada")
    assert r.tag("dee", OTHER) == (None, {"dee": "out"})
    r.join("x")
    r.tag("ada")
    assert r.tag("dee", OTHER) == (None, {}) and r.keeper == "ada"


def test_a_keeper_most_others_differ_from_goes_whatever_was_used_up():
    r = Room("ada", "ben", "cy", "dee", "eve")
    r.call.lone_ask_at = r.now
    r.tag("ada", OTHER)
    assert r.tag("ben")[0] is None and r.tag("cy")[0] is None            # two of four: not more than half
    change, steps = r.tag("dee")
    assert change is not None and r.keeper == "ben"
    assert steps == {"ben": "in", "cy": "in", "dee": "in"}               # it was not they who were wrong
    assert cl.listed(r.call, r.places.values())["out"] == [] and r.places["ada"].passed_at == r.now


def test_one_other_person_alone_is_not_most():
    r = Room("ada", "ben")
    r.call.lone_ask_at = r.now
    r.tag("ada")
    assert r.tag("ben", OTHER) == (None, {"ben": "out"}) and r.keeper == "ada"


def test_a_next_that_is_out_of_step_does_not_take_over_while_somebody_is_right():
    r = Room("ada", "ben", "cy", "dee")
    r.secret("ada", "cy", "dee")
    change, steps = r.tag("ben", OTHER)
    assert steps == {"ben": "out"} and (r.keeper, r.next) == ("cy", "dee")
    assert change["keys"] == {name("cy"): "full key of cy", name("dee"): "full key of dee"}


def test_a_next_that_is_out_of_step_takes_over_when_nobody_is_right():
    r = Room("ada", "ben", "cy")
    r.tag("ada")
    assert r.tag("ben", OTHER)[0] is not None and r.keeper == "ben"      # nobody else can be said to be better


def test_marks_that_count_for_nothing():
    r = Room("ada", "ben", "cy")
    n = r.call.number
    r.tag("ada")
    r.tag("cy")
    assert r.tag("cy", OTHER) == (None, {})                              # a second one for the same number
    assert r.places["cy"].tag == RIGHT
    assert r.tag("ben", OTHER, n=n + 1) == (None, {}) and r.places["ben"].tag is None
    r.leave("ada")
    assert r.tag("ben", OTHER, n=n) == (None, {}) and r.places["ben"].tag is None       # of the keeper before


def test_a_mark_is_compared_with_the_keepers_for_the_same_number():
    r = Room("ada", "ben", "cy")
    r.tag("ada")
    r.join("dee")
    assert r.tag("ben", OTHER) == (None, {})                             # the keeper has not sent for this one
    assert r.tag("ada", OTHER) == (None, {}) and r.places["ben"].confirmed == r.call.number


# --------------------------------------------------------------------------- the mesh

def test_a_mesh_is_numbered_without_a_keeper_and_every_newcomers_key_goes_round():
    r = Room("ada", "ben", path=cl.MESH)
    r.wait(1)
    out = r.join("cy")
    assert (out["n"], out["path"], out["keeper"], out["next"]) == (3, "mesh", None, None)
    assert out["keys"] == {name("cy"): "full key of cy"}
    assert set(cl.listed(r.call, r.places.values())["keys"]) == {name("ada"), name("ben"), name("cy")}
    r.wait(10)
    assert r.ask("cy") is None and r.tag("cy") == (None, {}) and r.call.owed_at is None


def test_falling_back_is_one_change_and_the_keys_stay():
    r = Room("ada", "ben", "cy")
    r.secret()
    names = [p.key_name for p in r.places.values()]
    n = r.call.number
    out = r.settle(path=cl.MESH)
    assert (out["n"], out["path"], out["joined"], out["left"], out["keeper"]) == (n + 1, "mesh", [], [], None)
    assert [p[2] for p in cl.listed(r.call, r.places.values())["people"]] == names
    assert r.settle(path=cl.MESH) is None


# --------------------------------------------------------------------------- the check

def test_rounds_are_numbered_and_a_second_press_joins_the_one_that_runs():
    r = Room("ada", "ben", path=cl.MESH)
    ada, ben = r.places["ada"], r.places["ben"]
    assert cl.begin_round(r.call, ada, 0, r.now) == (1, True)
    r.wait(9.9)
    assert cl.begin_round(r.call, ben, 0, r.now) == (1, False) and ben.rounds_begun is None
    r.wait(0.2)
    assert cl.begin_round(r.call, ben, 0, r.now) == (2, True)
    r.join("cy")                                                         # the round goes with its list
    assert cl.begin_round(r.call, ada, 1, r.now) == (3, True) and ada.rounds_begun == 2


def test_a_press_after_a_round_is_over_there_begins_the_next():
    r = Room("ada", "ben", path=cl.MESH)
    ada, ben = r.places["ada"], r.places["ben"]
    assert cl.begin_round(r.call, ada, 0, r.now) == (1, True)
    r.wait(1)
    assert cl.begin_round(r.call, ada, 1, r.now, 1) == (2, True)
    assert cl.begin_round(r.call, ben, 0, r.now, 1) == (2, False)        # who presses a moment later joins it


def test_another_keeper_does_not_end_a_check():
    """The people and their keys are what is checked: another keeper changes neither."""
    r = Room("ada", "ben", "cy")
    r.wait(4)
    cl.begin_round(r.call, r.places["cy"], 0, r.now)
    assert r.ask("cy") is not None and r.call.round_at == r.now


def test_one_person_begins_five_rounds_and_leaves_the_others_theirs():
    r = Room("ada", "ben", path=cl.MESH)
    ada, ben = r.places["ada"], r.places["ben"]
    for i in range(cl.ROUNDS_EACH):
        assert cl.begin_round(r.call, ada, ada.rounds_begun or 0, r.now)[1]
        r.wait(11)
    assert cl.begin_round(r.call, ada, ada.rounds_begun, r.now) == (None, False)
    assert cl.begin_round(r.call, ben, 0, r.now) == (6, True)
    assert cl.begin_round(r.call, ada, ada.rounds_begun, r.now) == (6, False)      # joining is not beginning
    assert cl.ROUNDS_EACH * cl.CHECK_PEOPLE == 30                        # what one page takes part in


# --------------------------------------------------------------------------- nothing stays, and nothing is too long

def test_nothing_of_the_keys_stays_with_a_place_left_or_a_call_ended():
    r = Room("ada", "ben", "cy")
    r.secret("ben")
    r.tag("cy", OTHER)
    r.wait(4)
    r.places["cy"].rounds_begun = 2
    place, call = r.places["cy"], r.call
    place.out_cause = True
    cl.forget_place(place)
    assert {k: v for k, v in vars(place).items() if v is not None and k != "seen_at"} == {
        "user_id": "id-cy", "rounds_begun": 2}
    call.round, call.round_at = 1, r.now
    cl.forget_call(call)
    assert {k for k, v in vars(call).items() if v is not None} == {"number", "path", "round"}


def _size(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def test_the_largest_list_and_change_have_the_size_the_design_gives_them():
    r = Room(*[f"p{i}" for i in range(50)])
    for i, p in enumerate(r.places.values()):
        p.user_id, p.shown, p.key = "0" * 36, "\U0001F600" * cl.SHOWN, "K" * 2220
    assert _size(cl.listed(r.call, r.places.values())) <= 32 * 1024
    for i in range(48):
        del r.places[f"p{i}"]
    r.places["p48"].shown = r.places["p49"].shown = "x"
    out = r.settle()                                                     # 48 gone at once, both keepers among them
    assert len(out["left"]) == 48 and len(out["keys"]) == 2
    assert _size(out) <= 10 * 1024
