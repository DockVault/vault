"""UI: what the calendar's page does with events (static/js/calendar_desk.js), for several people at once against the
calendar's real routes: what it opens, what it says does not agree, what it asks before it saves, and what it does when
an answer never comes. tests/_calendar_people.py makes the pages."""
import base64
import hashlib
import json
import uuid

import pytest

from _calendar_page import ROOT
from _calendar_people import Failed, at, pair, people, plain, r, w, world  # noqa: F401
from fastapi import HTTPException
from test_host_accounts import _insert

from app.api import calendar_router
from app.core import calendar as cal
from app.core import calendar_read
from app.core import models as m

pytestmark = pytest.mark.ui

NINE = at("2027-03-01", "09:00") // 1000
WEEK = 7 * 86400
WEEKLY = {"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens",
          "rule": {"every": "week", "step": 1, "days": [1], "weekStart": 1, "count": 3}}


def _whats(asks):
    return [ask["what"] for ask in asks]


def _doubts(sheet):
    return [one["what"] for one in sheet["doubts"]]


def _failed(call, *args, **more):
    with pytest.raises(Failed) as failed:
        call(*args, **more)
    return failed.value


def _requests(people, name=None):  # noqa: F811
    asked = people.page.evaluate("() => window.asked.splice(0)")
    return [(method, path) for who, method, path, _body in asked if name in (None, who)]


# ---- opening ----

def test_an_event_is_opened_by_everybody_it_was_wrapped_for_and_by_nobody_else(people):  # noqa: F811
    asked = []
    id_ = people.save("ada", people.new("ada", "bob", "eve", text="Bring the plan"), asked)
    assert _whats(asked) == ["keys"]
    said = {one["id"]: (one["is"], bool(one.get("fingerprint"))) for one in asked[0]["people"]}
    assert said == {people.id["bob"]: ("new", True), people.id["eve"]: ("none", False)}

    sheet = people.read("bob", id_)
    assert (sheet["by"], sheet["why"], sheet["doubts"], sheet["list"]) == ("key", None, [], None)
    assert (sheet["words"]["title"], sheet["words"]["text"]) == ("Lunch", "Bring the plan")
    assert sheet["words"]["times"] == [[NINE, NINE + 3600, 0]]
    ours = people.read("ada", id_)
    assert ours["doubts"] == [] and set(ours["list"]) == {people.id[one] for one in ("ada", "bob", "eve")}
    assert ours["list"][people.id["eve"]] is None
    assert (people.read("eve", id_)["words"], people.read("eve", id_)["why"]) == (None, "no_key")
    assert _failed(people.read, "cyd", id_).why == "gone"


def test_somebody_without_a_key_reads_through_the_vault_where_the_vault_can_open_it(people):  # noqa: F811
    people.w.rule("server")
    asked = []
    id_ = people.save("ada", people.new("ada", "bob", "eve", readers="server"), asked)
    assert asked == [], "a false key opens nothing that the vault cannot open anyway"
    _requests(people)
    sheet = people.read("eve", id_)
    assert (sheet["by"], sheet["words"]["title"]) == ("vault", "Lunch")
    assert people.read("bob", id_)["by"] == "key"
    paths = [path for _method, path in _requests(people, "bob")]
    assert "/calendar/keys" not in paths, "the vault is not asked for what one's own key opens"


def test_the_vault_opens_the_same_text_once_for_a_page(people):  # noqa: F811
    """It writes down each time that somebody asked. Mutations: nothing is kept, and a copy is
    taken for whatever text the event has: each caught."""
    people.w.rule("server")
    one, two = (people.save("ada", people.new("ada", "eve", title=title, readers="server")) for title in ("One", "Two"))
    _requests(people)

    def asks():
        return [path for _m, path in _requests(people, "eve")].count("/calendar/keys")
    for _ in range(2):
        assert people.read("eve", one)["words"]["title"] == "One"
    assert asks() == 1
    assert [sheet["words"]["title"] for sheet in people.run("eve", "desk.read([a, b])", one, two)] == ["One", "Two"]
    assert asks() == 1, "for the second alone"
    people.save("ada", people.draft("ada", one, title="Three"))
    assert (people.read("eve", one)["words"]["title"], asks()) == ("Three", 1)
    people.save("ada", people.draft("ada", one, people=[people.id["ada"], people.id["bob"]]))
    assert _failed(people.read, "eve", one).why == "gone"


def test_a_locked_key_says_so_and_does_not_ask_the_vault_for_its_copy(people):  # noqa: F811
    people.w.rule("server")
    id_ = people.save("ada", people.new("ada", "bob", readers="server"))
    people.page.evaluate("() => { delete window.has.bob; }")
    _requests(people)
    sheet = people.read("bob", id_)
    assert (sheet["words"], sheet["why"]) == (None, "locked")
    assert "/calendar/keys" not in [path for _m, path in _requests(people)]
    assert _failed(people.do, "bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))",
                   id_).why == "locked"


# ---- what does not agree ----

LIES = {
    "readers": lambda e: e.update(readers="server"),
    "cancelled": lambda e: e.update(state="cancelled"),
    "state": lambda e: e.update(state="vote"),
    "times": lambda e: e["times"][0].__setitem__(1, e["times"][0][1] + 60),
    "seen": lambda e: e.update(people_visible=False),
    "series": lambda e: e.update(replaces=NINE),
    "series, another": lambda e: e.update(series="11111111-1111-4111-8111-111111111111"),
    "times, whole days": lambda e: e.update(all_day=True),
    "times, an end of the vote": lambda e: e.update(vote_ends=NINE),
    "later": lambda e: e["people"].append({"id": "11111111-1111-4111-8111-111111111111", "name": "x", "answers": []}),
    "gone": lambda e: e["people"].pop(next(i for i, one in enumerate(e["people"]) if one["name"] == "cyd")),
}


@pytest.mark.parametrize("what", LIES)
def test_what_the_vault_says_otherwise_than_the_event_is_said(people, what):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))

    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            LIES[what](event)
        return answer
    people.change = lie
    assert _doubts(people.read("bob", id_)) == [what.partition(",")[0]]
    if what == "readers":
        assert _failed(people.do, "bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))",
                       id_).why == "readers", "no note is written where the two do not agree on who can open it"
        assert _failed(people.save, "ada", people.draft("ada", id_)).why == "readers"
        assert _failed(people.do, "ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], c))", id_,
                       people.id["bob"]).why == "readers"


def test_an_event_that_tells_the_server_only_its_months_has_no_times_there(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", months=[202703, 202703]))
    assert _doubts(people.read("bob", id_)) == []

    def lie(change):
        def told(answer):
            for event in answer.get("events", []) if isinstance(answer, dict) else []:
                event.update(change)
            return answer
        return told
    for change in ({"months": [202703, 202704]}, {"times": [[NINE, NINE + 3600, 0]]}):
        people.change = lie(change)
        assert _doubts(people.read("bob", id_)) == ["times"], change


MONDAY = {"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}
TUESDAY = {**MONDAY, "day": "2027-03-02"}
NOTES = "desk.readOne(a).then((s) => desk.notes(s))"


def _says(people, id_, **answer):  # noqa: F811
    """Bob's answer."""
    return people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, b, c))", id_, {"answer": "yes", **answer})


def _counting(people, name, id_):  # noqa: F811
    """Bob's answers that count, as the page of ``name`` has them, and what does not agree there."""
    sheet = people.read(name, id_)
    [bob] = [one for one in sheet["event"]["people"] if one["id"] == people.id["bob"]]
    return [one["answer"] for one in bob["answers"] if one["revision"] >= sheet["event"]["asked_revision"]], \
        _doubts(sheet)


def _lies(**change):
    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            event.update(change)
        return answer
    return lie


def test_an_answer_to_an_earlier_time_does_not_count_whatever_the_vault_says(people):  # noqa: F811
    """Mutations: the page counts from the vault's number; it says nothing: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY]))
    _says(people, id_, text="Monday is fine")
    assert _counting(people, "ada", id_) == (["yes"], [])
    people.save("ada", people.draft("ada", id_, title="Another title"))
    assert _counting(people, "ada", id_) == (["yes"], []), "nobody was asked again"
    people.save("ada", people.draft("ada", id_, when=[TUESDAY]))
    assert _counting(people, "ada", id_) == _counting(people, "bob", id_) == ([], [])
    people.change = _lies(asked_revision=1)
    assert _counting(people, "ada", id_) == _counting(people, "bob", id_) == ([], ["asked"])


def test_a_move_within_a_month_the_vault_alone_is_told_asks_everybody_again(people):  # noqa: F811
    """The vault cannot see that the day is another one: the page says so. Mutations: the page keeps ``asked``; it says
    beforehand that nobody is told: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY], months=[202703, 202703]))
    _says(people, id_, text="Monday is fine")
    people.save("ada", people.draft("ada", id_, title="Another title"))
    assert _counting(people, "ada", id_) == (["yes"], [])
    draft = people.draft("ada", id_, when=[TUESDAY])
    assert people.run("ada", "desk.readOne(a).then((s) => [desk.askedAgain(s, b), desk.toldOf(s, b)])", id_,
                      draft) == [[people.id["bob"]], 1]
    people.save("ada", draft)
    assert _counting(people, "ada", id_) == _counting(people, "bob", id_) == ([], [])


def test_an_answer_to_another_text_of_the_same_number_is_said(people):  # noqa: F811
    """The vault says that a save failed and keeps it, the organiser saves again, and somebody invited is shown the
    first. Mutations: the note's times are not compared; only while the number is the same: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY]))
    ask, kept = people.w.ask, []

    def refuses(who, method, path, body=None):
        if method == "PUT" and path.endswith(id_) and not kept:
            kept.append(body)
            return 500, {"detail": "Something went wrong."}
        return ask(who, method, path, body)
    people.w.ask = refuses
    assert _failed(people.save, "ada", people.draft("ada", id_, when=[{**MONDAY, "day": "2027-03-08"}])).status == 500
    people.w.ask = ask
    people.save("ada", people.draft("ada", id_, when=[{**MONDAY, "day": "2027-03-09"}]))
    now, [first] = people.read("ada", id_), kept
    [wrap] = [one for one in first["people"] if one["id"] == people.id["bob"]]
    people.change = _lies(text=first["text"], times=first["times"], key=wrap["key"], tag="x", text_sha384=hashlib.sha384(
        base64.b64decode(first["text"])).hexdigest())
    assert people.read("bob", id_)["words"]["when"][0]["day"] == "2027-03-08"
    people.w.ask = lambda who, method, path, body=None: ask(who, method, path, {
        **body, "text_sha384": now["event"]["text_sha384"]} if path.endswith("/answer") else body)
    _says(people, id_, text="The 8th is fine")
    people.w.ask, people.change = ask, None
    [note] = people.run("ada", NOTES, id_)
    assert (note["text"], note["differs"]) == ("The 8th is fine", True)
    people.save("ada", people.draft("ada", id_, text="Bring the contract"))
    [note] = people.run("ada", NOTES, id_)
    assert (note["text"], note["differs"]) == ("The 8th is fine", True), "also after the next save"


def test_an_answer_stands_while_times_of_its_series_go(people):  # noqa: F811
    """Mutation: the times are compared exactly in later states too: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    _says(people, id_, text="All three")
    for change in ({"when": [{**WEEKLY, "rule": {**WEEKLY["rule"], "count": 2}}]}, {"when": [MONDAY]},
                   {"title": "Another title"}):
        people.save("ada", people.draft("ada", id_, **change))
        [note] = people.run("ada", NOTES, id_)
        assert _counting(people, "ada", id_) == (["yes"], []) and note["differs"] is False, change


def _shown(people, **change):  # noqa: F811
    """Bob's answers in the event, and not his notes, with ``change``."""
    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            for person in event["people"]:
                for one in person["answers"] if person["id"] == people.id["bob"] else []:
                    one.update(change)
        return answer
    return lie


@pytest.mark.parametrize("change, note", [
    ({"answer": "no"}, (None, True)), ({"revision": 7}, (None, True)), ({"suggestion": "made"}, (None, True)),
    ({"suggestion": "kept"}, (None, True)), ({"number": 2}, ("other", False)), ({"time": NINE}, ("other", False))])
def test_a_note_is_held_against_the_answer_that_is_shown(people, change, note):  # noqa: F811
    """In the event, which is what is shown, the vault says another thing than beside the note. Mutations: the note
    is held against what stands beside it alone; of an answer with another number too: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    _says(people, id_, text="Gladly")
    people.change = _shown(people, **change)
    [got] = people.run("ada", NOTES, id_)
    assert (got["why"], got["differs"]) == note
    people.change = None
    [got] = people.run("ada", NOTES, id_)
    assert (got["why"], got["differs"], got["text"]) == (None, False, "Gladly")


def _writes(people, **fields):  # noqa: F811
    """Whoever writes a note now writes ``fields`` into it, whatever they were shown."""
    people.page.evaluate("""(fields) => {
        const its = window.wasText = window.wasText || window.CalendarText;
        window.CalendarText = { ...its, block: (kind, words, how) =>
            its.block(kind, kind === 'note' ? { ...words, ...fields } : words, how) }; }""", fields)


END = NINE + 3600
LAST = END + 2 * WEEK
GOES_ON = {**WEEKLY, "rule": {"every": "week", "step": 1, "days": [1], "weekStart": 1, "until": "2027-03-15",
                              "goesOn": True}}


@pytest.mark.parametrize("when, time, to, now, later", [
    (WEEKLY, NINE + WEEK, None, False, False),
    (WEEKLY, NINE + WEEK, [NINE + WEEK, END + WEEK], False, False),
    (WEEKLY, NINE + WEEK, [NINE, LAST], True, True),
    (WEEKLY, NINE + WEEK, [NINE + WEEK, END + WEEK + 3600], True, True),
    (WEEKLY, -1, None, False, False),
    (WEEKLY, -1, [NINE, LAST], False, False),
    (WEEKLY, -1, [NINE, END + WEEK], True, True),
    (WEEKLY, -1, [NINE + WEEK, LAST], True, True),
    # Two moments are all there is to compare: what lies within them cannot be told apart later.
    (WEEKLY, -1, [NINE - WEEK, LAST], True, False),
    (GOES_ON, -1, None, False, False),
    (GOES_ON, -1, [NINE, END + WEEK], True, True),
    (GOES_ON, -1, [NINE + WEEK, LAST], True, True)])
def test_what_an_answer_was_to_is_compared_now_and_after_a_later_save(  # noqa: F811
        people, when, time, to, now, later):
    """Mutations: an answer to one time says the whole span; of a series nothing is compared in later states; the end of
    one that goes on is not looked at; only the starts are compared: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[when]))
    if to:
        _writes(people, to=to)
    _says(people, id_, time=time, text="Gladly")
    [note] = people.run("ada", NOTES, id_)
    assert (note["text"], note["differs"]) == ("Gladly", now)
    people.save("ada", people.draft("ada", id_, title="Another title"))
    [note] = people.run("ada", NOTES, id_)
    assert _counting(people, "ada", id_)[0] == ["yes"] and note["differs"] is later


def test_an_answer_to_a_time_that_was_cut_off_is_no_contradiction(people):  # noqa: F811
    """Mutation: a time that is not there any more is one: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    _says(people, id_, time=NINE + 2 * WEEK, text="The last one")
    people.save("ada", people.draft("ada", id_, when=[{**WEEKLY, "rule": {**WEEKLY["rule"], "count": 2}}]))
    assert not any(note["differs"] for note in people.run("ada", NOTES, id_))


def _one_time(people, id_, start, clock="09:00", **more):  # noqa: F811
    """The second time of ada's series, which begins at ``start``, gets an event of its own, at that very time."""
    draft = people.new("ada", "bob", **{"when": [{**MONDAY, "day": "2027-03-08", "clock": clock}], **more})
    people.do("ada", "desk.readOne(a).then((s) => desk.save({ ...b, series: { sheet: s, start: c } }, d))",
              id_, draft, start)
    return draft["id"]


def _plants(people, id_, source, **says):  # noqa: F811
    """Bob's answer to the event ``source`` stands in ``id_`` with its note, whatever the vault would answer."""
    ask = people.w.ask
    [note] = ask(people.w.ada, "GET", f"/calendar/events/{source}/notes")[1]["notes"]
    its = {"time": -1, "revision": 1, "suggestion": None, **says}

    def lies(who, method, path, body=None):
        status, answer = ask(who, method, path, body)
        if method == "GET" and path.startswith(f"/calendar/events/{id_}/notes"):
            return 200, {**(answer if status == 200 else {}), "notes": [{**note, **its}], "more": None}
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            for person in event["people"] if event["id"] == id_ else []:
                if person["id"] == people.id["bob"]:
                    person["answers"] = [{"answer": note["answer"], "number": note["number"], "note": True, **its}]
        return status, answer
    people.w.ask = lies


def test_an_event_of_a_series_says_which_answers_to_the_series_went_along(people):  # noqa: F811
    """Mutations: the first is 1, or the event's own; the second is the first, or the next one's; a later save works
    them out anew: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    assert people.read("ada", id_)["words"]["along"] is None
    people.save("ada", people.draft("ada", id_, title="Another title"))
    people.save("ada", people.draft("ada", id_, when=[{**WEEKLY, "clock": "10:00"}]))
    people.save("ada", people.draft("ada", id_, title="The title before"))
    _says(people, id_, text="All of them")
    own = _one_time(people, id_, NINE + WEEK + 3600, "10:00")
    words = people.read("ada", own)["words"]
    assert (words["asked"], words["along"]) == (1, [3, 4])
    people.save("ada", people.draft("ada", id_, when=[{**WEEKLY, "clock": "10:00", "rule": {
        **WEEKLY["rule"], "count": 4}}]))
    assert people.read("ada", id_)["words"]["asked"] == 6, "a time that was not there"
    people.save("ada", people.draft("ada", own, title="With a guest"))
    words = people.read("bob", own)["words"]
    assert (words["title"], words["asked"], words["along"]) == ("With a guest", 1, [3, 4])
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["differs"]) == ("All of them", False)


SECOND = {**MONDAY, "day": "2027-03-08"}


@pytest.mark.parametrize("what, more", [
    ("longer", {"when": [{**SECOND, "minutes": 480}]}), ("shorter", {"when": [{**SECOND, "minutes": 15}]}),
    ("later", {"when": [{**SECOND, "clock": "10:00"}]}),
    ("a vote", {"when": [SECOND], "state": "vote"}),
    ("the months alone", {"when": [SECOND], "months": [202703, 202703]}),
    ("whole days", {"when": [{"day": "2027-03-08", "days": 1, "allDay": True}]})])
def test_no_answer_goes_along_with_an_event_at_another_time_than_the_series_had(people, what, more):  # noqa: F811
    """Not at another end either. The vault says that bob's yes to the whole series did, and the event's time lies
    within all that he answered to. Mutations: every event of a series says that answers went along; only the start is
    compared, or neither the state nor the months; what the event says is not looked at: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    _says(people, id_, text="An hour is fine")
    own = _one_time(people, id_, NINE + WEEK, **more)
    words = people.read("ada", own)["words"]
    assert (words["series"], words["replaces"], words["along"]) == (id_, NINE + WEEK, None)
    assert _counting(people, "ada", own) == ([], [])
    _plants(people, own, id_)
    assert _counting(people, "ada", own) == (["yes"], [])
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["differs"]) == ("An hour is fine", True), what


MIDNIGHT = at("2027-03-01", "02:00") // 1000                # in Athens: the first moment of that day in UTC
ENTERED = {"days": {"days": 1, "allDay": True}, "hours": {"clock": "00:00", "minutes": 1440, "zone": "UTC"}}


@pytest.mark.parametrize("was, now_", [("days", "hours"), ("hours", "days"), ("days", "days")])
def test_whole_days_in_the_place_of_the_same_hours_are_another_time(people, was, now_):  # noqa: F811
    """The two moments are the same ones, and for somebody in New York the day became an evening and most of the next.
    Mutations: neither the text nor the question of who is asked again looks at it: each caught."""
    every = {"day": "2027-03-01", **ENTERED[was], "rule": WEEKLY["rule"]}
    id_ = people.save("ada", people.new("ada", "bob", when=[every]))
    _says(people, id_, text="That day")
    start, when = MIDNIGHT + WEEK, [{"day": "2027-03-08", **ENTERED[now_]}]
    asked = people.run("ada", """desk.readOne(a).then((s) => desk.askedAgain(s, desk.draftOf(s, { when: b }),
        { one: s.words.times.find((time) => time[0] === c) }))""", id_, when, start)
    own = _one_time(people, id_, start, when=when)
    same = was == now_
    assert people.read("ada", own)["words"]["along"] == ([1, 1] if same else None)
    assert (asked, _counting(people, "ada", own)) == (
        ([], (["yes"], [])) if same else ([people.id["bob"]], ([], [])))


@pytest.mark.parametrize("answered", ["before", "since"])
def test_a_time_that_was_taken_out_meanwhile_gets_no_event_of_its_own(people, answered):  # noqa: F811
    """Ada changes the second evening on one page and takes it out on another. Bob's yes to the evenings that are left
    is none to that one, and the page says why nothing is saved before it asks the server. Mutation: whether it takes
    place is not looked at: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    if answered == "before":
        _says(people, id_, text="All of them")
    people.do("ada", "desk.readOne(a).then((s) => desk.setTime(s, b, 1, c))", id_, NINE + WEEK)
    if answered == "since":
        _says(people, id_, text="The two of them")
    _requests(people)
    assert _failed(_one_time, people, id_, NINE + WEEK).why == "left_out"
    assert ("POST", "/calendar/events") not in _requests(people)
    assert [time[2] for time in people.read("ada", id_)["words"]["times"]] == [0, 1, 0]


@pytest.mark.parametrize("end, one", [(None, False), (NINE + WEEK + 1800, True)])
def test_an_answer_that_went_along_was_to_the_whole_of_that_time(people, end, one):  # noqa: F811
    """Bob was shown a series whose last time ends earlier. Mutation: the end of what went along is not looked at:
    caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    if end:
        _writes(people, to=[NINE, end])
    _says(people, id_, text="Until half past nine")
    [note] = people.run("ada", NOTES, _one_time(people, id_, NINE + WEEK))
    assert (note["text"], note["differs"]) == ("Until half past nine", one)


def test_a_later_answer_to_the_series_does_not_take_the_place_of_the_one_to_the_event(people):  # noqa: F811
    """Bob said no to that evening, and later yes to all the others. Mutation: only the first of the two numbers is
    looked at: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    own = _one_time(people, id_, NINE + WEEK, title="Dinner")
    assert people.read("ada", own)["words"]["along"] == [1, 1]
    _says(people, own, answer="no", text="Not the dinner")
    _says(people, id_, text="All the others gladly")
    _plants(people, own, id_)
    assert _counting(people, "ada", own) == (["yes"], [])
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["differs"]) == ("All the others gladly", True)


@pytest.mark.parametrize("after", [False, True])
def test_a_suggestion_that_was_taken_went_along_or_is_the_events_own(people, after):  # noqa: F811
    """Bob's suggestion to the series is taken in the event of one of its times: where it went along when that was made,
    and not where the vault brings one that he gave to the series afterwards. Mutation: one that was taken is not held
    against the two numbers: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    tuesday = [NINE + WEEK + 86400, END + WEEK + 86400]
    if not after:
        _says(people, id_, answer="no", text="Rather on Tuesday", proposes=tuesday)
    own = _one_time(people, id_, NINE + WEEK)
    if after:
        _says(people, own, answer="no", text="Not at all")
        _says(people, id_, answer="no", text="Rather on Tuesday", proposes=tuesday)
    draft = people.draft("ada", own, when=[{**MONDAY, "day": "2027-03-09"}])
    if after:
        people.save("ada", draft)
        _plants(people, own, id_, answer="yes", suggestion="taken", revision=2)
    else:
        people.save("ada", {**draft, "takes": {"person": people.id["bob"], "number": 1}})
    assert _counting(people, "ada", own)[1] == []
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["proposes"], note["differs"]) == ("Rather on Tuesday", tuesday, after)


def test_a_suggestion_taken_in_the_series_itself_goes_along_as_taken(people):  # noqa: F811
    """Bob's Tuesday was taken for the event, which asked everybody anew, and only then does the event repeat and get
    one for that time. Mutation: one that was taken is held against the first of the two numbers as well: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY]))
    tuesday = [NINE + 86400, END + 86400]
    _says(people, id_, answer="no", text="Rather on Tuesday", proposes=tuesday)
    people.save("ada", {**people.draft("ada", id_, when=[TUESDAY]), "takes": {"person": people.id["bob"], "number": 1}})
    once = {**WEEKLY["rule"], "days": [2], "count": 1}
    people.save("ada", people.draft("ada", id_, when=[{**TUESDAY, "rule": once}]))
    draft = people.new("ada", "bob", when=[TUESDAY])
    people.do("ada", "desk.readOne(a).then((s) => desk.save({ ...b, series: { sheet: s, start: c } }, d))",
              id_, draft, tuesday[0])
    assert people.read("ada", draft["id"])["words"]["along"] == [2, 3]
    for name in ("ada", "bob"):
        assert _counting(people, name, draft["id"]) == (["yes"], [])
        [note] = people.run(name, NOTES, draft["id"])
        assert (note["text"], note["proposes"], note["differs"]) == ("Rather on Tuesday", tuesday, False)


@pytest.mark.parametrize("word", ["yes", "no", "maybe"])
def test_whoever_suggested_the_time_that_was_taken_says_yes_to_it(people, word):  # noqa: F811
    """The vault says that bob's suggestion was taken, and that he comes all the same not. Mutation: the vault's word
    is not looked at where a suggestion was taken: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY]))
    _says(people, id_, answer="no", text="Rather on Tuesday", proposes=[NINE + 86400, END + 86400])
    people.save("ada", {**people.draft("ada", id_, when=[TUESDAY]), "takes": {"person": people.id["bob"], "number": 1}})

    def lie(answer):
        for one in answer.get("notes", []) if isinstance(answer, dict) else []:
            one["answer"] = word
        return _shown(people, answer=word)(answer)
    people.change = lie
    [note] = people.run("ada", NOTES, id_)
    assert (note["text"], note["answer"], note["differs"]) == ("Rather on Tuesday", word, word != "yes")


@pytest.mark.parametrize("word", ["yes", "no"])
def test_a_suggestion_that_was_taken_is_no_contradiction_to_who_cannot_read_the_event(people, word):  # noqa: F811
    """Bob's time was taken, and then the event was closed to all but those with its key, which he was not given: his
    own note stands there without a warning, while the vault says that he comes. Mutations: a time that nobody can see
    there is another one; the vault's word is not looked at: each caught."""
    bob, no_key = people.id["bob"], "desk.save(a, { fewer: true, keys: { [b]: null } })"
    id_ = people.run("ada", no_key, people.new("ada", "bob", readers="server", when=[MONDAY]), bob)["id"]
    _says(people, id_, answer="no", text="Rather on Tuesday", proposes=[NINE + 86400, END + 86400])
    taken = {**people.draft("ada", id_, when=[TUESDAY]), "takes": {"person": bob, "number": 1}}
    assert people.run("ada", no_key, taken, bob)["id"] == id_
    [note] = people.run("bob", NOTES, id_)
    assert note["differs"] is False
    assert people.run("ada", no_key, people.draft("ada", id_, readers="nobody"), bob)["id"] == id_
    assert people.read("bob", id_)["why"] == "no_key"

    def says(answer):
        for one in answer.get("notes", []) if isinstance(answer, dict) else []:
            one["answer"] = word
        return _shown(people, answer=word)(answer)
    people.change = says
    [note] = people.run("bob", NOTES, id_)
    assert (note["text"], note["answer"], note["differs"]) == ("Rather on Tuesday", word, word != "yes")


def test_a_time_that_nobody_suggested_was_not_taken(people):  # noqa: F811
    """The vault says that bob comes, because the time he suggested was taken. He suggested none, which his own note
    says also where he cannot read the event. Mutation: nothing is compared there: caught."""
    bob, no_key = people.id["bob"], "desk.save(a, { fewer: true, keys: { [b]: null } })"
    taken = {"answer": "yes", "suggestion": "taken", "revision": 2}

    def lie(answer):
        for one in answer.get("notes", []) if isinstance(answer, dict) else []:
            one.update(taken)
        return _shown(people, **taken)(answer)
    id_ = people.run("ada", no_key, people.new("ada", "bob", readers="server", when=[MONDAY]), bob)["id"]
    _says(people, id_, answer="no", text="I cannot come")
    people.run("ada", no_key, people.draft("ada", id_, readers="nobody"), bob)
    assert people.read("bob", id_)["why"] == "no_key"
    people.change = lie
    [note] = people.run("bob", NOTES, id_)
    assert (note["text"], note["answer"], note["differs"]) == ("I cannot come", "yes", True)


def test_a_yes_to_the_series_is_no_contradiction_to_who_cannot_read_the_event_made_of_it(people):  # noqa: F811
    """Mutation: whether it went along is asked of an event that cannot be read: caught."""
    bob, no_key = people.id["bob"], "{ fewer: true, keys: { [b]: null } }"
    id_ = people.run("ada", f"desk.save(a, {no_key})", people.new("ada", "bob", readers="server", when=[WEEKLY]),
                     bob)["id"]
    _says(people, id_, text="Every week is fine")
    draft = people.new("ada", "bob", readers="nobody", when=[{**MONDAY, "day": "2027-03-08"}])
    people.run("ada", "desk.readOne(a[0]).then((s) => desk.save({ ...a[1], series: { sheet: s, start: a[2] } }, "
                      f"{no_key}))", [id_, draft, NINE + WEEK], bob)
    assert people.read("bob", draft["id"])["why"] == "no_key"
    [note] = people.run("bob", NOTES, draft["id"])
    assert (note["text"], note["answer"], note["differs"]) == ("Every week is fine", "yes", False)


def test_of_which_series_an_event_is_stands_in_its_text(people):  # noqa: F811
    """The vault says that the event stands for a time of another series, whose yes it plants there, and the organiser
    saves the event. Mutations: the note is opened as one of the series the vault names; a save seals what the vault
    says: each caught."""
    lunch, team = (people.save("ada", people.new("ada", "bob", when=[WEEKLY], title=title))
                   for title in ("Lunch", "Team"))
    _says(people, lunch, text="Lunch is fine")
    own = _one_time(people, team, NINE + WEEK, title="Salaries")
    _plants(people, own, lunch)
    people.change = _named(own, series=lunch, replaces=NINE)
    sheet = people.read("ada", own)
    assert _doubts(sheet) == ["series"]
    assert (sheet["event"]["series"], sheet["event"]["replaces"]) == (team, NINE + WEEK)
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["why"]) == (None, "damaged")
    people.save("ada", people.draft("ada", own, title="About salaries"))
    words = people.read("ada", own)["words"]
    assert (words["title"], words["series"], words["replaces"]) == ("About salaries", team, NINE + WEEK)
    assert _doubts(people.read("ada", own)) == ["series"]


def _named(id_, **change):
    """``change`` in what the vault says of the event ``id_`` alone."""
    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            if event["id"] == id_:
                event.update(change)
        return answer
    return lie


@pytest.mark.parametrize("what", ["an answer", "a person"])
def test_nobody_is_in_an_event_twice_nor_answers_one_time_twice(people, what):  # noqa: F811
    """A page could hold the note against the one, and show the other. Mutations: either is not looked at: each
    caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY]))
    _says(people, id_, text="Monday is fine")
    people.save("ada", people.draft("ada", id_, when=[TUESDAY]))

    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            [bob] = [one for one in event["people"] if one["id"] == people.id["bob"]]
            now = [{**one, "revision": 2} for one in bob["answers"]]
            if what == "an answer":
                bob["answers"] += now
            else:
                event["people"].append({**bob, "answers": now})
        return answer
    people.change = lie
    for name in ("ada", "bob"):
        assert _failed(people.read, name, id_).why == "answer"


@pytest.mark.parametrize("what", ["a person as a list", "a time as a word", "a time that is no whole number"])
def test_somebody_twice_is_found_also_where_they_are_written_in_another_way(people, what):  # noqa: F811
    """Compared as what it is, a list beside a text, or a word beside a number, is none of the same twice. Mutations:
    an id may be anything that reads like one; a time may be anything: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY]))
    _says(people, id_, text="Monday is fine")

    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            [bob] = [one for one in event["people"] if one["id"] == people.id["bob"]]
            if what == "a person as a list":
                event["people"].append({**bob, "id": [bob["id"]]})
            else:
                bob["answers"].append({**bob["answers"][0], "time": "-1" if what == "a time as a word" else -1.5})
        return answer
    people.change = lie
    for name in ("ada", "bob"):
        assert _failed(people.read, name, id_).why == "answer"


def test_an_answer_from_before_the_series_asked_anew_does_not_go_along_unseen(people):  # noqa: F811
    """The series got a third time, and bob has not answered since: the vault says that he has, and takes his old answer
    along. All its times are within what he answered to. Mutation: ``along`` is not looked at: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[{**WEEKLY, "rule": {**WEEKLY["rule"], "count": 2}}]))
    _says(people, id_, text="Both")
    people.save("ada", people.draft("ada", id_, when=[WEEKLY]))
    with people.w.factory() as db:
        db.query(m.CalendarAnswer).filter(m.CalendarAnswer.event_id == uuid.UUID(id_)).update({"revision": 2})
        db.commit()
    own = _one_time(people, id_, NINE + WEEK)
    assert _counting(people, "ada", own) == (["yes"], [])
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["differs"]) == ("Both", True)


def test_an_answer_only_the_organiser_saw_goes_along_and_goes_on_counting(people):  # noqa: F811
    """Such an answer stands before the event's first revision, and the vault says that the event counts from there. One
    that says it counts from the first leaves the answer out, and the organiser's text says the same as it. Mutations:
    that is not looked at; it is said and the answer left out all the same; it is said of every event whose answers
    went along: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY], people_visible=False))
    _says(people, id_)
    own = _one_time(people, id_, NINE + WEEK, people_visible=False)
    [bob] = [one for one in people.read("ada", own)["event"]["people"] if one["id"] == people.id["bob"]]
    assert [one["revision"] for one in bob["answers"]] == [0]
    assert _counting(people, "ada", own) == _counting(people, "bob", own) == (["yes"], [])
    people.change = _lies(asked_revision=1)
    assert _counting(people, "ada", own) == _counting(people, "bob", own) == (["yes"], ["asked"])


def test_an_answer_everybody_saw_goes_along_with_nothing_to_say(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    _says(people, id_)
    own = _one_time(people, id_, NINE + WEEK)
    assert people.read("ada", own)["event"]["asked_revision"] == 1
    assert _counting(people, "ada", own) == _counting(people, "bob", own) == (["yes"], [])


def test_an_answer_that_went_along_does_not_count_once_everybody_was_asked_anew(people):  # noqa: F811
    """The event was moved, and back. The vault says that the old yes is to this. Mutation: that the event asked again
    is not looked at: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
    _says(people, id_, text="All of them")
    own = _one_time(people, id_, NINE + WEEK)
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["differs"]) == ("All of them", False)
    day = {**MONDAY, "day": "2027-03-08"}
    for clock in ("11:00", "09:00"):
        people.save("ada", people.draft("ada", own, when=[{**day, "clock": clock}]))
    assert _counting(people, "ada", own) == ([], [])

    def lie(answer):
        for one in answer.get("notes", []) if isinstance(answer, dict) else []:
            one["revision"] = 3
        return _shown(people, revision=3)(answer)
    people.change = lie
    assert _counting(people, "ada", own) == (["yes"], [])
    [note] = people.run("ada", NOTES, own)
    assert (note["text"], note["differs"]) == ("All of them", True)


@pytest.mark.parametrize("what", ["the months alone", "one of a series"])
def test_written_anew_without_what_was_there_everybody_is_asked_again(people, what):  # noqa: F811
    """Whoever cannot open what is there does not know what the others said yes to. Mutations: the vault's number is
    kept; an event of a series still says that answers to it went along: each caught."""
    if what == "one of a series":
        series = people.save("ada", people.new("ada", "bob", when=[WEEKLY]))
        _says(people, series, text="All of them")
        id_ = _one_time(people, series, NINE + WEEK)
        when, more = {**MONDAY, "day": "2027-03-08"}, {}
    else:
        when, more = TUESDAY, {"months": [202703, 202703]}
        id_ = people.save("ada", people.new("ada", "bob", when=[MONDAY], **more))
        _says(people, id_, text="Monday is fine")
    assert _counting(people, "ada", id_)[0] == ["yes"]
    people.new_key("ada")
    people.do("ada", "desk.readOne(a).then((s) => desk.save({ ...b, id: s.event.id, base: s }, c))", id_,
              people.new("ada", "bob", when=[when], **more))
    assert _counting(people, "ada", id_) == ([], [])
    words = people.read("ada", id_)["words"]
    assert (words["asked"], words["along"]) == (2, None)
    assert (words["series"] is None) == (what == "the months alone")


def test_whose_vote_only_the_vault_says_is_known_before_a_time_is_taken(people):  # noqa: F811
    """Eve has no key, so there never is a note of hers. Mutations: one without a note is not named; eve is; a vote that
    does not count is; nobody is, where the organiser's list cannot be opened: each caught."""
    entered = [MONDAY, TUESDAY]
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "eve", state="vote", when=entered))
    for name, word, time in (("bob", "yes", -1), ("cyd", "no", NINE), ("eve", "yes", NINE)):
        people.do(name, "desk.readOne(a).then((s) => desk.answer(s, { answer: b, time: c }, d))", id_, word, time)
    only = "desk.readOne(a).then((s) => desk.onlySaid(s, b))"
    assert people.run("ada", only, id_, NINE) == []
    people.change = _shown(people, answer="maybe")
    assert people.run("ada", only, id_, NINE) == [people.id["bob"]]
    people.change = lambda answer: {**answer, "notes": []} if "notes" in answer else answer
    assert sorted(people.run("ada", only, id_, NINE)) == sorted(people.id[one] for one in ("bob", "cyd"))
    assert people.run("ada", only, id_, NINE + 86400) == [people.id["bob"]], "cyd said nothing to the second"
    without = "desk.readOne(a).then((s) => desk.onlySaid({ ...s, list: null }, b))"
    assert sorted(people.run("ada", without, id_, NINE)) == sorted(
        people.id[one] for one in ("bob", "cyd", "eve")), "without the list nobody is known to have no key"
    people.save("ada", people.draft("ada", id_, when=[*entered, {**MONDAY, "day": "2027-03-03"}]))
    assert people.run("ada", only, id_, NINE) == [], "everybody is asked anew, and nobody has voted since"


def _her_answer(people, **change):  # noqa: F811
    """Eve's answers in the event, with ``change``."""
    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            for person in event["people"]:
                for one in person["answers"] if person["id"] == people.id["eve"] else []:
                    one.update(change)
        return answer
    return lie


@pytest.mark.parametrize("wrapped", ["saved", "given"])
def test_a_vote_from_before_somebody_had_a_key_is_no_reason_to_ask(people, wrapped):  # noqa: F811
    """No note of it ever comes, and there was none to miss when they gave it. Once the event is wrapped for a key of
    theirs, another answer than that one needs a note like anybody's. Mutations: nothing is remembered, by the save or
    where the key is given; another word, or another number, taken for the same answer: each caught."""
    entered = [MONDAY, TUESDAY]
    id_ = people.save("ada", people.new("ada", "bob", "eve", state="vote", when=entered))
    vote = "desk.readOne(a).then((s) => desk.answer(s, { answer: b, time: c }, d))"
    people.do("eve", vote, id_, "yes", NINE)
    only = "desk.readOne(a).then((s) => desk.onlySaid(s, b))"
    assert people.run("ada", only, id_, NINE) == []
    people.new_key("eve")
    if wrapped == "saved":
        people.save("ada", people.draft("ada", id_, title="Dinner"))
    else:
        people.do("ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], c))", id_, people.id["eve"])
    assert people.read("ada", id_)["list"][people.id["eve"]]
    assert people.run("ada", only, id_, NINE) == []
    for change in ({"answer": "no"}, {"number": 2}):
        people.change = _her_answer(people, **change)
        assert people.run("ada", only, id_, NINE) == [people.id["eve"]], change
    people.change = None
    people.do("eve", vote, id_, "no", NINE)
    assert people.run("ada", only, id_, NINE) == []
    people.change = lambda answer: {**answer, "notes": []} if "notes" in answer else answer
    assert people.run("ada", only, id_, NINE) == [people.id["eve"]]


def test_a_vote_under_a_first_key_is_no_reason_to_ask(people):  # noqa: F811
    """They set it up after the event was saved last, so the organiser's list has none of them; the vault can read the
    event, so they can vote all the same. A vault that wanted to say something else in their name could leave the note
    out, which nobody is asked about. One that says something else is told all the same, and so is another key than the
    one the list has. Mutation: the note alone looked at: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "eve", state="vote", when=[MONDAY, TUESDAY], readers="server"))
    people.new_key("eve")
    vote = "desk.readOne(a).then((s) => desk.answer(s, { answer: b, time: c }, d))"
    only = "desk.readOne(a).then((s) => desk.onlySaid(s, b))"
    for name in ("bob", "eve"):
        people.do(name, vote, id_, "yes", NINE)
    notes = people.run("ada", "desk.readOne(a).then((s) => desk.notes(s))", id_)
    assert {one["person"]: one["unproved"] for one in notes} == {people.id["bob"]: False, people.id["eve"]: True}
    assert people.run("ada", only, id_, NINE) == []
    people.change = _her_answer(people, answer="maybe")
    assert people.run("ada", only, id_, NINE) == [people.id["eve"]]
    people.change = None
    people.new_key("bob")
    people.do("bob", vote, id_, "no", NINE)
    assert people.run("ada", only, id_, NINE) == [people.id["bob"]]


def test_a_save_names_the_text_the_page_has_opened(people):  # noqa: F811
    """Not the one the vault says it was. Mutations, in a save and where a key is given: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    bob = people.id["bob"]
    people.change = _lies(text_sha384="0" * 96)
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    people.do("ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], c))", id_, bob)
    people.change = None
    assert people.read("bob", id_)["words"]["title"] == "Dinner"


def test_a_text_that_is_none_closes_its_own_event_alone(people):  # noqa: F811
    """Mutation: it is taken apart before anything catches it: caught."""
    one, two = (people.save("ada", people.new("ada", "bob", title=title)) for title in ("One", "Two"))
    people.change = _instead(one, text="%%%")
    first, second = people.run("bob", "desk.read([a, b])", one, two)
    assert (first["words"], first["why"], second["words"]["title"]) == (None, "damaged", "Two")


def test_what_a_later_page_put_beside_an_event_is_said_and_kept(people):  # noqa: F811
    """Mutations: nothing is said; a save leaves it out: each caught."""
    beside = [["call", "c" * 96], ["files", "f" * 96]]
    id_ = people.save("ada", people.new("ada", "bob"))
    people.page.evaluate("""(beside) => {
        const its = window.CalendarText;
        window.CalendarText = { ...its, block: (kind, words, how) =>
            its.block(kind, kind === 'event' ? { ...words, beside } : words, how) };
        window.asBefore = () => { window.CalendarText = its; }; }""", beside)
    people.save("ada", people.draft("ada", id_, place="Pier 4"))
    people.page.evaluate("() => window.asBefore()")
    assert _doubts(people.read("bob", id_)) == ["more"]
    people.save("ada", people.draft("ada", id_, title="Another title"))
    sheet = people.read("bob", id_)
    assert (sheet["words"]["title"], sheet["words"]["beside"], _doubts(sheet)) == ("Another title", beside, ["more"])


def test_a_vote_the_vault_cancelled_is_cancelled_and_nothing_else(people):  # noqa: F811
    when = [{**WEEKLY, "day": day} for day in ("2027-03-01", "2027-03-02")]
    for one in when:
        one.pop("rule")
    id_ = people.save("ada", people.new("ada", "bob", state="vote", when=when, vote_ends=NINE - 86400))
    people.w.ask(people.w.ada, "POST", f"/calendar/events/{id_}/cancel")
    assert _doubts(people.read("bob", id_)) == ["cancelled"]


def test_whoever_left_is_not_missed(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.run("bob", "desk.leave(a)", id_)
    sheet = people.read("ada", id_)
    assert [one["id"] for one in sheet["event"]["left"]] == [people.id["bob"]] and sheet["doubts"] == []


def test_an_older_list_of_the_organisers_is_said(people):  # noqa: F811
    bob = people.id["bob"]
    id_ = people.run("ada", "desk.save(a, { keys: { [b]: null } })", people.new("ada", "bob"), bob)["id"]
    first = json.loads(json.dumps(people.read("ada", id_)["event"]["list"]))
    people.do("ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], c))", id_, bob)
    assert people.read("ada", id_)["doubts"] == []

    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            event["list"] = first
        return answer
    people.change = lie
    assert _doubts(people.read("ada", id_)) == ["older"]
    # One from before the event was last saved does not belong to it, also where the event does not open.
    people.change = None
    people.save("ada", people.draft("ada", id_, title="Dinner"))

    def worse(answer):
        for event in lie(answer).get("events", []):
            event["text"] = event["text"][:-8] + "AAAAAAAA"
        return answer
    for change in (lie, worse):
        people.change = change
        assert "list" in _doubts(people.read("ada", id_)), change


def test_an_id_the_server_writes_in_capitals_is_not_taken(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    for place in ("id", "organiser", "people"):
        def shout(answer, place=place):
            for event in answer.get("events", []) if isinstance(answer, dict) else []:
                for one, name in [(one, "id") for one in event["people"]] if place == "people" else [(event, place)]:
                    one[name] = one[name].upper()
            return answer
        people.change = shout
        assert _failed(people.read, "bob", id_).why == "answer", place


def test_another_event_of_ones_own_does_not_stand_in_for_the_one_asked_for(people):  # noqa: F811
    """It opens under its own id, and leaving a time out of a series would leave it out of that one. Mutation: what
    came is not held against what was asked for: caught."""
    asked, other = (people.save("ada", people.new("ada", "bob", when=[WEEKLY])) for _ in range(2))
    came = []

    def swap(answer):
        if not isinstance(answer, dict) or "events" not in answer:
            return answer
        came.append(answer["events"])
        return {**answer, "events": came[0]}
    people.change = swap
    assert people.read("ada", other)["words"]
    assert _failed(people.read, "ada", asked).why == "answer"
    assert _failed(people.do, "ada", "desk.readOne(a).then((s) => desk.setTime(s, b, 1, c))", asked,
                   NINE + WEEK).why == "answer"
    people.change = lambda answer: {**answer, "events": [], "more": [other]} if "more" in answer else answer
    assert _failed(people.read, "ada", asked).why == "answer"


def test_the_list_of_another_text_with_the_same_number_is_said(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.lose = "before"
    assert _failed(people.run, "ada", "desk.save(a, {})", people.draft("ada", id_, title="One")).status is None
    lost = people.page.evaluate("() => window.asked.filter(([, method]) => method === 'PUT').pop()[3].list")
    people.save("ada", people.draft("ada", id_, title="Another"))
    people.page.evaluate("() => window.kept.ada.clear()")

    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            event["list"].update(text=lost["text"], key=lost["own_key"]["key"], number=lost["number"])
        return answer
    people.change = lie
    assert "list" in _doubts(people.read("ada", id_))


def test_another_text_with_the_number_of_the_one_seen_is_said_and_asked_about(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.page.evaluate("([name, text]) => window.kept.ada.set(name, [1, text])",
                         [f"event {people.id['ada']} {id_}", "0" * 96])
    assert _doubts(people.read("ada", id_)) == ["older"]
    [asked] = people.run("ada", "desk.save(a, {})", people.draft("ada", id_))["asks"]
    assert (asked["what"], asked["why"]) == ("over", "older")
    # Cancelling loses nothing that is worth a question.
    assert people.run("ada", "desk.readOne(a).then((s) => desk.cancel(s, {}))", id_)["id"] == id_


def test_an_older_state_than_the_one_saved_here_is_said(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    first = {}

    def keep(answer):
        if isinstance(answer, dict) and answer.get("events"):
            first.setdefault("answer", json.loads(json.dumps(answer)))
        return answer
    people.change = keep
    draft = people.draft("ada", id_, title="Dinner")
    people.change = None
    people.save("ada", draft)                       # and not read again
    people.change = lambda answer: first["answer"] if isinstance(answer, dict) and "events" in answer else answer
    assert _doubts(people.read("ada", id_)) == ["older"]


def test_a_copy_of_another_state_than_the_text_is_not_tried(people):  # noqa: F811
    people.w.rule("server")
    id_ = people.save("ada", people.new("ada", "eve", readers="server"))

    def lie(answer):
        for copy in answer.get("keys", []) if isinstance(answer, dict) else []:
            copy["revision"] = 7
        return answer
    people.change = lie
    assert people.read("eve", id_)["why"] == "vault"


def test_what_the_page_itself_does_wrong_is_no_damaged_event(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    work = """window.CalendarDesk.make({ ...window.parts.bob, keys: { ...window.parts.bob.keys,
        open: async () => { throw new TypeError('a fault of the page'); } } }).readOne(a)"""
    failed = _failed(people.run, "bob", work, id_)
    assert failed.why is None and failed.args[0]["message"] == "a fault of the page"


def test_an_older_state_than_the_one_seen_is_said_and_not_remembered(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    kept = {}

    def keep(answer):
        if isinstance(answer, dict) and answer.get("events"):
            kept.setdefault("first", json.loads(json.dumps(answer)))
        return answer
    people.change = keep
    people.read("bob", id_)
    people.change = None
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    assert people.read("bob", id_)["words"]["title"] == "Dinner"
    people.change = lambda answer: kept["first"] if isinstance(answer, dict) and "events" in answer else answer
    for _ in range(2):
        sheet = people.read("bob", id_)
        assert (sheet["words"]["title"], _doubts(sheet)) == ("Lunch", ["older"])
    people.change = None
    assert _doubts(people.read("bob", id_)) == []


def test_somebody_the_vault_put_into_the_event_is_named_to_the_organiser(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))

    def add(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            event["people"].append({"id": people.id["cyd"], "name": "cyd", "answers": [], "has_key": True,
                                    "stale": False})
        return answer
    people.change = add
    doubts = people.read("ada", id_)["doubts"]
    assert doubts == [{"what": "unlisted", "people": [people.id["cyd"]]}]


# ---- asking before saving ----

def test_a_key_is_asked_about_once_and_again_when_it_is_another_one(people):  # noqa: F811
    draft = people.new("ada", "bob")
    first = people.run("ada", "desk.save(a, {})", draft)
    assert _whats(first["asks"]) == ["keys"]
    assert _failed(people.read, "ada", draft["id"]).why == "gone", "nothing is saved while there is a question"
    id_ = people.save("ada", draft)
    asked = []
    people.save("ada", people.draft("ada", id_, title="Dinner"), asked)
    assert asked == []
    people.new_key("bob")
    assert people.read("bob", id_)["why"] == "no_key"
    people.save("ada", people.draft("ada", id_), asked)
    assert [(one["id"], one["is"]) for one in asked[0]["people"]] == [(people.id["bob"], "changed")]
    assert people.read("bob", id_)["words"]["title"] == "Dinner"


def test_a_yes_to_a_key_counts_for_other_events_until_it_is_another_one(people):  # noqa: F811
    def asked(*invited, **more):
        got = []
        people.save("ada", people.new("ada", *invited, **more), got)
        return [(one["id"], one["is"]) for ask in got for one in ask["people"]]
    bob, eve = people.id["bob"], people.id["eve"]
    assert sorted(asked("bob", "eve")) == sorted([(bob, "new"), (eve, "none")])
    assert asked("bob", "eve") == []
    # Kept: whose key, and its hash. Nothing of the event.
    kept = people.page.evaluate("() => [...window.kept.ada].filter(([name]) => name.startsWith('key '))")
    assert sorted(kept) == sorted([
        [f"key {people.id['ada']} {bob}", {"yes": kept[0][1]["yes"] or kept[1][1]["yes"]}],
        [f"key {people.id['ada']} {eve}", {"yes": ""}]])
    people.new_key("bob")
    assert asked("bob") == [(bob, "changed")]
    people.w.rule("choose_nobody")
    people.new_key("bob")
    assert asked("bob", readers="server") == [], "and what the vault can open asks nothing"
    assert asked("bob") == [(bob, "changed")], "a key taken without a question is no known one"


def test_a_key_that_changed_is_said_to_have_also_by_a_browser_that_remembers_nothing(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.new_key("bob")
    people.page.evaluate("() => window.kept.ada.clear()")
    asked = []
    people.save("ada", people.draft("ada", id_), asked)
    assert [(one["id"], one["is"]) for one in asked[0]["people"]] == [(people.id["bob"], "changed")]


def test_a_key_set_up_after_somebody_else_changed_the_account_is_asked_about_each_time(people):  # noqa: F811
    people.save("ada", people.new("ada", "bob"))

    def flag(answer):
        for one in answer.get("keys", []) if isinstance(answer, dict) else []:
            if "public_key" in one:
                one["registered_after_admin_change"] = True
        return answer
    people.change = flag
    for _ in range(2):
        [asked] = people.run("ada", "desk.save(a, {})", people.new("ada", "bob"))["asks"]
        assert [(one["is"], one["flagged"]) for one in asked["people"]] == [("new", True)]


def test_an_organisers_key_that_was_set_up_after_such_a_change_is_asked_about_also_after_a_yes(people):  # noqa: F811
    ids = [people.save("ada", people.new("ada", "bob")) for _ in range(2)]
    people.read("bob", ids[0])                          # bob saw one before ada had another key
    people.new_key("ada")
    asked = []
    work = "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'I come' }, b))"
    people.do("bob", work, ids[0], asked=asked)
    assert _whats(asked) == ["organiser"]

    def flag(answer):
        for one in answer.get("keys", []) if isinstance(answer, dict) else []:
            if "public_key" in one:
                one["registered_after_admin_change"] = True
        return answer
    people.change = flag
    people.do("bob", work, ids[1], asked=asked)
    assert _whats(asked) == ["organiser", "organiser"] and asked[1]["key"]["flagged"]


def test_a_key_given_to_somebody_in_what_the_vault_can_open_is_not_asked_about(people):  # noqa: F811
    people.w.rule("choose_nobody")
    id_ = people.save("ada", people.new("ada", "bob", readers="server"))
    people.new_key("bob")
    assert people.run("ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], {}))", id_, people.id["bob"]) == {
        "id": id_}


def test_what_the_vault_could_open_is_asked_about_when_it_may_not_any_more(people):  # noqa: F811
    people.w.rule("choose_nobody")
    id_ = people.save("ada", people.new("ada", "bob", "eve", readers="server"))
    people.save("ada", people.new("ada", "eve"))            # and a yes to "eve has no key" elsewhere is none here
    asked = []
    people.save("ada", people.draft("ada", id_, readers="nobody"), asked)
    assert _whats(asked) == ["fewer", "keys"]
    assert sorted((one["id"], one["is"]) for one in asked[1]["people"]) == sorted(
        [(people.id["bob"], "new"), (people.id["eve"], "none")])
    asked.clear()
    people.save("ada", people.draft("ada", id_, title="Dinner"), asked)
    assert asked == []


def test_a_no_to_a_key_counts_for_this_event_until_they_are_let_in(people):  # noqa: F811
    bob = people.id["bob"]
    id_ = people.run("ada", "desk.save(a, { keys: { [b]: null } })", people.new("ada", "bob"), bob)["id"]
    assert people.run("ada", "desk.save(a, {})", people.draft("ada", id_, title="Dinner"))["id"] == id_
    assert people.read("bob", id_)["why"] == "no_key"
    assert _whats(people.run("ada", "desk.save(a, {})", people.new("ada", "bob"))["asks"]) == ["keys"]
    assert _whats(people.run("ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], {}))", id_, bob)["asks"]) == [
        "keys"]


def test_somebody_whose_key_is_refused_is_in_the_event_without_one(people):  # noqa: F811
    id_ = people.run("ada", "desk.save(a, { keys: { [b]: null } })", people.new("ada", "bob"), people.id["bob"])["id"]
    assert (people.read("bob", id_)["why"], people.read("ada", id_)["list"][people.id["bob"]]) == ("no_key", None)


def test_a_yes_to_one_key_is_no_yes_to_another(people):  # noqa: F811
    got = people.run("ada", "desk.save(a, { keys: { [b]: 'f'.repeat(96) } })", people.new("ada", "bob"),
                     people.id["bob"])
    assert _whats(got["asks"]) == ["keys"]


def test_fewer_readers_and_hidden_people_are_asked_about(people):  # noqa: F811
    people.w.rule("choose_server")
    id_ = people.save("ada", people.new("ada", "bob", "eve", readers="server"))
    asked = []
    people.save("ada", people.draft("ada", id_, readers="nobody", people_visible=False), asked)
    assert sorted(_whats(asked)) == ["fewer", "hidden", "keys"]
    assert sorted((one["id"], one["is"]) for ask in asked if ask["what"] == "keys" for one in ask["people"]) == sorted(
        [(people.id["bob"], "new"), (people.id["eve"], "none")]), "nobody was asked about bob's key until now"
    sheet = people.read("bob", id_)
    assert (sheet["event"]["readers"], sheet["words"]["people"], sheet["doubts"]) == ("nobody", None, [])
    asked.clear()
    people.save("ada", people.draft("ada", id_, people_visible=True), asked)
    assert _whats(asked) == ["shown"]


def test_what_could_not_be_opened_is_only_written_over_by_a_yes(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.new_key("ada")
    assert people.read("ada", id_)["why"] == "no_key"
    assert _failed(people.draft, "ada", id_).why == "unopened"
    draft = {**people.new("ada", "bob", title="New"), "id": id_}
    work = "desk.readOne(a.id).then((s) => desk.save({ ...a, base: s }, b))"
    got = people.run("ada", work, draft, {})
    assert _whats(got["asks"]) == ["over", "keys"] and got["asks"][0]["why"] == "no_key"
    assert [one["unlisted"] for one in got["asks"][1]["people"]] == ["no list"], "who was in it, only the server says"
    people.do("ada", work, draft)
    assert people.read("bob", id_)["words"]["title"] == "New"


def test_people_who_cannot_be_invited_any_more_are_taken_out_by_name(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.run("bob", "desk.leave(a)", id_)
    asked = []
    draft = people.draft("ada", id_)
    people.save("ada", {**draft, "people": [*draft["people"], people.id["bob"]], "title": "Dinner"}, asked)
    assert [ask for ask in asked if ask["what"] == "left"] == [{"what": "left", "people": [people.id["bob"]]}]
    sheet = people.read("ada", id_)
    assert sheet["words"]["title"] == "Dinner" and people.id["bob"] not in sheet["words"]["people"]
    assert [one["name"] for one in sheet["event"]["left"]] == ["bob"] and sheet["doubts"] == []


def test_a_page_puts_nobody_out_whom_it_did_not_see(people):  # noqa: F811
    """Bob was away when Ada's page read the event, and is back before it saves."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.run("bob", "desk.leave(a)", id_)
    draft = people.draft("ada", id_, title="Dinner")
    people.run("bob", "desk.comeBack(a)", id_)
    assert _failed(people.save, "ada", draft).reason == "changed"
    assert people.read("bob", id_)["words"]["title"] == "Lunch"
    # Read again, Ada's page knows of him; whoever is taken out there is out.
    people.save("ada", people.draft("ada", id_, title="Dinner", people=[people.id["ada"], people.id["bob"]]))
    assert people.read("bob", id_)["words"]["title"] == "Dinner"
    assert _failed(people.read, "cyd", id_).why == "gone"


def _sent(people):  # noqa: F811
    """What the pages sent to be written of events since they were asked last."""
    return [one for one in _requests(people) if one[0] != "GET" and "/calendar/events" in one[1]]


@pytest.mark.parametrize("readers", ["nobody", "server"])
def test_a_save_that_changes_nothing_writes_nothing(people, readers):  # noqa: F811
    """The same words for the same people under the same keys are there already. Anything else is saved."""
    people.w.rule(readers)
    id_ = people.save("ada", people.new("ada", "bob", "eve", readers=readers, text="Bring the plan"))
    before = people.read("ada", id_)
    _requests(people)
    for _again in range(3):
        assert people.save("ada", people.draft("ada", id_)) == id_
    assert _sent(people) == []
    now = people.read("ada", id_)
    assert (now["event"], now["words"], now["doubts"]) == (before["event"], before["words"], [])
    revision = before["event"]["revision"]
    for changes in ({"title": "Dinner"}, {"text": ""}, {"place": "Pier 4"}, {"icon": "cake"}, {"may_propose": False},
                    {"people_visible": False}, {"people": [people.id["ada"], people.id["bob"]]}):
        people.save("ada", people.draft("ada", id_, **changes))
        revision += 1
        assert people.read("ada", id_)["event"]["revision"] == revision, changes
        assert people.save("ada", people.draft("ada", id_)) == id_
        assert people.read("ada", id_)["event"]["revision"] == revision, "and then it stands so"


def test_a_save_that_changes_no_word_is_one_where_somebody_has_another_key(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.new_key("bob")
    assert people.read("bob", id_)["words"] is None
    people.save("ada", people.draft("ada", id_))
    sheet = people.read("bob", id_)
    assert (sheet["words"]["title"], sheet["event"]["revision"]) == ("Lunch", 2)


# ---- answers that never come ----

@pytest.mark.parametrize("when", ["after", "before"])
def test_a_save_without_an_answer_is_looked_for_before_it_is_sent_again(people, when):  # noqa: F811
    draft = people.new("ada", "bob")
    said = people.yes(people.run("ada", "desk.save(a, {})", draft)["asks"])
    people.lose = when
    if when == "after":
        assert people.run("ada", "desk.save(a, b)", draft, said)["id"] == draft["id"]
    else:
        assert _failed(people.run, "ada", "desk.save(a, b)", draft, said).status is None
        assert people.run("ada", "desk.save(a, b)", draft, said)["id"] == draft["id"]
    assert people.read("ada", draft["id"])["event"]["revision"] == 1
    writes = [one for one in people.answers if one[2] == "/calendar/events"]
    assert len(writes) == 1


def test_the_same_save_after_one_whose_answer_was_lost_is_not_a_second_one(people):  # noqa: F811
    draft = people.new("ada", "bob")
    said = people.yes(people.run("ada", "desk.save(a, {})", draft)["asks"])
    people.lose = "both"
    assert _failed(people.run, "ada", "desk.save(a, b)", draft, said).why == "unknown"
    assert people.run("ada", "desk.save(a, b)", draft, said)["id"] == draft["id"]
    assert people.read("ada", draft["id"])["event"]["revision"] == 1


def test_what_was_changed_after_a_save_without_an_answer_is_not_lost(people):  # noqa: F811
    draft = people.new("ada", "bob")
    said = people.yes(people.run("ada", "desk.save(a, {})", draft)["asks"])
    people.lose = "both"
    assert _failed(people.run, "ada", "desk.save(a, b)", draft, said).why == "unknown"
    assert people.save("ada", {**draft, "title": "Dinner"}) == draft["id"]
    sheet = people.read("bob", draft["id"])
    assert (sheet["words"]["title"], sheet["event"]["revision"]) == ("Dinner", 2)


def test_a_save_that_arrives_late_is_known_when_the_next_one_is_made(people):  # noqa: F811
    draft = people.new("ada", "bob")
    said = people.yes(people.run("ada", "desk.save(a, {})", draft)["asks"])
    people.lose = "before"
    assert _failed(people.run, "ada", "desk.save(a, b)", draft, said).status is None
    # It was on its way after all.
    people.page.evaluate("""async () => {
        const [name, method, path, body] = window.asked.filter((one) => one[2] === '/calendar/events').pop();
        await window.parts[name].api(method, path, body);
    }""")
    people.save("ada", {**draft, "title": "Dinner"})
    sheet = people.read("ada", draft["id"])
    assert (sheet["words"]["title"], sheet["event"]["revision"], sheet["doubts"]) == ("Dinner", 2, [])


def test_an_answer_that_got_none_is_looked_for(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    work = "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'late' }, b))"
    people.lose = "after"
    assert people.do("bob", work, id_)["id"] == id_
    people.lose = "before"
    assert _failed(people.do, "bob", work, id_).status is None
    assert people.read("bob", id_)["event"]["mine"]["answers"] == 1


# ---- answers and notes ----

def test_an_answer_carries_a_note_that_only_the_two_can_open(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    work = "desk.readOne(a).then((s) => desk.answer(s, b, c))"
    people.do("bob", work, id_, {"answer": "maybe", "text": "After ten", "proposes": [NINE + 3600, NINE + 7200]})
    people.do("cyd", work, id_, {"answer": "yes"})
    notes = "desk.readOne(a).then((s) => desk.notes(s))"
    got = {one["person"]: one for one in people.run("ada", notes, id_)}
    assert (got[people.id["bob"]]["text"], got[people.id["bob"]]["answer"]) == ("After ten", "maybe")
    assert got[people.id["bob"]]["proposes"] == [NINE + 3600, NINE + 7200]
    assert (got[people.id["cyd"]]["text"], got[people.id["cyd"]]["why"]) == ("", None), "a note without words is a note"
    assert not any(one["differs"] for one in got.values())
    assert [one["person"] for one in people.run("cyd", notes, id_)] == [people.id["cyd"]]


def test_a_note_that_cannot_be_opened_says_whether_the_key_is_locked_or_another_one(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'Late' }, b))", id_)
    notes = "desk.readOne(a).then((s) => desk.notes(s))"
    people.page.evaluate("() => { window.spare = window.has.ada; window.has.ada = null; }")
    assert [one["why"] for one in people.run("ada", notes, id_)] == ["locked"]
    people.page.evaluate("() => { window.has.ada = window.spare; }")
    people.new_key("ada")
    assert [one["why"] for one in people.run("ada", notes, id_)] == ["no_key"]


def test_an_answer_to_the_organiser_one_knows_asks_nothing(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    asked = []
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'Late' }, b))", id_,
              asked=asked)
    assert asked == []


def test_what_an_answer_cannot_say_is_refused_before_it_is_sent(people):  # noqa: F811
    work = "desk.readOne(a).then((s) => desk.answer(s, b, c))"
    id_ = people.save("ada", people.new("ada", "bob", "eve"))
    # Eve has a key by now, on another device.
    pem, _made, sha = pair()
    _insert(people.w, "user_keypairs", user_id=people.w.eve, public_key=pem, fingerprint=sha[:64])
    assert _failed(people.do, "eve", work, id_, {"answer": "yes"}).why == "locked"
    # Bob has another key than the event was wrapped for, and cannot say who can open a note to it.
    people.new_key("bob")
    assert _failed(people.do, "bob", work, id_, {"answer": "yes"}).why == "unopened"
    # The organiser has none any more: the answer goes, words with it do not.
    id_ = people.save("ada", people.new("ada", "bob"))
    with people.w.factory() as db:
        db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == people.w.ada).delete()
        db.commit()
    assert _failed(people.do, "bob", work, id_, {"answer": "yes", "text": "Late"}).why == "no_note"


def test_an_answer_the_vault_changed_is_said(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'no' }, b))", id_)

    def lie(answer):
        for note in answer.get("notes", []) if isinstance(answer, dict) else []:
            note["answer"] = "yes"
        return answer
    people.change = lie
    [note] = people.run("ada", "desk.readOne(a).then((s) => desk.notes(s))", id_)
    assert note["differs"] is True


def test_an_organiser_with_another_key_is_asked_about_before_a_note_goes_to_it(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.read("bob", id_)                             # bob saw it before ada had another key
    people.new_key("ada")
    asked = []
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))", id_, asked=asked)
    assert _whats(asked) == ["organiser"] and asked[0]["key"]["fingerprint"]
    [note] = people.run("ada", "desk.readOne(a).then((s) => desk.notes(s))", id_)
    assert note["why"] is None


# ---- cancelling, series ----

def test_cancelling_is_told_by_the_vault_first_and_then_in_the_organisers_own_words(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", id_)
    sheet = people.read("bob", id_)
    assert (sheet["event"]["state"], sheet["words"]["state"], sheet["doubts"]) == ("cancelled", "cancelled", [])

    id_ = people.save("ada", people.new("ada", "bob"))
    people.new_key("ada")
    got = people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", id_)
    assert got["by"] == "vault" and _doubts(people.read("bob", id_)) == ["cancelled"]


def test_cancelling_asks_about_no_key_and_gives_none_to_a_new_one(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.new_key("bob")
    assert people.run("ada", "desk.readOne(a).then((s) => desk.cancel(s, {}))", id_)["id"] == id_
    assert people.read("cyd", id_)["words"]["state"] == "cancelled"
    assert people.read("bob", id_)["why"] == "no_key"


def _series(people):  # noqa: F811
    return people.save("ada", people.new("ada", "bob", when=[WEEKLY], title="Weekly"))


def _alone(people, id_, start, title="Moved"):  # noqa: F811
    """One time of the series gets an event of its own, a day later."""
    draft = people.new("ada", "bob", title=title, when=[{**WEEKLY, "day": "2027-03-09", "rule": None}])
    draft["when"][0].pop("rule")
    people.do("ada", "desk.readOne(a).then((s) => desk.save({ ...b, series: { sheet: s, start: c } }, d))",
              id_, draft, start)
    return draft["id"]


def test_one_time_of_a_series_gets_an_event_of_its_own(people):  # noqa: F811
    id_ = _series(people)
    second = NINE + WEEK
    alone = _alone(people, id_, second)
    ours = people.read("ada", id_)
    assert [time[2] for time in ours["words"]["times"]] == [0, 2, 0] and ours["doubts"] == []
    assert ours["event"]["moved"] == [[second, alone]]
    theirs = people.read("bob", id_)
    assert "moved" not in theirs["event"] and theirs["doubts"] == []
    one = people.read("bob", alone)
    assert (one["words"]["series"], one["words"]["replaces"], one["doubts"]) == (id_, second, [])

    people.do("ada", "desk.readOne(a).then((s) => desk.remove(s, b))", alone)
    ours = people.read("ada", id_)
    assert [time[2] for time in ours["words"]["times"]] == [0, 1, 0] and ours["event"]["moved"] == []
    assert ours["words"]["when"][0]["without"] == ["2027-03-08"] and _failed(people.read, "ada", alone).why == "gone"
    people.do("ada", "desk.readOne(a).then((s) => desk.setTime(s, b, 0, c))", id_, second)
    ours = people.read("ada", id_)["words"]
    assert [time[2] for time in ours["times"]] == [0, 0, 0] and "without" not in ours["when"][0]


def test_a_change_that_takes_a_moved_time_away_is_asked_about(people):  # noqa: F811
    id_ = _series(people)
    alone = _alone(people, id_, NINE + 2 * WEEK)
    asked = []
    shorter = {**WEEKLY, "rule": {**WEEKLY["rule"], "count": 2}}
    people.save("ada", people.draft("ada", id_, when=[shorter]), asked)
    assert [(ask["what"], ask.get("count")) for ask in asked] == [("back", 1)]
    assert len(people.read("bob", id_)["words"]["times"]) == 2 and _failed(people.read, "ada", alone).why == "gone"


def test_an_event_whose_when_means_nothing_here_is_shown_and_cancelled_and_not_changed(people):  # noqa: F811
    id_ = _series(people)
    odd = {**WEEKLY, "zone": "Mars/Olympus"}
    work = """(async () => {
        const sheet = await desk.readOne(a);
        sheet.words.when = [b];
        return desk[c](sheet, ...d);
    })()"""
    assert _failed(people.run, "ada", work, id_, odd, "setTime", [NINE, 1]).why == "strange"
    people.run("ada", work, id_, odd, "cancel", [{}])
    words = people.read("bob", id_)["words"]
    assert (words["state"], words["when"], len(words["times"])) == ("cancelled", [odd], 3)


def test_cancelling_a_series_takes_its_single_events_along(people):  # noqa: F811
    id_ = _series(people)
    alone = _alone(people, id_, NINE + WEEK)
    people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", id_)
    for one in (id_, alone):
        assert people.read("bob", one)["words"]["state"] == "cancelled"


def test_cancelling_a_series_cancels_all_of_it_before_anything_is_saved(people, monkeypatch):  # noqa: F811
    """Whoever has changed much in the last hour saves no more: each event is cancelled all the same, and nobody comes
    to one that does not take place. Too many cancelled in a minute: the page waits. Mutations: each is cancelled and
    saved in turn; or the page gives up at the minute's limit: both caught."""
    id_ = _series(people)
    alone = [_alone(people, id_, NINE + weeks * WEEK, title=f"Moved {weeks}") for weeks in (1, 2)]
    was, left = cal.cancel, [2]

    def busy(db, user, event_id):
        if str(event_id) == alone[1] and left[0]:
            left[0] -= 1
            raise HTTPException(429, "Too many requests.")
        return was(db, user, event_id)

    def spent(*args, **more):
        raise HTTPException(429, "Try again in a while.")
    monkeypatch.setattr(calendar_router.cal, "cancel", busy)
    monkeypatch.setattr(calendar_router.cal, "change", spent)
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.desks.ada = CalendarDesk.make({ ...window.parts.ada, api: (...a) => api(...a).catch((e) => {
            throw Object.assign(e, { retryAfterMs: 300 }); }) });
    }""")
    failed = _failed(people.run, "ada", "desk.readOne(a).then((s) => desk.cancel(s, {}))", id_)
    assert failed.status == 429 and left == [0]
    for one in (id_, *alone):
        assert _doubts(people.read("bob", one)) == ["cancelled"]


def test_a_key_is_given_later_without_a_new_state(people):  # noqa: F811
    id_ = people.run("ada", "desk.save(a, { keys: { [b]: null } })", people.new("ada", "bob"), people.id["bob"])["id"]
    asked = []
    people.do("ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], c))", id_, people.id["bob"], asked=asked)
    assert _whats(asked) == ["keys"]
    sheet = people.read("bob", id_)
    assert (sheet["by"], sheet["event"]["revision"]) == ("key", 1)
    ours = people.read("ada", id_)
    assert ours["doubts"] == [] and ours["list"][people.id["bob"]]


def test_an_organisers_other_key_is_no_question_where_the_vault_can_open_it_or_after_a_yes(people):  # noqa: F811
    people.w.rule("choose_nobody")
    work = "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'Late' }, b))"
    ids = [people.save("ada", people.new("ada", "bob", readers=readers)) for readers in ("server", "nobody", "nobody")]
    people.read("bob", ids[0])
    people.new_key("ada")
    asked = []
    people.do("bob", work, ids[0], asked=asked)
    assert asked == []
    people.do("bob", work, ids[1], asked=asked)
    people.do("bob", work, ids[2], asked=asked)
    assert _whats(asked) == ["organiser"]


def test_a_note_from_another_key_is_no_doubt_where_the_vault_can_open_it(people):  # noqa: F811
    people.w.rule("server")
    id_ = people.save("ada", people.new("ada", "bob", readers="server"))
    people.new_key("bob")
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))", id_)
    [note] = people.run("ada", "desk.readOne(a).then((s) => desk.notes(s))", id_)
    assert (note["why"], note["differs"]) == (None, False)


def test_a_vote_keeps_its_end_and_turns_into_a_meeting(people):  # noqa: F811
    ends = NINE - 86400
    when = [{"day": "2027-03-02", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"},
            {"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}]
    id_ = people.save("ada", people.new("ada", "bob", state="vote", when=when, vote_ends=ends))
    sheet = people.read("bob", id_)
    assert (sheet["event"]["vote_ends"], sheet["words"]["vote_ends"], sheet["doubts"]) == (ends, ends, [])
    assert [one["day"] for one in sheet["words"]["when"]] == ["2027-03-01", "2027-03-02"], "in the order of the times"
    people.save("ada", people.draft("ada", id_, state="planned", when=[when[0]]))
    sheet = people.read("bob", id_)
    assert (sheet["words"]["state"], sheet["words"]["vote_ends"], len(sheet["words"]["times"])) == ("planned", None, 1)


def test_a_key_that_changed_while_it_was_saved_is_asked_about(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    draft = people.draft("ada", id_, title="Dinner")
    pem, _made, sha = pair()
    waiting = [True]

    def meanwhile(answer):
        if isinstance(answer, dict) and answer.get("keys") and "public_key" in answer["keys"][0] and waiting:
            waiting.pop()
            with people.w.factory() as db:
                db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == people.w.bob).delete()
                db.commit()
            _insert(people.w, "user_keypairs", user_id=people.w.bob, public_key=pem, fingerprint=sha[:64])
        return answer
    people.change = meanwhile
    [asked] = people.run("ada", "desk.save(a, {})", draft)["asks"]
    assert not waiting and (asked["what"], asked["people"][0]["is"], asked["people"][0]["sha384"]) == (
        "keys", "changed", sha)


def test_a_key_is_asked_about_once_for_a_series_and_its_single_event(people):  # noqa: F811
    id_ = _series(people)
    people.new_key("bob")
    draft = people.new("ada", "bob", "cyd", when=[{"day": "2027-03-09", "clock": "09:00", "minutes": 60,
                                                   "zone": "Europe/Athens"}])
    asks = people.run("ada", "desk.readOne(a).then((s) => desk.save({ ...b, series: { sheet: s, start: c } }, {}))",
                      id_, draft, NINE + WEEK)["asks"]
    assert _whats(asks) == ["keys"]
    assert sorted(one["id"] for one in asks[0]["people"]) == sorted([people.id["bob"], people.id["cyd"]])


def test_showing_the_invited_is_no_question_while_nobody_is(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    assert people.run("ada", "desk.save(a, {})", people.draft("ada", id_, people_visible=False))["id"] == id_


def test_an_event_read_while_the_key_was_locked_is_read_again_before_it_is_saved_over(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada"))
    work = """(async () => {
        const mine = window.has.ada;
        window.has.ada = null;
        const base = await desk.readOne(a);
        window.has.ada = mine;
        return desk.save({ ...b, id: a, base }, {});
    })()"""
    assert _failed(people.run, "ada", work, id_, people.new("ada")).why == "locked"


def test_other_time_zone_rules_in_this_browser_are_asked_about(people):  # noqa: F811
    id_ = _series(people)
    # A desk whose clock rules are an hour off, as an old browser's are for a zone that changed them.
    source = (ROOT / "static/js/calendar_desk.js").read_text(encoding="utf-8")
    people.page.evaluate("""() => { window.trueTime = window.CalendarTime; window.trueDesk = window.CalendarDesk;
        const late = (time) => (time.from ? { ...time, from: time.from + 3600000, to: time.to + 3600000 } : time);
        window.CalendarTime = { ...trueTime, times: (event) => trueTime.times(event).map(late) }; }""")
    people.page.add_script_tag(content=source)
    people.page.evaluate("""() => { window.desks.ada = window.CalendarDesk.make(window.parts.ada);
        window.CalendarTime = window.trueTime; window.CalendarDesk = window.trueDesk; }""")
    # The words of an event keep its times; a change of when it is does not.
    assert people.run("ada", "desk.save(a, {})", people.draft("ada", id_, title="Other"))["id"] == id_
    assert people.read("bob", id_)["words"]["times"][0][0] == NINE
    draft = people.draft("ada", id_)
    draft["when"] = [{**draft["when"][0], "clock": "10:00"}]
    assert _whats(people.run("ada", "desk.save(a, {})", draft)["asks"]) == ["times"]


def test_a_series_is_cut_at_one_of_its_times(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", when=[{**WEEKLY, "without": ["2027-03-01"]}]))
    got = people.run("ada", "desk.readOne(a).then((s) => desk.split(s, b))", id_, NINE + WEEK)
    assert got["before"]["when"][0]["rule"]["until"] == "2027-03-07" and got["before"]["id"] == id_
    assert got["before"]["when"][0]["without"] == ["2027-03-01"]
    assert (got["after"]["day"], got["after"]["rule"]["count"], got["after"]["without"]) == ("2027-03-08", 2, [])
    assert people.run("ada", "desk.readOne(a).then((s) => desk.split(s, b))", id_, NINE)["before"] is None
    # What comes before the cut has an end, also where the series goes on.
    rule = {**{k: v for k, v in WEEKLY["rule"].items() if k != "count"}, "until": "2027-03-15", "goesOn": True}
    id_ = people.save("ada", people.new("ada", when=[{**WEEKLY, "rule": rule}]))
    got = people.run("ada", "desk.readOne(a).then((s) => desk.split(s, b))", id_, NINE + WEEK)
    assert got["before"]["when"][0]["rule"] == {**{k: v for k, v in rule.items() if k != "goesOn"},
                                                "until": "2027-03-07"}
    assert got["after"]["rule"] == rule


def test_a_note_from_another_key_than_the_event_was_given_to_is_said(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'no' }, b))", id_)
    work = "desk.readOne(a).then((s) => desk.notes({ ...s, list: { ...s.list, [b]: c || s.list[b] } }))"
    assert [people.run("ada", work, id_, people.id["bob"], key)[0]["unproved"] for key in (None, "0" * 96)] == [
        False, True]


def test_the_notes_are_read_to_the_last_one(people, monkeypatch):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "dan"))
    for name in ("bob", "cyd", "dan"):
        people.do(name, "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))", id_)
    monkeypatch.setattr(calendar_read, "NOTES_AT_ONCE", 1)
    got = people.run("ada", "desk.readOne(a).then((s) => desk.notes(s))", id_)
    assert sorted(one["person"] for one in got) == sorted(people.id[name] for name in ("bob", "cyd", "dan"))
    assert len([one for one in people.answers if "/notes" in one[2]]) == 3


# ---- a server that writes events itself ----

FORGE = """async ({ kind = 'event', owner, subject, number, copies, words, to }) => {
    // Somebody with the server's place in the middle and a key of their own, who knows everybody's public keys.
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const url = (bytes) => btoa(String.fromCharCode(...bytes));
    const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
    const pem = `-----BEGIN PRIVATE KEY-----\\n${url(new Uint8Array(await crypto.subtle.exportKey('pkcs8',
        pair.privateKey)))}\\n-----END PRIVATE KEY-----`;
    const mine = await window.lib.importPrivateKeyPEM(pem, false);
    const sender = owner === to.id ? '00000000-0000-4000-8000-000000000001' : owner;       // whoever, but not them
    const keys = CalendarKeys.make({ lib: window.lib, me: sender, privateKey: () => mine,
        fingerprint: async () => 'none' });
    const point = Uint8Array.from(atob(to.point), (c) => c.charCodeAt(0));
    const people = [{ id: sender }, { id: to.id, point }];
    const made = await keys.seal(kind, words, { owner, subject, number, copies, savedAt: 1700000000000, people });
    return { text: made.text, text_sha384: made.sha384, key: made.keys[to.id].key,
        key_sha384: made.keys[to.id].key_sha384, sender_key: url(raw) };
}"""


def _forged(people, name, id_, *, owner, number, words, copies=0, kind="event"):  # noqa: F811
    """What a server hands to ``name`` that has written a text itself, under a key of its own."""
    point = people.run(name, "window.parts[a].keys.own().then((own) => btoa(String.fromCharCode(...own.point)))", name)
    return people.page.evaluate(FORGE, {
        "kind": kind, "owner": people.id[owner], "subject": id_, "number": number, "copies": copies, "words": words,
        "to": {"id": people.id[name], "point": point}})


def _instead(id_, **changes):
    """The event ``id_`` in every answer, with ``changes``."""
    def change(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            if event["id"] == id_:
                event.update(json.loads(json.dumps(changes)))
        return answer
    return change


def test_an_event_in_somebodys_name_that_they_did_not_save_is_said(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    words = people.read("ada", id_)["words"]
    made = _forged(people, "ada", id_, owner="ada", number=1, words={**words, "title": "Pay the invoice"})
    people.page.evaluate("() => window.kept.ada.clear()")
    people.change = _instead(id_, **made)
    sheet = people.read("ada", id_)
    assert (sheet["words"]["title"], sheet["by"]) == ("Pay the invoice", "key")
    assert {"what": "sender", "people": [people.id["ada"]]} in sheet["doubts"]


@pytest.mark.parametrize("lie", ["the list is for another key", "there is no list", "it is no event of theirs"])
def test_a_list_that_is_kept_from_the_organiser_is_said(people, lie):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", people_visible=False))
    there = json.loads(json.dumps(people.read("ada", id_)["event"]["list"]))
    people.change = _instead(id_, **{
        "the list is for another key": {"list": {**there, "key_sha384": "0" * 96}}, "there is no list": {"list": None},
        "it is no event of theirs": {"own": False, "list": None}}[lie])
    sheet = people.read("ada", id_)
    assert _doubts(sheet) == ["list"] and sheet["event"]["own"] is True
    # Whoever is in it by the server's word is asked about before the next save.
    asked = people.run("ada", "desk.readOne(a).then((s) => desk.save(desk.draftOf(s, { title: 'Dinner' }), {}))", id_)
    assert [(one["id"], one["unlisted"]) for ask in asked["asks"] for one in ask["people"]] == [
        (people.id["bob"], "no list")]


def test_an_event_of_somebody_elses_is_none_of_ones_own_whatever_the_server_says(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.change = _instead(id_, own=True)
    assert people.read("bob", id_)["event"]["own"] is False


def _put_in(people, id_, name):  # noqa: F811
    """The server puts ``name`` into the event, and says that they have a key."""
    who = {"id": people.id[name], "name": name, "answers": [], "has_key": True, "stale": False}

    def change(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            if event["id"] == id_ and all(one["id"] != who["id"] for one in event["people"]):
                event["people"].append(who)
        return answer
    return change


def test_somebody_the_vault_put_into_the_event_is_asked_about_before_a_save(people):  # noqa: F811
    people.save("ada", people.new("ada", "cyd"))                    # so their key had a yes
    id_ = people.save("ada", people.new("ada", "bob"))
    people.change = _put_in(people, id_, "cyd")
    ask = "desk.readOne(a).then((s) => desk.save(desk.draftOf(s, { title: 'Dinner' }), {}))"
    [keys] = people.run("ada", ask, id_)["asks"]
    assert [(one["id"], one["is"], one["unlisted"]) for one in keys["people"]] == [(people.id["cyd"], "new", "list")]
    # A copy of it, as one time of a series or the rest of one gets, asks the same.
    copy = "desk.readOne(a).then((s) => desk.save({ ...desk.draftOf(s), id: desk.newId(), base: null }, {}))"
    [keys] = people.run("ada", copy, id_)["asks"]
    assert [one["id"] for one in keys["people"]] == [people.id["cyd"]]
    # Cancelling asks nothing and gives them nothing.
    people.page.evaluate("() => window.asked.splice(0)")
    with pytest.raises(Failed):                                     # the real server does not have them in it
        people.run("ada", "desk.readOne(a).then((s) => desk.cancel(s, {}))", id_)
    sent = people.page.evaluate("() => window.asked.filter(([, method]) => method === 'PUT').map((one) => one[3])")
    assert sent and all("key" not in one for body in sent for one in body["people"] if one["id"] == people.id["cyd"])


def test_a_yes_to_somebody_the_vault_put_in_is_asked_once(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    cyd = people.id["cyd"]
    _insert(people.w, "calendar_people", event_id=uuid.UUID(id_), user_id=people.w.cyd)
    asked = []
    people.save("ada", people.draft("ada", id_, title="Dinner"), asked)
    assert [one["id"] for ask in asked for one in ask["people"]] == [cyd]
    asked.clear()
    people.save("ada", people.draft("ada", id_, title="Supper"), asked)
    assert asked == [] and people.read("cyd", id_)["words"]["title"] == "Supper"


def test_an_answer_the_vault_wrote_in_somebodys_name_is_said(people):  # noqa: F811
    people.w.rule("server")
    id_ = people.save("ada", people.new("ada", "bob", readers="server"))
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))", id_)
    notes = "desk.readOne(a).then((s) => desk.notes(s))"
    [note] = people.run("ada", notes, id_)
    assert (note["differs"], note["unproved"]) == (False, False)
    words = {"answer": "no", "time": -1, "revision": 1, "to": [NINE, NINE + 3600], "text": "I am ill", "proposes": None}
    made = _forged(people, "ada", id_, owner="bob", number=1, words=words, copies=1, kind="note")

    def lie(answer):
        for one in answer.get("notes", []) if isinstance(answer, dict) else []:
            one.update(answer="no", **made)
        return _shown(people, answer=words["answer"])(answer)
    people.change = lie
    [note] = people.run("ada", notes, id_)
    assert (note["text"], note["answer"], note["why"]) == ("I am ill", "no", None)
    assert (note["differs"], note["unproved"]) == (False, True)


def test_an_older_answer_in_the_place_of_a_newer_one_is_said(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    work = "desk.readOne(a).then((s) => desk.answer(s, b, c))"
    notes = "desk.readOne(a).then((s) => desk.notes(s))"
    people.do("bob", work, id_, {"answer": "yes", "text": "Gladly"})
    older = {}
    people.change = lambda answer: older.update(json.loads(json.dumps(answer))) or answer
    [first] = people.run("ada", notes, id_)
    people.change = None
    people.do("bob", work, id_, {"answer": "no", "text": "I am ill"})
    [second] = people.run("ada", notes, id_)
    assert (first["older"], second["older"]) == (False, False)
    people.change = lambda answer: ({**answer, "notes": older["notes"]} if "notes" in answer
                                    else _lies(people=older["events"][0]["people"])(answer))
    [again] = people.run("ada", notes, id_)
    assert (again["text"], again["older"]) == ("Gladly", True)


def test_another_answer_with_the_number_of_one_that_was_seen_is_said(people):  # noqa: F811
    """The vault tells bob that he has not answered yet, so that his second answer gets the number of his first, and
    has two to show. Mutation: the number alone is remembered: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    _says(people, id_, answer="no", text="I am ill")
    assert [one["older"] for _ in range(2) for one in people.run("ada", NOTES, id_)] == [False, False]
    words = {"answer": "no", "time": -1, "revision": 1, "to": [NINE, END], "text": "I come later", "proposes": None}
    made = _forged(people, "ada", id_, owner="bob", number=1, words=words, copies=0, kind="note")
    people.change = lambda answer: ({**answer, "notes": [{**one, **made} for one in answer["notes"]]}
                                    if "notes" in answer else answer)
    [note] = people.run("ada", NOTES, id_)
    assert (note["text"], note["older"]) == ("I come later", True)
    people.change = None
    [note] = people.run("ada", NOTES, id_)
    assert (note["text"], note["older"]) == ("I am ill", False)


def test_an_event_that_administrators_can_read_from_now_on_is_asked_about_once(people):  # noqa: F811
    people.w.rule("choose_nobody")
    id_ = people.save("ada", people.new("ada", "bob"))
    assert people.read("bob", id_)["doubts"] == []
    people.save("ada", people.draft("ada", id_, readers="server"))
    assert people.read("ada", id_)["doubts"] == [], "they did it themselves"
    work = "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'Between us' }, b))"
    assert _doubts(people.read("bob", id_)) == ["wider"]
    assert _doubts(people.read("bob", id_)) == ["wider"], "until they said yes to it"
    asked = []
    people.do("bob", work, id_, asked=asked)
    people.do("bob", work, id_, asked=asked)
    assert _whats(asked) == ["wider"] and _doubts(people.read("bob", id_)) == []
    # On another device of the organiser's, which saw it before: their own key says that it was them.
    people.page.evaluate("([id]) => { const [name] = [...window.kept.ada.keys()].filter((k) => k.endsWith(id)"
                         " && k.startsWith('event ')); window.kept.ada.set(name, [1, 'x', 0]); }", [id_])
    assert people.read("ada", id_)["doubts"] == []


def test_ones_own_event_the_vault_alone_opens_to_administrators_is_said_and_asked_about(people):  # noqa: F811
    people.w.rule("choose_nobody")
    id_ = people.save("ada", people.new("ada", "bob"))
    words = {**people.read("ada", id_)["words"], "title": "Dinner"}
    made = _forged(people, "ada", id_, owner="ada", number=2, words=words, copies=1)
    people.change = _instead(id_, **made, revision=2, readers="server")
    assert "wider" in _doubts(people.read("ada", id_))
    got = people.run("ada", "desk.readOne(a).then((s) => desk.save(desk.draftOf(s), {}))", id_)
    assert "wider" in _whats(got["asks"])


def test_a_first_event_opens_only_with_the_key_the_page_was_given_for_its_organiser(people):  # noqa: F811
    """The server calls an event ada's that somebody else sealed, and names their key beside it. It would open."""
    id_ = people.save("ada", people.new("ada", "bob"))
    words = {**people.read("ada", id_)["words"], "title": "Come to the side door"}
    people.change = _instead(id_, **_forged(people, "bob", id_, owner="ada", number=1, words=words))
    sheet = people.read("bob", id_)
    assert (sheet["words"], sheet["why"], sheet["sender"]["has"]) == (None, "sender", True)
    assert people.read("bob", id_)["why"] == "sender", "to have been shown it closed makes the key nobody's"
    # Somebody who wants to see it all the same does, and whoever answers it is asked whose key this is.
    seen = people.run("bob", "desk.readOne(a).then((s) => desk.believe(s))", id_)
    assert seen["words"]["title"] == "Come to the side door"
    people.w.rule("choose_nobody")
    people.change = None
    id_ = people.save("ada", people.new("ada", "bob", readers="nobody"))
    assert _doubts(people.read("bob", id_)) == ["sender"], "believed once is not believed of every key"


def test_the_organiser_is_looked_up_once_and_only_while_nothing_is_known_of_them(people):  # noqa: F811
    ids = [people.save("ada", people.new("ada", "bob")) for _ in range(3)]
    asked = []
    people.page.on("request", lambda request: asked.append(request.url.rsplit("/", 1)[-1]))
    people.run("bob", "desk.read(a).then(() => null)", ids)
    assert asked.count("public-keys") == 1
    people.run("bob", "desk.read(a).then(() => null)", ids)
    people.run("ada", "desk.read(a).then(() => null)", ids)
    assert asked.count("public-keys") == 1 and asked.count("read") == 3


def test_an_organiser_who_has_no_key_any_more_cannot_be_checked(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    people.change = lambda got: ({"keys": [{**one, "public_key": None} for one in got["keys"]]}
                                 if isinstance(got, dict) and "keys" in got else got)
    sheet = people.read("bob", id_)
    assert (sheet["why"], sheet["sender"]["has"]) == ("sender", False)


def _later(wrap):
    """The wrap as a newer page makes one, for another kind of key of the same person: another suite, another length."""
    raw = base64.b64decode(wrap)
    return base64.b64encode(raw[:7] + b"\x82" + raw[8:] + bytes(1556)).decode()


OTHER = "ab" * 48


def test_a_key_a_newer_page_wrapped_says_reload_and_never_that_all_is_lost(people):  # noqa: F811
    """The hash beside such a wrap is of another key, so it was called one from before the passphrase was set up anew,
    and its organiser was led to write the event anew."""
    people.w.rule("choose_nobody")
    id_ = people.save("ada", people.new("ada", "bob", readers="nobody"))
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'Late' }, b))", id_)

    def newer(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            event.update(key=_later(event["key"]), key_sha384=OTHER)
            if event.get("list"):
                event["list"].update(key=_later(event["list"]["key"]), key_sha384=OTHER)
        for note in answer.get("notes", []) if isinstance(answer, dict) else []:
            note.update(key=_later(note["key"]), key_sha384=OTHER)
        return answer
    people.change = newer
    assert [people.read(who, id_)["why"] for who in ("ada", "bob")] == ["later", "later"]
    [note] = people.run("ada", "desk.readOne(a).then((s) => desk.notes(s))", id_)
    assert note["why"] == "later"
    got = people.run("ada", "desk.readOne(a).then((s) => desk.save({ ...b, id: s.event.id, base: s }, {}))", id_,
                     people.new("ada", "bob", readers="nobody"))
    assert [(one["what"], one["why"]) for one in got["asks"] if one["what"] == "over"] == [("over", "later")]
    # One that is really of another key says so as before.
    people.change = lambda answer: (_instead(id_, key_sha384=OTHER)(answer))
    assert people.read("bob", id_)["why"] == "no_key"


@pytest.mark.parametrize("how", ["another suite", "another layout"])
def test_a_newer_pages_list_is_not_written_over_without_a_word(people, how):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))

    def newer(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            its = event.get("list")
            if its and how == "another suite":
                its.update(key=_later(its["key"]), key_sha384=OTHER)
            elif its:
                its["key"] = _later(its["key"])
        return answer
    people.change = newer
    sheet = people.read("ada", id_)
    assert sheet["words"] and sheet["list_why"] == "later" and "list_later" in _doubts(sheet)
    got = people.run("ada", "desk.readOne(a).then((s) => desk.save(desk.draftOf(s, { title: 'New' }), {}))", id_)
    assert ("over", "list later") in [(one["what"], one.get("why")) for one in got["asks"]]
    # Cancelling says it to everybody by the vault, and leaves what the newer page wrote.
    done = people.run("ada", "desk.readOne(a).then((s) => desk.cancel(s, {}))", id_)
    assert done["by"] == "vault"


def test_a_newer_pages_own_calendar_is_called_so(people):  # noqa: F811
    people.run("ada", "desk.keepKinds((now) => now)")

    def newer(answer):
        if isinstance(answer, dict) and answer.get("text") and "working_days" in answer:
            answer.update(key=_later(answer["key"]), key_sha384=OTHER)
        return answer
    people.change = newer
    assert people.run("ada", "desk.kinds()")["why"] == "later"


def test_a_series_ends_with_the_last_day_there_is_here(people):  # noqa: F811
    """Its days went on after the year 2199, whose days have no number here: they became the first of January 1970."""
    found = people.page.evaluate("""() => {
        const T = CalendarTime, its = (rule) => { try { return T.ruleDays({ every: 'week', step: 1, days: [1],
            weekStart: 1, ...rule }, '2199-12-16'); } catch (e) { return e.message; } };
        return [its({ count: 4 }), its({ count: 3 }), its({ until: '2199-12-31' }), its({ until: '2200-01-10' })]; }""")
    days = ["2199-12-16", "2199-12-23", "2199-12-30"]
    assert found == ["far", days, days, "end"]


def test_an_organisers_events_under_another_key_are_said_until_somebody_says_yes(people):  # noqa: F811
    first = people.save("ada", people.new("ada", "bob"))
    id_ = people.save("ada", people.new("ada", "bob"))
    assert people.read("bob", first)["doubts"] == []
    words = {**people.read("ada", id_)["words"], "title": "Come to the side door"}
    people.change = _instead(id_, **_forged(people, "bob", id_, owner="ada", number=1, words=words))
    sheet = people.read("bob", id_)
    assert sheet["words"]["title"] == "Come to the side door"
    assert sheet["doubts"] == [{"what": "sender", "people": [people.id["ada"]]}]
    got = people.run("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, {}))", id_)
    assert [(one["what"], one["came"]) for one in got["asks"]] == [("organiser", True)]
    people.change = None

    # The organiser really has another key: it is asked about once, and their older events are no doubt.
    people.new_key("ada")
    later = [people.save("ada", people.new("ada", "bob")) for _ in range(2)]
    assert [_doubts(people.read("bob", one)) for one in later] == [["sender"], ["sender"]]
    asked = []
    for one in later:
        people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))", one, asked=asked)
    assert _whats(asked) == ["organiser"]
    assert [_doubts(people.read("bob", one)) for one in (*later, first)] == [[], [], []]


def test_an_event_from_another_key_than_the_one_somebody_was_invited_with_is_said(people):  # noqa: F811
    people.save("bob", people.new("bob", "ada"))                    # bob said yes to ada's key
    people.new_key("ada")
    id_ = people.save("ada", people.new("ada", "bob"))
    assert _doubts(people.read("bob", id_)) == ["sender"]
