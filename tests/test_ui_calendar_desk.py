"""UI: what the calendar's page does with events (static/js/calendar_desk.js), for several people at once against the
calendar's real routes: what it opens, what it says does not agree, what it asks before it saves, and what it does when
an answer never comes. tests/_calendar_people.py makes the pages."""
import json

import pytest

from _calendar_people import Failed, at, people, plain, r, w, world  # noqa: F401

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
    assert [one["id"] for one in asked[0]["people"]] == [people.id["bob"]], "nothing is lost for whoever has no key"
    _requests(people)
    sheet = people.read("eve", id_)
    assert (sheet["by"], sheet["words"]["title"]) == ("vault", "Lunch")
    assert people.read("bob", id_)["by"] == "key"
    paths = [path for _method, path in _requests(people, "bob")]
    assert "/calendar/keys" not in paths, "the vault is not asked for what one's own key opens"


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
    assert _doubts(people.read("bob", id_)) == [what]
    if what == "readers":
        assert _failed(people.do, "bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes' }, b))",
                       id_).why == "readers", "no note is written where the two do not agree on who can open it"
        assert _failed(people.save, "ada", people.draft("ada", id_)).why == "readers"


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
    assert [one["id"] for ask in asked if ask["what"] == "keys" for one in ask["people"]] == [people.id["eve"]]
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


# ---- answers that never come ----

@pytest.mark.parametrize("when", ["after", "before"])
def test_a_save_without_an_answer_is_looked_for_before_it_is_sent_again(people, when):  # noqa: F811
    draft = people.new("ada", "bob")
    said = people.yes(people.run("ada", "desk.save(a, {})", draft)["asks"])
    people.lose = when
    if when == "after":
        assert people.run("ada", "desk.save(a, b)", draft, said) == {"id": draft["id"]}
    else:
        assert _failed(people.run, "ada", "desk.save(a, b)", draft, said).status is None
        assert people.run("ada", "desk.save(a, b)", draft, said) == {"id": draft["id"]}
    assert people.read("ada", draft["id"])["event"]["revision"] == 1
    writes = [one for one in people.answers if one[2] == "/calendar/events"]
    assert len(writes) == 1


def test_what_was_changed_after_a_save_without_an_answer_is_not_lost(people):  # noqa: F811
    draft = people.new("ada", "bob")
    said = people.yes(people.run("ada", "desk.save(a, {})", draft)["asks"])
    people.lose = "both"
    assert _failed(people.run, "ada", "desk.save(a, b)", draft, said).why == "unknown"
    assert people.save("ada", {**draft, "title": "Dinner"}) == draft["id"]
    sheet = people.read("bob", draft["id"])
    assert (sheet["words"]["title"], sheet["event"]["revision"]) == ("Dinner", 2)


def test_an_answer_that_got_none_is_looked_for(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    work = "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'late' }, b))"
    people.lose = "after"
    assert people.do("bob", work, id_) == {"id": id_}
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


def test_a_key_is_given_later_without_a_new_state(people):  # noqa: F811
    id_ = people.run("ada", "desk.save(a, { keys: { [b]: null } })", people.new("ada", "bob"), people.id["bob"])["id"]
    asked = []
    people.do("ada", "desk.readOne(a).then((s) => desk.giveKeys(s, [b], c))", id_, people.id["bob"], asked=asked)
    assert _whats(asked) == ["keys"]
    sheet = people.read("bob", id_)
    assert (sheet["by"], sheet["event"]["revision"]) == ("key", 1)
    ours = people.read("ada", id_)
    assert ours["doubts"] == [] and ours["list"][people.id["bob"]]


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
