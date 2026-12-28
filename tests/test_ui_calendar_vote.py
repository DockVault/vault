"""UI: the window of a vote (static/js/calendar_vote.js) on the vault's own page and styles, with invented votes. No
server is asked, so a browser is all that is needed."""
import copy

import pytest
from playwright.sync_api import expect

from _calendar_page import at, show_vote, told
from test_ui_calendar_views import opened, pale  # noqa: F401

pytestmark = pytest.mark.ui

SPANS = [[at(f"2027-02-0{day}", a) // 1000, at(f"2027-02-0{day}", b) // 1000, 0] for day, a, b in (
    (2, "09:00", "12:30"), (3, "13:00", "16:30"), (4, "09:00", "12:30"))]
NAMES = {"ana": "Ana Reyes", "ben": "Ben Okafor", "chloe": "Chloe Martin", "david": "David Lindqvist",
         "farid": "Farid Nasser"}
FIRST, SECOND, THIRD = (f"{day} February, {hours}" for day, hours in (
    ("Tue 2", "09:00 to 12:30"), ("Wed 3", "13:00 to 16:30"), ("Thu 4", "09:00 to 12:30")))


def _vote(own=True, **more) -> dict:
    def person(id_, *said):
        return {"id": id_, "name": NAMES[id_], "answers": [
            {"time": span[0], "answer": word, "revision": 1} for span, word in zip(SPANS, said)]}
    return {"organiser": "ana", "own": own, "state": "vote", "asked_revision": 1, "all_day": False,
            "organiser_deleted": False, "people_visible": True,
            "vote_ends": None, "times": SPANS,
            "people": [person("ana"), person("ben", "yes", "yes", "no"), person("chloe", "yes", "no", "no"),
                       person("david", "yes", "maybe", "yes"), person("farid")], **more}


def _row(page, text):
    return page.get_by_role("group", name=text, exact=True)


def _answer(page, text, word):
    return _row(page, text).get_by_role("button", name=word, exact=True)


def test_the_organiser_sees_who_can_when_and_takes_one(opened):  # noqa: F811
    page = opened()
    show_vote(page, _vote())
    expect(page.get_by_text("3 of 4 have voted, as the vault counts them.")).to_be_visible()
    assert page.locator(".cal-vote summary").all_inner_texts() == [
        "4 can, 1 not voted", "2 can, 1 maybe, 1 cannot, 1 not voted", "2 can, 2 cannot, 1 not voted"]
    assert page.locator(".cal-vote-heads .person-avatar").evaluate_all(
        "(all) => all.map((one) => one.dataset.initials)") == ["AR", "BO", "CM", "DL", "FN"]
    assert [len(page.locator(".cal-vote-marks").nth(n).locator(".is-yes svg").all()) for n in range(3)] == [4, 2, 2]
    assert page.locator(".cal-vote-marks").nth(1).locator("span").evaluate_all(
        "(all) => all.map((n) => n.className)") == ["is-yes", "is-yes", "is-no", "is-maybe", "is-open"]
    _row(page, SECOND).locator("summary").click()
    expect(_row(page, SECOND).get_by_text("Can: You, Ben Okafor")).to_be_visible()
    expect(_row(page, SECOND).get_by_text("Not voted: Farid Nasser")).to_be_visible()
    # The marks stand under the initials.
    heads, marks = (page.locator(sel).first.locator("> span").nth(4).bounding_box()
                    for sel in (".cal-vote-heads", ".cal-vote-marks"))
    assert abs(heads["x"] - marks["x"]) < 1
    expect(page.get_by_role("button", name=f"Take {FIRST}")).to_have_text("Take this one")
    page.evaluate("() => { window.answerIn = 300; }")
    page.get_by_role("button", name=f"Take {THIRD}").click()
    expect(page.get_by_role("button", name=f"Take {FIRST}")).to_be_disabled()
    expect(page.get_by_role("button", name=f"Take {FIRST}")).to_be_enabled()
    assert told(page, "take") == [[SPANS[2][0]]]


def test_an_invited_person_votes_with_the_keyboard(opened):  # noqa: F811
    page = opened()
    show_vote(page, _vote(own=False), me="farid")
    assert page.get_by_role("button", name="Take").count() == 0
    page.evaluate("() => { window.answerIn = 2000; }")
    _answer(page, SECOND, "Maybe").focus()
    page.keyboard.press("Enter")
    expect(_answer(page, SECOND, "Maybe")).to_have_attribute("aria-pressed", "true")        # before the server says so
    expect(_answer(page, FIRST, "Maybe")).to_have_attribute("aria-pressed", "false")
    expect(_answer(page, FIRST, "Yes")).to_have_attribute("aria-disabled", "true")
    _answer(page, FIRST, "Yes").click(force=True)                                           # and nothing beside it
    expect(_answer(page, SECOND, "Maybe")).to_have_attribute("aria-pressed", "false")       # saved, not yet set()
    expect(_answer(page, SECOND, "Maybe")).to_have_attribute("aria-disabled", "false")
    assert told(page, "vote") == [[SPANS[1][0], "maybe"]]
    after = _vote(own=False)
    after["people"][4]["answers"] = [{"time": SPANS[1][0], "answer": "maybe", "revision": 1}]
    page.evaluate("(event) => window.vote.set(event)", after)
    expect(_answer(page, SECOND, "Maybe")).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_text("4 of 4 have voted, as the vault counts them.")).to_be_visible()
    _answer(page, SECOND, "Maybe").click()                      # what is so already is not saved again
    page.wait_for_timeout(50)
    assert len(told(page, "vote")) == 1


def test_the_focus_and_what_is_unfolded_stay_when_the_vote_changes(opened):  # noqa: F811
    page = opened()
    show_vote(page, _vote(own=False), me="farid")
    _row(page, THIRD).locator("summary").click()
    _answer(page, SECOND, "No").focus()
    page.evaluate("(event) => window.vote.set(event)", _vote(own=False))
    expect(_answer(page, SECOND, "No")).to_be_focused()
    expect(_row(page, THIRD).locator("details")).to_have_attribute("open", "")
    assert page.locator("details[open]").count() == 1


def test_what_was_not_saved_is_said_and_put_back(opened):  # noqa: F811
    page = opened()
    show_vote(page, _vote(own=False), me="ben")
    page.evaluate("() => { window.refuse = 'This event was changed. Look at it again.'; }")
    _answer(page, THIRD, "Yes").click()
    expect(page.get_by_role("alert").filter(has_text="This event was changed.")).to_be_visible()
    expect(_answer(page, THIRD, "No")).to_have_attribute("aria-pressed", "true")
    page.evaluate("() => { window.refuse = null; }")
    _answer(page, THIRD, "Yes").click()
    expect(page.get_by_text("This event was changed.")).to_have_count(0)


def test_who_is_hidden_is_not_counted_before_the_invited(opened):  # noqa: F811
    page = opened()
    hidden = _vote(own=False, people_visible=False)
    hidden["people"] = [hidden["people"][0], hidden["people"][4]]                   # what the server gives them
    show_vote(page, hidden, me="farid")
    expect(page.get_by_text("The others cannot see who voted.")).to_be_visible()
    assert page.locator(".cal-vote summary").count() == page.locator(".cal-vote-marks").count() == 0
    expect(_answer(page, FIRST, "Yes")).to_be_visible()


@pytest.mark.parametrize("more,says", [
    ({"state": "planned"}, "This vote has ended."), ({"state": "cancelled"}, "This vote has ended."),
    ({"organiser_deleted": True}, "The organiser's account was deleted.")])
def test_a_vote_that_is_over_takes_nothing(opened, more, says):  # noqa: F811
    page = opened()
    for own, me in ((True, "ana"), (False, "ben")):
        show_vote(page, _vote(own=own, **more), me=me)
        expect(page.get_by_text(says)).to_be_visible()
        assert page.locator(".cal-vote button").count() == 0


def test_a_time_that_has_passed_can_be_neither_taken_nor_voted_on(opened):  # noqa: F811
    page = opened()
    show_vote(page, _vote(), now="2027-02-02T10:00")
    assert page.locator(".cal-vote button").count() == 2
    expect(_row(page, FIRST).get_by_text("Has passed")).to_be_visible()


def test_until_when_one_should_vote_is_said_and_ends_nothing(opened):  # noqa: F811
    page = opened()
    ends = at("2027-02-01", "18:00") // 1000
    show_vote(page, _vote(own=False, vote_ends=ends), me="farid", now="2027-01-30T10:00")
    expect(page.get_by_text("Please vote by Mon 1 February, 18:00.")).to_be_visible()
    show_vote(page, _vote(own=False, vote_ends=ends), me="farid", now="2027-02-01T18:00")
    expect(page.get_by_text("Votes were asked for by Mon 1 February, 18:00. You can still vote")).to_be_visible()
    expect(_answer(page, FIRST, "Yes")).to_be_enabled()
    show_vote(page, _vote(vote_ends=ends), now="2027-02-01T19:00")
    expect(page.get_by_text("Votes were asked for by Mon 1 February, 18:00. Take a time now.")).to_be_visible()
    show_vote(page, _vote(vote_ends=ends), now="2027-01-30T10:00")
    expect(page.get_by_text("They are asked to vote by Mon 1 February, 18:00.")).to_be_visible()
    for none in ({"vote_ends": None}, {"vote_ends": ends, "state": "planned"}):
        show_vote(page, _vote(**none))
        expect(page.locator(".cal-vote-until")).to_be_hidden()


def test_whole_days_midnight_and_many_people(opened):  # noqa: F811
    page = opened()
    day = 86400
    first = at("2027-02-02", "00:00", "UTC") // 1000
    many = _vote(all_day=True, times=[[first, first + day, 0], [first + 7 * day, first + 9 * day, 0]])
    many["people"] += [{"id": f"p{n}", "name": f"Person {n}", "answers": []} for n in range(30)]
    show_vote(page, many)
    expect(_row(page, "Tue 2 February")).to_be_visible()
    expect(_row(page, "Tue 9 February to Wed 10 February")).to_be_visible()
    assert page.locator(".cal-vote-marks").count() == 0         # no room for 35: they are named below each time
    late = copy.deepcopy(_vote())
    late["times"] = [[at("2027-02-02", "22:00") // 1000, at("2027-02-03", "01:00") // 1000, 0]]
    show_vote(page, late)
    expect(_row(page, "Tue 2 February, 22:00 to Wed 3 February, 01:00")).to_be_visible()


LOOK = """() => {
    const box = document.querySelector('.cal-vote');
    const seen = (n) => n.checkVisibility() && n.getBoundingClientRect().width > 1;
    const cut = [...box.querySelectorAll('button, p, b, summary')]
        .filter((n) => seen(n) && n.scrollWidth > n.clientWidth + 1 && n.clientWidth).map((n) => n.textContent);
    const small = innerWidth > 700 ? [] : [...box.querySelectorAll('button, summary')]
        .filter((n) => n.getBoundingClientRect().height < 40).map((n) => n.textContent.slice(0, 20));
    return { sideways: document.documentElement.scrollWidth - innerWidth, cut, small };
}"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("width,height", [(360, 640), (390, 844), (768, 1024), (1280, 860), (1920, 1080)])
def test_on_every_screen(opened, skin, width, height):  # noqa: F811
    page = opened(width, height)
    for own, me in ((True, "ana"), (False, "ben")):
        show_vote(page, _vote(own=own), me=me, skin=skin)
        page.locator(".cal-vote summary").first.click()
        assert page.evaluate(LOOK) == {"sideways": 0, "cut": [], "small": []}, me


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_every_word_can_be_read_here_too(opened, skin, theme):  # noqa: F811
    page = opened(color_scheme=theme)
    show_vote(page, _vote(own=False), me="ben", skin=skin, theme=theme)
    page.locator(".cal-vote summary").first.click()
    assert pale(page) == []
