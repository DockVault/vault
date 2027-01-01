"""UI: the window that finds a time (static/js/calendar_find.js) on the vault's own page and styles, with invented
answers. No server is asked, so a browser is all that is needed."""
import re

import pytest
from playwright.sync_api import expect

from _calendar_page import at, show_find, told
from test_ui_calendar_views import opened, pale  # noqa: F401

pytestmark = pytest.mark.ui

HABITS = {"shown": True, "busy": [], "maybe": [], "busy_days": [], "maybe_days": [], "working_days": 31,
          "work_from": 540, "work_to": 1020, "zone": "Europe/Athens"}
PEOPLE = [{"id": "ana", "name": "Ana Reyes"}, {"id": "ben", "name": "Ben Okafor"},
          {"id": "chloe", "name": "Chloe Martin"}, {"id": "farid", "name": "Farid Nasser"}]


def _span(a, b, day="2027-01-21"):
    return [at(day, a) // 1000, at(day, b) // 1000]


ANSWERS = {"ana": {**HABITS, "busy": [_span("09:00", "09:30"), _span("10:30", "12:00")]},
           "ben": {**HABITS, "busy": [_span("12:00", "14:30")], "maybe": [_span("15:30", "16:30")]},
           "chloe": {**HABITS, "busy": [_span("11:00", "12:00"), _span("16:00", "17:00")], "zone": "Europe/Lisbon"},
           "farid": {"shown": False}}


def _offers(page):
    return page.locator(".cal-find-offer")


def _lane(page, name):
    return page.get_by_role("img", name=name)


def _day(page):
    return page.locator(".cal-find").get_by_label("Day")


def _verdict(page):
    return page.locator(".cal-find-verdict")


def test_it_asks_for_two_weeks_and_offers_the_soonest(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    expect(_offers(page)).to_have_text(["Thu 14:30", "Fri 11:00", "Fri 13:00", "Thu 12:00, all but one"])
    assert told(page, "ask") == [[{"people": ["ana", "ben", "chloe", "farid"],
                                   "from": at("2027-01-21", "00:00") // 1000, "to": at("2027-02-04", "00:00") // 1000}]]
    expect(_offers(page).first).to_have_attribute("aria-pressed", "true")
    expect(_verdict(page)).to_have_text("Everybody whose times can be seen is free.")
    expect(page.get_by_text("You see when somebody is busy, never with what.")).to_be_visible()
    page.get_by_role("button", name="Take Thu 14:30").click()
    assert told(page, "take") == [[{"at": at("2027-01-21", "14:30"), "minutes": 55}]]
    page.get_by_role("button", name="Ask for votes instead").click()
    assert told(page, "vote")[0][0][0] == at("2027-01-21", "14:30") and len(told(page, "vote")[0][0]) == 4


def test_more_times_are_an_hour_apart_and_can_all_be_voted_on(opened):  # noqa: F811
    """Mutations: the focus is lost with the button; the vote is asked for the first ones alone: each caught."""
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    expect(_offers(page)).to_have_count(4)
    more = page.get_by_role("button", name="More times")
    more.click()
    expect(more).to_have_count(0)
    said = _offers(page).all_inner_texts()
    assert len(said) == 10
    assert {"Thu 14:30", "Fri 11:00", "Fri 12:00", "Fri 13:00", "Thu 12:00, all but one"} < set(said)
    focused = page.evaluate("() => document.activeElement.textContent")
    assert focused in said and focused not in ("Thu 14:30", "Fri 11:00", "Fri 13:00", "Thu 12:00, all but one")
    expect(page.get_by_role("button", name="Take Thu 14:30")).to_be_enabled()       # what was chosen stays
    page.get_by_role("button", name="Ask for votes instead").click()
    [[times, *_]] = told(page, "vote")
    assert len(times) == 10 and times == sorted(times)
    # Where there are no more, there is no button.
    show_find(page, PEOPLE[:1], {"ana": {**HABITS, "busy": [
        _span("09:00", "16:00"), [at("2027-01-22", "00:00") // 1000, at("2027-02-04", "00:00") // 1000]]}})
    expect(_offers(page)).to_have_text(["Thu 16:00"])
    expect(more).to_have_count(0)


def test_the_picture_stands_where_the_times_are_and_says_them_in_words(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    expect(_lane(page, "Ben Okafor")).to_have_attribute("aria-label", (
        "Ben Okafor: outside working hours 08:00 to 09:00, busy 12:00 to 14:30, maybe busy 15:30 to 16:30, "
        "outside working hours 17:00 to 18:00"))
    lane = _lane(page, "Ben Okafor").bounding_box()
    block = _lane(page, "Ben Okafor").locator(".cal-find-busy").bounding_box()
    hour = lane["width"] / 10                                   # 08:00 to 18:00
    assert abs(block["x"] - lane["x"] - 4 * hour) < 2 and abs(block["width"] - 2.5 * hour) < 2
    nine = page.locator(".cal-find-hours span").first.bounding_box()
    assert nine["width"] > 20 and abs(nine["x"] + nine["width"] / 2 - lane["x"] - hour) < 2
    knob = page.get_by_role("slider").bounding_box()
    assert abs(knob["x"] - lane["x"] - 6.5 * hour) < 3 and abs(knob["width"] - 55 / 60 * hour) < 3
    assert page.locator(".cal-find-who small").all_inner_texts() == ["You", "Athens", "Lisbon, 2 h earlier",
                                                                     "Cannot be seen"]
    expect(_lane(page, "Farid Nasser")).to_have_attribute(
        "aria-label", "Farid Nasser: when they are busy cannot be seen")


def test_with_the_keyboard_and_with_a_click(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    slider = page.get_by_role("slider")
    slider.focus()
    page.keyboard.press("ArrowRight")
    expect(slider).to_be_focused()
    expect(slider).to_have_attribute("aria-valuetext", "Thu 14:45 to 15:40")
    expect(_verdict(page)).to_have_text("Maybe busy: Ben Okafor.")
    page.keyboard.press("Home")
    expect(slider).to_have_attribute("aria-valuetext", "Thu 08:00 to 08:55")
    expect(_verdict(page)).to_have_text(
        "Everybody whose times can be seen is free. Outside working hours: You, Ben Okafor and 1 more.")
    page.keyboard.press("ArrowLeft")
    expect(slider).to_have_attribute("aria-valuetext", "Thu 08:00 to 08:55")
    page.keyboard.press("End")
    page.keyboard.press("ArrowRight")
    expect(slider).to_have_attribute("aria-valuetext", "Thu 17:00 to 17:55")
    box = page.locator(".cal-find-over").bounding_box()
    page.mouse.click(box["x"] + box["width"] * .31, box["y"] + 20)
    expect(slider).to_have_attribute("aria-valuetext", "Thu 11:00 to 11:55")
    expect(slider).to_be_focused()
    expect(_verdict(page)).to_have_text("Busy: You and Chloe Martin.")
    _offers(page).nth(1).focus()
    page.keyboard.press("Enter")
    expect(_offers(page).nth(1)).to_be_focused()
    expect(_day(page)).to_have_value("2027-01-22")
    expect(page.get_by_role("button", name="Take Fri 11:00")).to_be_enabled()


def test_what_somebody_chose_stays_when_the_length_or_the_people_change(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    page.get_by_label("How long").select_option("120")
    expect(_offers(page).first).to_have_text("Fri 11:00")       # nothing was chosen by hand yet
    expect(page.get_by_role("button", name="Take Fri 11:00")).to_be_visible()
    page.get_by_role("slider").press("ArrowRight")
    page.get_by_label("How long").select_option("25")
    expect(page.get_by_role("button", name="Take Fri 11:15")).to_be_visible()
    page.evaluate("(people) => window.find.people(people)", PEOPLE[:2])
    expect(page.locator(".cal-find-who")).to_have_count(2)
    expect(_verdict(page)).to_have_text("Everybody is free.")
    expect(page.get_by_role("button", name="Take Fri 11:15")).to_be_visible()
    page.get_by_label("Only working hours").uncheck()
    expect(_lane(page, "Ana Reyes")).to_have_attribute(         # the whole day is shown then
        "aria-label", "Ana Reyes: outside working hours 00:00 to 09:00, outside working hours 17:00 to 00:00")


def test_the_word_on_the_button_is_replaced_only_by_another_one(opened):  # noqa: F811
    """Safari forgets a press on a button whose text is replaced while it is held down."""
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    page.get_by_role("slider").press("ArrowRight")               # chosen by hand, so it stays
    take = page.get_by_role("button", name=re.compile("^Take [A-Z]"))
    take.evaluate("(button) => { window.word = button.firstChild; }")
    page.get_by_label("How long").select_option("25")
    assert take.evaluate("(button) => button.firstChild === window.word")


def test_another_day_is_asked_for_only_where_it_is_not_known(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    expect(_offers(page)).to_have_count(4)
    _day(page).fill("2027-02-03")
    expect(page.get_by_role("button", name="Take Wed 14:30")).to_be_visible()
    assert len(told(page, "ask")) == 1
    _day(page).fill("2027-02-04")
    expect(page.get_by_role("button", name="Take Thu 14:30")).to_be_enabled()
    assert [one[0]["from"] for one in told(page, "ask")[1:]] == [at("2027-02-04", "00:00") // 1000]
    _day(page).fill("2027-01-02")                 # before today
    expect(_day(page)).to_have_value("2027-02-04")
    show_find(page, PEOPLE, ANSWERS, day="2027-01-02")
    expect(_day(page)).to_have_attribute("min", "2027-01-20")
    assert told(page, "ask")[0][0]["from"] == at("2027-01-20", "00:00") // 1000


def test_a_time_that_has_passed_cannot_be_taken(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, ANSWERS, now="2027-01-21T10:07")
    expect(_offers(page).first).to_have_text("Thu 14:30")
    page.get_by_role("slider").press("Home")
    expect(_verdict(page)).to_contain_text("This time has passed.")
    expect(page.get_by_role("button", name="Take Thu 08:00")).to_be_disabled()


def test_what_the_server_does_not_say_is_said_and_can_be_asked_again(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, "Too many questions. Try again in a few minutes.")
    expect(page.get_by_text("Too many questions. Try again in a few minutes.")).to_be_visible()
    expect(page.get_by_role("button", name="Take this time")).to_be_disabled()
    expect(page.get_by_role("button", name="Ask for votes instead")).to_be_disabled()
    expect(page.locator(".cal-find-over [role=slider]")).to_be_hidden()
    page.evaluate("(a) => { window.answers = a; }", ANSWERS)
    page.get_by_role("button", name="Try again").click()
    expect(_offers(page)).to_have_count(4)


def test_an_old_answer_never_goes_over_a_newer_one(opened):  # noqa: F811
    page = opened()
    show_find(page, PEOPLE, ANSWERS)
    expect(_offers(page)).to_have_count(4)
    page.evaluate("""([one, two]) => {
        window.answerIn = 300; window.find.people(one);
        window.answerIn = 5; window.find.people(two);
    }""", [PEOPLE, PEOPLE[:1]])
    expect(_verdict(page)).to_have_text("Everybody is free.")
    page.wait_for_timeout(400)
    expect(_verdict(page)).to_have_text("Everybody is free.")
    expect(page.locator(".cal-find-who")).to_have_count(1)
    # And while it is asked, nothing can be taken, also not what was chosen by hand.
    page.get_by_role("slider").press("ArrowRight")
    expect(page.get_by_role("button", name="Take Thu")).to_be_enabled()
    page.evaluate("(people) => { window.answerIn = 1500; window.find.people(people); }", PEOPLE)
    expect(page.get_by_role("button", name="Take this time")).to_be_disabled()
    expect(page.get_by_role("button", name="Take Thu")).to_be_enabled()


def test_the_clock_is_the_one_this_browser_has(opened):  # noqa: F811
    page = opened(360, 640, locale="en-US")
    show_find(page, PEOPLE, ANSWERS)
    expect(page.get_by_role("button", name="Take Thu 2:30 PM")).to_be_visible()
    expect(page.get_by_role("slider")).to_have_attribute("aria-valuetext", "Thu 2:30 PM to 3:25 PM")
    expect(page.locator(".cal-find-hours span").first).to_have_text("9 AM")
    for working in (True, False):
        show_find(page, PEOPLE, ANSWERS, working=working)
        assert page.evaluate(LOOK) == {"sideways": 0, "cut": [], "close": 0, "small": []}, working


def test_when_nothing_suits_it_says_so(opened):  # noqa: F811
    page = opened()
    never = {**HABITS, "busy": [[at("2027-01-20", "00:00") // 1000, at("2027-02-10", "00:00") // 1000]]}
    show_find(page, PEOPLE[:1], {"ana": HABITS, "ben": never})
    expect(page.get_by_role("button", name="Take Thu 09:00")).to_be_enabled()
    page.evaluate("(people) => window.find.people(people)", PEOPLE[:2])
    expect(page.get_by_text("No time suits everybody from 21 January to 3 February.")).to_be_visible()
    expect(page.get_by_role("button", name="Take this time")).to_be_disabled()
    _day(page).fill("2027-01-25")                 # but one can still be chosen by hand
    expect(_verdict(page)).to_have_text("Busy: Ben Okafor.")


LOOK = """() => {
    const box = document.querySelector('.cal-find');
    const seen = (n) => n.checkVisibility() && n.getBoundingClientRect().width > 1;
    const cut = [...box.querySelectorAll('button, label, p, .cal-find-who *')]
        .filter((n) => seen(n) && n.scrollWidth > n.clientWidth + 1 && n.clientWidth).map((n) => n.textContent);
    const hours = [...box.querySelectorAll('.cal-find-hours span')].filter((n) => n.checkVisibility())
        .map((n) => n.getBoundingClientRect());
    const close = hours.filter((r, i) => r.height > 24 || (i && r.left < hours[i - 1].right + 4)).length;
    const small = innerWidth > 700 ? [] : [...box.querySelectorAll('button, select, input[type=date], .cal-find-check')]
        .filter((n) => n.getBoundingClientRect().height < 40).map((n) => n.textContent.slice(0, 20));
    return { sideways: document.documentElement.scrollWidth - innerWidth, cut, close, small };
}"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("width,height", [(360, 640), (390, 844), (768, 1024), (1280, 860), (1920, 1080)])
def test_on_every_screen(opened, skin, width, height):  # noqa: F811
    page = opened(width, height)
    for working in (True, False):
        show_find(page, PEOPLE, ANSWERS, skin=skin, working=working)
        expect(_verdict(page)).not_to_have_text("")
        assert page.evaluate(LOOK) == {"sideways": 0, "cut": [], "close": 0, "small": []}, working


# Each name of the list: its text, its title, whether it is cut, and the two letters at each place where a line ends.
NAMES = """() => [...document.querySelectorAll('.cal-find-who .person-name')].map((name) => {
    const walk = document.createTreeWalker(name, NodeFilter.SHOW_TEXT), letters = [];
    while (walk.nextNode()) for (let i = 0; i < walk.currentNode.length; i += 1) {
        const r = document.createRange();
        r.setStart(walk.currentNode, i);
        r.setEnd(walk.currentNode, i + 1);
        letters.push([r.toString(), r.getBoundingClientRect().top]);
    }
    return {text: name.textContent, title: name.closest('[title]').title, cut: name.scrollWidth > name.clientWidth,
            breaks: letters.slice(1).map((l, i) => (l[1] > letters[i][1] + 4 ? letters[i][0] + l[0] : ''))
                .filter(Boolean)};
})"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_a_name_goes_on_below_after_a_dot_and_never_in_the_middle_of_a_word(opened, skin):  # noqa: F811
    """On a phone "mara.lindq" and "vist" stood there. Mutations: the name without its places to break, and one that may
    break anywhere: each caught."""
    page = opened(390, 844)
    names = ["mara.lindqvist", "ines.carvalho", "tomas.reinholt", "noor.haddad", "samuel.adeyemi", "ben",
             "konstantinopolitanidis", "j.konstantinopolitanidis"]
    show_find(page, [{"id": n, "name": n} for n in names], {n: HABITS for n in names}, skin=skin, me="mara.lindqvist")
    expect(page.locator(".cal-find-who")).to_have_count(len(names))
    seen = page.evaluate(NAMES)
    assert [s["text"] for s in seen] == [s["title"] for s in seen] == names
    assert [s["breaks"] for s in seen] == [[".l"], [".c"], [".r"], [".h"], [".a"], [], [], [".k"]]
    assert [s["cut"] for s in seen] == [n.endswith("konstantinopolitanidis") for n in names]
    page.set_viewport_size({"width": 1280, "height": 860})
    assert not any(s["breaks"] or s["cut"] for s in page.evaluate(NAMES))


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_every_word_can_be_read_here_too(opened, skin, theme):  # noqa: F811
    page = opened(color_scheme=theme)
    show_find(page, PEOPLE, ANSWERS, skin=skin, theme=theme)
    expect(_offers(page)).to_have_count(4)
    assert pale(page) == []
