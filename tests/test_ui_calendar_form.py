"""The form an event is written in (static/js/calendar_form.js), by itself in a page: what it keeps of an event that is
changed, what it says is wrong, and answers of the server that come late or in another order.
"""
import re

import pytest

from _calendar_page import ROOT, at

pytestmark = [pytest.mark.ui]

SCRIPTS = ("people.js", "calendar_time.js", "calendar_icons.js", "calendar_views.js", "calendar_form.js")
BOB = "b-bob"
START = {"title": "Lunch", "people": [], "readers": None,
         "when": [{"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}]}
MOUNT = """([start, more]) => {
    const root = document.createElement('div');
    document.body.replaceChildren(root);
    window.edited = 0;
    window.waiting = [];                    // [what was asked, how it is answered]
    const later = (what) => new Promise((answer) => { window.waiting.push([what, answer]); });
    window.form = CalendarForm.mount(root, {
        start, me: { id: 'a-me', name: 'ada' }, zone: 'Europe/Athens',
        habits: { minutes: 60, pause: 0 }, mine: null, names: new Map([['b-bob', 'bob'], ['c-cyd', 'cyd']]),
        readers: { proposed: 'nobody', choices: [
            { readers: 'server', line: 'The people in it and the vault', more: 'One' },
            { readers: 'nobody', line: 'Only the people in it', more: 'Two' }] },
        search: later, busy: later, find: () => {}, edited: () => { window.edited += 1; }, ...more,
    });
}"""


@pytest.fixture()
def form(page):
    page.route("**/*", lambda route: route.fulfill(body="<!DOCTYPE html><html><body></body></html>",
                                                   content_type="text/html"))
    page.goto("https://form.test/")
    for name in SCRIPTS:
        page.add_script_tag(path=str(ROOT / "static/js" / name))

    def mount(start=None, **more):
        page.evaluate(MOUNT, [{**START, **(start or {})}, more])
        return page
    mount.draft = lambda: page.evaluate("() => { const got = window.form.draft(); return got.draft || got; }")
    return mount


@pytest.mark.parametrize("answer, state", [
    (None, "unknown"), ({"shown": False}, "unknown"), ({"shown": True}, "free"),
    ({"shown": True, "busy": [[9, 11]]}, "busy"), ({"shown": True, "busy": [[8, 10]]}, "free"),
    ({"shown": True, "busy": [[12, 13]]}, "free"), ({"shown": True, "busy": [[11, 12]]}, "busy"),
    ({"shown": True, "maybe": [[11, 12]]}, "maybe"), ({"shown": True, "maybe": [[9, 12]], "busy": [[9, 12]]}, "busy"),
    ({"shown": True, "busy_days": [[0, 24]]}, "busy"), ({"shown": True, "busy_days": [[24, 48]]}, "free"),
    ({"shown": True, "maybe_days": [[0, 24]]}, "maybe"),
])
def test_whether_somebody_is_free_from_ten_to_twelve(form, answer, state):
    """Hours of 1 March 2027 in UTC."""
    page, day = form(), 1_803_859_200
    for name in ("busy", "maybe", "busy_days", "maybe_days"):
        if answer and name in answer:
            answer = {**answer, name: [[day + hour * 3600 for hour in one] for one in answer[name]]}
    got = page.evaluate("""([answer, from, to]) => CalendarForm.stateOf(answer, { from, to, zone: 'UTC' })""",
                        [answer, (day + 10 * 3600) * 1000, (day + 12 * 3600) * 1000])
    assert got == state


def test_a_rule_this_form_does_not_offer_is_shown_in_words_and_kept(form):
    rule = {"every": "week", "step": 3, "days": [1, 3], "weekStart": 1, "count": 6}
    when = {**START["when"][0], "rule": rule, "without": ["2027-03-03", "2027-03-22"]}
    page = form({"when": [when]})
    assert "3 weeks" in page.get_by_label("Repeat", exact=True).evaluate("(one) => one.selectedOptions[0].text")
    assert form.draft()["when"] == [when]
    # A day later the series has other days: only what is left out of them is kept.
    page.get_by_label("Day", exact=True).fill("2027-03-03")
    page.get_by_label("Day", exact=True).blur()
    [got] = form.draft()["when"]
    assert (got["day"], got["without"]) == ("2027-03-03", ["2027-03-03", "2027-03-22"])
    page.get_by_label("Repeat", exact=True).select_option("day")
    [got] = form.draft()["when"]
    assert got["without"] == ["2027-03-03"] and got["rule"]["every"] == "day"


def test_an_event_over_several_days_keeps_its_length_and_ends_after_it_begins(form):
    page = form({"when": [{**START["when"][0], "minutes": 3 * 1440}]})
    assert form.draft()["when"][0]["minutes"] == 3 * 1440
    page.get_by_label("Last day", exact=True).fill("2027-02-27")
    assert form.draft() == {"says": "It ends before it begins."}
    page = form({"when": [{"day": "2027-03-01", "days": 2, "allDay": True}]})
    page.get_by_label("Last day", exact=True).fill("2027-02-27")
    assert form.draft() == {"says": "It ends before it begins."}


def test_ending_early_is_offered_for_hours_and_not_for_whole_days(form):
    page = form({"when": [{"day": "2027-03-01", "clock": "09:00"}]}, habits={"pause": 5, "minutes": 60})
    assert form.draft()["when"][0]["minutes"] == 55, "as long as they like it, less the end"
    early = page.get_by_label("9:00 AM to 10:00 AM, ends 5 minutes early")
    assert early.is_visible() and early.is_checked()
    page.get_by_label("Whole days", exact=True).check()
    assert not page.get_by_label(re.compile("minutes early")).is_visible()


@pytest.mark.parametrize("clock, minutes, typed, ticked", [
    ("09:00", 55, "10:00", True), ("09:00", 60, "10:00", False), ("23:00", 55, "00:00", True),
    ("09:00", 50, "09:50", False), ("09:05", 55, "10:00", False), ("09:00", 5, "09:05", False)])
def test_an_event_that_ends_early_is_shown_with_the_end_it_was_planned_with(form, clock, minutes, typed, ticked):
    page = form({"when": [{**START["when"][0], "clock": clock, "minutes": minutes}]}, habits={"pause": 5, "minutes": 60})
    assert page.get_by_label("To", exact=True).input_value() == typed
    assert page.get_by_label(re.compile("minutes early")).is_checked() is ticked
    assert form.draft()["when"][0]["minutes"] == minutes, "opened and saved, it lasts as long as before"


def test_what_is_typed_is_what_the_event_gets(form):
    page = form({"when": [{"day": "2027-03-01", "clock": "09:00"}]})
    page.get_by_label("To", exact=True).fill("11:00")
    page.get_by_label("Title").click()
    assert form.draft()["when"][0]["minutes"] == 120
    assert not page.get_by_label(re.compile("minutes early")).is_visible(), "nobody asked for that"


def test_the_times_of_a_vote_are_in_order_and_one_can_be_taken_out(form):
    page = form()
    times = [at("2027-03-0" + day, "09:00") for day in "312"]
    page.evaluate("(times) => window.form.setVote(times, 45)", times)
    assert [(one["day"], one["minutes"]) for one in form.draft()["when"]] == [
        ("2027-03-01", 45), ("2027-03-02", 45), ("2027-03-03", 45)]
    outs = page.get_by_role("button", name="out of the vote")
    outs.nth(1).click()
    assert [one["day"] for one in form.draft()["when"]] == ["2027-03-01", "2027-03-03"]
    outs.first.click()
    assert [one["day"] for one in form.draft()["when"]] == ["2027-03-03"] and outs.count() == 0


def test_days_are_written_with_their_names(form):
    """An event over midnight says so as soon as its form is there."""
    late = {**START["when"][0], "clock": "23:00", "minutes": 120}
    page = form({"when": [late]})
    assert page.get_by_text("It ends on Tuesday, March 2.").is_visible()
    page.evaluate("(times) => window.form.setVote(times, 45)", [at("2027-03-03", "09:00")])
    assert page.get_by_text("Athens time.").is_visible()
    assert page.locator(".cal-votes").inner_text().split() == ["Wednesday,", "March", "3,", "9:00", "AM"]


def test_a_button_pressed_right_after_writing_still_does_what_it_says(form):
    """Leaving the title draws the form again between the press and its release: what did not change stays the very same
    buttons, words and choices, or the press is lost (in Safari even for the words of a button alone)."""
    page = form({"people": [BOB, "c-cyd"]})
    page.evaluate("(times) => window.form.setVote(times, 45)", [at(f"2027-03-0{n}", "09:00") for n in (1, 2, 3)])
    nodes = """() => { const now = [...document.querySelectorAll('.cal-people *, .cal-votes *, option')];
        const was = window.was || now; window.was = now;
        return [now.length, now.length === was.length && now.every((node, i) => node === was[i])]; }"""
    many, _same = page.evaluate(nodes)
    assert many > 20
    for n, name in enumerate(("Take bob out", re.compile("^Take Tuesday, March 2,.* out of the vote"))):
        title = page.get_by_label("Title")
        title.press_sequentially(f"{n}")
        title.blur()
        assert page.evaluate(nodes) == [many, True]
        title.press_sequentially("x")
        page.get_by_role("button", name=name).click()
        assert page.get_by_role("button", name=name).count() == 0
        many, _same = page.evaluate(nodes)


def test_who_can_open_it_is_what_the_event_says_and_not_what_a_new_one_starts_with(form):
    form({"readers": "server"})
    assert form.draft()["readers"] == "server"
    page = form()
    assert form.draft()["readers"] == "nobody"
    said, more = page.locator(".cal-opens p > span").last, page.get_by_label("Who can open this?", exact=True)
    assert said.inner_text() == "Only you can read it." and not more.is_visible()
    page.evaluate("() => window.form.join([{ id: 'b-bob', name: 'bob' }])")
    assert said.inner_text() == "Only the people in it."
    page.get_by_role("button", name="Change who can open this").click()
    more.select_option("server")
    assert said.inner_text() == "The people in it and the vault." and page.get_by_text("One", exact=True).is_visible()
    # Where the vault has decided there is nothing to change, and still something to read.
    page = form(readers={"proposed": "server", "choices": [{"readers": "server", "line": "All of them", "more": "Two"}]})
    assert not page.get_by_text("Two", exact=True).is_visible()
    page.get_by_role("button", name="More about who can open this").click()
    assert page.get_by_text("Two", exact=True).is_visible() and more.count() == 0


def test_what_the_invited_may_do_is_asked_once_somebody_is(form):
    page = form()
    ticks = [page.get_by_label("Show everybody who is invited"), page.get_by_label("People may suggest another time")]
    find = page.get_by_role("button", name="Find a time when everybody can")
    page.get_by_role("button", name="More options").click()
    assert [one.is_visible() for one in (*ticks, find)] == [False, False, False]
    page = form({"people": [BOB]})
    assert find.is_visible()
    page.get_by_role("button", name="More options").click()
    assert [tick.is_visible() for tick in ticks] == [True, True]


def test_the_form_begins_with_what_everybody_fills_in(form):
    """In that order. The list of people grows, so nothing that everybody fills in stands below it."""
    page = form()
    rest = [page.get_by_label(name, exact=True) for name in ("Description", "Remind me", "Others see me as")]
    first = [page.get_by_label(name, exact=True) for name in ("Title", "Day", "From", "Whole days", "Place", "People")]
    more = page.get_by_role("button", name="More options")
    y = [one.bounding_box()["y"] for one in (*first, page.locator(".cal-opens"), more)]
    assert y == sorted(y) and not any(one.is_visible() for one in rest)
    assert page.locator(".cal-people li").count() == 0, "nobody is invited: no list of oneself"
    repeat = page.get_by_label("Repeat", exact=True)
    day = page.get_by_label("Whole days").bounding_box()
    its = repeat.bounding_box()
    assert its["x"] > day["x"] and its["y"] < day["y"] + day["height"] and its["y"] + its["height"] > day["y"]
    assert page.get_by_text("Description, reminder and more", exact=True).is_visible()
    assert more.get_attribute("aria-expanded") == "false"
    more.click()
    assert all(one.is_visible() for one in rest)
    fewer = page.get_by_role("button", name="Fewer options")
    assert fewer.get_attribute("aria-expanded") == "true"
    assert not page.get_by_text("Description, reminder and more", exact=True).is_visible()
    fewer.click()
    assert not any(one.is_visible() for one in rest)


@pytest.mark.parametrize("start, mine", [
    ({"text": "Bring the plan"}, None), ({"people_visible": False}, None), ({"may_propose": False}, None),
    ({"months": [202703, 202703]}, None), ({}, {"shows_as": "free", "reminder_minutes": None}),
    ({}, {"shows_as": "busy", "reminder_minutes": 0})])
def test_the_rest_is_open_where_something_in_it_is_set(form, start, mine):
    assert form(start, mine=mine).get_by_role("button", name="Fewer options").is_visible()


def test_a_whole_day_without_a_reminder_says_so_and_opens_nothing(form):
    """Mutations: the line by the button does not say it; the rest opens: each caught."""
    quiet = "You are not reminded of this yet. Description, reminder and more"
    for told in (True, False):
        page = form(habits={"pause": 0, "minutes": 60, "told": told})
        assert not page.get_by_text(quiet, exact=True).is_visible()
        page.get_by_label("Whole days").check()
        assert page.get_by_text(quiet, exact=True).is_visible() is not told
        assert not page.get_by_label("Description", exact=True).is_visible()
        page.get_by_label("Whole days").uncheck()
        assert not page.get_by_text(quiet, exact=True).is_visible()


def test_a_whole_day_is_reminded_of_at_an_hour(form):
    """A reminder counts back from when the person begins to work. Mutations: the minutes of an event with a clock are
    offered; what was chosen for it is lost: each caught."""
    page = form(habits={"pause": 0, "minutes": 60, "told": True, "from": 540})
    page.get_by_role("button", name="More options").click()
    remind = page.get_by_label("Remind me")
    clock = remind.locator("option").all_inner_texts()
    remind.select_option("60")
    page.get_by_label("Whole days").check()
    texts = remind.locator("option").all_inner_texts()
    assert texts == ["As in my settings", "Not at all", "On the day at 9:00 AM", "The day before at 9:00 AM",
                     "A week before at 9:00 AM", "On the day at 8:00 AM"]
    assert remind.input_value() == "60"
    page.get_by_label("Whole days").uncheck()
    assert remind.locator("option").all_inner_texts() == clock and remind.input_value() == "60"
    # Counted over midnight it is the day before.
    page = form({"when": [{"day": "2027-03-01", "days": 1, "allDay": True}]},
                mine={"shows_as": "busy", "reminder_minutes": 600},
                habits={"pause": 0, "minutes": 60, "told": True, "from": 540})
    assert remind.evaluate("(one) => one.selectedOptions[0].text") == "The day before at 11:00 PM"


def test_beside_a_date_stands_its_day(form):
    page = form()
    says = page.locator(".cal-weekday")
    assert says.first.inner_text() == "Monday"
    page.get_by_label("Day", exact=True).fill("2027-03-02")
    page.get_by_label("Day", exact=True).blur()
    assert says.first.inner_text() == "Tuesday"
    assert page.get_by_label("Day", exact=True).evaluate(
        "(one) => document.getElementById(one.getAttribute('aria-describedby')).textContent") == "Tuesday"
    page.get_by_label("Whole days").check()
    page.get_by_label("Last day", exact=True).fill("2027-03-05")
    page.get_by_label("Last day", exact=True).blur()
    assert says.last.inner_text() == "Friday"


@pytest.mark.parametrize("day, every, until, said", [
    ("2027-03-01", "week", "2028-02-29", "Every Monday until February 29, 2028"),
    ("2027-03-03", "week", "2028-03-02", "Every Wednesday until March 2, 2028"),
    ("2028-02-29", "month", "2029-02-28", None), ("2027-03-01", "year", "2037-02-28", None)])
def test_a_series_gets_an_end_that_is_said_and_can_be_changed(form, day, every, until, said):
    """Mutations: it is not said; it stays where the day is another one; one the person chose moves: each caught."""
    page = form({"when": [{**START["when"][0], "day": "2027-04-01"}]})
    page.get_by_label("Repeat", exact=True).select_option(every)
    page.get_by_label("Day", exact=True).fill(day)
    page.get_by_label("Day", exact=True).blur()
    assert form.draft()["when"][0]["rule"]["until"] == until
    ends = page.get_by_label("It ends")
    assert not ends.is_visible() and not page.get_by_label("Last day of the series").is_visible()
    if said:
        assert page.locator(".cal-ends span").inner_text() == said
    page.get_by_role("button", name="Change when the series ends").click()
    assert ends.evaluate("(one) => one === document.activeElement")
    last = page.get_by_label("Last day of the series")
    assert last.input_value() == until
    last.fill("2028-12-24")
    page.get_by_label("Day", exact=True).fill("2028-03-06")
    page.get_by_label("Day", exact=True).blur()
    assert form.draft()["when"][0]["rule"]["until"] == "2028-12-24"


def test_who_is_in_it_stands_above_the_names_that_are_found(form):
    """Mutations: nothing is said of one letter; that there are more is not said; the full name is left out: each
    caught."""
    page = form({"people": [BOB]}, busy=None)
    search = page.get_by_placeholder("A name")
    search.fill("a")
    page.get_by_text("Type at least 2 letters.", exact=True).wait_for()
    assert page.evaluate("() => window.waiting.length") == 0
    search.fill("al")
    _asked(page, 1)
    page.evaluate("""() => window.waiting[0][1](Array.from({ length: 12 },
        (_, n) => ({ id: `n${n}`, name: `al${n}`, full_name: `Alma ${n}` })))""")
    page.get_by_text("There are more. Write more of the name.", exact=True).wait_for()
    assert page.locator(".person-row").count() == 8
    assert page.locator(".person-row", has_text="al3").locator(".person-row-sub").inner_text() == "Alma 3"
    y = [page.locator(one).first.bounding_box()["y"]
         for one in (".cal-people li", "[placeholder='A name']", ".person-found")]
    assert y == sorted(y)
    page.get_by_role("option", name="al3").click()
    assert page.locator(".cal-people li", has_text="al3").count() == 1 and page.locator(".person-row").count() == 0


def test_a_long_list_of_people_is_opened_by_a_press(form):
    names = [f"p{n:02}" for n in range(16)]

    def with_(count):
        return form({"people": names[:count]}, names=[[name, name] for name in names])
    page = with_(16)
    shown = page.locator(".cal-people li:visible")
    others = page.locator(".cal-others")
    assert shown.count() == 5 and others.inner_text() == "and 12 more"          # with oneself: 17
    page.wait_for_function("() => window.waiting.length")
    page.evaluate("""() => { const [[what, answer]] = window.waiting.slice(-1);
        answer(what.people.map((id, n) => ({ id, shown: true, busy: n > 13 ? [[0, 4e9]] : [] }))); }""")
    page.wait_for_function("() => document.querySelector('.cal-others').textContent === 'and 12 more, 2 of them busy'")
    others.click()
    assert shown.count() == 17 and not others.is_visible()
    assert page.evaluate("() => document.activeElement.getAttribute('aria-label')") == "Take p04 out"
    # One too many is shown: the line that says so would be as long.
    assert with_(5).locator(".cal-people li:visible").count() == 6 and not others.is_visible()


@pytest.mark.parametrize("day, said", [
    (1, "1st"), (2, "2nd"), (3, "3rd"), (4, "4th"), (11, "11th"), (12, "12th"), (13, "13th"), (21, "21st"), (22, "22nd"),
    (23, "23rd"), (30, "30th"), (31, "31st")])
def test_the_day_of_the_month_is_written_as_one_says_it(form, day, said):
    page = form()
    assert page.evaluate("(on) => CalendarForm.repeatText({ every: 'month', step: 1, on, count: 3 })", day) == (
        f"Every month on the {said}, 3 times")


def test_when_one_is_reminded_is_said_with_the_time_of_the_setting(form):
    for minutes, said in ((10, "10 minutes before (my setting)"), (-1, "Not at all (my setting)"),
                          (25, "25 minutes before (my setting)")):
        page = form(habits={"pause": 0, "minutes": 60, "remind": minutes})
        page.get_by_role("button", name="More options").click()
        assert page.get_by_label("Remind me").locator("option").first.inner_text() == said
    assert page.get_by_role("group", name="Only for you").get_by_label("Remind me").count() == 1


def test_a_time_this_page_cannot_work_with_is_handed_back_as_it_was(form):
    odd = [{**START["when"][0], "zone": "Mars/Olympus"}]
    form({"when": odd}, strange=True)
    assert form.draft()["when"] == odd


def _found(page):
    return page.locator(".person-row-name").all_inner_texts()


def _asked(page, n):
    page.wait_for_function("(n) => window.waiting.length === n", arg=n)


def test_names_that_come_late_do_not_take_the_place_of_newer_ones(form):
    page = form({"people": [BOB]}, busy=None)
    search = page.get_by_placeholder("A name")
    before = page.evaluate("() => window.edited")
    search.fill("bo")
    _asked(page, 1)
    search.fill("cy")
    _asked(page, 2)
    page.evaluate("() => window.waiting[1][1]([{ id: 'c-cyd', name: 'cyd' }])")
    page.wait_for_selector(".person-row")
    page.evaluate("() => window.waiting[0][1]([{ id: 'x', name: 'boris' }])")
    page.evaluate("() => new Promise((done) => setTimeout(done))")
    assert _found(page) == ["cyd"]
    assert page.evaluate("() => window.edited") == before, "a name that is looked for is no change"
    # Whoever is in it already, and the person themself, are not offered.
    search.fill("everybody")
    _asked(page, 3)
    page.evaluate("""() => window.waiting[2][1]([{ id: 'a-me', name: 'ada' }, { id: 'b-bob', name: 'bob' },
        { id: 'd', name: 'dan' }])""")
    page.wait_for_function("() => document.querySelector('.person-row').textContent.includes('dan')")
    assert _found(page) == ["dan"]


def test_an_answer_about_an_earlier_time_is_not_shown_for_this_one(form):
    page = form({"people": [BOB]})
    _asked(page, 1)
    page.get_by_label("From", exact=True).fill("13:00")
    page.get_by_label("From", exact=True).blur()
    _asked(page, 2)
    state = page.locator(".cal-person", has_text="bob").locator(".cal-state")
    page.evaluate("() => window.waiting[1][1]([{ id: 'b-bob', shown: true }])")
    page.wait_for_function("() => document.querySelector('.cal-people').textContent.includes('Free')")
    page.evaluate("() => window.waiting[0][1]([{ id: 'b-bob', shown: false }])")
    page.evaluate("() => new Promise((done) => setTimeout(done))")
    assert state.inner_text() == "Free"


def test_the_people_stand_by_name_whatever_order_they_came_in(form):
    for people in ([BOB, "c-cyd"], ["c-cyd", BOB]):
        page = form({"people": people})
        assert [one.split()[0] for one in page.locator(".cal-who").all_inner_texts()
                if one.split()[0] in ("bob", "cyd")] == ["bob", "cyd"]


def test_the_browser_is_told_to_keep_nothing_that_is_typed(form):
    """A field's text goes to the browser's disk with the tab otherwise, and stays there after a sign-out.
    Mutations: the fields do not say so; the text's area is not handed over: each caught."""
    page = form()
    page.evaluate("() => { window.told = []; window.DockVaultTab = { notKept: (area) => window.told.push(area) }; }")
    page.evaluate(MOUNT, [START, {}])
    kept = page.evaluate("""() => [...document.querySelectorAll('input:not([type="checkbox"], [type="radio"])')]
        .filter((one) => one.autocomplete !== 'off').map((one) => one.ariaLabel || one.placeholder)""")
    assert kept == []
    assert page.evaluate("""() => { const all = [...document.querySelectorAll('textarea')];
        return all.length === 1 && told.length === 1 && told[0] === all[0]; }""")
