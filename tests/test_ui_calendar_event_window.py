"""How the window of an event is laid out, in a browser: what it is and when stands together at the top, then what waits
for whoever looks at it, what is written in it, who is in it, what is for this person alone, and who can read it, with
what can be done in a foot that stays in sight.

What each part does is tests/test_ui_calendar_window.py's.
"""
import re

import pytest
from _calendar_page import at
from _calendar_people import plain, r, w, world  # noqa: F401
from playwright.sync_api import expect
from test_ui_calendar_window import ANSWER, DAY, _dress, people, win  # noqa: F401

from app.core.models import CalendarAnswer, User

pytestmark = [pytest.mark.ui]

TEXT = "Please bring the figures of your team."
AROUND = """(box) => { const top = (what) => { const one = what instanceof Element ? what : box.querySelector(what);
        return one && one.checkVisibility() ? one.getBoundingClientRect().top : null; };
    const heading = (text) => [...box.querySelectorAll('h4')].find((one) => one.textContent === text);
    return { title: top('.modal-header h3'), when: top('.cal-when'), place: top('.cal-place'), turn: top('.cal-turn'),
        text: top('.cal-text'), people: top(heading('People')), mine: top(heading('Only for you')),
        readers: top('.cal-readers'), foot: top('.modal-footer') }; }"""


def _suggest(people, name, id_, clock, until, answer="no", text=""):  # noqa: F811
    people.do(name, ANSWER, id_, {"answer": answer, "text": text,
                                  "proposes": [at(DAY, clock) // 1000, at(DAY, until) // 1000]})


@pytest.mark.parametrize("size", [(1280, 900), (390, 844)], ids=["on a screen", "on a phone"])
@pytest.mark.parametrize("name", ["ada", "bob"], ids=["the organiser", "somebody invited"])
def test_an_event_is_read_from_what_it_is_to_who_can_read_it(win, people, name, size):  # noqa: F811
    """Mutations: the answer stands in the foot again, who can read it above what is for this person alone, and the
    text behind the people: each caught."""
    win.page.set_viewport_size({"width": size[0], "height": size[1]})
    id_ = people.save("ada", people.new("ada", "bob", place="Room 2", text=TEXT))
    if name == "ada":
        _suggest(people, "bob", id_, "14:00", "15:00")
    win.open(name, id_)
    expect(win.box.locator(".cal-turn")).to_be_visible()
    if name == "ada":
        expect(win.box.get_by_role("button", name="Take this time")).to_be_visible()
    tops = win.box.evaluate(AROUND)
    assert None not in tops.values(), tops
    order = [tops[one] for one in ("title", "when", "place", "turn", "text", "people", "mine", "readers")]
    assert order == sorted(order) and len(set(order)) == len(order), tops
    # The foot stands still at the lower edge, whatever is above it, and has everything that can be done.
    foot, paper = (win.box.locator(one).bounding_box() for one in (".modal-footer", ".modal-content"))
    assert abs(foot["y"] + foot["height"] - paper["y"] - paper["height"]) <= 1
    does = ["Cancel event", "Edit"] if name == "ada" else ["Leave this event"]
    assert win.box.locator(".modal-footer button").all_inner_texts() == does


@pytest.mark.parametrize("skin", ["v2", "v1"], ids=["the look of today", "the classic look"])
def test_when_it_is_belongs_to_the_title_and_is_larger_than_the_rest(win, people, skin):  # noqa: F811
    """No line stands between them until something is scrolled below the title. Mutations: the line is always there, or
    never: each caught."""
    _dress(win, skin)
    win.open("bob", people.save("ada", people.new("ada", "bob", place="Room 2", text="A line\n" * 40)))
    look = """(one) => { const its = getComputedStyle(one);
        return [parseFloat(its.fontSize), its.borderBottomColor]; }"""
    line = win.box.locator(".modal-header")
    assert line.evaluate(look)[1] == "rgba(0, 0, 0, 0)"
    assert win.box.locator(".cal-when").evaluate(look)[0] > win.box.locator(".cal-place").evaluate(look)[0]
    win.box.locator(".modal-content").evaluate("(one) => { one.scrollTop = 200; }")
    expect(win.box.locator(".modal-content")).to_have_class(re.compile("is-scrolled"))
    assert line.evaluate(look)[1] != "rgba(0, 0, 0, 0)"


def test_only_what_waits_for_this_person_stands_in_the_tint(win, people):  # noqa: F811
    """Mutations: an answer that was given keeps the tint, and what is over still asks for one: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    turn, answer = win.box.locator(".cal-turn"), win.box.locator(".cal-answer")
    win.open("ada", id_)
    expect(turn).to_be_hidden()                                 # nothing waits for the organiser
    expect(win.box.locator(".modal-footer .btn-primary")).to_have_text("Edit")
    win.open("bob", id_)
    expect(turn).to_contain_text("Will you come?")
    win.press("Yes")
    expect(answer).to_contain_text("You said yes.")
    expect(turn).to_have_count(0)
    win.now = at("2027-04-01", "12:00")
    win.open("cyd", id_)
    expect(answer).to_contain_text("You did not answer.")
    expect(turn).to_have_count(0)


def test_each_suggested_time_is_a_row_of_its_own_in_the_same_box(win, people):  # noqa: F811
    """Whose it is, which time, and what can be done with it, and none of that among the people. Mutations: the buttons
    stand in the list, and the second suggestion is not shown: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "dan"))
    _suggest(people, "bob", id_, "14:30", "15:30", text="I have a customer until two")
    _suggest(people, "cyd", id_, "16:00", "17:00", answer="maybe")
    people.do("dan", ANSWER, id_, {"answer": "yes"})
    win.open("ada", id_)
    rows = win.box.locator(".cal-suggested > li")
    expect(rows).to_have_count(2)
    keep = f"Keep {win.clock('09:00')} to {win.clock('10:00')}"
    for row, name, clock in zip(rows.all(), ("bob", "cyd"), ("14:30", "16:00"), strict=True):
        expect(row).to_contain_text(name)
        expect(row.locator("p")).to_contain_text(win.clock(clock))
        take, stay = (row.get_by_role("button", name=one, exact=True) for one in ("Take this time", keep))
        # Whoever hears the page hears whose time it is with each of them.
        for one in (take, stay):
            expect(one).to_have_accessible_description(re.compile(f"{name} suggests .*{win.clock(clock)}"))
    crowd = win.box.get_by_role("list", name="People")
    expect(crowd.get_by_role("button", name=re.compile("time|Keep"))).to_have_count(0)
    expect(crowd.get_by_role("listitem").filter(has_text="bob")).to_contain_text("“I have a customer until two”")
    # What waits comes first, and changing the event second.
    expect(win.box.locator(".modal-footer .btn-primary")).to_have_count(0)


def test_a_time_of_two_days_is_kept_in_words_that_name_no_clock(win, people):  # noqa: F811
    """Its two clocks alone would read as one evening. Mutation: they are named always: caught."""
    id_ = people.save("ada", people.new("ada", "bob", when=[
        {"day": DAY, "clock": "23:00", "minutes": 120, "zone": "Europe/Athens"}]))
    _suggest(people, "bob", id_, "20:00", "22:00")
    win.open("ada", id_)
    expect(win.box.locator(".cal-suggested").get_by_role("button", name="Keep the time")).to_be_visible()


def test_an_answer_is_a_sign_and_a_word_and_what_they_say_stands_once_in_one_line(win, people):  # noqa: F811
    """Mutations: the colour alone tells yes from no, and who has not answered is not counted: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "dan", "eve"))
    for name, answer in (("bob", "yes"), ("cyd", "maybe"), ("dan", "no")):
        people.do(name, ANSWER, id_, {"answer": answer})
    win.open("ada", id_)
    expect(win.box.locator(".cal-heading")).to_have_text("People1 yes, 1 maybe, 1 no, 1 not answered yet")
    colours = set()
    for name, word, sign in (("bob", "Yes", "#i-check"), ("cyd", "Maybe", None), ("dan", "No", "#i-x"),
                             ("eve", "Not answered", None)):
        state = win.box.locator(".cal-person", has_text=name).locator(".cal-state")
        expect(state).to_have_text(word)
        if sign:
            expect(state.locator("use")).to_have_attribute("href", sign)
        else:
            expect(state.locator("i")).to_have_count(1 if name == "cyd" else 0)
        colours.add(state.evaluate("(one) => getComputedStyle(one).color"))
    assert len(colours) == 4


CROWD = """([name, more]) => { const real = window.desks[name];
    window.desks[name] = Object.freeze({ ...real, readOne: async (id) => { const sheet = await real.readOne(id);
        const others = Array.from({ length: more }, (_one, n) => ({ id: `00000000-0000-4000-8000-${String(n)
            .padStart(12, '0')}`, name: `person-${String(n).padStart(2, '0')}`, answers: [] }));
        return { ...sheet, event: { ...sheet.event, people: [...sheet.event.people, ...others] } }; } }); }"""


def test_of_many_people_the_first_eight_are_shown_and_all_with_one_press(win, people):  # noqa: F811
    """They stay shown when the event is another one meanwhile. Mutations: all at once, they fold again with the next
    drawing, and the focus goes nowhere: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.page.evaluate(CROWD, ["ada", 10])
    win.open("ada", id_)
    rows = win.box.get_by_role("list", name="People").get_by_role("listitem")
    expect(rows).to_have_count(8)
    expect(win.box.locator(".cal-counts")).to_have_text("11 not answered yet")
    win.press("Show all 12")
    expect(rows).to_have_count(12)
    expect(rows.nth(8)).to_be_focused()
    expect(win.box.get_by_role("button", name=re.compile("^Show all"))).to_have_count(0)
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    win.hears("bob says Yes.")
    expect(rows).to_have_count(12)
    expect(rows.nth(8)).to_be_focused()                         # the list was drawn anew
    # One alone is not put behind a press.
    other = people.save("cyd", people.new("cyd", "bob"))
    win.page.evaluate(CROWD, ["cyd", 7])
    win.open("cyd", other)
    expect(rows).to_have_count(9)


def test_of_many_people_whoever_wrote_something_or_is_in_doubt_is_shown_at_once(win, people):  # noqa: F811
    """Behind the press nobody would look for a note, or for a warning. Mutations: only the first eight are shown, the
    rows of a note or of a warning alone: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "dan"))
    win.page.evaluate(CROWD, ["ada", 20])
    with people.w.factory() as db:                              # they stand at the end of the list now
        for name in ("bob", "cyd", "dan"):
            db.get(User, getattr(people.w, name)).username = f"z-{name}"
        db.commit()
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "Ten minutes late"})
    people.do("cyd", ANSWER, id_, {"answer": "no"})
    people.do("dan", ANSWER, id_, {"answer": "yes"})
    with people.w.factory() as db:
        db.query(CalendarAnswer).filter(CalendarAnswer.user_id == people.w.cyd).update({"answer": "yes"})
        db.commit()
    win.open("ada", id_)
    rows = win.box.get_by_role("list", name="People").get_by_role("listitem")
    expect(rows.filter(has_text="z-bob")).to_contain_text("Ten minutes late")
    expect(rows.filter(has_text="z-cyd")).to_contain_text("The note with it says something else.")
    expect(rows.filter(has_text="z-dan")).to_have_count(0)
    expect(rows).to_have_count(10)
    win.press("Show all 24")
    expect(rows).to_have_count(24)
    expect(rows.nth(8)).to_be_focused()                         # the first that was not there
    assert [name[:5] for name in rows.locator(".person-name").all_inner_texts()[-3:]] == ["z-bob", "z-cyd", "z-dan"]


def test_a_hidden_list_says_so_and_counts_nobody(win, people):  # noqa: F811
    """What the others do not see they do not see counted either. Mutation: the counts are written for everybody:
    caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", people_visible=False))
    people.do("cyd", ANSWER, id_, {"answer": "yes"})
    win.open("bob", id_)
    win.says("The organiser does not show who is invited.")
    rows = win.box.get_by_role("list", name="People").get_by_role("listitem")
    expect(rows).to_have_count(2)
    expect(win.box.locator(".cal-counts")).to_be_empty()
    win.open("ada", id_)
    expect(rows).to_have_count(3)
    expect(win.box.locator(".cal-counts")).to_have_text("1 yes, 1 not answered yet")


def test_the_list_of_a_cancelled_event_is_not_taken_for_everybody(win, people):  # noqa: F811
    """Whoever was invited sees the organiser and themselves in it, and that this is not all. Mutation: it is said of an
    event that takes place alone: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", people_visible=False))
    people.run("ada", "desk.readOne(a).then((sheet) => desk.cancel(sheet))", id_)
    win.open("bob", id_)
    expect(win.box.get_by_role("list", name="People").get_by_role("listitem")).to_have_count(2)
    win.says("The organiser does not show who is invited.")
    win.open("ada", id_)
    expect(win.box.get_by_role("list", name="People").get_by_role("listitem")).to_have_count(3)
    expect(win.box.locator(".modal-body")).not_to_contain_text("cannot see who is invited")


@pytest.mark.parametrize("skin", ["v2", "v1"], ids=["the look of today", "the classic look"])
@pytest.mark.parametrize("theme", ["dark", "light"])
def test_what_is_for_one_person_alone_stands_on_a_ground_of_its_own(win, people, skin, theme):  # noqa: F811
    _dress(win, skin)
    win.page.evaluate("(theme) => { document.documentElement.dataset.theme = theme; }", theme)
    win.open("bob", people.save("ada", people.new("ada", "bob")))
    ground = "(one) => getComputedStyle(one).backgroundColor"
    mine = win.box.locator(".cal-ground", has=win.page.get_by_role("group", name="Only for you"))
    papers = {win.box.locator(".modal-content").evaluate(ground), "rgba(0, 0, 0, 0)"}
    assert mine.evaluate(ground) not in papers
    assert win.box.locator(".cal-turn").evaluate(ground) not in {*papers, mine.evaluate(ground)}


def test_who_can_read_it_is_changed_from_its_line_where_that_is_allowed(win, people):  # noqa: F811
    """The line opens the form at that choice. Mutations: everybody has the button, and the form begins at the title:
    each caught."""
    id_ = people.save("ada", people.new("ada", "bob", readers="server"))
    line = win.box.locator(".cal-readers")
    win.open("bob", id_)
    expect(line).to_have_text("Administrators can read it.")
    win.open("ada", id_)
    expect(line).to_contain_text("Administrators can read it.")
    line.get_by_role("button", name="Change who can read it").click()
    win.title("Edit event")
    who = win.box.get_by_label("Who can open this?")
    expect(who).to_be_focused()
    expect(who).to_have_value("server")
    expect(who).to_be_in_viewport()
    # Opened by its button, the form begins at the title and shows the choice only when it is asked for.
    win.page.keyboard.press("Escape")
    win.press("Edit")
    expect(win.box.get_by_label("Title")).to_be_focused()
    expect(who).to_be_hidden()


def test_who_can_read_it_is_only_oneself_alone_and_nothing_to_change_without_a_choice(win, people):  # noqa: F811
    """Mutations: the line speaks of people who are not there, and the button opens a form with nothing to choose: each
    caught."""
    alone, two = people.save("ada", people.new("ada")), people.save("ada", people.new("ada", "bob"))
    line = win.box.locator(".cal-readers")
    win.open("ada", alone)
    expect(line).to_contain_text("Only you can read it.")
    win.open("ada", two)
    expect(line).to_contain_text("Only the people invited can read it.")
    expect(line.get_by_role("button")).to_have_count(1)
    people.w.rule("nobody")
    win.open("ada", two)
    expect(line).to_have_text("Only the people invited can read it.")


def test_a_vote_names_no_time_as_the_one_of_the_event(win, people):  # noqa: F811
    """Mutation: the first of its times stands under the title as if it were chosen: caught."""
    id_ = people.save("ada", people.new("ada", "bob", state="vote", when=[
        {"day": DAY, "clock": clock, "minutes": 60, "zone": "Europe/Athens"} for clock in ("09:00", "11:00")]))
    win.open("bob", id_)
    expect(win.box.locator(".cal-when")).to_have_text("The time is not decided yet.")
    expect(win.box.locator(".cal-turn .cal-vote")).to_be_visible()
    expect(win.box.locator(".cal-turn .cal-question")).to_have_text("When can you come?")
    row = win.box.locator(".cal-person", has_text="bob")
    expect(row.locator(".cal-state")).to_have_text("Not voted yet")
    people.do("bob", ANSWER, id_, {"answer": "yes", "time": at(DAY, "09:00") // 1000})
    win.hears()
    expect(row.locator(".cal-state")).to_have_text("Voted")
    expect(win.box.locator(".cal-turn")).to_have_count(0)
    expect(win.box.locator(".cal-part .cal-vote")).to_be_visible()
    expect(win.box.get_by_text("When can you come?")).to_have_count(0)
    # Whoever asked chooses one of the times first, and changes the event second.
    win.open("ada", id_)
    expect(win.box.locator(".cal-turn")).to_have_count(0)
    expect(win.box.locator(".modal-footer .btn-primary")).to_have_count(0)


# Of each time that is voted on: the lines its day and hours take, and what stands on something else or outside.
LINES = """(box) => {
    const paper = box.querySelector('.modal-content');
    const at = (one) => one.getBoundingClientRect();
    const seen = (one) => one && one.checkVisibility();
    const words = (one) => { const range = document.createRange(); range.selectNodeContents(one); return range; };
    const lines = (one) => {
        const texts = document.createTreeWalker(one, NodeFilter.SHOW_TEXT), ends = new Set();
        while (texts.nextNode()) for (const its of words(texts.currentNode).getClientRects()) {
            ends.add(Math.round(its.bottom));
        }
        return ends.size;
    };
    return { sideways: paper.scrollWidth - paper.clientWidth, width: at(paper).width,
        rows: [...box.querySelectorAll('.cal-vote-time')].map((row) => {
            const time = row.querySelector('b');
            const parts = [time, row.querySelector('.cal-vote-marks'), row.querySelector(':scope > .btn'),
                row.querySelector('.cal-vote-answers')].filter(seen);
            const on = (a, b) => at(a).left < at(b).right - .5 && at(b).left < at(a).right - .5
                && at(a).top < at(b).bottom - .5 && at(b).top < at(a).bottom - .5;
            const button = row.querySelector(':scope > .btn'), marks = row.querySelector('.cal-vote-marks');
            return { text: time.textContent, parts: parts.length, lines: lines(time),
                whole: [...time.children].length > 0 && [...time.children].every((one) => lines(one) === 1),
                below: Boolean(seen(marks)) && at(marks).top >= at(row.querySelector('.cal-vote-what')).bottom,
                over: parts.some((a, i) => parts.some((b, j) => i < j && on(a, b))),
                out: parts.some((one) => at(one).right > at(row).right + .5 || at(one).left < at(row).left - .5),
                spare: seen(button) ? Math.round(at(button).width - words(button).getBoundingClientRect().width) : 0 };
        }) };
}"""


@pytest.mark.parametrize("skin", ["v2", "v1"], ids=["the look of today", "the classic look"])
@pytest.mark.parametrize("width", [1440, 1024, 768, 390])
def test_the_times_of_a_vote_are_read_at_a_glance_however_many_people_are_asked(win, people, width, skin):  # noqa: F811
    """A day with its hours takes one line, and two where it ends on another day or on a phone, for whoever takes one of
    the times and for whoever votes. With seven people it took eleven lines, and the button the half of the window.
    Mutations: the window stays as wide as a form, who can stands beside the time also where there is no room for it,
    and a time is broken wherever its line ends: each caught."""
    _dress(win, skin)
    win.page.set_viewport_size({"width": width, "height": 900})
    when = [{"day": day, "clock": clock, "minutes": minutes, "zone": "Europe/Athens"} for day, clock, minutes in (
        ("2027-09-29", "10:00", 150), ("2027-09-29", "22:00", 180), ("2027-10-04", "10:00", 90))]
    id_ = people.save("ada", people.new("ada", "bob", state="vote", when=when))
    win.page.evaluate("() => { window.two = { ...window.desks }; }")
    for name in ("ada", "bob"):
        for many in (2, 3, 4, 5, 6, 7, 8, 12):
            win.page.evaluate("() => { window.desks = { ...window.two }; }")
            win.page.evaluate(CROWD, [name, many - 2])
            win.open(name, id_)
            expect(win.box.locator(".cal-vote-time")).to_have_count(3)
            got, wide = win.box.evaluate(LINES), width > 760
            told = (name, many, got["sideways"], got["width"], *map(str, got["rows"]))
            assert got["sideways"] <= 0, told
            marks = win.box.locator(".cal-vote-time").first.locator(".cal-vote-marks > span")
            assert marks.count() == (many if many <= 8 else 0), told
            for row in got["rows"]:
                assert row["lines"] <= (2 if " to Thu" in row["text"] or not wide else 1), told
                assert row["whole"] and not row["over"] and not row["out"], told
                assert width < 1024 or not row["below"], told       # who can stands in the line of the time
                # What is pressed is as wide as its words, and on a phone as wide as the window.
                assert row["spare"] < 60 if wide else row["parts"] == 2, told
            if wide and many <= 8:
                heads, under = (win.box.locator(one).first.locator("> span").nth(many - 1).bounding_box()
                                for one in (".cal-vote-heads", ".cal-vote-marks"))
                assert abs(heads["x"] - under["x"]) < 1, told


@pytest.mark.parametrize("skin", ["v2", "v1"], ids=["the look of today", "the classic look"])
def test_on_a_phone_the_window_is_the_whole_page(win, people, skin):  # noqa: F811
    """Mutation: a sheet that leaves a strip of the page behind it: caught."""
    _dress(win, skin)
    win.page.set_viewport_size({"width": 390, "height": 844})
    win.open("bob", people.save("ada", people.new("ada", "bob")))
    paper = win.box.locator(".modal-content")
    its = paper.bounding_box()
    assert (its["x"], its["y"], its["width"], round(its["height"])) == (0, 0, 390, 844)
    assert paper.evaluate("(one) => getComputedStyle(one).borderRadius") == "0px"
    foot = win.box.locator(".modal-footer").bounding_box()
    assert abs(foot["y"] + foot["height"] - 844) <= 1


def test_a_note_is_written_after_one_press_and_stays_open_with_what_is_in_it(win, people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    field = win.box.get_by_label("A note for the organiser (optional)")
    expect(field).to_be_hidden()
    win.press("Add a note")
    expect(field).to_be_focused()
    expect(win.box.get_by_role("button", name="Add a note")).to_be_hidden()
    field.fill("Ten minutes late")
    people.save("ada", people.draft("ada", id_, place="Room 9"))
    win.hears("ada changed the place.")
    expect(field).to_have_value("Ten minutes late")
    expect(field).to_be_visible()


def test_what_was_written_with_another_time_is_in_sight_before_it_goes_with_an_answer(win, people):  # noqa: F811
    """It was refused because the event changed meanwhile, and the next press on an answer sends it. Mutation: the field
    is shown only where it was opened: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.press("Another time")
    win.box.get_by_label("Day", exact=True).fill("2027-03-02")
    field = win.box.get_by_label("A note for the organiser (optional)")
    field.fill("I am at the doctor")
    people.save("ada", people.draft("ada", id_, place="Room 9"))
    win.press("Suggest it")
    expect(win.box.locator(".cal-news")).not_to_be_empty()
    expect(field).to_have_value("I am at the doctor")
    expect(field).to_be_visible()
    expect(win.box.get_by_role("button", name="Add a note")).to_be_hidden()
