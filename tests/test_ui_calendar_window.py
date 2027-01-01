"""The event window (static/js/calendar_window.js, static/js/calendar_form.js) in a browser, against the calendar's real
routes: writing an event, answering it, changing one time of a series or the rest of it, cancelling, leaving, and what
is asked before a key is used for the first time or something is lost.

Everybody's page is the same browser page (tests/_calendar_people.py): ``win.open("bob", ...)`` opens a window as Bob.
"""
import re
import uuid

import pytest
from _calendar_page import _answer as page_files
from _calendar_page import at
from _calendar_people import ROOT, Failed, People, at_desks, pair, plain, r, w, world  # noqa: F401
from _held_clock import hold_page
from playwright.sync_api import expect
from test_host_accounts import _insert, _person

from app.core import calendar as cal
from app.core import calendar_gone, calendar_read, calendar_settings, readers

MORE = ("static/js/people.js", "static/js/dialogs.js", "static/js/calendar_icons.js", "static/js/calendar_views.js",
        "static/js/calendar_find.js",
        "static/js/calendar_vote.js", "static/js/calendar_form.js", "static/js/calendar_kinds.js",
        "static/js/calendar_habits.js", "static/js/calendar_files.js", "static/js/calendar_bring.js",
        "static/js/calendar_waits.js",
        "static/js/calendar_window.js")
OPEN = """async ([name, id, who, what, readers, now, habits]) => {
    window.saved = [];
    window.corner = [];
    window.unlocked = 0;
    const events = CalendarWindow.make({
        desk: window.desks[name], me: { id, name }, zone: 'Europe/Athens', readers, now: () => now,
        habits: { minutes: 60, pause: 0, from: 540, to: 1020, working: true, ...habits },
        search: async (text) => Object.entries(who).filter(([one]) => one.includes(text.toLowerCase()))
            .map(([one, its]) => ({ id: its, name: one })),
        unlock: async (then, back) => {
            window.unlocked += 1; Object.assign(window, { goes_on: then, back }); if (window.refuses) return false;
            if (window.spare) window.has[name] = window.spare; return true; },
        says: (text) => window.corner.push(text), moved: () => window.corner.push('moved at once'),
        sheetOf: (one) => (window.sheets || {})[one] || null, saved: (one) => window.saved.push(one),
        kept: (habits) => { window.kept_habits = habits; },
    });
    window.made = 'move' in what ? await events.move(...what.move)
        : 'look' in what ? await events.look(what.look, what.start)
        : 'create' in what ? events.create(what.create) : await events.settings();
}"""
DAY = "2027-03-01"
NOW = at("2027-02-20", "12:00")
ANSWER = "desk.readOne(a).then((s) => desk.answer(s, b, c))"


class Window:
    def __init__(self, people):
        self.people, self.page = people, people.page
        self.box, self.habits, self.now = people.page.locator(".cal-window"), {}, NOW

    def settings(self, name):
        """Somebody's window at their own settings."""
        return self._open(name, {})

    def open(self, name, look=None, start=None, **create):
        """Somebody's window: at the event ``look``, or for a new one."""
        return self._open(name, {"look": look, "start": start} if look else {
            "create": create or {"day": DAY, "clock": "09:00"}})

    def move(self, name, id_, start, **when):
        """Somebody drags the time ``start`` of an event to ``when``."""
        return self._open(name, {"move": [id_, start, when]})

    def more(self):
        """What the form has behind "More options"."""
        self.press("More options")

    def _open(self, name, what):
        self.page.evaluate("() => document.querySelectorAll('.cal-window').forEach((one) => one.remove())")
        rule = {**readers.for_page(calendar_settings.EVENT), "own_labels": ""}
        self.page.evaluate(OPEN, [name, self.people.id[name], self.people.id, what, rule, self.now, self.habits])
        return self

    def title(self, text):
        expect(self.box.locator(".modal-header h3")).to_have_text(text)

    def press(self, name):
        self.box.get_by_role("button", name=name, exact=True).click()

    def note(self):
        """The field for a note with the answer, which one press opens."""
        self.press("Add a note")
        return self.box.get_by_label("A note for the organiser (optional)")

    def invite(self, *names):
        for name in names:
            self.box.get_by_label("People", exact=True).fill(name)
            self.box.locator(".person-row", has_text=name).click()

    def closed(self):
        expect(self.box).to_have_count(0)
        return self.page.evaluate("() => window.saved")[-1]

    def said(self):
        """The last word in the corner of the page."""
        return self.page.evaluate("() => window.corner[window.corner.length - 1]")

    def when(self, day, clock):
        """A day and a time of it in short words, as this browser writes them."""
        return self.page.evaluate("""([day, clock]) => { const w = CalendarViews.words;
            return `${w.dayText(day, { weekday: 'short', day: 'numeric', month: 'short' })}, ${w.clockText(clock)}`; }""",
                                  [day, clock])

    def clock(self, time):
        return self.page.evaluate("(time) => CalendarViews.words.clockText(time)", time)

    def says(self, text):
        expect(self.box.locator(".modal-body")).to_contain_text(text)

    def hears(self, text=None):
        """The page says that the event may be another one now, and the window says ``text`` of it."""
        self.page.evaluate("() => window.made.heard()")
        if text is not None:
            expect(self.box.locator(".cal-news")).to_have_text(text)


def _names(world_):
    from app.core import models as m
    with world_.factory() as db:
        for user in db.query(m.User).all():
            for name in ("ada", "bob", "cyd", "dan", "eve"):
                if user.id == getattr(world_, name):
                    user.username = name
        db.commit()


@pytest.fixture
def people(r, page):  # noqa: F811
    _names(r)
    page.set_viewport_size({"width": 360, "height": 760})
    hold_page(page, NOW)
    here = at_desks(People(r, page), "https://calendar.test/", page_files)
    for script in MORE:
        page.add_script_tag(path=str(ROOT / script))
    return here


@pytest.fixture
def win(people):  # noqa: F811
    return Window(people)


def _series(people, *invited, **more):  # noqa: F811
    """Ada's series on four Mondays at nine."""
    return people.save("ada", people.new("ada", *invited, **{"title": "Every week", **more}, when=[{
        "day": DAY, "clock": "09:00", "minutes": 60, "zone": "Europe/Athens",
        "rule": {"every": "week", "step": 1, "days": [1], "weekStart": 1, "count": 4}}]))


# ---- writing one ----

def test_a_meeting_does_not_make_its_own_guests_busy(win, people):
    """Who is invited to it said "Perhaps busy" because of that very meeting: for one week of a series, for the rest of
    it, for the whole, and where a time is looked for. Its other weeks do count for the one week that is moved.
    Mutations: nothing is left out, the whole series is left out for one week, the finding asks by itself: caught."""
    id_ = _series(people, "bob")
    second = at("2027-03-08", "09:00") // 1000
    bob = win.box.locator(".cal-form .cal-person", has_text="bob")
    for which in ("Only this one", "This one and all after it", "The whole series"):
        win.open("ada", id_, second)
        win.press("Edit")
        win.box.get_by_label(which).check()
        win.press("Go on")
        expect(bob).to_contain_text("Free")
    win.open("ada", id_, second)
    win.press("Edit")
    win.press("Go on")
    win.press("Find a time when everybody can")
    expect(win.box.locator(".cal-find-lane").first).to_be_visible()
    expect(win.box.locator(".cal-find-unsure")).to_have_count(0)
    win.press("Go back")
    win.box.get_by_label("Day", exact=True).fill("2027-03-15")
    expect(bob).to_contain_text("Perhaps busy")



def test_what_the_browser_draws_in_a_field_is_seen_on_dark_ground(win, page):
    """The little calendar and clock were black on it."""
    win.open("ada")
    for theme, said in (("light", "normal"), ("dark", "dark")):
        page.evaluate("(to) => document.documentElement.setAttribute('data-theme', to)", theme)
        for field in ("Day", "From", "Whole days", "Repeat"):
            assert win.box.get_by_label(field, exact=True).evaluate("(n) => getComputedStyle(n).colorScheme") == said


def test_an_event_is_written_and_the_invited_are_asked_about_by_their_key(win, people):
    people.w.rule("choose_nobody")
    win.open("ada")
    win.title("New event")
    win.box.get_by_label("Title").fill("Release plan")
    win.box.get_by_label("Place").fill("Room 2")
    win.invite("bob")
    win.press("Send invitations")
    win.title("Is this bob?")
    win.says("bob gets one of your events for the first time. To be sure it is really them, compare this code with "
             "them by phone. They find theirs under \"Encryption key\" in their account menu.")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    expect(win.box.get_by_role("button", name="Save", exact=True)).to_have_css("opacity", "1")
    with people.w.factory() as db:
        from app.core import models as m
        assert db.query(m.CalendarEvent).count() == 0, "saved before the question was answered"
    expect(win.box.locator(".cal-print")).to_have_text(
        re.compile(r"^Security code: ([0-9A-F]{4} ){7}[0-9A-F]{4}, since \w+ \d+, \d{4}$"))
    win.press("Save")
    id_ = win.closed()
    assert win.said() == "Invitations sent to 1 person."
    seen = people.read("bob", id_)
    assert (seen["words"]["title"], seen["words"]["place"], seen["by"]) == ("Release plan", "Room 2", "key")
    assert seen["event"]["times"][0][:2] == [at(DAY, "09:00") // 1000, at(DAY, "10:00") // 1000]


def test_whoever_is_left_out_of_the_keys_is_invited_and_cannot_read_it(win, people):
    win.people.w.rule("choose_nobody")
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    win.invite("bob", "cyd")
    win.press("Send invitations")
    win.title("Are these the right people?")
    win.says("bob and cyd get one of your events for the first time. To be sure it is really them, compare these "
             "codes with them by phone.")
    without = win.box.locator(".modal-footer").get_by_role("status")
    expect(without).to_be_hidden()
    win.box.get_by_label("cyd can read it").uncheck()
    expect(without).to_have_text("cyd will see when it is, and not what is written.")
    win.box.get_by_label("bob can read it").uncheck()
    expect(without).to_have_text("bob and cyd will see when it is, and not what is written.")
    expect(without).to_be_in_viewport(ratio=1)
    win.box.get_by_label("bob can read it").check()
    win.press("Save")
    id_ = win.closed()
    assert win.said() == "Invitations sent to 2 people. cyd sees only when it is."
    assert people.read("bob", id_)["words"]["title"] == "Release plan"
    assert people.read("cyd", id_)["why"] == "no_key"


def test_a_tick_taken_from_somebody_is_not_there_again_after_a_save_that_failed(win, people):
    """Whoever pressed the button once more had let them read it. Mutation: nothing is known of it: caught."""
    people.w.rule("choose_nobody")
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    win.invite("bob", "cyd")
    win.press("Send invitations")
    win.box.get_by_label("cyd can read it").uncheck()
    people.lose = "before"
    win.press("Save")
    expect(win.box.locator(".cal-said")).to_have_text("No answer came.")
    win.press("Send invitations")
    win.title("Is this cyd?")
    expect(win.box.get_by_label("cyd can read it")).not_to_be_checked()
    win.press("Save")
    win.closed()
    assert win.said() == "Invitations sent to 2 people. cyd sees only when it is."


def test_a_save_that_tells_nobody_still_says_who_cannot_read_it(win, people):
    """It said nothing. Mutations: the names are not said where nobody was told; somebody who has no passphrase is not
    named: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "eve"))
    people.new_key("bob")
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    win.press("Save")
    win.title("Is this bob?")
    # Off from the beginning, for it is another code: said with the question, also to whoever hears it.
    expect(win.box.locator(".modal-footer").get_by_role("status")).to_have_text(
        "bob will see when it is, and not what is written.")
    expect(win.box.get_by_role("button", name="Go back")).to_have_accessible_description(
        re.compile(r"bob will see when it is, and not what is written\.$"))
    win.press("Save")
    win.closed()
    assert win.said() == "Saved. bob sees only when it is."
    win.open("ada", id_)
    win.press("Let them read it")
    win.press("Save")
    win.page.wait_for_function("() => window.corner.length")
    assert win.said() == "bob sees only when it is."          # nothing was saved then
    win.title("Dinner")


def test_a_long_list_of_who_is_left_out_leaves_the_question_in_sight(win, people):
    """Everybody was named beside the button, and with thirty of them neither the list nor the button was in sight. What
    comes into the line is read out only where the line was there before. Mutations: all are named; an empty line is not
    there: caught."""
    people.w.rule("choose_nobody")
    many = [f"person{n:02d}.surname" for n in range(30)]
    for name in many:
        made = _person(people.w, name)
        people.id[name] = str(made)
        pem, _key, sha = pair()
        _insert(people.w, "user_keypairs", user_id=made, public_key=pem, fingerprint=sha[:64])
    id_ = people.save("ada", people.new("ada", *many, readers="server"))
    win.page.set_viewport_size({"width": 390, "height": 844})
    win.open("ada", id_)
    win.press("Edit")
    win.press("Change who can open this")
    win.box.get_by_label("Who can open this?").select_option("nobody")
    win.press("Save")
    win.press("Leave them out")
    win.title("Are these the right people?")
    without = win.box.locator(".cal-without")
    assert without.evaluate("(n) => getComputedStyle(n).display") != "none"
    for tick in win.box.locator(".cal-key input").all():
        tick.uncheck()
    expect(without).to_have_text("person00.surname, person01.surname, person02.surname and 27 others will see when "
                                 "it is, and not what is written.")
    expect(win.box.get_by_role("button", name="Save", exact=True)).to_be_in_viewport(ratio=1)
    assert win.box.locator(".modal-footer").evaluate("(n) => n.offsetHeight") < 300


def test_who_has_no_passphrase_is_named_after_the_invitations(win, people):
    people.w.rule("choose_nobody")
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    win.invite("bob", "eve")
    win.press("Send invitations")
    expect(win.box.locator(".modal-footer").get_by_role("status")).to_be_hidden()     # it stands in their row
    win.press("Save")
    win.closed()
    assert win.said() == "Invitations sent to 2 people. eve sees only when it is."
    # The question comes once, and what came of it is so in the next event too.
    win.open("ada")
    win.box.get_by_label("Title").fill("Release day")
    win.invite("bob", "eve")
    win.press("Send invitations")
    id_ = win.closed()
    assert win.said() == "Invitations sent to 2 people. eve sees only when it is."
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Release night")
    win.press("Save")
    win.closed()
    assert win.page.evaluate("() => window.corner") == []         # nothing is new for eve


def test_a_person_is_asked_about_once_and_not_for_each_event(win, people):
    people.w.rule("choose_nobody")
    for title in ("First", "Second"):
        win.open("ada")
        win.box.get_by_label("Title").fill(title)
        win.invite("bob", "eve")
        win.press("Send invitations")
        if title == "First":
            win.says("Has not set up a passphrase yet, so they see when it is and not what is written.")
            win.press("Save")
        id_ = win.closed()
        assert people.read("bob", id_)["words"]["title"] == title
    win.open("ada", id_)
    expect(win.box.locator(".cal-person", has_text="eve")).to_contain_text("Cannot read it until they set up their passphrase.")


def test_going_back_from_a_question_saves_nothing_and_keeps_what_was_written(win, people):
    people.w.rule("choose_nobody")
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    win.invite("bob")
    win.press("Send invitations")
    win.title("Is this bob?")
    win.page.keyboard.press("Escape")
    win.title("New event")
    expect(win.box.get_by_label("Title")).to_have_value("Release plan")
    assert not [one for one in people.answers if one[1] == "POST" and one[2] == "/calendar/events"]
    win.press("Send invitations")
    win.press("Save")
    win.closed()


def test_who_can_open_it_is_one_line_below_the_people_and_is_kept(win, people):
    people.w.rule("choose_nobody")
    win.open("ada")
    line = win.box.locator(".cal-opens p")
    who = win.box.get_by_label("Who can open this?", exact=True)
    expect(line).to_contain_text("Only you can read it.")
    expect(who).to_be_hidden()
    win.press("Change who can open this")
    expect(who).to_be_focused()
    win.says("Only you can read this. If you lose your passphrase and your recovery file, nobody can bring your events "
             "back.")
    who.select_option("server")
    expect(line).to_contain_text("Administrators can read it.")
    win.says("in an approved investigation, an auditor can read it.")
    win.box.get_by_label("Title").fill("Lunch")
    win.press("Save")
    id_ = win.closed()
    assert people.read("ada", id_)["event"]["readers"] == "server"
    # To fewer again: asked first.
    win.open("ada", id_)
    expect(win.box.locator(".modal-body")).to_contain_text("Administrators can read it.")
    win.press("Edit")
    win.press("Change who can open this")
    win.box.get_by_label("Who can open this?", exact=True).select_option("nobody")
    win.press("Save")
    win.title("Leave administrators out?")
    win.says(readers.FEWER)
    win.press("Leave them out")
    win.closed()
    assert people.read("ada", id_)["event"]["readers"] == "nobody"


def test_the_word_on_the_button_is_replaced_only_by_another_one(win):
    """Safari forgets a press on a button whose text is replaced while it is held down, as leaving the title does."""
    win.open("ada")
    word = """() => {
        const word = document.querySelector('.cal-window .modal-footer .btn-primary').firstChild;
        const same = word === (window.word || word); window.word = word; return [word.data, same]; }"""
    assert win.page.evaluate(word) == ["Save", True]
    win.box.get_by_label("Title").fill("Lunch")
    win.box.get_by_label("Title").blur()
    assert win.page.evaluate(word) == ["Save", True]
    win.invite("bob")
    assert win.page.evaluate(word) == ["Send invitations", False]
    win.box.get_by_label("Title").fill("Dinner")
    win.box.get_by_label("Title").blur()
    assert win.page.evaluate(word) == ["Send invitations", True]


def test_a_form_that_is_not_filled_in_says_what_is_missing(win):
    win.open("ada")
    win.press("Save")
    win.says("Write a title.")
    expect(win.box.get_by_label("Title")).to_be_focused()
    win.box.get_by_label("Title").fill("Lunch")
    expect(win.box.locator(".cal-said")).to_have_text("")
    win.box.get_by_label("Repeat", exact=True).select_option("week")
    win.press("Change when the series ends")
    end = win.box.get_by_label("Last day of the series")
    end.fill("2027-02-01")
    win.press("Save")
    win.says("The series ends before it begins.")
    expect(end).to_be_focused()


def test_closing_asks_where_something_was_written(win):
    win.open("ada")
    win.page.keyboard.press("Escape")
    expect(win.box).to_have_count(0)
    win.open("ada")
    win.box.get_by_label("Title").fill("Lunch")
    win.box.get_by_label("Close", exact=True).first.click()
    win.title("Leave without saving?")
    win.press("Go back")
    expect(win.box.get_by_label("Title")).to_have_value("Lunch")
    win.box.locator(".modal-footer").get_by_role("button", name="Close", exact=True).click()
    win.title("Leave without saving?")
    win.press("Leave")
    expect(win.box).to_have_count(0)


def test_escape_from_a_changed_form_asks_before_it_goes_back_to_the_event(win, people):
    id_ = people.save("ada", people.new("ada"))
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    win.page.keyboard.press("Escape")
    win.title("Leave without saving?")
    win.press("Leave")
    win.title("Lunch")


def test_the_x_pressed_again_goes_back_to_what_was_written(win):
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    for title in ("Leave without saving?", "New event", "Leave without saving?"):
        win.box.locator(".modal-close").click()
        win.title(title)
    win.press("Go back")
    expect(win.box.get_by_label("Title")).to_have_value("Release plan")


def test_a_second_press_while_the_first_one_works_does_nothing(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.box.get_by_role("button", name="Yes").evaluate("(one) => { one.click(); one.click(); }")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    assert len([one for one in people.answers if one[1] == "PUT"]) == 1


def test_a_series_is_shown_at_the_time_that_comes_next(win, people):
    id_ = _series(people)
    win.now = at("2027-03-08", "09:30")
    win.open("ada", id_)
    win.says("Monday, March 8, 9:00 AM")
    win.now = at("2027-03-08", "10:00")
    win.open("ada", id_)
    win.says("Monday, March 15, 9:00 AM")
    win.open("ada", id_, start=at("2027-03-01", "09:00") // 1000)
    win.says("Monday, March 1, 9:00 AM")


def test_going_back_from_finding_a_time_ends_it(win):
    win.page.evaluate("""() => { const { mount } = window.CalendarFind; window.ended = 0;
        window.CalendarFind = { ...window.CalendarFind, mount: (...all) => { const find = mount(...all);
            return { ...find, close: () => { window.ended += 1; find.close(); } }; } }; }""")
    win.open("ada")
    win.invite("bob")
    win.press("Find a time when everybody can")
    win.press("Go back")
    assert win.page.evaluate("() => window.ended") == 1


def test_a_time_is_found_and_taken_into_the_form(win):
    win.open("ada")
    win.box.get_by_label("Title").fill("Lunch")
    win.invite("bob")
    win.press("Find a time when everybody can")
    win.title("Find a time")
    win.box.locator(".cal-find-offered button").nth(1).click()
    win.box.get_by_role("button", name=re.compile("^Take ")).click()
    win.title("New event")
    assert win.box.get_by_label("From", exact=True).input_value() != "09:00" or \
        win.box.get_by_label("Day", exact=True).input_value() != DAY
    expect(win.box.get_by_label("Title")).to_have_value("Lunch")


# ---- looking at one, and answering ----

def test_an_answer_with_a_word_reaches_the_organiser(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.title("Lunch")
    win.says("Monday")
    win.note().fill("Ten minutes late")
    win.press("Maybe")
    expect(win.box.get_by_role("button", name="Maybe")).to_have_attribute("aria-pressed", "true")
    win.open("ada", id_)
    row = win.box.locator(".cal-person", has_text="bob")
    expect(row).to_contain_text("Ten minutes late")
    expect(row).not_to_contain_text("Says the vault")
    expect(win.box.locator(".cal-counts")).to_have_text("1 maybe")


def _changes(here, id_, by="ada", **changes):
    here.save(by, here.draft(by, id_, **changes))


def _planned(day, clock, **more):
    return {"day": day, "clock": clock, "minutes": 60, "zone": "Europe/Athens", **more}


def _weekly(count=4):
    return {"every": "week", "step": 1, "days": [1], "weekStart": 1, "count": count}


@pytest.mark.parametrize("who, change, says", [
    ("bob", {"when": [_planned("2027-03-10", "10:00")]}, "ada moved it to {wed}."),
    ("ada", {"when": [_planned("2027-03-10", "10:00")]}, "You moved it to {wed}."),
    ("bob", {"when": [_planned(DAY, "09:00", minutes=90)]}, "It ends at 10:30 AM now."),
    ("bob", {"when": [_planned(DAY, "09:00", rule=_weekly())]}, "It repeats now: Every Monday, 4 times."),
    ("bob", {"when": [{"day": DAY, "days": 2, "allDay": True}]}, "ada moved it to Mon, Mar 1."),
    ("bob", {"title": "Dinner", "place": "Room 2"}, "ada changed the title and the place."),
    ("bob", {"text": "Bring a chair", "icon": "food"}, "ada changed the icon and what is said about it."),
    ("bob", {"readers": "server"}, "ada changed who can read it."),
    ("bob", {"when": [_planned("2027-03-10", "10:00")], "title": "Dinner"},
     "ada moved it to {wed}. ada changed the title."),
], ids=["moved", "one's own", "its end", "repeats", "whole days", "the words", "the icon", "who reads", "two things"])
def test_an_open_window_follows_the_event_and_says_what_became_of_it(win, people, who, change, says):
    """It kept the old state for as long as it stood open. Mutations: the sheet is not drawn again, a sentence for each
    kind of change is left out: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open(who, id_)
    win.says("Monday, March 1, 9:00 AM to 10:00 AM")
    _changes(people, id_, **change)
    win.hears(says.format(wed=win.when("2027-03-10", "10:00")))
    if "title" in change:
        win.title("Dinner")
    if "2027-03-10" in str(change):
        win.says("Wednesday, March 10, 10:00 AM")
        expect(win.box.locator(".modal-body")).not_to_contain_text("March 1,")
    win.hears()
    expect(win.box.locator(".cal-news")).to_have_text(re.compile("."))     # it stays until something else is new


def test_an_open_window_follows_who_answers_who_comes_and_who_goes(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    win.open("ada", id_)
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    win.hears("bob says Yes.")
    expect(win.box.locator(".cal-counts")).to_have_text("1 yes, 1 not answered yet")
    people.do("cyd", ANSWER, id_, {"answer": "no", "text": "", "proposes": [
        at("2027-03-02", "09:00") // 1000, at("2027-03-02", "10:00") // 1000]})
    win.hears("cyd says No and suggests another time.")
    expect(win.box.get_by_role("button", name="Take this time")).to_be_visible()
    for name in ("bob", "cyd"):
        people.do(name, ANSWER, id_, {"answer": "maybe"})
    win.hears("bob and cyd have answered.")
    _changes(people, id_, people=[people.id[name] for name in ("ada", "bob", "cyd", "dan")])
    win.hears("dan is invited now.")
    people.run("bob", "desk.leave(a)", id_)
    win.hears("bob left.")
    expect(win.box.locator(".cal-counts")).to_have_text("1 maybe, 1 not answered yet")
    win.open("cyd", id_)
    _changes(people, id_, people=[people.id[name] for name in ("ada", "cyd")])
    win.hears("dan is not in it any more.")


def test_an_open_window_follows_a_vote_until_a_time_is_taken(win, people):
    when = [_planned("2027-03-02", "09:00"), _planned("2027-03-03", "09:00")]
    id_ = people.save("ada", people.new("ada", "bob", when=when, state="vote"))
    win.open("bob", id_)
    _changes(people, id_, when=[*when, _planned("2027-03-04", "09:00")])
    win.hears("ada changed when it is.")
    expect(win.box.locator(".cal-vote-time")).to_have_count(3)
    _changes(people, id_, when=when[1:], state="planned")
    win.hears(f"The time is {win.when('2027-03-03', '09:00')}.")
    expect(win.box.get_by_role("group", name="Your answer")).to_be_visible()


@pytest.mark.parametrize("both", [True, False], ids=["in the organiser's words", "the vault alone"])
def test_an_open_window_says_that_the_event_was_cancelled(win, people, both):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    if not both:
        people.w.ask(people.w.ada, "POST", f"/calendar/events/{id_}/cancel")
        win.hears("This is cancelled.")
    people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", id_)
    win.hears("ada cancelled this.")
    expect(win.box.get_by_role("group", name="Your answer")).to_have_count(0)
    win.says("Cancelled by ada")


@pytest.mark.parametrize("how", ["deleted", "taken out"])
def test_an_open_window_says_that_the_event_is_gone(win, people, how):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    win.open("bob", id_)
    if how == "deleted":
        people.do("ada", "desk.readOne(a).then((s) => desk.remove(s, b))", id_)
    else:
        _changes(people, id_, people=[people.id["ada"], people.id["cyd"]])
    win.hears()
    win.says("This event is not in your calendar any more.")
    win.hears()                                                     # nothing is followed any more
    win.box.locator(".modal-footer").get_by_role("button", name="Close").click()
    expect(win.box).to_have_count(0)


def test_people_whose_accounts_are_gone_are_counted_and_the_line_about_it_has_room(win, people):
    """Mutations: each is named as a deleted account, the organiser's line stands in a person's narrow column, and the
    organiser is told as quietly as the others: each caught."""
    from app.core import models as m
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    with people.w.factory() as db:
        calendar_gone.person_leaves(db, people.w.cyd)
        db.delete(db.get(m.User, people.w.cyd))
        db.commit()
    # The organiser, who is told who left, is warned of one who is gone without that.
    win.open("ada", id_)
    expect(win.box.locator(".is-warning")).to_contain_text("1 person is not in this event any more.")
    win.page.keyboard.press("Escape")
    expect(win.box).to_have_count(0)
    win.open("bob", id_)
    win.says("1 person is not in this event any more.")
    win.page.keyboard.press("Escape")
    expect(win.box).to_have_count(0)
    with people.w.factory() as db:
        calendar_gone.person_leaves(db, people.w.ada)
        db.delete(db.get(m.User, people.w.ada))
        db.commit()
    win.open("bob", id_)
    win.says("2 people are not in this event any more.")
    line = win.box.get_by_text("The organiser's account was deleted.")
    assert line.evaluate("(one) => one.getBoundingClientRect().height") < 40, "one line of it, not one word a line"


def test_nobody_is_sent_to_ask_an_organiser_whose_account_is_gone(win, people):
    """An event read for the first time after that. Mutation: the sentence for an organiser who can be asked."""
    from app.core import models as m
    id_ = people.save("ada", people.new("ada", "bob"))
    with people.w.factory() as db:
        calendar_gone.person_leaves(db, people.w.ada)
        db.delete(db.get(m.User, people.w.ada))
        db.commit()
    win.open("bob", id_)
    win.says("The account of whoever made this event is gone, so nothing here can show that it is from them.")
    expect(win.box.locator(".modal-body")).not_to_contain_text("Ask them")


def test_what_is_being_typed_stays_when_the_event_changes(win, people):
    """With the cursor in it, and what the answer is for. Mutations: the note is not taken along, the focus goes to the
    buttons: each caught."""
    id_ = _series(people, "bob")
    win.open("bob", id_, at("2027-03-08", "09:00") // 1000)
    win.box.get_by_label("Your answer is for").select_option("one")
    note = win.note()
    note.fill("Ten minutes late")
    note.press("ArrowLeft")
    _changes(people, id_, place="Room 2")
    win.hears("ada changed the place.")
    expect(note).to_be_focused()
    expect(note).to_have_value("Ten minutes late")
    assert note.evaluate("(one) => one.selectionStart") == len("Ten minutes lat")
    expect(win.box.get_by_label("Your answer is for")).to_have_value("one")
    win.press("Maybe")
    expect(win.box.get_by_role("button", name="Maybe")).to_have_attribute("aria-pressed", "true")
    assert [one["time"] for one in _answers(people, id_)] == [at("2027-03-08", "09:00") // 1000]


def _answers(people, id_, who="bob"):
    (one,) = [one for one in people.read("ada", id_)["event"]["people"] if one["id"] == people.id[who]]
    return one["answers"]


def test_an_answer_to_the_old_state_shows_the_new_one_and_can_be_given_again(win, people):
    """Pressed before the page heard of it. The window said an error and kept its old state: no press worked any more.
    Mutation: the refusal is only said: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.note().fill("Ten minutes late")
    _changes(people, id_, when=[_planned("2027-03-10", "10:00")])
    win.press("Yes")
    expect(win.box.locator(".cal-news")).to_have_text(
        f"It was changed just now. ada moved it to {win.when('2027-03-10', '10:00')}. Please answer again.")
    win.says("Wednesday, March 10, 10:00 AM")
    assert _answers(people, id_) == []
    expect(win.box.get_by_label("A note for the organiser (optional)")).to_have_value("Ten minutes late")
    win.press("Yes")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")
    assert [one["answer"] for one in _answers(people, id_)] == ["yes"]


@pytest.mark.parametrize("how", ["cancelled", "gone"])
def test_an_answer_to_what_is_not_any_more_says_so(win, people, how):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    people.do("ada", f"desk.readOne(a).then((s) => desk.{'cancel' if how == 'cancelled' else 'remove'}(s, b))", id_)
    win.press("Yes")
    if how == "cancelled":
        expect(win.box.locator(".cal-news")).to_have_text("It was changed just now. ada cancelled this.")
        win.says("Cancelled by ada")
    else:
        win.says("This event is not in your calendar any more.")


def test_a_form_stays_as_it_is_and_says_who_has_answered_meanwhile(win, people):
    """Below the form the sheet is drawn anew, for whoever goes back to it."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    win.open("ada", id_)
    win.press("Edit")
    title = win.box.get_by_label("Title")
    title.fill("Dinner")
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    win.hears("bob has answered meanwhile.")
    expect(title).to_be_focused()
    expect(title).to_have_value("Dinner")
    # They are asked again by a new time, and count as such now.
    win.box.get_by_label("Day", exact=True).fill("2027-03-10")
    win.says("2 people are told. 1 of them has answered and is asked again.")
    win.page.keyboard.press("Escape")
    win.press("Leave")
    win.title("Lunch")
    expect(win.box.locator(".cal-counts")).to_have_text("1 yes, 1 not answered yet")


@pytest.mark.parametrize("comes", [True, False], ids=["saved", "not saved"])
def test_what_happens_while_the_window_works_is_shown_when_it_has_done(win, people, comes):
    """And what the window said of its own work stays beside it."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    win.open("bob", id_)
    win.page.evaluate("""() => { const { answer } = window.desks.bob; const real = window.desks.bob; window.go = null;
        const held = new Promise((go, stop) => {
            window.go = (comes) => (comes ? go() : stop(new Error('Not now.'))); });
        window.desks.bob = Object.freeze({ ...real,
            answer: async (...all) => { await held; return answer(...all); } }); }""")
    win.open("bob", id_)
    win.press("Yes")
    expect(win.box).to_have_attribute("aria-busy", "true")
    people.do("cyd", ANSWER, id_, {"answer": "no"})
    win.hears()
    expect(win.box.locator(".cal-counts")).to_have_text("2 not answered yet")
    win.page.evaluate("(comes) => window.go(comes)", comes)
    expect(win.box.locator(".cal-counts")).to_have_text("1 yes, 1 no" if comes else "1 no, 1 not answered yet")
    if not comes:
        expect(win.box.locator(".cal-said")).to_have_text("Not now.")


def _answers_wait(win):
    """An answer to an event is under way until `window.go(ok)`."""
    win.page.evaluate("""() => { const real = window.desks.bob;
        const held = new Promise((go, stop) => {
            window.go = (ok) => (ok ? go() : stop(new Error('Not now.'))); });
        window.desks.bob = Object.freeze({ ...real,
            answer: async (...all) => { await held; return real.answer(...all); } }); }""")


@pytest.mark.parametrize("way", ["Escape", "the x"])
def test_leaving_while_an_answer_is_on_its_way_leaves_once_it_is_there(win, people, way):
    """Escape right after "Maybe" did nothing, and had to be pressed again. Mutations: the way out is forgotten, it
    goes at once: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    _answers_wait(win)
    win.open("bob", id_)
    win.press("Maybe")
    expect(win.box).to_have_attribute("aria-busy", "true")
    if way == "Escape":
        win.page.keyboard.press("Escape")
    else:
        win.box.locator(".modal-close").click()
    expect(win.box).to_be_visible()
    win.page.evaluate("() => window.go(true)")
    expect(win.box).to_have_count(0)
    (bob,) = [one for one in people.read("ada", id_)["event"]["people"] if one["id"] == people.id["bob"]]
    assert [one["answer"] for one in bob["answers"]] == ["maybe"]


def test_an_answer_that_did_not_go_keeps_the_window_open(win, people):
    """What went wrong is said there. Mutation: it closes over it: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    _answers_wait(win)
    win.open("bob", id_)
    win.press("Maybe")
    win.page.keyboard.press("Escape")
    win.page.evaluate("() => window.go(false)")
    expect(win.box.locator(".cal-said")).to_have_text("Not now.")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    win.page.evaluate("() => new Promise((done) => setTimeout(done, 50))")
    expect(win.box).to_be_visible()
    win.page.keyboard.press("Escape")
    expect(win.box).to_have_count(0)


def test_a_step_says_what_it_is_to_whoever_hears_it(win, people):
    """The window stays, and nothing would be said of its new title: it comes with what takes the focus."""
    people.w.rule("choose_nobody")
    win.open("ada")
    title = win.box.get_by_label("Title")
    expect(title).to_be_focused()
    expect(title).to_have_accessible_description("")            # the window itself has just said "New event"
    title.fill("Lunch")
    win.invite("bob")
    win.press("Send invitations")
    back = win.box.get_by_role("button", name="Go back")
    expect(back).to_be_focused()
    expect(back).to_have_accessible_description(
        re.compile("^Is this bob[?] bob gets one of your events .* Security code: "))
    win.page.keyboard.press("Tab")
    expect(back).to_have_accessible_description("")             # once, and not at each way past it
    back.press("Enter")
    send = win.box.get_by_role("button", name="Send invitations")
    expect(send).to_be_focused()
    expect(send).to_have_accessible_description("New event")


def test_an_event_says_what_it_is_and_keeps_the_answer_that_was_given_in_focus(win, people):
    id_ = people.save("ada", people.new("ada", "bob", place="Room 2"))
    win.open("bob", id_)
    yes, maybe = (win.box.get_by_role("button", name=one, exact=True) for one in ("Yes", "Maybe"))
    expect(yes).to_be_focused()
    expect(yes).to_have_accessible_description(re.compile("^Lunch Monday.* to .* Room 2$"))
    maybe.press("Enter")
    expect(maybe).to_have_attribute("aria-pressed", "true")
    expect(maybe).to_be_focused()


def test_which_times_are_changed_is_a_named_choice(win, people):
    win.open("ada", _series(people))
    win.press("Edit")
    win.title("Edit this event")
    expect(win.box.get_by_role("radiogroup", name="Which times")).to_be_visible()
    one = win.box.get_by_label("Only this one")
    expect(one).to_be_focused()
    expect(one).to_have_accessible_description("Edit this event")
    # The ring stands around the choice, so that it is seen whether it is chosen.
    win.page.keyboard.press("Tab")
    one.focus()
    assert one.evaluate("(one) => [getComputedStyle(one).outlineStyle, getComputedStyle(one).outlineOffset]") == [
        "solid", "2px"]


def test_whose_word_something_is_is_not_said_where_nothing_speaks_against_it(win, people):
    """What people do every day carries no sentence about the vault: somebody without a passphrase reads and answers
    what administrators can read, a meeting is moved, a time is kept, somebody leaves, and a locked page cancels.
    Mutations: each of those sentences back in its place: each caught."""
    people.w.rule("choose_server")
    body = win.box.locator(".modal-body")

    def quiet(*says):
        for one in says:
            win.says(one)
        assert "the vault" not in body.inner_text().lower()
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "eve", readers="server"))
    win.open("eve", id_)
    quiet("Administrators can read it.", "Will you come?")
    win.press("Yes")
    quiet("You said yes.")
    people.do("bob", ANSWER, id_, {"answer": "no", "text": "I am away",
                                  "proposes": [at(DAY, "14:00") // 1000, at(DAY, "15:00") // 1000]})
    win.open("ada", id_)
    quiet("“I am away”")                                    # what was written with the answers is there
    row = win.box.locator(".cal-person", has_text="eve")
    expect(row.locator(".cal-state")).to_have_text("Yes")
    expect(row.locator(".cal-about")).to_have_count(0)
    people.new_key("eve")                                   # she answered before, and it is no less hers for that
    people.save("ada", people.draft("ada", id_, title="Lunch, again"))
    win.open("ada", id_)
    quiet("“I am away”")
    expect(row.locator(".cal-state")).to_have_text("Yes")
    expect(row.locator(".cal-about")).to_have_count(0)
    win.open("bob", id_)
    quiet("You said no.")
    win.open("ada", id_)
    win.box.get_by_role("button", name=re.compile("^Keep")).click()
    quiet("You keep the time.")
    win.open("bob", id_)
    quiet("ada keeps the time: ")
    people.run("cyd", "desk.leave(a)", id_)
    win.open("ada", id_)
    quiet("cyd has left this event.")
    expect(win.box.locator(".is-warning")).to_have_count(0)
    win.open("bob", id_)
    quiet("1 person is not in this event any more.")
    expect(win.box.locator(".is-warning")).to_have_count(0)
    draft = people.draft("ada", id_)
    people.save("ada", {**draft, "when": [{**draft["when"][0], "clock": "16:00"}]})
    win.open("eve", id_)
    quiet(f"It was {win.when(DAY, '09:00')}. Please answer again.")
    people.w.ask(people.w.ada, "POST", f"/calendar/events/{id_}/cancel")
    win.open("bob", id_)
    quiet("Cancelled")


def test_an_answer_that_came_without_what_belongs_to_it_is_said_to_be_uncertain(win, people):
    """Whoever can read an event that administrators cannot has a key, and writes something with each answer. Mutations:
    a note that is held back is not missed, one is missed of somebody who has no key: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", "eve"))
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    seen = people.read("ada", id_)["event"]
    assert people.w.ask(people.w.eve, "PUT", f"/calendar/events/{id_}/answer", {
        "revision": seen["revision"], "text_sha384": seen["text_sha384"], "answer": "maybe"})[0] == 200
    row = win.box.locator(".cal-person", has_text="bob")
    win.open("ada", id_)
    expect(row.locator(".cal-state")).to_have_text("Yes")
    expect(row).not_to_contain_text("vault")

    def held_back(answer):
        if isinstance(answer, dict) and "notes" in answer:
            answer["notes"] = []
        return answer
    people.change = held_back
    win.open("ada", id_)
    expect(row).to_contain_text("It is not certain that bob said this. Ask them if it matters.")
    eves = win.box.locator(".cal-person", has_text="eve")
    expect(eves.locator(".cal-state")).to_have_text("Maybe")
    expect(eves).not_to_contain_text("not certain")


def test_a_suggested_time_that_is_locked_is_unlocked_where_it_waits(win, people):
    """Which time it is stands in what was written with the answer. Mutation: the box says that there is one, and has no
    button: caught."""
    people.w.rule("choose_server")
    id_ = people.save("ada", people.new("ada", "bob", readers="server"))
    people.do("bob", ANSWER, id_, {"answer": "no", "proposes": [at(DAY, "14:00") // 1000, at(DAY, "15:00") // 1000]})
    _locked(win, "ada")
    win.open("ada", id_)
    box = win.box.locator(".cal-turn")
    expect(box).to_contain_text("bob suggests another time")
    expect(win.box.locator(".modal-body")).not_to_contain_text("What they wrote with it cannot be opened.")
    expect(box.get_by_role("button")).to_have_text(["Unlock to see it"])
    win.press("Unlock to see it")
    expect(box).to_contain_text(win.clock("14:00"))
    expect(box.get_by_role("button", name="Take this time")).to_be_visible()


def test_the_ring_around_somebody_shows_their_answer(win, people):
    """Mutation: every face has none: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    win.open("ada", id_)
    expect(win.box.locator(".cal-person.is-yes")).to_contain_text("bob")
    expect(win.box.locator(".cal-person", has_text="cyd")).not_to_have_class(re.compile("is-"))


def test_another_time_is_suggested_and_taken(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.press("Another time")
    win.box.get_by_label("From", exact=True).fill("14:30")
    win.press("Suggest it")
    win.title("Lunch")
    assert win.said() == "Sent to the organiser."
    win.open("ada", id_)
    win.press("Take this time")
    # Nobody else has answered, so nothing is asked.
    expect(win.box.locator(".cal-sheet-top")).to_contain_text(re.compile("14:30|2:30"))
    assert win.said() == f"Moved to {win.when(DAY, '14:30')}. 1 person is told."
    row = win.box.locator(".cal-person", has_text="bob")
    expect(row).to_contain_text("Suggested this time.")
    expect(row.locator(".cal-state")).to_have_text("Yes")
    expect(row).not_to_contain_text("something else")
    assert people.read("bob", id_)["event"]["times"][0][:2] == [at(DAY, "14:30") // 1000, at(DAY, "15:30") // 1000]
    win.open("bob", id_)
    expect(win.box.locator(".cal-answer")).to_contain_text("ada took the time you suggested.")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")
    expect(win.box.locator(".cal-again")).to_have_count(0)


def test_the_organiser_keeps_the_time_and_the_suggestion_is_put_aside(win, people):
    """Beside "Take this time" there was nothing for a no. Mutations: the row still offers it, a newer suggestion is put
    aside unseen, the person's own answer goes: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    half_two, three = ([at(DAY, "14:30") // 1000, at(DAY, "15:30") // 1000], [at(DAY, "15:00") // 1000,
                                                                          at(DAY, "16:00") // 1000])
    people.do("bob", ANSWER, id_, {"answer": "maybe", "proposes": half_two})
    win.open("ada", id_)
    row, turn = win.box.locator(".cal-person", has_text="bob"), win.box.locator(".cal-turn")
    keep = f"Keep {win.clock('09:00')} to {win.clock('10:00')}"
    expect(turn.get_by_role("button")).to_have_text(["Take this time", keep])
    expect(row.get_by_role("button")).to_have_count(0)
    # Meanwhile bob suggests yet another time. That one is shown, and nothing is put aside.
    people.do("bob", ANSWER, id_, {"answer": "no", "proposes": three})
    win.press(keep)
    expect(turn).to_contain_text(re.compile("15:00|3:00"))
    expect(win.box.locator(".cal-news")).to_have_text(re.compile("just now.*suggests another time.*Nothing was done"))
    [bob] = [one for one in people.read("bob", id_)["event"]["people"] if one["id"] == people.id["bob"]]
    assert bob["answers"][0]["suggestion"] == "made"
    win.press(keep)
    expect(row).to_contain_text("You keep the time.")
    expect(row.get_by_role("button")).to_have_text(["Take this time"])
    expect(turn).to_be_hidden()
    win.page.wait_for_function("() => window.corner.length")
    assert win.said() == "The time stays. bob is told."
    win.open("bob", id_)
    expect(win.box.locator(".cal-answer")).to_contain_text(f"ada keeps the time: {win.when(DAY, '09:00')}.")
    expect(win.box.get_by_role("button", name="No", exact=True)).to_have_attribute("aria-pressed", "true")
    # It can still be taken.
    win.open("ada", id_)
    win.press("Take this time")
    expect(row).to_contain_text("Suggested this time.")
    expect(row).not_to_contain_text("something else")


def test_taking_a_time_asks_first_where_others_have_answered(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.do("cyd", ANSWER, id_, {"answer": "yes"})
    later = [at(DAY, "14:30") // 1000, at(DAY, "15:30") // 1000]
    people.do("bob", ANSWER, id_, {"answer": "no", "proposes": later})
    win.open("ada", id_)
    win.press("Take this time")
    win.title(f"Take {win.when(DAY, '14:30')}?")
    win.says("bob suggested it and is not asked again.")
    win.says("2 people are told. 1 of them has answered and is asked again.")
    win.press("Go back")
    assert people.read("ada", id_)["event"]["revision"] == 1
    win.press("Take this time")
    win.press("Take this time")
    expect(win.box.locator(".cal-person", has_text="cyd").locator(".cal-state")).to_have_text("Not answered")
    expect(win.box.locator(".cal-person", has_text="bob").locator(".cal-state")).to_have_text("Yes")
    assert win.said().endswith(" 2 people are told.")


def test_a_time_taken_that_nobody_suggested_is_named(win, people):
    """The server says that bob's suggestion was taken; the note, which bob sealed, names another time."""
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "no", "proposes": [at(DAY, "12:00") // 1000, at(DAY, "13:00") // 1000]})
    draft = people.draft("ada", id_)
    people.save("ada", {**draft, "when": [{**draft["when"][0], "clock": "15:00"}],
                        "takes": {"person": people.id["bob"], "number": 1}})
    win.open("ada", id_)
    expect(win.box.locator(".cal-person", has_text="bob")).to_contain_text("The note with it says something else.")


def test_the_time_it_has_is_no_suggestion(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.press("Another time")
    win.press("Suggest it")
    expect(win.box.locator(".cal-said")).to_have_text("That is the time it has now.")
    assert people.read("bob", id_)["event"]["mine"]["answers"] == 0


def test_an_answer_is_for_one_time_of_a_series_or_for_all(win, people):
    id_ = _series(people, "bob")
    second = at("2027-03-08", "09:00") // 1000
    win.open("bob", id_, second)
    win.box.get_by_label("Your answer is for").select_option("one")
    win.press("No")
    expect(win.box.get_by_role("button", name="No", exact=True)).to_have_attribute("aria-pressed", "true")
    [mine] = [one for one in people.read("ada", id_)["event"]["people"] if one["name"] == "bob"]
    assert [(one["answer"], one["time"]) for one in mine["answers"]] == [("no", second)]


def test_the_organisers_other_key_is_asked_about_before_anything_is_written_to_it(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    people.read("bob", id_)
    people.new_key("ada")
    win.open("bob", id_)
    win.press("Yes")
    win.title("Is this still ada?")
    win.says("Security code: ")
    win.press("It is them, send it")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")


def test_the_organisers_key_set_up_after_somebody_else_changed_the_account_says_so(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    people.read("bob", id_)
    people.new_key("ada")
    people.change = _flagged
    win.open("bob", id_)
    win.press("Yes")
    win.title("Is this still ada?")
    win.says("This code was made within 14 days after an administrator changed")


NOT_SURE = "It is not certain that this event comes from ada."


def test_the_code_shown_is_the_one_its_owner_sees(win, people):
    """Where they look it up it is worked out by zkKeyFingerprint, from what the server has. Mutations: it is worked out
    from the text with its line end, a digit fewer is shown: caught."""
    source = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    theirs = "\n".join(re.search(rf"^async function {name}\(.*?^}}$", source, re.S | re.M)[0]
                       for name in ("zkPublicKeyText", "zkKeyFingerprint"))
    from app.core import models as m
    with people.w.factory() as db:
        pem = db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == people.w.bob).one().public_key
    people.w.rule("choose_nobody")
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    win.invite("bob")
    win.press("Send invitations")
    shown = win.box.locator(".cal-print span").inner_text()
    assert shown == win.page.evaluate(
        f"(pem) => {{ const eccLib = () => window.lib; {theirs}; return zkKeyFingerprint(pem); }}", pem)
    assert len(shown.replace(" ", "")) == 32


def _code(people, name):
    return people.run(name, """window.parts[a].keys.own().then((own) => window.parts[a].keys.look(
        btoa(String.fromCharCode(...own.point)))).then((its) => its.fingerprint)""", name)


def test_how_a_series_ends_is_read_whole_on_a_phone(win):
    """It read "Until a" there. Mutation: it is as wide as the day beside it leaves: caught."""
    win.page.set_viewport_size({"width": 360, "height": 760})
    win.open("ada")
    win.box.get_by_label("Repeat", exact=True).select_option("week")
    win.press("Change when the series ends")
    shown, needed = win.box.get_by_label("It ends").evaluate("""(one) => {
        const shown = one.offsetWidth;
        Object.assign(one.style, { flex: 'none', width: 'max-content', maxWidth: 'none' });
        return [shown, one.offsetWidth];
    }""")
    assert shown >= needed > 100


def test_an_event_under_another_key_than_the_ones_before_is_said_and_asked_about(win, people):
    people.read("bob", people.save("ada", people.new("ada", "bob")))
    people.new_key("ada")
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.says(f"{NOT_SURE} This happens when somebody has set up their passphrase anew. Ask them whether it is theirs")
    win.says(f"To compare, the code it came with: {_code(people, 'ada')}")
    win.press("Yes")
    win.title("Is this still ada?")
    win.says(f"{NOT_SURE} If it was not them, somebody else can read what")
    win.says("compare this code with them by phone. They find theirs under \"Encryption key\" in their account menu.")
    win.says(f"Security code: {_code(people, 'ada')}")
    win.press("It is them, send it")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")
    expect(win.box.locator(".modal-body")).not_to_contain_text(NOT_SURE)


def test_a_first_event_with_another_code_than_its_organisers_is_closed_until_somebody_opens_it(win, people):
    """What it means is said first, and the code below it. Mutation: it is the code the vault has now: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    before = _code(people, "ada")
    people.new_key("ada")
    win.open("bob", id_)
    win.title("Event")
    win.says(f"{NOT_SURE} This happens when somebody has set up their passphrase anew.")
    win.says(f"To compare, the code it came with: {before}")
    assert before != _code(people, "ada")
    win.press("Show it all the same")
    win.title(people.new("ada", "bob")["title"])
    expect(win.box.get_by_role("button", name="Show it all the same")).to_have_count(0)


def _with(name, how):
    """The answers with the wraps named ``name`` as a newer page makes them."""
    import base64

    def change(answer):
        for event in answer.get(name, []) if isinstance(answer, dict) else []:
            its = event if how == "itself" else event.get(how)
            if its and its.get("key"):
                raw = base64.b64decode(its["key"])
                its["key"] = base64.b64encode(raw[:7] + b"\x82" + raw[8:]).decode()
                its["key_sha384"] = "ab" * 48
        return answer
    return change


def test_what_a_newer_page_wrote_says_to_reload(win, people):
    people.w.rule("choose_nobody")
    id_ = people.save("ada", people.new("ada", "bob", readers="nobody"))
    people.do("bob", "desk.readOne(a).then((s) => desk.answer(s, { answer: 'yes', text: 'Late' }, b))", id_)
    people.change = _with("events", "itself")
    for who in ("ada", "bob"):
        win.open(who, id_)
        win.says("This was written by a newer version of this page. Reload the page.")
        expect(win.box).not_to_contain_text("set up your passphrase anew")
    people.change = _with("notes", "itself")
    win.open("ada", id_)
    win.says("A newer version of this page wrote more with it. Reload the page to read it.")
    people.change = _with("events", "list")
    win.open("ada", id_)
    win.says("Your own list of who can open this was written by a newer version of this page. Reload the page before")
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    win.press("Save")
    win.title("Write over what is there?")
    win.says("Go back and reload the page. If you write over it, what the newer page kept there is lost.")


def test_an_event_that_is_damaged_opens_its_window_and_says_so(win, people):
    """Its answers' part read the words there are none of, and the window said that it could not be read."""
    id_ = people.save("ada", people.new("ada", "bob"))

    def change(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            event["text"] = event["text"][:-8] + "AAAAAAA="
        return answer
    people.change = change
    win.open("bob", id_)
    win.says("This cannot be opened: it is not what was saved, or not for this event.")


def test_an_event_that_administrators_can_read_from_now_on_says_so_before_an_answer(win, people):
    people.w.rule("choose_nobody")
    id_ = people.save("ada", people.new("ada", "bob"))
    people.read("bob", id_)
    people.save("ada", people.draft("ada", id_, readers="server"))
    win.open("bob", id_)
    win.says("Administrators could not read this event until now. Now they can.")
    win.press("Yes")
    win.title("Administrators can read this now")
    win.press("Go back")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "false")
    win.press("Yes")
    win.press("Go on")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")
    expect(win.box.locator(".modal-body")).not_to_contain_text("until now")


def test_somebody_the_vault_put_in_is_named_in_the_question_and_not_ticked(win, people):
    people.save("ada", people.new("ada", "cyd"))
    id_ = people.save("ada", people.new("ada", "bob"))
    _insert(people.w, "calendar_people", event_id=uuid.UUID(id_), user_id=people.w.cyd)
    win.open("ada", id_)
    win.says("Not on your own list, says the vault: cyd. You have not let them read it.")
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    win.press("Save")
    win.title("Is this cyd?")
    win.says("The vault says they are invited. They are not on your own list. If you did not invite them, go back and "
             "take them out.")
    expect(win.box.get_by_label("cyd can read it")).not_to_be_checked()
    win.press("Save")
    win.closed()
    assert people.read("cyd", id_)["why"] == "no_key"


def test_a_note_that_another_key_wrote_is_not_taken_for_theirs_without_a_word(win, people):
    """Bob has another key than the one the organiser's list has for him. Eve had none, and has set up her first since:
    that is what everybody does. Mutations: nothing is said of his, it is said of hers too: each caught."""
    people.w.rule("server")
    id_ = people.save("ada", people.new("ada", "bob", "eve", readers="server"))
    people.do("bob", ANSWER, id_, {"answer": "no", "text": "I am ill"})
    win.open("ada", id_)
    row = win.box.locator(".cal-person", has_text="bob")
    expect(row).to_contain_text("I am ill")
    expect(row).not_to_contain_text("not certain")
    people.new_key("bob")
    people.do("bob", ANSWER, id_, {"answer": "no", "text": "I am still ill"})
    win.open("ada", id_)
    expect(row).to_contain_text("I am still ill")
    expect(row).to_contain_text("It is not certain that bob wrote this.")
    people.new_key("eve")
    people.do("eve", ANSWER, id_, {"answer": "yes", "text": "I bring cake"})
    win.open("ada", id_)
    eves = win.box.locator(".cal-person", has_text="eve")
    expect(eves).to_contain_text("I bring cake")
    expect(eves).not_to_contain_text("not certain")


def _answers_kept(people, name):
    """The rows of what somebody answered, as they are kept."""
    from app.core.models import CalendarAnswer
    rows = CalendarAnswer.__table__
    with people.w.factory() as db:
        return [dict(row) for row in db.execute(rows.select().where(
            rows.c.user_id == getattr(people.w, name))).mappings()]


def _kept(people, row, **other):
    """That row is kept so from now on, whatever was sealed with it."""
    from app.core.models import CalendarAnswer
    rows = CalendarAnswer.__table__
    with people.w.factory() as db:
        db.execute(rows.update().where(rows.c.id == row["id"]).values(**{**row, **other}))
        db.commit()


def test_an_answer_from_before_is_said_to_be_one(win, people):
    """The vault gives an answer again that the page saw taken back. Mutation: nothing is said of it: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "I come"})
    [first] = _answers_kept(people, "bob")
    people.do("bob", ANSWER, id_, {"answer": "no", "text": "I do not"})
    row = win.box.locator(".cal-person", has_text="bob")
    win.open("ada", id_)
    expect(row).to_contain_text("I do not")
    expect(row).not_to_contain_text("newer answer")
    _kept(people, first)
    win.open("ada", id_)
    expect(row).to_contain_text("I come")
    expect(row).to_contain_text("You have seen a newer answer of theirs.")


def test_a_time_that_the_vault_does_not_say_was_suggested_is_shown_and_not_taken(win, people):
    """The note alone says it, so the two do not agree. Mutations: it can be taken all the same, or the organiser can
    keep the time against it: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "no", "text": "", "proposes": [
        at(DAY, "14:00") // 1000, at(DAY, "15:00") // 1000]})
    waits = win.box.locator(".cal-suggested > li")
    win.open("ada", id_)
    expect(waits.get_by_role("button", name="Take this time")).to_be_visible()
    expect(waits).not_to_contain_text("something else")
    [row] = _answers_kept(people, "bob")
    _kept(people, row, suggestion=None)
    win.open("ada", id_)
    expect(waits).to_contain_text(win.clock("14:00"))
    expect(waits).to_contain_text("The note with it says something else.")
    expect(waits.locator(".btn")).to_have_count(0)


def test_no_answer_is_in_doubt_before_its_note_was_asked_for(win, people):
    """Mutation: that it is not certain stands there until the notes come: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "I come"})
    win.page.evaluate("""() => { const real = window.desks.ada;
        window.desks.ada = Object.freeze({ ...real, notes: async (sheet) => {
            await new Promise((done) => { window.goOn = done; });
            return real.notes(sheet); } }); }""")
    win.open("ada", id_)
    row = win.box.locator(".cal-person", has_text="bob")
    expect(row).to_contain_text("Yes")
    expect(row).not_to_contain_text("not certain")
    win.page.evaluate("() => window.goOn()")
    expect(row).to_contain_text("I come")
    expect(row).not_to_contain_text("not certain")


def test_an_event_goes_over_midnight(win, people):
    win.open("ada")
    win.box.get_by_label("Title").fill("Night work")
    win.box.get_by_label("From", exact=True).fill("23:00")
    win.box.get_by_label("To", exact=True).fill("01:30")
    win.press("Save")
    [[start, end, _what]] = people.read("ada", win.closed())["event"]["times"]
    assert (start, end - start) == (at(DAY, "23:00") // 1000, 9000)


def test_a_vote_is_taken_part_in_and_ended_in_the_window(win, people):
    entered = [{"day": DAY, "clock": clock, "minutes": 60, "zone": "Europe/Athens"} for clock in ("09:00", "13:00")]
    id_ = people.save("ada", people.new("ada", "bob", state="vote", when=entered))
    win.open("bob", id_)
    win.box.locator(".cal-vote-answers").nth(1).get_by_text("Yes").click()
    win.says("1 of 1 has voted.")
    win.open("ada", id_)
    win.box.get_by_role("button", name=re.compile("^Take")).nth(1).click()
    expect(win.box.locator(".cal-vote")).to_have_count(0)
    got = people.read("bob", id_)
    assert (got["event"]["state"], len(got["event"]["times"])) == ("planned", 1)
    assert win.said() == f"The time is {win.when(DAY, '13:00')}. 1 person is told."
    assert got["event"]["times"][0][0] == at(DAY, "13:00") // 1000


def test_a_vote_that_only_the_vault_says_is_asked_about_before_its_time_is_taken(win, people):
    """Mutation: the notes are not looked at: caught."""
    entered = [{"day": DAY, "clock": clock, "minutes": 60, "zone": "Europe/Athens"} for clock in ("09:00", "13:00")]
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "eve", state="vote", when=entered))
    first = at(DAY, "09:00") // 1000
    for name, word in (("bob", "yes"), ("cyd", "no"), ("eve", "yes")):
        people.do(name, ANSWER, id_, {"answer": word, "time": first})

    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            for person in event["people"]:
                for one in person["answers"]:
                    one["answer"] = "yes"
        return answer
    people.change = lie
    win.open("ada", id_)
    win.says("3 of 3 have voted.")
    take = win.box.get_by_role("button", name=re.compile("^Take")).first
    take.click()
    win.title("Ask them first?")
    win.says("It is not certain how cyd voted.")
    win.press("Go back")
    assert people.read("ada", id_)["event"]["state"] == "vote"
    take.click()
    win.press("Take this time")
    expect(win.box.locator(".cal-vote")).to_have_count(0)
    assert people.read("ada", id_)["event"]["state"] == "planned"


def test_somebody_who_answers_while_the_event_is_being_read_is_shown_as_they_wrote(win, people):
    """Their note is there and their answer in the event is the one before. Mutation: it is not read again: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "no", "text": "I am ill"})
    before = [people.read("ada", id_)["event"]["people"]]
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "I am well"})

    def first(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            if before:
                event.update(people=before.pop(), tag="before")
        return answer
    people.change = first
    win.open("ada", id_)
    row = win.box.locator(".cal-person", has_text="bob")
    expect(row).to_contain_text("I am well")
    expect(row.locator(".cal-state")).to_have_text("Yes")
    expect(row).not_to_contain_text("vault")


def test_a_key_that_is_not_open_is_opened_from_the_window(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.page.evaluate("() => { window.spare = window.has.bob; window.has.bob = null; }")
    win.open("bob", id_)
    win.says("This is locked. Your passphrase opens it.")
    win.press("Unlock")
    win.title("Lunch")


def _locked(win, name):
    win.page.evaluate("(name) => { window.spare = window.has[name]; window.has[name] = null; }", name)


def test_whoever_answers_what_is_locked_is_asked_for_the_passphrase_and_has_answered(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    _locked(win, "bob")
    win.open("bob", id_)
    win.press("Yes")
    expect(win.box.locator(".cal-answer")).to_contain_text("You said yes.")
    win.title("Lunch")
    assert win.page.evaluate("() => window.unlocked") == 1


def test_an_answer_to_what_became_another_event_while_it_was_unlocked_is_not_given(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    _locked(win, "bob")
    win.open("bob", id_)
    people.run("ada", "desk.readOne(a).then((s) => desk.save(desk.draftOf(s, { when: b })))", id_, [
        {"day": DAY, "clock": "14:00", "minutes": 60, "zone": "Europe/Athens"}])
    win.press("Yes")
    expect(win.box.locator(".cal-news")).to_contain_text("It was changed just now.")
    win.title("Lunch")
    expect(win.box.locator(".cal-answer")).to_contain_text("Will you come?")


def test_whoever_does_not_unlock_has_not_answered(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    _locked(win, "bob")
    win.page.evaluate("() => { window.refuses = true; }")
    win.open("bob", id_)
    win.press("Maybe")
    win.page.wait_for_function("() => window.unlocked === 1")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    expect(win.box.locator(".cal-answer")).to_contain_text("Will you come?")
    expect(win.box.get_by_role("alert")).to_be_empty()


def test_what_went_wrong_is_said_where_it_is_seen(win, people, monkeypatch):
    """Not behind the buttons, which stand over the end of a window that scrolls."""
    id_ = people.save("ada", people.new("ada", "bob", text="A long story. " * 80))
    win.page.set_viewport_size({"width": 900, "height": 500})
    win.open("bob", id_)

    def no_luck(*_args, **_more):
        raise cal.CalendarError(409, "No luck today.", "luck")
    monkeypatch.setattr(cal, "answer", no_luck)
    win.press("Yes")
    expect(win.box.get_by_role("alert")).to_have_text("No luck today.")
    _seen(win)


def _seen(win):
    """What the window says stands in sight, its first line and its last."""
    said = win.box.get_by_role("alert")
    expect(said).not_to_be_empty()
    assert said.evaluate("""(node) => { const box = node.getBoundingClientRect(); const x = box.left + box.width / 2;
        return [box.top + 12, box.bottom - 16].map((y) => document.elementFromPoint(x, y) === node); }""") == [
            True, True], said.bounding_box()


SIZES = [(1280, 800), (1366, 768), (375, 812), (360, 640)]


@pytest.mark.parametrize("size", SIZES, ids=str)
def test_that_an_event_was_changed_elsewhere_is_seen_before_a_press_writes_over_it(win, people, size):
    """The sentence stood behind the buttons, and whoever pressed Save a second time wrote over what they had never
    read of. Mutations: it is not brought into sight, the next press is taken at once: each caught."""
    win.page.set_viewport_size({"width": size[0], "height": size[1]})
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Mine")
    people.save("ada", people.draft("ada", id_, title="Theirs"))
    # A second press that was made while the first was on its way comes in with the sentence, and a moment later.
    win.page.evaluate("""() => { const box = [...document.querySelectorAll('.cal-window')].pop();
        window.more = 0;
        new MutationObserver((_all, it) => { it.disconnect();
            for (const after of [0, 300]) setTimeout(() => { window.more += 1;
                box.querySelector('.modal-footer .btn-primary').click(); }, after);
        }).observe(box.querySelector('.cal-said'), { childList: true, characterData: true, subtree: true }); }""")
    win.press("Save")
    win.says("changed on another page of yours")
    _seen(win)
    win.page.wait_for_function("() => window.more === 2")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    expect(win.box.get_by_label("Title")).to_have_value("Mine")
    assert people.read("ada", id_)["words"]["title"] == "Theirs"
    win.press("Save")
    win.closed()
    assert people.read("ada", id_)["words"]["title"] == "Mine"


def test_that_somebody_came_into_an_event_meanwhile_is_read_before_the_next_save(win, people):
    """They would get what was written without them. Mutation: the next press is taken at once here: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.run("bob", "desk.leave(a)", id_)
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Without bob")
    people.run("bob", "desk.comeBack(a)", id_)
    win.press("Save")
    win.says("bob is in this event since you opened it")
    save = win.box.get_by_role("button", name="Save", exact=True)
    expect(save).to_have_attribute("aria-disabled", "true", timeout=500)
    save.evaluate("(node) => node.click()")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    assert people.read("bob", id_)["words"]["title"] == "Lunch"
    expect(save).not_to_have_attribute("aria-disabled", "true")
    win.press("Save")
    win.closed()
    assert people.read("bob", id_)["words"]["title"] == "Without bob"


def test_an_answer_to_an_event_that_became_another_one_is_not_given_by_a_second_press(win, people):
    """Mutation: the next press is taken at once: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    win.page.evaluate("""() => { const box = [...document.querySelectorAll('.cal-window')].pop();
        window.more = 0;
        new MutationObserver((_all, it) => { if (!/Please answer again/.test(box.textContent)) return;
            it.disconnect();
            for (const after of [0, 100, 300]) setTimeout(() => { window.more += 1;
                [...box.querySelectorAll('.cal-answers .btn')].find((one) => one.textContent === 'Yes').click();
            }, after);
        }).observe(box, { childList: true, characterData: true, subtree: true }); }""")
    win.press("Yes")
    expect(win.box.locator(".cal-news")).to_contain_text("Please answer again.")
    win.page.wait_for_function("() => window.more === 3")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "false")
    win.press("Yes")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")


def test_a_step_left_while_its_buttons_rest_works_when_it_is_shown_again(win, people):
    """Its own buttons were gone from the window when the second was over. Mutation: only what is shown then is set
    free: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Mine")
    people.save("ada", people.draft("ada", id_, title="Theirs"))
    win.press("Save")
    win.says("changed on another page of yours")
    save = win.box.get_by_role("button", name="Save", exact=True)
    expect(save).to_have_attribute("aria-disabled", "true")
    win.page.keyboard.press("Escape")
    win.title("Leave without saving?")
    win.page.wait_for_timeout(1100)
    win.press("Go back")
    expect(save).to_be_visible()
    expect(save).not_to_have_attribute("aria-disabled", "true", timeout=1500)


@pytest.mark.parametrize("press", ["Take this time", "Keep"])
def test_a_suggested_time_is_not_decided_by_a_second_press_when_the_event_is_another_one(win, people, press):
    """bob suggests yet another time meanwhile. The first press said "Nothing was done.", and the second one decided
    about the new one, which nobody had read. Mutation: these two are taken at once: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    half_two = [at(DAY, "14:30") // 1000, at(DAY, "15:30") // 1000]
    people.do("bob", ANSWER, id_, {"answer": "maybe", "proposes": half_two})
    win.open("ada", id_)
    if press == "Keep":
        press = f"Keep {win.clock('09:00')} to {win.clock('10:00')}"
    expect(win.box.get_by_role("button", name=press)).to_be_visible()
    three = [at(DAY, "15:00") // 1000, at(DAY, "16:00") // 1000]
    people.do("bob", ANSWER, id_, {"answer": "no", "proposes": three})
    before = people.read("ada", id_)["event"]
    win.page.evaluate("""(name) => { const box = [...document.querySelectorAll('.cal-window')].pop();
        window.looks = [];
        new MutationObserver((_all, it) => { if (!/It was changed just now/.test(box.textContent)) return;
            it.disconnect();
            for (const after of [100, 300]) setTimeout(() => {
                const one = [...box.querySelectorAll('.cal-both .btn')].find((b) => b.textContent === name);
                window.looks.push(one.getAttribute('aria-disabled'));
                one.click();
            }, after);
        }).observe(box, { childList: true, characterData: true, subtree: true }); }""", press)
    win.press(press)
    expect(win.box.locator(".cal-news")).to_contain_text("Nothing was done.")
    win.page.wait_for_function("() => window.looks.length === 2")
    assert win.page.evaluate("() => window.looks") == ["true", "true"], "a press that is not taken looks so"
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    now = people.read("ada", id_)["event"]
    assert (now["revision"], now["people"]) == (before["revision"], before["people"])
    expect(win.box.get_by_role("button", name=press)).not_to_have_attribute("aria-disabled", "true")
    win.press(press)
    win.page.wait_for_function("() => window.corner.length")


def test_who_suggests_another_time_does_not_read_that_the_organiser_alone_can_see_it(win, people):
    """The vault holds the note where it holds the event. Mutation: the sentence of an event nobody else can read:
    caught."""
    id_ = people.save("ada", people.new("ada", "bob", readers="server"))
    win.open("bob", id_)
    expect(win.box.locator(".modal-body")).to_contain_text("Administrators can read it.")
    win.press("Another time")
    win.title("Suggest another time")
    expect(win.box.locator(".cal-ask")).to_contain_text("The organiser decides.")
    expect(win.box.locator(".cal-ask")).not_to_contain_text(re.compile("only the organiser", re.I))


def test_that_the_changed_event_cannot_be_read_either_is_said(win, people):
    """The window said nothing at all then: the press did nothing that could be seen."""
    id_ = people.save("ada", people.new("ada"))
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Mine")
    people.save("ada", people.draft("ada", id_, title="Theirs"))
    win.page.evaluate("""() => { const real = window.fetch; window.fetch = (url, options) => (
        url.endsWith('/calendar/read') ? Promise.reject(new Error('gone')) : real(url, options));
        window.mend = () => { window.fetch = real; }; }""")
    win.press("Save")
    _seen(win)
    win.page.evaluate("() => window.mend()")
    win.press("Save")
    win.says("changed on another page of yours")
    expect(win.box.get_by_label("Title")).to_have_value("Mine")


# ---- a series ----

def test_a_time_that_was_taken_out_on_another_page_is_not_brought_back(win, people):
    """Bob's yes since is to the other times. Mutation: the page has no words for it: caught."""
    id_ = _series(people, "bob")
    second = at("2027-03-08", "09:00") // 1000
    win.open("ada", id_, second)
    win.press("Edit")
    win.press("Go on")
    win.box.get_by_label("Title").fill("Dinner")
    people.do("ada", "desk.readOne(a).then((s) => desk.setTime(s, b, 1, c))", id_, second)
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    win.press("Save")
    win.says("This event was changed on another page of yours meanwhile.")
    win.press("Save")
    win.says("This time was taken out of its series, or has an event of its own already. Nothing was saved.")
    expect(win.box.get_by_label("Title")).to_have_value("Dinner")
    assert [time[2] for time in people.read("bob", id_)["words"]["times"]] == [0, 1, 0, 0]


def test_one_time_of_a_series_gets_an_event_of_its_own(win, people):
    id_ = _series(people, "bob")
    second = at("2027-03-08", "09:00") // 1000
    win.open("ada", id_, second)
    win.press("Edit")
    win.title("Edit this event")
    win.press("Go on")
    win.title("Only Mon, Mar 8")
    expect(win.box.get_by_label("Day", exact=True)).to_have_value("2027-03-08")
    expect(win.box.get_by_label("Repeat", exact=True)).to_be_hidden()               # one time does not repeat
    win.box.get_by_label("From", exact=True).fill("11:00")
    expect(win.box.get_by_label("To", exact=True)).to_have_value("12:00")
    win.press("Save")
    if win.box.count():
        win.press("Save")
    own = win.closed()
    assert own != id_
    assert people.read("bob", own)["event"]["replaces"] == second
    assert [one[2] for one in people.read("bob", id_)["event"]["times"]] == [0, 2, 0, 0]


def test_this_one_and_all_after_it_is_a_series_of_its_own(win, people):
    id_ = _series(people, "bob")
    win.open("ada", id_, at("2027-03-15", "09:00") // 1000)
    win.press("Edit")
    win.box.get_by_label("This one and all after it").check()
    win.press("Go on")
    win.box.get_by_label("Title").fill("Later")
    win.box.get_by_label("From", exact=True).fill("10:00")
    win.press("Save")
    win.press("Save")
    new = win.closed()
    starts = [one[0] for one in people.read("bob", new)["event"]["times"]]
    assert starts == [at(day, "10:00") // 1000 for day in ("2027-03-15", "2027-03-22")]
    assert [one[0] for one in people.read("bob", id_)["event"]["times"]] == [
        at(day, "09:00") // 1000 for day in ("2027-03-01", "2027-03-08")]


def test_a_cut_that_failed_half_way_is_finished_and_not_done_twice(win, people):
    id_ = _series(people)
    win.open("ada", id_, at("2027-03-15", "09:00") // 1000)
    win.press("Edit")
    win.box.get_by_label("This one and all after it").check()
    win.press("Go on")
    win.box.get_by_label("Title").fill("Later")
    win.page.evaluate("""() => { const real = window.fetch; window.fetch = (url, options) => (
        options.method === 'PUT' ? Promise.reject(new Error('cut')) : real(url, options));
        window.mend = () => { window.fetch = real; }; }""")
    win.press("Save")
    win.says("The old one still has these times too")
    _seen(win)
    win.page.evaluate("() => window.mend()")
    win.press("Save")
    win.closed()
    made = [one for one in people.answers if one[1:3] == ("POST", "/calendar/events")]
    assert len(made) == 2, "the new series was saved twice"          # the series, and what goes on from it
    assert len(people.read("ada", id_)["event"]["times"]) == 2


def test_one_time_is_cancelled_and_then_the_series(win, people):
    id_ = _series(people, "bob")
    win.open("ada", id_, at("2027-03-08", "09:00") // 1000)
    win.press("Cancel event")
    win.title("Cancel this event?")
    assert win.box.locator(".modal-footer button").all_inner_texts() == ["Keep it", "Cancel event"]
    # What becomes of it follows the choice: one goes, of the series the word stays.
    win.says("Everybody invited is told. This one goes out of their calendars.")
    win.box.get_by_label("The whole series").check()
    win.says("Everybody invited is told. It stays in their calendars, marked as cancelled.")
    win.box.get_by_label("This one and all after it").check()
    win.says("Everybody invited is told. These go out of their calendars.")
    win.box.get_by_label("Only this one").check()
    win.press("Cancel event")
    win.title("Every week")
    assert [one[2] for one in people.read("bob", id_)["event"]["times"]] == [0, 1, 0, 0]
    win.press("Cancel event")
    win.box.get_by_label("The whole series").check()
    win.press("Cancel event")
    expect(win.box.locator(".cal-gone")).to_have_text("Cancelled by you")
    win.open("bob", id_)
    expect(win.box.locator(".cal-gone")).to_have_text("Cancelled by ada")
    expect(win.box.locator(".cal-answers")).to_have_count(0)
    expect(win.box).not_to_contain_text("Every Monday")
    expect(win.box.get_by_role("button", name="Take the whole series out of my calendar")).to_be_visible()


def test_of_a_cancelled_event_the_day_the_people_and_the_way_out_are_left(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd", text="Bring the plan", place="Room 2"))
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    people.do("cyd", "desk.leave(a)", id_)
    people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", id_)
    for name, out in (("ada", "Delete for everybody"), ("bob", "Take it out of my calendar")):
        win.open(name, id_)
        win.title("Lunch")
        expect(win.box.locator(".cal-gone")).to_contain_text("Cancelled by ")
        # Whoever left is not gone without a word.
        assert win.box.locator(".cal-state").all_inner_texts() == ["Left"] * (name == "ada")
        expect(win.box.locator(".cal-tag")).to_have_text("Organiser")
        expect(win.box.locator("select, input, .cal-turn, .cal-counts:not(:empty)")).to_have_count(0)
        for text in ("Remind me", "can read it", "Category", "answered", "Room 2", "Bring the plan", "calendar file"):
            expect(win.box.locator(".modal-body")).not_to_contain_text(text)
        assert win.box.locator(".modal-footer button").all_inner_texts() == [out]
    win.press("Take it out of my calendar")
    assert win.closed() == id_ and win.said() == "Taken out of your calendar."
    with pytest.raises(Failed):
        people.read("bob", id_)
    win.open("ada", id_)
    win.press("Delete")                             # bob and cyd are out of it already
    win.says("It goes out of the calendar for good.")
    win.press("Delete")
    assert win.closed() == id_
    with pytest.raises(Failed):
        people.read("cyd", id_)


# ---- what the vault says, and what is lost ----

def test_a_cancelling_the_organiser_did_not_seal_names_nobody_who_did_it(win, people):
    """The event itself does not say it, so neither does the window. Mutation: it names the organiser: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    status, _body = people.w.ask(people.w.ada, "POST", f"/calendar/events/{id_}/cancel")
    assert status == 200
    win.open("bob", id_)
    expect(win.box.locator(".cal-gone")).to_have_text("Cancelled")


def test_what_cannot_be_opened_is_written_over_only_after_a_yes(win, people):
    id_ = people.save("ada", people.new("ada"))
    people.new_key("ada")
    win.open("ada", id_)
    win.says("it was saved before you set up your passphrase anew")
    win.says("Look on your other devices first.")
    win.press("Write it anew")
    win.box.get_by_label("Title").fill("Lunch again")
    win.press("Save")
    win.title("Write over what is there?")
    expect(win.box.get_by_role("button", name="Go back")).to_be_focused()
    assert people.read("ada", id_)["event"]["revision"] == 1
    win.press("Write over it")
    win.closed()
    assert people.read("ada", id_)["words"]["title"] == "Lunch again"


def test_somebody_who_left_is_named_and_can_come_back_until_the_window_closes(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.press("Leave this event")
    win.press("Leave")
    win.says("You left this event.")
    win.press("Come back")
    win.title("Lunch")
    win.press("Leave this event")
    win.press("Leave")
    win.says("You left this event.")
    win.open("ada", id_)
    win.says("bob has left this event.")
    win.says("Can come back")


def test_who_came_back_and_could_not_read_it_is_not_told_that_they_cannot_come_back(win, people):
    """They are in it again, and only the reading failed. Mutation: the next press comes back once more, which the vault
    refuses: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.press("Leave this event")
    win.press("Leave")
    win.says("You left this event.")
    ask, fails = people.w.ask, [True]

    def busy(who, method, path, body=None):
        if path == "/calendar/read" and fails:
            fails.clear()
            return 503, {"detail": "The vault is busy."}
        return ask(who, method, path, body)
    people.w.ask = busy
    win.press("Come back")
    win.says("The vault is busy.")
    win.press("Come back")
    expect(win.box.get_by_role("button", name="Leave this event")).to_be_visible()


def test_the_window_goes_on_hearing_of_the_event_unless_they_have_left(win, people):
    """Leaving is refused, and later they leave and come back. Mutations: the window forgets the event before the vault
    has answered; it stays deaf after they came back: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.press("Leave this event")
    ask, fails = people.w.ask, [True]

    def busy(who, method, path, body=None):
        if "leave" in path and fails:
            fails.clear()
            return 503, {"detail": "The vault is busy."}
        return ask(who, method, path, body)
    people.w.ask = busy
    win.press("Leave")
    win.says("The vault is busy.")
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    win.hears()
    win.press("Stay")
    win.title("Dinner")
    win.press("Leave this event")
    win.press("Leave")
    win.says("You left this event.")
    win.press("Come back")
    expect(win.box.get_by_role("button", name="Leave this event")).to_be_visible()
    people.save("ada", people.draft("ada", id_, title="Supper"))
    win.hears()
    win.title("Supper")


@pytest.mark.parametrize("wide", [320, 390, 600])
def test_the_hour_of_another_time_has_room_on_a_phone(win, people, wide):
    """With a clock of twelve hours it is "10:00 AM" and a button. Mutation: only what the day leaves it: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.page.set_viewport_size({"width": wide, "height": 800})
    win.open("bob", id_)
    win.press("Another time")
    day, hour = (win.box.get_by_label(name, exact=True).bounding_box() for name in ("Day", "From"))
    assert hour["width"] >= 130
    assert max(one["x"] + one["width"] for one in (day, hour)) <= wide


@pytest.mark.parametrize("all_of_them", [False, True])
def test_who_has_left_reads_so_also_when_the_page_hears_of_it(win, people, all_of_them):
    """The page hears of the change at once, while the vault still answers and after it. Mutations: the window looks for
    the event it has left, and says that it is not there any more in the place of the way back; it looks for no event
    at all, and breaks: each caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    errors = []
    win.page.on("pageerror", lambda error: errors.append(str(error)))
    win.press("Leave this event")
    if all_of_them:
        win.box.get_by_label("Also remove all other events from ada").check()
    win.page.evaluate("""() => {
        const leave = window.made.modal.querySelector('.modal-footer .btn-danger');
        leave.click();
        window.made.heard();
    }""")
    said = "You left 1 event." if all_of_them else "You left this event."
    win.says(said)
    win.hears()
    win.page.wait_for_timeout(300)
    win.says(said)
    if not all_of_them:
        win.press("Come back")
        win.title("Lunch")
    assert errors == []


def test_an_event_of_a_deleted_account_is_left_for_good_and_says_so(win, people):
    """Nobody can let them in again, and it is in no list of the settings. Mutations: the sentence promises a way back,
    the button stands there and is refused: each caught."""
    from app.core.models import User
    id_ = people.save("ada", people.new("ada", "bob", when=[
        {"day": "2026-12-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}]))
    with people.w.factory() as db:
        calendar_gone.person_leaves(db, people.w.ada)           # it is over, so it stays in their calendars
        db.delete(db.get(User, people.w.ada))
        db.commit()
    win.open("bob", id_)
    win.press("Leave this event")
    win.says("It goes out of your calendar for good.")
    expect(win.box.locator(".modal-body")).not_to_contain_text("You can come back")
    win.press("Leave")
    win.says("You left this event.")
    expect(win.box.get_by_role("button", name="Come back")).to_have_count(0)
    assert people.run("bob", "desk.left()")["events"] == []


def test_who_came_back_while_it_was_written_stays_in_it_unless_taken_out_by_hand(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.run("bob", "desk.leave(a)", id_)
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    people.run("bob", "desk.comeBack(a)", id_)
    win.press("Save")
    win.says("bob is in this event since you opened it")
    expect(win.box.get_by_role("list", name="Invited").get_by_role("listitem")).to_have_count(3)
    assert people.read("bob", id_)["words"]["title"] == "Lunch"
    win.press("Save")
    win.closed()
    assert [people.read(name, id_)["words"]["title"] for name in ("bob", "cyd")] == ["Dinner", "Dinner"]


def test_the_organiser_closes_the_way_back_and_opens_it_where_it_stands(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    for name in ("bob", "cyd"):
        people.run(name, "desk.leave(a)", id_)
    win.open("ada", id_)
    win.says("bob and cyd have left this event.")
    row = win.box.get_by_role("list", name="Left this event").get_by_role("listitem").filter(has_text="cyd")
    expect(row).to_contain_text("Can come back")
    row.get_by_role("button", name="Do not let them back: cyd").click()
    expect(row).to_contain_text("Cannot come back")
    again = row.get_by_role("button", name="Let them back: cyd")
    expect(again).to_be_focused()
    with pytest.raises(Failed, match="You cannot come back to this event."):
        people.run("cyd", "desk.comeBack(a)", id_)
    assert people.run("cyd", "desk.left()")["events"] == [] and len(people.run("bob", "desk.left()")["events"]) == 1
    again.press("Enter")
    expect(row).to_contain_text("Can come back")
    people.run("cyd", "desk.comeBack(a)", id_)
    # Opened again, the window says what there is.
    win.open("ada", id_)
    win.says("bob has left this event.")


def test_everything_from_one_person_goes_in_one_press_and_a_question(win, people, monkeypatch):
    """Crossed out or not, over or not: for whoever finds a calendar full of what somebody else put into it."""
    monkeypatch.setattr(cal, "MOST_LEFT_AT_ONCE", 2)            # the page asks again for what one request leaves
    ids = [people.save("ada", people.new("ada", "bob", title=f"No {n}")) for n in range(3)]
    people.run("ada", "desk.readOne(a).then((s) => desk.cancel(s))", ids[1])
    cyds = people.save("cyd", people.new("cyd", "bob"))
    win.open("bob", ids[0])
    # Behind leaving, and not beside it: the window itself says nothing of it.
    expect(win.box.get_by_text("all other events")).to_have_count(0)
    win.press("Leave this event")
    what = win.box.get_by_text("You leave every event ada made, also past ones.")
    expect(what).to_be_hidden()
    win.box.get_by_label("Also remove all other events from ada").check()
    expect(what).to_be_visible()
    win.press("Leave")
    win.title("Removed")
    win.says("You left 3 events.")
    win.box.locator(".modal-footer").get_by_role("button", name="Close").click()
    win.closed()
    assert len(people.run("bob", "desk.left()")["events"]) == 3
    assert people.read("bob", cyds)["words"]["title"]


def test_the_organiser_comes_first_and_is_marked_as_the_one_who_invites(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    for name, first in (("ada", "ada (you) Organiser"), ("bob", "ada Organiser")):
        win.open(name, id_)
        rows = win.box.get_by_role("list", name="People").get_by_role("listitem")
        expect(rows).to_have_count(3)
        expect(rows.first.locator(".cal-who")).to_have_text(first)
        expect(win.box.locator(".cal-tag")).to_have_count(1)
        expect(win.box.locator(".cal-heading")).to_have_text("People2 not answered yet")


def test_what_is_for_one_person_alone_stands_under_one_heading(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.habits = {"remind": 15}
    win.open("bob", id_)
    own = win.box.get_by_role("group", name="Only for you")
    expect(own.get_by_label("Remind me").locator("option").first).to_have_text("15 minutes before (my setting)")
    expect(own.get_by_label("Others see me as")).to_be_visible()


def test_a_series_says_who_is_not_in_the_times_that_were_changed(win, people):
    id_ = _series(people, "bob")
    sheet = "desk.readOne(a).then((s) => desk.save({ ...desk.draftOf(s, { title: 'Moved', people: b }), " \
            "id: crypto.randomUUID(), base: null, series: { sheet: s, start: s.words.times[1][0] }, when: [{ day: " \
            "'2027-03-09', clock: '10:00', minutes: 60, zone: 'Europe/Athens' }], months: null }))"
    people.run("ada", sheet, id_, [people.id["ada"], people.id["bob"]])
    people.save("ada", people.draft("ada", id_, people=[people.id[name] for name in ("ada", "bob", "cyd")]))
    win.open("ada", id_)
    rows = win.box.get_by_role("list", name="People").get_by_role("listitem")
    expect(rows.filter(has_text="cyd")).to_contain_text("Not invited to 1 time that you changed.")
    expect(rows.filter(has_text="bob")).not_to_contain_text("Not invited")


def test_whoever_left_meanwhile_is_taken_out_after_one_sentence(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    people.run("bob", "desk.leave(a)", id_)
    win.press("Save")
    win.title("Somebody has left")
    win.says("bob has left this event. When you save, they are taken out and cannot come back by themselves, unless "
             "you let them.")
    win.press("Take them out and save")
    win.closed()
    assert people.run("bob", "desk.left()")["events"] == []
    assert people.read("cyd", id_)["words"]["title"] == "Dinner"


def test_somebody_who_has_a_key_by_now_is_let_in(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    people.new_key("bob")
    win.open("ada", id_)
    win.says("bob cannot read this event yet.")
    win.press("Let them read it")
    win.says("Security code: ")
    win.box.get_by_label("bob can read it").check()
    win.press("Save")
    win.title("Lunch")
    expect(win.box.get_by_role("button", name="Let them read it")).to_have_count(0)
    assert people.read("bob", id_)["words"]["title"] == "Lunch"


def test_somebody_without_a_passphrase_is_told_to_choose_one_first(win, people):
    """Nobody can let them read it before that. Mutations: everybody is sent there, also who has a passphrase; the
    window does not look again once there is one: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "eve"))
    win.open("eve", id_)
    choose = win.box.get_by_role("button", name="Choose a passphrase")
    win.says("You cannot read this yet. Choose your passphrase first, then the organiser can let you.")
    win.page.evaluate("() => { window.refuses = true; }")          # as the page does it: the set-up opens
    choose.click()
    win.page.wait_for_function("() => window.goes_on")
    assert win.page.evaluate("() => window.back") == "Go on to the event"
    people.new_key("eve")
    win.page.evaluate("() => { window.goes_on(); }")
    win.says("You cannot read this yet. The organiser can let you.")
    expect(choose).to_have_count(0)
    # Whoever has one and has not entered it is not asked for another.
    win.page.evaluate("() => { window.eves = window.has.eve; window.has.eve = null; }")
    win.open("eve", id_)
    win.says("You cannot read this yet. The organiser can let you.")
    expect(choose).to_have_count(0)
    win.page.evaluate("() => { window.has.eve = window.eves; }")
    win.open("ada", id_)
    win.says("eve cannot read this event yet.")
    win.press("Let them read it")
    win.box.get_by_label("eve can read it").check()
    win.press("Save")
    expect(win.box.get_by_role("button", name="Let them read it")).to_have_count(0)     # the title is there before that
    win.open("eve", id_)
    win.title("Lunch")


def test_nobody_is_sent_to_choose_a_passphrase_for_nothing(win, people):
    """In a cancelled event nobody lets anybody read. And whether there is a passphrase is one question more to the
    vault: without its answer the event is shown all the same. Mutations: the button stands there too; the refusal is
    said in the place of the event: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "eve"))
    shown = people.save("ada", people.new("ada", "bob", "eve", readers="server"))
    asked = "https://eve.ask.test/calendar/public-keys"
    win.page.route(asked, lambda route: route.abort())
    win.open("eve", shown)
    win.title("Lunch")
    win.page.unroute(asked)
    people.run("ada", "desk.readOne(a).then((sheet) => desk.cancel(sheet))", id_)
    win.open("eve", id_)
    win.says("Cancelled")
    expect(win.box.get_by_role("button", name="Choose a passphrase")).to_have_count(0)


def test_what_administrators_can_read_everybody_invited_reads_and_the_rest_is_said(win, people):
    """"tomas cannot read this event yet", said the organiser's window, and they read it. What they cannot do is
    suggest another time, and nobody told them why. Mutations: the sentence for the closed events stays; the person is
    told nothing; the organiser's name is left out: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "eve", readers="server"))
    another = win.box.get_by_role("button", name="Another time")
    answer = win.box.locator(".cal-answer")
    win.open("eve", id_)
    win.title("Lunch")
    expect(another).to_have_count(0)
    expect(answer).to_contain_text("To suggest another time, choose your passphrase first.")
    wide = win.box.locator(".cal-cannot").evaluate("(n) => n.offsetWidth / n.parentElement.offsetWidth")
    assert wide > .98, "it stands in one of the columns"
    win.page.evaluate("() => { window.refuses = true; }")
    win.press("Choose a passphrase")
    win.page.wait_for_function("() => window.goes_on")
    people.new_key("eve")
    win.page.evaluate("() => { window.goes_on(); }")
    expect(answer).to_contain_text("You cannot suggest another time yet, because you chose your passphrase after you "
                                   "were invited. ada is asked to let you when they open this event.")
    expect(another).to_have_count(0)
    win.open("ada", id_)
    win.says("eve can read this event, but cannot suggest another time yet.")
    win.press("Let them")
    expect(win.box.get_by_role("button", name="Let them", exact=True)).to_have_count(0)
    win.open("eve", id_)
    expect(another).to_be_visible()
    expect(answer).not_to_contain_text("passphrase")
    win.open("bob", id_)
    expect(another).to_be_visible()
    expect(answer).not_to_contain_text("passphrase")


def test_where_no_other_time_is_taken_it_is_the_note_that_is_missing(win, people):
    id_ = people.save("ada", people.new("ada", "bob", readers="server", may_propose=False))
    vote = people.save("ada", people.new("ada", "bob", readers="server", state="vote", when=[
        {"day": DAY, "clock": clock, "minutes": 60, "zone": "Europe/Athens"} for clock in ("09:00", "11:00")]))
    people.new_key("bob")
    win.open("bob", id_)
    expect(win.box.locator(".cal-answer")).to_contain_text("You cannot write a note with your answer yet")
    win.open("ada", id_)
    win.says("bob can read this event, but cannot write a note with their answer yet.")
    win.open("ada", vote)                                          # they lack nothing for that
    expect(win.box.get_by_role("button", name="Let them")).to_have_count(0)


def test_a_change_from_another_page_is_said_before_it_is_written_over(win, people):
    id_ = people.save("ada", people.new("ada"))
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Mine")
    people.save("ada", people.draft("ada", id_, title="Theirs"))
    win.press("Save")
    win.says("changed on another page of yours")
    assert people.read("ada", id_)["words"]["title"] == "Theirs"
    win.press("Save")
    win.closed()
    assert people.read("ada", id_)["words"]["title"] == "Mine"


def test_hidden_people_are_said_to_be_hidden_to_both_sides(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd", people_visible=False))
    win.open("bob", id_)
    win.says("The organiser does not show who is invited.")
    expect(win.box.locator(".cal-person", has_text="cyd")).to_have_count(0)
    win.open("ada", id_)
    win.says("The others cannot see who is invited.")
    win.press("Edit")
    unseen = win.box.get_by_text("The others see neither names nor how many.", exact=True)
    expect(unseen).to_be_visible()
    win.box.get_by_label("Show everybody who is invited").check()
    expect(unseen).to_be_hidden()
    win.press("Save")
    win.title("Show who is invited?")
    win.says("Everybody invited will see who else is invited.")


def test_a_reminder_is_for_this_person_alone_and_saved_at_once(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.box.get_by_label("Remind me").select_option("-1")
    win.says("Saved.")
    assert people.read("bob", id_)["event"]["mine"]["reminder_minutes"] == -1
    assert people.read("ada", id_)["event"]["mine"]["reminder_minutes"] is None


@pytest.mark.parametrize("width", [360, 390])
def test_what_was_answered_stands_on_one_line_of_a_phone(win, people, width):
    """It has the whole width, so it does not break in the middle with the room beside it empty."""
    win.page.set_viewport_size({"width": width, "height": 760})
    win.open("bob", people.save("ada", people.new("ada", "bob")))
    said = win.box.locator(".cal-answer > p")
    expect(said).to_have_text("Will you come?")
    assert said.evaluate("""p => { const all = document.createRange(); all.selectNodeContents(p);
        return all.getClientRects().length; }""") == 1


def test_whoever_says_no_is_offered_no_reminder(win, people):
    """Nobody is reminded of what they said no to, and it takes none of their time. Another answer brings both back."""
    id_ = people.save("ada", people.new("ada", "bob"))
    remind, shows = win.box.get_by_label("Remind me"), win.box.get_by_label("Others see me as")
    win.open("bob", id_)
    expect(win.box.locator(".cal-answer > p")).to_have_text("Will you come?")
    for answer, there, said in (("Maybe", 1, "maybe"), ("No", 0, "no"), ("Yes", 1, "yes")):
        win.box.get_by_role("button", name=answer, exact=True).click()
        expect(win.box.locator(".cal-answer > p")).to_have_text(f"You said {said}.")
        expect(remind).to_have_count(there)
        expect(shows).to_have_count(there)
    # No to one week of a series is no to that week: the reminder is of all of them.
    series = _series(people, "bob")
    win.open("bob", series, at(DAY, "09:00") // 1000)
    which = win.box.get_by_label("Your answer is for")
    expect(which.locator("option:checked")).to_have_text("For all of them")
    which.select_option("one")
    win.box.get_by_role("button", name="No", exact=True).click()
    expect(win.box.locator(".cal-answer > p")).to_have_text("You said no.")
    expect(remind).to_have_count(1)


def test_who_can_read_it_has_an_open_eye_or_a_closed_lock(win, people):
    sign = win.box.locator(".cal-with", has=win.page.locator(".cal-readers")).locator("use")
    for readers, icon in (("server", "#i-eye"), ("nobody", "#i-lock")):
        win.open("ada", people.save("ada", people.new("ada", "bob", readers=readers)))
        expect(sign).to_have_attribute("href", icon)
    win.open("ada")
    win.press("Change who can open this")
    who, sign = win.box.get_by_label("Who can open this?"), win.box.locator(".cal-opens use").first
    who.select_option("server")
    expect(sign).to_have_attribute("href", "#i-eye")
    who.select_option("nobody")
    expect(sign).to_have_attribute("href", "#i-lock")
    # With nobody invited there is nobody else who could.
    option = who.locator("option[value=nobody]")
    assert option.text_content() == "Only I can read it"
    win.invite("bob")
    assert option.text_content() == "Only the people invited can read it"


def test_one_meeting_of_a_series_says_of_which_and_when_it_was(win, people):
    """Mutations: the day it was is left out, the title of the series, the heading names no day: caught."""
    series = _series(people, "bob")
    second = at("2027-03-08", "09:00") // 1000
    win.open("ada", series, second)
    win.press("Edit")
    win.press("Go on")
    win.title("Only Mon, Mar 8")
    win.box.get_by_label("Day", exact=True).fill("2027-03-10")
    win.press("Save")
    win.closed()
    [[_start, one]] = people.read("ada", series)["event"]["moved"]
    win.open("bob", one)
    win.says("One meeting of a series. It was on Mon, Mar 8.")
    # Its title is known where the page has read the series.
    win.page.evaluate("""async ([id]) => {
        window.sheets = { [id]: await window.desks.bob.readOne(id) }; }""", [series])
    win.open("bob", one)
    win.says("One meeting of the weekly series Every week. It was on Mon, Mar 8.")


def test_whoever_answered_before_reads_what_is_new(win, people):
    """Mutations: the server says it to everybody, says none, the repeating reads as another time: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    draft = people.draft("ada", id_)
    weekly = {"every": "week", "step": 1, "days": [1], "weekStart": 1, "count": 3}
    people.save("ada", {**draft, "people": [people.id[name] for name in ("ada", "bob", "cyd")],
                        "when": [{**draft["when"][0], "rule": weekly}]})
    win.open("bob", id_)
    expect(win.box.locator(".cal-again")).to_have_text("It repeats every Monday now. Please answer again.")
    win.open("cyd", id_)
    expect(win.box.locator(".cal-again")).to_have_count(0)
    assert "was" not in people.read("cyd", id_)["event"]


@pytest.mark.parametrize("change, said", [
    ({"title": "Dinner"}, None), ({"people": ("bob", "cyd")}, "Invitations sent to 1 person."),
    ({"clock": "11:00", "people": ("bob", "cyd")},
     "Moved to {}. 1 person is told. Invitations sent to 1 person."),
    ({"minutes": 90}, "Saved. 1 person is told."), ({"day": "2027-03-03"}, "Moved to {}. 1 person is told.")])
def test_who_was_told_of_a_change_is_said_in_the_corner(win, people, change, said):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("ada", id_)
    win.press("Edit")
    if "title" in change:
        win.box.get_by_label("Title").fill(change["title"])
    if "clock" in change:
        win.box.get_by_label("From", exact=True).fill(change["clock"])
    if "minutes" in change:
        win.box.get_by_label("To", exact=True).fill("10:30")
    if "day" in change:
        win.box.get_by_label("Day", exact=True).fill(change["day"])
    if "people" in change:
        win.invite("cyd")
        win.press("Save")
        win.title("Is this cyd?")
        expect(win.box).not_to_have_attribute("aria-busy", "true")
    win.press("Save")
    win.closed()
    when = win.when(change.get("day", DAY), change.get("clock", "09:00"))
    assert win.page.evaluate("() => window.corner") == ([said.format(when)] if said else [])


def test_an_answer_stands_above_what_can_be_long_and_leaving_is_always_in_sight(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "dan", "eve", text="A line\n" * 40))
    for size in ({"width": 360, "height": 640}, {"width": 1280, "height": 760}):
        win.page.set_viewport_size(size)
        win.open("bob", id_)
        for name in ("Yes", "Maybe", "No", "Another time"):
            expect(win.box.locator(".cal-turn").get_by_role("button", name=name, exact=True)).to_be_in_viewport(ratio=1)
        expect(win.box.get_by_role("button", name="Yes")).to_be_focused()
        leave = win.box.locator(".modal-footer").get_by_role("button", name="Leave this event")
        expect(leave).to_be_in_viewport(ratio=1)
        leave.click()
        win.title("Leave this event?")


def test_what_finding_a_time_is_for_is_always_in_sight(win):
    win.open("ada")
    win.invite("bob")
    win.press("Find a time when everybody can")
    take = win.box.locator(".modal-footer").get_by_role("button", name=re.compile("^Take "))
    expect(take).to_be_in_viewport(ratio=1)
    expect(win.box.locator(".modal-footer").get_by_role("button", name="Ask for votes instead")).to_be_visible()


def test_people_stand_in_the_same_order_everywhere(win, people):
    id_ = people.save("ada", people.new("ada", "eve", "cyd", "dan", "bob"))
    def order(name):
        win.open(name, id_)
        return win.box.locator(".cal-who").evaluate_all(
            "(all) => all.map((one) => one.textContent)")
    assert order("cyd") == ["ada Organiser", "cyd (you)", "bob", "dan", "eve"]
    assert order("ada") == ["ada (you) Organiser", "bob", "cyd", "dan", "eve"]
    win.press("Edit")
    assert win.box.locator(".cal-form .cal-who").all_inner_texts() == [
        "ada", "bob", "cyd", "dan", "eve"]


def test_a_series_that_goes_on_is_shown_so_and_stays_one_until_an_end_is_chosen(win, people):
    """No page begins one yet; one of a later page is read, shown and not cut short by saving something else of it.
    Mutations: the form leaves the word out, it is shown as "until", a choice of an end keeps it: caught."""
    weekly = {"every": "week", "step": 1, "days": [1], "weekStart": 1}
    id_ = people.save("ada", people.new("ada", "bob", when=[{
        "day": DAY, "clock": "09:00", "minutes": 60, "zone": "Europe/Athens",
        "rule": {**weekly, "until": "2027-03-29", "goesOn": True}, "without": ["2027-03-29"]}]))
    win.open("bob", id_)
    win.says("Every Monday, goes on. Planned so far until March 22, 2027.")
    def edit(event):
        win.open("ada", event)
        win.press("Edit")
        win.box.get_by_label("The whole series").check()
        win.press("Go on")
    edit(id_)
    end = win.box.get_by_label("It ends")
    win.says("Every Monday, goes on")
    win.press("Change when the series ends")
    expect(end).to_have_value("on")
    expect(win.box.get_by_label("Last day of the series")).to_be_hidden()
    win.box.get_by_label("Title", exact=True).fill("Other")
    win.press("Save")
    win.closed()
    rule = people.read("bob", id_)["words"]["when"][0]["rule"]
    assert list(rule.items())[-2:] == [("until", "2027-03-29"), ("goesOn", True)]
    edit(id_)
    win.press("Change when the series ends")
    end.select_option("until")
    win.press("Save")
    win.closed()
    assert people.read("bob", id_)["words"]["when"][0]["rule"] == {**weekly, "until": "2027-03-29"}
    # No other series has the choice.
    edit(_series(people))
    win.press("Change when the series ends")
    expect(end).to_have_value("count")
    assert end.locator("option").count() == 2


def test_an_event_that_tells_the_server_only_its_months_is_moved_in_the_window(win, people):
    id_ = people.save("ada", people.new("ada", "bob", months=[202703, 202703]))
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Day", exact=True).fill("2027-04-30")
    win.box.get_by_label("From", exact=True).fill("10:00")
    win.box.get_by_label("Repeat", exact=True).select_option("month")
    win.press("Change when the series ends")
    win.box.get_by_label("It ends").select_option("count")
    win.box.get_by_label("How many times").fill("2")
    win.press("Find a time when everybody can")
    expect(win.box.get_by_role("button", name="Ask for votes instead")).to_have_count(0)
    win.press("Go back")
    win.press("Save")
    win.closed()
    seen = people.read("bob", id_)
    assert (seen["event"]["months"], seen["event"]["times"], seen["words"]["months"]) == (
        [202704, 202705], [], [202704, 202705])
    assert seen["words"]["times"][0][0] == at("2027-04-30", "10:00") // 1000 and seen["doubts"] == []


def test_an_event_known_by_its_months_says_that_nobody_is_reminded_and_offers_its_times(win, people):
    id_ = people.save("ada", people.new("ada", "bob", months=[202703, 202703]))
    nobody = "There are no reminders, because the vault does not know its times."
    tell = "Let the vault know the times"
    win.open("bob", id_)
    win.says(nobody)
    expect(win.box.get_by_label("Remind me")).to_be_disabled()
    expect(win.box.get_by_role("button", name=tell)).to_have_count(0)       # it is not Bob's to say
    win.page.keyboard.press("Escape")
    expect(win.box).to_have_count(0)
    win.open("ada", id_)
    win.says(nobody)
    win.press("Edit")
    expect(win.box.get_by_label("Remind me")).to_be_disabled()
    win.press("Save")                                                        # nothing is told unasked
    win.closed()
    assert people.read("bob", id_)["event"]["times"] == []
    win.open("ada", id_)
    win.press("Edit")
    win.press(tell)
    expect(win.box.get_by_label("Remind me")).to_be_focused()
    expect(win.box.get_by_text(nobody)).to_have_count(0)
    win.says("When you save, the vault learns the times and can remind everybody.")
    win.box.get_by_label("Remind me").select_option("30")
    win.press("Save")
    win.closed()
    seen = people.read("bob", id_)
    assert seen["words"]["months"] is None
    assert seen["event"]["times"] == seen["words"]["times"] != [] and seen["doubts"] == []
    assert people.read("ada", id_)["event"]["mine"]["reminder_minutes"] == 30
    win.open("bob", id_)
    expect(win.box.get_by_label("Remind me")).to_be_enabled()
    expect(win.box.get_by_text(nobody)).to_have_count(0)


# ---- what is shown as whose word ----

def _told(people, change):  # noqa: F811
    """The server answers with every event as ``change(event)`` leaves it."""
    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            change(event)
        return answer
    people.change = lie


def _flagged(answer):
    """Every key the server hands out was set up after an administrator changed the account."""
    for one in answer.get("keys", []) if isinstance(answer, dict) else []:
        if "public_key" in one:
            one["registered_after_admin_change"] = True
    return answer


def test_what_the_vault_says_otherwise_is_said_beside_the_event(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    _told(people, lambda event: event["times"][0].__setitem__(1, event["times"][0][1] + 60))
    win.open("bob", id_)
    win.says("The vault has other times for this event than the ones written in it.")


def test_an_answer_to_an_earlier_time_of_the_event_is_none(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    win.open("ada", id_)
    expect(win.box.locator(".cal-person", has_text="bob")).to_contain_text("Yes")
    draft = people.draft("ada", id_)
    people.save("ada", {**draft, "when": [{**draft["when"][0], "clock": "15:00"}]})
    win.open("ada", id_)
    expect(win.box.locator(".cal-person", has_text="bob")).to_contain_text("Not answered")
    win.open("bob", id_)
    expect(win.box.locator(".cal-again")).to_have_text(
        f"The time has changed. It was {win.when(DAY, '09:00')}. Please answer again.")
    wide = [win.box.locator(one).bounding_box()["width"] for one in (".cal-again", ".cal-answers")]
    assert wide[0] == pytest.approx(wide[1], abs=1), "it has the whole line"
    win.press("Yes")
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")
    expect(win.box.locator(".cal-again")).to_have_count(0)


def test_the_form_says_whose_answers_another_time_takes_away(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    said = win.box.locator(".cal-again")
    win.open("ada", id_)
    win.press("Edit")
    expect(said).to_be_hidden()
    win.box.get_by_label("Title").fill("Dinner")
    win.box.get_by_label("From", exact=True).fill("11:00")
    expect(said).to_have_text("2 people are told. 1 of them has answered and is asked again.")
    win.box.get_by_label("From", exact=True).fill("09:00")
    expect(said).to_be_hidden()
    people.do("cyd", ANSWER, id_, {"answer": "no"})
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Day", exact=True).fill("2027-03-02")
    expect(said).to_have_text("2 people are told and asked again.")
    win.box.get_by_role("button", name="Take cyd out").click()
    expect(said).to_have_text("1 person is told and asked again.")
    win.press("Save")
    win.closed()
    assert win.said() == f"Moved to {win.when('2027-03-02', '09:00')}. 1 person is told."
    # Bob is asked by now, so another change takes no answer away.
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("From", exact=True).fill("11:00")
    expect(said).to_have_text("1 person is told.")


def test_a_time_that_gets_an_event_of_its_own_and_stays_keeps_its_answers(win, people):
    id_ = _series(people, "bob", "cyd")
    first, week = at(DAY, "09:00") // 1000, 7 * 86400
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "Gladly"})
    people.do("cyd", ANSWER, id_, {"answer": "no", "text": "Not then", "time": first + week})
    win.open("ada", id_, first + week)
    win.press("Edit")
    win.box.get_by_label("Only this one").check()
    win.press("Go on")
    win.box.get_by_label("Title").fill("With a guest")
    expect(win.box.locator(".cal-again")).to_be_hidden()
    win.press("Save")
    own = win.closed()
    assert own != id_ and win.said() is None, "nobody is asked, and nobody is told"
    win.open("ada", own)
    for name, said, note in (("bob", "Yes", "Gladly"), ("cyd", "No", "Not then")):
        row = win.box.locator(".cal-person", has_text=name)
        expect(row).to_contain_text(note)                       # its note is the person's own, and says the same
        expect(row.locator(".cal-state")).to_have_text(said)
        expect(row).not_to_contain_text(re.compile("vault|something else"))
    win.open("bob", own)
    expect(win.box.get_by_role("button", name="Yes")).to_have_attribute("aria-pressed", "true")
    expect(win.box.locator(".cal-again")).to_have_count(0)
    win.press("Maybe")                                          # and answered anew it is an answer to this event
    expect(win.box.get_by_role("button", name="Maybe")).to_have_attribute("aria-pressed", "true")
    win.open("ada", own)
    expect(win.box.locator(".cal-person", has_text="bob").locator(".cal-state")).to_have_text("Maybe")
    expect(win.box.locator(".cal-person", has_text="bob")).not_to_contain_text(re.compile("vault|something else"))


def test_an_answer_of_a_series_counts_for_no_time_it_was_not_given_to(win, people):
    """That an answer went along is the vault's word alone; the page takes it for the very time it was given to. And
    which answers count at all is the event's word (mutation: an invited person is told to ask again: caught)."""
    id_ = _series(people, "bob")
    first, week = at(DAY, "09:00") // 1000, 7 * 86400
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "To all of them"})
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "The first", "time": first})
    _status, there = people.w.ask(people.w.ada, "GET", f"/calendar/events/{id_}/notes")
    [of_the_first] = [note for note in there["notes"] if note["time"] == first]
    draft = people.new("ada", "bob", when=[{"day": "2027-03-08", "clock": "09:00", "minutes": 60,
                                            "zone": "Europe/Athens"}])
    people.do("ada", "desk.readOne(a).then((s) => desk.save({ ...b, series: { sheet: s, start: c } }, d))",
              id_, draft, first + week)
    row = win.box.locator(".cal-person", has_text="bob")

    def says(change, note):
        people.change = change
        win.open("ada", draft["id"])
        expect(row).to_contain_text(note)
        return row.inner_text()

    def another_note(answer):
        for one in answer.get("notes", []) if isinstance(answer, dict) else []:
            one.update({name: of_the_first[name] for name in ("text", "key", "number", "sender_key")})
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            for one in (its for person in event["people"] for its in person["answers"]):    # bob's: ada has none
                one["number"] = of_the_first["number"]
        return answer

    def still_counts(answer):
        for one in answer.get("events", []) if isinstance(answer, dict) else []:
            one.update(asked_revision=1)
        return answer
    assert "something else" not in says(None, "To all of them")
    assert "something else" in says(another_note, "The first")
    people.change = None
    people.do("ada", "desk.readOne(a).then((s) => desk.save(desk.draftOf(s, { when: b }), c))", draft["id"],
              [{**draft["when"][0], "clock": "11:00"}])
    says(still_counts, "Not answered")
    win.says("Some of these answers may be to an earlier time. Ask again if it matters.")
    people.change = still_counts
    win.open("bob", draft["id"])
    win.says("Some of these answers may be to an earlier time.")
    expect(win.box.locator(".modal-body")).not_to_contain_text("Ask again")


def test_the_form_of_a_series_says_whose_answers_do_not_go_along(win, people):
    id_ = _series(people, "bob", "cyd")
    first, week = at(DAY, "09:00") // 1000, 7 * 86400
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    people.do("cyd", ANSWER, id_, {"answer": "no", "time": first})
    said = win.box.locator(".cal-again")
    both, one = "2 people are told and asked again.", "2 people are told. 1 of them has answered and is asked again."
    for which, start, says in (("Only this one", first, both), ("Only this one", first + week, one),
                               ("This one and all after it", first + week, one), ("The whole series", first, "")):
        win.open("ada", id_, start)
        win.press("Edit")
        win.box.get_by_label(which).check()
        win.press("Go on")
        if which == "Only this one":                            # the same time keeps them
            expect(said).to_have_text("")
            win.box.get_by_label("From", exact=True).fill("12:00")
        expect(said).to_have_text(says)


def test_a_note_that_cannot_be_read_or_says_something_else_is_named(win, people):
    id_ = _series(people, "bob")
    first = at(DAY, "09:00") // 1000
    people.do("bob", ANSWER, id_, {"answer": "yes", "text": "To all of them"})
    people.do("bob", ANSWER, id_, {"answer": "no", "text": "Not this one", "time": first})
    row = win.box.locator(".cal-person", has_text="bob")
    win.open("ada", id_, first)
    expect(row).to_contain_text("Not this one")
    win.open("ada", id_, first + 7 * 86400)
    expect(row).to_contain_text("To all of them")
    expect(row).not_to_contain_text("vault")

    def other(answer):
        for note in answer.get("notes", []) if isinstance(answer, dict) else []:
            note.update(said)
        return answer
    people.change = other
    # Also a suggestion the note does not make, or one that was not taken.
    for said in ({"answer": "maybe"}, {"suggestion": "made"}, {"suggestion": "taken"}):
        win.open("ada", id_, first)
        expect(row).to_contain_text("The note with it says something else.")
    people.change = None
    people.new_key("ada")
    win.open("ada", id_, first)
    expect(row).to_contain_text("What they wrote with it cannot be opened.")


def test_another_time_is_only_offered_where_the_organiser_takes_one(win, people):
    id_ = people.save("ada", people.new("ada", "bob", may_propose=False))
    win.open("bob", id_)
    expect(win.box.get_by_role("button", name="Maybe")).to_be_visible()
    expect(win.box.get_by_role("button", name="Another time")).to_have_count(0)


# ---- moved by hand ----

def _moved_to(win, day, clock):
    return f"Move to {win.when(day, clock)}?"


def test_moving_what_others_are_in_asks_and_says_what_it_asks_of_them(win, people):
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "dan"))
    first = at(DAY, "09:00") // 1000
    was = f"Lunch was on {win.when(DAY, '09:00')}."
    for who, says in ((None, "3 people are told."),
                      ("bob", "3 people are told. 1 of them has answered and is asked again."),
                      ("cyd", "3 people are told. 2 of them have answered and are asked again."),
                      ("dan", "3 people are told and asked again.")):
        if who:
            people.do(who, ANSWER, id_, {"answer": "yes"})
        win.move("ada", id_, first, day="2027-03-02", clock="10:00", minutes=60)
        win.title(_moved_to(win, "2027-03-02", "10:00"))
        assert win.box.locator(".cal-ask p").all_inner_texts() == [was, says]
        expect(win.box.get_by_role("button", name="Go back")).to_be_focused()       # nothing is sent by one more press
        win.press("Go back")
        expect(win.box).to_have_count(0)
    assert people.read("ada", id_)["event"]["revision"] == 1
    win.move("ada", id_, first, day="2027-03-02", clock="10:00", minutes=60)
    win.press("Move")
    assert win.closed() == id_ and win.said() == f"Moved to {win.when('2027-03-02', '10:00')}. 3 people are told."
    seen = people.read("bob", id_)
    assert seen["words"]["times"] == [[at("2027-03-02", "10:00") // 1000, at("2027-03-02", "11:00") // 1000, 0]]
    assert seen["event"]["asked_revision"] == 2


def test_more_changes_opens_the_form_at_the_new_time_and_goes_back_to_the_question(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.move("ada", id_, at(DAY, "09:00") // 1000, day="2027-03-02", clock="10:00", minutes=60)
    assert win.box.locator(".cal-ask p").last.inner_text() == "1 person is told."
    win.press("More changes")
    win.title("Edit event")
    expect(win.box.get_by_label("Day", exact=True)).to_have_value("2027-03-02")
    expect(win.box.get_by_label("From", exact=True)).to_have_value("10:00")
    win.page.keyboard.press("Escape")
    win.title(_moved_to(win, "2027-03-02", "10:00"))
    win.press("More changes")
    win.box.get_by_label("Title").fill("Dinner")
    win.press("Save")
    win.closed()
    words = people.read("bob", id_)["words"]
    assert (words["title"], words["times"][0][0]) == ("Dinner", at("2027-03-02", "10:00") // 1000)


@pytest.mark.parametrize("others", [["bob"], []])
def test_one_time_of_a_series_is_moved_and_the_others_stay(win, people, others):
    id_ = _series(people, *others)
    second = at("2027-03-08", "09:00") // 1000
    if others:
        people.do("bob", ANSWER, id_, {"answer": "yes"})
    win.move("ada", id_, second, day="2027-03-09", clock="09:00", minutes=60)
    asks = ["1 person is told and asked again."] if others else []
    win.title(_moved_to(win, "2027-03-09", "09:00"))
    assert win.box.locator(".cal-ask p").all_inner_texts() == [
        f"Every week was on {win.when('2027-03-08', '09:00')}.", "The other times of the series stay.", *asks]
    win.press("Move")
    own = win.closed()
    seen = people.read("ada", own)["event"]
    assert own != id_ and (seen["series"], seen["replaces"]) == (id_, second)
    assert seen["times"][0][0] == at("2027-03-09", "09:00") // 1000
    assert [time[2] for time in people.read("ada", id_)["words"]["times"]] == [0, 2, 0, 0]


def test_only_who_answered_for_the_time_that_is_moved_is_asked_again(win, people):
    id_ = _series(people, "bob", "cyd")
    first, week = at(DAY, "09:00") // 1000, 7 * 86400
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    people.do("cyd", ANSWER, id_, {"answer": "no", "time": first})
    win.move("ada", id_, first + week, day="2027-03-09", clock="09:00", minutes=60)
    win.says("2 people are told. 1 of them has answered and is asked again.")


@pytest.mark.parametrize("by_hand", [True, False], ids=["moved", "in the form"])
def test_a_time_somebody_suggested_is_taken_also_where_it_is_not_pressed(win, people, by_hand):
    """Whoever suggested the very time was asked again unless the organiser pressed "Take this time".
    Mutations: the question or the form does not look at what was suggested, says it and does not send it: caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd"))
    people.do("cyd", ANSWER, id_, {"answer": "yes"})
    first, later = at(DAY, "09:00") // 1000, [at("2027-03-02", clock) // 1000 for clock in ("10:00", "11:00")]
    people.do("bob", ANSWER, id_, {"answer": "no", "proposes": later})
    says = "2 people are told. 1 of them has answered and is asked again."
    also = " bob suggested it and is not asked again."
    if by_hand:
        win.move("ada", id_, first, day="2027-03-02", clock="12:00", minutes=60)
        expect(win.box.locator(".cal-ask p").last).to_have_text("2 people are told and asked again.")
        win.move("ada", id_, first, day="2027-03-02", clock="10:00", minutes=60)
        expect(win.box.locator(".cal-ask p").last).to_have_text(says + also)
        win.press("Move")
    else:
        win.open("ada", id_)
        win.press("Edit")
        win.box.get_by_label("Day", exact=True).fill("2027-03-02")
        expect(win.box.locator(".cal-again")).to_have_text("2 people are told and asked again.")
        win.box.get_by_label("From", exact=True).fill("10:00")
        expect(win.box.locator(".cal-again")).to_have_text(says + also)
        win.press("Save")
    assert win.closed() == id_
    said = {one["id"]: [a["answer"] for a in one["answers"] if a["revision"] >= 2]
            for one in people.read("ada", id_)["event"]["people"]}
    assert said[people.id["bob"]] == ["yes"] and said[people.id["cyd"]] == []


def test_of_what_is_over_nobody_is_told_and_nothing_says_so(win, people):
    past = {"clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}
    id_ = people.save("ada", people.new("ada", "bob", when=[{"day": "2026-11-02", **past}]))
    win.move("ada", id_, at("2026-11-02", "09:00") // 1000, day="2026-11-03", clock="09:00", minutes=60)
    expect(win.box.locator(".cal-ask p")).to_have_count(1)
    win.press("More changes")
    expect(win.box.locator(".cal-again")).to_be_hidden()
    win.press("Save")
    win.closed()
    assert win.said() is None
    # From what is over to what is to come they are told.
    win.move("ada", id_, at("2026-11-03", "09:00") // 1000, day=DAY, clock="09:00", minutes=60)
    expect(win.box.locator(".cal-ask p").last).to_have_text("1 person is told.")


# ---- leaving it ----

def _beside(win):
    """A press beside the window, where the page has the app's own listener for it."""
    # Until it stands there clearly, a press at the edge of the page still meets the page itself.
    win.box.evaluate("(n) => Promise.all(n.getAnimations().map((a) => a.finished)).then(() => true)")
    win.page.mouse.click(180, 8)


def test_title_and_x_stay_in_sight_when_a_window_is_scrolled(win, people):
    win.page.set_viewport_size({"width": 360, "height": 520})
    id_ = people.save("ada", people.new("ada", "bob", "cyd", "dan", text="A long text. " * 60))
    for form in (False, True):
        win.open("ada", id_)
        if form:
            win.press("Edit")
        win.box.locator(".modal-content").evaluate("(n) => { n.scrollTop = n.scrollHeight; }")
        for what in (".modal-header h3", ".modal-close"):
            assert win.box.locator(what).evaluate("""(n) => { const r = n.getBoundingClientRect();
                const top = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
                return top === n || n.contains(top); }"""), f"{what} is not in sight"


def _dress(win, skin):
    win.page.evaluate("""(skin) => { for (const one of ['v1', 'v2'])
        document.getElementById(`skin-${one}`).disabled = one !== skin;
        document.documentElement.toggleAttribute('data-ui', skin === 'v2');
        if (skin === 'v2') document.documentElement.dataset.ui = 'v2'; }""", skin)
    win.page.wait_for_function("""(skin) => { const { sheet } = document.getElementById(`skin-${skin}`);
        return sheet && sheet.cssRules.length; }""", arg=skin)


@pytest.mark.parametrize("skin", ["v2", "v1"], ids=["the look of today", "the classic look"])
def test_no_button_of_a_window_wears_the_frame_of_the_browser(win, people, skin):
    """The x that takes a person out had a black one. Mutation: the small buttons with a sign on them have no frame of
    their own: caught."""
    _dress(win, skin)

    def framed():
        assert win.box.locator("button").count() > 3
        return win.box.locator("button").evaluate_all("(all) => all.filter((n) => n.checkVisibility()"
            " && getComputedStyle(n).borderTopStyle === 'outset').map((n) => n.outerHTML)")
    win.open("ada")
    win.invite("bob", "eve")
    expect(win.box.get_by_role("button", name="Take bob out")).to_be_visible()
    win.more()
    assert framed() == []
    vote = people.save("ada", people.new("ada", "bob", state="vote", when=[
        {"day": DAY, "clock": clock, "minutes": 60, "zone": "Europe/Athens"} for clock in ("09:00", "11:00")]))
    win.open("ada", vote)
    assert framed() == []
    win.press("Edit")
    expect(win.box.get_by_role("button", name=re.compile("out of the vote$"))).to_have_count(2)
    assert framed() == []
    win.settings("ada")
    assert framed() == []


@pytest.mark.parametrize("skin", ["v2", "v1"], ids=["the look of today", "the classic look"])
def test_a_window_stands_where_it_stays_from_its_first_moment(win, people, skin):
    """A press in its first tenths of a second missed the button, or met the page behind it at the edge.
    Mutations: the window slides in, the shade around it does: each caught."""
    win.page.set_viewport_size({"width": 390, "height": 844})
    _dress(win, skin)
    win.open("ada", people.save("ada", people.new("ada", "bob")))
    first, later = win.box.evaluate("""(box) => {
        const where = () => [box, ...box.querySelectorAll('.modal-content, button')].map((one) => {
            const { x, y, width, height } = one.getBoundingClientRect();
            return [x, y, width, height].join();
        });
        box.style.display = 'none';                         // it opens once more
        box.getBoundingClientRect();
        box.style.display = '';
        const moves = box.getAnimations({ subtree: true });
        if (!moves.length) throw new Error('It has no first moment.');
        for (const move of moves) { move.pause(); move.currentTime = 0; }
        const first = where();
        for (const move of moves) move.finish();
        return [first, where()];
    }""")
    assert first == later and len(first) > 3


def test_a_press_beside_the_window_closes_it_and_asks_where_something_was_written(win, people):
    """It did nothing once a setting in it had been changed, which was saved already.
    Mutations: any field that is another one holds it, what was written goes unasked, a note does not count: caught."""
    win.page.set_viewport_size({"width": 1024, "height": 760})              # on a phone nothing is beside it
    win.page.evaluate("() => document.addEventListener('click', (e) => Dialogs.backdropClick(e))")
    id_ = people.save("ada", people.new("ada", "bob"))
    win.open("bob", id_)
    win.box.get_by_label("Others see me as").select_option("free")
    win.says("Saved.")
    _beside(win)
    expect(win.box).to_have_count(0)
    win.open("bob", id_)
    note = win.note()
    expect(note).to_have_attribute("autocomplete", "off")           # nor does the browser keep what is written there
    note.fill("I will be late")
    _beside(win)
    win.title("Leave without saving?")
    win.press("Go back")
    expect(win.box.get_by_label("A note for the organiser (optional)")).to_have_value("I will be late")
    _beside(win)
    win.press("Leave")
    expect(win.box).to_have_count(0)
    win.open("ada", id_)
    win.press("Edit")
    _beside(win)                                                # nothing was typed: the whole window goes, not a step
    expect(win.box).to_have_count(0)
    win.open("ada", id_)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    _beside(win)
    win.title("Leave without saving?")


def test_an_end_that_was_pulled_is_asked_about_as_one(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.move("ada", id_, at(DAY, "09:00") // 1000, day=DAY, clock="09:00", minutes=90)
    ends = [win.when(DAY, clock).split(", ")[-1] for clock in ("10:30", "10:00")]
    win.title(f"Let it end at {ends[0]}?")
    expect(win.box.locator(".cal-ask p").first).to_have_text(f"Lunch was until {ends[1]}.")
    win.press("Save")
    win.closed()
    assert people.read("bob", id_)["words"]["times"][0][1] == at(DAY, "10:30") // 1000


def test_what_changed_while_the_question_stood_there_is_asked_about_anew(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    first = at(DAY, "09:00") // 1000
    win.move("ada", id_, first, day="2027-03-02", clock="10:00", minutes=60)
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    win.press("Move")
    win.says("This event was changed on another page of yours meanwhile.")
    expect(win.box.locator(".cal-ask p").first).to_contain_text("Dinner was on")
    win.press("Move")
    win.closed()
    assert people.read("bob", id_)["words"]["title"] == "Dinner"
    # Where that time is gone, the event itself is shown.
    now = at("2027-03-02", "10:00") // 1000
    win.move("ada", id_, now, day="2027-03-03", clock="10:00", minutes=60)
    people.save("ada", people.draft("ada", id_, when=[{"day": "2027-03-05", "clock": "10:00", "minutes": 60,
                                                       "zone": "Europe/Athens"}]))
    win.press("Move")
    win.title("Dinner")
    win.says("This event was changed on another page of yours meanwhile.")


def test_an_event_that_changed_is_not_moved_by_a_press_before_that_was_read(win, people):
    """Mutation: the next press is taken at once here: caught."""
    id_ = people.save("ada", people.new("ada", "bob"))
    win.move("ada", id_, at(DAY, "09:00") // 1000, day="2027-03-02", clock="10:00", minutes=60)
    people.save("ada", people.draft("ada", id_, title="Dinner"))
    before = people.read("ada", id_)["words"]["times"]
    win.press("Move")
    win.says("This event was changed on another page of yours meanwhile.")
    move = win.box.get_by_role("button", name="Move", exact=True)
    expect(move).to_have_attribute("aria-disabled", "true", timeout=500)
    move.evaluate("(node) => node.click()")
    expect(win.box).not_to_have_attribute("aria-busy", "true")
    assert people.read("ada", id_)["words"]["times"] == before
    win.press("Move")
    win.closed()
    assert people.read("ada", id_)["words"]["times"] != before


def test_one_s_own_event_is_moved_without_a_question(win, people):
    id_ = people.save("ada", people.new("ada"))
    win.move("ada", id_, at(DAY, "09:00") // 1000, day="2027-03-02", clock="10:00", minutes=60)
    assert win.closed() == id_ and win.said() == "moved at once"


# ---- what is done with it ----

def test_an_event_nobody_was_invited_to_or_that_is_cancelled_is_deleted(win, people):
    alone, shared = people.save("ada", people.new("ada")), people.save("ada", people.new("ada", "bob"))
    people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", shared)
    for id_ in (alone, shared):
        win.open("ada", id_)
        expect(win.box.get_by_role("button", name="Cancel event")).to_have_count(0)
        win.press("Delete" if id_ == alone else "Delete for everybody")
        win.title("Delete this event?")
        win.says(f"It goes out of {'the' if id_ == alone else "everybody's"} calendar for good.")
        win.press("Delete" if id_ == alone else "Delete for everybody")
        assert win.closed() == id_
        with pytest.raises(Failed) as gone:
            people.read("ada", id_)
        assert gone.value.why == "gone"


def test_all_after_the_first_time_is_the_whole_series(win, people):
    id_ = _series(people)
    win.open("ada", id_, at(DAY, "09:00") // 1000)
    win.press("Edit")
    win.box.get_by_label("This one and all after it").check()
    win.press("Go on")
    win.box.get_by_label("Title").fill("All of them")
    win.press("Save")
    assert win.closed() == id_
    assert people.read("ada", id_)["words"]["title"] == "All of them"


def test_what_is_lost_of_a_cut_is_said_of_the_times_after_it(win, people):
    id_ = _series(people)
    last = at("2027-03-22", "09:00") // 1000
    alone = people.new("ada", when=[{"day": "2027-03-23", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}])
    people.do("ada", "desk.readOne(a).then((s) => desk.save({ ...b, series: { sheet: s, start: c } }, d))",
              id_, alone, last)
    win.open("ada", id_, at("2027-03-15", "09:00") // 1000)
    win.press("Edit")
    win.box.get_by_label("This one and all after it").check()
    win.press("Go on")
    win.press("Save")
    win.title("Some times were changed on their own")
    win.says("They are after this one.")


@pytest.mark.parametrize("more", [{"months": [202703, 202703]}, {"zone": "Mars/Olympus"}], ids=["months", "strange"])
def test_a_series_whose_single_times_cannot_be_changed_offers_none(win, people, more):
    id_ = _series(people, **({} if "zone" in more else more))
    if "zone" in more:                          # as a page writes it whose browser knows a zone this one does not
        win.page.evaluate("""([zone]) => { const { ada } = window.desks; window.desks.ada = { ...ada,
            readOne: async (id) => { const sheet = await ada.readOne(id); sheet.words.when[0].zone = zone;
                return sheet; } }; }""", [more["zone"]])
    win.open("ada", id_, at(DAY, "09:00") // 1000)
    win.press("Cancel event" if win.box.get_by_role("button", name="Cancel event").count() else "Delete")
    expect(win.box.get_by_label("Only this one")).to_have_count(0)
    win.press("Keep it")
    win.press("Edit")
    win.title("Edit event")
    fields = win.box.get_by_label("Day", exact=True)
    expect(fields).to_be_disabled() if "zone" in more else expect(fields).to_be_enabled()


def test_an_event_does_not_stand_in_its_own_way(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    people.do("bob", ANSWER, id_, {"answer": "yes"})
    state = win.box.locator(".cal-form .cal-person", has_text="bob").locator(".cal-state")
    win.open("ada", id_)
    win.press("Edit")
    expect(state).to_have_text("Free")
    win.open("ada")
    win.invite("bob")
    expect(state).to_have_text("Busy")
    for clock in ("10:00", "08:00"):                    # right after it and right before it
        win.box.get_by_label("From", exact=True).fill(clock)
        win.box.get_by_label("From", exact=True).blur()
        expect(state).to_have_text("Free")


def test_the_reminder_of_the_form_is_kept_and_a_failure_of_it_is_not_one_of_the_event(win, people):
    for fails in (False, True):
        win.open("ada")
        win.box.get_by_label("Title").fill("Lunch")
        win.more()
        win.box.get_by_label("Remind me").select_option("30")
        if fails:
            win.page.evaluate("""() => { const real = window.fetch; window.fetch = (url, options) => (
                url.endsWith('/mine') ? Promise.reject(new Error('cut')) : real(url, options)); }""")
        win.press("Save")
        id_ = win.closed()
        assert people.read("ada", id_)["event"]["mine"]["reminder_minutes"] == (None if fails else 30)


def test_a_key_that_changed_or_is_flagged_is_not_ticked(win, people):
    people.w.rule("choose_nobody")

    def asked(*names):
        win.open("ada")
        win.box.get_by_label("Title").fill("Lunch")
        win.invite(*names)
        win.press("Send invitations")
        return [win.box.get_by_label(f"{name} can read it") for name in names]
    [bob] = asked("bob")
    expect(bob).to_be_checked()
    win.press("Save")
    win.closed()
    people.new_key("bob")
    [bob] = asked("bob")
    win.says("Another code than when you said yes to bob. This happens when somebody has set up their passphrase")
    expect(bob).not_to_be_checked()
    people.change = _flagged
    [cyd] = asked("cyd")
    win.says("This code was made within 14 days after an administrator changed")
    expect(cyd).not_to_be_checked()


def test_going_back_a_step_goes_back_to_where_it_was_left_from(win):
    win.open("ada")
    win.invite("bob")
    win.press("Find a time when everybody can")
    win.press("Go back")
    expect(win.box.get_by_role("button", name="Find a time when everybody can")).to_be_focused()


# ---- ending early ----

def test_an_event_ends_early_and_one_press_turns_it_off(win, people):
    win.habits = {"pause": 5}
    win.open("ada")
    to, early = win.box.get_by_label("To", exact=True), win.box.get_by_label(re.compile("minutes early"))
    label = win.box.locator("label", has_text="minutes early")
    expect(to).to_have_value("10:00")
    expect(early).to_be_checked()
    expect(label).to_have_text("9:00 AM to 10:00 AM, ends 5 minutes early")
    early.uncheck()
    expect(label).to_have_text("End 5 minutes early")
    early.check()
    expect(to).to_have_value("10:00")
    win.box.get_by_label("From", exact=True).fill("13:00")
    win.box.get_by_label("From", exact=True).blur()
    expect(to).to_have_value("14:00")
    to.fill("14:30")
    to.blur()
    expect(label).to_have_text("1:00 PM to 2:30 PM, ends 5 minutes early")
    win.box.get_by_label("Title").fill("Lunch")
    win.box.get_by_label("Day", exact=True).fill(DAY)
    win.press("Save")
    id_ = win.closed()
    assert people.read("ada", id_)["event"]["times"][0][:2] == [at(DAY, "13:00") // 1000, at(DAY, "14:25") // 1000]
    win.open("ada", id_)
    win.press("Edit")
    expect(to).to_have_value("14:30")
    expect(early).to_be_checked()
    win.box.get_by_label("Whole days").check()
    expect(early).to_be_hidden()
    win.habits = {}
    win.open("ada")
    expect(win.box.get_by_label("To", exact=True)).to_have_value("10:00")
    expect(win.box.get_by_label(re.compile("minutes early"))).to_be_hidden()


@pytest.mark.parametrize("pause, offered", [
    (0, [15, 30, 45, 60, 90, 120, 180]), (5, [10, 25, 40, 55, 85, 115, 175]), (15, [15, 30, 45, 75, 105, 165])])
def test_where_a_time_is_looked_for_the_lengths_are_those_of_this_person_s_events(win, pause, offered):
    """25, 55 and 85 minutes stood there though their events do not end early. Mutations: the person's choice is not
    asked, the length the event has is not among them: caught."""
    win.habits = {"pause": pause}
    win.open("ada")
    win.invite("bob")
    win.press("Find a time when everybody can")
    length = win.box.get_by_label("How long")
    said = "(field) => [...field.options].map((one) => Number(one.value))"
    assert length.evaluate(said) == offered
    expect(length).to_have_value(str(60 - pause))
    win.press("Go back")
    win.box.get_by_label("To", exact=True).fill("10:20")
    win.press("Find a time when everybody can")
    assert length.evaluate(said) == sorted({*offered, 80})


def test_a_vote_is_about_times_as_long_as_was_chosen(win, people):
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    win.invite("bob")
    win.says("bob is added.")
    win.press("Find a time when everybody can")
    win.box.get_by_label("How long").select_option("30")
    win.press("Ask for votes instead")
    win.press("Send invitations")
    got = people.read("ada", win.closed())["event"]
    assert got["state"] == "vote" and {end - start for start, end, _what in got["times"]} == {1800}


# ---- the person's own settings ----

def test_the_settings_are_kept_and_come_back(win, people):
    win.settings("ada")
    win.title("Calendar settings")
    expect(win.box.get_by_label("Monday")).to_be_checked()
    expect(win.box.get_by_label("Sunday")).not_to_be_checked()
    win.box.get_by_label("Monday").uncheck()
    win.box.get_by_label("Sunday").check()
    win.box.get_by_label("From", exact=True).fill("10:00")
    win.box.get_by_label("To", exact=True).fill("00:00")
    win.box.get_by_label("Time zone").select_option("America/New_York")
    win.box.get_by_label("End meetings early").select_option("5")
    win.box.get_by_label("Remind me").select_option("-1")
    win.box.get_by_role("group", name="What others see").get_by_label("Others see when I am busy").uncheck()
    win.press("Save")
    expect(win.box).to_have_count(0)
    book = people.run("ada", "desk.book()")
    want = {"working_days": 0b1011110, "work_from": 600, "work_to": 1440, "zone": "America/New_York",
            "pause_minutes": 5, "reminder_minutes": -1, "busy_shown": False}
    assert {name: book[name] for name in want} == want == win.page.evaluate("() => window.kept_habits")
    win.settings("ada")
    expect(win.box.get_by_label("To", exact=True)).to_have_value("00:00")
    expect(win.box.get_by_label("Time zone")).to_have_value("America/New_York")
    win.box.get_by_label("From", exact=True).fill("17:00")
    win.box.get_by_label("To", exact=True).fill("09:00")
    win.press("Save")
    win.says("Working hours end after they begin.")
    expect(win.box.get_by_label("To", exact=True)).to_be_focused()
    win.box.get_by_label("From", exact=True).fill("")
    win.press("Save")
    win.says("Working hours end after they begin.")
    expect(win.box.get_by_label("From", exact=True)).to_be_focused()


def test_what_one_left_is_in_the_settings_and_goes_on(win, people, monkeypatch):
    """The last ones first; and what cannot be come back to any more says so where it stands."""
    monkeypatch.setattr(calendar_read, "LEFT_SHOWN", 2)
    ids = [people.save("ada", people.new("ada", "bob", title=f"No {n}")) for n in range(3)]
    for id_ in ids:
        people.run("bob", "desk.leave(a)", id_)
    win.settings("bob")
    part = win.box.get_by_role("group", name="Events you left")
    rows, more = part.get_by_role("listitem"), part.get_by_role("button", name="Show more")
    expect(rows).to_have_count(2)
    expect(rows.first).to_contain_text("Event of ada, ")
    expect(rows.first).to_contain_text("Left on ")
    win.page.set_viewport_size({"width": 360, "height": 760})           # its name has the room beside the button
    assert rows.first.locator("span").first.bounding_box()["width"] > 180
    more.press("Enter")
    expect(rows).to_have_count(3)
    expect(rows.nth(2)).to_be_focused()
    expect(more).to_be_hidden()
    rows.nth(2).get_by_role("button", name="Come back").click()                 # the one left first
    expect(rows.nth(2)).to_contain_text("You are in it again")
    assert people.read("bob", ids[0])["words"]["title"] == "No 0"
    status, _body = people.w.ask(people.w.ada, "PUT", f"/calendar/events/{ids[1]}/way-back",
                                 {"person": people.id["bob"], "open": False})
    assert status == 200
    rows.nth(1).get_by_role("button", name="Come back").click()
    expect(rows.nth(1)).to_contain_text("You cannot come back to this event.")
    expect(rows.nth(1).get_by_role("button")).to_have_count(0)


@pytest.mark.parametrize("days", [730, 0])
def test_the_settings_say_for_how_long_past_events_are_kept_where_there_is_an_end(win, people, days):
    win.habits = {"keptDays": days}
    win.settings("ada")
    expect(win.box.get_by_label("Time zone")).to_be_visible()
    said = win.box.get_by_text("On this vault, events are deleted for everybody 730 days after they are over.")
    expect(said).to_have_count(1 if days else 0)


NO_ZONE = "To be reminded of whole days, tell the vault your time zone"


def test_the_zone_is_told_to_the_vault_with_one_press_that_says_what_for(win, people):
    win.settings("ada")
    win.says(NO_ZONE)
    win.box.get_by_role("button", name="Use Europe/Athens", exact=True).click()
    expect(win.box.get_by_label("Time zone")).to_have_value("Europe/Athens")
    expect(win.box.get_by_label("Time zone")).to_be_focused()
    expect(win.box.get_by_text(NO_ZONE)).to_have_count(0)
    expect(win.box.get_by_role("button", name="Use Europe/Athens")).to_be_hidden()
    assert people.run("ada", "desk.book()")["zone"] is None         # not before it is saved
    win.press("Save")
    expect(win.box).to_have_count(0)
    assert people.run("ada", "desk.book()")["zone"] == "Europe/Athens"
    win.settings("ada")
    expect(win.box.get_by_text(NO_ZONE)).to_have_count(0)
    win.box.get_by_label("Time zone").select_option("")
    win.says(NO_ZONE)


@pytest.mark.parametrize("told", [True, False])
def test_an_event_of_whole_days_says_when_nobody_reminds_of_it(win, people, told):
    win.habits = {"told": told}
    win.open("ada")
    win.box.get_by_label("Title").fill("Fair")
    expect(win.box.get_by_text(NO_ZONE)).to_be_hidden()
    win.box.get_by_label("Whole days").check()
    expect(win.box.get_by_text("You are not reminded of this yet.")).to_be_visible(visible=not told)
    expect(win.box.get_by_text(NO_ZONE)).to_be_hidden()             # nothing opens by itself
    win.press("More options")
    expect(win.box.get_by_text(NO_ZONE)).to_be_visible(visible=not told)
    win.press("Save")
    win.closed()
    win.open("ada", win.page.evaluate("() => window.saved")[-1], at(DAY, "00:00", "UTC") // 1000)
    win.title("Fair")
    expect(win.box.get_by_text(NO_ZONE)).to_be_visible(visible=not told)


def test_a_whole_day_gets_its_reminder_without_leaving_the_form(win, people):
    """Mutations: the zone is not saved; one that is there is written over; what was chosen is lost: each caught."""
    win.habits = {"told": False, "from": 510}
    win.open("ada")
    win.box.get_by_label("Title").fill("Fair")
    win.box.get_by_label("Whole days").check()
    win.press("More options")
    remind = win.box.get_by_label("Remind me")
    expect(remind).to_be_hidden()
    win.press("Use Europe/Athens")
    expect(remind).to_be_focused()
    expect(win.box.get_by_text(NO_ZONE)).to_be_hidden()
    assert people.run("ada", "desk.book()")["zone"] == "Europe/Athens"
    expect(win.box.get_by_label("Title")).to_have_value("Fair")
    said = remind.locator("option").all_inner_texts()
    assert said[1:] == ["Not at all", "On the day at 8:30 AM", "The day before at 8:30 AM", "A week before at 8:30 AM"]
    remind.select_option("1440")
    win.press("Save")
    id_ = win.closed()
    assert people.read("ada", id_)["event"]["mine"]["reminder_minutes"] == 1440
    # Somebody who has told another one on another page meanwhile keeps it.
    people.run("bob", "desk.book().then((its) => desk.keepHabits({ ...CalendarHabits.habitsOf(its), zone: a }))",
               "Asia/Tokyo")
    win.open("bob")
    win.box.get_by_label("Whole days").check()
    win.press("More options")
    win.press("Use Europe/Athens")
    expect(remind).to_be_focused()
    assert people.run("bob", "desk.book()")["zone"] == "Asia/Tokyo"


def test_an_event_somebody_left_is_found_in_the_settings(win, people):
    id_ = people.save("ada", people.new("ada", "bob"))
    win.settings("bob")
    expect(win.box.get_by_text("Events you left")).to_have_count(0)
    people.run("bob", "desk.leave(a)", id_)
    win.settings("bob")
    win.says("Event of ada, March 1, 2027")
    win.box.get_by_role("button", name="Come back to Event of ada").click()
    win.says("You are in it again")
    expect(win.box.get_by_role("button", name="Come back to Event of ada")).to_have_count(0)
    assert people.read("bob", id_)["words"]["title"] == "Lunch"


# ---- on a phone, and by keyboard ----

def test_a_choice_stands_level_with_its_words(win, people):
    win.open("ada", _series(people))
    win.press("Edit")
    for label in win.box.locator(".cal-choice label").all():
        off = label.evaluate("""(one) => { const words = document.createRange();
            words.selectNodeContents(one.querySelector('span').firstChild);
            const middle = (box) => box.top + box.height / 2;
            return middle(one.querySelector('input').getBoundingClientRect())
                - middle(words.getBoundingClientRect()); }""")
        assert abs(off) <= 1.5, off


@pytest.mark.parametrize("width", [360, 1280])
def test_nothing_is_wider_than_the_window(win, people, width):
    win.page.set_viewport_size({"width": width, "height": 760})
    id_ = _series(people, "bob", title="A long title without any end to it at all, " * 3)
    for name, what in (("ada", None), ("ada", id_), ("bob", id_), ("bob", "settings")):
        if what == "settings":
            win.settings(name)
        else:
            win.open(name, what)
        win.page.wait_for_timeout(350)                          # it has come in
        over = win.page.evaluate("""() => { const box = document.querySelector('.cal-window .modal-content');
            const edge = box.getBoundingClientRect().right + 1;
            return [box.scrollWidth - box.clientWidth, ...[...box.querySelectorAll('*')].filter((one) => (
                one.getBoundingClientRect().right > edge)).map((one) => one.className)]; }""")
        assert over == [0]
        if width == 360:
            small = win.page.evaluate("""() => [...document.querySelectorAll('.cal-window :is(button, input, select)')]
                .filter((one) => one.checkVisibility() && !['checkbox', 'radio'].includes(one.type)
                    && one.getBoundingClientRect().height < 43).map((one) => one.textContent || one.ariaLabel)""")
            assert small == []


def test_an_event_is_made_without_a_mouse(win, people):
    people.w.rule("choose_nobody")
    win.open("ada")
    keys = win.page.keyboard
    keys.type("Lunch")
    for _ in range(40):
        if win.page.evaluate("() => document.activeElement.placeholder") == "A name":
            break
        keys.press("Tab")
    keys.type("bob")
    win.box.locator(".person-row").wait_for()
    keys.press("ArrowDown")
    keys.press("Enter")
    expect(win.box.locator(".cal-person", has_text="bob")).to_have_count(1)
    for _ in range(40):
        if win.page.evaluate("() => document.activeElement.textContent") == "Send invitations":
            break
        keys.press("Tab")
    keys.press("Enter")
    win.title("Is this bob?")
    for _ in range(10):
        if win.page.evaluate("() => document.activeElement.textContent") == "Save":
            break
        keys.press("Tab")
    keys.press("Enter")
    win.closed()


def test_the_window_is_one_dialog_all_the_way(win, people):
    id_ = _series(people, "bob")
    win.open("ada", id_)
    for name in ("Edit", "Go on", "Find a time when everybody can"):
        win.press(name)
        assert win.page.locator(".modal.active").count() == 1
    for title in ("Only Mon, Mar 1", "Edit this event", "Every week"):
        win.page.keyboard.press("Escape")
        win.title(title)
    win.page.keyboard.press("Escape")
    expect(win.box).to_have_count(0)
