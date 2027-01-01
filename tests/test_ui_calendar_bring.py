"""UI: calendar files on the Calendar page (static/js/calendar_bring.js, and what static/js/calendar_desk.js does for
it), against the calendar's real routes: what is shown of a file before anything is saved, what is saved and how, that a
lost answer or a second try doubles nothing, and one's own events as a file. What stands in a file is read by
static/js/calendar_files.js, which tests/test_calendar_files.py tries."""
import re

import pytest
from _calendar_page import at
from _calendar_people import plain, r, w, world  # noqa: F401
from playwright.sync_api import expect
from test_ui_calendar_page import Page, browser_context_args, people  # noqa: F401

from app.api import calendar_router
from app.core import calendar as cal
from app.core import models as m

pytestmark = pytest.mark.ui


def _event(title, day="20270303", *more, clock="140000"):
    return "\r\n".join(["BEGIN:VEVENT", f"UID:{title}-{day}@example.test", "DTSTAMP:20270101T000000Z",
                        f"DTSTART;TZID=Europe/Athens:{day}T{clock}", "DURATION:PT1H", f"SUMMARY:{title}", *more,
                        "END:VEVENT"])


def _file(*events):
    return "\r\n".join(["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Example//EN", *events, "END:VCALENDAR", ""])


def _many(n):
    return _file(*(_event(f"Talk {i}", f"202703{2 + i % 28:02d}", clock=f"{8 + i % 10:02d}0000") for i in range(n)))


def _open(page):
    page.root.get_by_role("button", name="Calendar settings").click()
    page.titled("Calendar settings")
    page.window.get_by_role("button", name="Bring in a file").click()
    page.titled("Bring in a calendar file")
    return page.window


def _choose(page, text, name="calendar.ics"):
    page.window.locator("input[type=file]").set_input_files(
        {"name": name, "mimeType": "text/calendar", "buffer": text if isinstance(text, bytes) else text.encode()})


def _look(page, text):
    _open(page)
    _choose(page, text)
    page.titled("What is in the file")
    return page.window


def _count(page):
    return page.window.locator(".cal-file-count")


def _bring(page, name=None):
    page.window.get_by_role("button", name=name or re.compile("^Bring in")).click()
    ends = re.compile("Your events are here|Stopped|Not all of them came in")
    expect(page.window.locator(".modal-header h3")).to_have_text(ends)


def _kept(people, name="ada"):  # noqa: F811
    with people.w.factory() as db:
        return db.query(m.CalendarEvent).filter(m.CalendarEvent.organiser_id == getattr(people.w, name)).count()


def _sent(people):  # noqa: F811
    return [(status) for _name, _method, path, status in people.answers if path == "/calendar/events/bring-in"]


# ---- in ----

def test_what_is_in_a_file_is_said_before_anything_is_saved(people):  # noqa: F811
    page = Page(people, "ada").open()
    box = _look(page, _file(
        _event("Dentist", "20270303", "LOCATION:High Street 4", "DESCRIPTION:Bring the card",
               "ATTENDEE;CN=Bob:mailto:bob@example.test"),
        _event("Choir", "20270304", "RRULE:FREQ=WEEKLY"),
        _event("Long ago", "20200304"),
        _event("Odd", "20270305").replace("Europe/Athens", "Nowhere/Land"),
        _event("Gone", "20270306", "STATUS:CANCELLED")))
    expect(_count(page)).to_have_text("2 events, 1 left out, 1 series without an end")
    expect(box).to_contain_text("Other people are named in this file. None of them is invited or told.")
    expect(box).to_contain_text("1 cancelled event is not brought in.")
    expect(box.get_by_label("Also bring in 1 event that is over")).not_to_be_checked()
    expect(box.get_by_role("group", name="What comes in")).to_contain_text("Dentist")
    expect(box.get_by_role("group", name="Until when these go on")).to_contain_text(
        "The file gives it no end. The last time is on 1 March 2029.")
    box.get_by_text("Left out: 1 event").click()
    expect(box.locator("details")).to_contain_text("Odd")
    expect(box.locator("details")).to_contain_text("its time zone is not known here")
    assert _kept(people) == 0 and not _sent(people), "saved before the person said so"

    _bring(page, "Bring in 2 events")
    expect(_count(page)).to_have_text("2 events came in.")
    page.window.get_by_text("Left out: 1 event").click()
    expect(page.window.locator("details")).to_contain_text("Odd")
    page.window.get_by_role("button", name="Done").click()
    page.titled("Calendar settings")
    page.shut()
    page.event("Dentist").click()
    expect(page.window).to_contain_text("High Street 4")
    expect(page.window).to_contain_text("Bring the card")
    assert _kept(people) == 2 and _sent(people) == [201]
    with people.w.factory() as db:
        assert db.query(m.CalendarPerson).filter(m.CalendarPerson.user_id != people.w.ada).count() == 0


def test_what_is_over_comes_only_when_it_is_asked_for(people):  # noqa: F811
    page = Page(people, "ada").open()
    box = _look(page, _file(_event("Long ago", "20200304")))
    expect(_count(page)).to_have_text("0 events")
    expect(box.get_by_role("button", name="Bring in 0 events")).to_be_disabled()
    box.get_by_label("Also bring in 1 event that is over").click()
    expect(_count(page)).to_have_text("1 event")
    expect(box.get_by_label("With what is over")).to_be_checked()
    box.get_by_label("With what is over").click()
    expect(_count(page)).to_have_text("0 events")
    box.get_by_label("Also bring in 1 event that is over").click()
    _bring(page, "Bring in this event")
    assert _kept(people) == 1


def test_what_is_far_too_old_does_not_stop_the_rest(people):  # noqa: F811
    page = Page(people, "ada").open()
    box = _look(page, _file(_event("Dentist"), _event("Born", "19650303")))
    box.get_by_label("Also bring in 1 event that is over").click()
    expect(box).to_contain_text("With what is over")
    expect(box.get_by_role("group", name="What comes in")).to_contain_text("Dentist")
    box.get_by_text("Left out: 1 event").click()
    expect(box.locator("details")).to_contain_text("it is from before the year 2000")


def test_the_last_day_of_a_series_without_an_end_can_be_another(people):  # noqa: F811
    page = Page(people, "ada").open()
    box = _look(page, _file(_event("Choir", "20270304", "RRULE:FREQ=WEEKLY")))
    day = box.get_by_label("Last day of Choir")
    expect(day).to_have_value("2029-03-01")
    # How far a series may go on is the calendar's to say.
    assert (day.get_attribute("min"), day.get_attribute("max")) == ("2027-03-04", "2037-01-29")
    day.fill("2027-03-20")
    day.press("Tab")
    expect(box.get_by_role("group", name="Until when these go on")).to_contain_text(
        "The last time is on 18 March 2027.")
    day.fill("2027-03-01")
    day.press("Tab")
    expect(day).to_have_value("2027-03-18")
    _bring(page)
    with people.w.factory() as db:
        assert db.query(m.CalendarTime).count() == 3


def test_the_same_file_again_brings_in_only_what_is_new(people):  # noqa: F811
    page = Page(people, "ada").open()
    _look(page, _file(_event("Dentist"), _event("Choir", "20270304", "RRULE:FREQ=WEEKLY")))
    _bring(page)
    page.window.get_by_role("button", name="Done").click()
    page.shut()
    # The same title at another time, and another title at the same time, are other events.
    box = _look(page, _file(_event("Dentist"), _event("Choir", "20270304", "RRULE:FREQ=WEEKLY"),
                            _event("Dentist", "20270310"), _event("Lunch")))
    expect(_count(page)).to_have_text("2 events")
    expect(box).to_contain_text("2 events are in your calendar already and stay as they are.")
    _bring(page)
    expect(page.window).to_contain_text("2 events were in your calendar already.")
    assert _kept(people) == 4


@pytest.mark.parametrize("lost", ["after", "before"])
def test_a_lost_answer_doubles_nothing(people, lost):  # noqa: F811
    page = Page(people, "ada").open()
    _look(page, _many(25))
    people.lose = lost
    _bring(page, "Bring in 25 events")
    expect(_count(page)).to_have_text("25 events came in.")
    assert _kept(people) == 25 and _sent(people) == ([201] * 3 if lost == "after" else [201] * 2)


def test_stop_after_a_lost_answer_waits_for_what_became_of_it(people):  # noqa: F811
    page = Page(people, "ada").open()
    _look(page, _many(25))
    people.lose = "after"
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.parts.ada.api = (...a) => api(...a).catch((e) => {
            document.querySelector('.cal-stop').click();
            throw e;
        });
    }""")
    _bring(page)
    page.titled("Stopped")
    expect(_count(page)).to_have_text("20 events came in.")
    expect(page.window).to_contain_text("5 events are not saved.")
    assert _kept(people) == 20


def test_it_waits_five_seconds_where_the_server_does_not_say_how_long(people, monkeypatch):  # noqa: F811
    from fastapi import HTTPException
    was, left = cal.bring_in, [1]

    def busy(*args, **more):
        if left:
            left.pop()
            raise HTTPException(503, "Busy.")
        return was(*args, **more)
    monkeypatch.setattr(calendar_router.cal, "bring_in", busy)
    page = Page(people, "ada").open()
    _look(page, _file(_event("Dentist")))
    people.page.evaluate("""() => {
        const { setTimeout } = window;
        window.waited = 0;
        window.setTimeout = (go, ms, ...more) => {
            if (ms === 250) window.waited += ms;
            return setTimeout.call(window, go, ms === 250 ? 0 : ms, ...more);
        };
    }""")
    _bring(page)
    expect(_count(page)).to_have_text("1 event came in.")
    assert people.page.evaluate("() => window.waited") >= 5000


def test_a_stop_while_it_waits_sends_nothing_more(people, monkeypatch):  # noqa: F811
    from fastapi import HTTPException

    def busy(*_args, **_more):
        raise HTTPException(503, "Busy.")
    monkeypatch.setattr(calendar_router.cal, "bring_in", busy)
    page = Page(people, "ada").open()
    _look(page, _file(_event("Dentist")))
    page.window.get_by_role("button", name="Bring in this event").click()
    people.page.wait_for_timeout(700)
    page.window.get_by_role("button", name="Stop").click()
    page.titled("Stopped")
    expect(_count(page)).to_have_text("0 events came in.")
    assert _sent(people) == [503]


def test_it_rests_after_each_request_as_long_as_that_took(people):  # noqa: F811
    page = Page(people, "ada").open()
    _look(page, _many(25))
    people.page.evaluate("""() => {
        const { setTimeout } = window;
        const { api } = window.parts.ada;
        window.rests = [];
        window.setTimeout = (go, ms, ...more) => {
            window.rests.push(ms);
            return setTimeout.call(window, go, ms, ...more);
        };
        window.parts.ada.api = async (...a) => {
            const got = await api(...a);
            if (a[1].endsWith('/bring-in')) await new Promise((done) => { setTimeout.call(window, done, 321); });
            return got;
        };
    }""")
    _bring(page)
    assert len([ms for ms in people.page.evaluate("() => window.rests") if 320 <= ms <= 2000]) == 2


def test_it_waits_where_the_server_says_there_were_too_many(people, monkeypatch):  # noqa: F811
    from fastapi import HTTPException
    was, left = cal.bring_in, [2]

    def busy(*args, **more):
        if left[0]:
            left[0] -= 1
            raise HTTPException(429, "Too many requests.")
        return was(*args, **more)
    monkeypatch.setattr(calendar_router.cal, "bring_in", busy)
    page = Page(people, "ada").open()
    people.page.evaluate("""() => {
        const { api } = window.parts.ada;
        window.parts.ada.api = (...a) => api(...a).catch((e) => { throw Object.assign(e, { retryAfterMs: 300 }); });
    }""")
    _look(page, _file(_event("Dentist")))
    _bring(page)
    expect(_count(page)).to_have_text("1 event came in.")
    assert _sent(people) == [429, 429, 201]


def test_one_that_is_refused_is_named_and_the_rest_comes_in(people, monkeypatch):  # noqa: F811
    was, bad = cal.bring_in, []

    def picky(db, user, events, *args, **more):
        bad[:] = bad or [events[5][0]]
        if bad[0] in [one[0] for one in events]:
            raise cal.CalendarError(422, "This event cannot be saved.", "not_sealed")
        return was(db, user, events, *args, **more)
    monkeypatch.setattr(calendar_router.cal, "bring_in", picky)
    page = Page(people, "ada").open()
    _look(page, _many(12))
    _bring(page)
    expect(_count(page)).to_have_text("11 events came in.")
    page.window.get_by_text("Left out: 1 event").click()
    expect(page.window.locator("details li")).to_have_text("Talk 5This event cannot be saved.")
    assert _kept(people) == 11


@pytest.mark.parametrize("stop", [".cal-stop", ".modal-close"])
def test_it_can_be_stopped_and_gone_on_with(people, stop):  # noqa: F811
    """With the X of the window too: it stays, to say what came in."""
    page = Page(people, "ada").open()
    _look(page, _many(50))
    # Pressed as soon as the first ones are in.
    people.page.evaluate("""(stop) => new MutationObserver(() => {
        const says = document.querySelector('.cal-window .cal-ask [role=status]');
        if (says && says.textContent.startsWith('20 of 50') && !window.pressed) {
            window.pressed = true;
            document.querySelector(`.cal-window ${stop}`).click();
        }
    }).observe(document.body, { subtree: true, childList: true, characterData: true })""", stop)
    _bring(page, "Bring in 50 events")
    page.titled("Stopped")
    kept = _kept(people)
    assert kept in (20, 40)
    expect(_count(page)).to_have_text(f"{kept} events came in.")
    expect(page.window).to_contain_text(f"{50 - kept} events are not saved. Choose the same file again to go on")
    page.window.get_by_role("button", name="Done").click()
    page.shut()
    _look(page, _many(50))
    expect(_count(page)).to_have_text(f"{50 - kept} events")
    page.window.get_by_role("button", name="Go back").click()
    assert _kept(people) == kept


def test_a_full_calendar_says_how_many_came_in(people, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_EVENTS", 30)
    page = Page(people, "ada").open()
    _look(page, _many(45))
    _bring(page)
    expect(_count(page)).to_have_text("20 events came in.")
    expect(page.window).to_contain_text("Your calendar holds 30 events. Delete some first.")
    expect(page.window).to_contain_text("25 events are not saved.")


@pytest.mark.parametrize("text, says", [
    ("hello", "This is no calendar file, or it is damaged."),
    (_file(), "There are no events in this file."),
    ("x" * (1024 * 1024 + 1), "This file is larger than 1 MB."),
    (_many(2001), "This file has more than 2,000 events."),
], ids=["no calendar", "empty", "large", "many"])
def test_what_is_no_file_for_it_is_refused_in_words(people, text, says):  # noqa: F811
    page = Page(people, "ada").open()
    box = _open(page)
    _choose(page, text)
    expect(box.locator(".cal-said")).to_have_text(says)
    page.titled("Bring in a calendar file")
    # The same file can be chosen again.
    _choose(page, _file(_event("Dentist")))
    page.titled("What is in the file")


def test_what_a_file_says_is_shown_as_text_and_fetches_nothing(people):  # noqa: F811
    asked = []
    people.page.on("request", lambda one: asked.append(one.url))
    page = Page(people, "ada").open()
    hostile = "<img src=x onerror=window.hit=1><a href='https://evil.test/'>press</a>"
    box = _look(page, _file(_event(hostile, "20270303", "ATTACH:https://evil.test/a.pdf", "URL:https://evil.test/",
                                   f"DESCRIPTION:{hostile}", f"LOCATION:{hostile}")))
    expect(box.get_by_role("group", name="What comes in")).to_contain_text("<img src=x")
    _bring(page)
    page.window.get_by_role("button", name="Done").click()
    page.shut()
    page.event("<img").first.click()
    expect(page.window).to_contain_text("press</a>")
    assert people.page.evaluate("() => [window.hit, document.querySelectorAll('#calendar-root :is(img, a), "
                                ".cal-window :is(img, a)').length]") == [None, 0]
    assert not [one for one in asked if "evil.test" in one]


def test_a_file_that_is_too_large_is_not_even_read(people):  # noqa: F811
    page = Page(people, "ada").open()
    _open(page)
    people.page.evaluate("""() => {
        const { arrayBuffer } = Blob.prototype;
        window.read = 0;
        Blob.prototype.arrayBuffer = function read() { window.read += 1; return arrayBuffer.call(this); };
    }""")
    _choose(page, b"x" * (1024 * 1024 + 1))
    expect(page.window).to_contain_text("This file is larger than 1 MB.")
    assert people.page.evaluate("() => window.read") == 0
    _choose(page, _file(_event("Dentist")))
    page.titled("What is in the file")
    assert people.page.evaluate("() => window.read") == 1


def test_an_event_of_ones_own_that_cannot_be_opened_does_not_stop_it(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", title="Dentist", when=[{
        "day": "2027-03-03", "clock": "14:00", "minutes": 60, "zone": "Europe/Athens"}]))

    def lie(answer):
        for event in answer.get("events", []) if isinstance(answer, dict) else []:
            if event["id"] == id_ and "text" in event:
                event["text"] = event["text"][:-8] + "AAAAAAA="
        return answer
    people.change = lie
    page = Page(people, "ada").open()
    _look(page, _file(_event("Dentist")))
    expect(_count(page)).to_have_text("1 event")


def test_an_old_program_s_letters_are_read(people):  # noqa: F811
    page = Page(people, "ada").open()
    _open(page)
    _choose(page, _file(_event("Café für zwei")).encode("windows-1252"))
    expect(page.window.get_by_role("group", name="What comes in")).to_contain_text("Café für zwei")


def test_who_can_open_them_is_asked_where_there_is_a_choice(people):  # noqa: F811
    people.w.rule("choose_nobody")
    page = Page(people, "ada").open()
    box = _look(page, _file(_event("Dentist")))
    expect(box.locator(".cal-opens p")).to_contain_text("Only you can read it.")
    box.get_by_role("button", name="Change who can open this").click()
    who = box.get_by_label("Who can open this?", exact=True)
    expect(who).to_be_focused()
    expect(who).to_have_value("nobody")
    who.select_option("server")
    _bring(page)
    with people.w.factory() as db:
        assert [one.readers for one in db.query(m.CalendarEvent)] == ["server"]


def test_a_locked_key_is_asked_for_before_the_file_is_read(people):  # noqa: F811
    page = Page(people, "ada").open()
    _open(page)
    people.page.evaluate("() => { window.zkState.privateKey = null; window.refused = 'Not now.'; }")
    _choose(page, _file(_event("Dentist")))
    people.page.wait_for_function("() => window.said.length")
    page.titled("Bring in a calendar file")
    people.page.evaluate("() => { window.refused = null; }")
    _choose(page, _file(_event("Dentist")))
    page.titled("What is in the file")


def test_a_key_that_is_locked_meanwhile_ends_it_and_the_window_says_so(people):  # noqa: F811
    page = Page(people, "ada").open()
    _look(page, _many(50))
    people.page.evaluate("""() => new MutationObserver(() => {
        const says = document.querySelector('.cal-window .cal-ask [role=status]');
        if (says && says.textContent.startsWith('20 of 50') && window.zkState.privateKey) {
            window.has.ada = null;
            window.lock();
        }
    }).observe(document.body, { subtree: true, childList: true, characterData: true })""")
    _bring(page)
    kept = _kept(people)
    assert kept in (20, 40)
    expect(_count(page)).to_have_text(f"{kept} events came in.")
    page.titled("Not all of them came in")
    expect(page.window).to_contain_text("This needs your passphrase. Try again, and you are asked for it.")
    expect(page.window).to_contain_text(f"{50 - kept} events are not saved.")


def test_a_long_file_is_drawn_when_it_is_asked_for(people):  # noqa: F811
    people.page.set_viewport_size({"width": 360, "height": 740})
    page = Page(people, "ada").open()
    box = _look(page, _many(130))
    rows = box.get_by_role("group", name="What comes in").locator("li")
    expect(rows).to_have_count(100)
    expect(rows.first).to_contain_text("2027, ")               # the year stands with the day, and not after the times
    box.get_by_role("button", name="Show all 130").click()
    expect(rows).to_have_count(130)
    expect(rows.nth(100)).to_be_focused()
    assert people.page.evaluate("() => { const b = document.querySelector('.cal-window .modal-body');"
                                " return b.scrollWidth <= b.clientWidth; }"), "wider than a phone"


# ---- out ----

def _saved(people, press):  # noqa: F811
    with people.page.expect_download() as got:
        press()
    with open(got.value.path(), encoding="utf-8", newline="") as file:
        return got.value.suggested_filename, file.read()


def test_ones_own_events_come_back_from_a_file_as_they_were(people):  # noqa: F811
    first = people.save("ada", people.new("ada", "bob", title="Plan; and, more", text="Two\nlines", place="Room 2"))
    people.save("ada", people.new("ada", title="Every week", when=[{
        "day": "2027-03-02", "clock": "10:00", "minutes": 45, "zone": "Europe/Athens",
        "rule": {"every": "week", "step": 1, "days": [2], "weekStart": 1, "count": 4}}]))
    gone = people.save("ada", people.new("ada", title="Not this one"))
    people.do("ada", "desk.readOne(a).then((s) => desk.cancel(s, b))", gone)
    called_off = people.save("ada", people.new("ada", title="Called off"))
    people.run("ada", "window.parts.ada.api('POST', `/calendar/events/${a}/cancel`)", called_off)
    people.save("bob", people.new("bob", "ada", title="Bob's"))
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="Calendar settings").click()
    expect(page.window).to_contain_text("The file has the events you made. Anyone who gets it can read them.")
    name, text = _saved(people, page.window.get_by_role("button", name="Save my events as a file").click)
    assert name == "calendar-2027-03-01.ics" and text.count("BEGIN:VEVENT") == 2
    assert not [word for word in ("Bob", "bob", "Not this one", "Called off") if word in text]
    expect(page.window).to_contain_text("2 events are in the file. Votes and cancelled events are left out: 2.")
    page.shut()

    people.page.evaluate("() => Calendar.reset()")
    other = Page(people, "cyd").open()
    _look(other, text)
    _bring(other)
    expect(_count(other)).to_have_text("2 events came in.")
    theirs = [people.read("cyd", one)["words"] for one in people.run("cyd", "window.parts.cyd.api("
                                                                     "'POST', '/calendar/own', {}).then((g) => g.ids)")]
    ours = people.read("ada", first)["words"]
    one = next(words for words in theirs if words["title"] == ours["title"])
    assert [one[key] for key in ("text", "place", "times")] == [ours[key] for key in ("text", "place", "times")]
    assert len(next(words for words in theirs if words["title"] == "Every week")["times"]) == 4


@pytest.mark.parametrize("width,height", [(1440, 900), (1280, 640), (390, 844)])
def test_what_became_of_the_file_is_in_sight_once_it_is_saved(people, width, height):  # noqa: F811
    """"2 events are in the file" came up below the lower edge of the settings. Mutation: nothing is scrolled in."""
    people.save("ada", people.new("ada", title="Plan"))
    people.page.set_viewport_size({"width": width, "height": height})
    page = Page(people, "ada").open()
    page.root.get_by_role("button", name="Calendar settings").click()
    for _ in range(4):
        page.window.get_by_role("button", name="Add a category").click()
    _saved(people, page.window.get_by_role("button", name="Save my events as a file").click)
    answer = page.window.get_by_text("1 event is in the file.")
    expect(answer).to_be_visible()
    box, above, below = (one.bounding_box() for one in (answer, page.window.locator(".modal-header"),
                                                        page.window.locator(".modal-footer")))
    assert above["y"] + above["height"] <= box["y"] and box["y"] + box["height"] <= below["y"]
    said, hint = (one.evaluate("(n) => Number(getComputedStyle(n).fontWeight)") for one in (
        answer, page.window.get_by_text("The file has the events you made.")))
    assert said > hint, "it does not stand out from the line above it"


def test_a_time_that_was_moved_and_what_shows_as_free_come_back_from_a_file(people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", title="Every week", when=[{
        "day": "2027-03-02", "clock": "10:00", "minutes": 45, "zone": "Europe/Athens",
        "rule": {"every": "week", "step": 1, "days": [2], "weekStart": 1, "count": 3}}]))
    second = at("2027-03-09", "10:00") // 1000
    alone = people.new("ada", title="Every week", when=[{
        "day": "2027-03-10", "clock": "11:00", "minutes": 45, "zone": "Europe/Athens"}])
    people.do("ada", "desk.readOne(a).then((s) => desk.save({ ...b, series: { sheet: s, start: c } }, d))",
              id_, alone, second)
    page = Page(people, "ada").open()
    _look(page, _file(_event("On duty", "20270303", "TRANSP:TRANSPARENT")))
    _bring(page)
    page.window.get_by_role("button", name="Done").click()
    page.shut()
    with people.w.factory() as db:
        assert sorted(one.shows_as for one in db.query(m.CalendarPerson)) == ["busy", "busy", "free"]
    page.root.get_by_role("button", name="Calendar settings").click()
    _name, text = _saved(people, page.window.get_by_role("button", name="Save my events as a file").click)
    assert text.count("TRANSP:TRANSPARENT") == 1
    assert text.count(f"UID:{id_}") == 2 and "RECURRENCE-ID;TZID=Europe/Athens:20270309T100000" in text


def test_one_event_is_saved_as_a_file_from_its_window(people):  # noqa: F811
    people.save("ada", people.new("ada", "bob", title="Plan: a/b"))
    page = Page(people, "bob").open()
    page.event("Plan").click()
    name, text = _saved(people, page.window.get_by_role("button", name="Save as a calendar file").click)
    assert name == "Plan ab.ics" and "SUMMARY:Plan: a/b" in text and text.count("BEGIN:VEVENT") == 1
