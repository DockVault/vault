"""UI: the calendar's views (static/js/calendar_views.js) on the vault's own page and styles, with invented events
(tests/_calendar_page.py). No server is asked, so a browser is all that is needed.

  * every event stands where its time is, also on the days the clocks change, past midnight and beside others;
  * what the picture shows by a line or a pattern is in the event's label as words; what cannot be read yet says "Busy"
    and nothing else;
  * all of it with the keyboard, and with a mouse: going, opening, moving, making longer, drawing a new one;
  * from 360 to 1920 wide, in both looks and themes: nothing runs off the side, nothing is too pale to read.
"""
import random
import re
from datetime import date, timedelta

import pytest
from playwright.sync_api import expect

from _calendar_page import ZONE, at, event, show, told, week, whole

pytestmark = pytest.mark.ui

HOUR = 52


@pytest.fixture
def opened(browser):
    """opened(width, height, ...) gives a page of its own; what went wrong in one fails the test."""
    pages, wrong = [], []

    def new(width=1280, height=860, locale="en-GB", **more):
        page = browser.new_context(viewport={"width": width, "height": height}, locale=locale,
                                   reduced_motion="reduce", **more).new_page()
        page.on("pageerror", lambda e: wrong.append(str(e)))
        page.on("console", lambda m: wrong.append(m.text) if m.type == "error" and not any(
            x in m.text for x in ("Failed to load", "about:blank", "downloadable font")) else None)
        # (The page's own empty frames; and a letter Firefox was still loading when the page was closed.)
        pages.append(page)
        return page
    yield new
    for page in pages:
        page.context.close()
    assert wrong == []


def _ev(page, title, day=None):
    return page.locator(".cal-ev" + (f'[data-at="{day}"]' if day else "")).filter(has_text=title)


def _focused(page) -> str:
    return page.evaluate("""() => {
        const n = document.activeElement;
        return n.getAttribute('aria-label') || n.textContent;
    }""")


# ---- where things stand ----

def test_events_beside_each_other_never_cover_each_other(opened):
    """Made days: no two that overlap share a place, each takes all the room to its right that is free, and no
    stretch is divided more often than events overlap at one moment of it."""
    page = opened()
    show(page, [])
    rng = random.Random(20270120)
    made = []
    for _ in range(600):
        day = []
        for _ in range(rng.randint(1, 14)):
            a = rng.randrange(0, 1380, 15)
            day.append({"a": a, "b": a + rng.choice([20, 25, 55, 90, 300])})
        made.append(day)
    for day in page.evaluate("(days) => days.map((d) => CalendarViews.columns(d))", made):
        for p in day:
            together = [q for q in day if q is not p and q["a"] < p["b"] and p["a"] < q["b"]]
            for q in together:
                assert p["at"] + p["wide"] <= q["at"] or q["at"] + q["wide"] <= p["at"], (p, q)
            right = [q["at"] for q in together if q["at"] > p["at"]]
            assert p["at"] + p["wide"] == min([p["of"], *right])
        # Each stretch without a gap is divided by its own most crowded moment, not by the day's.
        deep, ends, runs = {}, 0, 0
        for p in sorted(day, key=lambda q: q["a"]):
            runs += p["a"] >= ends
            ends = max(ends, p["b"])
            deep.setdefault(runs, [[], 0])[0].append(p)
            deep[runs][1] = max(deep[runs][1], sum(q["a"] <= p["a"] < q["b"] for q in day))
        for parts, most in deep.values():
            assert {p["of"] for p in parts} == {most}


@pytest.mark.parametrize("zone,day", [(ZONE, "2027-01-20"), (ZONE, "2027-03-28"), (ZONE, "2027-10-31"),
                                      ("America/Toronto", "2027-03-14"), ("Australia/Sydney", "2027-04-04")])
def test_an_event_stands_at_its_time_also_when_the_clocks_change(opened, zone, day):
    page = opened()
    hours = [(0, 45), (1, 30), (4, 60), (9, 25), (13, 90), (20, 55)]
    items = [{"id": str(h), "from": at(day, f"{h:02d}:00", zone), "to": at(day, f"{h:02d}:00", zone) + m * 60000,
              "title": f"At {h}", "kind": "blue"} for h, m in hours]
    show(page, items, now=f"{day}T12:00", zone=zone, view="day", day=day)
    top = page.locator(".cal-day").bounding_box()["y"]
    for h, m in hours:
        box = _ev(page, f"At {h}").first.bounding_box()
        assert box["y"] - top == pytest.approx(h * HOUR, abs=1), h
        assert box["height"] == pytest.approx(m / 60 * HOUR, abs=1), h


def test_an_event_that_lasts_while_the_clocks_are_turned_back_is_as_tall_as_it_is_long(opened):
    page = opened()
    start = at("2027-10-31", "03:30")                    # the first half past three; an hour later it is that again
    show(page, [{"id": "a", "from": start, "to": start + 3600000, "title": "Backup", "kind": "teal"}],
         now="2027-10-31T12:00", view="day", day="2027-10-31")
    assert _ev(page, "Backup").bounding_box()["height"] == pytest.approx(HOUR, abs=1)


def test_the_hours_are_written_as_the_events_are(opened):
    page = opened()
    show(page)
    expect(page.locator(".cal-hours span").nth(9)).to_have_text("09:00")
    expect(_ev(page, "Supplier terms")).to_contain_text("11:00–11:55")


def test_past_midnight_to_midnight_and_longer_than_a_day(opened):
    page = opened()
    show(page, [event("2027-01-19", "23:00", "01:30", "Night work", until="2027-01-20"),
                event("2027-01-21", "22:00", "00:00", "Until midnight", until="2027-01-22"),
                event("2027-01-18", "15:00", "15:00", "A whole day long", until="2027-01-19")])
    assert _ev(page, "Night work").count() == 2
    assert _ev(page, "Night work", "2027-01-20").bounding_box()["height"] == pytest.approx(1.5 * HOUR, abs=1)
    # Written with its own end, not with a midnight between or with dates.
    assert _ev(page, "Night work", "2027-01-19").locator("small").inner_text() == "23:00 – 01:30"
    assert _ev(page, "Until midnight").count() == 1
    band = page.locator(".cal-band").filter(has_text="A whole day long").bounding_box()
    days = [page.locator(".cal-day").nth(i).bounding_box() for i in range(3)]
    assert days[0]["x"] <= band["x"] and days[1]["x"] < band["x"] + band["width"] <= days[2]["x"] + 1
    page.evaluate("() => views.show('agenda', '2027-01-19')")
    # The first day says when it ends, the next that it goes on until then.
    assert page.locator(".cal-agenda-row", has_text="Night work").locator("time").all_inner_texts() == [
        "23:00\n01:30", "until\n01:30"]


def test_the_line_of_now_moves_and_the_day_turns(opened):
    page = opened()
    page.clock.install()
    show(page, now="2027-01-20T23:58", view="week")
    line = page.locator(".cal-day[data-day='2027-01-20'] .cal-now")
    before = line.evaluate("(n) => n.offsetTop")
    page.evaluate("() => { window.now += 60000; }")
    page.clock.run_for(31000)
    assert line.evaluate("(n) => n.offsetTop") == pytest.approx(before + HOUR / 60, abs=1)
    page.evaluate("() => { window.now += 120000; }")
    page.clock.run_for(31000)
    expect(page.locator(".cal-day[data-day='2027-01-21'] .cal-now")).to_have_count(1)
    expect(page.locator(".cal-head.is-today")).to_contain_text("21")


# ---- in words ----

def test_the_label_says_what_the_picture_shows(opened):
    page = opened()
    show(page)
    labels = page.locator(".cal-ev, .cal-band").evaluate_all("(all) => all.map((n) => n.getAttribute('aria-label'))")
    for said in ("Security training, Thursday 21 January, 13:00 to 13:50, call, not answered yet",
                 "Hiring, next steps, Thursday 21 January, 13:15 to 14:15, maybe",
                 "Budget, first draft, Tuesday 19 January, 15:00 to 15:50, cancelled",
                 "Write the report, Wednesday 20 January, 14:00 to 15:30, only you",
                 "Contract, second reading, Tuesday 19 January, 10:00 to 11:25, room Merger",
                 "Elif is away, Tuesday 19 January to Thursday 21 January, all day"):
        assert said in labels
    expect(page.locator(".cal-day[data-day='2027-01-18']")).to_have_attribute(
        "aria-label", "Monday 18 January, 3 events")


@pytest.mark.parametrize("view", ["work", "month", "agenda"])
def test_what_cannot_be_read_yet_says_busy_and_nothing_else(opened, view):
    page = opened()
    show(page, [event("2027-01-20", "14:00", "15:30", None, place="The clinic", room="Merger", call=True, private=True,
                      join=True, answer="ask", own=True, kind="rose")], view=view)
    body = page.locator(".cal-main")
    expect(body).to_contain_text("Busy")
    whole_page = body.evaluate("(n) => n.outerHTML")
    for word in ("clinic", "Merger", "is-ask", "rose", "Call", "Join", "Private", "Answer"):
        assert word not in whole_page, word


def test_a_text_is_shown_as_text(opened):
    page = opened()
    evil = "<img src=x onerror=window.hit=1><b>bold"
    items = [event("2027-01-20", "14:00", "16:30", evil, place=evil, own=True),
             event("2027-01-20", "17:00", "18:30", evil + "2", room=evil),
             whole("2027-01-20", "2027-01-20", evil + "3")]
    for view in ("work", "month", "agenda"):
        show(page, items, view=view)
        expect(page.locator(".cal-main").get_by_text(evil).first).to_be_visible()
        assert page.locator(".cal-main img").count() == 0
    assert page.evaluate("() => window.hit") is None


# ---- with the keyboard ----

def test_the_arrows_go_from_event_to_event(opened):
    page = opened()
    show(page)
    assert page.locator(".cal-times [tabindex='0']").count() == 1       # one stop for the whole week
    page.locator(".cal-times [tabindex='0']").focus()
    assert _focused(page).startswith("Design talk")                   # the next to come
    seen, days = [], []
    for key in ("ArrowUp", "ArrowUp", "ArrowUp", "ArrowRight", "ArrowDown", "ArrowDown", "ArrowLeft", "Home", "End"):
        page.keyboard.press(key)
        seen.append(_focused(page).split(", ")[0])
        days.append(_focused(page).split("day ")[1].split(" ")[0])
    assert days == ["20", "20", "20", "21", "21", "21", "20", "18", "22"]
    # Above the first of a day is nothing; to the side is what stands nearest to the same hour; Home and End are the
    # first and the last of the week.
    assert seen == ["Team start", "Team start", "Team start", "Team start", "Visit", "Security training",
                    "Write the report", "Team start", "Week's news"]
    assert page.locator(".cal-times [tabindex='0']").count() == 1
    page.keyboard.press("Enter")
    assert told(page, "open") == [["Week's news 2027-01-22", "node"]]
    page.keyboard.press("PageDown")
    expect(page.locator(".cal-bar h2")).to_contain_text(re.compile("25 ?– ?29 January 2027"))
    page.keyboard.press("PageUp")
    assert page.evaluate("() => document.activeElement.matches('.cal-ev, .cal-band, h2')")


def test_the_focus_stays_where_it_was_when_the_events_come_again(opened):
    page = opened()
    show(page)
    _ev(page, "Lunch with Elif").focus()
    page.evaluate("() => views.set(window.items)")
    assert _focused(page).startswith("Lunch with Elif")
    page.evaluate("() => views.set(window.items.filter((i) => !i.title.startsWith('Lunch')))")
    assert _focused(page).startswith("18")                              # gone: the heading, not the page's beginning


def test_the_way_through_the_page_by_ear(opened):
    """What a screen reader is told: the names of what stands there, and what is another one after a press."""
    page = opened()
    show(page)
    cal, said = page.locator(".cal"), page.locator(".cal [role='status']")
    expect(page.get_by_role("heading", level=2, name=re.compile("18 ?– ?22 January 2027 Week 3$"))).to_be_visible()
    expect(page.locator(".cal-corner")).to_have_attribute("aria-hidden", "true")
    # A day has the same number of events wherever it is named: those of the whole day count, a cancelled one does not.
    for role in ("group", "gridcell"):
        expect(cal.get_by_role(role, name="Tuesday 19 January, 4 events", exact=True)).to_have_count(1)
        expect(cal.get_by_role(role, name="Wednesday 20 January, 5 events", exact=True)).to_have_count(1)
    all_day = cal.get_by_role("group", name="All day", exact=True)
    expect(all_day.get_by_role("button")).to_have_count(2)
    # How it is walked through is said on the way in, and which ones M picks up at each of them.
    way_in = page.locator(".cal [aria-describedby]")
    expect(way_in).to_have_count(1)
    expect(way_in).to_have_attribute("tabindex", "0")
    expect(_ev(page, "Lunch with Elif")).to_have_attribute("aria-keyshortcuts", "M")
    assert _ev(page, "Contract").get_attribute("aria-keyshortcuts") is None
    # What is shown after a press is said, whichever button it was.
    for name, says in (("Later week", "25 ?– ?29 January 2027"), ("Today", "18 ?– ?22 January 2027"),
                       ("Month", "January 2027"), ("Day", "Wednesday,? 20 January 2027")):
        cal.get_by_role("button", name=name, exact=True).click()
        expect(said).to_have_text(re.compile(f"^{says}$"))
    cal.get_by_role("button", name="Next month", exact=True).click()
    expect(said).to_have_text("February 2027")
    expect(cal.get_by_role("button", name="Next month", exact=True)).to_be_focused()
    cal.get_by_role("button", name="Month", exact=True).click()
    for name in ("January 2027", "Go to a day of January 2027"):
        expect(cal.get_by_role("grid", name=name, exact=True)).to_have_count(1)


def test_an_event_is_moved_with_the_keys(opened):
    page = opened()
    show(page)
    said = page.locator(".cal [role='status']")
    _ev(page, "Lunch with Elif").focus()
    page.keyboard.press("m")
    expect(said).to_contain_text("Lunch with Elif is picked up")
    for key in ("ArrowRight", "ArrowDown", "ArrowDown", "Shift+ArrowUp"):
        page.keyboard.press(key)
    expect(said).to_have_text("Wednesday 20 January, 13:30 to 14:15")
    assert told(page, "move") == []
    page.keyboard.press("Enter")
    assert told(page, "move") == [
        ["Lunch with Elif 2027-01-19", {"day": "2027-01-20", "clock": "13:30", "minutes": 45}]]
    expect(_ev(page, "Lunch with Elif", "2027-01-20")).to_be_focused()
    assert told(page, "open") == []                                     # Enter put it down and opened nothing
    # Past the week's end the next one is shown; Escape brings everything back.
    # The working week goes from Friday to Monday.
    page.keyboard.press("m")
    for _ in range(3):
        page.keyboard.press("ArrowRight")
    expect(page.locator(".cal-bar h2")).to_contain_text(re.compile("25 ?– ?29 January"))
    expect(said).to_have_text("Monday 25 January, 13:30 to 14:15")
    expect(page.locator(".cal-held").first).to_be_visible()
    page.keyboard.press("Escape")
    expect(said).to_have_text("Put back.")
    assert len(told(page, "move")) == 1 and page.locator(".cal-held").count() == 0
    expect(_ev(page, "Lunch with Elif", "2027-01-20")).to_be_focused()          # and the week it stands in is shown
    # Earlier than midnight is the day before.
    page.evaluate("() => views.show('week', '2027-01-20')")
    _ev(page, "Moving the servers", "2027-01-21").focus()
    page.keyboard.press("m")
    for _ in range(5):
        page.keyboard.press("ArrowDown")
    expect(said).to_have_text("Friday 22 January, 00:15 to 02:45")
    page.keyboard.press("Escape")


def test_a_band_is_moved_by_days(opened):
    page = opened()
    show(page)
    page.locator(".cal-band", has_text="Invoices due").focus()
    page.keyboard.press("M")
    page.keyboard.press("ArrowLeft")
    page.keyboard.press("Enter")
    assert told(page, "move") == [["Invoices due 2027-01-22", {"day": "2027-01-21"}]]


def test_only_what_is_ones_own_moves_and_a_move_refused_puts_itself_back(opened):
    page = opened()
    show(page)
    _ev(page, "Contract").focus()
    page.keyboard.press("m")
    assert page.locator(".cal-held").count() == 0
    page.evaluate("() => { window.refuse = true; }")
    was = _ev(page, "Write the report").bounding_box()
    _ev(page, "Write the report").focus()
    for key in ("m", "ArrowLeft", "Enter"):
        page.keyboard.press(key)
    assert len(told(page, "move")) == 1
    expect(page.locator(".cal-held")).to_have_count(0)
    assert _ev(page, "Write the report").bounding_box() == was


def test_the_days_of_the_month_with_the_keys(opened):
    page = opened()
    show(page, view="month")
    page.locator(".cal-month [tabindex='0']").focus()
    assert _focused(page) == "Wednesday 20 January, 5 events"
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowDown")                                    # into the next month, which is then shown
    expect(page.locator(".cal-bar h2")).to_have_text("February 2027")
    assert _focused(page) == "Wednesday 3 February, nothing planned"
    page.keyboard.press("PageUp")
    page.keyboard.press("Home")
    page.keyboard.press("Enter")
    expect(page.locator(".cal-day")).to_have_attribute("data-day", "2026-12-28")     # the Monday of 3 January's week
    # The small month walks the same way, and says which days there are events on.
    page.locator(".cal-mini-days [tabindex='0']").focus()
    page.keyboard.press("PageDown")
    assert page.evaluate("() => document.activeElement.closest('.cal-mini-days') !== null")


# ---- with a mouse ----

def _drag(page, start, end, drop=True):
    page.mouse.move(*start)
    page.mouse.down()
    page.mouse.move(start[0] + 6, start[1] + 6)
    page.mouse.move(*end, steps=4)
    if drop:
        page.mouse.up()
        expect(page.locator(".is-holding, .cal-held")).to_have_count(0)  # the move is answered, and drawn
        page.evaluate("() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))")


def _box(line):
    """Where it stands. A line that is drawn anew just now stands nowhere for a moment."""
    for _ in range(100):
        expect(line).to_be_visible()
        box = line.bounding_box()
        if box:
            return box
    raise AssertionError("it is never there")


def _middle(box):
    return box["x"] + box["width"] / 2, box["y"] + box["height"] / 2


def test_dragging_moves_an_event_and_opens_nothing(opened):
    page = opened()
    show(page)
    x, y = _middle(_ev(page, "Lunch with Elif").bounding_box())
    wide = page.locator(".cal-day").first.bounding_box()["width"]
    _drag(page, (x, y), (x + wide, y + HOUR * 1.5))
    assert told(page, "move") == [
        ["Lunch with Elif 2027-01-19", {"day": "2027-01-20", "clock": "14:30", "minutes": 60}]]
    # Only a little, so that it is let go over the same event.
    x, y = _middle(_ev(page, "Write the report").bounding_box())
    _drag(page, (x, y), (x, y + HOUR / 4))
    assert told(page, "move")[-1][1]["clock"] == "14:15"
    assert told(page, "open") == [] and told(page, "create") == []
    _ev(page, "Lunch with Elif").click()                                # and a press still opens
    assert len(told(page, "open")) == 1


def test_the_lower_edge_makes_it_longer_and_escape_puts_it_back(opened):
    page = opened()
    show(page)
    box = _ev(page, "Write the report").bounding_box()
    edge = (box["x"] + 20, box["y"] + box["height"] - 1)
    _drag(page, edge, (edge[0], edge[1] + HOUR / 2), drop=False)
    expect(page.locator(".cal-held")).to_contain_text("14:00–16:00")
    page.keyboard.press("Escape")
    page.mouse.up()
    assert told(page, "move") == [] and page.locator(".cal-held").count() == 0
    _drag(page, edge, (edge[0], edge[1] + HOUR / 2))
    assert told(page, "move") == [
        ["Write the report 2027-01-20", {"day": "2027-01-20", "clock": "14:00", "minutes": 120}]]
    # Not shorter than a quarter of an hour.
    box = _ev(page, "Write the report").bounding_box()
    _drag(page, (box["x"] + 20, box["y"] + box["height"] - 1), (box["x"] + 20, box["y"] - 200))
    assert told(page, "move")[-1][1]["minutes"] == 15


def test_another_s_event_stays_where_it_is(opened):
    page = opened()
    show(page)
    x, y = _middle(_ev(page, "Contract").bounding_box())
    _drag(page, (x, y), (x, y + 200))
    assert told(page, "move") == []


def test_a_new_event_is_drawn_or_pressed(opened):
    page = opened()
    show(page)
    top = page.locator(".cal-day").nth(4).bounding_box()
    x = top["x"] + 40
    _drag(page, (x, top["y"] + 13.1 * HOUR), (x, top["y"] + 14.25 * HOUR))
    page.mouse.click(x, top["y"] + 17.7 * HOUR)
    page.get_by_role("button", name="New event").click()
    assert told(page, "create") == [[{"day": "2027-01-22", "clock": "13:00", "minutes": 75}],
                                    [{"day": "2027-01-22", "clock": "17:30"}], [{"day": "2027-01-20"}]]


def test_in_the_month_an_event_goes_to_another_day_and_keeps_its_time(opened):
    page = opened()
    show(page, view="month")
    line = _box(page.locator(".cal-line", has_text="Lunch with Elif"))
    _drag(page, _middle(line), _middle(page.locator(".cal-month [data-day='2027-01-28']").bounding_box()))
    assert told(page, "move") == [
        ["Lunch with Elif 2027-01-19", {"day": "2027-01-28", "clock": "13:00", "minutes": 60}]]
    _drag(page, _middle(_box(page.locator(".cal-line", has_text="Contract"))), (900, 300))
    assert len(told(page, "move")) == 1


# ---- the views ----

def test_the_month_shows_what_fits_and_counts_the_rest(opened):
    page = opened()
    many = [event("2027-01-20", f"{h:02d}:00", f"{h:02d}:30", f"Talk {h}") for h in range(8, 20)]
    show(page, many + [whole("2027-01-18", "2027-01-20", "Conference")], view="month")
    square = page.locator(".cal-month [data-day='2027-01-20']")
    lines = square.locator(".cal-line").count()
    more = square.locator(".cal-more")
    expect(more).to_have_text(f"{13 - lines} more")
    box, last = square.bounding_box(), more.bounding_box()
    assert last["y"] + last["height"] <= box["y"] + box["height"]
    # The name of what lasts several days is written once, and it is one band.
    bands = page.locator(".cal-line.is-band")
    assert [t.strip() for t in bands.all_inner_texts()] == ["Conference", "", ""]
    edges = [bands.nth(i).bounding_box() for i in range(3)]
    assert len({round(e["y"]) for e in edges}) == 1
    for left, right in zip(edges, edges[1:]):
        assert left["x"] + left["width"] >= right["x"] - 1.5
    more.click()
    expect(page.locator(".cal-day")).to_have_attribute("data-day", "2027-01-20")


# Of a bar over several days: where its name ends and its last day does, whether the name is cut, and what lies on top at
# each of `xs` on its line, the name itself asked too (it lets what is pressed through to the day below it).
NAME = """([title, xs]) => {
    const first = [...document.querySelectorAll('.cal-line.is-band')].find((b) => b.textContent.startsWith(title));
    const name = first.querySelector('span'), box = name.getBoundingClientRect();
    const all = [...document.querySelectorAll('.cal-line.is-band')].map((b) => b.getBoundingClientRect())
        .filter((b) => Math.abs(b.y - first.getBoundingClientRect().y) < 2);
    name.style.pointerEvents = 'auto';
    const on = xs.map((x) => name.contains(document.elementFromPoint(box.x + x, box.y + box.height / 2)));
    name.style.pointerEvents = '';
    return {left: box.x, right: box.right, y: box.y + box.height / 2, end: Math.max(...all.map((b) => b.right)),
            one: first.getBoundingClientRect().right, cut: name.scrollWidth > name.clientWidth, on};
}"""


@pytest.mark.parametrize("width", [1024, 1440])
@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_the_name_of_what_lasts_several_days_uses_its_whole_bar(opened, skin, width):
    """"The studio is clos..." stood on a bar of five days. Mutations: a name as wide as its first day, one below the
    next days' squares, and one that runs on over a day whose line its bar does not have: each caught."""
    page = opened(width, 900)
    studio, office = "The studio is closed, back on Monday the 25th", "Office move, and everything that comes with it, " * 4
    show(page, [whole("2027-01-18", "2027-01-22", studio), whole("2027-01-14", "2027-01-22", office, own=True)],
         view="month", skin=skin)
    seen = page.evaluate(NAME, [studio, [20, 150, 250]])
    assert not seen["cut"] and seen["on"] == [True, True, True]
    assert seen["one"] < seen["left"] + 250 < seen["right"] <= seen["end"]
    # What is pressed on the name in a later day is that day's part of the bar.
    assert page.evaluate("([x, y]) => document.elementFromPoint(x, y).closest('[data-day]').dataset.day",
                         [seen["left"] + 250, seen["y"]]) > "2027-01-18"
    page.mouse.click(seen["left"] + 250, seen["y"])
    assert told(page, "open")[0][0] == f"{studio} 2027-01-18"
    # A longer one is cut where its bar ends, in this week and, from its first letter on, in the next.
    for nth in (0, 1):
        part = page.locator(".cal-line.is-long", has_text="Office move").nth(nth)
        box, name = part.bounding_box(), part.locator("span").evaluate(
            "(n) => { const b = n.getBoundingClientRect(); return [b.x, b.right, n.scrollWidth > n.clientWidth]; }")
        day = page.locator(".cal-month [data-day='2027-01-14']").bounding_box()["width"]
        days = (4, 5)[nth]
        assert name[2] and box["x"] < name[0]
        assert (days - 1) * day + 40 < name[1] - box["x"] <= days * day + 1


def test_the_line_around_what_waits_for_an_answer_goes_around_its_whole_bar(opened):
    """Each day had its own dashed line, so there were lines between the days. Mutation: that again: caught."""
    page = opened(1280, 900)
    show(page, [whole("2027-01-19", "2027-01-21", "Trade fair", answer="ask")], view="month")
    bars = page.locator(".cal-month .cal-line.is-band").evaluate_all("""(all) => all.map((one) => {
        const look = getComputedStyle(one);
        return [look.borderTopStyle, parseFloat(look.borderLeftWidth), parseFloat(look.borderRightWidth),
                look.outlineStyle]; })""")
    assert bars == [["dashed", 3, 0, "none"], ["dashed", 0, 0, "none"], ["dashed", 0, 1, "none"]]


def test_the_name_of_a_bar_ends_before_a_day_that_has_no_line_for_it(opened):
    page = opened(1280, 760)
    talks = [event("2027-01-20", f"{h:02d}:00", f"{h:02d}:30", f"Talk {h}") for h in range(8, 20)]
    show(page, talks, view="month")
    room = page.locator(".cal-month [data-day='2027-01-20'] .cal-line").count() + 1
    bars = [whole("2027-01-18", "2027-01-22", f"Bar {n} with a name that is longer than three days of it" * 2)
            for n in range(room)]
    show(page, [*bars, talks[0]], view="month")
    middle = page.locator(".cal-month [data-day='2027-01-20']")
    expect(middle.locator(".cal-more")).to_have_text("2 more")
    names = page.locator(".cal-month [data-day='2027-01-18'] .cal-line > span")
    assert names.count() == room
    ends = [b["x"] + b["width"] for b in (names.nth(n).bounding_box() for n in range(room))]
    day = middle.bounding_box()
    assert ends[0] > day["x"] + 2 * day["width"] and ends[-1] <= day["x"]


def test_the_agenda_leaves_empty_days_out_but_not_today(opened):
    page = opened()
    show(page, [event("2027-01-23", "10:00", "11:00", "Market"), event("2027-02-09", "10:00", "11:00", "Dentist"),
                event("2027-02-10", "10:00", "11:00", "Too far")], view="agenda")
    assert page.locator(".cal-agenda h3").all_inner_texts() == [
        "Today, Wednesday 20 January", "Saturday 23 January", "Tuesday 9 February"]
    # Between them one line says until when nothing is planned: the day by its name in the first week, then its date.
    assert page.locator(".cal-agenda > :is(h3, p)").all_inner_texts() == [
        "Today, Wednesday 20 January", "Nothing planned until Saturday", "Saturday 23 January",
        "Nothing planned until 9 February", "Tuesday 9 February"]       # and nothing after a day with something
    page.get_by_role("button", name="Show more, after 9 February").click()
    assert page.locator(".cal-agenda > :is(h3, p)").all_inner_texts() == [
        "Wednesday 10 February", "Nothing more planned up to 2 March."]


RING = """() => { const n = document.activeElement; const look = getComputedStyle(n.matches('.cal-scroll')
    ? n.parentElement : n);
    return [n.matches('h2') ? 'heading' : n.getAttribute('aria-label') || n.textContent,
        look.outlineStyle === 'solid' && parseFloat(look.outlineWidth) >= 2]; }"""


def test_the_focus_is_always_somewhere_and_seen(opened):
    """After a press on a day's name and on the arrows of the small month it was nowhere, or on a heading without a
    ring; of the ring around the hours one side was seen. Mutations: each taken back: caught."""
    page = opened()
    show(page, [event("2027-01-20", "10:00", "11:00", "Market")])
    again = "() => window.views.set(window.items)"          # as when what was asked for has come
    page.locator(".cal-head").first.focus()
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    page.evaluate(again)
    assert page.evaluate(RING) == ["heading", True]
    for name in ("Next month", "Month before"):
        page.get_by_role("button", name=name).focus()
        for _ in range(2):
            page.keyboard.press("Enter")
            page.evaluate(again)
            assert page.evaluate(RING) == [name, True]
    page.locator(".cal-scroll").focus()
    assert page.evaluate(RING)[1]
    # Whoever uses the mouse is not shown a ring around the heading.
    page.get_by_role("button", name="Week", exact=True).click()
    page.locator(".cal-head").first.click()
    assert page.evaluate(RING) == ["heading", False]


def test_a_day_without_anything_says_so_under_the_month(opened):
    page = opened(390, 844)
    show(page, [event("2027-01-21", "10:00", "11:00", "Market")], view="month")
    under = page.locator(".cal-agenda")
    expect(under).to_contain_text("Nothing on this day.")
    page.locator('.cal-month [data-day="2027-01-21"]').click()
    expect(under).to_contain_text("Market")
    expect(under).not_to_contain_text("Nothing")


def test_of_a_cancelled_event_only_the_title_is_struck_through(opened):
    """The time and the word "Cancelled" were struck through as well, and pale."""
    page = opened()
    struck = """() => { const out = []; const all = document.createTreeWalker(document.querySelector('.cal'),
        NodeFilter.SHOW_TEXT); for (let n = all.nextNode(); n; n = all.nextNode()) {
            for (let e = n.parentElement; e; e = e.parentElement) if (getComputedStyle(e).textDecorationLine
                === 'line-through') { out.push(n.data); break; } } return out; }"""
    things = [event("2027-01-20", "10:00", "11:00", "Market", gone=True),
              whole("2027-01-20", "2027-01-20", "Fair", gone=True)]
    for view in ("agenda", "day", "week", "month"):
        show(page, things, view=view)
        assert sorted(set(page.evaluate(struck))) == ["Fair", "Market"], view


def test_a_series_and_what_nobody_else_is_in_have_a_small_sign_and_every_answer_is_heard(opened):
    page = opened()
    both = event("2027-01-20", "10:00", "11:00", "Gym", repeats=True, private=True)
    show(page, [both, event("2027-01-20", "13:00", "14:00", "Lunch", yes=True)], view="week")
    gym, lunch = page.locator(".cal-ev", has_text="Gym"), page.locator(".cal-ev", has_text="Lunch")
    signs = gym.locator("use").evaluate_all("(all) => all.map((one) => one.getAttribute('href'))")
    assert signs == ["#i-repeat", "#i-lock"]
    assert lunch.locator("use").count() == 0
    expect(gym).to_have_accessible_name(re.compile("only you, repeats"))
    expect(lunch).to_have_accessible_name(re.compile("you said yes"))
    for said, words in (("ask", "not answered yet"), ("maybe", "maybe"), ("no", "you said no")):
        show(page, [event("2027-01-20", "13:00", "14:00", "Lunch", answer=said)], view="week")
        expect(lunch).to_have_accessible_name(re.compile(words))


def test_no_more_than_62_days_are_ever_asked_for(opened):
    page = opened()
    show(page, [])
    for i in range(0, 800, 9):
        day = (date(2027, 1, 1) + timedelta(days=i)).isoformat()
        page.evaluate("(d) => ['day', 'work', 'week', 'month', 'agenda'].forEach((v) => views.show(v, d))", day)
    page.evaluate("() => { views.show('agenda', '2027-05-31'); }")
    for _ in range(15):
        page.get_by_role("button", name="Next month").click()
    asked = [r[0] for r in told(page, "range")]
    assert len(asked) > 90
    assert max((date.fromisoformat(r["last"]) - date.fromisoformat(r["first"])).days + 1 for r in asked) <= 62
    # What is on the screen is always within what was last asked for.
    page.evaluate("() => views.show('week', '2027-08-31')")
    last = told(page, "range")[-1][0]
    days = page.locator(".cal-day").evaluate_all("(all) => all.map((n) => n.dataset.day)")
    assert last["first"] <= days[0] and days[-1] <= last["last"]


def test_the_31st_steps_to_the_last_day_of_the_next_month(opened):
    page = opened()
    show(page, [], view="month", day="2027-01-31")
    seen = []
    for name in ("Later month", "Later month", "Earlier month", "Earlier month", "Earlier month"):
        page.get_by_role("button", name=name).click()
        seen.append(page.locator(".cal-bar h2").inner_text())
    assert seen == ["February 2027", "March 2027", "February 2027", "January 2027", "December 2026"]
    # From the 31st to the last day a shorter month has, not to its 28th.
    page.evaluate("() => views.show('month', '2027-03-31')")
    page.get_by_role("button", name="Later month").click()
    assert told(page, "seen")[-1][0] == {"view": "month", "day": "2027-04-30"}


# ---- on every screen ----

LOOK = """() => {
    const box = document.getElementById('calendar-section');
    const seen = (n) => n.checkVisibility() && n.getBoundingClientRect().width > 1;
    const over = [...box.querySelectorAll('.cal-bar *, .cal-mini *, .cal-corner *, .cal-hours span, .cal-strip *, h3')]
        .filter((n) => seen(n) && !n.closest('svg') && n.scrollWidth > n.clientWidth + 1 && n.clientWidth)
        .map((n) => n.textContent.trim().slice(0, 30));
    const hours = [...box.querySelectorAll('.cal-hours span')].filter((n) => seen(n)
        && n.getBoundingClientRect().left < box.querySelector('.cal-times').getBoundingClientRect().left).length;
    return { sideways: document.documentElement.scrollWidth - innerWidth, over, hours };
}"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("width,height", [(360, 640), (390, 844), (768, 1024), (1060, 800), (1280, 860), (1920, 1080)])
def test_nothing_runs_off_the_side_or_is_cut(opened, skin, width, height):
    page = opened(width, height)
    for view in ("day", "work", "week", "month", "agenda"):
        show(page, skin=skin, view=view, second="America/Toronto")
        assert page.evaluate(LOOK) == {"sideways": 0, "over": [], "hours": 0}, view


ROWS = """() => {
    const bar = document.querySelector('.cal-bar');
    const rows = [];
    for (const n of [...bar.children].sort((a, b) => a.getBoundingClientRect().top - b.getBoundingClientRect().top)) {
        const r = n.getBoundingClientRect();
        const row = rows.find((one) => r.top < one.bottom && r.bottom > one.top);
        if (row) row.names.push(n);
        else rows.push({ top: r.top, bottom: r.bottom, names: [n] });
    }
    const left = (n) => n.getBoundingClientRect().left;
    return rows.map((row) => row.names.sort((a, b) => left(a) - left(b)).map((n) => n.innerText.trim()
        || n.getAttribute('aria-label') || n.className));
}"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_new_event_stands_beside_the_heading(opened, skin):
    """Alone in a second row it looks like a mistake, and the week of the new year has the longest heading of all.
    Mutations: the names of the months are never shorter; the shorter ones stay where there is room again; the two rows
    of a narrow window are a matter of its width and not of what fits: caught."""
    page = opened(1920)
    show(page, [], skin=skin, now="2026-12-28T11:22", view="week")
    heading = page.locator(".cal-bar h2")
    long = re.compile(r"^28 December 2026 ?– ?3 January 2027 Week 53$")
    expect(heading).to_have_text(long)
    for width in (1440, 1366, 1280):
        page.set_viewport_size({"width": width, "height": 860})
        for view in ("work", "week", "day"):
            page.evaluate("(view) => views.show(view, '2026-12-28')", view)
            page.wait_for_function(f"() => ({ROWS})().length === 1")
            assert page.evaluate(ROWS)[0][-1] == "New event", (width, view)
        page.evaluate("() => views.show('week', '2026-12-28')")
        expect(heading).to_contain_text(re.compile(r"28 Dec(ember)? 2026 ?– ?3 Jan(uary)? 2027"))
    # Too narrow for one: the heading, all of it, and the button first, then what goes through the days.
    page.set_viewport_size({"width": 1024, "height": 860})
    expect(page.locator(".cal-bar")).to_have_class("cal-bar is-two")     # until then its old words break as they can
    rows = page.evaluate(ROWS)
    assert len(rows) == 2 and len(rows[0]) == 2 and rows[0][1] == "New event" and "Today" in rows[1], rows
    expect(heading).to_have_text(long)
    page.set_viewport_size({"width": 1920, "height": 860})
    page.wait_for_function(f"() => ({ROWS})().length === 1")
    expect(heading).to_have_text(long)


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_no_button_wears_the_frame_of_the_browser(opened, skin, theme):
    """Mutation: the days of the small month have no rule of their own for it: caught."""
    page = opened(1440)
    for view in ("day", "work", "week", "month", "agenda"):
        show(page, skin=skin, theme=theme, view=view)
        assert page.locator(".cal button").count() > 10
        assert page.locator(".cal button").evaluate_all(
            "(all) => all.filter((n) => getComputedStyle(n).borderTopStyle === 'outset').map((n) => n.outerHTML)") == []


def test_a_twelve_hour_clock_has_room(opened):
    page = opened(locale="en-US")
    show(page)
    expect(_ev(page, "Lunch with Elif")).to_contain_text("1:00 – 2:00 PM")
    expect(_ev(page, "Lunch with Elif")).to_have_attribute(
        "aria-label", "Lunch with Elif, Tuesday, January 19, 1:00 PM to 2:00 PM, Corner café")
    for second in (None, "Asia/Kolkata"):
        show(page, view="day", second=second)
        expect(page.locator(".cal-hours span").nth(13)).to_contain_text("1:00 PM")
        assert page.evaluate(LOOK) == {"sideways": 0, "over": [], "hours": 0}
        if second:
            assert page.locator(".cal-corner").get_attribute("aria-hidden") is None     # it names the two zones
            marks = page.locator(".cal-hours span").nth(22)
            em, b = marks.locator("em").bounding_box(), marks.locator("b").bounding_box()
            assert em["x"] + em["width"] < b["x"]


# ---- the time in a tile ----

TIMED = [event("2027-01-18", "09:00", "10:00", "Plan", own=True),
         event("2027-01-19", "10:00", "11:30", "Contract"),
         event("2027-01-20", "09:30", "10:30", "Interview"), event("2027-01-21", "10:00", "12:00", "Release"),
         event("2027-01-21", "14:00", "15:30", "Servers"),
         event("2027-01-22", "23:00", "01:30", "Late", until="2027-01-23"),
         event("2027-01-22", "14:00", "15:00", "Call", join=True)]
CROWD = [event("2027-01-20", "15:00", "17:00", f"Beside {n}") for n in range(9)] + [
    event("2027-01-19", "15:00", "17:00", f"Fourth {n}") for n in range(4)] + [
    event("2027-01-18", "15:00", "17:00", f"Half {n}") for n in range(2)]

# Each tile's time, with what is cut of it, what stands in the tooltip, and what the tile says to a screen reader.
TIMES = """() => document.fonts.ready.then(() => new Promise(requestAnimationFrame))
    .then(() => [...document.querySelectorAll('.cal-ev:not(.cal-held)')].map((n) => {
    const line = n.querySelector('.cal-when');
    const words = document.createRange();
    words.selectNodeContents(line);
    const [text, box] = [words.getBoundingClientRect(), line.getBoundingClientRect()];
    return { name: n.querySelector('b').textContent, says: line.textContent, cut: line.scrollWidth - line.clientWidth,
        out: line.textContent ? text.right - box.right : 0, room: box.width,
        title: n.title, label: n.getAttribute('aria-label') };
}))"""


def _plain(text):
    return re.sub(r"\s+", " ", text)                  # browsers write thin and unbreakable spaces around a dash


@pytest.mark.parametrize("locale", ["en-US", "en-GB", "el-GR", "de-DE"])
@pytest.mark.parametrize("width,height", [(360, 640), (390, 844), (1280, 860), (1360, 860), (1920, 1080)])
def test_a_time_is_never_cut(opened, locale, width, height):
    """However narrow the tile is: what does not fit whole is written shorter, or left out.
    Mutation: the longest form without measuring: caught."""
    page = opened(width, height, locale=locale)
    for view in ("day", "work", "week"):
        show(page, TIMED + CROWD, view=view)
        times = page.evaluate(TIMES)
        assert times, view
        for t in times:
            assert t["cut"] <= 0 and t["out"] < 1, (view, t)
            assert t["title"] == t["label"] and t["name"] in t["title"]
        assert any(t["says"] for t in times)


def test_the_longest_way_to_write_a_time_that_fits_is_taken(opened):
    page = opened(1360, 860, locale="en-US")

    def said():
        return {t["name"]: _plain(t["says"]) for t in page.evaluate(TIMES)}
    show(page, TIMED + CROWD, view="week")
    week_ = said()
    assert {k: week_[k] for k in ("Plan", "Contract", "Interview", "Release", "Servers", "Late", "Call")} == {
        "Plan": "9 – 10 AM", "Contract": "10 – 11:30 AM", "Interview": "9:30 – 10:30", "Release": "10 AM – 12 PM",
        "Servers": "2 – 3:30 PM", "Late": "11 – 1:30", "Call": "2:00 PM"}
    assert {week_[f"Half {n}"] for n in range(2)} == {"3 – 5"}
    # Four beside each other have a few pixels, nine have none: no time fits.
    assert {week_[f"Fourth {n}"] for n in range(4)} == {week_[f"Beside {n}"] for n in range(9)} == {""}
    assert 0 < min(t["room"] for t in page.evaluate(TIMES) if t["name"].startswith("Fourth")) < 20
    label = "Release, Thursday, January 21, 10:00 AM to 12:00 PM"
    expect(_ev(page, "Release")).to_have_attribute("title", label)        # the whole of it, for a mouse and a reader
    expect(_ev(page, "Release")).to_have_attribute("aria-label", label)
    page.set_viewport_size({"width": 1920, "height": 1080})
    expect(_ev(page, "Release").locator(".cal-when")).to_have_text(re.compile(r"10:00\sAM\s–\s12:00\sPM"))
    show(page, TIMED, view="day", day="2027-01-21")
    assert said() == {"Release": "10:00 AM – 12:00 PM", "Servers": "2:00 – 3:30 PM"}


def test_the_times_follow_the_width_also_when_the_window_stays_as_it_is(opened):
    """The menu beside the calendar opens and closes; a page is drawn before it is shown; an event is held."""
    page = opened(1920, 1080, locale="en-US")
    show(page, TIMED, view="week")
    release = _ev(page, "Release").locator(".cal-when")
    expect(release).to_have_text(re.compile("^10:00"))
    main = page.locator(".cal-main")
    main.evaluate("(n) => { n.style.width = '900px'; }")
    expect(release).to_have_text(re.compile(r"^10\sAM"))
    main.evaluate("(n) => { n.style.width = ''; }")
    expect(release).to_have_text(re.compile("^10:00"))
    whole_page = page.locator("#calendar-section")
    whole_page.evaluate("""async (n) => {
        n.style.display = 'none';
        await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
        views.show('week', '2027-01-21');
    }""")
    expect(release).to_have_text("")
    whole_page.evaluate("(n) => { n.style.display = ''; }")
    expect(release).to_have_text(re.compile("^10:00"))
    # Held, it is drawn anew at each step, narrower than the column.
    main.evaluate("(n) => { n.style.width = '900px'; }")
    _ev(page, "Plan").focus()
    page.keyboard.press("m")
    held = page.locator(".cal-held .cal-when")
    for hour in ("9:15 – 10:15", "9:30 – 10:30"):
        page.keyboard.press("ArrowDown")
        expect(held).to_have_text(re.compile("^" + hour.replace(" ", r"\s") + "$"))
        assert held.evaluate("(n) => n.scrollWidth <= n.clientWidth")


PALE = """() => {
    const g = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
    const rgba = (c) => {
        g.clearRect(0, 0, 1, 1);
        g.fillStyle = c;
        g.fillRect(0, 0, 1, 1);
        return g.getImageData(0, 0, 1, 1).data;
    };
    const over = (top, under) => [0, 1, 2].map((i) => (top[i] * top[3] + under[i] * (255 - top[3])) / 255);
    const straight = (v) => (v <= 10.31 ? v / 255 / 12.92 : ((v / 255 + .055) / 1.055) ** 2.4);
    const light = (c) => .2126 * straight(c[0]) + .7152 * straight(c[1]) + .0722 * straight(c[2]);
    const out = [];
    const words = document.createTreeWalker(document.getElementById('calendar-section'), NodeFilter.SHOW_TEXT);
    for (let n = words.nextNode(); n; n = words.nextNode()) {
        const e = n.parentElement;
        if (!n.textContent.trim() || !e.checkVisibility() || e.closest('.sr-only, .cal-bar, .btn')) continue;
        const under = [];
        for (let a = e; a; a = a.parentElement) under.unshift(rgba(getComputedStyle(a).backgroundColor));
        const ground = under.reduce((b, t) => over(t, b), [255, 255, 255]);
        let faint = 1;
        for (let a = e; a; a = a.parentElement) faint *= parseFloat(getComputedStyle(a).opacity);
        const ink = rgba(getComputedStyle(e).color);
        const text = over([ink[0], ink[1], ink[2], ink[3] * faint], ground);
        const [x, y] = [light(text), light(ground)].sort((p, q) => q - p);
        const ratio = (x + .05) / (y + .05);
        const where = e.className || e.parentElement.className;
        if (ratio < 4.5) out.push([n.textContent.trim().slice(0, 24), Number(ratio.toFixed(2)), where]);
    }
    return out;
}"""


def pale(page) -> list:
    """The words too pale to read. A section comes in from nothing, also where that takes no time: read in its first
    frame every word would be missing, so what comes in has to be there."""
    page.wait_for_function("() => document.getAnimations().every((one) => !one.pending && one.playState !== 'running')")
    return page.evaluate(PALE)


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_every_word_can_be_read(opened, skin, theme):
    page = opened(color_scheme=theme)
    kinds = [event("2027-01-20", f"{8 + i:02d}:00", f"{8 + i:02d}:55", f"Kind {k}", k, place="Here")
             for i, k in enumerate(("teal", "blue", "plum", "amber", "rose", "grey"))]
    for view in ("work", "month", "agenda"):
        show(page, week() + kinds + [event("2027-01-19", "17:00", "17:55", None)], skin=skin, theme=theme, view=view)
        assert pale(page) == [], view


def test_on_a_phone(opened):
    page = opened(390, 844, has_touch=True, is_mobile=True)
    show(page, view="work")
    # The working week is the day there, and stays the working week when the window is wide again.
    assert page.locator(".cal .seg-btn").all_inner_texts() == ["Agenda", "Day", "Month"]
    expect(page.locator(".cal-day")).to_have_count(1)
    expect(page.locator(".cal-heads")).to_be_hidden()                   # the strip has the days already
    page.locator(".cal-strip button").nth(3).tap()
    expect(page.locator(".cal-day")).to_have_attribute("data-day", "2027-01-21")
    page.set_viewport_size({"width": 1100, "height": 800})
    expect(page.locator(".cal-day")).to_have_count(5)
    page.set_viewport_size({"width": 390, "height": 844})
    # The month has dots, and the chosen day's events below it.
    page.get_by_role("button", name="Month", exact=True).tap()
    assert page.locator(".cal-month [data-day='2027-01-20'] .cal-dots i").count() == 4      # of five
    assert page.locator(".cal-month button").count() == 0
    page.locator(".cal-month [data-day='2027-01-24']").tap()
    expect(page.locator(".cal-agenda h3")).to_have_text("Sunday 24 January")
    page.get_by_role("button", name="Race in the park").tap()
    assert told(page, "open") == [["Race in the park 2027-01-24", "node"]]
    # What a finger presses is big enough: a row of the agenda is pressed anywhere.
    page.get_by_role("button", name="Agenda").tap()
    small = page.locator(".cal button").evaluate_all("""(all) => all.filter((b) => b.checkVisibility()).map((b) => {
        const row = b.matches('.cal-open') ? b.closest('.cal-agenda-row') : b;
        return [b.textContent.trim().slice(0, 20), Math.round(row.getBoundingClientRect().height), row === b ? 40 : 44];
    }).filter(([, h, least]) => h < least)""")
    assert small == []


@pytest.mark.parametrize("view,event_is", [("day", ".cal-ev"), ("month", ".cal-line")])
def test_a_finger_scrolls_and_moves_nothing(opened, view, event_is):
    page = opened(1024, 1366, has_touch=True)                           # a tablet: wide enough for the whole month
    show(page, view=view)
    x, y = _middle(page.locator(event_is, has_text="Write the report").bounding_box())
    held = page.evaluate("""([x, y]) => ['touch', 'mouse'].map((pointerType) => {
        const n = document.elementFromPoint(x, y);
        const at = (type, dy) => n.dispatchEvent(new PointerEvent(type, { bubbles: true, clientX: x, clientY: y + dy,
            pointerType, pointerId: 7 }));
        at('pointerdown', 0);
        at('pointermove', 40);
        at('pointermove', 90);
        const held = document.querySelectorAll('.is-holding').length;
        at('pointercancel', 90);
        return held;
    })""", [x, y])
    assert held == [0, 1]                                               # the mouse as the control
    assert told(page, "move") == []


def test_a_moved_event_stays_at_its_new_place_until_the_answer(opened):
    page = opened()
    show(page)
    page.evaluate("() => { window.answerIn = 1500; }")
    x, y = _middle(_ev(page, "Lunch with Elif").bounding_box())
    _drag(page, (x, y), (x, y + HOUR), drop=False)
    page.mouse.up()
    expect(page.locator(".cal-held.is-waiting")).to_contain_text("14:00–15:00")
    assert told(page, "move")
    expect(page.locator(".cal-held")).to_have_count(0)
    expect(_ev(page, "Lunch with Elif")).to_contain_text("14:00–15:00")


def test_what_is_asked_about_stands_pale_at_its_new_place_whatever_arrives(opened):
    """Mutation: it is no more drawn once it is let go: caught."""
    page = opened()
    show(page)
    page.evaluate("() => { window.answerIn = 2500; }")
    x, y = _middle(_ev(page, "Lunch with Elif").bounding_box())
    _drag(page, (x, y), (x, y + HOUR), drop=False)
    page.mouse.up()
    page.evaluate("() => views.set(window.items)")
    waits = page.locator(".cal-held")
    expect(waits).to_have_class(re.compile("is-waiting"))
    expect(waits).to_contain_text("14:00–15:00")
    assert waits.evaluate("(one) => getComputedStyle(one).borderTopStyle") == "dashed"
    expect(waits).to_have_count(0)


def test_a_press_on_the_row_of_whole_days_begins_one(opened):
    """Mutations: nothing listens there; a press on a whole day that stands there begins another: each caught."""
    page = opened()
    show(page, [whole("2027-01-18", "2027-01-20", "Conference")], view="week")
    row = page.get_by_role("group", name="All day").bounding_box()
    square = page.locator(".cal-day[data-day='2027-01-22']").bounding_box()
    page.mouse.click(square["x"] + square["width"] / 2, row["y"] + row["height"] / 2)
    page.get_by_text("All day", exact=True).click()
    assert told(page, "create") == [[{"day": "2027-01-22", "allDay": True}], [{"day": "2027-01-20", "allDay": True}]]
    page.get_by_role("button", name=re.compile("Conference")).click()
    assert len(told(page, "open")) == 1 and len(told(page, "create")) == 2


SWIPE = """([where, x, y, dx, dy, pointerType]) => {
    const n = document.querySelector(where).getBoundingClientRect();
    const over = document.elementFromPoint(n.left + x, n.top + y);
    const at = (type, i) => over.dispatchEvent(new PointerEvent(type, { bubbles: true, isPrimary: true, pointerType,
        pointerId: 7, clientX: n.left + x + dx * i, clientY: n.top + y + dy * i }));
    at('pointerdown', 0);
    at('pointermove', 1);
    at('pointerup', 1);
    const under = document.elementFromPoint(n.left + x + dx, n.top + y + dy);
    if (under) under.click();                               // a browser may send one
    return document.querySelector('.cal-day').dataset.day;
}"""


def test_a_finger_across_changes_the_day_and_on_the_strip_the_week(opened):
    """Mutations: the strip goes a day; up and down counts too; a mouse does it; a little is enough; the press at its
    end opens what is under it: each caught."""
    page = opened(390, 844, has_touch=True, is_mobile=True)
    show(page, view="day")
    day, strip = ".cal-times .cal-scroll", ".cal-strip"

    def goes(where, dx, dy=0, by="touch"):
        page.evaluate(SWIPE, [where, 200, 20, dx, dy, by])
        page.wait_for_timeout(50)
        return page.locator(".cal-day").get_attribute("data-day")
    assert goes(day, -120) == "2027-01-21"
    assert goes(day, 120, 20) == "2027-01-20"
    assert goes(strip, -120) == "2027-01-27"
    assert goes(strip, 120) == "2027-01-20"
    assert told(page, "open") == []
    assert goes(day, -120, 100) == goes(day, -30) == goes(day, 0, -200) == goes(day, -120, by="mouse") == "2027-01-20"
    assert told(page, "move") == []
    # The browser leaves what goes across to the page.
    for where in (day, strip):
        assert page.locator(where).evaluate("(one) => getComputedStyle(one).touchAction") == "pan-y pinch-zoom"


def test_what_is_being_moved_waits_for_nothing_that_arrives(opened):
    page = opened()
    show(page)
    x, y = _middle(_ev(page, "Lunch with Elif").bounding_box())
    _drag(page, (x, y), (x, y + HOUR), drop=False)
    page.evaluate("() => views.set(window.items)")
    expect(page.locator(".cal-held")).to_have_count(1)
    page.mouse.up()
    assert told(page, "move")[0][1]["clock"] == "14:00"
