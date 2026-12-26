"""UI: the icon an organiser can give an event (static/js/calendar_icons.js): its choice in the form, where it stands on
the calendar and in the event's window, and what becomes of one this page does not know. The event's text, which it is
a field of, is tried in tests/test_calendar_format.py and tests/test_calendar_vectors.py."""
import re

import pytest
from playwright.sync_api import expect

from _calendar_page import ROOT, event, show, whole
from _calendar_people import plain, r, w, world  # noqa: F401
from test_ui_calendar_form import form  # noqa: F401
from test_ui_calendar_views import opened  # noqa: F401
from test_ui_calendar_window import people, win  # noqa: F401

pytestmark = pytest.mark.ui

IN_A_TILE = ".cal-its-icon"


def test_every_icon_has_a_name_and_a_shape_of_its_own(form):  # noqa: F811
    page = form()
    icons = page.evaluate("""() => CalendarIcons.ALL.map(({ id, name }) => {
        const svg = CalendarIcons.draw(id);
        document.body.append(svg);
        const { x, y, width, height } = svg.firstChild.getBBox();
        return { id, name, shape: svg.firstChild.getAttribute('d'), inside: x >= 0 && y >= 0 && x + width <= 24
            && y + height <= 24, size: Math.max(width, height) };
    })""")
    assert 20 <= len(icons) <= 22
    for key in ("id", "name", "shape"):
        assert len({one[key] for one in icons}) == len(icons), key
    for one in icons:
        assert re.fullmatch(r"[a-z-]{1,20}", one["id"]) and one["inside"] and one["size"] >= 15, one
    assert page.evaluate("() => [CalendarIcons.nameOf('later'), CalendarIcons.draw('later'), CalendarIcons.draw('')]"
                         ) == ["", None, None]


# ---- choosing one ----

def test_an_icon_is_chosen_with_the_keyboard_alone(form):  # noqa: F811
    page = form()
    page.set_viewport_size({"width": 600, "height": 800})       # as wide as the window the form is in
    page.add_style_tag(path=str(ROOT / "static/css/calendar.css"))
    opener = page.get_by_role("button", name="Icon", exact=True)
    assert opener.get_attribute("title") == "Icon"
    grid = page.get_by_role("listbox", name="Icon")
    expect(grid).to_be_hidden()
    title = page.get_by_label("Title", exact=True)
    assert opener.bounding_box()["x"] < title.bounding_box()["x"]
    title.focus()
    page.keyboard.press("Shift+Tab")
    expect(opener).to_be_focused()
    page.keyboard.press("Enter")
    expect(opener).to_have_attribute("aria-expanded", "true")

    def on(name):
        expect(grid.get_by_role("option", name=name, exact=True)).to_be_focused()
        assert grid.evaluate("(one) => document.activeElement.title") == name
    on("None")
    assert grid.get_by_role("option").first.get_attribute("aria-label") == "None"
    page.keyboard.press("ArrowLeft")            # nothing before the first
    on("None")
    page.keyboard.press("ArrowRight")
    on("Meeting")
    across = grid.evaluate("""(one) => [...one.children].filter((b) => b.offsetTop === one.children[0].offsetTop)
        .length""")
    assert across >= 6
    page.keyboard.press("ArrowDown")
    at = grid.evaluate("(one) => [...one.children].indexOf(document.activeElement)")
    assert at == across + 1
    page.keyboard.press("ArrowUp")
    on("Meeting")
    page.keyboard.press("End")
    on("Focus time")
    page.keyboard.press("Home")
    for _ in range(9):
        page.keyboard.press("ArrowRight")
    on("Deadline")
    assert page.evaluate("() => window.edited") == 0, "nothing was chosen yet"
    page.keyboard.press("Enter")
    expect(grid).to_be_hidden()
    opener = page.get_by_role("button", name="Icon: Deadline")
    expect(opener).to_be_focused()
    assert form.draft()["icon"] == "deadline" and page.evaluate("() => window.edited") == 1
    # Opened again it stands on the one chosen; Escape puts the grid away and changes nothing.
    page.keyboard.press("Enter")
    on("Deadline")
    expect(grid.locator("[aria-selected=true]")).to_have_count(1)
    page.keyboard.press("ArrowRight")
    page.keyboard.press("Escape")
    expect(grid).to_be_hidden()
    expect(opener).to_be_focused()
    page.keyboard.press("Enter")
    page.keyboard.press("Home")
    page.keyboard.press("Enter")
    assert form.draft()["icon"] == ""


def test_the_grid_goes_away_with_a_press_elsewhere_or_the_next_field(form):  # noqa: F811
    page = form({"icon": "launch"})
    opener, grid = page.get_by_role("button", name="Icon: Launch"), page.get_by_role("listbox", name="Icon")
    opener.click()
    expect(grid).to_be_visible()
    page.get_by_label("Title", exact=True).click()
    expect(grid).to_be_hidden()
    opener.click()
    page.keyboard.press("Tab")
    expect(grid).to_be_hidden()
    assert form.draft()["icon"] == "launch"


def test_an_icon_of_a_later_page_stays_the_events_until_another_is_chosen(form):  # noqa: F811
    page = form({"icon": "submarine"})
    assert form.draft()["icon"] == "submarine"
    page.get_by_role("button", name="Icon: one this page does not know").click()
    page.keyboard.press("Escape")
    assert form.draft()["icon"] == "submarine"
    page.get_by_role("button", name="Icon: one this page does not know").click()
    page.get_by_role("option", name="Health").click()
    assert form.draft()["icon"] == "health"


# ---- on the calendar ----

DAY = "2027-01-20"


def _events(**more):
    return [event(DAY, "09:00", "10:30", "Plan the release", icon="launch", **more),
            event(DAY, "11:00", "12:30", "Quarter", icon="submarine", **more),
            event(DAY, "13:00", "14:30", "Plain", icon="", **more),
            event(DAY, "15:00", "16:30", None, icon="health", **more),
            whole(DAY, DAY, "Rest", icon="holiday", **more)]


@pytest.mark.parametrize("view", ["day", "work", "week", "month", "agenda"])
def test_it_stands_before_the_title_in_every_view(opened, view):  # noqa: F811
    page = opened()
    show(page, _events(), view=view)
    root = page.locator("#calendar-root")
    icons = root.locator(f"{IN_A_TILE}:visible")
    expect(icons).to_have_count(2)
    # Nobody who sees only that a person is busy sees an icon, and one this page does not know is none.
    assert sorted(icons.evaluate_all("(all) => all.map((one) => one.parentElement.textContent)")) == [
        "Plan the release", "Rest"]
    assert icons.evaluate_all("(all) => all.every((one) => one === one.parentElement.firstChild)")
    assert icons.evaluate_all("(all) => all.every((one) => one.getAttribute('aria-hidden') === 'true')")
    said = root.locator("button[aria-label*='Plan the release']").first.get_attribute("aria-label")
    assert "Launch" in said, "said in words too"
    busy = root.locator("button[aria-label*='usy']").first.get_attribute("aria-label")
    assert "Health" not in busy


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_its_colour_is_the_titles(opened, theme):  # noqa: F811
    page = opened(color_scheme=theme)
    show(page, _events(), view="week", theme=theme)
    icon = page.locator(f".cal-ev {IN_A_TILE}").first
    assert icon.evaluate("""(one) => {
        const its = getComputedStyle(one), title = getComputedStyle(one.parentElement);
        return its.stroke === title.color && its.fill === 'none';
    }""")


def test_where_a_tile_is_narrow_the_title_has_all_of_it(opened):  # noqa: F811
    page = opened()
    for beside, shown in ((1, 1), (4, 0)):
        show(page, [event(DAY, "09:00", "10:30", f"Plan {n}", icon="launch") for n in range(beside)], view="week")
        expect(page.locator(".cal-ev b")).to_have_text([f"Plan {n}" for n in range(beside)])
        expect(page.locator(f".cal-ev {IN_A_TILE}:visible")).to_have_count(shown)


# ---- an event of several people ----

def test_the_invited_see_the_organisers_icon_and_it_goes_with_a_change(win, people):  # noqa: F811
    win.open("ada")
    win.box.get_by_label("Title").fill("Release plan")
    win.box.get_by_role("button", name="Icon", exact=True).click()
    win.box.get_by_role("option", name="Launch", exact=True).click()
    win.invite("bob")
    win.press("Send invitations")
    id_ = win.closed()
    assert people.read("bob", id_)["words"]["icon"] == "launch"
    win.open("bob", id_)
    win.title("Release plan")
    expect(win.box.locator(f".modal-header h3 {IN_A_TILE}")).to_be_visible()


def test_an_icon_this_page_does_not_know_is_kept_when_the_event_is_changed(win, people):  # noqa: F811
    id_ = people.save("ada", people.new("ada", icon="submarine"))
    win.open("ada", id_)
    win.title("Lunch")
    expect(win.box.locator(IN_A_TILE)).to_have_count(0)
    win.press("Edit")
    win.box.get_by_label("Title").fill("Dinner")
    win.press("Save")
    win.closed()
    words = people.read("ada", id_)["words"]
    assert (words["title"], words["icon"]) == ("Dinner", "submarine")
