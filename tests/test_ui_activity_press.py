"""UI: on the Activity page the press that leaves a field counts (static/js/activity.js, static/js/follow.js).

An address typed into the filters is taken as the field is left, and it is left by pressing something. The page drew
its buttons anew at that moment: the numbers above the list were other buttons by the time the press ended, in every
browser, and in Safari "Filter", "Saved" and "Custom" lost it too, whose words were written again. The same for what
is read again by itself, and for the time a temporary credential has left, which stands in the row that is pressed."""
import re

import pytest
from playwright.sync_api import Page, expect

from _activity_ui import (PANELS_READ, activity_admin, at_least, login, open_activity,  # noqa: F401
                          open_activity_with_strip)
from _press import press
from conftest import unique

pytestmark = pytest.mark.ui


@pytest.fixture(scope="module", autouse=True)
def _some_events(admin):
    at_least(admin, 30)


@pytest.fixture
def seen(page: Page, activity_admin):  # noqa: F811
    login(page, activity_admin)
    open_activity_with_strip(page)
    return page


def _typed(page: Page, address="203.0.113.7"):
    """An address typed into the filters, and the field not left yet."""
    page.click("#act-filter-btn")
    field = page.locator("#act-fp-ip")
    expect(field).to_be_visible()
    field.scroll_into_view_if_needed()
    field.fill(address)
    return field


def _asked(page: Page, address, by=None):
    """The page asks ``address`` (after ``by``, or again by itself in a while), and is not answered until what this
    returns is called."""
    held, kept_back = [], [True]
    page.route(address, lambda route: held.append(route) if kept_back else route.continue_())
    if by:
        by()
    for _ in range(250):
        if held:
            break
        page.wait_for_timeout(100)
    assert held, f"{address} was not asked"

    def answered():
        kept_back.clear()
        with page.expect_response(address):
            for route in held:
                route.continue_()
    return answered


@pytest.mark.parametrize("what", ["#act-filter-label", "#act-saved-label", "#act-range-custom",
                                  "#act-p-now .act-now-row >> nth=0"])
def test_a_press_that_leaves_the_address_counts(seen, what):
    """The address is taken too. Mutation: the page drawn without asking (renderControls): caught."""
    page = seen
    _typed(page)
    assert press(page, page.locator(what)), what
    expect(page.locator("#act-chips")).to_contain_text("203.0.113.7")


@pytest.mark.parametrize("width", [1440, 390])
def test_a_kind_is_ticked_right_after_the_address(page: Page, activity_admin, width):  # noqa: F811
    """Pressed on its number, which is written again for the address. On a phone the panel alone is drawn, as nothing
    is applied yet. Mutation: the panel drawn without asking (renderPanelState): caught there."""
    login(page, activity_admin, width=width, height=800)
    open_activity_with_strip(page)
    _typed(page)
    counted = page.locator(".act-fp-cat", has=page.locator(".act-fp-count:not(:empty)")).first.get_attribute("data-key")
    kind = page.locator(f'.act-fp-cat[data-key="{counted}"] .act-fp-cat-head label')
    box = kind.locator("input")
    before = box.is_checked()
    assert press(page, kind.locator(".act-fp-count"))
    expect(box).to_be_checked(checked=not before)
    if width < 500:
        page.click("#act-fp-done")
    expect(page.locator("#act-chips")).to_contain_text("203.0.113.7")


@pytest.mark.parametrize("what", ["Online", "Failed or refused", "Show events"])
def test_what_is_read_again_by_itself_does_not_take_the_press(seen, what):
    """Who is online is read every few seconds: the number, the head of the chart beside it, and the list of the
    people. Mutations: drawn without asking (renderNowPanel, renderTimeHead): caught."""
    page = seen
    online = page.locator("#act-p-now .act-now-row").first
    heading = page.locator(".act-pop-title", has_text="Online now")
    if what == "Show events":
        online.click()
        expect(heading).to_be_visible()
    control = {"Online": online, "Failed or refused": page.locator("#act-p-time [data-fkey=key-bad]"),
               "Show events": page.locator(".act-pop-row button", has_text="Show events").first}[what]
    assert press(page, control, _asked(page, "**/activity/now*"))
    if what == "Online":
        expect(heading).to_be_visible()
    else:
        expect(page.locator("#act-chips")).to_contain_text("Failed" if what == "Failed or refused" else "Person")


def test_a_kind_in_the_band_is_chosen_as_its_numbers_come(seen):
    """Mutation: the band drawn without asking (renderBand): caught."""
    page = seen
    numbers = _asked(page, PANELS_READ, lambda: page.click('#act-range [data-range="30d"]'))
    kind = page.locator("#act-p-cat .act-rank-row").first
    assert press(page, kind, numbers)
    expect(page.locator("#act-p-cat .act-rank-row[aria-pressed=true]")).to_have_count(1)


def test_on_a_phone_the_events_are_shown_as_they_are_counted(page: Page, activity_admin):  # noqa: F811
    """Mutation: "Show 3 events" written without asking (stagedCountSoon): caught."""
    login(page, activity_admin, width=390, height=800)
    open_activity(page)
    page.click("#act-filter-btn")
    done = page.locator("#act-fp-done")
    expect(done).to_have_text(re.compile(r"Show [\d,]+ events"))            # all of them
    page.locator("#act-fp-ip").fill("0.0.0.0/0")
    counted = _asked(page, re.compile(r"/activity/events(/search)?(\?|$)"),
                     lambda: page.locator("#act-fp-user").focus())
    assert press(page, done, counted)
    expect(page.locator("#act-filter-panel")).to_be_hidden()
    expect(page.locator("#act-filter-label")).to_have_text("Filters 1")


def test_a_temporary_credential_opens_wherever_it_is_pressed(page: Page, admin, activity_admin):  # noqa: F811
    """On the time it has left, which goes on each second. Mutation: the time written without asking
    (startCountdownTimer): caught."""
    made = admin.post("/auth/temp-credentials", json={"note": unique("pressed")})
    assert made.status_code == 200, made.text
    name = made.json()["temp_username"]
    try:
        login(page, activity_admin)
        page.click('.sidebar-item[data-section="temp-creds"]')
        left = page.locator(f'[id="countdown-{name}"]')
        expect(left).to_contain_text("left", timeout=10000)
        said = left.inner_text()
        row = page.locator(f'.exp-row[data-id="{name}"]')
        assert press(page, left, lambda: page.wait_for_timeout(1300), x=10)
        assert "open" in row.get_attribute("class").split()
        expect(left).not_to_have_text(said)
    finally:
        admin.post(f"/temp-creds/{name}/delete")
