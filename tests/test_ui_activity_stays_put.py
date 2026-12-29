"""UI: on the Activity page nothing above the search and the filters comes in late (static/js/activity.js,
static/js/audit-integrity.js, static/js/activity-archive.js). What stands there is read from several places, one answer
after another; what was drawn only then pushed the buttons below it down, 44 pixels and then up to 83 more on a phone,
and whoever was about to press one pressed something else."""
import json
import re

import pytest
from playwright.sync_api import Browser, Page, expect

from _activity_ui import activity_admin, at_least, login, open_drawer  # noqa: F401
from _auditor_helpers import forget_grants, grant_right, new_auditor_account, two_admins
from _press import press
from conftest import BASE_URL
from test_ui_activity_archive import BAND, ROWS_ONLY
from test_ui_activity_case_unlock import DESK, PHONE, _close, _login, _page
from test_ui_activity_integrity_strip import STATUS

pytestmark = pytest.mark.ui

# What the page reads as it opens.
READ = re.compile(r"/(activity/(?:catalog|saved-searches|summary|events|now|integrity)|compliance/cases|auth/session)"
                  r"(\?|/search|$)")
WAITING = dict(STATUS, head=None, sealed_through=None, checked_at=None, archive=None)
FAILED = dict(STATUS, outcome="failed", failures=[
    {"kind": "rows-missing", "message": "3 rows of an hour are gone", "first_seen": "2026-10-10T12:00:00Z",
     "last_seen": None}] * 3)

# Where the row with the search and the filters begins, in the page's own part, each time it is half a pixel or more
# from the place before (Firefox gives 353.95 as 353.9 and as 354); and how tall what stands above it is then.
WATCH = """() => {
    const by = (id) => document.getElementById(id);
    const tall = (node) => Math.round(node.getBoundingClientRect().height);
    window.places = [];
    const look = () => {
        const section = by('activity-section'), bar = by('act-toolbar');
        if (section.classList.contains('active') && bar.offsetParent) {
            const top = Math.round((bar.getBoundingClientRect().top - section.getBoundingClientRect().top) * 10) / 10;
            const last = window.places[window.places.length - 1];
            if (!last || Math.abs(last.top - top) >= 0.5) {
                window.places.push({ top, head: tall(section.querySelector('.act-head')),
                    strip: tall(by('act-integrity')), charts: tall(by('act-band')) });
            }
        }
        requestAnimationFrame(look);
    };
    look();
}"""


@pytest.fixture(scope="module", autouse=True)
def _some_events(admin):
    at_least(admin, 30)


def _nothing_yet(kind, answer):
    """The same answer from a vault where nothing has happened."""
    if kind == "activity/events":
        answer.update(events=[], next_cursor=None, total=0)
    elif kind == "activity/summary":
        answer.update(total=0, failed=0, categories=[], top_users=[], top_addresses=[], no_account=None,
                      sign_ins={"succeeded": 0, "failed": 0, "locked": 0})
        for one in answer["buckets"]:
            one.update(total=0, failed=0)
    elif kind == "activity/integrity":
        return WAITING
    return answer


def _archived(kind, answer):
    """The same answer from a vault that keeps older days in its archive."""
    if kind in ("activity/events", "activity/summary"):
        answer["archive"] = BAND if kind == "activity/summary" else ROWS_ONLY
    return answer


def _one_by_one(page: Page, newest_first=False, change=None):
    """Opens the page, which gets its answers one at a time, a few frames apart. Where the search and the filters were
    meanwhile."""
    held = []
    page.route(READ, lambda route: held.append(route))
    page.evaluate(WATCH)
    open_drawer(page)
    page.click('.sidebar-item[data-section="activity"]')
    expect(page.locator("#act-toolbar")).to_be_visible()
    quiet = 0
    while quiet < 8:
        page.wait_for_timeout(100)
        if not held:
            quiet += 1
            continue
        quiet = 0
        route = held.pop(-1 if newest_first else 0)
        kind = READ.search(route.request.url).group(1)
        answer = dict(STATUS) if kind == "activity/integrity" else route.fetch().json()
        route.fulfill(status=200, content_type="application/json",
                      body=json.dumps(change(kind, answer) if change else answer))
    expect(page.locator("#act-p-time .act-key-btn").first).to_be_visible()
    expect(page.locator("#act-pager")).to_have_count(1)
    return page.evaluate("window.places")


@pytest.mark.parametrize("newest_first", [False, True], ids=["in turn", "the last first"])
@pytest.mark.parametrize("change", [None, _nothing_yet, _archived], ids=["events", "nothing yet", "archived"])
@pytest.mark.parametrize("width", [375, 390, 768, 1440])
def test_the_search_and_the_filters_stay_where_they_are(page: Page, activity_admin, width, change,  # noqa: F811
                                                         newest_first):
    """Mutations: the strip shown only once everything else is read; its room left out while it is read, or once it is;
    the note on archived days above the search again: each caught."""
    login(page, activity_admin, width=width, height=800)
    places = _one_by_one(page, newest_first, change)
    expect(page.locator("#act-integrity")).to_have_attribute(
        "data-state", "waiting" if change is _nothing_yet else "clean")
    if change is _archived:
        expect(page.locator("#act-archive-band")).to_be_visible()
        expect(page.locator("#act-archive-list")).to_be_visible()
    assert len(places) == 1, places


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_they_stay_in_both_looks_and_when_the_page_is_opened_again(page: Page, activity_admin, skin):  # noqa: F811
    page.add_init_script(f"try {{ localStorage.setItem('ui', '{skin}'); }} catch (e) {{}}")
    login(page, activity_admin, width=390, height=800)
    assert len(_one_by_one(page)) == 1
    page.unroute(READ)
    open_drawer(page)
    page.click('.sidebar-item[data-section="dashboard"]')
    expect(page.locator("#activity-section")).to_be_hidden()
    places = _one_by_one(page)
    assert len(places) == 1, places


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("width", [375, 390, 768, 1440])
def test_they_stay_for_whoever_opens_the_page_right_after_signing_in(page: Page, activity_admin, width,  # noqa: F811
                                                                     skin):
    """What they may read is asked then, and the live updates are on their way. Mutations: nothing drawn before what
    they may read is known, or the strip only then; the live state beside the title on a phone: each caught."""
    page.add_init_script(f"try {{ localStorage.setItem('ui', '{skin}'); }} catch (e) {{}}")
    login(page, activity_admin, width=width, height=800)
    state = """(state) => {                                  // whatever the page's own connection does meanwhile
        Object.defineProperty(window, 'dockvaultSocketState', { configurable: true, get: () => state, set: () => {} });
        window.dispatchEvent(new CustomEvent('dockvault:socket', { detail: { state } })); }"""
    page.evaluate(state, "connecting")
    page.evaluate("() => { sessionAccess = null; }")
    _one_by_one(page)
    expect(page.locator("#act-live-label")).to_have_text("Connecting…")
    page.evaluate(state, "open")
    expect(page.locator("#act-live-label")).to_have_text("Live")
    page.click("#act-pause")
    expect(page.locator("#act-live-label")).to_have_text("Paused")
    page.wait_for_timeout(200)
    places = page.evaluate("window.places")
    assert len(places) == 1, places


@pytest.mark.parametrize("width", [390, 1440])
def test_they_stay_as_the_page_is_loaded_again(page: Page, activity_admin, width):  # noqa: F811
    """The link of the page opens it before the account is asked anything."""
    login(page, activity_admin, width=width, height=800)
    page.add_init_script(f"document.addEventListener('DOMContentLoaded', {WATCH});")
    page.evaluate("() => history.replaceState(null, '', location.pathname + '#activity')")
    page.reload()
    expect(page.locator("#act-pager")).to_be_visible(timeout=20000)
    expect(page.locator("#act-p-time .act-key-btn").first).to_be_visible()
    expect(page.locator("#act-integrity")).not_to_have_attribute("data-state", "loading")
    places = page.evaluate("window.places")
    assert len(places) == 1, places


@pytest.mark.parametrize("viewport", [PHONE, DESK], ids=["phone", "desk"])
def test_an_auditors_page_stays_too(browser: Browser, admin, viewport):
    """It waits for the auditor's cases before it reads anything else, and shows no strip. Mutation: the charts drawn
    only after that: caught."""
    with two_admins(admin) as admins:
        uma, _uma_c, codes = new_auditor_account(admin)
        grant_right(admins, uma["id"])
        page = _page(browser, "v2", viewport, at=BASE_URL)
        try:
            _login(page, uma, codes)
            expect(page.locator('.sidebar-item[data-section="activity"]')).to_have_count(1)
            places = _one_by_one(page)
            expect(page.locator("#act-integrity")).to_be_hidden()
            assert len(places) == 1, places
        finally:
            _close(page)
            forget_grants(uma["id"])


def _held_back(page: Page, what, answer):
    """``what`` is asked and not answered until what this returns is called."""
    held = []
    page.route(re.compile(rf"/{what}(\?|/search|$)"), lambda route: held.append(route))

    def answered():
        assert held, what
        for route in held:
            body = answer(route.fetch().json()) if callable(answer) else answer
            route.fulfill(status=200, content_type="application/json", body=json.dumps(body))
        page.wait_for_timeout(200)
    return answered


def test_a_problem_with_the_log_does_not_take_a_press(page: Page, activity_admin):  # noqa: F811
    """It is said in full, more than there was room for. Mutation: drawn without asking (show): caught."""
    login(page, activity_admin, width=390, height=800)
    comes = _held_back(page, "activity/integrity", FAILED)
    open_drawer(page)
    page.click('.sidebar-item[data-section="activity"]')
    expect(page.locator("#act-pager")).to_be_visible(timeout=15000)
    assert press(page, page.locator("#act-filter-btn"), comes)
    expect(page.locator("#act-filter-modal")).to_be_visible()
    expect(page.locator("#act-integrity .act-integrity-failure")).to_have_count(3)


def test_the_note_on_archived_days_does_not_take_a_press_on_an_event(page: Page, activity_admin):  # noqa: F811
    """Mutation: written without asking (static/js/activity-archive.js, show): caught."""
    login(page, activity_admin, width=390, height=800)
    comes = _held_back(page, "activity/summary", lambda answer: dict(answer, archive=BAND))
    open_drawer(page)
    page.click('.sidebar-item[data-section="activity"]')
    first = page.locator("#activity-cards .act-card").first
    expect(first).to_be_visible(timeout=15000)
    expect(page.locator("#act-archive-band")).to_be_hidden()
    assert press(page, first, comes)
    expect(page.locator("#activity-event-modal")).to_be_visible()
    expect(page.locator("#act-archive-band")).not_to_have_attribute("hidden", "")
