"""What the Activity page's UI tests share: a throwaway administrator, signing in and out, opening the
page, and writing an event the page can find.

A throwaway administrator, so that a skin, a page size or a saved search stored on the shared account
cannot change what a test sees, and nothing a test stores outlives it."""
import re

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import open_drawer
from _ui_hand_over import replaced
from conftest import unique

# A read of the panels' counts, in either form: a GET with its filters in the query string, or, when a filter holds
# typed text (a person, a search, an address), a POST to /activity/summary/search with them in its body.
PANELS_READ = re.compile(r"/activity/summary(/search)?(\?|$)")


@pytest.fixture
def activity_admin(admin):
    u = admin.create_user(role="admin")
    yield u
    admin.delete_user(u["id"])


def login(page: Page, user, width=1440, height=900, path="/"):
    page.set_viewport_size({"width": width, "height": height})
    page.goto(path)
    sign_in(page, user)


def sign_in(page: Page, user):
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def sign_out(page: Page):
    """Through the profile menu, as a person does; back once the page has been replaced by the sign-in screen of a
    new one (static/js/app.js replaces the page after every end of a session)."""
    with replaced(page):
        page.click("#profile-btn")
        page.click("#dropdown-logout-btn")


# After a sign-in the entries for the chats and the rooms come in above the Activity page's, each with its own answer,
# and move it down: a press at that moment lands on another entry.
ENTRIES_CAME = "async () => { for (const part of [window.Chat, window.Rooms]) if (part) await part.start(); }"


def open_activity(page: Page):
    page.evaluate(ENTRIES_CAME)
    open_drawer(page)   # on a phone; the menu button collapses the rail on a wide screen
    page.click('.sidebar-item[data-section="activity"]')
    expect(page.locator("#activity-section")).to_be_visible(timeout=10000)
    ready(page)


def open_activity_with_strip(page: Page):
    """open_activity, then the integrity strip drawn: it comes from its own answer (static/js/audit-integrity.js),
    which may arrive after the list's, and moves the list down when it is drawn. For a test that measures where
    things are on the page, signed in as someone whose Activity page asks for the strip (an administrator's): a
    page that does not ask for it (a temporary credential's) would wait here until the wait runs out."""
    with page.expect_response(lambda r: "/activity/integrity" in r.url, timeout=15000) as integrity:
        open_activity(page)
    if integrity.value.ok:
        expect(page.locator("#act-integrity")).to_be_visible(timeout=10000)


def ready(page: Page):
    """The list and the band have been read once."""
    expect(page.locator("#act-pager")).to_be_visible(timeout=15000)
    expect(page.locator("#act-p-time .act-key-btn").first).to_be_visible(timeout=15000)


def rows(page: Page):
    return page.locator("#activity-rows tr.act-row")


def key_line_height(page: Page) -> float:
    """What the line about an encryption key not set up yet moves the page down by: 0 where it is not shown."""
    return page.evaluate("""() => { const line = document.getElementById('key-line');
        return line ? line.getBoundingClientRect().height : 0; }""")


def failed_sign_in(anon, name=None) -> str:
    """A sign-in with a name no account has: one "Sign-in failed" event, named as typed."""
    name = name or unique("ghost")
    anon.post("/auth/login", json={"username": name, "password": "not-it-1"})
    return name


def at_least(admin, events):
    """The log holds that many events: on a vault that was started a moment ago it does not yet."""
    def held():
        answer = admin.get("/activity/events", params={"count_only": "true"})
        assert answer.status_code == 200, answer.text
        return answer.json()["count"]
    short = events - held()
    if short <= 0:
        return
    vault = admin.create_vault()["id"]
    try:
        for i in range(short):
            renamed = admin.patch(f"/vaults/{vault}", json={"name": unique(f"renamed-{i}")})
            assert renamed.status_code == 200, renamed.text
    finally:
        admin.delete_vault(vault)
    assert held() >= events


def filter_by_person(page: Page, name):
    """Free text in the filter panel's Person field is a "contains" match; Escape closes the panel."""
    page.click("#act-filter-btn")
    field = page.locator("#act-fp-user")
    expect(field).to_be_visible()
    field.fill(name)
    field.press("Enter")
    expect(page.locator("#act-chips")).to_contain_text(f"Person contains: {name}")
    page.keyboard.press("Escape")
    expect(page.locator("#act-filter-panel")).to_be_hidden()


def summary(page: Page) -> str:
    return page.locator("#activity-summary").inner_text()


def total_of(text: str) -> int:
    """The N of "1–25 of N" or "100 of N loaded"."""
    m = re.search(r"of ([\d,]+)", text)
    assert m, text
    return int(m.group(1).replace(",", ""))
