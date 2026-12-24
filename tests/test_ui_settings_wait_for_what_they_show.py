"""UI: a Settings page waits for the answers it shows, and for no others (static/js/settings-retention.js).

"Accounts & Access" and "Chats and rooms" have settings of the same kind as "Activity and records", read with the same
request. Only that last page shows the storage and the audit log's integrity too, which are two more requests, one
after the other: on a phone's slow line they are what a person would wait for.
"""
import re
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import open_settings, open_settings_page
from _sf_helpers import confirm_with_the_password
from conftest import personal
from test_ui_account_tabs import _sign_in, errors  # noqa: F401 -- a fixture
from test_ui_person_card_places import set_what_people_see

pytestmark = [pytest.mark.ui, pytest.mark.skipif(
    personal(), reason="the personal profile holds the settings of Accounts & Access off, listed under your provider")]

ROWS = {"accounts": "#people-settings-groups .retention-row:visible",
        "chat": "#chat-settings-groups .retention-row:visible",
        "records": "#retention-groups .retention-row"}
PHONE = '#people-settings-groups [data-setting="people_see_phone"]'
NAMES = {"/settings/managed": "settings", "/settings/managed/storage": "storage", "/activity/integrity": "integrity"}


class Wire:
    """What the page asked for, in its order. The answers named in ``hold`` wait until the test lets them go."""

    def __init__(self, page: Page, hold=()):
        self.page, self.hold, self.asked, self.held = page, set(hold), [], []
        page.route(re.compile("(" + "|".join(NAMES) + ")$"), self._on)

    def _on(self, route):
        if route.request.method != "GET":
            return route.fallback()
        name = NAMES[urlsplit(route.request.url).path]
        self.asked.append(name)
        if name in self.hold:
            self.held.append(route)
        else:
            route.fallback()

    def wait(self, asked):
        for _ in range(200):
            if self.asked == asked:
                return
            self.page.wait_for_timeout(50)
        raise AssertionError(f"asked for {self.asked}, not {asked}")

    def let_go(self):
        self.hold.clear()
        while self.held:
            self.held.pop(0).fallback()


@pytest.fixture
def who(admin):
    user = admin.create_user(role="admin")
    yield user
    admin.delete_user(user["id"])


def _change_without_saving(page: Page):
    """Tick a setting of Accounts & Access; the element itself is marked, to know it again."""
    row = page.locator(PHONE)
    expect(row).to_be_visible(timeout=10000)
    row.locator("input[type=checkbox]").check()
    expect(row.locator(".retention-save")).to_be_enabled()
    row.evaluate("(n) => { n.dataset.asItWas = 'yes'; }")


def _still_there(page: Page):
    row = page.locator(PHONE)
    expect(row).to_have_attribute("data-as-it-was", "yes")
    expect(row.locator("input[type=checkbox]")).to_be_checked()
    expect(row.locator(".retention-save")).to_be_enabled()


@pytest.mark.parametrize("tab", ["accounts", "chat"])
def test_a_page_asks_for_nothing_it_does_not_show(page: Page, who, errors, tab):  # noqa: F811
    """(mutation: leave out the line that draws after the first answer -> red, nothing is drawn.)"""
    wire = Wire(page, hold=["storage", "integrity"])
    _sign_in(page, who)
    open_settings(page)
    open_settings_page(page, tab)
    expect(page.locator(ROWS[tab]).first).to_be_visible(timeout=10000)
    page.wait_for_timeout(500)
    assert wire.asked == ["settings"]
    assert errors == []


def test_the_storage_and_the_integrity_come_with_their_own_page(page: Page, who, errors):  # noqa: F811
    wire = Wire(page)
    _sign_in(page, who)
    open_settings(page)
    open_settings_page(page, "accounts")
    expect(page.locator(ROWS["accounts"]).first).to_be_visible(timeout=10000)
    open_settings_page(page, "records")
    storage = page.locator("#retention-storage")
    expect(storage).to_contain_text("Audit rows:", timeout=10000)
    expect(storage).to_contain_text("Integrity:")
    expect(page.locator(ROWS["records"]).first).to_be_attached()
    assert wire.asked == ["settings", "settings", "storage", "integrity"]
    open_settings_page(page, "accounts")
    expect(page.locator(ROWS["accounts"]).first).to_be_visible(timeout=10000)
    page.wait_for_timeout(500)
    assert wire.asked[4:] == ["settings"]
    assert errors == []


def test_the_late_answers_of_a_page_that_was_left_draw_nothing(page: Page, who, errors):  # noqa: F811
    """(mutation: draw at the end whoever asked -> red, the change that was not saved is gone.)"""
    wire = Wire(page, hold=["storage"])
    _sign_in(page, who)
    open_settings(page)
    open_settings_page(page, "records")
    wire.wait(["settings", "storage"])
    open_settings_page(page, "accounts")
    _change_without_saving(page)
    wire.let_go()
    wire.wait(["settings", "storage", "settings", "integrity"])
    page.wait_for_timeout(700)
    _still_there(page)
    expect(page.locator("#retention-storage")).to_be_empty()
    open_settings_page(page, "records")
    expect(page.locator("#retention-storage")).to_contain_text("Integrity:", timeout=10000)
    assert errors == []


def test_an_older_answer_does_not_draw_over_a_newer_one(page: Page, who, errors):  # noqa: F811
    """(mutation: leave out the line that drops the answer to an earlier press -> red.)"""
    wire = Wire(page, hold=["settings"])
    _sign_in(page, who)
    open_settings(page)
    open_settings_page(page, "chat")
    wire.wait(["settings"])
    open_settings_page(page, "accounts")
    wire.wait(["settings", "settings"])
    wire.held.pop().fallback()
    _change_without_saving(page)
    wire.let_go()
    page.wait_for_timeout(700)
    _still_there(page)
    assert errors == []


@pytest.mark.parametrize("status", [403, 500], ids=["refused", "failed"])
@pytest.mark.parametrize("tab", ["accounts", "chat", "records"])
def test_settings_that_cannot_be_read_are_told_on_every_page(page: Page, who, errors, tab, status):  # noqa: F811
    _sign_in(page, who)
    wire = Wire(page)
    page.route(re.compile("/settings/managed$"), lambda route: route.fulfill(status=status, json={"detail": "Not now"}))
    open_settings(page)
    open_settings_page(page, tab)
    expect(page.locator("#toast-container")).to_contain_text("The retention settings could not be read", timeout=10000)
    page.wait_for_timeout(300)
    assert wire.asked == []                             # nothing more is asked for after it
    expect(page.locator(ROWS[tab])).to_have_count(0)
    assert errors == []


def test_a_saved_setting_stands_there_as_saved(page: Page, admin, who, errors):  # noqa: F811
    wire = Wire(page)
    _sign_in(page, who)
    open_settings(page)
    open_settings_page(page, "accounts")
    row = page.locator(PHONE)
    try:
        _change_without_saving(page)
        row.locator(".retention-save").click()
        confirm_with_the_password(page, who["_username"], who["_password"])
        expect(row.locator(".retention-source")).to_have_text("Set here", timeout=15000)
        expect(row.locator("input[type=checkbox]")).to_be_checked()
        expect(row.locator(".retention-save")).to_be_disabled()
        expect(row.locator(".retention-reset")).to_be_visible()
        page.wait_for_timeout(500)
        assert wire.asked == ["settings", "settings"]
        assert errors == []
    finally:
        set_what_people_see(admin, people_see_phone=None)
