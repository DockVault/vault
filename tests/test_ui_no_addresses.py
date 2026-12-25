"""UI: the pages of a vault that keeps no addresses (KEEP_NO_ADDRESSES), told so by the answers of its server.

The stack under test keeps them, so the one flag of each answer is put in on the way. Settings, Activity and records
says that the switch is on and what it changes, whether the advanced settings are shown or not, and is not offered as
something to change; Activity says it once and has no column, filter or chart of addresses. As shipped neither page
says a word of it.
"""
import json

import pytest
from playwright.sync_api import Page, expect

from _activity_ui import activity_admin, login, open_activity  # noqa: F401
from _settings_ui import SWITCH, open_settings, open_settings_page

pytestmark = pytest.mark.ui

NOTE, CARD = "#act-no-addresses", "#recording-no-addresses"


def _answer_with(page: Page, path, **more):
    def handle(route):
        if route.request.method != "GET":
            return route.continue_()
        response = route.fetch()
        route.fulfill(response=response, body=json.dumps({**response.json(), **more}))
    page.route(path, handle)


@pytest.mark.parametrize("state, says", [
    ({"since": None, "cleared_at": None, "waits": [], "fresh": True}, None),
    ({"since": "2026-12-20T08:00:00Z", "cleared_at": None, "waits": ["the audit log"], "fresh": False},
     "Still to do: the audit log."),
    ({"since": "2026-12-20T08:00:00Z", "cleared_at": "2026-12-20T10:00:00Z", "waits": [], "fresh": False},
     "The addresses it stored before are gone since"),
    ({"since": "2026-12-20T08:00:00Z", "cleared_at": "2026-12-20T10:00:00Z", "waits": [], "fresh": False,
      "beyond": "The cache server (Redis) does not let this vault see it."},
     "The cache server (Redis) does not let this vault see it."),
    ({"since": "2026-12-20T08:00:00Z", "cleared_at": None, "waits": [], "soon": False, "fresh": False,
      "held": {"why": "in the days after a restore nothing recorded is deleted or changed",
               "until": "2026-12-28T09:30:00Z"}},
     "at the earliest: in the days after a restore nothing recorded is deleted or changed.")],
    ids=["a new vault", "under way", "gone", "gone but for the cache's own copy", "after a restore"])
def test_settings_say_that_it_is_on_with_the_advanced_settings_shown_or_not(
        page: Page, activity_admin, state, says):  # noqa: F811
    _answer_with(page, "**/settings/recording", addresses={"kept": False, **state})
    login(page, activity_admin)
    open_settings(page)
    open_settings_page(page, "records")
    expect(page.locator(SWITCH)).to_have_attribute("aria-checked", "false")
    card = page.locator(CARD)
    expect(card).to_be_visible(timeout=10000)
    expect(card).to_contain_text("KEEP_NO_ADDRESSES=true in .env asks for it, and no page turns it off.")
    expect(card).to_contain_text("still limited by place")
    if says:
        expect(card).to_contain_text(says)
    else:
        expect(card).not_to_contain_text("stored before")
    expect(card.locator("button, input, a")).to_have_count(0)


def test_activity_says_it_once_and_leaves_out_what_would_be_empty(page: Page, activity_admin):  # noqa: F811
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    _answer_with(page, "**/auth/session", keeps_no_addresses=True)
    login(page, activity_admin)
    open_activity(page)
    expect(page.locator(NOTE)).to_be_visible()
    expect(page.locator(".activity-table th.act-c-ip")).to_be_hidden()
    expect(page.locator(".activity-table .act-c-ip:visible")).to_have_count(0)
    expect(page.locator("#act-p-active")).not_to_contain_text("Addresses")
    page.click("#act-filter-btn")
    expect(page.locator("#act-fp-ip")).to_have_count(0)
    assert not errors, errors


def test_as_shipped_neither_page_says_a_word_of_it(page: Page, activity_admin):  # noqa: F811
    login(page, activity_admin)
    open_activity(page)
    expect(page.locator(".activity-table th.act-c-ip")).to_be_visible()
    expect(page.locator(NOTE)).to_be_hidden()
    page.click("#act-filter-btn")
    expect(page.locator("#act-fp-ip")).to_have_count(1)
    page.keyboard.press("Escape")
    open_settings(page)
    open_settings_page(page, "records")
    expect(page.locator("#retention-card")).to_be_visible(timeout=10000)
    expect(page.locator(CARD)).to_be_hidden()
