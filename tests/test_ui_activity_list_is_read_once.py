"""UI: a new time range on the Activity page reads the list once, whichever answer comes first.

The page asks for the list and for the band above it together. The band's answer says where the range starts, and the
list is read again when it was read from another start (tests/test_ui_activity_band_waits_for_held_rows.py). A band
that answers first is about the list that is still being read; measured against the list before it, every new range
looked like a start that had moved, and the largest list of the vault was read twice for nothing.

The page is the shipped one on that file's stand-in for the server. Its answers wait until the test gives them.
"""
import re
from datetime import timedelta
from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Page, expect

from _activity_ui import open_activity, rows
from test_ui_activity_band_waits_for_held_rows import (BLOCK_STARTS, _ids, _list_reads, _range_start, _signal,
                                                       opened)  # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

ALERT = "#act-list-alert"


class Answers:
    """The list's and the band's answers, held until the test gives them. Everything else is answered at once."""

    def __init__(self, page: Page, vault):
        self.page, self.vault, self.waiting = page, vault, []
        page.route(re.compile(r"/activity/(events|summary)\?"), self._on)

    def _on(self, route):
        url = urlparse(route.request.url)
        q = {k: v[-1] for k, v in parse_qs(url.query).items()}
        if url.path == "/activity/summary":
            self.waiting.append(("band", q, route))
        elif q.get("limit", "50") != "1" and not {"ids", "after", "count_only"} & set(q):
            self.waiting.append(("list", q, route))
        else:
            route.fallback()

    def wait(self, *names):
        for _ in range(200):
            if sorted(name for name, _, _ in self.waiting) == sorted(names):
                return
            self.page.wait_for_timeout(50)
        raise AssertionError(f"waiting: {[name for name, _, _ in self.waiting]}, not {names}")

    def give(self, name, nth=0, status=200):
        """Answer the ``nth`` of the waiting reads of that name, and give the page time to act on it."""
        item = [w for w in self.waiting if w[0] == name][nth]
        self.waiting.remove(item)
        _, q, route = item
        if status != 200:
            route.fulfill(status=status, json={"detail": "not now"})
        elif name == "list":
            route.fulfill(json=self.vault.events(q))
        else:
            self.vault.kind = q["range"]
            route.fulfill(json=self.vault.band())
        self.page.wait_for_timeout(300)


@pytest.fixture
def week(opened):  # noqa: F811
    """The last 7 days, read: a row of three days ago and one of the last 24 hours."""
    page, vault, errors = opened("7d")
    band = vault.band
    # Fresh for a minute: the read that settles two totals that differ is not what these tests are about.
    vault.band = lambda: dict(band(), fresh_seconds=60)
    vault.add("days ago", BLOCK_STARTS - timedelta(days=3))
    vault.add("today", BLOCK_STARTS - timedelta(minutes=30))
    open_activity(page)
    expect(rows(page)).to_have_count(2)
    answers = Answers(page, vault)
    yield page, vault, answers
    assert errors == []


def _press(page: Page, kind: str):
    button = page.locator(f'#act-range [data-range="{kind}"]')
    button.click()
    expect(button).to_have_attribute("aria-checked", "true")


@pytest.mark.parametrize("order", [("band", "list"), ("list", "band")], ids=["band first", "list first"])
def test_a_new_range_reads_the_list_once(week, order):
    """(mutation: measure the band against the list before, always -> red with the band first.)"""
    page, vault, answers = week
    before = _list_reads(page)
    _press(page, "24h")
    answers.wait("band", "list")
    answers.give(order[0])
    assert [name for name, _, _ in answers.waiting] == [order[1]], "the list is read a second time"
    answers.give(order[1])
    expect(rows(page)).to_have_count(1)
    assert _ids(page) == ["today"]
    assert answers.waiting == [] and _list_reads(page) == before + 1


@pytest.mark.parametrize("order", [("band", "list"), ("list", "band")], ids=["band first", "list first"])
def test_a_list_that_failed_comes_back_with_the_next_band(week, order):
    """Nobody has to press "Try again". (mutation: remember the start of a read that failed as the list's -> red.)"""
    page, vault, answers = week
    _press(page, "24h")
    answers.wait("band", "list")
    for name in order:
        answers.give(name, status=500 if name == "list" else 200)
    if order[0] == "band":                              # the band had come: the next one brings the list back
        expect(page.locator(ALERT)).to_contain_text("Events could not be loaded")
        _signal(page, "elsewhere")
        page.clock.run_for(12000)
        answers.wait("band")
        answers.give("band")
    answers.wait("list")
    answers.give("list")
    expect(page.locator(ALERT)).to_be_hidden()
    assert _ids(page) == ["today"]


def test_two_presses_end_with_the_list_of_the_last(week):
    page, vault, answers = week
    before = _list_reads(page)
    _press(page, "24h")
    answers.wait("band", "list")
    _press(page, "7d")
    answers.wait("band", "band", "list", "list")
    answers.give("band", nth=1)
    answers.give("list", nth=0)
    answers.give("band")
    answers.give("list")
    expect(rows(page)).to_have_count(2)
    assert _ids(page) == ["today", "days ago"]
    assert answers.waiting == [] and _list_reads(page) == before + 2


def test_a_block_that_begins_between_the_two_answers_reads_the_list_again(week):
    """The range has moved on for the server and not yet for the page: that list does start elsewhere."""
    page, vault, answers = week
    _press(page, "24h")
    answers.wait("band", "list")
    asked_from = _range_start("24h", vault.now)
    vault.now = BLOCK_STARTS + timedelta(seconds=5)
    answers.give("band")
    answers.wait("list", "list")
    answers.give("list")
    answers.give("list")
    expect(rows(page)).to_have_count(1)
    assert vault.list_reads[-2:] == [asked_from, asked_from + timedelta(hours=1)]
    assert answers.waiting == []
