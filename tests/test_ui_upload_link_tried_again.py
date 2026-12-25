"""An upload link's page, after a try that broke off, in a real browser with the server's answers stood in for: the
next press goes on with the upload that is there. It opened another, for which the first one's space was missing on the
link: "Too large for this link", for as long as the first one held it, a day.
"""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_link_terminal import _upload_page

pytestmark = pytest.mark.ui

PART = 8 * 1024 * 1024
RECEIPT = {"id": "0b7c2f4e", "name": "big.bin", "size": 20 * 1024 * 1024, "reference": "0B7C2F4E",
           "received_at": "2026-12-24T09:00:00Z"}


class _Link:
    """The routes of a link with room for one such file: ``opened`` sessions, ``parts`` taken and what a session's
    part or end answers (``says``, by "chunk 1" or "complete": a list, taken in order; "lost" cuts the line, "busy"
    is a server that asks for the same again in a second)."""

    def __init__(self, page: Page, **says):
        self.opened, self.asked, self.says, self.held = 0, [], says, False
        page.route(re.compile(r"/receivers/[^/]+/upload-session"), self._answer)

    def _answer(self, route):
        path = route.request.url.split("/upload-session", 1)[1]
        if not path:
            if self.held:
                return route.fulfill(status=413, json={"detail": "This upload would exceed the link's space."})
            self.opened, self.held = self.opened + 1, True
            return route.fulfill(status=200, json={"session_id": f"s{self.opened}", "message": None})
        _, session, what = path.split("/", 2)
        what = what.replace("chunks/", "chunk_")
        self.asked.append((session, what))
        answer = (self.says.get(what) or [200]).pop(0)
        if answer == "lost":
            return route.abort("connectionreset")
        if answer == "busy":
            return route.fulfill(status=503, headers={"Retry-After": "1"}, json={"detail": "Busy. Try again shortly."})
        if answer == 404:
            self.held = False
        body = answer[1] if isinstance(answer, tuple) else (RECEIPT if what == "complete" else {})
        route.fulfill(status=answer[0] if isinstance(answer, tuple) else answer, content_type="application/json",
                      body=json.dumps(body))


def _begin(page: Page, tmp_path, **says):
    _upload_page(page)
    link = _Link(page, **says)
    big = tmp_path / "big.bin"
    big.write_bytes(b"\0" * (2 * PART + 5))
    page.set_input_files("#file-input", str(big))
    page.click("#upload-btn")
    return link


def _press_again(page: Page):
    expect(page.locator("#upload-btn")).to_be_enabled(timeout=15000)
    page.click("#upload-btn")
    expect(page.locator("#receipt")).to_be_visible(timeout=15000)
    expect(page.locator("#receipt")).to_contain_text("big.bin")


def test_a_try_whose_line_was_lost_goes_on_where_it_stopped(page: Page, tmp_path):
    """Mutation: the page opens an upload for each press."""
    link = _begin(page, tmp_path, chunk_1=["lost", 200])
    expect(page.locator("#msg")).to_have_text("Network error. Please try again.", timeout=15000)
    _press_again(page)
    assert link.opened == 1
    assert link.asked == [("s1", "chunk_0"), ("s1", "chunk_1"), ("s1", "chunk_1"), ("s1", "chunk_2"),
                          ("s1", "complete")]


def test_a_part_a_busy_server_did_not_take_is_sent_again_without_a_press(page: Page, tmp_path):
    """As the web app does. Mutation: the answer taken as the last word: the upload stops there."""
    link = _begin(page, tmp_path, chunk_1=["busy", "busy", 200])
    expect(page.locator("#receipt")).to_be_visible(timeout=20000)
    assert link.opened == 1 and [what for _s, what in link.asked] == (
        ["chunk_0"] + ["chunk_1"] * 3 + ["chunk_2", "complete"])


def test_a_busy_server_at_the_end_is_asked_again_for_the_end_alone(page: Page, tmp_path):
    link = _begin(page, tmp_path, complete=[503, 200])
    expect(page.locator("#files")).to_contain_text("Could not be finalized; try again", timeout=15000)
    _press_again(page)
    assert link.opened == 1 and link.asked[-2:] == [("s1", "complete")] * 2 and len(link.asked) == 5


def test_a_server_with_no_room_at_the_end_is_asked_again_for_the_end_alone(page: Page, tmp_path):
    """Whose room it is, and how much is left, is not the sender's to know. Mutation: no word for a 507: caught."""
    link = _begin(page, tmp_path, complete=[(507, {"detail": "The server's storage is full."}), 200])
    row = page.locator("#files")
    expect(row).to_contain_text("This vault cannot take a file of this size at the moment.", timeout=15000)
    expect(row).to_contain_text("Your file is sent")
    expect(row).not_to_contain_text("storage")
    _press_again(page)
    assert link.opened == 1 and link.asked[-2:] == [("s1", "complete")] * 2 and len(link.asked) == 5


def test_a_missing_part_has_every_part_sent_again(page: Page, tmp_path):
    missing = (409, {"detail": {"error": "incomplete", "message": "1 chunk(s) still missing"}})
    link = _begin(page, tmp_path, complete=[missing, 200])
    expect(page.locator("#files")).to_contain_text("Not every part arrived; try again", timeout=15000)
    _press_again(page)
    assert link.opened == 1 and [what for _s, what in link.asked[4:]] == ["chunk_0", "chunk_1", "chunk_2", "complete"]


@pytest.mark.parametrize("where", ["chunk_1", "complete"])
def test_an_upload_that_ended_meanwhile_begins_anew_in_the_same_press(page: Page, tmp_path, where):
    link = _begin(page, tmp_path, **{where: ["lost", 404, 200]})
    expect(page.locator("#msg")).to_have_text("Network error. Please try again.", timeout=15000)
    _press_again(page)
    assert link.opened == 2
    assert [what for s, what in link.asked if s == "s2"] == ["chunk_0", "chunk_1", "chunk_2", "complete"]
