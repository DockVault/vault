"""The lists of vaults and chats in a real browser: sent once, then only when something in them is new.

The page asks for both again and again (the list of chats twice at a sign-in, the vaults at the vaults' page and at
each return). An answer that nothing is new carries no list, and what the page shows is right all the same.
"""
import time
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_chat import _client, _direct, _login, _open_chats, pair  # noqa: F401

pytestmark = pytest.mark.ui

VAULTS, CHATS = "/vaults", "/chat/conversations"


@pytest.fixture
def answers(page: Page):
    """[(the list, its status)] of each answer to a question for one of the two lists."""
    seen = []

    def note(answer):
        path = urlsplit(answer.url).path.removeprefix("/api")
        if answer.request.method == "GET" and path in (VAULTS, CHATS):
            seen.append((path, answer.status))
    page.on("response", note)
    return seen


def _of(answers, which):
    return [status for path, status in answers if path == which]


def _until(page, wanted, seconds=15):
    end = time.monotonic() + seconds
    while not wanted() and time.monotonic() < end:
        page.wait_for_timeout(100)
    return wanted()


def _go(page, section):
    page.click(f'.sidebar-item[data-section="{section}"]')
    expect(page.locator(f"#{section}-section")).to_be_visible()


@pytest.mark.skip_browser("webkit")      # it tells the page 200 where the vault answered 304, so nothing shows here
def test_a_list_is_sent_again_only_when_something_in_it_is_new(page: Page, pair, answers):  # noqa: F811
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    with_bob = _direct(bob_c, ada)
    bob_c.post(f"/chat/conversations/{with_bob}/messages", json={"text": "the first words"})
    kept, made = unique("kept"), unique("made")
    ada_c.post("/vaults", json={"name": kept})
    _login(page, ada["_username"], ada["_password"])
    assert _until(page, lambda: len(_of(answers, CHATS)) >= 2), answers
    page.wait_for_timeout(1500)
    assert _of(answers, CHATS)[0] == 200 and set(_of(answers, CHATS)[1:]) == {304}, answers
    _open_chats(page)
    expect(page.locator(".chat-item .chat-item-preview")).to_contain_text("the first words")

    _go(page, "vaults")
    expect(page.locator(".vault-card", has_text=kept)).to_be_visible(timeout=15000)
    _go(page, "dashboard")
    _go(page, "vaults")
    expect(page.locator(".vault-card", has_text=kept)).to_be_visible(timeout=15000)
    page.wait_for_timeout(1000)
    first, *later = _of(answers, VAULTS)
    assert first == 200 and set(later) == {304}, answers

    # Something new is sent, and shown.
    del answers[:]
    ada_c.post("/vaults", json={"name": made})
    bob_c.post(f"/chat/conversations/{with_bob}/messages", json={"text": "the second words"})
    _go(page, "dashboard")
    _go(page, "vaults")
    expect(page.locator(".vault-card", has_text=made)).to_be_visible(timeout=15000)
    expect(page.locator(".vault-card", has_text=kept)).to_be_visible()
    assert 200 in _of(answers, VAULTS), answers
    _open_chats(page)
    expect(page.locator(".chat-item .chat-item-preview")).to_contain_text("the second words", timeout=10000)

    # And what is gone is gone: a vault and a group she was taken out of.
    shared, group = bob_c.create_vault(name=unique("shared")), unique("group")
    let_in = bob_c.post(f"/vaults/{shared['id']}/permissions", json={"user_id": ada["id"], "level": "read"})
    assert let_in.status_code in (200, 201), let_in.text
    begun = bob_c.post("/chat/conversations", json={"title": group, "people": [ada["id"]]}).json()["conversation"]["id"]
    expect(page.locator(".chat-item", has_text=group)).to_be_visible(timeout=10000)
    _go(page, "vaults")
    expect(page.locator(".vault-card", has_text=shared["name"])).to_be_visible(timeout=15000)
    assert bob_c.delete(f"/vaults/{shared['id']}/permissions/{ada['id']}").status_code in (200, 204)
    assert bob_c.delete(f"/chat/conversations/{begun}/members/{ada['id']}").status_code in (200, 204)
    _go(page, "dashboard")
    _go(page, "vaults")
    expect(page.locator(".vault-card", has_text=shared["name"])).to_have_count(0, timeout=15000)
    expect(page.locator(".vault-card", has_text=made)).to_be_visible()
    _open_chats(page)
    expect(page.locator(".chat-item", has_text=group)).to_have_count(0, timeout=10000)
    expect(page.locator(".chat-item .chat-item-preview")).to_contain_text("the second words")
