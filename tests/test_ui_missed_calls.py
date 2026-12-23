"""UI: a call the person missed is counted as something new, and the page a call's notice opens shows that call first.

  * a missed call is in the number beside Chats and beside its conversation at once, without a reload, and goes when the
    conversation is opened; a call the person declined, or one they placed themselves, is in no number;
  * a page opened on the conversation of a ringing call shows it before the preferences and the permissions are read,
    and never before the vault has said whose page it is; a page opened elsewhere asks for nothing early;
  * such a call can be answered at once, and connects; the page does not load itself anew under it.
"""
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from _page_wait import wait_until_true
from conftest import ApiClient, BASE_URL
from test_api_calls import TAB_A, _call, calls_on  # noqa: F401 -- calls_on is a fixture
from test_ui_calls import (_connected, _conversation, _open_conversation, _page, media_browser,
                           pair)  # noqa: F401 -- media_browser and pair are fixtures
from test_ui_rooms import _ok, _signed_in_and_listening, errors, people  # noqa: F401 -- errors and people are fixtures
from test_ui_something_new import CHATS, LINE, _two

pytestmark = pytest.mark.ui


def _rung(who, cid, kind="audio"):
    return _ok(_call(who, cid, kind))["call"]["id"]


def _given_up(who, call):
    _ok(who.post(f"/chat/calls/{call}/end", json={"device": TAB_A}))


def test_a_missed_call_is_in_the_number_until_its_conversation_is_opened(page: Page, people, errors):  # noqa: F811
    ada, bob, ada_u, bob_u, cid = _two(people)
    _signed_in_and_listening(page, bob_u)
    expect(page.locator(CHATS)).to_be_hidden()
    call = _rung(ada, cid)
    expect(page.locator(".call-incoming")).to_be_visible(timeout=10000)
    expect(page.locator(CHATS)).to_be_hidden()              # one that rings is not missed yet
    _given_up(ada, call)
    expect(page.locator(CHATS)).to_have_text("1", timeout=5000)
    expect(page.locator(LINE)).to_have_text(re.compile(f"Chats.*Missed call from {ada_u['_username']}"), timeout=5000)
    _ok(ada.post(f"/chat/conversations/{cid}/messages", json={"text": "call me"}))
    expect(page.locator(CHATS)).to_have_text("2", timeout=5000)
    expect(page.locator(LINE)).to_have_text(re.compile("1 new message and 1 missed call"), timeout=5000)
    assert _ok(ada.get("/chat/conversations"))["conversations"][0]["unread"] == 0, "counted for the caller"
    page.click("#nav-chats")
    item = page.locator(".chat-item", has_text=ada_u["_username"])
    expect(item.locator(".chat-item-count")).to_have_text("2")
    item.click()
    expect(page.locator(".chat-main .chat-call-line")).to_contain_text("Missed call", timeout=10000)
    expect(page.locator(CHATS)).to_be_hidden(timeout=5000)
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_timeout(2500)
    expect(page.locator(CHATS)).to_be_hidden()
    assert errors == []


def test_a_declined_call_is_in_no_number(page: Page, people, errors):  # noqa: F811
    ada, bob, _ada_u, bob_u, cid = _two(people)
    _signed_in_and_listening(page, bob_u)
    call = _rung(ada, cid)
    expect(page.locator(".call-incoming")).to_be_visible(timeout=10000)
    _ok(bob.post(f"/chat/calls/{call}/decline", json={}))   # on another device of theirs
    expect(page.locator(".call-incoming")).to_have_count(0, timeout=10000)
    page.wait_for_timeout(2500)
    expect(page.locator(CHATS)).to_be_hidden()
    assert page.locator(LINE).count() == 0
    assert errors == []


def _held(page: Page, *paths):
    """Answers to ``paths`` wait until the list of them is let go."""
    waiting = []
    page.route(lambda url: urlparse(url).path in paths, lambda route: waiting.append(route))
    return waiting


def _let_go(waiting):
    while waiting:
        waiting.pop(0).continue_()


def _signed_in_before(browser, user, errors):
    """A browser in which ``user`` is signed in and that has no page of the vault open: its next page."""
    page = _page(browser, user, errors)
    ctx = page.context
    page.close()
    fresh = ctx.new_page()
    fresh.on("pageerror", lambda e: errors.append(str(e)))
    return fresh


def test_the_page_a_calls_notice_opens_shows_the_call_first(media_browser, pair):  # noqa: F811
    ada, bob = pair
    cid = _conversation(bob, ada)
    caller = ApiClient(BASE_URL)
    caller.login(ada["_username"], ada["_password"])
    errors = []
    page = _signed_in_before(media_browser, bob, errors)
    call = _rung(caller, cid)
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path))
    who = _held(page, "/users/me")
    later = _held(page, "/users/me/preferences")
    page.goto(f"/#chat={cid}")
    page.wait_for_timeout(2500)
    assert who and page.locator(".call-incoming").count() == 0, "shown before it is known whose page this is"
    _let_go(who)
    card = page.locator(".call-incoming")
    expect(card).to_contain_text(ada["_username"], timeout=5000)
    expect(card.get_by_role("button", name="Accept", exact=True)).to_be_visible()
    assert later and not [p for p in asked if p.startswith("/permissions/") or p == "/chat/conversations"], asked
    _let_go(later)
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_timeout(1500)
    expect(card).to_have_count(1)
    _given_up(caller, call)
    expect(card).to_have_count(0, timeout=10000)
    assert errors == []


def test_a_page_opened_elsewhere_asks_for_no_call_early(media_browser, pair):  # noqa: F811
    _ada, bob = pair
    errors = []
    page = _signed_in_before(media_browser, bob, errors)
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path))
    who = _held(page, "/users/me")
    page.goto("/")
    page.wait_for_timeout(2000)
    assert who and not [p for p in asked if p.startswith("/chat/")]
    _let_go(who)
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert errors == []


def test_a_call_answered_while_the_page_still_opens_connects(media_browser, pair):  # noqa: F811
    ada, bob = pair
    cid = _conversation(bob, ada)
    errors = []
    b = _signed_in_before(media_browser, bob, errors)
    a = _page(media_browser, ada, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    expect(a.locator("#call-status")).to_have_text("Calling…", timeout=10000)
    later = _held(b, "/users/me/preferences")
    b.goto(f"/#chat={cid}")
    b.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click(timeout=10000)
    b.wait_for_timeout(1500)
    assert later and a.locator("#call-status").inner_text() == "Calling…", "taken before the page can set it up"
    _let_go(later)
    _connected(a)
    _connected(b)
    b.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(a.locator(".call-stage")).to_have_count(0, timeout=10000)


def test_a_call_answered_while_the_page_still_opens_is_not_hung_up_by_a_changed_look(media_browser, pair):  # noqa: F811
    """The look changed on another device is taken by loading the page once more, which hangs up the call it has: the
    caller was told that it was declined."""
    ada, bob = pair
    cid = _conversation(bob, ada)
    caller, there = ApiClient(BASE_URL), ApiClient(BASE_URL)
    caller.login(ada["_username"], ada["_password"])
    there.login(bob["_username"], bob["_password"])
    errors = []
    page = _signed_in_before(media_browser, bob, errors)
    _ok(there.put("/users/me/preferences", json={"ui": "v1"}))
    _rung(caller, cid)
    later = _held(page, "/users/me/preferences")
    page.goto(f"/#chat={cid}")
    page.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click(timeout=10000)
    page.wait_for_timeout(500)
    _let_go(later)
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    wait_until_true(page, "async () => (await apiRequest('/chat/calls/live')).calls.some((c) => c.state === 'active')",
                    timeout=10000)
    assert page.evaluate("() => localStorage.getItem('ui')") == "v1", "the look is there for the next page"
    assert errors == []
