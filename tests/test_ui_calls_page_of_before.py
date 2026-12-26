"""UI: a window that was open while the vault was updated. It runs the page of the release before: 0.40.0, whose calls
were not encrypted from browser to browser. It cannot start, answer or join a call of this vault, and each time the
person reads what to do; nothing hangs, and nobody is rung for a call that cannot come about.

The web files come from the release's tag, so what the old page makes of this vault's answers is what it really does.
"""
import pytest
from playwright.sync_api import expect

import _call_page as cp
from _call_page import browser_of, engine, two  # noqa: F401
from _group_call_browsers import crew  # noqa: F401
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401 -- and group calls, besides
from test_ui_calls import pair  # noqa: F401

pytestmark = pytest.mark.ui

OLD = {"release": "v0.40.0"}
RELOAD = "This page is from before the update. Reload it, then call."


def _is_old(page):
    """The page is the old one: it has calls and nothing that encrypts them."""
    assert page.evaluate("() => [!!window.Calls, typeof window.CallCrypto, typeof window.CallPrimitives]") == [
        True, "undefined", "undefined"]


def _told(page):
    expect(page.locator(".toast", has_text=RELOAD).first).to_be_visible(timeout=10000)


def _in_no_call(*pages):
    for page in pages:
        page.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
        expect(page.locator(".call-stage, .group-call-stage")).to_have_count(0, timeout=10000)
        assert cp.sent(page) == 0


def test_starting_a_call_says_what_to_do_and_rings_nobody(two, pair):  # noqa: F811
    old, new, cid = two(OLD, None)
    _is_old(old)
    cp.ring(old, cid)
    _told(old)
    _in_no_call(old, new)
    new.wait_for_timeout(3000)
    expect(new.locator(".call-incoming")).to_have_count(0)
    # The person does what they are told: the page of this vault calls. (0.40.0 kept its sign-in in the page and this
    # vault keeps it in a cookie, so they sign in again.)
    old.context.unroute_all()
    cp.sign_in(old, pair[0])
    assert old.evaluate("() => typeof window.CallCrypto") == "object"
    cp.ring(old, cid)
    cp.accept(new)
    for page in (old, new):
        cp.encrypted(page)


def test_answering_a_call_says_what_to_do_and_the_caller_is_told(two):  # noqa: F811
    new, old, cid = two(None, OLD)
    _is_old(old)
    # 0.40.0 asks for the calls that ring now 1.5 s after its socket opened, and shows a card for what it reads, also
    # where that call has ended meanwhile (until the ring time is over). This is not about that moment.
    old.wait_for_timeout(3000)
    cp.ring(new, cid)
    old.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click(timeout=20000)
    _told(old)
    card = new.locator(".call-ended[data-why=old-callee]")
    expect(card).to_be_visible(timeout=15000)
    expect(card.locator("#call-ended-why")).to_have_text(
        f"{two.bob}'s page is from before the update. Ask them to reload it, then call again.")
    # It rings on nowhere.
    expect(old.locator(".call-incoming")).to_have_count(0, timeout=10000)
    _in_no_call(old, new)


def test_starting_and_joining_a_group_call_says_what_to_do_and_the_others_go_on(crew, group_calls_on):  # noqa: F811
    call = crew("chromium", "chromium", "chromium", has={2: OLD})
    old = call.pages[2]
    _is_old(old)
    old.locator(".group-call-start-btn", has_text="Start a group call").click()
    _told(old)
    _in_no_call(*call.pages)
    expect(call.pages[0].locator(".group-call-card")).to_have_count(0)
    old.locator(".toast").evaluate_all("(all) => all.forEach((one) => one.remove())")

    call.calls(0, 1)
    card = old.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    card.get_by_role("button", name="Join", exact=True).click()
    _told(old)
    _in_no_call(old)
    for page in call.pages[:2]:
        expect(page.locator(".group-call-tile")).to_have_count(2)
    call.sound_goes_on(0, 1)
