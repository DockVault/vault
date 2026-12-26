"""UI: the sound of something new (static/js/live.js chime, static/js/sounds.js), counted as the page asks for it.

  * a message, and something given to the person, make one sound; another notice makes none;
  * one sound over all the browser's tabs, and one for many messages at once;
  * none for what is in view, muted, or written by the person; none during a call or while one rings;
  * none before the person has pressed something in the page, and none kept for that press;
  * none from a page behind while this browser shows notices: they have the system's own sound;
  * the switch, for the browser, and the sound to listen to, for everyone, also where notices cannot be turned on.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from _call_keyed import V1
from conftest import personal
from test_api_calls import TAB_A, calls_on  # noqa: F401 -- calls are on for these tests
from test_ui_rooms import (NUMBER, _domain, _ok, _pair, _signed_in_and_listening, _write,
                           errors, people)  # noqa: F401 -- errors and people are fixtures
from test_ui_something_new import CHATS, LINE, _direct, _two

pytestmark = pytest.mark.ui

# Every sound the page asks for, by name, on its way to the real one.
HEARD = """(() => {
    window.__cues = [];
    let real;
    Object.defineProperty(window, 'Sounds', { configurable: true, get: () => real, set: (v) => {
        const cue = v.cue;
        real = Object.assign({}, v, { cue: (name) => { window.__cues.push(name); return cue(name); } });
    } });
})()"""
# Whether the person has pressed something, told by presses alone: every look a driver takes at a page counts as one.
PRESSES = """(() => {
    let pressed = false;
    ['pointerdown', 'keydown'].forEach((t) => window.addEventListener(t, () => { pressed = true; }, true));
    Object.defineProperty(navigator, 'userActivation', { get: () => ({ hasBeenActive: pressed, isActive: pressed }) });
})()"""
# Another window or tab is in front of this one: a driven page always says that it is in front itself.
BEHIND = """(on) => {
    document.hasFocus = () => !on;
    window.dispatchEvent(new Event(on ? 'blur' : 'focus'));
}"""


def _heard(page: Page):
    return page.evaluate("() => window.__cues.splice(0)")


def _listening(page: Page, user):
    """``user`` signed in and hearing: the click on Sign in is what lets the page make sound."""
    page.add_init_script(HEARD)
    _signed_in_and_listening(page, user)
    page.wait_for_function("() => window.Sounds.context().state === 'running'", timeout=5000)
    assert _heard(page) == []


def _strangers(who, other, other_u):
    """``who`` can ask ``other`` to be a contact: on a personal deployment the people of a test file are contacts of
    each other from the start, and only who may be found by anyone can be asked."""
    if personal():
        _ok(who.delete(f"/contacts/{other_u['id']}"))
        _ok(other.put("/account/privacy", json={"findable_by": "anyone"}))


def _second_tab(page: Page, press=True):
    other = page.context.new_page()
    other.add_init_script(HEARD)
    if not press:
        other.add_init_script(PRESSES)
    other.goto("/")
    expect(other.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    if press:
        other.locator('.sidebar-item[data-section="dashboard"]').click()
        other.wait_for_function("() => window.Sounds.context().state === 'running'", timeout=5000)
    other.wait_for_timeout(2500)
    return other


def test_a_message_makes_one_sound_in_one_of_two_tabs(page: Page, people, errors):  # noqa: F811
    ada, _bob, _ada_u, bob_u, cid = _two(people)
    _listening(page, bob_u)
    other = _second_tab(page)
    # Neither in front, then the second one, then both (each driven page says so): one sound each time.
    for behind_page, behind_other, who in ((True, True, None), (True, False, other), (False, False, None)):
        page.evaluate(BEHIND, behind_page)
        other.evaluate(BEHIND, behind_other)
        page.wait_for_timeout(3200)                 # past the shortest time between two sounds
        assert _heard(page) + _heard(other) == []
        _write(ada, cid, "a word")
        page.wait_for_timeout(2000)
        in_page, in_other = _heard(page), _heard(other)
        assert in_page + in_other == ["message"], (behind_page, behind_other)
        if who is other:
            assert in_other == ["message"]
    other.close()
    assert errors == []


# Both tabs hear of it at once, the one behind a moment sooner; its look at the other tabs takes long.
SLOW_LOOK = """() => {
    const query = navigator.locks.query.bind(navigator.locks);
    navigator.locks.query = async () => { await new Promise((done) => setTimeout(done, 1000)); return query(); };
}"""
AT = "(at) => { setTimeout(() => window.Live.chime(), at - Date.now()); }"


def test_a_tab_behind_never_keeps_the_one_in_front_silent(page: Page, people, errors):  # noqa: F811
    _ada, _bob, _ada_u, bob_u, _cid = _two(people)
    _listening(page, bob_u)
    other = _second_tab(page)
    page.evaluate(BEHIND, True)
    other.evaluate(BEHIND, False)
    page.evaluate(SLOW_LOOK)
    at = page.evaluate("() => Date.now()") + 1000
    page.evaluate(AT, at)
    other.evaluate(AT, at + 20)
    page.wait_for_timeout(3000)
    assert (_heard(page), _heard(other)) == ([], ["message"])
    other.close()
    assert errors == []


def test_ten_messages_in_a_moment_make_one_sound(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Teal deal")
    _listening(page, bob_u)
    for i in range(10):
        _write(ada, room["general_id"], f"line {i}")
        page.wait_for_timeout(120)                  # over more than one look at the numbers
    expect(page.locator(NUMBER)).to_have_text("10", timeout=8000)
    page.wait_for_timeout(1000)
    assert _heard(page) == ["message"]
    assert errors == []


def test_no_sound_for_what_is_in_view_muted_or_written_by_the_person(page: Page, people, errors):  # noqa: F811
    ada, bob, ada_u, bob_u, cid = _two(people)
    cy, _cy_u = people("cy")
    loud = _direct(cy, bob_u["id"])
    _listening(page, bob_u)
    _ok(bob.patch(f"/chat/conversations/{cid}", json={"muted": True}))
    page.wait_for_timeout(500)
    _write(ada, cid, "unheard")
    page.wait_for_timeout(2000)
    assert _heard(page) == []
    _ok(bob.patch(f"/chat/conversations/{cid}", json={"muted": False}))
    page.wait_for_timeout(1000)
    _heard(page)
    _write(bob, cid, "from my other device")
    page.wait_for_timeout(3000)
    assert _heard(page) == []
    page.click("#nav-chats")
    page.locator(".chat-item", has_text=ada_u["_username"]).click()
    _write(ada, cid, "in view")
    expect(page.locator("#chats-section .chat-text", has_text="in view")).to_be_visible(timeout=5000)
    page.wait_for_timeout(1500)
    assert _heard(page) == []
    _write(cy, loud, "from someone else")
    page.wait_for_timeout(1500)
    assert _heard(page) == ["message"]
    assert errors == []


def test_no_sound_while_a_call_rings_or_goes_on_in_any_tab(page: Page, people, errors):  # noqa: F811
    ada, _bob, _ada_u, bob_u, cid = _two(people)
    cy, _cy_u = people("cy")
    written = _direct(cy, bob_u["id"])
    _listening(page, bob_u)
    call_id = _ok(ada.post(f"/chat/conversations/{cid}/calls",
                           json={"kind": "audio", "device": TAB_A, "media": V1}))["call"]["id"]
    expect(page.locator(".call-incoming")).to_be_visible(timeout=8000)
    _write(cy, written, "while it rings")
    expect(page.locator(CHATS)).to_be_visible(timeout=5000)
    page.wait_for_timeout(1000)
    assert "message" not in _heard(page)
    _ok(ada.post(f"/chat/calls/{call_id}/end", json={"device": TAB_A}))
    expect(page.locator(".call-incoming")).to_have_count(0, timeout=8000)
    # A call in another tab of the browser: this tab knows it from what that tab holds.
    other = _second_tab(page, press=False)
    other.evaluate("() => window.Live.inCall('group', true)")
    page.wait_for_timeout(3200)
    _heard(page)
    _write(cy, written, "during the call")
    page.wait_for_timeout(2000)
    assert _heard(page) == [] and _heard(other) == []
    other.close()                                   # gone, not ended: what it held goes with it
    _write(cy, written, "after it")
    page.wait_for_timeout(2000)
    assert _heard(page) == ["message"]
    assert errors == []


def test_a_page_nobody_has_pressed_in_stays_silent_and_keeps_nothing_for_later(page: Page, people, errors):  # noqa: F811,E501
    ada, _bob, _ada_u, bob_u, cid = _two(people)
    _listening(page, bob_u)
    # Another tab, as one the browser opens again by itself: a page loaded again keeps the press of the one before it.
    signed_in, page = page, _second_tab(page, press=False)
    signed_in.close()
    _heard(page)
    _write(ada, cid, "before the first click")
    expect(page.locator(LINE)).to_be_visible(timeout=5000)
    page.wait_for_timeout(1000)
    assert _heard(page) == []
    page.locator('.sidebar-item[data-section="dashboard"]').click()
    page.wait_for_timeout(1500)
    assert _heard(page) == []
    _write(ada, cid, "after it")
    page.wait_for_timeout(2000)
    assert _heard(page) == ["message"]
    assert errors == []


def test_a_page_behind_leaves_the_sound_to_the_notice(page: Page, people, errors):  # noqa: F811
    ada, bob, _ada_u, bob_u, cid = _two(people)
    cy, _cy_u = people("cy")
    _strangers(cy, bob, bob_u)
    _listening(page, bob_u)
    page.evaluate("() => { window.Push.on = () => true; }")
    page.evaluate(BEHIND, True)
    _ok(cy.post("/contacts/requests", json={"username": bob_u["_username"]}), 202)      # no notice tells of it
    page.wait_for_function("() => window.__cues.length === 1", timeout=5000)
    assert _heard(page) == ["message"]
    page.wait_for_timeout(3000)
    _write(ada, cid, "a notice says it")
    expect(page.locator(CHATS)).to_be_visible(timeout=5000)
    page.wait_for_timeout(1000)
    assert _heard(page) == []
    page.evaluate(BEHIND, False)
    _write(ada, cid, "the page says it")
    page.wait_for_timeout(2000)
    assert _heard(page) == ["message"]
    assert errors == []


def test_something_given_makes_a_sound_and_another_notice_does_not(page: Page, admin, people, errors):  # noqa: F811
    ada, _ada_u = people("ada")
    bob, bob_u = people("bob")
    _strangers(ada, bob, bob_u)
    _listening(page, bob_u)
    assert admin.post(f"/users/{bob_u['id']}/reset-link").status_code == 200
    expect(page.locator(LINE)).to_have_text(re.compile("password reset link", re.I), timeout=5000)
    page.wait_for_timeout(1000)
    assert _heard(page) == []
    _ok(ada.post("/contacts/requests", json={"username": bob_u["_username"]}), 202)
    expect(page.locator(LINE)).to_have_text(re.compile("wants to add you as a contact"), timeout=5000)
    page.wait_for_timeout(1000)
    assert _heard(page) == ["message"]
    assert errors == []


def test_the_switch_and_the_sound_to_hear_are_there_for_someone_from_outside_without_notices(page: Page, people, errors):  # noqa: F811,E501
    ada, _eve, eve_u, room = _pair(people, "Wigeon deal", role="external", domain=_domain())
    page.route("**/push/config", lambda r: r.fulfill(
        json={"available": False, "reason": "Your administrator turned notices off."}))
    _listening(page, eve_u)
    page.click("#profile-btn")
    item = page.locator("#push-notices-btn")
    expect(item).to_have_text(re.compile("Notices and sounds"))
    item.click()
    dialog = page.locator("#push-notices-modal")
    expect(dialog.get_by_role("heading")).to_have_text("Notices and sounds")
    expect(dialog).to_contain_text("Your administrator turned notices off.")
    expect(dialog).to_contain_text("Calls ring whether this is on or off.")
    switch = dialog.get_by_role("checkbox", name="Play a sound for new messages and notices")
    expect(switch).to_be_checked()
    dialog.get_by_role("button", name="Play it").click()
    page.wait_for_function("() => window.__cues.length === 1")
    assert _heard(page) == ["message"]
    switch.uncheck()
    dialog.get_by_role("button", name="Close").last.click()
    page.click("#nav-rooms")
    _write(ada, room["general_id"], "unheard")
    expect(page.locator(NUMBER)).to_be_visible(timeout=5000)
    page.wait_for_timeout(1500)
    assert _heard(page) == []
    page.reload()                                   # this browser keeps it
    expect(page.locator(NUMBER)).to_be_visible(timeout=15000)
    assert page.evaluate("() => window.Live.soundOn()") is False
    assert errors == []
