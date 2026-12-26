"""UI: "Check this call" in an encrypted call between two real browsers (static/js/call_sign.js), Chromium and Firefox.

  * both pages show the same two numbers, each person's own on their side; the two buttons wait three seconds; "Same"
    counts only for the one who pressed it;
  * the first "Different" asks to have the number read again; the second says that somebody may be listening, tells the
    other one, and stays, also after a round that fits; it counts in a later round too;
  * numbers that wait for an answer are only shown again by the button, and new ones that the other person asked for in
    the meantime are said to be new;
  * a vault that puts in another name, holds a page's step back, or claims that the other one said something: no number,
    or a number nobody is green for; what the other side says never counts for this one;
  * a second window of the person who was called shows no check, and one that cannot take the call says nothing for the
    one that can;
  * rounds that never finish are said to be a sign that the call is not private;
  * the check is reached and closed with the keyboard, and drawing the call again does not take the focus away.
"""
import os
import re

import pytest
from playwright.sync_api import expect

import _call_page as cp
from _call_page import browser_of, call, engine, every_pair, two  # noqa: F401
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_ui_calls import _of_the_page, pair  # noqa: F401

pytestmark = pytest.mark.ui

NUMBER = re.compile(r"^\d{4} \d{4}$")
LISTENING = "Somebody may be listening. Leave this call and do not use it for anything private."


def _numbers(page, after=0):
    """This page's own number and the other one's, of a round after ``after``."""
    page.wait_for_function("""(after) => {
        const p = document.getElementById('call-check-panel');
        return p && p.dataset.state === 'numbers' && Number(p.dataset.round) > after;
    }""", arg=after, timeout=15000)
    own, theirs = page.locator("#call-check-own"), page.locator("#call-check-theirs")
    expect(own).to_have_text(NUMBER)
    expect(theirs).to_have_text(NUMBER)
    return own.inner_text(), theirs.inner_text()


def _round(page) -> int:
    return int(page.locator("#call-check-panel").get_attribute("data-round") or 0)


def _stands(page, state, words=None):
    checked = page.locator("#call-checked")
    expect(checked).to_have_attribute("data-state", state)
    if words:
        expect(checked).to_have_text(words)


@every_pair
def test_both_read_the_same_numbers_and_same_counts_for_the_one_who_pressed_it(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    a.locator("#call-check").click()
    mine, theirs = _numbers(a)
    assert _numbers(b) == (theirs, mine) and mine != theirs
    for button in ("#call-check-same", "#call-check-different"):
        expect(a.locator(button)).to_be_disabled(timeout=100)
    a.wait_for_timeout(1500)
    expect(a.locator("#call-check-same")).to_be_disabled(timeout=100)
    expect(a.locator("#call-check-same")).to_be_enabled(timeout=3000)
    _stands(a, "not-checked", "Not checked")
    a.locator("#call-check-same").click()
    _stands(a, "checked", re.compile(r"^Checked at .+\. You heard everyone's number\.$"))
    b.wait_for_timeout(1000)
    _stands(b, "not-checked", "Not checked")
    b.locator("#call-check-same").click()
    _stands(b, "checked")
    # Another round has other numbers, held for three seconds again. The key was heard already and is the same, so that
    # stands, until this person says that what they hear now is another number.
    first = _round(a)
    a.locator("#call-check-again").click()
    again = _numbers(a, first)
    assert again != (mine, theirs) and _numbers(b, first) == again[::-1]
    expect(a.locator("#call-check-different")).to_be_disabled(timeout=500)
    _stands(a, "checked")
    a.locator("#call-check-different").click(timeout=6000)
    _stands(a, "not-checked")
    assert _of_the_page(two.errors) == [], two.errors


def test_a_number_that_is_different_is_read_again_and_then_said_and_never_forgotten(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    a.locator("#call-check").click()
    _numbers(a)
    a.locator("#call-check-different").click(timeout=6000)
    note = a.locator("#call-check-note")
    expect(note).to_have_text(f"Ask {two.bob} to read it again. Still different?")
    _stands(a, "not-checked")
    # Held for a moment, so that a double click is not two answers.
    expect(a.locator("#call-check-different")).to_be_disabled(timeout=500)
    expect(b.locator("#call-check-note")).not_to_have_attribute("data-say", "they-say")
    a.locator("#call-check-different").click(timeout=6000)
    _stands(a, "wrong", LISTENING)
    expect(a.locator("#call-was-wrong")).to_have_text("A number was different earlier in this call.")
    # The page no longer says between whom the call is encrypted.
    expect(a.locator("#call-sign")).to_be_hidden()
    expect(b.locator("#call-sign")).to_be_visible()
    # The other one is told what this one said; nothing of theirs turns by it.
    expect(b.locator("#call-check-note")).to_have_text(f"{two.ada} says that your number is different.", timeout=10000)
    _stands(b, "not-checked")
    # In the small window it is still said.
    a.locator(".call-stage").get_by_role("button", name="Shrink the call", exact=True).click()
    expect(a.locator(".call-mini #call-checked")).to_have_text(LISTENING)
    a.locator(".call-mini").get_by_role("button", name="Open the call").click()
    first = _round(a)
    a.locator("#call-check-again").click()
    _numbers(a, first)
    b.evaluate("() => { document.getElementById('call-check-note').dataset.say = 'nothing'; }")
    a.locator("#call-check-same").click(timeout=6000)
    a.wait_for_timeout(1500)
    _stands(a, "wrong", LISTENING)
    expect(a.locator("#call-was-wrong")).to_be_visible()
    # This time ada said "Same", and ben is told nothing else.
    expect(b.locator("#call-check-note")).not_to_have_attribute("data-say", "they-say")


def test_no_new_numbers_while_a_number_waits_for_an_answer(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    a.locator("#call-check").click()
    shown = _numbers(a)
    first = _round(a)

    def closed_and_opened():
        a.locator("#call-check-close").click()
        expect(a.locator("#call-check-panel")).to_be_hidden()
        a.locator("#call-check").click()
        a.wait_for_timeout(1500)
        assert (_numbers(a), _round(a), _round(b)) == (shown, first, first)
        expect(a.locator("#call-check-again")).to_be_hidden()
    closed_and_opened()
    a.locator("#call-check-different").click(timeout=6000)
    expect(a.locator("#call-check-note")).to_have_attribute("data-say", "again")
    closed_and_opened()
    begun = [m for m in cp.posts(a, "keys") if m["data"].get("kind") == "begin"]
    assert len(begun) == 1, begun
    # Once it is answered there are new ones again.
    a.locator("#call-check-same").click(timeout=6000)
    a.locator("#call-check-close").click()
    a.locator("#call-check").click()
    assert _numbers(a, first) != shown


def test_new_numbers_that_the_other_one_asked_for_are_said_to_be_new(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    a.locator("#call-check").click()
    _numbers(a)
    first = _round(a)
    note = a.locator("#call-check-note")
    expect(note).to_have_attribute("data-say", "read")
    a.locator("#call-check-different").click(timeout=6000)
    b.locator("#call-check-same").click(timeout=6000)
    b.locator("#call-check-again").click()
    _numbers(a, first)
    expect(note).to_have_text(f"The numbers are new. Ask {two.bob} to read again from the start.")
    # Not to ben, who had answered and asked for them.
    _numbers(b, first)
    expect(b.locator("#call-check-note")).to_have_attribute("data-say", "read")
    # The first "Different" is not washed away by the round in between.
    _stands(a, "not-checked")
    a.locator("#call-check-different").click(timeout=6000)
    _stands(a, "wrong", LISTENING)


def test_another_name_put_into_the_round_gives_no_number(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    cp.meddle(a, """(e) => {
        const d = e.about_keys;
        if (d && d.kind === 'round') d.people = d.people.map(([id, name]) => [id, name + 'x']);
    }""")
    a.locator("#call-check").click()
    panel = a.locator("#call-check-panel")
    expect(panel).to_have_attribute("data-state", "failed", timeout=10000)
    expect(a.locator("#call-check-note")).to_have_attribute("data-say", "did-not-fit")
    # The other page has no step from this one, so it shows none either.
    expect(b.locator("#call-check-panel")).to_have_attribute("data-state", "failed", timeout=15000)
    for page in (a, b):
        expect(page.locator("#call-check-own")).to_have_text("")
        _stands(page, "not-checked")


def _hold_back(page, kind):
    cp.meddle(page, "(e) => !(e.about_keys && e.about_keys.kind === arg)", kind)


def test_a_step_held_back_gives_no_number_and_three_such_rounds_are_said(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    _hold_back(a, "value")
    a.locator("#call-check").click()
    for n in range(3):
        expect(a.locator("#call-check-panel")).to_have_attribute("data-state", "failed", timeout=16000)
        expect(a.locator("#call-check-note")).to_have_text(
            f"{two.bob}'s page did not take part, so nothing was checked.")
        expect(a.locator("#call-check-own")).to_have_text("")
        if n < 2:
            _stands(a, "not-checked")
            was = _round(a)
            a.locator("#call-check-again").click()
            a.wait_for_function("(was) => Number(document.getElementById('call-check-panel').dataset.round) > was",
                                arg=was, timeout=12000)
    _stands(a, "unfinished", "The check does not finish. Treat this call as not private.")


def test_what_the_vault_says_for_the_other_one_changes_nothing_here(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    a.locator("#call-check").click()
    _numbers(a)
    a.locator("#call-check-same").click(timeout=6000)
    _stands(a, "checked")
    # As the vault passes on that ben found this number different, which he did not.
    b.evaluate("""([round, name]) => window.Calls._state.call.sign.post(
        { type: 'check', kind: 'different', round, name })""",
               [_round(a), a.evaluate("() => window.Calls._state.call.seal.tab.name")])
    expect(a.locator("#call-check-note")).to_have_text(f"{two.bob} says that your number is different.", timeout=10000)
    _stands(a, "checked")
    expect(a.locator("#call-was-wrong")).to_have_count(0)


def test_the_check_is_in_the_window_that_took_the_call_and_in_no_other(two):  # noqa: F811
    a, b, cid = two()
    other = two.another_of_bobs()
    cannot = two.another_of_bobs(init=["delete window.RTCRtpScriptTransform;"])
    cp.ring(a, cid)
    expect(cannot.locator(".call-incoming-cannot")).to_be_visible(timeout=15000)
    expect(other.locator(".call-incoming [data-key=accept]")).to_be_visible(timeout=15000)
    a.wait_for_timeout(3000)
    expect(a.locator("#call-cannot")).to_have_count(0)              # two windows can take it
    cp.accept(b)
    for page in (a, b):
        cp.encrypted(page)
    for page in (other, cannot):
        expect(page.locator(".call-incoming")).to_have_count(0, timeout=10000)
    a.locator("#call-check").click()
    assert _numbers(a) == _numbers(b)[::-1]
    for page in (other, cannot):
        assert not page.evaluate("() => window.Calls.inCall()")
        expect(page.locator("#call-check-panel")).to_have_count(0)
    assert _of_the_page(two.errors) == [], two.errors


def test_the_check_with_the_keyboard(two):  # noqa: F811
    a, b, cid = two()
    call(a, b, cid)
    a.locator("#call-check").focus()
    a.keyboard.press("Enter")
    _numbers(a)
    expect(a.locator("#call-check-same")).to_be_enabled(timeout=5000)
    a.locator("#call-check-same").focus()
    a.wait_for_timeout(2500)                                        # the call is drawn again meanwhile
    b.locator(".call-stage").get_by_role("button", name="Mute", exact=True).click()
    a.wait_for_timeout(1000)
    assert a.evaluate("() => document.activeElement.id") == "call-check-same"
    a.keyboard.press("Escape")
    expect(a.locator("#call-check-panel")).to_be_hidden()
    expect(a.locator(".call-stage")).to_be_visible()
    assert a.evaluate("() => document.activeElement.id") == "call-check"


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("size", [(1280, 800), (390, 844)])
def test_nothing_is_cut_off_at_any_size(two, size, theme):  # noqa: F811
    """The sign, the numbers and the ends of a call inside the window, on a computer and on a phone. With CALL_SHOTS
    set to a folder, a picture of each is left there."""
    width, height = size
    has = {"viewport": {"width": width, "height": height}, "color_scheme": theme}
    a, b, cid = two(has, has)

    def looked_at(page, name, *ids):
        for one in ids:
            box = page.locator(one).bounding_box()
            assert box and box["x"] >= 0 and box["x"] + box["width"] <= width, (name, one, box)
            assert box["y"] >= 0 and box["y"] + box["height"] <= height, (name, one, box)
        if os.environ.get("CALL_SHOTS"):
            page.screenshot(path=f"{os.environ['CALL_SHOTS']}/{name}-{width}-{theme}.png")
    call(a, b, cid, "video", "accept-video")
    a.wait_for_timeout(1500)
    looked_at(a, "sign", "#call-sign", "#call-checked", "#call-check")
    sees = [a.locator(one).bounding_box()["width"] for one in ("#call-remote-video", "#call-sign")]
    a.locator("#call-check").click()
    _numbers(a)
    a.wait_for_timeout(3500)
    looked_at(a, "numbers", "#call-check-own", "#call-check-theirs", "#call-check-same", "#call-check-different",
              "#call-check-close", "#call-sign", "#call-checked")
    # The check lies over the picture: neither the picture nor the sign has become narrower for it.
    assert [a.locator(one).bounding_box()["width"] for one in ("#call-remote-video", "#call-sign")] == sees
    a.locator("#call-check-different").click()
    looked_at(a, "again", "#call-check-note")
    a.wait_for_timeout(300)
    a.locator("#call-check-different").click()
    _stands(a, "wrong")
    looked_at(a, "wrong", "#call-checked", "#call-was-wrong", "#call-check-note")
    a.locator("#call-check-close").click()
    a.locator(".call-stage").get_by_role("button", name="Shrink the call", exact=True).click()
    a.wait_for_timeout(400)
    looked_at(a, "small", ".call-mini", "#call-checked")
    a.evaluate("() => window.Calls._state.call.seal.frames.worker.terminate()")
    ended = a.locator(".call-ended[data-why=worker]")
    expect(ended).to_be_visible(timeout=8000)
    a.wait_for_timeout(400)
    looked_at(a, "ended", "#call-ended-why", "#call-ended-again", "#call-ended-close")
