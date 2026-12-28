"""The names in the calendar's pages show the person's photo and open their card, as in the chats: in the window of an
event, in its form, where a time is looked for, in a vote, and on the line above the days.

What a card says and how it opens is static/js/person-card.js's (tests/test_ui_person_card.py), and whose photo and
whose card somebody may have is the server's (tests/test_calendar_core.py, tests/test_person_card.py). Here is that each
place hands it the person, and nobody whom the vault does not name.
"""
import base64
from datetime import datetime

import pytest
from _calendar_page import at
from _calendar_people import ROOT, plain, r, w, world  # noqa: F401
from playwright.sync_api import expect
from test_host_accounts import _insert
from test_ui_calendar_page import (  # noqa: F401
    ANSWER, MARCH, Page, _line, _suggests, browser_context_args, people)

from app.core.config import settings

pytestmark = [pytest.mark.ui]

DOT = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9"
                       "awAAAABJRU5ErkJggg==")
PHOTO = {name: f"{n:032x}" for n, name in enumerate(("ada", "bob", "cyd"), 1)}         # dan has none
CARD = """() => {
    window.API_BASE = '';
    window.authToken = null;
    window.authHeaders = () => ({});
    window.cards = [];                                      // whose cards the server was asked for
    const asks = window.apiRequest;
    window.apiRequest = (path, how) => {
        const id = (path.match(/^\\/people\\/([^/]+)\\/card$/) || [])[1];
        if (!id) return asks(path, how);
        window.cards.push(id);
        return Promise.resolve({ id, username: window.whose[id], can: [] });
    };
}"""


@pytest.fixture
def cards(people):  # noqa: F811
    """``cards(name)``: the calendar of somebody, whose page has the script of the cards and of the photos."""
    def start(name):
        page = people.page
        for who, version in PHOTO.items():
            _insert(people.w, "person_photos", user_id=getattr(people.w, who), version=version, png=b"p",
                    updated_at=datetime(2027, 1, 1))
        page.evaluate("(whose) => { window.whose = whose; }", {id_: who for who, id_ in people.id.items()})
        here = Page(people, name)
        page.evaluate(CARD)
        if page.context.browser.browser_type.name == "webkit":
            # WebKit draws no picture from memory on a page the test itself serves (it does on a vault:
            # tests/test_ui_profile_photo.py), so it is given the same picture by its bytes.
            page.evaluate("(dot) => { URL.createObjectURL = () => 'data:image/png;base64,' + dot; }",
                          base64.b64encode(DOT).decode())
        photos = []
        page.route("**/people/*/photo/*", lambda route: (photos.append(route.request.url.split("/")[-1]),
                                                         route.fulfill(body=DOT, content_type="image/png")))
        for script in ("profile-photo.js", "person-card.js"):
            page.add_script_tag(path=str(ROOT / "static/js" / script))
        here.photos = photos
        return here.open()
    return start


# The first notes of an event come only once `window.goOn()` is called.
HOLDS_NOTES = """() => { const was = window.apiRequest;
    window.apiRequest = async (path, how) => {
        if (path.includes('/notes') && !window.goOn) await new Promise((done) => { window.goOn = done; });
        return was(path, how); }; }"""


def _name(place, who):
    return place.locator(".person-chip", has_text=who).first


def _shows(page, name, who):
    """``name`` has the photo of ``who``, where there is one, and a rest of the pointer, a press and the keyboard open
    their card."""
    photo = name.locator("img.person-photo")
    expect(photo).to_have_count(1 if who in PHOTO else 0)
    card = page.page.locator(".person-card")
    name.hover()
    expect(card).to_contain_text(who)
    page.page.mouse.move(2, 2)
    expect(card).to_have_count(0)
    name.click()
    expect(card).to_contain_text(who)
    page.page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    name.press("Enter")
    expect(card).to_contain_text(who)
    page.page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    expect(name).to_be_focused()


# How far below the words after it a name stands, in pixels.
LOWER = """(chip) => {
    const bottom = (node) => {
        const range = document.createRange();
        range.selectNodeContents(node);
        return range.getClientRects()[0].bottom;
    };
    return Math.abs(bottom(chip.querySelector('.person-name').firstChild) - bottom(chip.nextSibling));
}"""


def test_in_a_sentence_a_name_stands_on_the_line_of_the_words(people, cards):  # noqa: F811
    """With a photo, with letters, on the line above the days, in its list, and in the box of the window.
    Mutation: the name is a box of its own beside the words, in either: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", "dan", title="Budget meeting", **MARCH))
    _suggests(people, "bob", id_, "2027-03-02")
    page = cards("ada")
    above = _line(page).get_by_role("button", name="bob suggests another time for Budget meeting")
    expect(above.locator("img.person-photo")).to_have_count(1)
    assert above.locator(".person-chip").evaluate(LOWER) < 0.1
    _suggests(people, "dan", id_, "2027-03-03")
    people.page.evaluate("() => Calendar.onEvent()")
    page.event("Budget meeting").click()
    box = page.window.locator(".cal-suggested .person-chip")
    expect(page.window.locator(".cal-suggested p", has_text="March")).to_have_count(2)   # the notes are open by now
    for one in box.all():
        assert one.evaluate(LOWER) < 0.1


def test_in_the_window_of_an_event_every_name_opens_a_card(people, cards):  # noqa: F811
    """Mutations: the names are plain text, the photo is left out on the way: each caught."""
    people.save("ada", people.new("ada", "bob", "dan", title="Budget meeting", **MARCH))
    page = cards("bob")
    page.event("Budget meeting").click()
    for who in ("ada", "bob", "dan"):
        _shows(page, _name(page.window.locator(".cal-people"), who), who)
        page.titled("Budget meeting")                       # Escape closed the card and not the window
    assert page.page.evaluate("() => window.cards") == [people.id[who] for who in ("ada", "bob", "dan")]
    assert sorted(set(page.photos)) == sorted(page.photos) == sorted([PHOTO["ada"], PHOTO["bob"]]), "each once"


def test_a_name_that_has_the_focus_keeps_it_when_the_list_is_drawn_anew(people, cards):  # noqa: F811
    """With the notes, which come a moment after the names, and with an answer of somebody else. bob is named in the box
    above too, and not looked for there. Mutations: the list is drawn without a look at the focus, the name is looked
    for before it can take one, and in any list: each caught."""
    id_ = people.save("ada", people.new("ada", "bob", "cyd", title="Budget meeting", **MARCH))
    _suggests(people, "bob", id_, "2027-03-02")
    page = cards("ada")
    page.page.evaluate(HOLDS_NOTES)
    page.event("Budget meeting").click()
    name = _name(page.window.get_by_role("list", name="People"), "bob")
    name.focus()
    page.page.wait_for_function("() => window.goOn")
    page.page.evaluate("() => window.goOn()")
    expect(page.window.get_by_role("button", name="Take this time")).to_be_visible()        # the notes are there
    expect(name).to_be_focused()
    people.do("cyd", ANSWER, id_, {"answer": "yes"})
    page.page.evaluate("() => Calendar.onEvent()")
    expect(page.window.locator(".cal-news")).to_have_text("cyd says Yes.")
    expect(page.window.get_by_role("button", name="Take this time")).to_be_visible()
    expect(name).to_be_focused()


def test_in_the_form_those_invited_and_those_found_show_who_they_are(people, cards):  # noqa: F811
    """Whoever is found is a row of the search every other place has (static/js/people.js): a press invites them, and
    Alt+Enter opens the card. Mutations: the search or the list loses the photo, one's own is not shown: each caught."""
    people.save("ada", people.new("ada", "bob", title="Budget meeting", **MARCH))
    page = cards("ada")
    page.event("Budget meeting").click()
    page.window.get_by_role("button", name="Edit").click()
    search = page.window.get_by_label("People", exact=True)
    search.fill("cyd")
    found = page.window.get_by_role("option", name="cyd")
    expect(found.locator("img.person-photo")).to_have_count(1)
    search.press("ArrowDown")
    search.press("Alt+Enter")
    expect(page.page.locator(".person-card")).to_contain_text("cyd")
    page.page.keyboard.press("Escape")
    found.click()
    for who in ("ada", "bob", "cyd"):
        _shows(page, _name(page.window.locator(".cal-form .cal-people"), who), who)


def test_where_a_time_is_looked_for_and_in_a_vote_the_names_open_a_card(people, cards):  # noqa: F811
    """Mutations: the names are plain text in either, the heads of the columns open none: each caught."""
    people.save("ada", people.new("ada", "bob", title="Budget meeting", **MARCH))
    when = [{"day": day, "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"} for day in ("2027-03-02",
                                                                                              "2027-03-04")]
    id_ = people.save("ada", people.new("ada", "bob", "cyd", title="Which day", state="vote", when=when))
    people.do("bob", ANSWER, id_, {"answer": "yes", "time": at("2027-03-02", "09:00") // 1000})
    page = cards("ada")
    page.event("Budget meeting").click()
    page.window.get_by_role("button", name="Edit").click()
    page.window.get_by_role("button", name="Find a time when everybody can").click()
    expect(page.window.locator(".cal-find-who")).to_have_count(2)
    page.settled()
    for who in ("ada", "bob"):
        _shows(page, _name(page.window.locator(".cal-find"), who), who)
    page.window.locator(".modal-close").click()
    expect(page.window).to_have_count(0)
    page.event("Which day").first.click()
    page.window.locator(".cal-vote summary").first.click()
    _shows(page, _name(page.window.locator(".cal-vote-time").first, "bob"), "bob")
    # Over the columns the photo stands for the name, and the pointer opens the card.
    head = page.window.locator(".cal-vote-heads .person-chip").nth(1)
    expect(head.locator("img.person-photo")).to_have_count(1)
    head.hover()
    expect(page.page.locator(".person-card")).to_contain_text("bob")
    assert page.window.locator(".cal-vote-heads [tabindex]").count() == 0, "who hears the page has them once"


def test_on_the_line_above_the_days_a_name_opens_a_card(people, cards):  # noqa: F811
    """In the list the name stands beside the button of the event. Where the line is one button the name is part of it:
    Alt+Enter opens the card, and a press the event. Mutation: the names are plain text: caught."""
    for title in ("First", "Second"):
        people.save("ada", people.new("ada", "bob", title=title))
    page = cards("bob")
    _line(page).get_by_role("button", name="2 invitations wait for your answer").click()
    _shows(page, _name(_line(page).locator("li").first, "ada"), "ada")
    id_ = people.save("bob", people.new("bob", "cyd", title="Budget meeting"))
    _suggests(people, "cyd", id_, "2027-03-02")
    people.page.evaluate("() => Calendar.onEvent()")
    button = _line(page).get_by_role("button", name="cyd suggests another time for Budget meeting")
    expect(button.locator("img.person-photo")).to_have_count(1)
    button.press("Alt+Enter")
    expect(page.page.locator(".person-card")).to_contain_text("cyd")
    page.page.keyboard.press("Escape")
    button.click()
    page.titled("Budget meeting")


def test_whoever_the_vault_does_not_name_has_no_photo_and_no_card(people, cards, monkeypatch):  # noqa: F811
    """Where only a full name finds somebody, the others in an event are not named to each other, and there is nothing
    to open. Mutation: they are handed over with the words that stand there for a name: caught."""
    monkeypatch.setattr(settings, "directory_discovery", "exact_username")
    people.save("ada", people.new("ada", "bob", "cyd", title="Budget meeting", people_visible=True, **MARCH))
    page = cards("bob")
    page.event("Budget meeting").click()
    row = page.window.locator(".cal-person", has_text="Name not shown")
    expect(row).to_have_count(1)
    assert row.locator("[data-card-name], [tabindex], img, [data-photo]").count() == 0
    assert row.locator(".person-avatar").get_attribute("data-initials") == "?"
    row.locator(".person-chip").hover()
    page.page.wait_for_timeout(500)
    expect(page.page.locator(".person-card")).to_have_count(0)
    assert PHOTO["cyd"] not in page.photos and page.page.evaluate("() => window.cards") == []
