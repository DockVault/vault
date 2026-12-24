"""UI: one person's note open in two tabs. The second save loses neither text, whatever is chosen."""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, unique

pytestmark = pytest.mark.ui

ASKED = "#note-meanwhile-modal"
TITLE, BODY, EDITOR = "#note-editor-title-input", "#note-editor-body-input", "#note-editor-modal"


def _open_notes(page: Page):
    page.click('.sidebar-item[data-section="notes"]')
    expect(page.locator("#notes-section")).to_be_visible(timeout=10000)


def _edit(page: Page, title):
    page.locator("#notes-list .card", has_text=title).get_by_role("button", name="Edit", exact=True).click()
    expect(page.locator(EDITOR)).to_be_visible()


def _bodies(client):
    return sorted(n["body"] for n in client.get("/notes").json()["notes"])


@pytest.fixture
def two_tabs(page: Page, admin):
    """The same note in the editors of two tabs of one browser: (first, second, its title, the person's client)."""
    user = admin.create_user(role="user")
    client = ApiClient(BASE_URL)
    client.login(user["_username"], user["_password"])
    title = unique("twotabs")
    client.post("/notes", json={"title": title, "body": "as it was"}).raise_for_status()
    page.goto("/")
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    second = page.context.new_page()
    second.goto("/")
    expect(second.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    for tab in (page, second):
        _open_notes(tab)
        _edit(tab, title)
    try:
        yield page, second, title, client
    finally:
        second.close()
        admin.delete_user(user["id"])


def _both_save(first, second):
    """The first tab's text is saved; the second's is refused and still in its editor, under the question."""
    first.fill(BODY, "from the first tab")
    first.click("#note-editor-save")
    expect(first.locator(EDITOR)).to_be_hidden(timeout=10000)
    second.fill(BODY, "from the second tab")
    second.click("#note-editor-save")
    expect(second.locator(ASKED)).to_be_visible(timeout=10000)
    expect(second.locator(ASKED)).to_contain_text("changed in another window or on another device")
    expect(second.locator(BODY)).to_have_value("from the second tab")


def test_mine_is_kept_as_a_new_note(two_tabs):
    first, second, title, client = two_tabs
    _both_save(first, second)
    second.click(f"{ASKED} button:has-text('Keep mine as a new note')")
    expect(second.locator(EDITOR)).to_be_hidden(timeout=10000)
    cards = second.locator("#notes-list .card", has_text=title)
    expect(cards).to_have_count(2, timeout=10000)
    expect(cards.filter(has_text="from the first tab")).to_be_visible()
    expect(cards.filter(has_text="from the second tab")).to_be_visible()
    assert _bodies(client) == ["from the first tab", "from the second tab"]


def test_the_other_version_is_shown_after_a_word_on_what_is_lost(two_tabs):
    first, second, title, client = two_tabs
    _both_save(first, second)
    show = f"{ASKED} button:has-text('Show the other version')"
    second.click(show)
    sure = second.locator("#confirm-modal")
    expect(sure).to_contain_text(title)
    expect(sure).to_contain_text("your text is lost")
    expect(second.locator(BODY)).to_have_value("from the second tab")
    second.click("#confirm-modal-cancel-btn")                      # a no: asked again, nothing lost
    expect(second.locator(ASKED)).to_be_visible(timeout=10000)
    expect(second.locator(BODY)).to_have_value("from the second tab")
    second.click(show)
    second.click("#confirm-modal-confirm-btn")
    expect(second.locator(BODY)).to_have_value("from the first tab", timeout=10000)
    expect(second.locator(EDITOR)).to_be_visible()
    # Nothing of the person's own is in it any more, so a click beside it closes it as it does a note just opened.
    assert second.evaluate("() => Dialogs.hasEdits(document.getElementById('note-editor-modal'))") is False
    second.fill(BODY, "from the first tab, and more")              # it goes on from there
    second.click("#note-editor-save")
    expect(second.locator(EDITOR)).to_be_hidden(timeout=10000)
    assert _bodies(client) == ["from the first tab, and more"]


@pytest.mark.parametrize("way", ["button", "Escape"])
def test_back_to_writing_leaves_the_text_where_it_was(two_tabs, way):
    first, second, _title, client = two_tabs
    _both_save(first, second)
    if way == "Escape":
        second.keyboard.press("Escape")
    else:
        second.click(f"{ASKED} button:has-text('Go back to writing')")
    expect(second.locator(ASKED)).to_have_count(0)
    expect(second.locator(EDITOR)).to_be_visible()
    second.locator(BODY).press_sequentially("!")                   # and it can be written in
    assert "!" in second.locator(BODY).input_value()
    second.click("#note-editor-save")                              # the other text is not replaced unasked
    expect(second.locator(ASKED)).to_be_visible(timeout=10000)
    assert _bodies(client) == ["from the first tab"]


def test_a_note_deleted_meanwhile_can_be_kept_as_a_new_one(two_tabs):
    _first, second, title, client = two_tabs
    (note,) = client.get("/notes").json()["notes"]
    client.delete(f"/notes/{note['id']}").raise_for_status()
    second.fill(BODY, "from the second tab")
    second.click("#note-editor-save")
    expect(second.locator(ASKED)).to_contain_text("deleted in another window or on another device", timeout=10000)
    expect(second.locator(BODY)).to_have_value("from the second tab")
    second.click(f"{ASKED} button:has-text('Keep mine as a new note')")
    expect(second.locator(EDITOR)).to_be_hidden(timeout=10000)
    expect(second.locator("#notes-list .card", has_text=title)).to_have_count(1, timeout=10000)
    assert _bodies(client) == ["from the second tab"]
