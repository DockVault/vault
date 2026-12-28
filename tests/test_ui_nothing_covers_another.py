"""UI: small things that lay over others, in both looks, on a computer and on a phone.

The count on the bell covered the bell, the list of copied items covered the buttons beside its own, "Call ended" stood
on the field a message is written in, a file's name ran under "Download" in its preview, what a share tag allows ran
into its "Edit", and the last button of the two-factor row stood outside the window.
"""
import json

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, unique
from test_ui_dark_theme_boxes import _sign_in
from test_ui_sharing_settings import _open_sharing_settings

pytestmark = pytest.mark.ui

DESK, PHONE = {"width": 1440, "height": 900}, {"width": 390, "height": 844}
SKINS = ["redesign", "v2"]


@pytest.fixture
def person(admin):
    u = admin.create_user(role="admin")
    c = ApiClient()
    c.login(u["_username"], u["_password"])
    u["_client"] = c
    yield u
    admin.delete_user(u["id"])


COVERED = """([what, by, words]) => {
    const [n, over] = [what, by].map((one) => document.querySelector(one));
    if (words) { over.hidden = false; over.textContent = words; }
    const a = n.getBoundingClientRect(), b = over.getBoundingClientRect();
    const wide = Math.min(a.right, b.right) - Math.max(a.left, b.left);
    const high = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
    if (!a.width || !b.width) throw new Error('not drawn: ' + (a.width ? by : what));
    return Math.max(0, wide) * Math.max(0, high) / (a.width * a.height);
}"""


def _part_covered(page, what, by, words=None):
    """How much of ``what`` lies under ``by`` (with ``words`` in it): from 0 to 1."""
    return page.evaluate(COVERED, [what, by, words])


@pytest.mark.parametrize("size", [DESK, PHONE], ids=["desk", "phone"])
@pytest.mark.parametrize("skin", SKINS)
def test_the_count_on_the_bell_leaves_the_bell_to_be_seen(page: Page, person, skin, size):
    page.set_viewport_size(size)
    _sign_in(page, person, skin, "dark")
    # Shown and measured at once: the page hides a count of nothing. A single digit covered more than a third.
    for count, most in (("3", .2), ("12", .27), ("99+", .4)):
        assert _part_covered(page, "#notif-btn .icon", "#notif-badge", count) < most, count
        assert _part_covered(page, "#profile-btn", "#notif-badge", count) < .01, count


@pytest.mark.parametrize("skin", SKINS)
def test_the_list_of_copied_items_opens_under_its_button(page: Page, person, skin):
    page.set_viewport_size(DESK)
    vault = person["_client"].create_vault(name=unique("copied"))
    _sign_in(page, person, skin, "dark")
    page.evaluate("(id) => openVault(id)", vault["id"])
    expect(page.locator("#upload-file-btn")).to_be_visible(timeout=15000)
    # Until the tab has slid in, the list stands lower than it does for a person.
    page.wait_for_function("() => getComputedStyle(document.getElementById('vault-files-tab')).transform === 'none'")
    page.evaluate("() => { document.getElementById('copied-items-btn').hidden = false; openCopiedItems(); }")
    expect(page.locator("#copied-items-panel")).to_be_visible()
    for button in ("#copied-items-btn", "#share-vault-btn", "#create-folder-btn", "#upload-file-btn"):
        assert _part_covered(page, button, "#copied-items-panel") == 0, button
    box = page.locator("#copied-items-panel").bounding_box()
    assert box["y"] + box["height"] <= DESK["height"]


@pytest.mark.parametrize("size", [DESK, PHONE], ids=["desk", "phone"])
def test_call_ended_is_not_on_the_field_a_message_is_written_in(page: Page, person, admin, size):
    page.set_viewport_size(size)
    other = admin.create_user(role="user")
    try:
        _sign_in(page, person, "v2", "dark")
        made = person["_client"].post("/chat/conversations", json={"people": [other["id"]]}).json()["conversation"]
        page.evaluate("() => navigateToSection('chats')")
        page.locator(f'.chat-item[data-conversation-id="{made["id"]}"]').click(timeout=15000)
        field = ".chat-main .chat-input"
        expect(page.locator(field)).to_be_visible(timeout=15000)
        page.evaluate("""() => { const card = document.createElement('div'); card.className = 'call-ended';
            card.id = 'ended-here'; card.style.animation = 'none'; card.textContent = 'Call ended';
            document.body.appendChild(card); }""")
        card, written = page.locator("#ended-here").bounding_box(), page.locator(field).bounding_box()
        assert card["y"] + card["height"] < written["y"], (card, written)
    finally:
        admin.delete_user(other["id"])


@pytest.mark.parametrize("skin", SKINS)
def test_a_long_name_and_download_stand_beside_each_other_in_a_preview(page: Page, person, skin):
    _sign_in(page, person, skin, "dark")
    for size in (DESK, PHONE):
        page.set_viewport_size(size)
        page.evaluate("""() => { document.getElementById('file-preview-modal').classList.add('active');
            document.getElementById('file-preview-title').textContent =
                'Budget overview of the whole year 2026.xlsx'; }""")
        title, button = "#file-preview-title", "#file-preview-download"
        expect(page.locator(button)).to_be_visible()
        assert _part_covered(page, title, button) == 0, size
        cut = page.locator(title).evaluate("(n) => [n.scrollWidth > n.clientWidth, getComputedStyle(n).display]")
        assert cut == [False, "block"], (size, cut)       # a block's end is cut with an ellipsis where it must be


@pytest.mark.parametrize("skin", SKINS)
def test_what_a_tag_allows_stays_clear_of_its_buttons(page: Page, person, skin):
    _sign_in(page, person, skin, "dark")
    _open_sharing_settings(page)
    expect(page.locator(".share-tag-row button", has_text="Edit").first).to_be_visible()
    rooms = page.locator(".share-tag-row").evaluate_all("""(rows) => rows.filter((r) => r.offsetWidth).map((r) =>
        r.querySelector('button').getBoundingClientRect().left - r.firstElementChild.getBoundingClientRect().right)""")
    assert rooms and min(rooms) >= 8, rooms


@pytest.mark.parametrize("skin", SKINS)
def test_every_button_of_the_two_factor_row_is_in_the_window_on_a_phone(page: Page, person, skin):
    page.set_viewport_size(PHONE)
    page.route("**/users/me/second-factor", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(
            {"enrolled": True, "status": "active", "method": "totp", "recovery_codes_remaining": 6})))
    _sign_in(page, person, skin, "dark")
    page.evaluate("() => openUserSettingsModal('sign-in')")
    off = page.locator("#user-settings-modal button", has_text="Turn off")
    expect(off).to_be_visible(timeout=10000)
    box = off.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], box
