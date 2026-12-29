"""UI: whatever a person reaches with the keyboard wears the same ring, in both looks: never the browser's own, and never
nothing at all (tests/test_what_has_the_focus_is_seen.py counts its contrast from the style sheets)."""
import pytest
from playwright.sync_api import Page, expect

from conftest import personal, unique
from test_ui_room_channel_files import _login, _open_panel, _open_room, _room, people  # noqa: F401

pytestmark = pytest.mark.ui

# What has the focus and what it wears: [the browser's own, nothing], by class.
WORN = """() => {
    const browser = [], nothing = []; let seen = 0;
    for (const e of document.querySelectorAll('button, a[href], input, select, summary, [tabindex="0"]')) {
        if (e.disabled || !e.checkVisibility({ checkVisibilityCSS: true, checkOpacity: true })) continue;
        e.focus({ preventScroll: true, focusVisible: true });
        if (document.activeElement !== e) continue;
        seen += 1;
        const worn = getComputedStyle(e), name = e.localName + '.' + (e.className || e.id);
        if (worn.outlineStyle === 'auto') browser.push(name);
        else if (worn.outlineStyle === 'none' && worn.boxShadow === 'none') nothing.push(name);
    }
    return { browser, nothing, seen };
}"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_everything_reached_by_the_keyboard_wears_the_same_ring(page: Page, people, skin):  # noqa: F811
    """A personal deployment has no rooms: a chat is looked at there. Mutations: the rule for what has none of its own
    taken away: caught (the side menu, a room's channels); a tick box's ring as a shadow: caught in WebKit, which draws
    none there."""
    page.add_init_script(f"localStorage.setItem('ui', '{skin}')")
    ada, ada_u = people("ada")
    _bob, bob_u = people("bob")
    chat = room = None
    if personal():
        chat = ada.post("/chat/conversations", json={"people": [bob_u["id"]]}).json()["conversation"]
    else:
        room = _room(ada, bob_u, unique("Plover deal"))
    page.set_viewport_size({"width": 1366, "height": 900})
    _login(page, ada_u)
    for section in ("vaults", "notes", "shared"):
        page.click(f'.sidebar-item[data-section="{section}"]')
        expect(page.locator(f"#{section}-section")).to_be_visible()
        page.wait_for_timeout(800)
        worn = page.evaluate(WORN)
        assert worn["seen"] > 10 and (worn["browser"], worn["nothing"]) == ([], []), (section, worn)
    if chat:
        page.click('.sidebar-item[data-section="chats"]')
        page.locator(f'.chat-item[data-conversation-id="{chat["id"]}"]').click()
        expect(page.locator("#chats-section .chat-composer")).to_be_visible()
    else:
        _open_room(page, room["name"])
    page.wait_for_timeout(800)
    worn = page.evaluate(WORN)
    assert worn["seen"] > 10 and (worn["browser"], worn["nothing"]) == ([], []), worn


def test_open_files_put_no_line_around_a_conversation(page: Page, people):  # noqa: F811
    """Mutation: the chat's name for it changed back to that of the button on a vault's card: caught."""
    ada, ada_u = people("ada")
    _bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Dunlin deal"))
    page.set_viewport_size({"width": 1366, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    view = page.locator("#rooms-section .rooms-channel-view")
    look = "(e) => { const c = getComputedStyle(e); return [c.borderTopWidth, c.backgroundColor]; }"
    before = view.evaluate(look)
    _open_panel(page)
    assert view.evaluate(look) == before == ["0px", "rgba(0, 0, 0, 0)"]
