"""UI: a secure room's page follows what changes, and leaves the person's hands where they are (static/js/rooms.js).

  * every control in a list says whose it is, and the focus never goes to another one's as the list is drawn again;
  * the focus a redrawn page gave back, a refused tick or a question thought better of are not "filling in"; what is
    typed in the other fields stays after an own save;
  * taken out of the room, its page goes, also under an open dialog; the link of an invitation goes once it opens
    nothing;
  * the window and the list of channels stay where they were scrolled to; a press that began before the page was drawn
    again still counts;
  * after a press on a tab, a channel or Remove the focus is on what it led to; what happened is said in one place
    that stays;
  * a change that no message told of is seen once the connection stands;
  * on a phone nothing of the People page is beside the window.
"""

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_changes import _add, _open, _ours
from test_ui_room_own_page import LINK, _admin_of, _tab
from test_ui_rooms import (_domain, _ok, _signed_in_and_listening, _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

BOX = "#rooms-section .chat-input"
TITLE = ".rooms-channel-title"
FACTOR = "Ask for a sign-in with a second factor"
KEPT = "() => sessionStorage.getItem('dv_room')"

# What has the focus: its name, and the person or channel of its row.
ACTIVE = """() => { const a = document.activeElement; if (!a || a === document.body) return ['BODY', ''];
    const row = a.closest('[data-member], [data-channel], [data-room], [data-entry]');
    return [a.getAttribute('aria-label') || (a.tagName === 'TR' ? 'the row' : a.textContent.trim()),
            row ? Object.values(row.dataset)[0] : '']; }"""

# The names of what can be pressed or filled in on the page, as a screen reader says them.
NAMES = """() => [...document.querySelectorAll('#rooms-root :is(button, input, select, textarea)')]
    .filter((n) => n.getClientRects().length).map((n) => (n.getAttribute('aria-label')
        || (n.labels && n.labels[0] && n.labels[0].textContent) || n.textContent || n.placeholder || '').trim())"""


def _overseers(who, room, made):
    got = {m["id"]: m["overseer"] for m in _ok(who.get(f"/rooms/{room['id']}/members"))["members"]}
    return {name: got[user["id"]] for name, user in made.items()}


def _invited(page, name):
    page.get_by_label("Email address to invite").fill(name)
    page.get_by_role("button", name="Invite", exact=True).click()
    link = page.locator(LINK)
    expect(link).to_be_visible(timeout=8000)
    return link.input_value().split("room_invitation=")[1].split("&")[0]


def test_every_control_of_a_list_has_a_name_of_its_own(page: Page, people, errors):  # noqa: F811
    """No two on a page are called the same, and none has no name. Mutation: a name without whose it is: caught."""
    ada, bob_u, room = _admin_of(people, "Bunting deal")
    for name in ("cy", "dan"):
        _c, user = people(name)
        _add(ada, room, user, "manager")
    domain = _domain()
    for value in (domain, _domain()):
        _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": value}))
    for name in ("eve", "pat"):
        _ok(ada.post(f"/rooms/{room['id']}/invitations", json={"email": f"{name}@{domain}"}))
    for name in ("Contracts", "Drawings"):
        _ok(ada.post(f"/rooms/{room['id']}/vaults", json={"name": name}))
    _ok(ada.post(f"/rooms/{room['id']}/channels/{room['general_id']}/vault", json={}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Bunting deal")
    for tab in ("People", "Files", "Invitations", "Settings"):
        _tab(page, tab)
        page.wait_for_timeout(500)
        names = page.evaluate(NAMES)
        assert "" not in names, (tab, names)
        assert len(names) == len(set(names)), (tab, sorted(n for n in names if names.count(n) > 1))
    assert _ours(errors) == []
