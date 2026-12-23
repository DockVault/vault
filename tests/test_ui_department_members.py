"""The people of a department, in a browser: a long name leaves the rest in view, and on a phone the address has room.

On a phone the address had a column 62 pixels wide, a letter or two on each line, and a long name pushed the role out of
the dialog.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_vault_origin import _login

pytestmark = pytest.mark.ui

# Of each row: where the name, the address that is shown and the role stand, and on how many lines the address is.
ROWS = """() => { const list = document.querySelector('.vga-members-modal .modal-content').getBoundingClientRect();
    return [...document.querySelectorAll('.vga-members-modal tbody tr')].map((row) => {
        const [who, mail, role] = row.children, under = who.querySelector('.people-mail-under');
        const shown = [mail, under].filter((el) => el && getComputedStyle(el).display !== 'none');
        const words = document.createRange(); words.selectNodeContents(shown[0]);
        const lines = new Set([...words.getClientRects()].map((r) => Math.round(r.top))).size;
        const last = document.createRange(); last.selectNodeContents(role);
        const chip = who.querySelector('.person-chip').getBoundingClientRect();
        return { shown: shown.map((el) => el.textContent), under: shown[0] === under, lines,
                 name: chip.right <= who.getBoundingClientRect().right + 1,
                 role: last.getBoundingClientRect().right <= list.right && last.getBoundingClientRect().width > 0 };
    }); }"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("width, height", [(1280, 850), (390, 800)])
def test_name_address_and_role_are_all_in_view(page: Page, admin, admin_creds, request, skin, width, height):
    long = admin.create_user(username=unique("maximiliana-featherstonehaugh"),
                             email=f"{unique('maximiliana.featherstonehaugh')}@accounts.harbour-office.example.com")
    short = admin.create_user(username=unique("bo"), email=f"{unique('b')}@e.example.com")
    for person in (long, short):
        request.addfinalizer(lambda who=person: admin.delete_user(who["id"]))
    group = admin.post("/groups", json={"name": unique("harbour")}).json()
    request.addfinalizer(lambda: admin.delete(f"/groups/{group['id']}"))
    admin.post(f"/groups/{group['id']}/members", json={"user_ids": [long["id"], short["id"]]}).raise_for_status()
    page.set_viewport_size({"width": width, "height": height})
    page.add_init_script(f"localStorage.setItem('ui', '{skin}')")
    page.goto("/")
    _login(page, admin_creds["username"], admin_creds["password"])
    page.evaluate("(id) => { openGroupMembersModal(id, 'Harbour'); }", group["id"])
    expect(page.locator(".vga-members-modal tbody tr")).to_have_count(2, timeout=15000)
    rows = page.evaluate(ROWS)
    phone = width < 640
    by_length = sorted((short["email"], long["email"]), key=len)
    for row, email in zip(sorted(rows, key=lambda r: len(r["shown"][0])), by_length):
        assert row["shown"] == [email], "the address is there once"
        assert row["under"] is phone and row["name"] and row["role"], row
        assert row["lines"] <= (3 if phone or skin == "v2" else 5), row        # 78 characters; v1 writes larger
    head = page.locator(".vga-members-modal th", has_text="Email")
    expect(head).to_be_hidden() if phone else expect(head).to_be_visible()
    box = page.locator(".vga-members-modal .modal-body")
    assert box.evaluate("(el) => el.scrollWidth - el.clientWidth") <= 0, "the list is wider than its dialog"
