"""A click beside a dialog closes it only while nothing was typed or picked in it (static/js/dialogs.js).

The dialogs that a script makes had a rule of their own: any click beside a new group, an attachment list or a new case
closed it, and the people, the files or the justification were gone. Picks that no field shows (a name that became a
chip, a file ticked in another folder, a photo) did not count as typed in the others. Now such a click does nothing;
the X, Cancel and Escape close as before.
"""
import base64
import json
import re
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_id_scope_enforcement import _mkfolder, _upload
from test_ui_dialogs_behave import _login

JS = Path(__file__).resolve().parents[1] / "static" / "js"
OPEN = ".modal.active"
PHOTO = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


@pytest.mark.unit
def test_no_dialog_has_a_rule_of_its_own_for_a_click_beside_it():
    """A handler of its own asks Dialogs.backdropRelease; the comparison it used to make stands only as what the page
    does without dialogs.js."""
    own = re.compile(r"\b(?:e|ev|event)\.target\s*===?\s*(?:modal|dialog|overlay|backdrop)\b")
    found = [f"{path.name}: {line.strip()}" for path in sorted(JS.glob("*.js")) if path.name != "dialogs.js"
             for line in path.read_text(encoding="utf-8").splitlines()
             if own.search(line) and "Dialogs.backdropRelease(" not in line]
    assert found == []


@pytest.fixture(scope="module")
def world(admin):
    """An administrator with a vault that has a folder and a file, and a department; Sandy, to be picked."""
    ada = admin.create_user(role="admin")
    sandy = admin.create_user(username=unique("sandy"), role="user")
    client = admin.clone_anonymous()
    client.login(ada["_username"], ada["_password"])
    vault = client.create_vault()
    folder = _mkfolder(client, vault["id"], "Plans")
    _upload(client, vault["id"], "inside.txt", folder_id=folder)
    _upload(client, vault["id"], "top.txt")
    group = admin.post("/groups", json={"name": unique("tides")}).json()
    yield {"ada": ada, "sandy": sandy, "vault": vault, "group": group}
    admin.delete(f"/groups/{group['id']}")
    client.delete_vault(vault["id"])
    for who in (ada, sandy):
        admin.delete_user(who["id"])


# Each dialog: how it is opened, what is typed or picked in it, and what shows that it is still there.
def _chats(page, world):
    page.evaluate("() => navigateToSection('chats')")
    page.locator("#chats-section").get_by_role("button", name="New group").first.click()


def _people(page, world):
    page.fill("#chat-people-q", world["sandy"]["_username"])
    page.locator("#chat-people-q-found .person-row").first.click()
    page.fill("#chat-people-q", "")                                  # the chip alone is left of it
    expect(page.locator(".modal.active .person-picked .person-name")).to_have_text(world["sandy"]["_username"])


def _files(page, world):
    page.evaluate("() => { ChatPicker.open({}); }")


def _tick_and_leave(page, world):
    picker = page.locator("#chat-picker-modal")
    picker.locator(".chat-picker-row", has_text=world["vault"]["name"]).click()
    picker.locator(".chat-picker-row", has_text="top.txt").click()
    picker.locator(".chat-picker-row", has_text="Plans").click()
    expect(picker.locator(".chat-picker-row", has_text="inside.txt")).to_be_visible()
    expect(picker.locator(".chat-picker-count")).to_contain_text("1 of")


def _folder(page, world):
    page.evaluate("(v) => { ChatPicker.chooseFolder({ vault_id: v.id, vault_name: v.name }); }", world["vault"])


def _into_plans(page, world):
    page.locator("#chat-picker-modal .chat-picker-row", has_text="Plans").click()
    expect(page.locator(".chat-picker-count")).to_have_text("Into Plans")
    expect(page.locator("#chat-picker-modal")).not_to_contain_text("Loading")


def _owners_vaults(page):
    page.route("**/compliance/vault-picker?*", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps({
            "owner": {"id": "o", "username": "olga"},
            "vaults": [] if "nobody" in route.request.url else [
                {"id": "00000000-0000-4000-8000-000000000001", "name": "Books", "type": "standard",
                 "has_password": False, "file_count": 2, "created_at": "2026-12-01T00:00:00Z"}]})))


def _case(page, world):
    _owners_vaults(page)
    page.evaluate("() => openNewCase({})")


def _vault_of_another(page, world):
    find = page.locator(f"{OPEN} .cmp-pick-row")
    find.locator("input").fill("olga")
    find.get_by_role("button", name="Find vaults").click()
    page.locator(f"{OPEN} .cmp-vault-picker input").first.check()
    find.locator("input").fill("nobody")
    find.get_by_role("button", name="Find vaults").click()
    expect(page.locator(f"{OPEN} .cmp-vault-picker")).to_contain_text("owns no vault")
    find.locator("input").fill("")                                   # neither the search nor a tick shows it now


def _hold(page, world):
    _owners_vaults(page)
    page.evaluate("() => navigateToSection('compliance')")
    page.locator('#compliance-section .tab-btn[data-cmp-tab="holds"]').click()
    page.locator(".cmp-place-hold").click()


def _justify(page, world):
    page.locator(f"{OPEN} textarea").first.fill("The books of 2026 must be kept.")


def _propose(page, world):
    page.evaluate("() => navigateToSection('compliance')")
    page.locator('#compliance-section .tab-btn[data-cmp-tab="auditors"]').click()
    page.locator(".cmp-propose").click()


def _name_them(page, world):
    page.locator(f"{OPEN} input").first.fill("olg")


def _members(page, world):
    page.evaluate("() => navigateToSection('groups')")
    page.evaluate("(id) => openAddMembersModal(id)", world["group"]["id"])


def _tick_someone_and_search_on(page, world):
    rows = page.locator("#add-members-list label")
    page.fill("#add-members-search", world["sandy"]["_username"])
    expect(rows).to_have_count(1)
    rows.locator("input").check()
    page.fill("#add-members-search", "nobody-of-that-name")
    expect(rows).to_have_count(0)                                    # the list is drawn anew: that tick is gone with it
    page.fill("#add-members-search", "")
    expect(rows.first).to_be_visible()
    expect(page.locator("#add-members-count")).to_have_text("1 selected")


def _department(page, world):
    page.evaluate("() => openGroupModal(null)")


def _colour(page, world):
    page.locator("#group-color-swatches .accent-swatch[data-color]:not([data-color=''])").first.click()


def _template(page, world):
    page.evaluate("() => openGroupTemplateModal()")


def _card(page, world):
    page.locator("#group-template-cards .tpl-card").first.click()
    expect(page.locator("#group-template-tree .tpl-node").first).to_be_visible()


def _share(page, world):
    page.evaluate("(id) => { openVault(id); }", world["vault"]["id"])
    expect(page.locator("#vault-files-table-body").get_by_text("top.txt")).to_be_visible(timeout=15000)
    page.evaluate("() => { openCreateShareModal('vault', null, null); }")
    expect(page.locator("#share-tag-select")).to_be_enabled(timeout=10000)
    page.wait_for_timeout(300)


def _recipient(page, world):
    page.fill("#share-user-search", world["sandy"]["_username"])
    page.locator("#share-user-results .person-row").first.click()
    expect(page.locator("#share-user-chips .chip")).to_have_count(1)
    expect(page.locator("#share-user-search")).to_have_value("")


def _photo(page, world):
    page.evaluate("() => { document.getElementById('my-photo-btn').click(); }")


def _choose(page, world):
    page.locator("#my-photo-file").set_input_files(
        {"name": "me.png", "mimeType": "image/png", "buffer": PHOTO})
    expect(page.locator(".my-photo-square")).to_be_visible(timeout=10000)


def _link(page, world):
    page.evaluate("""() => openReceiverInfoModal({ id: 'r', label: 'Invoices', status: 'active', upload_count: 0,
        retention_days: 30 })""")
    page.click("#rc-info-retention-change")


def _days(page, world):
    page.fill("#rc-info-retention-days", "45")


DIALOGS = {
    "a new group": (_chats, _people),
    "files to attach": (_files, _tick_and_leave),
    "a folder to choose": (_folder, _into_plans),
    "a new case, a vault picked": (_case, _vault_of_another),
    "a legal hold, its reason": (_hold, _justify),
    "a legal hold, a vault picked": (_hold, _vault_of_another),
    "an auditor proposed": (_propose, _name_them),
    "people for a department": (_members, _tick_someone_and_search_on),
    "a department's colour": (_department, _colour),
    "departments from a template": (_template, _card),
    "a share, a person picked": (_share, _recipient),
    "my photo": (_photo, _choose),
    "an upload link's details": (_link, _days),
}


def _settled(dialog):
    """The dialog's words once they stay the same: a list that was asked for just before is drawn a moment later."""
    for _ in range(20):
        words = dialog.inner_text()
        dialog.page.wait_for_timeout(500)
        if dialog.inner_text() == words:
            return words
    raise AssertionError("the dialog keeps changing")


def _beside(page: Page):
    box = page.locator(f"{OPEN} .modal-content").bounding_box()
    assert box["x"] > 20, "the dialog leaves no backdrop at the left"
    page.mouse.click(8, box["y"] + box["height"] / 2)


@pytest.mark.ui
def test_a_field_drawn_after_the_dialog_opened_counts_too(page: Page, world):
    """A list from the server, or the answers to a search: used, they keep the dialog; put back, it closes again."""
    _login(page, world["ada"])
    page.evaluate("""() => {
        const body = document.createElement('div');
        body.className = 'late';
        Dialogs.build({ title: 'Late', body, actions: [{ label: 'Close' }] });
        setTimeout(() => { body.innerHTML = '<input type="text" value="as it was"><input type="checkbox" checked>'; }, 100);
    }""")
    dialog = page.locator(OPEN)
    text, tick = dialog.locator(".late input").first, dialog.locator(".late input").last
    text.fill("something else")
    _beside(page)
    expect(dialog).to_have_count(1)
    text.fill("as it was")
    tick.click()
    _beside(page)
    page.wait_for_timeout(300)
    expect(dialog).to_have_count(1)
    tick.click()
    _beside(page)
    expect(dialog).to_have_count(0)


@pytest.mark.ui
@pytest.mark.parametrize("what", list(DIALOGS))
def test_a_click_beside_a_dialog_with_something_in_it_does_nothing(page: Page, world, what):
    failed = []
    page.on("pageerror", lambda e: failed.append(str(e)))
    opener, fill = DIALOGS[what]
    page.set_viewport_size({"width": 1400, "height": 900})
    _login(page, world["ada"])
    dialog = page.locator(OPEN)
    opener(page, world)
    expect(dialog).to_be_visible(timeout=15000)
    expect(dialog.locator(".modal-content")).to_have_css("transform", "none")
    _beside(page)                                                    # nothing in it yet: it closes
    expect(dialog).to_have_count(0)
    opener(page, world)
    expect(dialog).to_be_visible(timeout=15000)
    fill(page, world)
    before = _settled(dialog)
    _beside(page)
    page.wait_for_timeout(300)
    expect(dialog).to_have_count(1)
    assert dialog.inner_text() == before
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    opener(page, world)                                              # and what was in it does not count for the next
    expect(dialog).to_be_visible(timeout=15000)
    expect(dialog.locator(".modal-content")).to_have_css("transform", "none")
    _beside(page)
    expect(dialog).to_have_count(0)
    assert failed == []
