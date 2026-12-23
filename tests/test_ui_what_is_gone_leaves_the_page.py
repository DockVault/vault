"""A folder or a vault goes away while somebody else has it open, in a browser.

A deleted folder stood on the screen as an empty one. The page goes to the vault's top, or back to Vaults, and says in
one sentence what happened, in a line of the page that covers nothing; with a dialog open it says so there and waits.
The page's own code, case by case: test_what_is_gone_leaves_the_page.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from test_id_scope_enforcement import _mkfolder, _upload
from test_ui_vault_origin import _login

pytestmark = pytest.mark.ui

ROWS = "#vault-files-table-body"
LINE = ".gone-line"
SAID = f"{LINE} > span"
ACTIVE = re.compile(r"\bactive\b")


@pytest.fixture
def opened(admin, request, page: Page, base_url):
    """A vault with a folder in it, open in that folder on the page of a person who may write."""
    vault = admin.create_vault()
    left = {"vault": True}
    request.addfinalizer(lambda: left["vault"] and admin.delete_vault(vault["id"]))
    member = admin.create_user(role="user")
    request.addfinalizer(lambda: admin.delete_user(member["id"]))
    given = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": member["id"], "level": "write"})
    assert given.status_code in (200, 201), given.text
    folder = _mkfolder(admin, vault["id"], "Plans")
    _upload(admin, vault["id"], "inside.txt", folder_id=folder)
    _upload(admin, vault["id"], "top.txt")
    page.goto(base_url)
    _login(page, member["_username"], member["_password"])
    # A sign-in may load the page once more, and that one still goes to the page it was on last when it is drawn.
    page.wait_for_load_state("networkidle")
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.locator(ROWS).get_by_text("Plans", exact=True).click()
    expect(page.locator(ROWS).get_by_text("inside.txt")).to_be_visible(timeout=15000)

    def delete_vault():
        admin.delete_vault(vault["id"])
        left["vault"] = False

    return vault, member, folder, delete_vault


def test_a_folder_somebody_deletes_gives_way_to_the_top_of_the_vault(page: Page, admin, opened):
    vault, member, folder, _ = opened
    assert admin.post(f"/vaults/{vault['id']}/folders/{folder}/delete").status_code == 200
    expect(page.locator(SAID)).to_have_text(
        "This folder was deleted or moved, so you are back at the top of the vault.", timeout=15000)
    expect(page.locator(ROWS).get_by_text("top.txt")).to_be_visible()
    expect(page.locator("#vault-breadcrumb .breadcrumb-item")).to_have_count(1)
    page.reload()                                                    # and a refresh opens the top, not the folder
    expect(page.locator(ROWS).get_by_text("top.txt")).to_be_visible(timeout=15000)
    expect(page.locator(SAID)).to_have_count(0)


def test_a_dialog_with_something_typed_in_it_stays_until_it_is_closed(page: Page, admin, opened):
    vault, member, folder, _ = opened
    page.click("#create-folder-btn")
    page.fill("#confirm-modal-input", "Half a na")
    assert admin.post(f"/vaults/{vault['id']}/folders/{folder}/delete").status_code == 200
    expect(page.locator(SAID)).to_have_text(
        "This folder was deleted or moved. When you close this window you go back to the top of the vault.",
        timeout=15000)
    page.wait_for_timeout(7_000)                                     # one more look at the vault meanwhile
    expect(page.locator("#confirm-modal-input")).to_have_value("Half a na")
    expect(page.locator(SAID)).to_have_count(1)
    expect(page.locator(f"#confirm-modal {SAID}")).to_be_visible()    # in the dialog, which is all that can be seen
    page.keyboard.press("Escape")
    expect(page.locator(ROWS).get_by_text("top.txt")).to_be_visible(timeout=5000)
    expect(page.locator(SAID)).to_have_text(
        "This folder was deleted or moved, so you are back at the top of the vault.")


COVERED = """(selectors) => selectors.flatMap((selector) => {
    const button = document.querySelector(selector);
    button.scrollIntoView({ block: 'center' });
    const box = button.getBoundingClientRect();
    return [[box.left + 3, box.top + 3], [(box.left + box.right) / 2, (box.top + box.bottom) / 2],
            [box.right - 3, box.bottom - 3]].filter(([x, y]) => {
        const top = document.elementFromPoint(x, y);
        return !top || !(button.contains(top) || top.contains(button)) || top.closest('.gone-line');
    }).map((point) => [selector, ...point]);
})"""

# The end of a vault with a long list, whatever it is that scrolls. How far that was.
FAR_DOWN = """() => {
    const shown = document.querySelector('#vault-view-section');
    shown.style.paddingBottom = '2000px';
    let far = 0;
    for (let p = shown; p; p = p.parentElement) {
        p.scrollTo({ top: p.scrollHeight, behavior: 'instant' });
        far += p.scrollTop;
    }
    return far;
}"""


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("width, height", [(1280, 850), (390, 800)])
def test_the_line_covers_no_button_and_stays_with_its_page(page: Page, admin, opened, skin, width, height):
    """It was a message laid over Table, Grid, Upload File and New Folder until it was closed, on every page after."""
    vault, member, folder, _ = opened
    page.evaluate("(skin) => { localStorage.setItem('ui', skin); }", skin)
    page.set_viewport_size({"width": width, "height": height})
    page.reload()
    expect(page.locator(ROWS).get_by_text("inside.txt")).to_be_visible(timeout=15000)

    def deleted(which):
        assert admin.post(f"/vaults/{vault['id']}/folders/{which}/delete").status_code == 200
        expect(page.locator(SAID)).to_be_in_viewport(timeout=15000)

    deleted(folder)
    buttons = ["#files-view-table", "#files-view-grid", "#upload-file-btn", "#create-folder-btn", f"{LINE} button"]
    for selector in buttons:
        expect(page.locator(selector)).to_be_visible()
    page.locator(LINE).evaluate("(el) => Promise.all(el.getAnimations().map((a) => a.finished)).then(() => 0)")
    # The line's own button is no exception: whatever else is laid over the page, it can be closed.
    assert page.evaluate(COVERED, buttons[:-1]) == []
    line, main = page.locator(LINE).bounding_box(), page.locator(".main-content").bounding_box()
    assert line["x"] >= main["x"] and line["x"] + line["width"] <= main["x"] + main["width"], (line, main)
    ends, begins = page.evaluate("""([line, shown]) => [document.querySelector(line).getBoundingClientRect().bottom,
        document.querySelector(shown).getBoundingClientRect().top]""", [LINE, "#vault-view-section"])
    assert ends <= begins                                            # it has a place of its own, over nothing
    ink = page.locator(SAID).evaluate("(el) => [getComputedStyle(el).fontSize, el.scrollWidth - el.clientWidth]")
    assert float(ink[0][:-2]) >= 13 and ink[1] <= 0, ink

    page.locator(LINE).get_by_role("button", name="Close this message").click()
    expect(page.locator(LINE)).to_have_count(0)
    another = _mkfolder(admin, vault["id"], "Later")
    _upload(admin, vault["id"], "later.txt", folder_id=another)
    page.evaluate("() => loadVaultFiles()")
    page.locator(ROWS).get_by_text("Later", exact=True).click()
    expect(page.locator(ROWS).get_by_text("later.txt")).to_be_visible(timeout=15000)
    assert page.evaluate(FAR_DOWN) > 500
    deleted(another)                                                 # and the line comes into view
    page.evaluate("() => navigateToSection('notes')")
    expect(page.locator("#notes-section")).to_have_class(ACTIVE)
    expect(page.locator(LINE)).to_have_count(0)


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_an_open_row_menu_goes_with_its_row(page: Page, admin, opened, skin):
    """It stood on at another file's button, and still acted on the file that was not on the screen any more."""
    vault, member, folder, _ = opened
    page.evaluate("(skin) => { localStorage.setItem('ui', skin); }", skin)
    page.reload()
    row = page.locator(f"{ROWS} tr", has_text="inside.txt")
    row.locator('button[data-action="more"]').click(timeout=15000)
    menu = page.locator("#file-context-menu")
    expect(menu).to_be_visible()
    page.wait_for_timeout(6_500)                                     # a look at the folder that finds nothing new
    expect(menu).to_be_visible()
    assert admin.post(f"/vaults/{vault['id']}/folders/{folder}/delete").status_code == 200
    expect(page.locator(ROWS).get_by_text("top.txt")).to_be_visible(timeout=15000)
    expect(menu).to_be_hidden()


def test_a_page_that_is_not_the_vaults_own_closes_nothing(page: Page, opened):
    """What stands in front of the vault answers for it while it is restarted: that said "The vault was deleted"."""
    vault, member, folder, _ = opened
    page.route(f"**/vaults/{vault['id']}**", lambda route: route.fulfill(
        status=404, content_type="text/html", body="<h1>404 page not found</h1>"))
    assert page.evaluate("(id) => leaveVaultIfGone(id)", vault["id"]) is False
    page.wait_for_timeout(7_000)                                     # and the page's own look at the folder
    expect(page.locator("#vault-view-section")).to_have_class(ACTIVE)
    expect(page.locator(LINE)).to_have_count(0)
    page.unroute(f"**/vaults/{vault['id']}**")
    page.evaluate("() => loadVaultFiles()")
    expect(page.locator(ROWS).get_by_text("inside.txt")).to_be_visible(timeout=15000)


@pytest.mark.parametrize("what, said", [
    ("deleted", "The vault you had open was deleted."),
    ("taken", "You no longer have access to the vault you had open."),
])
def test_a_vault_that_goes_away_takes_the_person_back_to_vaults(page: Page, admin, request, opened, what, said):
    vault, member, folder, delete_vault = opened
    another = admin.create_vault()
    request.addfinalizer(lambda: admin.delete_vault(another["id"]))
    given = admin.post(f"/vaults/{another['id']}/permissions", json={"user_id": member["id"], "level": "read"})
    assert given.status_code in (200, 201), given.text
    if what == "deleted":
        delete_vault()
    else:
        gone = admin.delete(f"/vaults/{vault['id']}/permissions/{member['id']}")
        assert gone.status_code in (200, 204), gone.text
    expect(page.locator(SAID)).to_have_text(said, timeout=20000)     # asked twice, two seconds apart
    expect(page.locator("#vaults-section")).to_have_class(ACTIVE)
    expect(page.locator("#vault-view-section")).not_to_have_class(ACTIVE)
    page.evaluate("(id) => { openVault(id); }", another["id"])
    expect(page.locator("#vault-view-section")).to_have_class(ACTIVE, timeout=20000)
    expect(page.locator(LINE)).to_have_count(0)                      # it is not about the vault that is open now
