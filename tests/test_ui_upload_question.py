"""The question about a file name that is taken, and an upload whose folder is gone, in a browser.

Closed with Escape or a click beside it, the question was never answered: the files after it were not uploaded and
nothing said so, and its buttons still stood for it, so that a "Replace" chosen for a later file replaced this one too.
A file whose folder was deleted on its way was stored at the top of the vault, over a file of its name there. And on a
phone the list of uploads lay over the buttons of the question, and of every other dialog.

The page's own code, case by case: test_upload_guards_driven.py and test_upload_tray_controls.py. The server's answers:
test_api_an_upload_into_a_folder_that_is_gone.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from test_id_scope_enforcement import _file_id, _mkfolder, _upload
from test_ui_vault_origin import _login

pytestmark = pytest.mark.ui

ROWS = "#vault-files-table-body"
QUESTION = "#upload-conflict-modal"
ACTIVE = re.compile(r"\bactive\b")
SKINS = pytest.mark.parametrize("skin", ["v2", "v1"])
DRAWN = "(n) => Promise.all(n.getAnimations({ subtree: true }).map((a) => a.finished.catch(() => {})))"


def _pick(name, content=b"new"):
    return {"name": name, "mimeType": "text/plain", "buffer": content}


@pytest.fixture
def opened(admin, request, page: Page):
    """A vault with a.txt and b.txt at its top, open on the page of a person who may replace them; ``opened(skin)``."""
    vault = admin.create_vault()["id"]
    request.addfinalizer(lambda: admin.delete_vault(vault))
    person = admin.create_user(role="user")
    request.addfinalizer(lambda: admin.delete_user(person["id"]))
    given = admin.post(f"/vaults/{vault}/permissions", json={"user_id": person["id"], "level": "delete"})
    assert given.status_code in (200, 201), given.text
    for name in ("a.txt", "b.txt"):
        _upload(admin, vault, name, content=b"the old " + name.encode())

    def open_it(skin):
        page.set_viewport_size({"width": 1280, "height": 850})
        page.add_init_script(f"localStorage.setItem('ui', '{skin}')")
        page.goto("/")
        _login(page, person["_username"], person["_password"])
        # A sign-in may load the page once more, and that one still goes to the page it was on last when it is drawn.
        page.wait_for_load_state("networkidle")
        page.evaluate("(id) => { openVault(id); }", vault)
        expect(page.locator(ROWS).get_by_text("a.txt", exact=True)).to_be_visible(timeout=20000)
        return vault

    return open_it


def _content(admin, vault, name, folder=None):
    found = _file_id(admin, vault, name, folder_id=folder)
    return admin.get(f"/vaults/{vault}/files/{found}/download").content


def _row(page: Page, name):
    return page.locator("#upload-tray .up-row", has_text=name)


def _asked_about(page: Page, name):
    expect(page.locator(QUESTION)).to_have_class(ACTIVE, timeout=8000)
    expect(page.locator("#uc-name")).to_have_text(name)


@SKINS
@pytest.mark.parametrize("how", ["Escape", "beside", "the X"])
def test_a_question_that_is_closed_skips_its_file_alone(page: Page, admin, opened, how, skin):
    vault = opened(skin)
    page.set_input_files("#file-upload-input", files=[_pick("a.txt"), _pick("free.txt"), _pick("free2.txt")])
    _asked_about(page, "a.txt")
    if how == "Escape":
        page.keyboard.press("Escape")
    elif how == "beside":
        page.wait_for_function("(id) => document.elementFromPoint(8, 8).id === id", arg=QUESTION[1:])    # it is drawn
        page.mouse.click(8, 8)
    else:
        page.locator(f"{QUESTION} .modal-close").click()
    expect(page.locator(QUESTION)).not_to_have_class(ACTIVE)
    for name in ("free.txt", "free2.txt"):
        expect(page.locator(ROWS).get_by_text(name, exact=True)).to_be_visible(timeout=20000)
    skipped = _row(page, "a.txt")
    expect(skipped.locator(".up-sub")).to_have_text("Skipped, not uploaded")
    assert skipped.locator("button").count() == 1, "a skipped file has nothing to resume or pause"

    # A later question is its own: its answer replaces its file, and the skipped one keeps what it held.
    page.set_input_files("#file-upload-input", files=[_pick("b.txt")])
    _asked_about(page, "b.txt")
    page.locator(f'{QUESTION} input[name="uc-action"][value="overwrite"]').check(force=True)
    page.click("#uc-confirm")
    expect(_row(page, "b.txt")).to_contain_text("Done", timeout=20000)
    assert _content(admin, vault, "b.txt") == b"new"
    assert _content(admin, vault, "a.txt") == b"the old a.txt", "the answer for b.txt replaced a.txt too"
    skipped.get_by_role("button", name="Remove from the list").click()
    expect(skipped).to_have_count(0)


@SKINS
def test_files_dropped_while_the_question_is_open_wait_for_their_own(page: Page, admin, opened, skin):
    vault = opened(skin)
    page.evaluate("""() => { const file = (name) => new File(['new'], name, { type: 'text/plain' });
        window.drops = [uploadFiles([file('a.txt')]), uploadFiles([file('b.txt'), file('free.txt')])]; }""")
    _asked_about(page, "a.txt")
    page.wait_for_timeout(500)
    _asked_about(page, "a.txt")
    page.locator(f'{QUESTION} input[name="uc-action"][value="overwrite"]').check(force=True)
    page.click("#uc-confirm")
    _asked_about(page, "b.txt")                                  # its own question, with no answer chosen before
    expect(page.locator(f'{QUESTION} input[name="uc-action"]:checked')).to_have_value("autorename")
    page.click("#uc-skip")
    assert page.evaluate("async () => Promise.all(window.drops)") == [1, 1]
    expect(page.locator(ROWS).get_by_text("free.txt", exact=True)).to_be_visible(timeout=20000)
    expect(_row(page, "b.txt").locator(".up-sub")).to_have_text("Skipped, not uploaded")
    page.wait_for_function("() => ![...uploadManager.items.values()].some((it) => it.status === 'uploading' "
                           "|| it.status === 'completing')", timeout=20000)
    assert _content(admin, vault, "a.txt") == b"new" and _content(admin, vault, "b.txt") == b"the old b.txt"


COVERED = """(within) => [...document.querySelectorAll(within)].filter((b) => b.offsetParent).map((b) => {
    b.scrollIntoView({ block: 'nearest' });
    const r = b.getBoundingClientRect(), top = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
    return [b.getAttribute('aria-label') || b.textContent.trim(), !b.contains(top)]; })"""
TRAY = "#upload-tray button"


def _free(page: Page, within, buttons):
    """Each of the ``buttons`` found by ``within`` takes a press at its middle."""
    found = page.evaluate(COVERED, within)
    assert set(buttons) <= {name for name, _ in found}, found
    assert [name for name, covered in found if covered] == [], "something lies over them"


@SKINS
@pytest.mark.parametrize("size", [(390, 844), (320, 640)], ids=lambda s: f"{s[0]}x{s[1]}")
def test_the_list_of_uploads_covers_no_button_of_a_dialog(page: Page, opened, skin, size):
    opened(skin)
    page.set_viewport_size({"width": size[0], "height": size[1]})
    page.route("**/uploads/*/chunks/*", lambda route: None)                     # on their way for as long as this takes
    page.set_input_files("#file-upload-input", files=[_pick(f"{n}.txt") for n in ("one", "two", "three")])
    expect(page.locator(".up-tray-head")).to_contain_text("3 active", timeout=20000)
    controls = ("Clear finished", "Pause")
    _free(page, TRAY, controls)

    page.set_input_files("#file-upload-input", files=[_pick("a.txt")])
    _asked_about(page, "a.txt")
    page.locator(f"{QUESTION} .modal-content").evaluate(DRAWN)
    _free(page, f"{QUESTION} button", ("Close", "Skip this file", "Upload"))
    page.click("#uc-skip")
    expect(page.locator(QUESTION)).not_to_have_class(ACTIVE)
    _free(page, TRAY, controls)

    page.click("#profile-btn")
    page.click("#settings-btn")
    account = page.locator("#user-settings-modal")
    expect(account).to_have_class(ACTIVE)
    account.locator(".modal-content").evaluate(DRAWN)
    _free(page, "#user-settings-modal :is(.modal-footer button, .modal-close)", ("Close", "Save details"))
    page.evaluate("() => showToast('Something was saved', 'success')")
    toast = page.locator(".toast", has_text="Something was saved")
    expect(toast).to_be_visible()
    toast.evaluate(DRAWN)
    assert toast.evaluate("""(t) => { const r = t.getBoundingClientRect();
        return t.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)); }""")
    page.click("#us-close")
    expect(account).not_to_have_class(ACTIVE)
    _free(page, TRAY, controls)


@SKINS
def test_a_file_whose_folder_goes_on_its_way_can_go_into_the_open_one(page: Page, admin, opened, skin):
    vault = opened(skin)
    folder = _mkfolder(admin, vault, "Plans")
    page.evaluate("() => loadVaultFiles()")
    page.locator(ROWS).get_by_text("Plans", exact=True).click()
    expect(page.locator("#vault-breadcrumb .breadcrumb-item")).to_have_count(2, timeout=15000)

    def last_request(route):
        assert admin.post(f"/vaults/{vault}/folders/{folder}/delete").status_code == 200
        route.continue_()

    page.route("**/uploads/*/complete", last_request, times=1)
    page.set_input_files("#file-upload-input", files=[_pick("a.txt", b"for the folder")])
    row = _row(page, "a.txt")
    expect(row.locator(".up-error")).to_have_text(
        "The folder this file was going into was deleted or moved before the file was stored. Nothing has been stored. "
        "To put it in the folder that is open, press Upload here.", timeout=20000)
    assert _content(admin, vault, "a.txt") == b"the old a.txt", "the file for the folder replaced the one at the top"
    expect(page.locator(ROWS).get_by_text("b.txt", exact=True)).to_be_visible(timeout=20000)      # back at the top
    box = row.bounding_box()
    offer = row.get_by_role("button", name="Upload here")
    inner = offer.bounding_box()
    assert inner["x"] >= box["x"] and inner["x"] + inner["width"] <= box["x"] + box["width"] + 1, (inner, box)

    offer.click()                                                # the name is taken at the top: asked, as always
    _asked_about(page, "a.txt")
    page.keyboard.press("Escape")
    expect(row.get_by_role("button", name="Upload here")).to_be_visible()                # nothing is lost by a no
    row.get_by_role("button", name="Upload here").click()
    _asked_about(page, "a.txt")
    page.click("#uc-confirm")                                    # keep both
    expect(page.locator(ROWS).get_by_text("a - 1.txt", exact=True)).to_be_visible(timeout=20000)
    expect(page.get_by_role("button", name="Upload here")).to_have_count(0)
    assert _content(admin, vault, "a - 1.txt") == b"for the folder"
    assert _content(admin, vault, "a.txt") == b"the old a.txt"
