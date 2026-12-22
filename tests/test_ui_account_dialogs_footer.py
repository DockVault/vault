"""The buttons of the account menu's dialogs, in real browsers: "Who can find me" has Save beside Close in the dialog's
footer, both of one height, as every other dialog that saves; what came of a save is said beside them. Contacts and
My plan have nothing to save as a whole, so Close stands alone in theirs, and Contacts' own button lines up with the
field it sends.
"""
import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_account_menu

pytestmark = pytest.mark.ui

SKINS = pytest.mark.parametrize("skin", ["v1", "v2"])
SIZES = pytest.mark.parametrize("size", [(1280, 800), (375, 812)], ids=["desktop", "phone"])


@pytest.fixture
def person(admin):
    p = admin.create_user(role="user")
    yield p
    admin.delete_user(p["id"])


def _open(page: Page, person, skin, size, item):
    page.emulate_media(reduced_motion="reduce")
    page.set_viewport_size({"width": size[0], "height": size[1]})
    page.add_init_script(f"if (!localStorage.getItem('ui')) localStorage.setItem('ui', '{skin}');")
    page.goto("/")
    page.fill("#username", person["_username"])
    page.fill("#password", person["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    expect(page.locator(item)).to_have_js_property("hidden", False, timeout=15000)
    open_account_menu(page)
    page.click(item)


def _names(buttons):
    return [b.inner_text().strip() for b in buttons.all()]


@SKINS
@SIZES
def test_save_stands_beside_close_and_says_what_came_of_it(page: Page, person, skin, size):
    _open(page, person, skin, size, "#find-me-btn")
    dialog = page.get_by_role("dialog", name="Who can find me")
    expect(dialog.locator("#privacy-findable")).to_be_visible(timeout=10000)
    footer = dialog.locator(".modal-footer")
    assert _names(footer.locator("button")) == ["Close", "Save"]
    expect(dialog.locator(".modal-body button")).to_have_count(0)
    close, save = (footer.get_by_role("button", name=n, exact=True).bounding_box() for n in ("Close", "Save"))
    assert abs(close["height"] - save["height"]) < 1 and abs(close["y"] - save["y"]) < 1, (close, save)
    assert 0 < save["x"] - (close["x"] + close["width"]) <= 24, (close, save)
    # In reach at once, however long the page is above them.
    whole = dialog.locator(".modal-content").bounding_box()
    assert save["y"] + save["height"] <= min(whole["y"] + whole["height"], size[1]), (whole, save)
    assert save["y"] >= whole["y"], (whole, save)

    # The status is beside them, over neither, and the buttons stay where they were while it changes.
    switch = dialog.locator("#privacy-findable")
    switch.set_checked(not switch.is_checked())
    footer.get_by_role("button", name="Save", exact=True).click()
    status = footer.get_by_role("status")
    expect(status).to_have_text("Saved.")
    said = status.bounding_box()
    after = footer.get_by_role("button", name="Close", exact=True).bounding_box()
    assert abs(after["x"] - close["x"]) < 1, (close, after)
    assert said["x"] + said["width"] <= after["x"] + 1 or said["y"] + said["height"] <= after["y"] + 1, (said, after)
    whole = dialog.locator(".modal-content").bounding_box()
    assert whole["x"] >= 0 and whole["x"] + whole["width"] <= size[0], whole

    # A long reason wraps beside or above the buttons and pushes nothing off the dialog.
    page.route("**/account/privacy", lambda route: route.fulfill(
        status=409, content_type="application/json",
        body='{"detail": "An administrator has set who may be found here, so this choice cannot be changed now."}')
        if route.request.method == "PUT" else route.continue_())
    switch.set_checked(not switch.is_checked())
    footer.get_by_role("button", name="Save", exact=True).click()
    expect(status).to_contain_text("Not saved: ")
    foot, save = footer.bounding_box(), footer.get_by_role("button", name="Save", exact=True).bounding_box()
    assert save["x"] + save["width"] <= foot["x"] + foot["width"], (foot, save)
    assert footer.evaluate("(f) => f.scrollWidth <= f.clientWidth")

    # While the page is read again, Close may have the focus: it keeps it.
    page.unroute("**/account/privacy")
    held = []
    page.route("**/account/privacy", lambda route: held.append(route))
    page.evaluate("() => { AccountPages.openPrivacy(); }")
    footer.get_by_role("button", name="Close", exact=True).focus()
    page.wait_for_timeout(300)
    assert len(held) == 1, held
    held[0].continue_()
    page.unroute("**/account/privacy")
    expect(footer.get_by_role("button", name="Save", exact=True)).to_be_visible(timeout=10000)
    expect(footer.get_by_role("button", name="Close", exact=True)).to_be_focused()

    # Opened again, the footer is made once: no second Save, no old words.
    footer.get_by_role("button", name="Close", exact=True).click()
    expect(dialog).to_be_hidden()
    open_account_menu(page)
    page.click("#find-me-btn")
    expect(dialog.locator("#privacy-findable")).to_be_visible(timeout=10000)
    assert _names(footer.locator("button")) == ["Close", "Save"]
    expect(footer.get_by_role("status")).to_have_text("")


def test_nothing_to_save_leaves_close_alone(page: Page, person):
    page.route("**/account/privacy", lambda route: route.abort())
    _open(page, person, "v2", (1280, 800), "#find-me-btn")
    dialog = page.get_by_role("dialog", name="Who can find me")
    expect(dialog.locator(".modal-body")).to_contain_text("could not be loaded")
    assert _names(dialog.locator(".modal-footer button")) == ["Close"]


@SKINS
def test_the_other_dialogs_of_the_menu(page: Page, person, skin):
    _open(page, person, skin, (1280, 800), "#contacts-btn")
    contacts = page.get_by_role("dialog", name="Contacts")
    expect(contacts).to_be_visible()
    assert _names(contacts.locator(".modal-footer button")) == ["Close"]
    # Read together: the list of contacts, which comes later, moves both.
    field, send = page.evaluate("""() => ['input', 'button'].map((tag) => {
        const r = document.querySelector('#contacts-modal .contact-ask ' + tag).getBoundingClientRect();
        return [r.top, r.bottom];
    })""")
    assert abs(field[0] - send[0]) < 1 and abs(field[1] - send[1]) < 1, (field, send)
