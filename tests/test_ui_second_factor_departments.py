"""UI: Settings, Security names the departments whose members must use a second factor.

The server has held such a rule since second factors came, and no page could set it. An administrator picks the
departments with the picker the SFTP rule has, by keyboard or pointer, on a desktop and on a phone. A member of a
chosen one is then asked to set a second factor up at the next sign-in, the department cannot be deleted while it is
chosen, and the refusal names the setting as the page does.
"""
import pytest
import requests
from playwright.sync_api import Page, expect

from _settings_ui import open_settings, open_settings_page
from _sf_helpers import enrolled_admin, step_up_receipt
from conftest import BASE_URL, unique

pytestmark = pytest.mark.ui

PICKER = "#mfa-required-group-picker"
LOOKS = [("v1", "light", 1280), ("v1", "dark", 375), ("v2", "dark", 1280), ("v2", "light", 375)]


@pytest.fixture
def people(admin):
    """An administrator who opens Settings, with a second factor of their own (a change of these rules asks for it), a
    department, one person in it, and how the rule is set without the page."""
    boss, client, _secret, codes = enrolled_admin(admin)
    boss["_codes"] = codes
    member = admin.create_user(role="user")
    group = admin.post("/groups", json={"name": unique("harbour")}).json()
    admin.post(f"/groups/{group['id']}/members", json={"user_ids": [member["id"]]}).raise_for_status()

    def rule(ids):
        receipt = step_up_receipt(client, action="account.second_factor", recovery_codes=codes)
        client.put("/settings", json={"mfa_required_group_ids": ids},
                   headers={"X-Second-Factor": receipt}).raise_for_status()

    yield boss, member, group, rule
    if admin.get("/settings").json().get("mfa_required_group_ids"):
        rule([])
    admin.delete(f"/groups/{group['id']}").raise_for_status()
    for person in (boss, member):
        admin.delete_user(person["id"])


def _open(page: Page, who, skin, theme, width):
    page.set_viewport_size({"width": width, "height": 812})
    page.goto("/")
    page.evaluate("([ui, theme]) => { localStorage.setItem('ui', ui); localStorage.setItem('theme', theme); }",
                  [skin, theme])
    page.reload()
    page.fill("#username", who["_username"])
    page.fill("#password", who["_password"])
    page.click("#login-form button[type=submit]")
    page.get_by_role("button", name="Use a recovery code instead").click()
    page.fill("#sf-code-input", who["_codes"].pop(0))
    page.click("#login-second-factor button")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    open_settings(page)
    _security(page)


def _security(page: Page):
    expect(page.locator("#save-all-settings-btn")).to_have_attribute("data-settings-ready", "true", timeout=15000)
    open_settings_page(page, "security")


def _save(page: Page, who):
    page.click("#save-mfa-policy-btn")
    asked = page.locator("#stepup-modal.active")
    expect(asked).to_be_visible(timeout=10000)
    asked.get_by_role("button", name="Use a recovery code instead").click()
    page.fill("#stepup-code-input", who["_codes"].pop(0))
    asked.get_by_role("button", name="Confirm").click()
    expect(page.locator("#mfa-policy-msg")).to_have_text("MFA policy saved.", timeout=10000)


def _asked_to_set_one_up(person) -> bool:
    answer = requests.post(f"{BASE_URL}/auth/login", timeout=30,
                           json={"username": person["_username"], "password": person["_password"]})
    assert answer.status_code == 200, answer.text
    return answer.json().get("enrollment_required") is True


@pytest.mark.parametrize("skin, theme, width", LOOKS)
def test_a_department_is_chosen_and_taken_out_again(page: Page, admin, people, skin, theme, width):
    boss, member, group, _rule = people
    assert not _asked_to_set_one_up(member)
    _open(page, boss, skin, theme, width)
    picker = page.locator(PICKER)
    expect(picker).to_contain_text("No department is chosen.")
    chosen, choice = picker.locator(".chip", has_text=group["name"]), picker.get_by_label("Add a department")

    choice.focus()
    choice.select_option(group["id"])
    expect(chosen).to_be_visible()
    expect(picker.locator(".mfa-group-add, .chip-remove").first).to_be_visible()
    # The keyboard's place is kept: on the list, or on a chosen department's button when every one is chosen.
    assert page.evaluate("(p) => document.querySelector(p).contains(document.activeElement)", PICKER)
    box = picker.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= width, box
    assert page.evaluate("() => document.documentElement.scrollWidth") <= width
    assert admin.get("/settings").json().get("mfa_required_group_ids", []) == []            # not before it is saved
    _save(page, boss)
    assert admin.get("/settings").json()["mfa_required_group_ids"] == [group["id"]]
    assert _asked_to_set_one_up(member) and not _asked_to_set_one_up(boss)

    refused = admin.delete(f"/groups/{group['id']}")
    assert refused.status_code == 409 and "Departments that must use a second factor" in refused.text, refused.text

    page.reload()                                                       # the page comes back to Settings
    _security(page)
    expect(chosen).to_be_visible(timeout=10000)
    chosen.get_by_role("button", name=f"Remove {group['name']}").focus()
    page.keyboard.press("Enter")
    expect(chosen).to_have_count(0)
    _save(page, boss)
    assert admin.get("/settings").json()["mfa_required_group_ids"] == []
    assert not _asked_to_set_one_up(member)


@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_the_arrow_keys_only_show_a_department_and_enter_adds_it(page: Page, admin, people, skin):
    """On a closed list every press of an arrow key is a choice to the browser: each department on the way was added."""
    boss, _member, group, _rule = people
    _open(page, boss, skin, "light", 1280)
    picker = page.locator(PICKER)
    choice, chips = picker.get_by_label("Add a department"), picker.locator(".chip")
    choice.focus()
    page.keyboard.press("ArrowDown")
    expect(picker.get_by_role("status")).to_have_text("Press Enter to add it.")
    assert choice.input_value() != ""
    expect(chips).to_have_count(0)
    names = choice.evaluate("(el) => [...el.options].map((o) => o.textContent)")
    for _ in range(names.index(group["name"]) - 1):
        page.keyboard.press("ArrowDown")
    expect(chips).to_have_count(0)
    page.keyboard.press("Enter")
    expect(chips).to_have_text([group["name"]])
    expect(picker.get_by_role("status")).to_have_text("") if choice.count() else None
    # Left without Enter, the list shows nothing that was not added.
    if choice.count():
        page.keyboard.press("ArrowDown")
        page.keyboard.press("Tab")
        expect(choice).to_have_value("")
        expect(chips).to_have_count(1)


def test_without_the_list_of_departments_the_choice_is_shown_and_stays(page: Page, admin, people):
    boss, _member, group, rule = people
    rule([group["id"]])
    page.route("**/groups", lambda route: route.fulfill(status=503, json={"detail": "Busy."}))
    _open(page, boss, "v2", "light", 1280)
    picker = page.locator(PICKER)
    expect(picker).to_contain_text("Department list unavailable", timeout=10000)
    expect(picker.locator("select, button")).to_have_count(0)
    page.click("#save-mfa-policy-btn")
    expect(page.locator("#mfa-policy-msg")).to_contain_text("Nothing was changed")
    assert admin.get("/settings").json()["mfa_required_group_ids"] == [group["id"]]
