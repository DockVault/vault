"""The web app offers temporary credentials exactly where the deployment makes them (GET /features: temp_credentials).

On a personal deployment none are offered: the sidebar item, the dashboard card, the quick action and Generate are
hidden, and the page reached anyway (a link, a script) shows one sentence, never the Generate dialog; nothing asks
the server for a credential or a list. On a standard deployment, with or without SFTP, they are offered as before,
and the dialog that shows a new credential is as it always was where the deployment runs SFTP (GET /health); where
it runs none, the SFTP lines go and the web address to sign in at is given (not on the administration's own page).
Each test runs on the kind of stack it is about and skips on the other.
"""
import pytest
import requests
from playwright.sync_api import Page, expect

from _sf_helpers import confirm_a_credential_made_in_the_page
from conftest import BASE_URL
from test_ui_personal_profile import host, person, sign_in  # noqa: F401

pytestmark = pytest.mark.ui

SENTENCE = "Temporary credentials are not offered on this deployment."


def _public(path):
    try:
        return requests.get(f"{BASE_URL}{path}", timeout=10, verify=False).json()
    except Exception as exc:  # noqa: BLE001 -- no stack: nothing to run against
        pytest.skip(f"no vault answers at {BASE_URL}: {type(exc).__name__}")


def _offered():
    offered = (_public("/features").get("services") or {}).get("temp_credentials")
    assert isinstance(offered, bool), "GET /features says whether temporary credentials are offered"
    return offered


def _answer_in(page: Page, offered: bool):
    said = "true" if offered else "false"
    page.wait_for_function(f"() => typeof tempCredsOffered !== 'undefined' && tempCredsOffered === {said}",
                           timeout=15000)


def test_a_personal_deployment_offers_no_way_in_to_temporary_credentials(page: Page, person):
    if _offered():
        pytest.skip("the vault under test offers temporary credentials (not DEPLOYMENT_PROFILE=personal)")
    asked = []
    page.on("request", lambda req: asked.append(req.url))
    name, password = person()
    sign_in(page, name, password)
    _answer_in(page, False)
    expect(page.locator('.sidebar-item[data-section="temp-creds"]')).to_be_hidden()
    expect(page.locator('.stat-card[data-go="temp-creds"]')).to_be_hidden()
    expect(page.locator("#dashboard-quick-actions .quick-action").first).to_be_attached(timeout=15000)
    expect(page.locator("#qa-temp-cred")).to_have_count(0)

    # A link to the page, or a script that names it: the sentence, no list, no tools, no Generate.
    page.evaluate("navigateToSection('temp-creds')")
    said = page.locator("#temp-creds-not-offered")
    expect(said).to_be_visible(timeout=10000)
    expect(said).to_have_text(SENTENCE)
    expect(page.locator("#temp-creds-section")).to_be_visible()
    expect(page.locator("#generate-temp-creds-btn")).to_be_hidden()
    expect(page.locator("#tc-invalidate-btn")).to_be_hidden()
    # The Generate dialog, asked for by a script: still the sentence, never the dialog.
    page.evaluate("showGenerateTempCreds()")
    expect(page.locator("#generate-temp-creds-modal")).to_be_hidden()
    expect(said).to_be_visible()
    # The sidebar item, clicked by a script while hidden: the same.
    page.evaluate("navigateToSection('dashboard')")
    page.evaluate("document.querySelector('.sidebar-item[data-section=\"temp-creds\"]').click()")
    expect(page.locator("#temp-creds-not-offered")).to_be_visible(timeout=10000)
    assert not [u for u in asked if "/auth/temp-credentials" in u or "/temp-creds/" in u], asked


def test_a_standard_deployment_still_offers_them_and_says_where_to_sign_in(page: Page, admin_creds):
    if not _offered():
        pytest.skip("the vault under test offers no temporary credentials (a personal deployment)")
    sign_in(page, admin_creds["username"], admin_creds["password"])
    _answer_in(page, True)
    item = page.locator('.sidebar-item[data-section="temp-creds"]')
    expect(item).to_be_visible()
    expect(page.locator('.stat-card[data-go="temp-creds"]')).to_be_visible()
    item.click()
    expect(page.locator("#temp-creds-section")).to_be_visible()
    expect(page.locator("#temp-creds-not-offered")).to_have_count(0)
    page.click("#generate-temp-creds-btn")
    expect(page.locator("#generate-temp-creds-modal")).to_be_visible(timeout=8000)
    page.click("#generate-temp-creds-form button[type=submit]")
    confirm_a_credential_made_in_the_page(page, admin_creds["username"], admin_creds["password"])
    modal = page.locator("#temp-creds-modal")
    expect(modal).to_be_visible(timeout=10000)
    web = modal.locator("#tc-web-sign-in")
    command = modal.locator(".cred-field", has_text="SFTP command")
    if _public("/health").get("sftp") == "disabled":
        expect(command).to_be_hidden()   # the command could not connect here
        if page.evaluate("pageSurface") == "admin":
            expect(web).to_have_count(0)   # no temporary credential signs in on the administration's own page
        else:
            expect(web).to_be_visible()
            expect(web.locator("input")).to_have_value(page.evaluate("window.location.origin"))
    else:
        expect(command).to_be_visible()   # the dialog as it always was: no web address
        expect(web).to_have_count(0)
    page.click("#close-temp-creds-modal")
    expect(modal).to_have_count(0)
