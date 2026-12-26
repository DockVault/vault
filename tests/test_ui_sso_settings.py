"""Settings -> Sign-in -> Single sign-on in the browser (static/js/settings-sso.js), against the running vault: an
administrator adds a provider from a preset and finds the addresses to copy, fills in its connection with their
password, reads the server's sentence when a save or a turning-on is refused, runs a test sign-in and reads what
came back, sets who may sign in, and removes the provider.

The provider itself is stood in for (a page of the vault's own address that sends the browser back as the callback
would); everything an administrator saves goes to the running vault, under its real step-up.

Needs a stack with an address a provider can send a browser back to (ALLOWED_HOSTS naming the address the test
opens)."""
import re

import pytest
from playwright.sync_api import Page, expect

from _sf_helpers import confirm_with_the_password
from conftest import BASE_URL, ApiClient, personal, unique
from test_ui_sso_sign_in import kept_in

pytestmark = pytest.mark.ui

ISSUER = "https://login.example.org/realms/staff"
ACTION = "admin.auth_policy.write"


def _receipt(admin, boss):
    r = admin.post("/auth/second-factor/step-up", json={"action": ACTION, "password": boss["password"]})
    assert r.status_code == 200, r.text
    return {"X-Second-Factor": r.json()["receipt"]}


def _remove_by_api(admin, boss, name):
    """Take the test's provider away whatever state the test left it in."""
    for row in admin.get("/admin/sso/providers").json().get("providers", []):
        if row["name"] != name:
            continue
        if row["state"] == "enabled":
            admin.post(f"/admin/sso/providers/{row['id']}/state", json={"state": "disabled"},
                       headers=_receipt(admin, boss))
        admin.delete(f"/admin/sso/providers/{row['id']}", headers=_receipt(admin, boss))


@pytest.fixture(autouse=True)
def _no_route_outlives_its_test(page: Page):
    yield
    page.unroute_all(behavior="ignoreErrors")


@pytest.fixture
def boss(admin, base_url):
    """An administrator of the test's own: every change here asks the step-up, whose budget is kept per account, so
    the tests of this file do not spend the stack administrator's (nor each other's)."""
    made = admin.create_user(role="admin")
    yield {"username": made["_username"], "password": made["_password"]}
    admin.delete_user(made["id"])


@pytest.fixture
def provider_name(boss, base_url):
    name = unique("idp")
    yield name
    client = ApiClient(base_url)
    client.login(boss["username"], boss["password"])
    _remove_by_api(client, boss, name)


def _open(page: Page, boss):
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", boss["username"])
    page.fill("#password", boss["password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.evaluate("() => document.querySelector('.sidebar-item[data-section=\"settings\"]').click()")
    expect(page.locator("#settings-section")).to_be_visible(timeout=10000)
    page.locator('#sidebar .sidebar-settings-item[data-tab="signin"]').click()
    expect(page.locator("#signin-sso-card")).to_be_visible(timeout=10000)
    line = page.locator("#signin-sso-address")
    expect(line).to_be_visible(timeout=10000)
    if "No provider can be tested" in (line.text_content() or ""):
        pytest.skip("this stack has no address a provider can send a browser back to (ALLOWED_HOSTS)")


def _with_the_password(page: Page, boss):
    confirm_with_the_password(page, boss["username"], boss["password"])
    expect(page.locator("#stepup-modal.active")).to_be_hidden(timeout=10000)


def _add(page: Page, boss, name, preset="keycloak"):
    page.click("#signin-sso-add")
    expect(page.locator("#sso-provider-modal.active")).to_be_visible(timeout=8000)
    expect(page.locator("#sso-provider-modal .modal-close")).to_have_text("×")      # the close sign, not two wrong characters
    page.select_option("#sso-new-preset", preset)
    page.fill("#sso-new-name", name)
    page.click("#sso-new-add")
    _with_the_password(page, boss)
    expect(page.locator("#sso-provider-state")).to_have_text("Draft", timeout=10000)


def _fill_connection(page: Page, boss):
    page.fill("#sso-issuer", ISSUER)
    page.fill("#sso-client-id", "vault-client")
    page.fill("#sso-client-secret", "s3cret-value")
    page.click("#sso-save")
    _with_the_password(page, boss)
    expect(page.locator("#sso-provider-state")).to_have_text("Off · not tested", timeout=10000)


def _a_test_can_come_back(page: Page) -> bool:
    """Whether this deployment can bring a test sign-in back to the page: always, but for an administration on demand
    that names no address of its own. There the button may not be used, and the page says which setting is missing."""
    why = page.locator("#sso-test-why-not")
    if not personal() or why.count() == 0:
        expect(page.locator("#sso-test")).to_be_enabled()
        return True
    expect(why).to_contain_text("ADMIN_SURFACE_URL")
    expect(page.locator("#sso-test")).to_be_disabled()
    return False


def test_an_administrator_adds_a_provider_and_finds_its_addresses(page: Page, boss, provider_name):
    errors = []
    page.on("pageerror", kept_in(errors))
    _open(page, boss)
    # The vault's web address, where this page is opened but for an administration with an address of its own.
    origin = BASE_URL if personal() else page.evaluate("() => location.origin")
    expect(page.locator("#signin-sso-address")).to_contain_text("Providers send people back to " + origin)
    # The kind names the provider until the administrator types a name of their own.
    page.click("#signin-sso-add")
    page.select_option("#sso-new-preset", "entra")
    expect(page.locator("#sso-new-name")).to_have_value("Microsoft Entra ID")
    page.keyboard.press("Escape")
    expect(page.locator("#sso-provider-modal.active")).to_have_count(0)
    _add(page, boss, provider_name)
    # The draft has its addresses before anything else is typed, on the vault's own address.
    redirect = page.input_value("#sso-redirect-uri")
    assert re.fullmatch(re.escape(origin) + r"/auth/sso/[0-9a-f-]{36}/callback", redirect), redirect
    assert page.input_value("#sso-logout-uri") == redirect.replace("/callback", "/backchannel-logout")
    assert page.input_value("#sso-sign-in-link") == origin + "/?sso=" + redirect.split("/")[-2]
    expect(page.locator("#sso-icon")).to_have_value("keycloak")
    expect(page.locator("#sso-test")).to_be_disabled()            # nothing to test yet
    expect(page.locator("#sso-remove")).to_be_visible()
    # The list behind the dialog has it, in words.
    row = page.locator(f'#signin-sso-providers .sso-provider-row:has-text("{provider_name}")')
    expect(row.locator(".sso-provider-status")).to_have_text("Draft")
    expect(row).to_contain_text("0 linked accounts")
    assert errors == [], errors


def test_the_connection_is_saved_with_the_password_and_the_secret_is_never_shown_again(page: Page, boss,
                                                                                     provider_name):
    _open(page, boss)
    _add(page, boss, provider_name)
    # A value the server refuses is said in its words, by the field's name, and asks for no password.
    page.fill("#sso-issuer", "http://plain.example.org")
    page.click("#sso-save")
    said = page.locator("#sso-page-connection .sso-said")
    expect(said).to_have_text("Issuer: The endpoint must use https.", timeout=10000)
    expect(said).to_have_attribute("role", "alert")
    expect(page.locator("#stepup-modal.active")).to_have_count(0)
    _fill_connection(page, boss)
    expect(page.locator("#sso-client-secret")).to_have_value("")
    expect(page.locator("#sso-client-secret")).to_have_attribute("placeholder", "Stored. Type a new one to replace it.")
    assert "s3cret-value" not in page.content()
    _a_test_can_come_back(page)
    # Saving with nothing changed says so and asks for nothing.
    page.click("#sso-save")
    expect(page.locator("#sso-page-connection .sso-said")).to_have_text("Nothing was changed.")
    expect(page.locator("#stepup-modal.active")).to_have_count(0)
    # It holds after a reload, the secret still out of sight.
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.evaluate("() => document.querySelector('.sidebar-item[data-section=\"settings\"]').click()")
    page.locator('#sidebar .sidebar-settings-item[data-tab="signin"]').click()
    row = page.locator(f'#signin-sso-providers .sso-provider-row:has-text("{provider_name}")')
    expect(row.locator(".sso-provider-status")).to_have_text("Off · not tested", timeout=10000)
    expect(row).to_contain_text(ISSUER)
    row.get_by_role("button", name="Open").click()
    expect(page.locator("#sso-issuer")).to_have_value(ISSUER, timeout=10000)
    expect(page.locator("#sso-client-secret")).to_have_value("")
    assert "s3cret-value" not in page.content()


def test_a_provider_is_not_turned_on_before_a_test_sign_in_passed(page: Page, boss, provider_name):
    _open(page, boss)
    _add(page, boss, provider_name)
    _fill_connection(page, boss)
    page.click("#sso-toggle")
    toast = page.locator(".toast", has_text="Run a test sign-in first")
    expect(toast).to_be_visible(timeout=10000)
    expect(page.locator("#stepup-modal.active")).to_have_count(0)        # refused before anything is asked
    expect(page.locator("#sso-provider-state")).to_have_text("Off · not tested")
    expect(page.locator("#sso-toggle")).to_have_text("Turn on")


def test_a_test_sign_in_leaves_for_the_provider_and_comes_back_with_what_it_sent(page: Page, boss, provider_name):
    _open(page, boss)
    _add(page, boss, provider_name)
    _fill_connection(page, boss)
    if not _a_test_can_come_back(page):
        pytest.skip("this deployment's administration names no address of its own (ADMIN_SURFACE_URL)")
    here = page.evaluate("() => location.origin")
    summary = {"outcome": "ok", "at": "2026-11-20T10:00:00Z", "tester": boss["username"],
               "claim_names": ["email", "groups", "sub"], "auth_time_present": True, "amr": ["pwd", "mfa"],
               "acr": None, "email_verified": True, "email_present": True, "groups": ["staff", "vault-admins"],
               "subject_length": 36, "mfa_trusted": False, "restriction": "passes",
               "would": "refuse: no account is linked to this identity, and none would be made or linked"}
    sent = {}

    def start(route):
        sent["start"] = route.request.post_data_json or {}
        route.fulfill(status=200, json={"authorization_url": f"{here}/__provider/authorize", "expires_in": 600})
    page.route("**/admin/sso/providers/*/test/start", start)
    page.route("**/__provider/authorize*", lambda route: route.fulfill(
        status=200, content_type="text/html",
        body=f"<!doctype html><script>location.replace('{here}/#sso-test=test-code')</script>"))

    def finish(route):
        sent["finish"] = route.request.post_data_json or {}
        route.fulfill(status=200, json={"tested": True, "summary": summary})
    page.route("**/admin/sso/providers/*/test/finish", finish)

    def tested(route):
        if route.request.method != "GET":
            route.continue_()
            return
        response = route.fetch()
        body = response.json()
        body["provider"]["last_test"] = summary
        body["provider"]["tested"] = True
        route.fulfill(response=response, json=body)
    page.route(re.compile(r".*/admin/sso/providers/[0-9a-f-]{36}$"), tested)
    page.click("#sso-test")
    # Back from the provider: the Sign-in settings are open on the provider, with what it sent.
    box = page.locator("#sso-test-summary")
    expect(box).to_be_visible(timeout=20000)
    expect(box).to_contain_text("The last test sign-in passed (" + boss["username"] + ").")
    expect(box).to_contain_text("What the vault would do with this person: refuse: no account is linked")
    expect(box).to_contain_text("Email address: sent, verified by the provider.")
    expect(box).to_contain_text("Second factor at the provider: amr pwd, mfa (does not count here).")
    expect(box).to_contain_text("Groups: staff, vault-admins.")
    expect(page.locator("#sso-provider-state")).to_have_text("Off · tested")
    assert len(sent["start"]["verifier_hash"]) == 64 and sent["finish"]["code"] == "test-code"
    assert sent["finish"]["verifier"] and "#" not in page.url


def test_who_may_sign_in_is_set_on_its_own_page_and_a_rule_the_server_holds_is_said(page: Page, boss,
                                                                                  provider_name, admin):
    _open(page, boss)
    _add(page, boss, provider_name)
    page.locator('.sso-tabs [data-sso-page="access"]').click()
    expect(page.locator("#sso-page-access")).to_be_visible()
    # Accounts at the first sign-in need a provider that says who may sign in: refused, in the server's words.
    page.select_option("#sso-creation", "jit")
    page.click("#sso-save")
    said = page.locator("#sso-page-access .sso-said")
    expect(said).to_contain_text("only for a provider that says who may sign in", timeout=10000)
    expect(page.locator("#stepup-modal.active")).to_have_count(0)
    page.fill("#sso-groups", "Vault Users\nstaff")
    page.click("#sso-save")
    _with_the_password(page, boss)
    expect(page.locator(".toast", has_text="Saved.").first).to_be_visible(timeout=10000)
    expect(page.locator("#sso-creation")).to_have_value("jit", timeout=10000)
    expect(page.locator("#sso-groups")).to_have_value("Vault Users\nstaff")
    saved = next(p for p in admin.get("/admin/sso/providers").json()["providers"] if p["name"] == provider_name)
    assert saved["policy"]["sso_required_groups"] == ["Vault Users", "staff"]
    assert saved["policy"]["sso_account_creation"] == "jit" and saved["policy"]["sso_freshness_days"] == 30
    # The other pages each save their own.
    page.locator('.sso-tabs [data-sso-page="sessions"]').click()
    page.fill("#sso-freshness", "7")
    # Off as shipped, with what it costs said beside it.
    by_itself = page.locator("#sso-quiet")
    expect(by_itself).not_to_be_checked()
    expect(page.locator("#sso-page-sessions")).to_contain_text("It is not for computers people share")
    expect(page.locator("#sso-page-sessions")).to_contain_text("only where the vault trusts the provider's second factor")
    assert saved["policy"]["sso_quiet_sign_in"] is False
    by_itself.check()
    page.click("#sso-save")
    _with_the_password(page, boss)
    expect(page.locator("#sso-page-sessions .sso-said")).to_have_text("", timeout=10000)      # drawn again: saved
    expect(page.locator("#sso-freshness")).to_have_value("7", timeout=10000)
    page.wait_for_load_state("networkidle", timeout=10000)
    saved = next(p for p in admin.get("/admin/sso/providers").json()["providers"] if p["name"] == provider_name)
    assert saved["policy"]["sso_freshness_days"] == 7 and saved["policy"]["sso_required_groups"] == ["Vault Users", "staff"]
    assert saved["policy"]["sso_quiet_sign_in"] is True
    expect(by_itself).to_be_checked()
    # The box cleared and saved: refused in words, and the days stay what they were (never 0, which is no limit).
    page.fill("#sso-freshness", "")
    page.click("#sso-save")
    expect(page.locator("#sso-page-sessions .sso-said")).to_have_text(
        "Days without signing in: Type a whole number from 0 to 365: an empty box is not 0.", timeout=10000)
    saved = next(p for p in admin.get("/admin/sso/providers").json()["providers"] if p["name"] == provider_name)
    assert saved["policy"]["sso_freshness_days"] == 7


def _beside_the_dialog(page: Page):
    page.mouse.click(5, 5)
    page.wait_for_timeout(400)


def test_what_is_typed_on_a_page_of_the_dialog_is_kept_and_the_keyboard_stays_in_its_place(page: Page, boss,
                                                                                        provider_name):
    """The dialog draws a page again whenever another is chosen or one is saved. What was typed on a page and not
    saved is there when the page is shown again, its tab says so meanwhile, a click beside the dialog does not
    throw it away, and the keyboard is on the tab or the button that was used, not lost outside the dialog."""
    _open(page, boss)
    _add(page, boss, provider_name)
    focused = "() => document.activeElement && document.activeElement.id"
    page.fill("#sso-client-id", "typed-and-not-saved")
    # To the next page with the keyboard, as the tabs of a dialog are used.
    page.locator("#sso-tab-connection").focus()
    page.keyboard.press("ArrowRight")
    panel = page.locator("#sso-page-access")
    expect(panel).to_be_visible()
    assert page.evaluate(focused) == "sso-tab-access"
    assert panel.get_attribute("role") == "tabpanel" and panel.get_attribute("aria-labelledby") == "sso-tab-access"
    tab = page.locator("#sso-tab-access")
    assert tab.get_attribute("aria-controls") == "sso-page-access" and tab.get_attribute("aria-selected") == "true"
    assert page.locator("#sso-tab-connection").get_attribute("tabindex") == "-1"
    expect(page.locator("#sso-tab-connection")).to_contain_text("(not saved)")
    # A click beside the dialog closes it only when nothing typed would be lost: a page not on screen holds some.
    _beside_the_dialog(page)
    expect(page.locator("#sso-provider-modal.active")).to_be_visible()
    page.fill("#sso-groups", "staff")
    page.locator('.sso-tabs [data-sso-page="connection"]').click()
    expect(page.locator("#sso-client-id")).to_have_value("typed-and-not-saved")
    assert page.evaluate(focused) == "sso-tab-connection"
    expect(page.locator("#sso-tab-access")).to_contain_text("(not saved)")
    expect(page.locator("#sso-tab-connection")).not_to_contain_text("(not saved)")
    # A page that is saved keeps nothing aside; the other still holds what was typed on it, and the keyboard is on
    # the button that saved.
    page.locator("#sso-tab-access").click()
    expect(page.locator("#sso-groups")).to_have_value("staff")
    page.click("#sso-save")
    _with_the_password(page, boss)
    expect(page.locator(".toast", has_text="Saved.").first).to_be_visible(timeout=10000)
    expect(page.locator("#sso-groups")).to_have_value("staff")
    page.wait_for_function("() => document.activeElement && document.activeElement.id === 'sso-save'", timeout=8000)
    expect(page.locator("#sso-tab-connection")).to_contain_text("(not saved)")
    expect(page.locator("#sso-tab-access")).not_to_contain_text("(not saved)")
    _beside_the_dialog(page)
    expect(page.locator("#sso-provider-modal.active")).to_be_visible()
    # With the first page as it was, nothing is held anywhere. (Seen from the first page, the saved one is not
    # marked: saving it left nothing aside.)
    page.locator("#sso-tab-connection").click()
    expect(page.locator("#sso-tab-access")).not_to_contain_text("(not saved)")
    page.fill("#sso-client-id", "")
    page.locator("#sso-tab-access").click()
    expect(page.locator("#sso-tab-connection")).not_to_contain_text("(not saved)")
    # What is typed on the page on screen counts as typed, though its fields were built after the dialog opened.
    page.fill("#sso-groups", "staff\nmore")
    _beside_the_dialog(page)
    expect(page.locator("#sso-provider-modal.active")).to_be_visible()
    page.fill("#sso-groups", "staff")
    _beside_the_dialog(page)
    expect(page.locator("#sso-provider-modal.active")).to_have_count(0)
    # What was typed and not saved, a client secret among it, is kept no longer than the dialog is open: closed
    # by its button over a page that holds something, it has forgotten at once, and says nothing of it when opened again.
    held = "() => document.getElementById('sso-provider-modal').dataset.unsaved || ''"
    page.locator(f'#signin-sso-providers .sso-provider-row:has-text("{provider_name}") button').click()
    expect(page.locator("#sso-provider-modal.active")).to_be_visible(timeout=8000)
    page.fill("#sso-client-secret", "typed-and-left")
    page.locator("#sso-tab-access").click()
    expect(page.locator("#sso-tab-connection")).to_contain_text("(not saved)")
    assert page.evaluate(held) == "true"
    page.locator("#sso-provider-modal .modal-close").click()
    expect(page.locator("#sso-provider-modal.active")).to_have_count(0)
    page.wait_for_function("() => !document.getElementById('sso-provider-modal').dataset.unsaved", timeout=5000)
    page.locator(f'#signin-sso-providers .sso-provider-row:has-text("{provider_name}") button').click()
    expect(page.locator("#sso-provider-modal.active")).to_be_visible(timeout=8000)
    expect(page.locator("#sso-client-secret")).to_have_value("")
    expect(page.locator("#sso-tab-connection")).not_to_contain_text("(not saved)")


def test_a_provider_is_removed_after_a_question_and_the_password(page: Page, boss, provider_name):
    _open(page, boss)
    _add(page, boss, provider_name)
    row = page.locator(f'#signin-sso-providers .sso-provider-row:has-text("{provider_name}")')
    expect(row).to_have_count(1, timeout=10000)
    page.click("#sso-remove")
    expect(page.locator("#confirm-modal-message")).to_contain_text(f"Remove {provider_name}?", timeout=8000)
    page.keyboard.press("Escape")                                   # an answer of no
    expect(page.locator("#sso-provider-modal.active")).to_be_visible()
    expect(row).to_have_count(1)
    page.click("#sso-remove")
    page.click("#confirm-modal-confirm-btn")
    _with_the_password(page, boss)
    expect(page.locator("#sso-provider-modal.active")).to_have_count(0, timeout=10000)
    expect(row).to_have_count(0, timeout=10000)


def test_a_providers_identities_page_lists_the_accounts_linked_to_it_and_lifts_a_refusal(page: Page, boss,
                                                                                       provider_name):
    """The provider's dialog has an Identities page. A new provider has nobody linked; the list the server gives is
    shown with where each account stands, and "Lift refusal" asks first, then sends the lift to the server (which
    asks its step-up of an identity it holds) and says what it answered."""
    _open(page, boss)
    _add(page, boss, provider_name)
    page.click("#sso-tab-identities")
    expect(page.locator("#sso-tab-identities")).to_have_attribute("aria-selected", "true")
    expect(page.locator("#sso-identities-about")).to_contain_text("you lift it here")
    expect(page.locator("#sso-identities")).to_contain_text("No account is linked to this provider.", timeout=10000)
    # An account held by a refusal, as the server would list it; the lift itself goes to the running vault, which
    # holds no such identity and says so before it asks for any step-up.
    held = {"id": "00000000-0000-4000-8000-000000000001", "user_id": "00000000-0000-4000-8000-000000000002",
            "username": "carol", "linked_by": "self", "linked_at": "2026-09-01T10:00:00Z",
            "last_sign_in_at": "2026-10-01T10:00:00Z", "state": "refused", "refused_at": "2026-10-20T10:00:00Z",
            "due_at": None, "holds_sign_in": True, "own": False}
    page.route(re.compile(r".*/admin/sso/providers/[0-9a-f-]{36}/identities\?.*"), lambda route: route.fulfill(
        status=200, json={"provider_id": "x", "identities": [held], "total": 1, "skip": 0, "limit": 50,
                          "counts": {"refused": 1, "lapsed": 0, "linked": 0}}))
    page.click("#sso-tab-access")
    page.click("#sso-tab-identities")
    row = page.locator(f'.sso-identity-row[data-identity="{held["id"]}"]')
    expect(row.locator(".sso-identity-state")).to_have_text("Refused or held", timeout=10000)
    row.get_by_role("button", name="Lift the refusal of carol").click()
    expect(page.locator("#confirm-modal-message")).to_contain_text("Lift the refusal or hold on carol?", timeout=8000)
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator("#toast-container")).to_contain_text("No such identity.", timeout=10000)
    expect(page.locator("#stepup-modal.active")).to_have_count(0)


def _answer_changed(change):
    """A route handler that applies ``change`` to the server's own answer of a GET."""
    def answer(route):
        if route.request.method != "GET":
            return route.fallback()
        response = route.fetch()
        body = response.json()
        change(body)
        route.fulfill(response=response, json=body)
    return answer


def test_a_page_opened_at_another_address_than_the_vaults_says_how_to_make_it_the_vaults(page: Page, boss):
    """The vault's address is the first ALLOWED_HOSTS entry. When it is not the address the page was opened at, the
    passkey line and the single sign-on line both say how to make this address the vault's, where this address could
    carry passkeys and single sign-on (a host name over https, or this computer by name)."""
    elsewhere = "https://vault.example.test"

    def readiness(body):
        body["readiness"] = {"usable": True, "rp_id": "vault.example.test", "origin": elsewhere, "reason": "ok"}
        body["why_not"] = ""

    def address(body):
        body["address"] = dict(body.get("address") or {}, usable=True, base=elsewhere)
    page.route("**/settings/sign-in", _answer_changed(readiness))
    page.route("**/admin/sso/providers", _answer_changed(address))
    _open(page, boss)
    here = page.evaluate("() => location.origin")
    host = page.evaluate("() => location.hostname")
    if re.fullmatch(r"\d+(\.\d+){3}|\[.*\]", host) or not (here.startswith("https://") or host == "localhost"):
        pytest.skip("this stack is opened at an address that could not carry passkeys or single sign-on")
    lines = [page.locator("#signin-passkey-readiness"), page.locator("#signin-sso-address")]
    if personal():
        # The administration has an address of its own there, never the vault's, so the single sign-on line names the
        # vault's address and gives no such advice.
        expect(lines.pop()).to_contain_text(f"Providers send people back to {elsewhere}, the vault's web address.")
    for line in lines:
        expect(line).to_contain_text(elsewhere + ", which is not the address this page was opened at")
        expect(line).to_contain_text(f"If people open the vault at {here}, put that address first in ALLOWED_HOSTS "
                                     "in .env and run python dockvault.py restart.")
