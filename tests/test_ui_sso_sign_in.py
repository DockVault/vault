"""Single sign-on in the browser (static/js/sso.js and its callers in app.js): the provider buttons on the sign-in
screen, the page leaving for the provider and coming back, the tab's proof going out as a hash and coming back as
itself, a refusal said in the server's words, and what Your account shows of the linked providers.

The provider and the server's single sign-on routes are stood in for (the server's side has its own tests; a real
provider has its own lane): the page's part is what is proved here, against the running vault for everything else.
The stand-in for the provider is a page of the vault's own address that sends the browser back with the fragment
the callback would send."""
import hashlib
import re
import uuid

import pytest
import requests
from playwright.sync_api import Page, expect

from _account_window import open_account
from conftest import page_sign_in

pytestmark = pytest.mark.ui

PROVIDER = str(uuid.uuid4())
OTHER = str(uuid.uuid4())
BUTTONS = [{"id": PROVIDER, "label": "Company sign-in", "kind": "oidc", "icon": "microsoft", "order": 1},
           {"id": OTHER, "label": "Contractors", "kind": "oidc", "icon": "generic", "order": 2}]


@pytest.fixture(autouse=True)
def _no_route_outlives_its_test(page: Page):
    yield
    page.unroute_all(behavior="ignoreErrors")


@pytest.fixture
def fresh_user(admin):
    u = admin.create_user(role="user")
    yield u
    admin.delete_user(u["id"])


def kept_in(errors):
    """Keeps a page's errors in ``errors``. WebKit reports a measuring that goes on in the next frame as one, which it
    is not."""
    return lambda exc: None if "ResizeObserver loop" in str(exc) else errors.append(str(exc))


def needs_passkeys(page: Page):
    page.goto("/")
    if not page.evaluate("() => Passkeys.supported()"):
        pytest.skip("this browser has no passkeys")


class Stand:
    """The server's single sign-on answers and the provider, stood in for on one page; what the page sent is kept."""

    def __init__(self, page: Page, base_url: str, providers=BUTTONS):
        self.page, self.base, self.starts, self.finishes, self.returns = page, base_url, [], [], "sso=code-1"
        self.finish_answer = None

        def policy(route):
            response = route.fetch()
            body = response.json()
            body.setdefault("methods", {})["providers"] = providers
            route.fulfill(response=response, json=body)
        page.route("**/auth/policy", policy)

        def start(route):
            self.starts.append((route.request.url, route.request.post_data_json or {}))
            route.fulfill(status=200, json={"authorization_url": f"{base_url}/__provider/authorize?x=1",
                                             "expires_in": 600})
        page.route(re.compile(r".*/auth/sso/[0-9a-f-]{36}/start$"), start)
        page.route(re.compile(r".*/users/me/identities/[0-9a-f-]{36}/(start|reauth)$"), start)

        def provider(route):
            route.fulfill(status=200, content_type="text/html",
                          body=f"<!doctype html><title>provider</title><script>location.replace('{base_url}/#{self.returns}')</script>")
        page.route("**/__provider/authorize*", provider)

        def finish(route):
            self.finishes.append((route.request.url, route.request.post_data_json or {}))
            answer = self.finish_answer() if callable(self.finish_answer) else self.finish_answer
            status, body = answer or (401, {"detail": "This sign-in code is not valid; start again."})
            route.fulfill(status=status, json=body)
        page.route("**/auth/finish", finish)
        page.route("**/users/me/identities/finish", finish)
        page.route("**/users/me/identities/reauth/finish", finish)

    def proof_matches(self) -> bool:
        """The verifier the finish carried is the one whose hash the start carried."""
        sent = self.starts[-1][1]["verifier_hash"]
        proof = self.finishes[-1][1]["verifier"]
        return hashlib.sha256(proof.encode()).hexdigest() == sent and len(sent) == 64


def _sign_in_screen(page: Page):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)


def _login(page: Page, username, password):
    _sign_in_screen(page)
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def test_a_vault_without_providers_shows_no_button(page: Page):
    _sign_in_screen(page)
    expect(page.locator("#login-submit")).to_be_enabled(timeout=15000)
    expect(page.locator("#sso-sign-in")).to_be_hidden()
    assert page.locator("#sso-sign-in button").count() == 0


def test_a_sign_in_through_a_provider_leaves_the_page_and_comes_back_into_the_app(page: Page, base_url, fresh_user):
    errors = []
    page.on("pageerror", kept_in(errors))
    stand = Stand(page, base_url)
    stand.finish_answer = lambda: (200, page_sign_in(page, fresh_user))   # the session the page is given
    _sign_in_screen(page)
    buttons = page.locator("#sso-sign-in .sso-sign-in-btn")
    expect(buttons).to_have_text(["Company sign-in", "Contractors"], timeout=15000)      # the administrator's order
    assert buttons.first.get_attribute("data-provider") == PROVIDER
    buttons.first.click()
    # The page left for the provider and came back; the code was turned into the session with this tab's proof.
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    (url, sent), = stand.starts
    assert url.endswith(f"/auth/sso/{PROVIDER}/start") and set(sent) == {"verifier_hash"}
    (_url, finished), = stand.finishes
    assert finished["code"] == "code-1" and set(finished) == {"code", "verifier"} and stand.proof_matches()
    # Nothing of the flow is left: not in the address, not in the tab's storage.
    assert "#" not in page.url and "sso" not in page.url
    assert page.evaluate("() => sessionStorage.getItem('dv_sso_flow')") is None
    expect(page.locator("#profile-btn")).to_be_visible()
    assert errors == [], errors


def test_a_refusal_is_said_in_the_servers_words_for_its_reason_and_an_unknown_one_in_general_words(page: Page, base_url):
    reasons = requests.get(f"{base_url}/auth/sso/reasons", timeout=15).json()["reasons"]
    assert "no account here is linked to it" in reasons["no_account"]
    assert "link your organisation's sign-in under Your account" in reasons["no_account"]
    Stand(page, base_url)
    page.goto("/#sso-error=no_account")
    note = page.locator("#login-error")
    expect(note).to_have_text(reasons["no_account"], timeout=15000)
    assert "#" not in page.url
    expect(page.locator("#login-form")).to_be_visible()            # the form is there to sign in another way
    # (A provider's redirect is a new page load; two visits that differ only by the fragment are not.)
    page.goto("about:blank")
    page.goto("/#sso-error=something_made_up")
    expect(page.locator("#login-error")).to_have_text("Single sign-on did not finish. Try again.", timeout=15000)
    # A provider's own words never reach the page: a fragment that is not a reason code is not single sign-on's.
    page.goto("about:blank")
    page.goto("/#sso-error=<b>pay%20here</b>")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    assert "pay here" not in page.locator("#login-screen").inner_text()


def test_a_code_that_came_to_a_tab_that_did_not_start_it_is_not_used(page: Page, base_url):
    stand = Stand(page, base_url)
    page.goto("/#sso=someone-elses-code")
    expect(page.locator("#login-error")).to_have_text(
        "That sign-in did not come back to the tab that started it. Start again.", timeout=15000)
    assert stand.finishes == [] and "#" not in page.url


def test_a_finish_the_server_refuses_is_shown_and_the_page_can_be_used_again(page: Page, base_url, fresh_user):
    stand = Stand(page, base_url)
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").nth(1).click()
    expect(page.locator("#login-error")).to_have_text("This sign-in code is not valid; start again.", timeout=20000)
    assert stand.starts[0][0].endswith(f"/auth/sso/{OTHER}/start") and len(stand.finishes) == 1
    expect(page.locator("#login-screen")).to_be_visible()
    expect(page.locator("#sso-sign-in .sso-sign-in-btn").first).to_be_enabled()
    # The password form still signs in.
    page.fill("#username", fresh_user["_username"])
    page.fill("#password", fresh_user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def test_a_start_the_server_refuses_is_said_on_the_sign_in_screen(page: Page, base_url):
    Stand(page, base_url)
    page.route(re.compile(r".*/auth/sso/[0-9a-f-]{36}/start$"), lambda route: route.fulfill(status=409, json={
        "detail": {"reason": "no_public_address", "message": "Single sign-on needs the vault's public address."}}))
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    expect(page.locator("#login-error")).to_have_text("Single sign-on needs the vault's public address.", timeout=15000)
    expect(page.locator("#sso-sign-in .sso-sign-in-btn").first).to_be_enabled()
    assert page.evaluate("() => sessionStorage.getItem('dv_sso_flow')") is None


def test_a_link_an_organisation_hands_out_starts_its_provider_at_once(page: Page, base_url, fresh_user):
    stand = Stand(page, base_url, providers=[])          # a provider that has no button on the sign-in page
    stand.finish_answer = lambda: (200, page_sign_in(page, fresh_user))   # the session the page is given
    page.goto(f"/?sso={PROVIDER}")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    assert stand.starts[0][0].endswith(f"/auth/sso/{PROVIDER}/start") and stand.proof_matches()
    assert "sso=" not in page.url
    # Anything that is not a provider's id starts nothing.
    stand.starts.clear()
    page.evaluate("() => logout()")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.goto("/?sso=javascript:alert(1)")
    expect(page.locator("#login-submit")).to_be_enabled(timeout=15000)
    assert stand.starts == [] and "sso=" not in page.url


def test_your_account_lists_the_linked_providers_and_links_and_unlinks(page: Page, base_url, fresh_user):
    stand = Stand(page, base_url, providers=[])
    stand.finish_answer = (200, {"linked": True})
    state = {"identities": [{"id": "identity-1", "provider_id": OTHER, "provider": "Contractors",
                             "linked_at": "2026-11-01T10:00:00Z", "linked_by": "self", "last_sign_in_at": None}],
             "providers": [{"id": PROVIDER, "label": "Company sign-in", "icon": "microsoft", "linked": False, "reauth": True},
                           {"id": OTHER, "label": "Contractors", "icon": "generic", "linked": True, "reauth": False}]}
    removed = []

    def identities(route):
        if route.request.method == "DELETE":
            removed.append(route.request.url.rsplit("/", 1)[1])
            state["identities"] = []
            route.fulfill(status=200, json={"unlinked": True})
        else:
            route.fulfill(status=200, json=state)
    page.route("**/users/me/identities", identities)
    page.route("**/users/me/identities/identity-1", identities)
    _login(page, fresh_user["_username"], fresh_user["_password"])
    open_account(page, "sign-in")
    section = page.locator("#us-identities-section")
    expect(section).to_be_visible(timeout=10000)
    row = section.locator(".identity-row")
    expect(row).to_have_count(1)
    expect(row).to_contain_text("Contractors")
    expect(row).to_contain_text("never signed in through it")
    expect(section.locator(".identity-link")).to_have_text(["Link Company sign-in"])       # not the one already linked
    # Unlink asks first; Escape answers no.
    row.get_by_role("button", name="Unlink").click()
    expect(page.locator("#confirm-modal.active")).to_be_visible(timeout=8000)
    page.keyboard.press("Escape")
    assert removed == []
    row.get_by_role("button", name="Unlink").click()
    page.click("#confirm-modal-confirm-btn")
    expect(section.locator(".identity-row")).to_have_count(0, timeout=10000)
    assert removed == ["identity-1"]
    # Link leaves for the provider and comes back; the link is claimed with this tab's proof and the dialog reopens.
    stand.returns = "sso-linked=link-code"
    section.locator(".identity-link").click()
    for _ in range(100):
        if stand.finishes:
            break
        page.wait_for_timeout(200)
    expect(page.locator("#user-settings-modal")).to_be_visible(timeout=20000)
    expect(page.locator("#us-page-sign-in")).to_be_visible()           # where the link is
    assert stand.starts[-1][0].endswith(f"/users/me/identities/{PROVIDER}/start")
    assert stand.finishes[-1][0].endswith("/users/me/identities/finish")
    assert stand.finishes[-1][1]["code"] == "link-code" and stand.proof_matches()
    assert "#" not in page.url


def test_linking_a_provider_whose_people_hold_no_password_asks_first_and_says_what_happened(page: Page, base_url,
                                                                                           fresh_user):
    """The provider holds its people to no vault password: the person is told before the link that linking ends
    their password, nothing is started until they agree, and after the link the page says the password is gone."""
    stand = Stand(page, base_url, providers=[])
    stand.finish_answer = (200, {"linked": True, "password_stopped": True})
    state = {"identities": [],
             "providers": [{"id": PROVIDER, "label": "Company sign-in", "icon": "microsoft", "linked": False,
                            "ends_password": True, "reauth": False}]}
    page.route("**/users/me/identities", lambda route: route.fulfill(status=200, json=state))
    _login(page, fresh_user["_username"], fresh_user["_password"])
    open_account(page, "sign-in")
    section = page.locator("#us-identities-section")
    expect(section.locator(".identity-link")).to_have_text(["Link Company sign-in"], timeout=10000)
    section.locator(".identity-link").click()
    asked = page.locator("#confirm-modal.active")
    expect(asked).to_be_visible(timeout=8000)
    expect(asked).to_contain_text("Company sign-in signs its people in without a vault password")
    expect(asked).to_contain_text("your password and your SFTP password sign-in stop working")
    page.keyboard.press("Escape")                              # no: nothing is started
    expect(asked).to_be_hidden(timeout=8000)
    assert stand.starts == []
    expect(section.locator(".identity-link")).to_be_enabled()
    stand.returns = "sso-linked=link-code"
    section.locator(".identity-link").click()
    page.click("#confirm-modal-confirm-btn")
    for _ in range(100):
        if stand.finishes:
            break
        page.wait_for_timeout(200)
    assert stand.starts[-1][0].endswith(f"/users/me/identities/{PROVIDER}/start")
    expect(page.locator(".toast", has_text="Your password no longer works here").first).to_be_visible(timeout=20000)


def test_a_provider_only_account_is_told_what_a_passkey_is_for_and_confirms_at_its_provider_first(page: Page, base_url,
                                                                                               fresh_user):
    sentence = ("Your organisation signs you in through Company sign-in; this passkey confirms it's you after that, it "
                "does not replace it.")
    needs_passkeys(page)
    stand = Stand(page, base_url, providers=[])
    stand.finish_answer = (200, {"staged": True, "action": "account.second_factor", "expires_in": 120})
    asked = []

    def passkeys(route):
        route.fulfill(status=200, json={
            "passkeys": [], "limit": 20, "enabled": True, "requirement": {}, "provider_only": sentence,
            "first_proof": {"kind": "provider", "action": "account.second_factor",
                            "providers": [{"id": PROVIDER, "label": "Company sign-in"}]}})
    lists = []
    page.route("**/users/me/passkeys", lambda route: (lists.append(1), passkeys(route)))

    def options(route):
        asked.append(route.request.post_data_json or {})
        route.fulfill(status=409, json={"detail": "Stopped here by the test."})
    page.route("**/users/me/passkeys/register/options", options)
    _login(page, fresh_user["_username"], fresh_user["_password"])
    open_account(page, "sign-in")
    expect(page.locator("#us-passkeys-section .passkey-provider-only")).to_have_text(sentence, timeout=10000)
    stand.returns = "sso-stepup=confirm-code"
    page.click("#us-passkey-add")
    expect(page.locator("#confirm-modal-message")).to_contain_text("fresh sign-in at Company sign-in", timeout=8000)
    assert asked == []                                   # nothing is asked of the server before the confirmation
    page.click("#confirm-modal-confirm-btn")
    # Back from the provider: the confirmation is staged with this tab's proof, and Your account says to go on.
    # Nothing is started as the page loads: a browser makes a passkey only for a click (Safari refuses without a
    # word), so the registration waits for one.
    expect(page.locator("#user-settings-modal")).to_be_visible(timeout=20000)
    expect(page.locator("#us-passkey-confirmed")).to_contain_text("You confirmed it is you", timeout=10000)
    expect(page.locator("#us-passkey-add")).to_have_text("Add your passkey now")
    page.wait_for_timeout(1500)
    assert asked == []
    drawn = len(lists)
    page.click("#us-passkey-add")
    for _ in range(75):
        if asked and len(lists) > drawn:
            break
        page.wait_for_timeout(200)
    assert len(asked) == 1 and asked[0] == {}            # no password is sent: nobody knows one
    assert len(stand.starts) == 1                        # and the click did not send the person to the provider again
    # The list is read again when the try ends, and the next try confirms afresh.
    assert len(lists) > drawn
    expect(page.locator("#us-passkey-add")).to_have_text("Add a passkey", timeout=10000)
    expect(page.locator("#us-passkey-confirmed")).to_have_count(0)
    start_url, start_body = stand.starts[-1]
    assert start_url.endswith(f"/users/me/identities/{PROVIDER}/reauth")
    assert start_body["action"] == "account.second_factor" and len(start_body["verifier_hash"]) == 64
    assert stand.finishes[-1][0].endswith("/users/me/identities/reauth/finish")
    assert stand.finishes[-1][1]["code"] == "confirm-code" and stand.proof_matches()


def test_a_step_up_met_at_the_provider_lets_the_action_done_again_pass_without_a_password(page: Page, base_url,
                                                                                        fresh_user):
    """The step-up dialog offers the provider the server lists ('idp_reauth') by its name and asks for no password;
    the page leaves for the provider, comes back with the confirmation staged, says what to do, and the action done
    again gets its receipt with the confirmation in place of the password, without the dialog."""
    stand = Stand(page, base_url, providers=[])
    stand.finish_answer = (200, {"staged": True, "action": "vault.delete", "expires_in": 120})
    page.route("**/users/me/identities", lambda route: route.fulfill(status=200, json={
        "identities": [], "email": None,
        "providers": [{"id": PROVIDER, "label": "Company sign-in", "icon": "generic", "linked": True,
                       "ends_password": False, "reauth": True}]}))
    gated, stepped = [], []

    def gate(route):
        receipt = route.request.headers.get("x-second-factor")
        gated.append(receipt)
        if receipt:
            route.fulfill(status=200, json={"done": True})
        else:
            route.fulfill(status=403, json={"detail": {"second_factor_required": True, "action": "vault.delete",
                                                       "reason": "step_up_required",
                                                       "methods": ["idp_reauth", "password"]}})
    page.route("**/__gated-by-a-step-up", gate)

    def step_up(route):
        stepped.append(route.request.post_data_json or {})
        route.fulfill(status=200, json={"receipt": "the-receipt"})
    page.route("**/auth/second-factor/step-up", step_up)
    _login(page, fresh_user["_username"], fresh_user["_password"])
    stand.returns = "sso-stepup=confirm-code"
    page.evaluate("() => { apiRequest('/__gated-by-a-step-up', { method: 'POST' }).catch(() => {}); }")
    expect(page.locator("#stepup-modal .stepup-provider-btn")).to_have_text(["Confirm with Company sign-in"],
                                                                           timeout=10000)
    expect(page.locator("#stepup-password-input")).to_have_count(0)
    expect(page.locator("#stepup-provider-how")).to_contain_text("you come back here afterwards")
    page.click("#stepup-modal .stepup-provider-btn")
    # Back from the provider: the confirmation is staged with this tab's proof, and the page says what to do.
    expect(page.locator("#toast-container")).to_contain_text(
        "You confirmed it is you with Company sign-in. Now do what you were doing again", timeout=20000)
    start_url, start_body = stand.starts[-1]
    assert start_url.endswith(f"/users/me/identities/{PROVIDER}/reauth") and start_body["action"] == "vault.delete"
    assert stand.finishes[-1][1]["code"] == "confirm-code" and stand.proof_matches()
    assert stepped == []
    # The action done again passes: the receipt is asked for with the confirmation, and no dialog opens.
    assert page.evaluate("() => apiRequest('/__gated-by-a-step-up', { method: 'POST' })") == {"done": True}
    assert stepped == [{"action": "vault.delete", "password_method": "idp_reauth"}]
    assert gated[-2:] == [None, "the-receipt"]
    expect(page.locator("#stepup-modal")).not_to_have_class(re.compile(r"\bactive\b"))


# --------------------------------------------------------------------------- signing out at the provider too

def _sign_out_naming(page: Page, address):
    """The real sign-out (the session ends on the server), with the provider logout address the server names for a
    session that came through a provider which asks for it."""
    def sign_out(route):
        response = route.fetch()
        body = response.json()
        if address is not None:
            body["provider_logout_url"] = address
        route.fulfill(response=response, json=body)
    page.route("**/auth/sign-out", sign_out)


def test_a_sign_out_goes_on_to_the_logout_of_the_provider_and_comes_back_to_the_sign_in_page(page: Page, base_url,
                                                                                            fresh_user):
    """The administrator chose that signing out here also signs the person out at the provider: the page that ended
    the session goes to the address the server names, once, and the provider sends the browser back to the sign-in
    page. On a shared computer the next person then finds no provider session to ride on."""
    Stand(page, base_url, providers=[])
    seen = []

    def provider(route):
        seen.append(route.request.url)
        route.fulfill(status=200, content_type="text/html", body=(
            "<html><body>Signed out.<script>location.replace("
            "new URL(location.href).searchParams.get('post_logout_redirect_uri'));</script></body></html>"))
    page.route(re.compile(r".*/__provider/logout\?.*"), provider)
    from urllib.parse import quote
    _sign_out_naming(page, f"{base_url}/__provider/logout?id_token_hint=the-hint"
                           f"&post_logout_redirect_uri={quote(base_url + '/', safe='')}")
    _login(page, fresh_user["_username"], fresh_user["_password"])
    page.click("#profile-btn")
    page.click("#dropdown-logout-btn")
    for _ in range(150):
        if seen:
            break
        page.wait_for_timeout(200)
    assert len(seen) == 1 and "id_token_hint=the-hint" in seen[0], seen
    expect(page.locator("#login-screen")).to_be_visible(timeout=20000)
    expect(page.locator("#dashboard-screen")).to_be_hidden()
    assert page.url.rstrip("/") == base_url.rstrip("/")
    page.wait_for_timeout(1500)
    assert len(seen) == 1                                       # once: the sign-in page does not go there again
    # Back does not return to the page that showed the app.
    page.go_back()
    page.wait_for_timeout(1000)
    expect(page.locator("#dashboard-screen")).to_be_hidden()


def test_a_session_that_ended_by_itself_leaves_the_providers_session_alone(page: Page, base_url, fresh_user):
    """The setting is about a person signing out. A session that ran out, or that the server refused, ends here
    only: an idle tab does not go to the provider on its own and end the person's session there. The same answer
    of the server, after the same sign-out call, is followed when the person clicked Sign out (the test above)."""
    Stand(page, base_url, providers=[])
    seen = []

    def provider(route):
        seen.append(route.request.url)
        route.fulfill(status=200, content_type="text/html", body="<html><body>Signed out at the provider.</body></html>")
    page.route(re.compile(r".*/__provider/logout\?.*"), provider)
    from urllib.parse import quote
    _sign_out_naming(page, f"{base_url}/__provider/logout?id_token_hint=the-hint"
                           f"&post_logout_redirect_uri={quote(base_url + '/', safe='')}")
    _login(page, fresh_user["_username"], fresh_user["_password"])
    with page.expect_navigation(timeout=30000):
        page.evaluate("() => { logout(undefined, 'Your session has ended. Sign in again.'); }")
    expect(page.locator("#login-screen")).to_be_visible(timeout=25000)
    page.wait_for_timeout(1500)
    assert seen == [] and page.url.rstrip("/") == base_url.rstrip("/"), (seen, page.url)


@pytest.mark.parametrize("address", [None, "javascript:alert(1)", "http://provider.example.org/logout", "not an address"])
def test_a_sign_out_stays_here_when_the_server_names_no_logout_this_page_will_open(page: Page, base_url, fresh_user, address):
    """No address (the usual sign-out), or one that is not https (nor http on this computer): the page is replaced
    by the sign-in page as always, and nothing else is opened."""
    Stand(page, base_url, providers=[])
    elsewhere = []
    page.on("request", lambda request: elsewhere.append(request.url) if not request.url.startswith(base_url) else None)
    page.on("dialog", lambda dialog: (elsewhere.append("dialog"), dialog.dismiss()))
    _sign_out_naming(page, address)
    _login(page, fresh_user["_username"], fresh_user["_password"])
    page.click("#profile-btn")
    # The sign-in screen shows at once; the page that ended the session is replaced a moment later, when the
    # server has answered. That replacement is what is waited for: it is where the page would go elsewhere.
    with page.expect_navigation(timeout=30000):
        page.click("#dropdown-logout-btn")
    expect(page.locator("#login-screen")).to_be_visible(timeout=25000)
    expect(page.locator("#login-submit")).to_be_enabled(timeout=25000)
    page.wait_for_timeout(500)
    assert page.url.startswith(base_url) and elsewhere == [], elsewhere


def test_an_administrator_back_from_the_provider_is_asked_for_the_password_in_words_that_fit(page: Page, base_url):
    """An administrator types the password after any provider. The step says they are signed in through their
    organisation (not that a passkey was accepted: none was used), and the provider buttons, which would start
    another sign-in, are not offered while this one waits for its password; leaving the step brings them back."""
    stand = Stand(page, base_url)
    stand.finish_answer = (200, {"access_token": None, "second_factor_required": True, "stage": "password",
                                 "enrollment_required": False, "methods": ["password"], "enrollment_methods": [],
                                 "pre_auth_token": "held-password", "username": "an-administrator"})
    _sign_in_screen(page)
    buttons = page.locator("#sso-sign-in .sso-sign-in-btn")
    expect(buttons.first).to_be_visible(timeout=15000)
    buttons.first.click()
    note = page.locator("#login-stage-note")
    expect(note).to_contain_text("You are signed in through your organisation. Enter your password to finish signing in.",
                                 timeout=20000)
    expect(note).not_to_contain_text("passkey")
    expect(page.locator("#username")).to_have_value("an-administrator")
    expect(page.locator("#sso-sign-in")).to_be_hidden()
    page.click("#login-stage-cancel")
    expect(page.locator("#sso-sign-in")).to_be_visible(timeout=8000)
    expect(page.locator("#login-stage-note")).not_to_contain_text("signed in through your organisation")


def _held_for_a_set_up(methods, **more):
    """The server's answer to a provider's sign-in that is held for the set-up of a second factor."""
    return (200, {"access_token": None, "second_factor_required": True, "stage": "second_factor",
                  "enrollment_required": True, "methods": [], "enrollment_methods": methods,
                  "pre_auth_token": "held-for-set-up", **more})


class Wizard:
    """The authenticator's three requests, stood in for; what the page sent is kept."""

    def __init__(self, page: Page, session=None, refuse=None, expired_at_the_code=False):
        self.enrolls, self.confirms, self.acknowledged = [], [], []

        def enroll(route):
            self.enrolls.append((route.request.headers.get("authorization"), route.request.post_data_json))
            if refuse is not None:
                route.fulfill(status=refuse[0], json={"detail": refuse[1]})
            else:
                route.fulfill(status=200, json={"secret": "JBSWY3DPEHPK3PXP", "otpauth_uri": "otpauth://totp/x",
                                                 "qr_svg": ""})
        page.route("**/users/me/second-factor/totp/enroll", enroll)

        def confirm(route):
            self.confirms.append((route.request.headers.get("authorization"), route.request.post_data_json))
            if expired_at_the_code:
                route.fulfill(status=401, json={"detail": "This login attempt has expired; start again."})
                return
            route.fulfill(status=200, json={"recovery_codes": ["aaaa-bbbb-cccc-dddd-eeee"] * 10})
        page.route("**/users/me/second-factor/totp/confirm", confirm)

        def acknowledge(route):
            self.acknowledged.append(route.request.headers.get("authorization"))
            route.fulfill(status=200, json={"enrolled": True, "method": "totp",
                                             "session": session()["session"] if session else None})
        page.route("**/users/me/second-factor/recovery/acknowledge", acknowledge)


def test_a_second_factor_is_set_up_after_a_provider_with_no_password_asked_and_ends_in_the_app(page: Page, base_url,
                                                                                              fresh_user):
    """A provider's sign-in held for the set-up of a second factor. The page came back from the provider: the
    password field is empty, and stays so. The authenticator is started with the held sign-in's own token and no
    password (the server takes that sign-in as the proof for an account that has no password to type), the code
    and the recovery codes follow, and the last answer is the session."""
    errors = []
    page.on("pageerror", kept_in(errors))
    stand = Stand(page, base_url)
    stand.finish_answer = _held_for_a_set_up(["totp"])
    wizard = Wizard(page, session=lambda: page_sign_in(page, fresh_user))
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    box = page.locator("#login-second-factor")
    expect(box).to_contain_text("Scan this QR code", timeout=20000)
    assert wizard.enrolls == [("Bearer held-for-set-up", {"current_password": ""})]
    expect(page.locator("#sf-enroll-secret")).to_have_text("JBSWY3DPEHPK3PXP")
    page.fill("#sf-enroll-code", "123456")
    page.keyboard.press("Enter")
    expect(box).to_contain_text("Save your recovery codes", timeout=10000)
    assert wizard.confirms == [("Bearer held-for-set-up", {"code": "123456"})]
    expect(box.locator(".sf-wizard-back")).to_have_count(1)        # a way back from the recovery codes too
    page.check("#sf-ack-cb")
    box.get_by_role("button", name="Finish and sign in").click()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    assert wizard.acknowledged == ["Bearer held-for-set-up"]
    assert errors == [], errors


def test_a_passkey_offered_beside_the_authenticator_is_said_to_be_a_choice(page: Page, base_url):
    """Where the server offers a passkey as one way to set the second factor up (no role must hold one), the page
    says a second factor is required and that a passkey is one, with the authenticator one click away. Where the
    role must hold a passkey, it says that."""
    needs_passkeys(page)
    stand = Stand(page, base_url)
    wizard = Wizard(page)
    stand.finish_answer = _held_for_a_set_up(["totp", "passkey"], passkey_required=False)
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    box = page.locator("#login-second-factor")
    expect(box).to_contain_text("Set up a second factor to finish signing in", timeout=20000)
    expect(box).to_contain_text("Your administrator requires a second factor for your account. A passkey is one")
    expect(box).not_to_contain_text("requires a passkey")
    expect(page.locator("#sf-passkey-enroll")).to_be_visible()
    assert wizard.enrolls == []                                   # nothing is started until the person chooses
    page.click("#sf-enroll-authenticator")
    expect(box).to_contain_text("Scan this QR code", timeout=10000)
    assert wizard.enrolls == [("Bearer held-for-set-up", {"current_password": ""})]
    # The role's own passkey, as before: said as a requirement.
    stand.finish_answer = _held_for_a_set_up(["totp", "passkey"], passkey_required=True)
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    expect(box).to_contain_text("Add a passkey to finish signing in", timeout=20000)
    expect(box).to_contain_text("Your administrator requires a passkey for your account")


def test_an_enrollment_that_cannot_start_says_why_and_leads_back_to_the_sign_in_form(page: Page, base_url):
    """The start of the authenticator is refused (here: the server's own words). The page shows them, and its way
    back works: the sign-in form is there again, and the held sign-in is given up at the server."""
    errors, cancelled = [], []
    page.on("pageerror", kept_in(errors))
    stand = Stand(page, base_url)
    stand.finish_answer = _held_for_a_set_up(["totp"])
    Wizard(page, refuse=(400, "Your current password is required and must be correct."))
    page.route("**/auth/second-factor/cancel", lambda route: (cancelled.append(route.request.headers.get("authorization")),
                                                              route.fulfill(status=200, json={}))[-1])
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    box = page.locator("#login-second-factor")
    expect(box).to_contain_text("Your current password is required and must be correct.", timeout=20000)
    box.get_by_role("button", name="Back to sign in").click()
    expect(page.locator("#login-form")).to_be_visible(timeout=10000)
    expect(box).to_be_hidden()
    assert cancelled == ["Bearer held-for-set-up"] and errors == [], (cancelled, errors)


def test_a_set_up_whose_start_never_reached_the_server_leads_back_to_the_sign_in_form(page: Page, base_url):
    """The request that starts the authenticator fails on the network (the server restarting, a connection that
    dropped). The page says so, and the step has its way back as every other one: without it an account that
    signs in only through its provider would be left on a step that can only be reloaded."""
    errors, cancelled = [], []
    page.on("pageerror", kept_in(errors))
    stand = Stand(page, base_url)
    stand.finish_answer = _held_for_a_set_up(["totp"])
    page.route("**/users/me/second-factor/totp/enroll", lambda route: route.abort())
    page.route("**/auth/second-factor/cancel", lambda route: (cancelled.append(route.request.headers.get("authorization")),
                                                              route.fulfill(status=200, json={}))[-1])
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    box = page.locator("#login-second-factor")
    expect(box).to_contain_text("Could not reach the server. Please try again.", timeout=20000)
    expect(box.locator(".sf-wizard-back")).to_have_count(1)
    box.locator(".sf-wizard-back").click()
    expect(page.locator("#login-form")).to_be_visible(timeout=10000)
    expect(box).to_be_hidden()
    assert cancelled == ["Bearer held-for-set-up"] and errors == [], (cancelled, errors)


def test_a_set_up_whose_hold_ran_out_leads_back_to_the_sign_in_form_from_the_code(page: Page, base_url):
    """A sign-in held for the set-up lasts five minutes; installing an authenticator app can take longer. The code
    is then refused ("this login attempt has expired"), and would be at every try. Each step of the set-up at a
    sign-in has a way back to the sign-in form, which also gives the held sign-in up at the server."""
    errors, cancelled = [], []
    page.on("pageerror", kept_in(errors))
    stand = Stand(page, base_url)
    stand.finish_answer = _held_for_a_set_up(["totp"])
    Wizard(page, expired_at_the_code=True)
    page.route("**/auth/second-factor/cancel", lambda route: (cancelled.append(route.request.headers.get("authorization")),
                                                              route.fulfill(status=200, json={}))[-1])
    _sign_in_screen(page)
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    box = page.locator("#login-second-factor")
    expect(box).to_contain_text("Scan this QR code", timeout=20000)
    page.fill("#sf-enroll-code", "123456")
    page.keyboard.press("Enter")
    expect(box).to_contain_text("This login attempt has expired; start again.", timeout=10000)
    box.locator(".sf-wizard-back").click()
    expect(page.locator("#login-form")).to_be_visible(timeout=10000)
    expect(box).to_be_hidden()
    assert cancelled == ["Bearer held-for-set-up"] and errors == [], (cancelled, errors)


def test_your_account_asks_an_account_without_a_password_for_none(page: Page, base_url, fresh_user):
    """Under Your account the authenticator's set-up asks for the account's password. An account that has none
    anybody can type is told where its authenticator is set up instead, and is shown no form it cannot fill."""
    state = {"enrolled": False, "method": None, "status": "not_setup", "awaiting_acknowledge": False,
             "recovery_codes_remaining": 0, "password_to_type": False}
    page.route("**/users/me/second-factor", lambda route: route.fulfill(status=200, json=state)
               if route.request.method == "GET" else route.continue_())
    _login(page, fresh_user["_username"], fresh_user["_password"])
    open_account(page, "sign-in")
    expect(page.locator("#user-settings-modal")).to_be_visible(timeout=10000)
    told = page.locator("#us-2fa-no-password")
    expect(told).to_contain_text("Your account has no password of its own", timeout=10000)
    expect(page.locator("#us-2fa-body").get_by_role("button", name="Set up two-factor")).to_have_count(0)
    # The account that has one is offered the set-up as before.
    state["password_to_type"] = True
    page.evaluate("() => renderAccount2FA()")
    expect(page.locator("#us-2fa-body").get_by_role("button", name="Set up two-factor")).to_be_visible(timeout=10000)
    expect(told).to_have_count(0)
    # An answer that does not say (a server from before this) is no reason to withhold the set-up.
    del state["password_to_type"]
    page.evaluate("() => renderAccount2FA()")
    expect(page.locator("#us-2fa-body").get_by_role("button", name="Set up two-factor")).to_be_visible(timeout=10000)
    expect(told).to_have_count(0)


def test_the_password_form_waits_behind_a_link_when_every_provider_holds_its_people_to_no_password(page: Page, base_url,
                                                                                                fresh_user):
    """The administrator's providers all sign their people in without a vault password, and the sign-in page says
    so by what it leads with: the provider buttons, with the password form one click away for an administrator or
    for the day a provider is down. Opened, the form signs a local account in as always."""
    def policy(route):
        response = route.fetch()
        body = response.json()
        body["methods"]["providers"] = [{"id": PROVIDER, "label": "Company sign-in", "kind": "oidc", "icon": "generic",
                                         "order": 0}]
        body["methods"]["password"] = "link"
        route.fulfill(response=response, json=body)
    page.route("**/auth/policy", policy)
    page.goto("/")
    expect(page.locator("#sso-sign-in .sso-sign-in-btn")).to_have_text(["Company sign-in"], timeout=15000)
    toggle = page.locator("#local-sign-in-toggle")
    expect(toggle).to_be_visible(timeout=8000)
    expect(toggle).to_have_text("Sign in with a local account")
    for part in ("#username", "#password", "#login-submit"):
        expect(page.locator(part)).to_be_hidden()
    toggle.click()
    expect(toggle).to_be_hidden()
    expect(page.locator("#username")).to_be_focused()
    page.fill("#username", fresh_user["_username"])
    page.fill("#password", fresh_user["_password"])
    page.click("#login-submit")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def test_a_page_opened_at_another_address_offers_no_provider_and_follows_a_hand_out_link_there(page: Page, base_url):
    """The vault answers to more than one name, and a provider sends people back to one: the configured address. A
    page opened at another shows no provider button (a sign-in started there would come back to a page that did
    not start it) and says where to go; a link an organisation handed out is followed at the configured address
    before anything is started."""
    elsewhere = "https://vault.example.test"

    def policy(route):
        response = route.fetch()
        body = response.json()
        body["methods"]["providers"] = [{"id": PROVIDER, "label": "Company sign-in", "kind": "oidc", "icon": "generic",
                                         "order": 0}]
        body["methods"]["passkeys"] = False
        body["methods"]["origin"] = elsewhere
        route.fulfill(response=response, json=body)
    page.route("**/auth/policy", policy)
    went, starts = [], []

    def there(route):
        went.append(route.request.url)
        route.fulfill(status=200, content_type="text/html", body="<html><body>the configured address</body></html>")

    def start(route):
        starts.append(route.request.url)
        route.fulfill(status=409, json={"detail": "Stopped here by the test."})
    page.route("https://vault.example.test/**", there)
    page.route(re.compile(r".*/auth/sso/[0-9a-f-]{36}/start$"), start)
    page.goto("/")
    # The vault's address may be the wrong one: where this page's address could serve in its place (a host name over
    # https, or localhost), the note says what to tell the administrator.
    here, host = page.evaluate("location.origin"), page.evaluate("location.hostname")
    told = ((here.startswith("https://") or host == "localhost")
            and not (host.startswith("[") or host.replace(".", "").isdigit()))
    tell = (f" If nothing answers there, tell your administrator: the vault's address is set to {elsewhere}, and you "
            f"opened it at {here}.") if told else ""
    expect(page.locator("#login-origin-note")).to_have_text(
        f"Signing in with your organisation's sign-in works at {elsewhere}. Open the vault there to use it." + tell,
        timeout=15000)
    expect(page.locator("#sso-sign-in .sso-sign-in-btn")).to_have_count(0)
    page.goto(f"/?sso={PROVIDER}")
    for _ in range(100):
        if went:
            break
        page.wait_for_timeout(200)
    assert went == [f"{elsewhere}/?sso={PROVIDER}"] and starts == [], (went, starts)


def test_a_window_the_page_opens_at_a_provider_is_not_the_page_s_to_read_when_it_comes_back(page: Page, base_url,
                                                                                            fresh_user):
    """A script on the page could otherwise open a provider's sign-in itself and read the code it comes back with."""
    page.context.route("http://provider.example/**", lambda route: route.fulfill(
        status=200, content_type="text/html",
        body=f"<!doctype html><title>provider</title><script>setTimeout(() => "
             f"location.replace('{base_url}/#sso=code-to-read'), 500)</script>"))
    _login(page, fresh_user["_username"], fresh_user["_password"])
    page.evaluate("""() => { window.__read = []; document.addEventListener('click', () => {
        const w = window.open('http://provider.example/authorize');
        window.__opened = !!w;
        setInterval(() => { try { if (/sso=/.test(w.location.hash)) window.__read.push(w.location.hash);
            const n = w.performance.getEntriesByType('navigation')[0];
            if (n && /sso=/.test(n.name)) window.__read.push(n.name); } catch (e) { /* not ours to read */ } }, 1);
        window.__handle = w; }, { once: true }); }""")
    with page.context.expect_page() as opened:
        page.mouse.click(640, 400)
    window = opened.value
    window.wait_for_url(f"{base_url}/**", timeout=15000)
    window.wait_for_load_state("load")
    page.wait_for_timeout(1500)
    assert page.evaluate("() => [window.__opened, window.__handle.closed]") == [True, True]
    assert page.evaluate("() => window.__read") == []
    assert window.evaluate("() => window.opener") is None
    window.close()
