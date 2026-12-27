"""The vault share/grant picker searches the server (so non-admins can find recipients)."""
import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def test_share_picker_searches_server_and_renders(page: Page, admin, admin_creds):
    v = admin.create_vault(name="share-picker-vault")
    target = admin.create_user(username="picker-recipient")
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        page.click('.sidebar-item[data-section="vaults"]')
        page.click(f'.open-vault-btn[data-vault-id="{v["id"]}"]')
        page.wait_for_timeout(600)  # let openVault set state.currentVault
        # open the grant picker (its "Grant access" button lives in the vault's access view)
        page.evaluate("() => window.openVaultGrantModal && window.openVaultGrantModal()")
        expect(page.locator("#vault-grant-search")).to_be_visible(timeout=8000)
        # before typing: the type-to-search prompt, not a preloaded directory
        expect(page.locator("#vault-grant-list")).to_contain_text("Type at least 2")
        # typing fires the scoped /users/search and renders the match
        with page.expect_response(lambda r: "/users/search" in r.url):
            page.fill("#vault-grant-search", "picker")
        expect(page.locator("#vault-grant-list")).to_contain_text("picker-recipient", timeout=8000)
    finally:
        admin.delete_user(target["id"])
        admin.delete_vault(v["id"])


def test_share_picker_surfaces_search_error_not_empty_copy(page: Page, admin, admin_creds):
    """A failed search (rate-limited/permission/network) shows the actual reason, NOT the
    'No matching users.' copy the empty-success path uses — which would look like the recipient
    simply doesn't exist. The error toast is suppressed (silent), so the list is the only signal."""
    v = admin.create_vault(name="share-picker-err-vault")
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        page.click('.sidebar-item[data-section="vaults"]')
        page.click(f'.open-vault-btn[data-vault-id="{v["id"]}"]')
        page.wait_for_timeout(600)  # let openVault set state.currentVault
        # Force the search to fail with a rate-limit style error.
        page.route(
            "**/users/search*",
            lambda route: route.fulfill(
                status=429,
                content_type="application/json",
                body='{"detail": "Rate limit exceeded. Try again shortly."}',
            ),
        )
        page.evaluate("() => window.openVaultGrantModal && window.openVaultGrantModal()")
        expect(page.locator("#vault-grant-search")).to_be_visible(timeout=8000)
        page.fill("#vault-grant-search", "abc")
        # the real reason is surfaced; the misleading empty-result copy is NOT shown
        expect(page.locator("#vault-grant-list")).to_contain_text("Rate limit exceeded", timeout=8000)
        expect(page.locator("#vault-grant-list")).not_to_contain_text("No matching users")
    finally:
        admin.delete_vault(v["id"])


def test_somebody_ticked_while_the_typing_settles_stays_ticked(page: Page, admin, admin_creds):
    """Typed before the dialog knows who has access already, a name is searched for as soon as it does. The search the
    typing was still waiting to send would draw the list again, and nobody in it would be ticked any more."""
    v = admin.create_vault(name="share-picker-tick-vault")
    target = admin.create_user(username="ticked-recipient")
    other = admin.create_user(username="ticked-recipien-two")
    searches = []
    page.on("request", lambda r: searches.append(r.url) if "/users/search" in r.url else None)
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        page.click('.sidebar-item[data-section="vaults"]')
        page.click(f'.open-vault-btn[data-vault-id="{v["id"]}"]')
        page.wait_for_timeout(600)  # let openVault set state.currentVault
        # The page's timers stand still: what the typing waits for comes when this test says so.
        page.clock.install()
        page.clock.pause_at(page.evaluate("() => Date.now()") + 5000)
        held = []                       # who has access already is answered once the name stands in the field
        page.route(f"**/vaults/{v['id']}/permissions", lambda route: held.append(route))
        page.evaluate("() => { openVaultGrantModal(); }")
        page.fill("#vault-grant-search", "ticked-recipient")
        for _ in range(50):
            if held:
                break
            page.wait_for_timeout(100)
        held[0].continue_()
        tick = page.locator(f'#vault-grant-list input[value="{target["id"]}"]')
        expect(tick).to_be_visible(timeout=8000)
        assert len(searches) == 1
        tick.check()
        page.clock.run_for(2000)
        page.evaluate("() => fetch('/health').then(() => null)")   # an answer to a second search would be here too
        expect(tick).to_be_checked()
        expect(page.locator("#vault-grant-confirm")).to_be_enabled()
        assert len(searches) == 1

        # One more letter, taken back: they are in the new answer too, and stay ticked.
        page.fill("#vault-grant-search", "ticked-recipien")
        with page.expect_response(lambda r: "/users/search" in r.url):
            page.clock.run_for(2000)
        page.wait_for_function("() => vaultGrantState.results.length > 1")
        expect(page.locator(f'#vault-grant-list input[value="{other["id"]}"]')).not_to_be_checked()
        expect(tick).to_be_checked()
        expect(page.locator("#vault-grant-confirm")).to_be_enabled()
    finally:
        admin.delete_user(target["id"])
        admin.delete_user(other["id"])
        admin.delete_vault(v["id"])


@pytest.fixture
def two_vaults(page: Page, admin, admin_creds):
    """Signed in, with two vaults and somebody to share with; the first vault's page is open."""
    first, second = admin.create_vault(name="share-first"), admin.create_vault(name="share-second")
    someone = admin.create_user(username="picker-someone")
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{first["id"]}"]')
    page.wait_for_function("(id) => state.currentVault && state.currentVault.id === id", arg=first["id"])
    yield first, second, someone
    admin.delete_user(someone["id"])
    admin.delete_vault(first["id"])
    admin.delete_vault(second["id"])


def test_who_has_access_to_a_vault_left_meanwhile_hides_nobody_in_the_next(page: Page, two_vaults):
    """The dialog opened for one vault, left, and opened for another: the first one's answer comes last. Mutation: it
    is taken all the same: caught."""
    first, second, someone = two_vaults
    held = []
    page.route(f"**/vaults/{first['id']}/permissions", lambda route: held.append(route))
    page.evaluate("() => { openVaultGrantModal(); }")
    for _ in range(50):
        if held:
            break
        page.wait_for_timeout(100)
    page.evaluate("(id) => { state.currentVault = { ...state.currentVault, id }; openVaultGrantModal(); }",
                  second["id"])
    page.wait_for_function("() => vaultGrantState.excluded !== null")
    held[0].fulfill(json=[{"user_id": someone["id"]}])
    page.wait_for_timeout(400)
    page.fill("#vault-grant-search", "picker-some")
    expect(page.locator(f'#vault-grant-list input[value="{someone["id"]}"]')).to_have_count(1, timeout=8000)
