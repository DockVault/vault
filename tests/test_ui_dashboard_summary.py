"""The dashboard asks one question and loads no list (static/js/app.js loadDashboardStats), in a real browser against
the running stack: the accounts card is the summary's, and none of the lists its numbers stand for is asked for.
Written for the release gate's browser run; it needs the stack."""

from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, personal, unique

pytestmark = pytest.mark.ui


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _account_lists(page: Page) -> list:
    """Every GET of /users or of the administrators' directory the page sends, as (path, query)."""
    seen = []

    def heard(request):
        url = urlparse(request.url)
        if request.method == "GET" and url.path in ("/users", "/api/user-management/users"):
            seen.append((url.path, parse_qs(url.query)))
    page.on("request", heard)
    return seen


LISTS = {"/vaults", "/temp-creds/list", "/shares", "/shares/shared-with-me", "/public-links", "/note-links", "/invites",
         "/settings"}


def _whole(seen) -> list:
    """The reads among ``seen`` that would give every account: no limit, and no ids or username to narrow them."""
    return [(p, q) for p, q in seen if "limit" not in q and "ids" not in q and "username" not in q]


def test_the_dashboard_counts_the_accounts_without_loading_them(page: Page, admin, admin_creds):
    seen = _account_lists(page)
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path) if r.method == "GET" else None)
    _login(page, admin_creds["username"], admin_creds["password"])
    users = admin.get("/dashboard/summary").json()["users"]
    expect(page.locator("#dashboard-users-count")).to_have_text(str(users), timeout=10000)
    page.wait_for_load_state("networkidle", timeout=15000)
    assert not _whole(seen), seen
    assert not LISTS & set(asked), sorted(LISTS & set(asked))
    assert asked.count("/api/dashboard/mine") == 1, asked


def test_the_dashboard_shows_what_the_lists_show(page: Page, admin):
    who = admin.create_user(role="user")
    client = ApiClient(BASE_URL)
    client.login(who["_username"], who["_password"])
    names = [client.create_vault(name=unique(f"Mine{i}"))["name"] for i in range(3)]
    try:
        _login(page, who["_username"], who["_password"])
        page.wait_for_load_state("networkidle", timeout=15000)     # the first sign-in makes the person's own vault
        page.reload()
        vaults = client.get("/vaults").json()
        expect(page.locator("#dashboard-vaults-count")).to_have_text(str(len(vaults)), timeout=10000)
        assert len(vaults) >= 3
        for name in names:
            expect(page.locator("#lane-recent")).to_contain_text(name)
        if personal():      # it offers no temporary credentials: their card is not there, and nothing is counted
            expect(page.locator("#dashboard-temp-creds-count")).to_be_hidden()
        else:
            expect(page.locator("#dashboard-temp-creds-count")).to_have_text("0")
        expect(page.locator("#lane-attention")).to_contain_text("Nothing needs your attention")
    finally:
        admin.delete_user(who["id"])


def test_a_part_that_did_not_come_is_said_and_the_rest_stands(page: Page, admin):
    who = admin.create_user(role="user")

    def without(route):
        got = route.fetch()
        route.fulfill(response=got, json={**got.json(), "temporary_credentials_active": None, "expiring_shares": None})
    page.route("**/api/dashboard/mine", without)
    try:
        _login(page, who["_username"], who["_password"])
        expect(page.locator("#lane-attention")).to_contain_text("Could not be loaded: your shares.", timeout=10000)
        expect(page.locator("#lane-attention")).not_to_contain_text("Nothing needs")
        count = page.locator("#dashboard-temp-creds-count")
        expect(count).to_have_text("-")
        assert count.get_attribute("title").startswith("Not known")
        expect(page.locator("#dashboard-vaults-count")).not_to_have_text("-")
    finally:
        admin.delete_user(who["id"])
