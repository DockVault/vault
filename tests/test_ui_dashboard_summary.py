"""The dashboard counts the accounts without loading them (static/js/app.js loadDashboardCounts), in a real
browser against the running stack: the accounts card is the summary's, and no whole account list is asked for.
Written for the release gate's browser run; it needs the stack."""

from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Page, expect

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


def _whole(seen) -> list:
    """The reads among ``seen`` that would give every account: no limit, and no ids or username to narrow them."""
    return [(p, q) for p, q in seen if "limit" not in q and "ids" not in q and "username" not in q]





def test_the_dashboard_counts_the_accounts_without_loading_them(page: Page, admin, admin_creds):
    seen = _account_lists(page)
    _login(page, admin_creds["username"], admin_creds["password"])
    users = admin.get("/dashboard/summary").json()["users"]
    expect(page.locator("#dashboard-users-count")).to_have_text(str(users), timeout=10000)
    assert not _whole(seen), seen
