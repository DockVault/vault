"""The Users page asks the server for a page of what its filters show (search, role, status, department) and pages
through the rest with Previous and Next (static/js/app.js loadUsers, usersPager), in a real browser against the
running stack. Written for the release gate's browser run; it needs the stack."""

from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Page, expect

from conftest import unique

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





@pytest.fixture
def three_people(admin):
    prefix = unique("pg")
    made = [admin.create_user(username=f"{prefix}{i}") for i in range(3)]
    yield prefix, made
    for u in made:
        admin.delete_user(u["id"])


# More accounts than one page of the Users page holds (50), so Previous and Next always run, on a new stack too.
MANY = 55


@pytest.fixture
def many_people(admin):
    """MANY accounts made through the API, their names sharing a prefix of their own so the page's search finds
    them alone; removed afterwards, whatever the test did."""
    prefix = unique("pp")
    made = []
    try:
        for i in range(MANY):
            made.append(admin.create_user(username=f"{prefix}{i:03d}"))
        yield prefix, made
    finally:
        for u in made:
            admin.delete_user(u["id"])


def test_the_users_page_asks_for_a_page_of_what_its_filters_show(page: Page, admin, admin_creds, three_people):
    prefix, made = three_people
    admin.post(f"/api/user-management/users/{made[0]['id']}/toggle-active")          # suspended
    seen = _account_lists(page)
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="users"]')
    expect(page.locator("#users-list table")).to_be_visible(timeout=15000)
    page.fill("#users-search", prefix)
    expect(page.locator("#users-count")).to_have_text("1–3 of 3", timeout=10000)
    expect(page.locator("#users-list tbody tr.exp-row")).to_have_count(3)
    page.select_option("#users-status-filter", "inactive")
    expect(page.locator("#users-count")).to_have_text("1–1 of 1", timeout=10000)
    expect(page.locator("#users-list")).to_contain_text(made[0]["_username"])
    page.select_option("#users-status-filter", "all")
    page.fill("#users-search", prefix + "-nobody")
    expect(page.locator("#users-list")).to_contain_text("No users match your filters.", timeout=10000)
    asked = [q for p, q in seen if p == "/users"]
    assert asked and all(q.get("limit") == ["50"] for q in asked), asked
    assert any(q.get("search") == [prefix] and q.get("status") == ["inactive"] for q in asked), asked
    assert not _whole(seen), seen


def test_the_users_page_pages_with_previous_and_next(page: Page, admin, admin_creds, many_people):
    prefix, made = many_people
    total = admin.get("/users", params={"limit": 1}).json()["total"]
    assert total > 50, total
    seen = _account_lists(page)
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="users"]')
    pager = page.get_by_role("navigation", name="Pages of users")
    expect(pager).to_be_visible(timeout=15000)
    expect(page.locator("#users-count")).to_have_text(f"1–50 of {total}", timeout=10000)
    expect(pager.get_by_role("button", name="Previous page of users")).to_be_disabled()
    pager.get_by_role("button", name="Next page of users").click()
    expect(page.locator("#users-count")).to_have_text(f"51–{min(100, total)} of {total}", timeout=10000)
    pager = page.get_by_role("navigation", name="Pages of users")
    expect(pager.get_by_role("button", name="Previous page of users")).to_be_enabled()
    expect(pager.locator("button:focus")).to_have_count(1)        # the pager keeps the focus once redrawn
    # The search narrows to the accounts made here: back to the first page, two pages of them.
    page.fill("#users-search", prefix)
    expect(page.locator("#users-count")).to_have_text(f"1–50 of {MANY}", timeout=10000)
    expect(page.locator("#users-list tbody tr.exp-row")).to_have_count(50)
    pager = page.get_by_role("navigation", name="Pages of users")
    expect(pager.get_by_text("Page 1 of 2")).to_be_visible()
    pager.get_by_role("button", name="Next page of users").click()
    expect(page.locator("#users-count")).to_have_text(f"51–{MANY} of {MANY}", timeout=10000)
    expect(page.locator("#users-list tbody tr.exp-row")).to_have_count(MANY - 50)
    pager = page.get_by_role("navigation", name="Pages of users")
    expect(pager.get_by_role("button", name="Next page of users")).to_be_disabled()
    pager.get_by_role("button", name="Previous page of users").click()
    expect(page.locator("#users-count")).to_have_text(f"1–50 of {MANY}", timeout=10000)
    shown = page.evaluate("() => Array.from(usersView.users, u => u.username)")      # the page drawn
    assert all(name.startswith(prefix) for name in shown), shown
    asked = [q for p, q in seen if p == "/users"]
    assert any(q.get("search") == [prefix] and q.get("skip") == ["50"] for q in asked), asked
    assert not _whole(seen), seen
