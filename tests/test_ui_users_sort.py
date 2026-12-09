"""The Users table sorts through the server (GET /users sort and dir; static/js/app.js usersSortBy,
usersSortHeaders), in a real browser against the running stack: a header sends its column and the direction, goes
back to the first page, says which way with aria-sort, keeps the focus, works from the keyboard, and the next page
follows the same order. It makes the accounts it needs (more than a page of them) and removes them. Written for the
release gate's browser run; it needs the stack."""

import pytest
from playwright.sync_api import Page, expect

from test_ui_users_paging import MANY, _account_lists, _login, many_people  # noqa: F401

pytestmark = pytest.mark.ui


@pytest.fixture
def no_saved_sort(admin):
    """The account starts with no remembered sort, and gets its own back."""
    before = admin.get("/users/me/preferences").json().get("tables")
    admin.put("/users/me/preferences", json={"tables": "{}"})
    try:
        yield
    finally:
        admin.put("/users/me/preferences", json={"tables": before if isinstance(before, str) and before else "{}"})


def _names(page: Page) -> list:
    return page.evaluate("() => Array.from(usersView.users, u => u.username)")


def test_a_header_sorts_every_page_through_the_server(page: Page, admin, admin_creds, many_people, no_saved_sort):
    prefix, made = many_people
    names = sorted(u["_username"] for u in made)
    seen = _account_lists(page)
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="users"]')
    expect(page.locator("#users-list table")).to_be_visible(timeout=15000)
    page.fill("#users-search", prefix)
    expect(page.locator("#users-count")).to_have_text(f"1–50 of {MANY}", timeout=10000)
    table = page.locator("#users-list table")
    expect(table.locator('thead th[data-col="created"]')).to_have_attribute("aria-sort", "descending")
    expect(table.locator('thead th[data-col="status"]')).not_to_have_attribute("aria-sort", "none")

    # Page 2, then User: ascending, from the first page, the header keeps the focus.
    page.get_by_role("navigation", name="Pages of users").get_by_role("button", name="Next page of users").click()
    expect(page.locator("#users-count")).to_have_text(f"51–{MANY} of {MANY}", timeout=10000)
    table.locator('thead th[data-col="user"]').click()
    expect(page.locator("#users-count")).to_have_text(f"1–50 of {MANY}", timeout=10000)
    user = page.locator('#users-list thead th[data-col="user"]')
    expect(user).to_have_attribute("aria-sort", "ascending")
    expect(user).to_be_focused()
    expect(page.locator('#users-list thead th[data-col="created"]')).to_have_attribute("aria-sort", "none")
    assert _names(page) == names[:50]

    # Enter on the header: descending; the next page follows that order.
    page.keyboard.press("Enter")
    expect(user).to_have_attribute("aria-sort", "descending", timeout=10000)
    expect(user).to_be_focused()
    page.wait_for_function(f"() => usersView.users.length && usersView.users[0].username === {names[-1]!r}")
    assert _names(page) == names[::-1][:50]
    page.get_by_role("navigation", name="Pages of users").get_by_role("button", name="Next page of users").click()
    expect(page.locator("#users-count")).to_have_text(f"51–{MANY} of {MANY}", timeout=10000)
    assert _names(page) == names[::-1][50:]

    asked = [q for p, q in seen if p == "/users"]
    assert any(q.get("sort") == ["username"] and q.get("dir") == ["asc"] and q.get("skip") == ["0"] for q in asked)
    assert any(q.get("sort") == ["username"] and q.get("dir") == ["desc"] and q.get("skip") == ["50"]
               and q.get("search") == [prefix] for q in asked), asked
