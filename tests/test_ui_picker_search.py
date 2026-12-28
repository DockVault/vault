"""The administration's pickers search the directory instead of loading every account (static/js/app.js), in a
real browser against the running stack: a department's "Add members" dialog keeps what was ticked across searches,
and the email template dialog finds people with an address. Written for the release gate's browser run."""

from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import open_settings, open_settings_page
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


def test_a_departments_add_members_dialog_searches_and_keeps_the_ticks(page: Page, admin, admin_creds,
                                                                       three_people):
    prefix, made = three_people
    gid = admin.post("/groups", json={"name": unique("dept")}).json()["id"]
    try:
        seen = _account_lists(page)
        _login(page, admin_creds["username"], admin_creds["password"])
        page.evaluate("gid => { navigateToSection('groups'); groupsView.currentMemberIds = new Set(); "
                      "openAddMembersModal(gid); }", gid)
        expect(page.locator("#add-members-modal.active")).to_be_visible(timeout=10000)
        page.fill("#add-members-search", made[0]["_username"])
        row = page.locator("#add-members-list label.person-row", has_text=made[0]["_username"])
        expect(row).to_have_count(1, timeout=10000)
        row.locator("input[type=checkbox]").check()
        page.fill("#add-members-search", made[1]["_username"])
        expect(page.locator("#add-members-list label.person-row", has_text=made[1]["_username"])).to_have_count(
            1, timeout=10000)
        expect(page.locator("#add-members-count")).to_have_text("1 selected")
        page.click("#add-members-confirm")
        expect(page.locator("#add-members-modal.active")).to_have_count(0, timeout=10000)
        members = [m["id"] for m in admin.get(f"/groups/{gid}").json()["members"]]
        assert members == [made[0]["id"]], members
        assert not _whole(seen), seen
    finally:
        admin.delete(f"/groups/{gid}")


def test_the_template_dialog_searches_for_people_with_an_address(page: Page, admin, admin_creds, three_people):
    prefix, made = three_people
    seen = _account_lists(page)
    _login(page, admin_creds["username"], admin_creds["password"])
    # The dialog belongs to Settings, Email (its templates' Send): it opens there, where the page shows it.
    open_settings(page)
    open_settings_page(page, "email")
    page.evaluate("() => openSendModal({ id: 'none', name: 'A test' })")
    expect(page.locator("#email-send-modal.active")).to_be_visible(timeout=10000)
    found = page.locator("#et-send-users .person-row")
    expect(found.first).to_be_visible(timeout=10000)                 # some of them stand there before anything is typed
    page.fill("#et-send-users-search", prefix)
    expect(found).to_have_count(3, timeout=10000)
    first = found.filter(has_text=made[0]["_username"])
    expect(first.locator(".person-row-sub")).to_have_text(f"{made[0]['_username']}@example.com")
    first.click()
    page.fill("#et-send-users-search", made[1]["_username"])
    expect(found).to_have_count(1, timeout=10000)
    expect(page.locator("#et-send-users .person-picked .person-name")).to_have_text([made[0]["_username"]])
    sent = []
    page.route("**/email/templates/none/send", lambda r: (sent.append(r.request.post_data_json),
                                                          r.fulfill(json={"sent": 1, "results": []})))
    page.click("#et-send-go")
    expect(page.locator("#et-send-results")).to_contain_text("Sent 1")
    assert sent == [{"user_ids": [made[0]["id"]], "addresses": []}]
    assert not _whole(seen), seen
