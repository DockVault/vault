"""What a page asks the server, in a real browser: a question once where one answer does for all who need it, none for
pages a person does not have, and who is online only while somebody looks. And what the browser keeps and says of the
person: neither their address nor their last sign-in, and no name in its console.
"""
import json
import re
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import Page, expect

from conftest import personal, unique
from test_api_calls import calls_on  # noqa: F401
from test_ui_chat import _client, _login, pair  # noqa: F401
from test_ui_rooms import _domain, _ok, errors, only_rooms, people  # noqa: F401

pytestmark = pytest.mark.ui


@pytest.fixture
def asked(page: Page):
    """The address of each question the page sends, what follows the question mark included."""
    seen = []

    def note(request):
        at = urlsplit(request.url)
        seen.append(at.path + (f"?{at.query}" if at.query else ""))
    page.on("request", note)
    return seen


def test_the_settings_of_calls_are_asked_for_once_at_a_sign_in(page: Page, pair, asked):  # noqa: F811
    if personal():
        pytest.skip("calls are pinned off under the personal profile")
    ada, _bob = pair
    _login(page, ada["_username"], ada["_password"])
    page.wait_for_timeout(4000)           # the live connection's own round comes 1.5 s after it opened
    assert asked.count("/chat/calls/live") == 2, "that round never came: this test proves nothing"
    assert asked.count("/chat/calls/config") == 1, asked


def test_the_browser_keeps_and_says_no_name(page: Page, pair):  # noqa: F811
    ada, _bob = pair
    said = []
    page.on("console", lambda message: said.append(message.text))
    vault = _client(ada).create_vault(name=unique("Quarterly"))
    _login(page, ada["_username"], ada["_password"])
    page.click('.sidebar-item[data-section="vaults"]')
    page.locator(".vault-card", has_text=vault["name"]).locator(".vault-open").click()
    expect(page.locator("#vault-view-title")).to_have_text(vault["name"], timeout=15000)
    kept = json.loads(page.evaluate("() => (localStorage.currentUser || sessionStorage.currentUser)"))
    assert kept["username"] == ada["_username"] and not {"email", "last_login", "full_name", "phone"} & set(kept)
    page.wait_for_function("() => JSON.parse(sessionStorage.dv_nav || '{}').section === 'vault'")    # written after it
    page.reload()
    expect(page.locator("#vault-view-title")).to_have_text(vault["name"], timeout=20000)
    assert any("Signed in" in line for line in said) and any("Restoring the session" in line for line in said)
    held = [line for line in said if ada["_username"] in line or ada["email"] in line or vault["name"] in line]
    assert not held, held


def test_somebody_with_the_rooms_alone_is_asked_nothing_for_a_dashboard(page: Page, people, only_rooms,  # noqa: F811
                                                                       asked):
    ada, _ = people("ada")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    for _ in range(30):                   # each web process reads a changed setting within its refresh interval
        if _ok(eve.get("/rooms/config")).get("guest_shell"):
            break
        page.wait_for_timeout(500)
    room = _ok(ada.post("/rooms", json={"name": "Supplier room"}))
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "member"}))
    _login(page, eve_u["_username"], eve_u["_password"])
    expect(page.locator(".rooms-card", has_text="Supplier room")).to_be_visible(timeout=15000)
    page.wait_for_timeout(2500)
    never = {"/shares", "/public-links", "/note-links", "/shares/shared-with-me", "/receivers", "/vaults",
             "/temp-creds/list", "/api/dashboard/mine"}
    assert not never & {one.split("?")[0] for one in asked}, asked
    assert "/rooms" in asked


def test_who_is_online_is_asked_for_only_while_their_list_is_open(page: Page, admin, asked):
    root = admin.create_user(username=unique("root"), role="admin")
    try:
        _login(page, root["_username"], root["_password"])
        page.click('.sidebar-item[data-section="activity"]')
        row = page.locator("#act-p-now button.act-now-row").first
        expect(row).to_be_visible(timeout=15000)
        page.wait_for_timeout(1000)
        now = [one for one in asked if one.startswith("/activity/now")]
        assert now and set(now) == {"/activity/now?people=false"}, now
        # Held, so that the list is seen before its answer.
        held = []
        page.route(re.compile(r".*/activity/now$"), lambda route: held.append(route))
        row.click()
        pop = page.locator(".act-online-pop")
        expect(pop).to_contain_text("Loading")
        expect(pop).not_to_contain_text("No one is online")
        held[0].continue_()
        expect(pop.locator(".act-pop-name", has_text=root["_username"])).to_be_visible(timeout=10000)
    finally:
        admin.delete_user(root["id"])
