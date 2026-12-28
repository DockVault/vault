"""An open page follows the notices about it, on the running vault: no reload, no spinner, nothing moved.

Two people, the second one's page open in a browser of its own. What the page asks for and when, and what it leaves
alone, is in tests/test_page_follows_its_notice.py; here is what needs a server, a live socket and a page that is laid
out: the notice that comes, the row it brings, the place where the reader was, and a table's own search."""
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from _account_change_helpers import make_independent
from conftest import ApiClient, BASE_URL, personal, unique

pytestmark = pytest.mark.ui

DESK, PHONE = {"width": 1440, "height": 900}, {"width": 375, "height": 812}
BOTH = pytest.mark.parametrize("viewport, scheme", [(DESK, "light"), (PHONE, "dark")],
                               ids=["desktop light", "phone dark"])

# Set on the page that is open: a reload would lose it, and every spinner drawn from then on is counted.
WATCH = """() => {
    window.__here = true; window.__spun = 0;
    new MutationObserver((all) => all.forEach((m) => m.addedNodes.forEach((n) => {
        if (n.nodeType === 1 && (n.matches('.spinner') || n.querySelector('.spinner'))) window.__spun += 1;
    }))).observe(document.querySelector('#dashboard-screen'), { childList: true, subtree: true });
}"""


@pytest.fixture
def open_page(browser, admin):
    """Signs a new account in, in a browser of its own: open_page(viewport, scheme, role) -> (its page, the account)."""
    people, contexts = [], []

    def one(viewport=DESK, scheme="light", role="user"):
        person = admin.create_user(role=role)
        people.append(person)
        context = browser.new_context(base_url=BASE_URL, viewport=viewport)
        contexts.append(context)
        page = context.new_page()
        page.goto("/")
        page.evaluate("(theme) => localStorage.setItem('theme', theme)", scheme)
        page.reload()
        page.fill("#username", person["_username"])
        page.fill("#password", person["_password"])
        page.click("#login-form button[type=submit]")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        assert page.evaluate("() => document.documentElement.getAttribute('data-theme')") == scheme
        page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
        # The first sign-in makes the person's main vault. A Vaults page opened before that is there is read once more.
        page.evaluate("() => window.MainVault.main()")
        page.evaluate(WATCH)
        return page, person

    yield one
    for context in contexts:
        context.close()
    for person in people:
        admin.delete_user(person["id"])


@pytest.fixture
def shares(admin):
    """shares(person) gives the person a vault of the administrator's to claim: (the share, the vault)."""
    admin.put("/settings", json={"sharing_enabled": True})
    tag = admin.post("/share-tags", json={"name": unique("follow"), "auto_enroll_new_users": True,
                                          "allowed_audiences": ["users"], "max_recipients_cap": 10})
    assert tag.status_code == 200, tag.text
    vaults = []

    def one(person, name="follow"):
        vault = admin.create_vault(name=unique(name))
        vaults.append(vault)
        share = admin.post("/shares", json={"vault_id": vault["id"], "tag_id": tag.json()["id"], "target_type": "vault",
                                            "claim_audience": "users", "audience_user_ids": [person["id"]]})
        assert share.status_code == 200, share.text
        return share.json(), vault

    yield one
    for vault in vaults:
        admin.delete_vault(vault["id"])


def _open(page: Page, section: str):
    # On a phone the sidebar is a drawer; its items are in the page all the same.
    page.evaluate("(s) => document.querySelector(`.sidebar-item[data-section=\"${s}\"]`).click()", section)
    expect(page.locator(f"#{section}-section")).to_be_visible(timeout=10000)
    expect(page.locator(f"#{section}-section .spinner")).to_have_count(0, timeout=10000)
    page.evaluate("() => { window.__spun = 0; }")


def _bell(page: Page, number: int):
    expect(page.locator("#notif-badge")).to_have_text(str(number), timeout=10000)


def _quiet(page: Page):
    assert page.evaluate("() => [window.__here, window.__spun]") == [True, 0], "a reload, or a spinner"


@BOTH
def test_a_share_comes_into_the_open_shared_page_and_its_tab_stays(open_page, shares, viewport, scheme):
    page, person = open_page(viewport, scheme)
    _open(page, "shared")
    page.click('#shared-section [data-shared-tab="by-me"]')
    expect(page.locator("#shared-tab-by-me .spinner")).to_have_count(0, timeout=10000)
    page.evaluate("() => { window.__spun = 0; }")

    share, vault = shares(person)
    card = page.locator(f'#shared-list [data-share-id="{share["id"]}"]')
    expect(card).to_have_count(1, timeout=10000)
    _bell(page, 1)
    expect(page.locator("#shared-tab-by-me")).to_be_visible()
    expect(card).to_be_hidden()
    _quiet(page)

    page.click('#shared-section [data-shared-tab="with-me"]')
    expect(card).to_contain_text(vault["name"])
    box = card.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= viewport["width"], box


@BOTH
def test_a_reader_further_down_the_page_stays_where_they_were(open_page, shares, viewport, scheme):
    page, person = open_page(viewport, scheme)
    given = [shares(person)[0]["id"] for _ in range(11 if viewport is PHONE else 18)]
    _open(page, "shared")
    cards = page.locator("#shared-list [data-share-id]")
    expect(cards).to_have_count(len(given), timeout=15000)
    page.wait_for_timeout(9000)                 # the notices of what was given are followed to the end
    page.evaluate("() => { window.__spun = 0; }")
    # The first card of a row further down: that row is the first one seen.
    page.locator(f'#shared-list [data-share-id="{given[3]}"]').evaluate("""(card) => {
        const first = [...card.parentNode.children].find((c) => c.offsetTop === card.offsetTop);
        first.dataset.mine = 'the same';
        first.scrollIntoView({ block: 'start' });
    }""")
    read = page.locator("#shared-list [data-mine]")
    before = read.bounding_box()["y"]
    top = cards.first.bounding_box()["y"]
    assert top < 0, "the list is not scrolled, so this proves nothing"

    share, _vault = shares(person)
    expect(cards).to_have_count(len(given) + 1, timeout=10000)
    expect(page.locator(f'#shared-list [data-share-id="{share["id"]}"]')).to_have_count(1)
    _bell(page, len(given) + 1)
    page.wait_for_timeout(500)
    expect(read).to_have_count(1)               # a card that did not change is not drawn again
    assert abs(read.bounding_box()["y"] - before) <= 2
    _quiet(page)

    # The bell's own list, open and scrolled: neither it nor the page behind it moves.
    page.evaluate("() => document.getElementById('notif-btn').click()")
    rows = page.locator("#notif-list .notif-item")
    expect(rows).to_have_count(len(given) + 1)
    page.wait_for_timeout(700)                  # it slides in
    where = page.evaluate_handle("""() => {
        const row = document.getElementById('notif-list').children[3];
        row.parentNode.scrollTop = row.offsetTop - row.parentNode.offsetTop;
        return row;
    }""")
    at = """(row) => [row, document.querySelector('#shared-list [data-mine]')]
        .map((e) => e.getBoundingClientRect().top)"""
    before = page.evaluate(at, where)
    shares(person)
    expect(rows).to_have_count(len(given) + 2, timeout=15000)
    expect(cards).to_have_count(len(given) + 2, timeout=15000)
    after = page.evaluate(at, where)
    assert max(abs(a - b) for a, b in zip(before, after)) <= 2, (before, after)


@BOTH
def test_whats_waiting_on_the_dashboard_follows_the_bell(open_page, shares, admin_creds, viewport, scheme):
    page, person = open_page(viewport, scheme)
    lane = page.locator("#lane-waiting")
    expect(lane).to_contain_text("You're all caught up", timeout=10000)
    _share, vault = shares(person)
    _bell(page, 1)
    expect(lane).to_contain_text(admin_creds["username"], timeout=10000)
    expect(lane).to_contain_text(vault["name"], timeout=10000)
    expect(lane).not_to_contain_text("You're all caught up")
    _quiet(page)


@BOTH
def test_new_access_to_a_vault_brings_a_notice_that_opens_it(open_page, admin, admin_creds, viewport, scheme):
    page, person = open_page(viewport, scheme)
    _open(page, "vaults")
    vault = admin.create_vault(name=unique("given"))
    try:
        r = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": person["id"], "level": "read"})
        assert r.status_code == 200, r.text
        _bell(page, 1)
        expect(page.locator("#vaults-list")).to_contain_text(vault["name"], timeout=10000)
        _quiet(page)
        # Another level is not new access.
        r = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": person["id"], "level": "write"})
        assert r.status_code == 200, r.text

        _open(page, "dashboard")
        page.click("#notif-btn")
        rows = page.locator("#notif-list .notif-item")
        expect(rows).to_have_count(1)
        expect(rows).to_contain_text(f"{admin_creds['username']} gave you access to a vault")
        expect(rows).not_to_contain_text(vault["name"])
        rows.click()
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        expect(page.locator("#vault-view-section")).to_contain_text(vault["name"])
    finally:
        admin.delete_vault(vault["id"])


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_another_contact_request_leaves_the_keyboard_on_accept(open_page, admin, skin):
    """The keyboard is on Accept of one request when another person's comes. The list is drawn again, and Enter still
    accepts: it had moved to Decline of the same row, which asks no question."""
    page, me = open_page()
    page.evaluate("(skin) => localStorage.setItem('ui', skin)", skin)
    page.reload()
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    mine = ApiClient(BASE_URL)
    mine.login(me["_username"], me["_password"])
    # Asked by people who are no contacts: on a personal vault that is somebody's own choice (off until they make it).
    mine.put("/account/privacy", json={"findable_by": "anyone"}).raise_for_status()
    people = [admin.create_user(username=unique(name)) for name in ("early", "later")]
    try:
        clients = [ApiClient(BASE_URL) for _ in people]
        for client, person in zip(clients, people):
            client.login(person["_username"], person["_password"])
            if personal():                      # there the people of a test are made contacts of each other
                assert client.delete(f"/contacts/{me['id']}").status_code in (200, 204)

        def asks(client):
            answer = client.post("/contacts/requests", json={"username": me["_username"]})
            assert answer.status_code == 202, answer.text

        early, later = (person["_username"] for person in people)
        asks(clients[0])
        page.evaluate("() => { AccountPages.openContacts(); }")
        dialog = page.get_by_role("dialog", name="Contacts")
        accept = dialog.get_by_role("button", name=f"Accept {early} as a contact")
        accept.focus()
        expect(accept).to_be_focused()
        # The name before it is a control of the row too: it opens the person's card.
        expect(dialog.locator(".contact-name", has_text=early)).to_have_attribute("tabindex", "0")
        asks(clients[1])
        expect(dialog.get_by_role("button", name=f"Accept {later} as a contact")).to_be_visible(timeout=15000)
        page.wait_for_timeout(300)
        on = page.evaluate("() => document.activeElement.getAttribute('aria-label')")
        assert on == f"Accept {early} as a contact"
        page.keyboard.press("Enter")
        expect(dialog.get_by_role("status")).to_have_text(f"{early} is now your contact.", timeout=10000)
        assert early in [c["username"] for c in mine.get("/contacts").json()["contacts"]]
        assert [r["from"]["username"] for r in mine.get("/contacts/requests").json()["incoming"]] == [later]

        # On the other button of the row it stays there too, and does not fall to the page.
        decline = dialog.get_by_role("button", name=f"Decline the request from {later}")
        decline.focus()
        third = admin.create_user(username=unique("third"))
        people.append(third)
        client = ApiClient(BASE_URL)
        client.login(third["_username"], third["_password"])
        if personal():
            assert client.delete(f"/contacts/{me['id']}").status_code in (200, 204)
        asks(client)
        expect(dialog.get_by_role("button", name=f"Accept {third['_username']} as a contact")).to_be_visible(
            timeout=15000)
        page.wait_for_timeout(300)
        expect(decline).to_be_focused()
    finally:
        for person in people:
            admin.delete_user(person["id"])


def test_thirty_notices_do_not_ask_thirty_times(open_page, shares):
    page, person = open_page()
    _open(page, "shared")
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path) if "/ws/" not in r.url else None)
    given = [shares(person)[0]["id"] for _ in range(30)]
    expect(page.locator("#shared-list [data-share-id]")).to_have_count(30, timeout=20000)
    assert {c.get_attribute("data-share-id") for c in page.locator("#shared-list [data-share-id]").all()} == set(given)
    _bell(page, 30)
    page.wait_for_timeout(9000)
    assert asked.count("/shares/shared-with-me") >= 1 and asked.count("/notifications") >= 1, asked
    assert max(asked.count(path) for path in set(asked)) <= 8, asked


def test_a_tables_search_and_its_open_row_stay(open_page):
    """A temporary credential is used while its owner looks at the list, narrowed to it and opened."""
    page, person = open_page()
    owner = ApiClient(BASE_URL)
    owner.login(person["_username"], person["_password"])
    made = [owner.post("/auth/temp-credentials", json={"validity_minutes": 30}) for _ in range(3)]
    assert {r.status_code for r in made} == {200}, made[0].text
    cred, other = made[0].json(), made[1].json()
    _open(page, "temp-creds")
    page.select_option("#tc-status-filter", "all")
    rows = page.locator("#active-temp-creds .cred-row")
    expect(rows).to_have_count(3, timeout=10000)
    search = page.locator("#table-search-temp-creds")
    search.fill(cred["temp_username"])
    mine = page.locator(f'#active-temp-creds .cred-row[data-id="{cred["temp_username"]}"]')
    mine.click()
    detail = page.locator(f'#active-temp-creds .exp-detail[data-id="{cred["temp_username"]}"]')
    expect(detail).to_be_visible()
    search.evaluate("(box) => box.blur()")

    ApiClient(BASE_URL).login(cred["temp_username"], cred["credential"])
    _bell(page, 1)
    expect(mine).to_contain_text("Used", timeout=10000)
    expect(search).to_have_value(cred["temp_username"])
    expect(detail).to_be_visible()
    expect(page.locator(f'#active-temp-creds .cred-row[data-id="{other["temp_username"]}"]')).to_be_hidden()
    _quiet(page)


@BOTH
def test_an_administrators_menu_counts_the_requests_that_wait_for_them(open_page, admin, temp_user, viewport, scheme):
    """A second change of someone's sign-in details waits for another administrator, on whatever page that one is."""
    page, person = open_page(viewport, scheme, role="admin")
    number = page.locator("#nav-users-count")
    # The accounts the shared administrator just made cannot decide or ask for each other until they are independent.
    make_independent(person["id"])
    asker_account = admin.create_user(role="admin")
    make_independent(asker_account["id"])
    asker = ApiClient()
    asker.login(asker_account["_username"], asker_account["_password"])
    try:
        page.wait_for_timeout(1500)
        before = int(number.text_content() or 0)
        assert asker.post(f"/users/{temp_user['id']}/reset-link").status_code == 200
        held = asker.patch(f"/users/{temp_user['id']}", json={"email": f"{unique('held')}@example.com"})
        assert held.status_code == 202, held.text
        expect(number).to_have_text(str(before + 1), timeout=10000)
        assert number.get_attribute("title").endswith("for your approval")
        expect(page.locator("#dashboard-section")).to_be_visible()
        _quiet(page)

        request_id = held.json()["held_changes"][0]["request"]["id"]
        _open(page, "users")
        page.locator(f'[data-request-id="{request_id}"]').get_by_role("button", name="Deny").click()
        page.click("#confirm-modal-confirm-btn", timeout=10000)
        expect(number).to_have_text(str(before or ""), timeout=10000)
    finally:
        admin.delete_user(asker_account["id"])
