"""The notification bell renders its feed safely.

Drives the render helpers directly against the always-present navbar bell DOM (deterministic, no live
events needed): the badge count/threshold/hidden states, unread styling, the empty state, and — most
importantly — that a notification title/body carrying another user's name or a file name is rendered
as TEXT (createElement + textContent), never as HTML.
"""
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


def test_bell_renders_and_is_xss_safe(page: Page, admin_creds):
    _login(page, admin_creds["username"], admin_creds["password"])
    res = page.evaluate(
        """() => {
            window.__xss = false;
            notifItems = [
                { id: 'n1', type: 'share_received',
                  title: '<img src=x onerror="window.__xss=true">',
                  body: 'shared "<b>secret.pdf</b>" with you', is_read: false,
                  created_at: new Date().toISOString(), target: '#shared' },
                { id: 'n2', type: 'temp_login', title: 'Temporary credential signed in',
                  body: null, is_read: true, created_at: new Date().toISOString(),
                  target: '#temp-creds' }
            ];
            notifUnread = 1;
            renderNotifications();
            const list = document.getElementById('notif-list');
            const rows = list.querySelectorAll('.notif-item');
            const badge = document.getElementById('notif-badge');
            return {
                rows: rows.length,
                badgeShown: !badge.hidden,
                badgeText: badge.textContent,
                xssFired: window.__xss === true,
                titleText: rows[0].querySelector('.notif-item-title').textContent,
                firstUnread: rows[0].classList.contains('unread'),
                secondRead: !rows[1].classList.contains('unread'),
                emptyHidden: document.getElementById('notif-empty').style.display === 'none'
            };
        }"""
    )
    assert res["rows"] == 2, res
    assert res["badgeShown"] and res["badgeText"] == "1", res
    assert res["xssFired"] is False, "notification title must render as text, not execute HTML"
    assert "<img" in res["titleText"], "the literal title text should be present (escaped)"
    assert res["firstUnread"] is True and res["secondRead"] is True, res
    assert res["emptyHidden"] is True, res


def test_bell_badge_thresholds_and_empty_state(page: Page, admin_creds):
    _login(page, admin_creds["username"], admin_creds["password"])
    res = page.evaluate(
        """() => {
            const out = {};
            notifItems = []; notifUnread = 0; renderNotifications();
            out.zeroHidden = document.getElementById('notif-badge').hidden;
            out.emptyShown = document.getElementById('notif-empty').style.display !== 'none';
            notifUnread = 150; updateNotifBadge();
            out.capped = document.getElementById('notif-badge').textContent;
            out.cappedShown = !document.getElementById('notif-badge').hidden;
            return out;
        }"""
    )
    assert res["zeroHidden"] is True, "badge hides at zero unread"
    assert res["emptyShown"] is True, "empty state shows when there are no notifications"
    assert res["capped"] == "99+" and res["cappedShown"] is True, res


def test_a_notice_about_your_own_account_opens_your_account(page: Page, admin):
    """A notice that an administrator changed your sign-in details points at your own account
    (#profile/sign-in): clicking it opens "Your account" there, where it can be seen and acted on, rather than only
    marking the notice read. A real notice: an administrator creates a reset link for the account."""
    user = admin.create_user()
    try:
        assert admin.post(f"/users/{user['id']}/reset-link").status_code == 200
        _login(page, user["_username"], user["_password"])
        page.click("#notif-btn")
        notice = page.locator("#notif-list .notif-item", has_text="password reset link was created")
        expect(notice).to_have_count(1, timeout=10000)
        expect(page.locator("#user-settings-modal")).to_be_hidden()
        notice.click()
        expect(page.locator("#user-settings-modal")).to_be_visible(timeout=5000)
        expect(page.locator("#us-tab-sign-in")).to_have_attribute("aria-selected", "true")
        expect(page.locator("#us-password-change")).to_be_visible()
    finally:
        admin.delete_user(user["id"])


LINES = """() => {
    const at = new Date().toISOString(), id = '11111111-1111-4111-8111-111111111111';
    const line = (n, title, person) => ({ id: n, type: 'calendar_invited', title, body: null, is_read: true,
        created_at: at, target: '#shared', person });
    notifItems = [
        line('n1', 'lena invited you to an event', { id, username: 'lena', at: 0 }),
        line('n2', 'A vote about the time of an event of vote ends soon', { id, username: 'vote', at: 37 }),
        line('n3', 'lena cancelled an event', { id, username: 'marco', at: 0 }),
        line('n4', '<img src=x> keeps the time', { id, username: '<img src=x>', at: 0 }),
        line('n5', 'Somebody suggests another time for an event')];
    window.went = 0;
    onNotifClick = () => { window.went += 1; };
    renderNotifications();
    document.getElementById('notif-menu').classList.add('active');
}"""


def test_a_name_in_the_bell_opens_the_person_s_card_and_the_rest_of_the_line_its_event(page: Page, admin_creds):
    """The line reads as before. Mutations: the title as plain text, the first place the name could stand, a name that
    is not the line's, a press on the name that also opens the event, a press in the card that closes the list: each
    caught."""
    page.route("**/people/*/card", lambda route: route.fulfill(json={
        "id": "11111111-1111-4111-8111-111111111111", "username": "lena", "full_name": "Lena Fischer"}))
    page.route("**/notifications?*", lambda route: route.abort())
    _login(page, admin_creds["username"], admin_creds["password"])
    page.evaluate(LINES)
    titles = page.locator("#notif-list .notif-item-title")
    assert titles.all_text_contents() == [
        "lena invited you to an event", "A vote about the time of an event of vote ends soon",
        "lena cancelled an event", "<img src=x> keeps the time", "Somebody suggests another time for an event"]
    assert titles.nth(1).evaluate("(one) => one.firstChild.textContent") == "A vote about the time of an event of "
    assert titles.evaluate_all("(all) => all.map((one) => one.querySelectorAll('[data-card-id]').length)") == [
        1, 1, 0, 1, 0]
    lower = titles.first.locator(".person-chip").evaluate("""(chip) => {
        const bottom = (node) => {
            const range = document.createRange();
            range.selectNodeContents(node);
            return range.getClientRects()[0].bottom;
        };
        return Math.abs(bottom(chip.querySelector('.person-name').firstChild) - bottom(chip.nextSibling));
    }""")
    assert lower < 0.1, "the name stands on the line of the words beside it"
    expect(titles.locator("img")).to_have_count(0)
    card = page.locator(".person-card")
    name = titles.nth(1).locator("[data-card-id]")
    assert name.inner_text() == "vote"
    name.hover()
    expect(card).to_contain_text("Lena Fischer")
    card.locator(".person-card-name").click()
    expect(page.locator("#notif-menu")).to_be_visible()
    expect(card).to_be_visible()
    page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    expect(page.locator("#notif-menu")).to_be_visible()
    for opens in (lambda: titles.nth(0).locator("[data-card-id]").click(),
                  lambda: (titles.nth(0).locator("[data-card-id]").focus(), page.keyboard.press("Alt+Enter"))):
        opens()
        expect(card).to_be_visible()
        page.keyboard.press("Escape")
        expect(card).to_have_count(0)
    assert page.evaluate("() => window.went") == 0
    titles.nth(0).get_by_text("invited you to an event").click(position={"x": 120, "y": 8})
    assert page.evaluate("() => window.went") == 1
