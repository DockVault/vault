"""In real browsers: a person who can use zero-knowledge vaults and has no encryption key is told so, quietly.

A red mark stands on the account button and on "Encryption key" in its menu, with words for a screen reader, and a
slim line under the top bar says it with "Set it up" and "Not now". "Not now" hides the line until the next
sign-in, never the marks; the key ends both. Who is told at all is the server's: tests/test_key_notice.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_account_menu, open_appearance
from _chat_settings_live import put_chat_setting
from _ui_hand_over import sign_out
from conftest import ApiClient, ensure_ecc_keypair, personal, unique
from _ui_encryption_key import ACCOUNTS, MAIN, OTHER, STATUS, WINDOW, at, enter, leave_the_rest, open_the_set_up
from test_ui_accessibility import _findings, _said

pytestmark = pytest.mark.ui

SKINS = pytest.mark.parametrize("skin", ["v1", "v2"])
LINE = "#key-line"
WORDS = "Your encryption key is not set up yet. You need it for your calendar and for zero-knowledge vaults."
WITHOUT = "Your encryption key is not set up yet. You need it for zero-knowledge vaults."
AVATAR_MARK, ROW_MARK = "#profile-key-mark", "#encryption-key-mark"
BELL = "/notifications/unread-count"


@pytest.fixture
def allowed(admin):
    """Zero-knowledge vaults switched on by the administrators, as saved before afterwards. Yields the switch."""
    before = admin.get("/settings").json().get("zero_knowledge_enabled")

    def switch(on):
        assert admin.put("/settings", json={"zero_knowledge_enabled": on}).status_code == 200
    switch(True)
    yield switch
    switch(before is not False)


@pytest.fixture
def person(admin, allowed):
    made = []

    def make(role="user"):
        made.append(admin.create_user(role=role))
        return made[-1]
    yield make
    for p in made:
        admin.delete_user(p["id"])


def _look(page: Page, skin="v2", theme="light"):
    page.add_init_script(f"if (!localStorage.getItem('ui')) {{ localStorage.setItem('ui', '{skin}');"
                         f" localStorage.setItem('theme', '{theme}'); }}")


def _sign_in(page: Page, username, password):
    if page.url == "about:blank":
        page.goto("/")
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _enter(page: Page, account):
    _sign_in(page, account["_username"], account["_password"])


def _told(page: Page, line=True):
    expect(page.locator(AVATAR_MARK)).to_be_visible(timeout=10000)
    expect(page.locator(LINE)).to_be_visible() if line else expect(page.locator(LINE)).to_be_hidden()


def _not_told(page: Page):
    expect(page.locator(AVATAR_MARK)).to_be_hidden(timeout=10000)
    expect(page.locator(LINE)).to_be_hidden()
    expect(page.locator("#profile-btn")).to_have_accessible_name(re.compile(r" Account menu$"))


def _the_minute_passes(page: Page):
    """The bell's request, as its timer sends it once a minute; returns the paths it asked."""
    with page.expect_response(lambda r: BELL in r.url) as answered:
        page.evaluate("() => refreshNotifUnread()")
    assert answered.value.ok, answered.value.status
    return answered.value.url.split(BELL)[1]


@SKINS
@pytest.mark.parametrize("size", [(1280, 800), (375, 812)], ids=["desktop", "phone"])
def test_the_marks_and_the_line(page: Page, person, skin, size):
    page.set_viewport_size({"width": size[0], "height": size[1]})
    _look(page, skin)
    _enter(page, person())
    _told(page)
    line = page.get_by_role("region", name="Encryption key")
    expect(line).to_contain_text(WORDS, use_inner_text=True)
    expect(line.get_by_role("button", name="Set it up")).to_be_visible()
    expect(line.get_by_role("button", name="Not now")).to_be_visible()

    # Right under the top bar and slim, over nothing: the page starts where it ends.
    at = page.evaluate("""() => {
        const box = (s) => { const b = document.querySelector(s).getBoundingClientRect();
                             return {top: b.top, bottom: b.bottom, left: b.left, right: b.right}; };
        return {line: box('#key-line'), bar: box('.navbar'), page: box('.app-layout'), mark: box('#profile-key-mark'),
                avatar: box('#profile-avatar'),
                position: getComputedStyle(document.getElementById('key-line')).position,
                wide: document.documentElement.scrollWidth, window: window.innerWidth};
    }""")
    assert at["bar"]["top"] == 0 and at["position"] == "static", at
    assert abs(at["line"]["top"] - at["bar"]["bottom"]) <= 1, at
    assert at["line"]["bottom"] - at["line"]["top"] <= (40 if size[0] == 1280 else 90), at["line"]
    assert abs(at["page"]["top"] - at["line"]["bottom"]) <= 1, at
    assert at["wide"] <= at["window"], "the page scrolls sideways"
    # The mark sits on the avatar's upper right corner.
    assert at["mark"]["left"] < at["avatar"]["right"] <= at["mark"]["right"] + 3, at
    assert at["mark"]["top"] <= at["avatar"]["top"] + 3, at

    # The marks have words: the button's name, and the row's.
    expect(page.locator("#profile-btn")).to_have_accessible_name(
        re.compile(r"^\S+ Account menu\. Your encryption key is not set up yet\.$"))
    open_account_menu(page)
    expect(page.locator(ROW_MARK)).to_be_visible()
    expect(page.get_by_role("button", name="Encryption key not set up yet", exact=True)).to_be_visible()


@SKINS
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_the_line_the_menu_and_a_dialog_of_it_have_no_serious_finding(page: Page, person, skin, theme):
    """The looks in the panel are read in the light theme only, as test_ui_accessibility.py reads every screen."""
    page.emulate_media(reduced_motion="reduce")
    page.set_viewport_size({"width": 1280, "height": 800})
    _look(page, skin, theme)
    _enter(page, person())
    _told(page)
    found = _findings(page, "the line", LINE)
    open_account_menu(page)
    found += _findings(page, "the account menu", ".navbar")
    if theme == "light":
        open_appearance(page)
        found += _findings(page, "the looks", "#appearance-panel")
    page.locator("#profile-dropdown").get_by_role("button", name="Who can find me").click()
    dialog = page.get_by_role("dialog", name="Who can find me")
    expect(dialog.get_by_role("button", name="Save")).to_be_visible()
    found += _findings(page, "who can find me", ".modal.active .modal-footer")
    assert found == [], _said(found)


def test_not_now_hides_the_line_until_the_next_sign_in_and_never_the_marks(page: Page, person):
    _look(page)
    account = person()
    _enter(page, account)
    _told(page)
    other = page.context.new_page()                              # the same sign-in in a second tab
    other.goto("/")
    _told(other)

    page.get_by_role("button", name="Not now").focus()
    page.keyboard.press("Enter")
    _told(page, line=False)
    expect(page.locator("#profile-btn")).to_be_focused()
    _told(other, line=False)
    other.close()
    page.reload()
    _told(page, line=False)
    _the_minute_passes(page)
    _told(page, line=False)

    # The next sign-in says it again; nothing of the last one's choice is left in the browser at its end.
    sign_out(page)
    assert page.evaluate("() => localStorage.getItem('dv_key_line_hidden')") is None
    _enter(page, account)
    _told(page)


def test_not_now_ends_with_its_sign_in_even_without_a_sign_out(page: Page, person):
    _look(page)
    account = person()
    _enter(page, account)
    _told(page)
    page.get_by_role("button", name="Not now").click()
    _told(page, line=False)
    # The browser comes back without its session (it ran out while the browser was closed), with the choice still kept.
    page.goto("/health")
    page.context.clear_cookies()
    page.evaluate("() => ['authToken', 'authTokenAt'].forEach((k) => localStorage.removeItem(k))")
    kept = page.evaluate("() => localStorage.getItem('dv_key_line_hidden')")
    assert kept
    page.goto("/")
    _enter(page, account)
    _told(page)


def test_an_answer_from_before_the_key_changes_nothing(page: Page, person):
    _look(page)
    account = person()
    _enter(page, account)
    _told(page)
    held = []

    def hold(route):
        held.append((route, route.fetch()))
    page.route(f"**{BELL}*", hold)
    page.evaluate("() => { window.__asked = refreshNotifUnread(); }")
    for _ in range(50):
        if held:
            break
        page.wait_for_timeout(100)
    assert held and held[0][1].json()["encryption_key"] == "missing"

    # The key is made while the answer is on its way.
    open_the_set_up(page)
    enter(page, new="orchid-lantern-72", again="orchid-lantern-72")
    leave_the_rest(page)
    expect(page.locator(STATUS)).to_contain_text("set up and active", timeout=20000)
    _not_told(page)
    route, answer = held[0]
    route.fulfill(response=answer)
    page.evaluate("() => window.__asked")
    _not_told(page)


def test_the_key_ends_it_at_once(page: Page, person):
    _look(page)
    account = person()
    _enter(page, account)
    _told(page)
    page.get_by_role("button", name="Set it up").click()
    at(page, "passphrase")
    expect(page.locator(ACCOUNTS)).to_be_hidden()
    enter(page, new="orchid-lantern-72", again="orchid-lantern-72")
    at(page, "post-quantum", "choice")
    _not_told(page)
    leave_the_rest(page)
    _not_told(page)
    # The window gives the focus back to something that is still there.
    expect(page.locator(WINDOW)).to_have_count(0)
    expect(page.locator("#profile-btn")).to_be_focused()
    assert _the_minute_passes(page) == "", "a page that knows of a key asks for it no more"
    open_account_menu(page)
    expect(page.get_by_role("button", name="Encryption key", exact=True)).to_be_visible()
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    _the_minute_passes(page)
    _not_told(page)


def test_the_line_names_the_calendar_only_where_there_is_one(page: Page, admin, person):
    """And not once the next person signs in who has none. Mutations: always, never: each caught."""
    def calendar(on):
        saved = put_chat_setting(admin, "calendar_enabled", on)
        assert saved.status_code == 200, saved.text
        for _ in range(100):
            if admin.get("/calendar/config").json()["available"] is on:
                return
            page.wait_for_timeout(300)
        raise AssertionError("the setting did not take effect")
    _look(page)
    line = page.locator(LINE)
    account = person()
    _enter(page, account)
    _told(page)
    expect(line).to_contain_text(WORDS, use_inner_text=True)
    sign_out(page)
    assert page.locator("#key-line-calendar").evaluate("(node) => node.hidden")
    try:
        calendar(False)
        _enter(page, account)
        _told(page)
        page.wait_for_load_state("networkidle")
        expect(line).to_contain_text(WITHOUT, use_inner_text=True)
    finally:
        calendar(True)


@pytest.mark.parametrize("vaults", [True, False], ids=["with-zero-knowledge-vaults", "without"])
def test_a_new_event_opens_the_set_up_and_then_the_event(page: Page, person, allowed, vaults):
    """Whoever pressed "New event" first of all read an error that sent them to another menu. Where nobody can make a
    zero-knowledge vault no line says that a key is missing, and an event needs one all the same. After the last step
    the event's window is there, and they write. Mutations: the error is said as it was; they stand before the week
    again and have to press once more: caught."""
    _look(page)
    account = person()
    allowed(vaults)
    _enter(page, account)
    page.click('.sidebar-item[data-section="calendar"]')
    calendar = page.locator("#calendar-root")
    calendar.get_by_role("button", name="New event").first.click()
    expect(at(page, "passphrase")).to_contain_text("It protects what you write in your calendar.")
    expect(page.locator(".toast")).to_have_count(0)
    enter(page, new="orchid-lantern-72", again="orchid-lantern-72")
    at(page, "post-quantum", "choice")
    page.check(f"{WINDOW}-choose-later")
    page.click(MAIN)
    at(page, "file", "new")
    page.click(OTHER)
    at(page, "done")
    expect(page.locator(MAIN)).to_have_text("Go on to your new event")
    page.click(MAIN)
    expect(page.locator(WINDOW)).to_have_count(0)
    window = page.locator(".cal-window")
    expect(window.get_by_label("Title")).to_be_focused()
    page.keyboard.type("Dentist")
    window.get_by_role("button", name="Save", exact=True).click()
    expect(window).to_have_count(0)
    expect(calendar.get_by_role("button", name=re.compile("^Dentist")).first).to_be_visible()


def test_allowed_later_or_set_up_elsewhere_it_follows_with_no_request_of_its_own(page: Page, person, allowed):
    _look(page)
    account = person()
    allowed(False)
    _enter(page, account)
    page.wait_for_load_state("networkidle")
    _not_told(page)
    asked = []
    page.on("request", lambda r: asked.append(r.url.split("/", 3)[3]) if r.resource_type in ("fetch", "xhr") else None)
    allowed(True)
    _the_minute_passes(page)
    _told(page)
    client = ApiClient()                                          # their other device
    client.login(account["_username"], account["_password"])
    ensure_ecc_keypair(client)
    _the_minute_passes(page)
    _not_told(page)
    _the_minute_passes(page)
    path = BELL.lstrip("/")
    bells = [a for a in asked if a.startswith(path)]
    assert set(bells[:-1]) == {f"{path}?encryption_key=true"} and bells[-1] == path, bells
    assert not [a for a in asked if "zk-enabled" in a], asked


def test_never_for_someone_from_outside_or_a_temporary_credential(browser, page: Page, person):
    _look(page)
    _enter(page, person(role="external"))
    page.wait_for_load_state("networkidle")
    _not_told(page)
    _the_minute_passes(page)
    _not_told(page)

    owner = person()
    client = ApiClient()
    client.login(owner["_username"], owner["_password"])
    made = client.post("/auth/temp-credentials", json={"validity_minutes": 30, "note": unique("key")})
    if personal():                                               # it makes no temporary credentials
        assert made.status_code == 403, made.text
        return
    assert made.status_code == 200, made.text
    context = browser.new_context(base_url=client.base_url)
    try:
        other = context.new_page()
        _sign_in(other, made.json()["temp_username"], made.json()["credential"])
        other.wait_for_load_state("networkidle")
        _not_told(other)
    finally:
        context.close()


def test_the_line_waits_for_a_dialog_and_lets_a_notice_go_first(page: Page, person, allowed):
    """And for a group call on the whole window: tests/test_ui_group_calls.py."""
    _look(page)
    account = person()
    allowed(False)
    _enter(page, account)
    page.wait_for_load_state("networkidle")
    page.click('.sidebar-item[data-section="vaults"]')
    page.click("#create-vault-btn")
    dialog = page.locator("#create-vault-modal .modal-content")
    expect(dialog).to_be_visible()
    page.wait_for_timeout(600)                                   # its opening movement
    before = dialog.bounding_box()
    allowed(True)
    _the_minute_passes(page)
    expect(page.locator(AVATAR_MARK)).to_be_visible()             # the mark moves nothing
    page.wait_for_timeout(1500)
    expect(page.locator(LINE)).to_be_hidden()
    assert dialog.bounding_box() == before
    page.keyboard.press("Escape")
    expect(dialog).to_be_hidden()
    expect(page.locator(LINE)).to_be_visible(timeout=5000)

    # One line at a time: a notice the person has to read stands alone.
    page.evaluate("() => NoticeBanner.show({ id: 'probe', text: 'A notice to read.', href: '/recording' })")
    expect(page.locator(LINE)).to_be_hidden()
    page.get_by_role("button", name="I've read it").click()
    expect(page.locator(LINE)).to_be_visible()


@SKINS
def test_the_side_menu_ends_with_the_window_under_the_line(page: Page, person, skin):
    """Mutation: the side menu's height without the line's, or the page's: its foot is below the window, or a short
    page scrolls by the line's height, caught. Another: the height follows a step behind, as the menu's width does
    when it is collapsed: a moment after "Not now" it still ends above the window's edge, caught."""
    page.set_viewport_size({"width": 1366, "height": 768})
    _look(page, skin)
    _enter(page, person())
    _told(page)
    page.evaluate("() => navigateToSection('vaults')")                       # a short page in both looks
    expect(page.locator("#vaults-list .vault-card")).to_have_count(1)
    ends = """() => ({ menu: Math.round(document.querySelector('.sidebar').getBoundingClientRect().bottom),
        page: document.documentElement.scrollHeight, line: document.getElementById('key-line').offsetHeight })"""
    with_line = page.evaluate(ends)
    assert with_line["line"] > 0 and (with_line["menu"], with_line["page"]) == (768, 768), with_line
    page.get_by_role("button", name="Not now").click()
    _told(page, line=False)
    assert page.evaluate(ends) == {"menu": 768, "page": 768, "line": 0}


@pytest.mark.parametrize("theme", ["light", "dark"])
@SKINS
def test_the_words_read_at_aa(page: Page, person, skin, theme):
    _look(page, skin, theme)
    _enter(page, person())
    _told(page)
    ratios = page.evaluate(r"""() => {
        const paint = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
        const rgb = (...layers) => {                       // what the layers come to on the screen
            layers.forEach((c) => { paint.fillStyle = c; paint.fillRect(0, 0, 1, 1); });
            return Array.from(paint.getImageData(0, 0, 1, 1).data).slice(0, 3);
        };
        const lum = (c) => c.map((v) => v / 255).map((v) => (v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4))
            .reduce((sum, v, i) => sum + v * [.2126, .7152, .0722][i], 0);
        const ratio = (a, b) => {
            const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
            return (x + .05) / (y + .05);
        };
        const line = document.getElementById('key-line');
        const under = rgb('#fff', getComputedStyle(line).backgroundColor);
        const said = ['.key-line-text', '#key-line-set-up', '#key-line-not-now']
            .map((s) => ratio(rgb(getComputedStyle(line.querySelector(s)).color), under));
        const mark = document.getElementById('profile-key-mark');
        const bar = getComputedStyle(document.querySelector('.navbar')).backgroundColor;
        said.push(ratio(rgb(getComputedStyle(mark).backgroundColor), rgb('#fff', bar)) + 1.5);   // 3:1 for a mark
        return said;
    }""")
    assert min(ratios) >= 4.5, ratios


def test_the_chat_still_ends_above_the_windows_edge(page: Page, person):
    page.set_viewport_size({"width": 1280, "height": 800})
    _look(page)
    _enter(page, person())
    _told(page)
    item = page.locator('.sidebar-item[data-section="chats"]')
    expect(item).to_be_visible(timeout=15000)   # shown once the chat has said that it is on
    item.click()
    expect(page.locator(".chat-shell")).to_be_visible(timeout=15000)
    bottom = page.evaluate("() => document.querySelector('.chat-shell').getBoundingClientRect().bottom")
    assert bottom <= 800, bottom
    page.get_by_role("button", name="Not now").click()
    # With the line gone the chat takes its height back.
    page.wait_for_function("""() => getComputedStyle(document.documentElement)
        .getPropertyValue('--key-line-height').trim() === '0px'""")
    assert page.evaluate("() => document.querySelector('.chat-shell').getBoundingClientRect().bottom") <= 800
