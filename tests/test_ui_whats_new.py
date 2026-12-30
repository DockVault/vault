"""What's new after an update (static/js/whats-new.js), in real browsers: the dot, the card, the window, the page with
every version and "Show me", in both interfaces, light and dark, on a desktop and on a phone.

An update is made by setting the version a person last saw back in the database: the route only ever raises it. The
texts of a version that is not running yet are looked at by answering the page's own question for it (``_told_all``),
so every highlight and every place it points at is tried before the release. What a person is told, and that nobody is
told more than is theirs, is in tests/test_whats_new.py; the page's own rules in tests/test_whats_new_page.py.
"""
import json
import re
from contextlib import nullcontext
from pathlib import Path
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Error, Page, expect

from _account_change_helpers import psql
from _settings_ui import settings_put_back
from conftest import ApiClient, personal, unique
from test_api_receiver_upload import receivers_enabled  # noqa: F401
from test_ui_accessibility import _findings, _said
from test_ui_widths import OVERFLOW_JS

pytestmark = pytest.mark.ui

FILE = json.loads((Path(__file__).resolve().parent.parent / "static" / "whats-new.json").read_text(encoding="utf-8"))
VERSIONS = FILE["versions"]
NEWEST = VERSIONS[0]["version"]
DESKTOP, PHONE, NARROW = ({"width": 1280, "height": 800}, {"width": 390, "height": 844}, {"width": 375, "height": 812})
EVERYWHERE = pytest.mark.parametrize(
    "skin,theme,size",
    [("v1", "light", DESKTOP), ("v1", "dark", PHONE), ("v2", "dark", DESKTOP), ("v2", "light", NARROW)],
    ids=["v1-light-desktop", "v1-dark-390", "v2-dark-desktop", "v2-light-375"])
WINDOW, CARD, PAGE = "#whats-new-window", "#whats-new-card", "#whats-new-page"
TITLE = f"{WINDOW} .wt-words > .wt-copy .wt-title"
SHOW_ME = f"{WINDOW} .wt-words > .wt-copy .wn-show-me"
RING, WORDS = ".wn-show-ring", ".wn-show-box"

# What a highlight may need that a personal deployment has: what it does not have, nobody is told of there
# (app/core/whats_new.py). test_a_personal_deployment_tells_what_these_tests_think asks the vault itself.
# The people the tests make there may have more vaults, zero-knowledge ones too, and publish links (HOST_GRANTS in
# tests/conftest.py).
ON_A_PERSONAL_ONE = {"photos", "chats", "push", "links", "vault-groups", "administration-on-demand",
                     "zero-knowledge", "post-quantum-key", "passkey-offer", "calendar", "calendar-choice",
                     "notes-encryption"}


def _told_in(highlight):
    """The version that tells of ``highlight``."""
    return next(v["version"] for v in VERSIONS if any(h["id"] == highlight for h in v["highlights"]))


def _theirs(version, administrators: bool):
    """The highlights of ``version`` that a person, or an administrator, is told of on this deployment."""
    return [h for h in version["highlights"] if (administrators or h["for"] == "everyone")
            and not (personal() and set(h.get("needs", ())) - ON_A_PERSONAL_ONE)]


@pytest.fixture
def person(admin):
    """Somebody with a vault of their own, so there is one to put into a group."""
    p = admin.create_user(role="user")
    client = ApiClient()
    client.login(p["_username"], p["_password"])
    # On a personal deployment a person's first vault is their main one, which stands in no group.
    vaults = [client.create_vault(name=unique(name)) for name in (["Home"] if personal() else []) + ["Plans"]]
    p.update(client=client)
    yield p
    for vault in reversed(vaults):
        client.delete_vault(vault["id"])
    admin.delete_user(p["id"])


@pytest.fixture
def newcomer(admin):
    """Somebody with no vault of their own."""
    p = admin.create_user(role="user")
    yield p
    admin.delete_user(p["id"])


@pytest.fixture
def upload_links_off(admin):
    if personal():                              # they are on there, and nobody can turn them off
        yield
        return
    before = admin.get("/settings").json()["public_receivers_enabled"]
    admin.put("/settings", json={"public_receivers_enabled": False}).raise_for_status()
    yield
    admin.put("/settings", json={"public_receivers_enabled": before}).raise_for_status()


@pytest.fixture
def an_administrator(admin):
    a = admin.create_user(role="admin")
    yield a
    admin.delete_user(a["id"])


def _told(person):
    return person["client"].get("/users/me/preferences").json()["whats_new"]


def _updated(person, seen="0.39.0"):
    """The vault was updated since the person's last visit; answers what they are told."""
    assert person["client"].post("/users/me/whats-new", json={"seen": "0.39.1"}).status_code == 200
    psql(f"UPDATE user_preferences SET preferences = (preferences::jsonb - 'whats_new_dismissed' || "
         f"'{{\"whats_new_seen\": \"{seen}\"}}'::jsonb)::json WHERE user_id = '{person['id']}'")
    told = _told(person)
    assert told["dot"] and told["card"] and told["new"][0] == told["version"], told
    return told


def _sign_in(page: Page, person, skin="v2", theme="light", size=None, motion="reduce"):
    page.set_viewport_size(size or DESKTOP)
    page.emulate_media(reduced_motion=motion)
    page.add_init_script(f"localStorage.setItem('ui', '{skin}'); localStorage.setItem('theme', '{theme}');")
    page.goto("/")
    page.fill("#username", person["_username"])
    page.fill("#password", person["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    expect(page.locator("#nav-whats-new")).to_have_css("display", "flex", timeout=15000)
    # The entry is theirs; the menu itself shows once all of its entries are decided.
    expect(page.locator("#sidebar")).not_to_have_class(re.compile("menu-held"), timeout=15000)


def _told_all(page: Page, administrators: bool):
    """The page is told of every version of the file, as on the newest one after an update from before them all."""
    items = {v["version"]: [h["id"] for h in _theirs(v, administrators)] for v in VERSIONS}
    block = {"version": NEWEST, "since": "0.39.0", "items": items, "off": [], "new": list(items), "dot": True,
             "card": {"words": [h["short"] for h in _theirs(VERSIONS[0], administrators)[:3]], "more": True}}

    def answer(route):
        if route.request.method != "GET":
            route.fallback()
            return
        try:
            came = route.fetch()
            route.fulfill(response=came, json={**came.json(), "whats_new": block})
        except Error as e:      # the page asked again as its test ended: the next test is not to fail for it
            if "disposed" not in str(e) and "closed" not in str(e):
                raise
    page.route("**/users/me/preferences", answer)
    page.route("**/users/me/whats-new", lambda route: route.fulfill(json={"seen": NEWEST, "dismissed": None}))
    return items


def _fits(page: Page, inside: str, where: str):
    """Nothing wider than the screen, and nothing of ``inside`` cut off at its sides."""
    wide = page.evaluate(OVERFLOW_JS)
    assert not wide, f"{where}: {wide}"
    cut = page.evaluate("""(sel) => { const w = document.documentElement.clientWidth;
        const out = (r) => r.width && (r.right > w + 1 || r.left < -1);
        return Array.from(document.querySelectorAll(sel + ', ' + sel + ' *'))
            .filter((n) => out(n.getBoundingClientRect())).map((n) => String(n.className)); }""", inside)
    assert cut == [], (where, cut)


def _open_from_the_card(page: Page):
    page.locator(f"{CARD} >> text=See what's new").click()
    expect(page.locator(WINDOW)).to_be_visible()


# --------------------------------------------------------------------------- the dot and the card

@EVERYWHERE
def test_after_an_update_a_dot_and_a_card_say_so_and_nothing_opens(page: Page, person, skin, theme, size):
    told = _updated(person)
    _sign_in(page, person, skin, theme, size)
    card = page.locator(CARD)
    expect(card).to_contain_text(f"Your vault was updated to {told['version']}")
    dot = "#nav-whats-new-dot" if size is DESKTOP else "#mobile-nav-toggle .menu-dot"
    expect(page.locator(dot)).to_be_visible()
    page.wait_for_load_state("networkidle")
    assert page.locator(".modal.active, .wt-root, .toast").count() == 0, "nothing opens by itself"
    _fits(page, CARD, "the card")
    found = _findings(page, "the card", CARD)
    assert not found, _said(found)

    with page.expect_response("**/users/me/whats-new"):
        page.click(f"{CARD} >> text=Dismiss")
    expect(card).to_have_text("Dismissed. What's new stays in the menu, with its dot, until you open it.")
    expect(card.locator("p")).to_be_focused()
    expect(page.locator(dot)).to_be_visible()
    now = _told(person)
    assert now["card"] is None and now["dot"] is True, "put away for good, and the dot stays"
    page.reload()
    expect(page.locator(dot)).to_be_visible(timeout=15000)
    expect(card).to_be_hidden()


def test_the_dot_sits_on_the_folded_menus_icon(page: Page, person):
    _updated(person)
    _sign_in(page, person)
    page.evaluate("() => document.getElementById('sidebar').classList.add('collapsed')")
    expect(page.locator("#nav-whats-new-dot")).to_be_visible()
    icon, dot = (page.locator(s).bounding_box() for s in ("#nav-whats-new .sidebar-icon", "#nav-whats-new-dot"))
    bar = page.locator("#sidebar").bounding_box()
    assert dot["x"] > icon["x"] and dot["x"] + dot["width"] <= bar["x"] + bar["width"], (icon, dot, bar)


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("size", [DESKTOP, {"width": 1280, "height": 420}, PHONE], ids=["wide", "low", "phone"])
def test_the_entry_stands_on_its_own_at_the_foot_of_the_menu(page: Page, person, skin, size):
    _sign_in(page, person, skin=skin, size=size)
    if size is PHONE:
        page.click("#mobile-nav-toggle")
        expect(page.locator("#sidebar")).to_be_in_viewport()
    entry, foot = page.locator("#nav-whats-new"), page.locator("#sidebar .sidebar-foot")
    expect(entry).to_be_in_viewport(ratio=1)        # without any scrolling, also where the menu is longer than the window
    rail, at = page.locator("#sidebar").bounding_box(), entry.bounding_box()
    assert 0 <= rail["y"] + rail["height"] - at["y"] - at["height"] <= 16, (rail, at)
    others = page.locator("#sidebar nav .sidebar-item:visible")
    expect(others.nth(4)).to_be_visible()           # what depends on the vault's settings comes in a moment later
    others = others.all()
    # What goes on under it does not show through.
    assert not re.search(r"rgba\(.*, 0(\.\d+)?\)|/ 0?\.\d+\)", foot.evaluate("e => getComputedStyle(e).backgroundColor"))
    for other in others:                            # and nothing of the menu stays behind it
        other.evaluate("e => e.scrollIntoView({block: 'nearest'})")
        box = other.bounding_box()
        assert box["y"] + box["height"] <= foot.bounding_box()["y"] + 0.5, other.inner_text()
        assert abs(entry.bounding_box()["y"] - at["y"]) < 1, "it stays where it is as the menu is scrolled"
    entry.click()
    expect(page.locator("#whats-new-section")).to_be_visible()


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("size", [{"width": 1280, "height": 256}, {"width": 320, "height": 256}], ids=["wide", "phone"])
def test_in_a_very_low_window_the_foot_leaves_the_menu_its_room(page: Page, person, skin, size):
    """1280 x 1024 at 400 % zoom is a window of 320 x 256: the entry is the menu's last one there, not above it."""
    _sign_in(page, person, skin=skin)
    page.set_viewport_size(size)
    if size["width"] < 768:
        page.click("#mobile-nav-toggle")
        expect(page.locator("#sidebar")).to_be_in_viewport()
    foot = page.locator("#sidebar .sidebar-foot")
    assert foot.evaluate("e => getComputedStyle(e).position") == "static"
    others = page.locator("#sidebar nav .sidebar-item:visible")
    expect(others.nth(4)).to_be_visible()           # what depends on the vault's settings comes in a moment later
    others = others.all()
    for item in [*others, page.locator("#nav-whats-new")]:
        item.click(trial=True, timeout=5000)        # scrolled to, and nothing stands over it
    page.click("#nav-whats-new")
    expect(page.locator("#whats-new-section")).to_be_visible()


def test_a_new_account_is_told_nothing(page: Page, person):
    _sign_in(page, person)
    expect(page.locator("#nav-whats-new-dot")).to_be_hidden()
    expect(page.locator(CARD)).to_be_hidden()
    expect(page.locator("#mobile-nav-toggle .menu-dot")).to_be_hidden()


def test_a_temporary_credential_gets_neither_entry_nor_dot_nor_card(page: Page, person):
    _updated(person)
    made = person["client"].post("/auth/temp-credentials", json={"validity_minutes": 30, "note": unique("new")})
    assert made.status_code == 200, made.text
    page.goto("/")
    page.fill("#username", made.json()["temp_username"])
    page.fill("#password", made.json()["credential"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_load_state("networkidle")
    for what in ("#nav-whats-new", "#nav-foot", "#nav-whats-new-dot", CARD):
        expect(page.locator(what)).to_be_hidden()


def test_the_switch_hides_dot_and_card_and_leaves_the_entry(page: Page, person, admin):
    _updated(person)
    kept = settings_put_back(admin, tell_whats_new=True)
    next(kept)
    try:
        assert admin.put("/settings", json={"tell_whats_new": False}).status_code == 200
        _sign_in(page, person)
        page.wait_for_load_state("networkidle")
        expect(page.locator("#nav-whats-new-dot")).to_be_hidden()
        expect(page.locator(CARD)).to_be_hidden()
        page.evaluate("() => navigateToSection('whats-new')")
        expect(page.locator(f"{PAGE} .wn-entry").first).to_be_visible()
    finally:
        next(kept, None)
    assert admin.get("/settings").json()["tell_whats_new"] is True


def test_a_page_load_asks_for_nothing_more(page: Page, person):
    _updated(person)
    asked = []
    page.on("request", lambda r: asked.append((r.method, r.url.split("/", 3)[-1])))
    _sign_in(page, person)
    page.wait_for_load_state("networkidle")
    mine = [a for a in asked if "whats-new" in a[1]]
    assert sorted(url.split("?")[0] for _m, url in mine) == ["static/css/whats-new.css", "static/js/whats-new.js"], mine


# --------------------------------------------------------------------------- the window

def test_the_window_by_keyboard_alone(page: Page, person):
    told = _updated(person)
    _sign_in(page, person)
    first = VERSIONS[[v["version"] for v in VERSIONS].index(told["version"])]
    titles = [h["title"] for h in first["highlights"] if h["id"] in told["items"][told["version"]]]
    look = page.locator(f"{CARD} >> text=See what's new")
    for _ in range(60):
        page.keyboard.press("Tab")
        if look.evaluate("n => n === document.activeElement || n.contains(document.activeElement) "
                         "|| document.activeElement.contains(n) && document.activeElement !== document.body"):
            break
    with page.expect_response("**/users/me/whats-new"):
        page.keyboard.press("Enter")
    expect(page.locator(WINDOW)).to_be_visible()
    expect(page.locator(TITLE)).to_have_text(titles[0])
    expect(page.locator(f"{WINDOW} .wn-next")).to_be_focused()
    seen = [titles[0]]
    for title in titles[1:]:
        page.keyboard.press("ArrowRight")
        expect(page.locator(TITLE)).to_have_text(title)
        seen.append(title)
    expect(page.locator(f"{WINDOW} .wn-next")).to_have_text("Done")
    page.keyboard.press("ArrowLeft")
    expect(page.locator(TITLE)).to_have_text(titles[-2])
    page.keyboard.press("Escape")
    expect(page.locator(WINDOW)).to_have_count(0)
    expect(page.locator("#nav-whats-new")).to_be_focused()
    expect(page.locator("#nav-whats-new-dot")).to_be_hidden()
    expect(page.locator(CARD)).to_be_hidden()
    now = _told(person)
    assert (now["since"], now["dot"], now["card"], now["new"]) == (told["version"], False, None, [])
    page.reload()
    expect(page.locator("#nav-whats-new")).to_have_css("display", "flex", timeout=15000)
    page.wait_for_load_state("networkidle")
    expect(page.locator("#nav-whats-new-dot")).to_be_hidden()


@pytest.mark.parametrize("administrators", [False, True], ids=["people", "administrators"])
@EVERYWHERE
def test_every_highlight_fits_and_the_buttons_stay_where_they_are(page: Page, person, an_administrator, skin, theme,
                                                                  size, administrators):
    items = _told_all(page, administrators)
    _sign_in(page, an_administrator if administrators else person, skin, theme, size)
    for version in VERSIONS:
        page.evaluate("(v) => WhatsNew.open(v)", version["version"])
        places = []
        shown = [h for h in version["highlights"] if h["id"] in items[version["version"]]]
        for i, h in enumerate(shown):
            where = f"{version['version']} {h['id']}"
            expect(page.locator(TITLE)).to_have_text(h["title"])
            _fits(page, WINDOW, where)
            button = page.locator(f"{WINDOW} .wn-next").bounding_box()
            assert button["y"] + button["height"] <= size["height"], f"{where}: Next is out of sight"
            places.append(round(button["y"]))
            cut = page.locator(f"{WINDOW} .wt-stage").evaluate("""(stage) => {
                const edge = stage.getBoundingClientRect().right;
                return Array.from(stage.querySelectorAll('.wn-p-row, .wt-p-head'))
                    .filter((n) => n.getBoundingClientRect().right > edge).length; }""")
            assert cut == 0, f"{where}: the picture is wider than its place"
            if i < len(shown) - 1:
                page.keyboard.press("ArrowRight")
        assert len(set(places)) == 1, (version["version"], places)
        found = _findings(page, f"the window at {version['version']}", WINDOW)
        assert not found, _said(found)
        page.keyboard.press("Escape")
        expect(page.locator(WINDOW)).to_have_count(0)


def test_a_finger_drawn_sideways_moves_between_the_highlights(page: Page, person):
    _told_all(page, False)
    _sign_in(page, person, size=PHONE)
    _open_from_the_card(page)
    titles = [h["title"] for h in _theirs(VERSIONS[0], False)]
    swipe = """(by) => { const n = document.querySelector('#whats-new-window .modal-body');
        // Only Chromium lets a page make a Touch of its own: the same words on an event of any kind.
        const at = (x) => [{ identifier: 1, target: n, clientX: x, clientY: 300 }];
        const send = (type, touches, changedTouches) => n.dispatchEvent(
            Object.assign(new Event(type, { bubbles: true }), { touches, changedTouches }));
        send('touchstart', at(200), at(200));
        send('touchend', [], at(200 + by)); }"""
    page.evaluate(swipe, -90)
    expect(page.locator(TITLE)).to_have_text(titles[1])
    page.evaluate(swipe, -20)
    expect(page.locator(TITLE)).to_have_text(titles[1])
    page.evaluate(swipe, 90)
    expect(page.locator(TITLE)).to_have_text(titles[0])


def test_the_highlights_move_and_with_reduced_motion_they_do_not(page: Page, person):
    _told_all(page, False)
    _sign_in(page, person, motion="no-preference")
    _open_from_the_card(page)
    name = f"""() => ['.wt-stage > *', '.wt-words > .wt-copy'].map((s) =>
        getComputedStyle(document.querySelector('{WINDOW} ' + s)).animationName)"""
    assert "none" not in page.evaluate(name)
    page.emulate_media(reduced_motion="reduce")
    assert page.evaluate(name) == ["none", "none"]


# --------------------------------------------------------------------------- the page

@EVERYWHERE
def test_all_versions(page: Page, person, skin, theme, size):
    items = _told_all(page, False)
    _sign_in(page, person, skin, theme, size)
    outside = []
    page.on("request", lambda r: outside.append(r.url) if "github" in r.url else None)
    _open_from_the_card(page)
    page.click("#whats-new-all")
    expect(page.locator(WINDOW)).to_have_count(0)
    entries = page.locator(f"{PAGE} .wn-entry")
    expect(entries).to_have_count(len(items))
    expect(entries.first).to_contain_text("You are on this version")
    expect(page.locator(f"{PAGE} >> text=New since your last visit")).to_have_count(len(items))
    links = page.locator(f"{PAGE} .wn-links a").evaluate_all("(all) => all.map((a) => [a.href, a.target, a.rel])")
    assert links == [[f"https://github.com/DockVault/vault/releases/tag/v{v}", "_blank", "noopener noreferrer"]
                     for v in items]
    _fits(page, PAGE, "the page")
    found = _findings(page, "all versions", "#whats-new-section")
    assert not found, _said(found)
    head = entries.nth(1).locator(".wn-head")
    head.focus()
    page.keyboard.press("Enter")
    expect(head).to_have_attribute("aria-expanded", "false")
    expect(entries.nth(1).locator(".wn-items")).to_be_hidden()
    entries.nth(2).locator("text=See the highlights").click()
    expect(page.locator(f"{WINDOW} .wt-words > .wt-copy .wt-eyebrow")).to_contain_text(VERSIONS[2]["version"])
    assert outside == [], "only a link: the page fetches nothing from there"


# --------------------------------------------------------------------------- "Show me"

def _pointed(page: Page, where: str):
    """What is pointed at: the ring around it, the words beside it and both on the screen."""
    expect(page.locator(RING)).to_be_visible(timeout=15000)
    expect(page.locator(f"{WORDS} button")).to_be_focused()
    page.wait_for_timeout(250)                       # a page that is still being drawn moves it
    ring, words = page.locator(RING).bounding_box(), page.locator(WORDS).bounding_box()
    size = page.viewport_size
    for box in (ring, words):
        assert box["x"] >= 0 and box["y"] >= 0, (where, box)
        assert box["x"] + box["width"] <= size["width"] and box["y"] + box["height"] <= size["height"], (where, box)
    # The middle of the ring is the thing itself, not the veil: it can be pressed.
    middle = [ring["x"] + ring["width"] / 2, ring["y"] + ring["height"] / 2]
    assert page.evaluate("([x, y]) => !document.elementFromPoint(x, y).closest('.wn-show')", middle), where
    apart = (words["x"] >= ring["x"] + ring["width"] or words["x"] + words["width"] <= ring["x"]
             or words["y"] >= ring["y"] + ring["height"] or words["y"] + words["height"] <= ring["y"])
    assert apart, (where, ring, words)
    assert ring["height"] <= size["height"] / 2, f"{where}: {ring} is too large to be pointed at"
    _fits(page, WORDS, where)


@pytest.mark.usefixtures("receivers_enabled")
@pytest.mark.parametrize("administrators", [False, True], ids=["people", "administrators"])
@EVERYWHERE
def test_show_me_goes_to_every_place_and_back(page: Page, person, an_administrator, skin, theme, size,
                                              administrators):
    """For everything that names a place, except what this deployment does not have. Nothing is written on the way: it
    only shows."""
    wrote = []
    page.on("request", lambda r: wrote.append(f"{r.method} {urlparse(r.url).path}") if r.method != "GET" else None)
    _told_all(page, administrators)
    _sign_in(page, an_administrator if administrators else person, skin, theme, size)
    page.wait_for_load_state("networkidle")
    been = set()
    for version in VERSIONS:
        for h in _theirs(version, administrators):
            if not h.get("target") or (h["for"] == "administrators") is not administrators:
                continue
            where = f"{version['version']} {h['id']} -> {h['target']}"
            # The first window notes that What's new was opened. That may go out a moment after the window stands, and
            # belongs to the opening, not to the way there.
            with nullcontext() if been else page.expect_request("**/users/me/whats-new"):
                page.evaluate("([v, h]) => { WhatsNew.open(v, h); }", [version["version"], h["id"]])
            expect(page.locator(TITLE)).to_have_text(h["title"])
            expect(page.locator(SHOW_ME)).to_be_visible()
            wrote.clear()
            page.click(SHOW_ME)
            expect(page.locator(WINDOW)).to_have_count(0)
            _pointed(page, where)
            expect(page.locator(".wn-show-title")).to_have_text(h["title"])
            if h["target"] not in been:
                found = _findings(page, where, WORDS)
                assert not found, _said(found)
            been.add(h["target"])
            page.keyboard.press("Escape") if len(been) % 2 else page.click(f"{WORDS} button")
            expect(page.locator(".wn-show")).to_have_count(0)
            expect(page.locator(TITLE)).to_have_text(h["title"])
            expect(page.locator(SHOW_ME)).to_be_focused()
            expect(page.locator("#dashboard-section")).to_be_visible()
            # That somebody is here is said all the time (static/js/chat.js, static/js/push.js).
            assert not [w for w in wrote if not w.endswith(("/chat/presence", "/push/here"))], (where, wrote)
            page.keyboard.press("Escape")
            expect(page.locator(WINDOW)).to_have_count(0)
            expect(page.locator(".profile-menu.active")).to_have_count(0)
    named = {h["target"] for v in VERSIONS for h in _theirs(v, administrators)
             if h.get("target") and (h["for"] == "administrators") is administrators}
    assert been == named and been


@pytest.mark.skipif(not personal(), reason="what an ordinary deployment tells follows its settings")
def test_a_personal_deployment_tells_what_these_tests_think(person):
    told = _updated(person)["items"]
    assert told == {v["version"]: [h["id"] for h in _theirs(v, False)] for v in VERSIONS if v["version"] in told}
    assert "0.40.0" in told


@pytest.mark.usefixtures("upload_links_off")
def test_no_show_me_where_the_place_is_not_there(page: Page, newcomer):
    """Upload links are off on this vault, unless it is a personal one, and no vault but the main one is theirs."""
    _told_all(page, False)
    _sign_in(page, newcomer)
    page.wait_for_load_state("networkidle")
    for h in ("vault-groups", "session-cookie") + (() if personal() else ("links-terminal",)):
        version = _told_in(h)
        page.evaluate("([v, h]) => { WhatsNew.open(v, h); }", [version, h])
        title = next(x["title"] for v in VERSIONS for x in v["highlights"] if x["id"] == h)
        expect(page.locator(TITLE)).to_have_text(title)
        expect(page.locator(SHOW_ME)).to_have_count(0)
        page.keyboard.press("Escape")
        expect(page.locator(WINDOW)).to_have_count(0)


def test_what_is_pointed_at_can_be_used_and_a_dialog_comes_first(page: Page, person):
    _told_all(page, False)
    _sign_in(page, person)
    page.wait_for_load_state("networkidle")
    page.evaluate("(v) => { WhatsNew.open(v, 'profile-photo'); }", _told_in("profile-photo"))
    page.click(SHOW_ME)
    _pointed(page, "my photo")
    # A dialog of the app: the pointer waits behind it, and is there again after it.
    page.evaluate("() => { showConfirm('Go on?', 'A question'); }")
    expect(page.locator(".wn-show")).to_be_hidden()
    page.keyboard.press("Escape")
    expect(page.locator(RING)).to_be_visible()
    # By keyboard: Tab goes from the words to the thing and back, and Enter opens it.
    page.locator(f"{WORDS} button").focus()
    page.keyboard.press("Tab")
    expect(page.locator("#my-photo-btn")).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.locator(f"{WORDS} button")).to_be_focused()
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Enter")
    expect(page.locator(".wn-show")).to_have_count(0)
    expect(page.locator(".modal.active")).to_contain_text("My photo")
    expect(page.locator(WINDOW)).to_have_count(0)


@pytest.mark.parametrize("target, tab", [("your-account", "Profile"), ("your-sounds", "Preferences"),
                                         ("your-ssh-keys", "SFTP"), ("your-passkeys", "Sign-in")])
def test_your_account_opens_on_the_tab_a_highlight_is_about(page: Page, person, target, tab):
    """The pointer is on the menu's item; pressed, it opens the window on that tab. Gone back without pressing it, the
    next opening is an ordinary one."""
    version, h = next(((v["version"], h) for v in VERSIONS for h in _theirs(v, False) if h.get("target") == target),
                      (None, None))
    if h is None:
        pytest.skip("a personal deployment has nothing for that tab to tell of")
    _told_all(page, False)
    _sign_in(page, person)
    page.wait_for_load_state("networkidle")
    chosen = page.locator('#us-tabs [aria-selected="true"]')

    def show():
        page.evaluate("([v, h]) => { WhatsNew.open(v, h); }", [version, h["id"]])
        page.click(SHOW_ME)
        _pointed(page, target)
    show()
    page.keyboard.press("Escape")
    expect(page.locator(TITLE)).to_be_visible()
    page.keyboard.press("Escape")
    page.click("#profile-btn")
    page.click("#settings-btn")
    expect(chosen).to_have_accessible_name("Profile")
    page.click("#us-close")
    show()
    page.click("#settings-btn")
    expect(page.locator("#user-settings-modal")).to_be_visible()
    expect(chosen).to_have_accessible_name(tab)
    expect(page.locator(".wn-show")).to_have_count(0)
