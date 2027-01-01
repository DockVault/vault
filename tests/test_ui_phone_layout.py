"""The web app at phone width (390 x 844 CSS px), in both skins.

  * unit — the phone stylesheet loads after both skins, and no stylesheet uses the --spacing-* names,
           which are defined nowhere (the toasts lost their padding and gaps to them); a row of text and
           buttons (passkeys, linked providers, the providers and their linked accounts) wraps; a passkey row
           and a row of the administrator requests card, as the page draws them, are what the phone rules
           select, so the offline lane checks what the ui tests below measure in a browser.
  * ui   — the sidebar is a drawer behind a menu button; no section is wider than the screen; a file
           row's actions are on screen; the notifications panel stays on screen; a passkey's buttons go
           under its text; a PDF preview says to download it when the browser has no inline PDF viewer;
           toasts have room between icon and text.

The ui tests log in as a THROWAWAY admin: applyServerPreferences() replaces the skin with the account's
stored one after login, so a skin chosen against a shared account can be silently discarded. Each test
re-asserts the skin that applied.
"""
import json
import re
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

from _account_window import open_account
from conftest import unique
from test_account_passkeys_page import account_node
from test_sso_identities_page_ui import _node as sso_dialog_node
from test_users_page_sso_admin_requests import _node as users_page_node

ROOT = Path(__file__).resolve().parent.parent
PHONE = {"width": 390, "height": 844}


# --------------------------------------------------------------------------- unit lane

@pytest.mark.unit
def test_the_phone_stylesheet_loads_after_both_skins():
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    links = re.findall(r'<link rel="stylesheet" href="/static/css/([a-z0-9-]+)\.css', html)
    assert links.count("mobile") == 1, links
    assert links.index("mobile") > links.index("redesign") and links.index("mobile") > links.index("ui-v2"), \
        "mobile.css must come after both skins, or a skin rule of the same specificity wins"


@pytest.mark.unit
def test_no_stylesheet_uses_the_undefined_spacing_names():
    for css in (ROOT / "static" / "css").glob("*.css"):
        text = css.read_text(encoding="utf-8")
        assert "var(--spacing-" not in text, f"{css.name} uses --spacing-*, which no stylesheet defines"


def _phone_rules():
    """The rules of mobile.css's phone block (max-width: 640px), each as (its selectors, its declarations)."""
    css = re.sub(r"/\*.*?\*/", "", (ROOT / "static" / "css" / "mobile.css").read_text(encoding="utf-8"), flags=re.S)
    start = css.index("{", css.index("@media (max-width: 640px)")) + 1
    depth, end = 1, start
    while depth:
        depth += {"{": 1, "}": -1}.get(css[end], 0)
        end += 1
    rules = []
    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css[start:end - 1]):
        declared = dict((k.strip(), v.strip()) for k, _, v in (d.partition(":") for d in body.split(";")) if v.strip())
        rules.append(({" ".join(s.split()) for s in selectors.split(",")}, declared))
    return rules


# A row of a name and its details beside up to three buttons: on a phone the buttons take a line of their own.
ROWS_WITH_BUTTONS = (".passkey-row", ".identity-row", ".sso-provider-row", ".sso-identity-row")


@pytest.mark.unit
def test_a_finger_in_a_field_does_not_make_an_iphone_zoom_in():
    for sheet in ("mobile.css", "public-page.css"):
        css = (ROOT / "static" / "css" / sheet).read_text(encoding="utf-8")
        rule = css[css.rindex("@media (max-width: 860px), (hover: none) and (pointer: coarse) {"):]
        assert "select, textarea," in rule and "{ font-size: 16px !important; }" in rule, sheet
    # Nobody types in a file's field, and with the larger text the one for the logo is wider than a small phone.
    assert ':not([type="file"])' in (ROOT / "static" / "css" / "mobile.css").read_text(encoding="utf-8")
    for html in sorted((ROOT / "static").glob("*.html")):
        head = re.search(r'<meta name="viewport" content="([^"]*)">', html.read_text(encoding="utf-8"))
        assert head and "width=device-width" in head.group(1), html.name
        # The other way to stop it takes the zoom away from people who need it.
        assert not re.search(r"maximum-scale|user-scalable", head.group(1)), html.name


@pytest.mark.unit
@pytest.mark.parametrize("row", ROWS_WITH_BUTTONS)
def test_a_row_of_text_and_buttons_wraps_on_a_phone(row):
    rules = _phone_rules()
    assert any(row in sel and decl.get("flex-wrap") == "wrap" for sel, decl in rules), \
        f"{row} does not wrap at phone width: its text column shrinks to a word a line beside its buttons"
    assert any(f"{row} > .flex-1" in sel and decl.get("flex") == "1 1 100%" for sel, decl in rules), \
        f"{row}'s text column does not take the whole line at phone width"


# A passkey waiting for its owner's confirmation: the row with the most buttons (the browser test below uses it too).
PROVISIONAL_KEY = {"id": "k-phone", "label": "Work laptop", "created_at": "2026-11-01T10:00:00Z",
                   "last_used_at": None, "synced": True, "usable": True, "user_verified": True, "provisional": True,
                   "confirmable": True, "provisional_until": "2026-12-01T10:00:00Z"}
PASSKEYS = {"enabled": True, "passkeys": [PROVISIONAL_KEY], "limit": 10, "requirement": {}, "origin": None}


def _declared(selector, rules):
    """What the rules whose selector list names ``selector`` declare, together."""
    found = {}
    for selectors, declared in rules:
        if selector in selectors:
            found.update(declared)
    return found


@pytest.mark.unit
def test_a_passkey_row_as_your_account_draws_it_is_the_row_the_phone_rules_wrap():
    """Your account draws a passkey (static/js/app.js, renderAccountPasskeys) as a .passkey-row whose first child is
    its name and details (.flex-1) and whose other children are its buttons. The phone rules select exactly that: the
    row wraps and its text column takes the whole line, so the buttons go on the line under it."""
    got = account_node(r"""
answers['GET /users/me/passkeys'] = %s;
await renderAccountPasskeys();
out(body.querySelectorAll('.passkey-row').map((row) => ({ classes: row.className.split(' '),
    children: row.children.map((c) => [c.localName, c.className.split(' '), c.localName === 'button' ? c.textContent : null]) })));
""" % json.dumps(PASSKEYS))
    assert len(got) == 1, got
    row = got[0]
    assert "passkey-row" in row["classes"], row
    (tag, classes, _), *buttons = row["children"]
    assert tag == "div" and "flex-1" in classes, row
    assert [(tag, label) for tag, _, label in buttons] == [("button", "Confirm"), ("button", "Rename"),
                                                          ("button", "Remove")], row
    rules = _phone_rules()
    assert _declared(".passkey-row", rules).get("flex-wrap") == "wrap"
    assert _declared(".passkey-row > .flex-1", rules).get("flex") == "1 1 100%"


def _skin_rules(sheet):
    """The rules of a skin's stylesheet outside its @media, @keyframes and other at-rule blocks, each as (its
    selectors, its declarations): what it lays out at every width."""
    css = re.sub(r"/\*.*?\*/", "", (ROOT / "static" / "css" / sheet).read_text(encoding="utf-8"), flags=re.S)
    outside, at = [], 0
    for block in re.finditer(r"@[a-z-]+[^{};]*\{", css):
        if block.start() < at:
            continue
        outside.append(css[at:block.start()])
        depth, at = 1, block.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(css[at], 0)
            at += 1
    outside.append(css[at:])
    rules = []
    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", "".join(outside)):
        declared = dict((k.strip(), v.strip()) for k, _, v in (d.partition(":") for d in body.split(";")) if v.strip())
        rules.append(({" ".join(s.split()) for s in selectors.split(",")}, declared))
    return rules


@pytest.mark.unit
def test_a_row_of_the_administrator_requests_card_is_the_row_the_phone_rules_lay_out():
    """The Users page draws each request of "Administrator requests from single sign-on" (static/js/app.js,
    renderSsoAdminRequests) as a .credential-request-row of its text and its actions, Approve and Deny or the reason
    in their place. In both skins the row wraps and its text may shrink below its words' width; on a phone the
    actions take a line of their own and their buttons are at least 40px high, large enough to tap."""
    got = users_page_node(r"""
answers[PATH] = { held: HELD, decided: [] };
await loadSsoAdminRequests();
out(list.querySelectorAll('.credential-request-row').map((row) => ({ classes: row.className.split(' '),
    children: row.children.map((c) => c.className.split(' ')),
    buttons: row.querySelectorAll('button').map((b) => [b.parentNode.className, b.className.split(' '), b.textContent]) })));
""")
    assert len(got) == 2, got
    for row in got:
        assert row["classes"] == ["credential-request-row"], row
        assert row["children"] == [["credential-request-text"], ["credential-request-actions"]], row
    assert [(parent, "btn" in classes, label) for parent, classes, label in got[0]["buttons"]] == [
        ("credential-request-actions", True, "Approve"), ("credential-request-actions", True, "Deny")]
    assert got[1]["buttons"] == []
    for sheet in ("redesign.css", "ui-v2.css"):
        skin = _skin_rules(sheet)
        assert _declared(".credential-request-row", skin).get("flex-wrap") == "wrap", sheet
        assert _declared(".credential-request-text", skin).get("min-width") == "0", sheet
    rules = _phone_rules()
    assert _declared(".credential-request-actions", rules).get("flex") == "1 1 100%"
    height = _declared(".credential-request-actions .btn", rules).get("min-height", "")
    assert re.fullmatch(r"\d+px", height) and int(height[:-2]) >= 40, height


@pytest.mark.unit
def test_the_provider_dialogs_tabs_wrap_onto_more_lines_on_a_phone():
    """A provider's dialog in Settings, Sign-in (static/js/settings-sso.js, drawDialog) has six pages. Their tabs are
    buttons that never break their own text, and on one line they need more than a phone's width: the row wraps, so
    every tab stays on screen, none is squeezed, and the dialog does not scroll sideways."""
    got = sso_dialog_node(r"""
await window.SsoSettings.load();
document.querySelector('.sso-provider-row button').click();
await tick(); await tick();
const tabs = document.querySelector('[role="tablist"]');
out({ classes: tabs.className.split(' '), tabs: tabs.children.map((t) => t.textContent) });
""")
    assert got["tabs"] == ["Connection", "Access", "Groups", "Second factor", "Sessions", "Identities"]
    assert {"sso-tabs", "flex"} <= set(got["classes"]), got["classes"]
    assert "flex-wrap" in got["classes"], got["classes"]
    assert _declared(".flex-wrap", _skin_rules("utilities.css")).get("flex-wrap") == "wrap"


@pytest.mark.unit
def test_a_long_name_in_a_provider_row_or_a_linked_account_row_breaks_instead_of_widening_the_dialog():
    """Settings, Sign-in draws each provider (static/js/settings-sso.js, drawRow) and each account linked to one
    (identityRow) as a row whose first child, .flex-1, holds the name and its details. A name may have no space to
    break at: an account made at a first sign-in can be named by the provider's subject for the person (43 letters of
    base64url). That column may shrink below the name's width and breaks the name, in both skins, as an identity line
    under Your account and a group mapping already do; otherwise the name sets the row's width and the dialog scrolls
    sideways on a phone."""
    got = sso_dialog_node(r"""
answers[IDS] = LIST;
await openIdentities();
const text = (selector) => { const row = document.querySelector(selector);
    return [row.children[0].className.split(' '), row.children[0].children[0].childNodes[0].textContent]; };
out({ identity: text('.sso-identity-row'), provider: text('.sso-provider-row') });
""")
    assert got["identity"] == [["flex-1"], "carol"]
    assert got["provider"] == [["flex-1"], "Contoso"]
    rules = _skin_rules("components.css")
    for row in (".sso-identity-row", ".sso-provider-row"):
        declared = _declared(f"{row} > .flex-1", rules)
        assert declared.get("min-width") == "0" and declared.get("overflow-wrap") == "anywhere", (row, declared)


# --------------------------------------------------------------------------- ui lane

@pytest.fixture
def phone_admin(admin):
    u = admin.create_user(role="admin")
    yield u
    admin.delete_user(u["id"])


def _login(page: Page, user, skin: str, viewport=PHONE):
    page.set_viewport_size(viewport)
    page.goto("/")
    page.evaluate("ui => localStorage.setItem('ui', ui)", skin)
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    applied = page.evaluate("() => document.documentElement.getAttribute('data-ui') || 'v1'")
    assert applied == skin, f"skin {skin!r} did not apply (got {applied!r})"


_DRAWER_OPEN = """() => {
    const s = document.getElementById('sidebar'), r = s.getBoundingClientRect();
    return s.classList.contains('mobile-open') && r.left >= 0 && getComputedStyle(s).visibility === 'visible';
}"""


def _drawer_open(page: Page) -> bool:
    return page.evaluate(_DRAWER_OPEN)


def _wait_drawer_open(page: Page):
    # It slides in over .2s; until then its left edge is still off screen.
    page.wait_for_function(_DRAWER_OPEN, timeout=5000)


def _go(page: Page, section: str):
    page.click("#mobile-nav-toggle")
    expect(page.locator(f'.sidebar-item[data-section="{section}"]')).to_be_visible()
    page.click(f'.sidebar-item[data-section="{section}"]')
    expect(page.locator(f"#{section}-section")).to_be_visible(timeout=10000)
    # The sidebar slides out over .2s; wait for it to finish before measuring anything.
    page.wait_for_function("() => getComputedStyle(document.getElementById('sidebar')).visibility === 'hidden'")


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_the_menu_button_opens_a_drawer_that_closes_on_every_exit(page: Page, phone_admin, skin):
    _login(page, phone_admin, skin)
    toggle = page.locator("#mobile-nav-toggle")
    expect(toggle).to_be_visible()
    assert not _drawer_open(page)
    expect(page.locator('.sidebar-item[data-section="vaults"]')).to_be_hidden()

    toggle.click()
    _wait_drawer_open(page)
    expect(toggle).to_have_attribute("aria-expanded", "true")
    expect(page.locator("#sidebar-backdrop")).to_be_visible()
    # Focus moves into the drawer, and the page it covers cannot take focus.
    expect(page.locator("#sidebar .sidebar-item.active")).to_be_focused()
    assert page.evaluate("() => document.querySelector('.main-content').inert") is True

    page.click('.sidebar-item[data-section="vaults"]')          # choosing a section closes it
    expect(page.locator("#vaults-section")).to_be_visible()
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(page.locator("#sidebar-backdrop")).to_be_hidden()
    assert page.evaluate("() => document.querySelector('.main-content').inert") is False

    toggle.click()
    _wait_drawer_open(page)
    page.mouse.click(370, 500)                                   # a tap outside it closes it
    expect(toggle).to_have_attribute("aria-expanded", "false")

    toggle.click()
    _wait_drawer_open(page)
    page.keyboard.press("Escape")                                # so does Escape, handing focus back
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(toggle).to_be_focused()

    expect(toggle).to_have_attribute("aria-label", "Open menu")

    # A wide screen has the rail, and the same button collapses and expands it, kept in this browser.
    page.set_viewport_size({"width": 1280, "height": 800})
    expect(toggle).to_be_visible()
    expect(page.locator('.sidebar-item[data-section="vaults"]')).to_be_visible()
    expect(toggle).to_have_attribute("aria-expanded", "true")
    expect(toggle).to_have_attribute("aria-label", "Collapse menu")
    toggle.click()
    expect(page.locator("#sidebar")).to_have_class(re.compile(r"\bcollapsed\b"))
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(toggle).to_have_attribute("aria-label", "Expand menu")
    assert page.evaluate("() => localStorage.getItem('sidebarCollapsed')") == "true"
    expect(page.locator("#sidebar-backdrop")).to_be_hidden()
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    expect(page.locator("#sidebar")).to_have_class(re.compile(r"\bcollapsed\b"))
    expect(toggle).to_have_attribute("aria-label", "Expand menu")
    toggle.click()
    expect(page.locator("#sidebar")).not_to_have_class(re.compile(r"\bcollapsed\b"))
    expect(toggle).to_have_attribute("aria-expanded", "true")
    assert page.evaluate("() => localStorage.getItem('sidebarCollapsed')") == "false"
    # The rail starts at the top: no room is kept above its first item for a button of its own.
    assert page.locator("#sidebar-toggle").count() == 0
    rail = page.locator("#sidebar").bounding_box()
    first = page.locator("#sidebar .sidebar-nav .sidebar-item").first.bounding_box()
    assert first["y"] - rail["y"] < 60, (rail, first)


@pytest.mark.ui
def test_the_drawer_does_not_slide_when_motion_is_reduced(page: Page, phone_admin):
    page.emulate_media(reduced_motion="reduce")
    _login(page, phone_admin, "v2")
    page.click("#mobile-nav-toggle")
    durations = page.evaluate("() => getComputedStyle(document.getElementById('sidebar')).transitionDuration")
    # Both skins already end every transition at once under reduced motion; the drawer must not undo it.
    assert all(float(d.strip().rstrip("s") or 0) <= 0.001 for d in durations.split(",")), durations


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_no_field_has_text_an_iphone_zooms_in_on(page: Page, phone_admin, skin):
    small = """() => [...document.querySelectorAll('input, select, textarea, [contenteditable=true]')]
        .filter(e => !/^(checkbox|radio|range|hidden|file|color|button|submit)$/.test(e.type) && parseFloat(getComputedStyle(e).fontSize) < 16)
        .map(e => e.id || e.className)"""
    page.set_viewport_size(PHONE)
    page.goto("/")
    expect(page.locator("#username")).to_be_visible(timeout=15000)
    assert page.evaluate(small) == []
    _login(page, phone_admin, skin)
    assert page.evaluate(small) == []


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_no_section_is_wider_than_the_phone(page: Page, phone_admin, skin):
    _login(page, phone_admin, skin)
    wide = {}
    for section in ("dashboard", "vaults", "shared", "notes", "temp-creds", "users", "groups",
                    "activity", "settings"):
        _go(page, section)
        page.wait_for_load_state("networkidle")                  # measure the section as rendered
        doc_w = page.evaluate("() => document.documentElement.scrollWidth")
        if doc_w > PHONE["width"] + 1:
            wide[section] = doc_w
    assert not wide, f"these sections scroll sideways at {PHONE['width']}px: {wide}"


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_the_words_in_the_search_of_the_notes_fit_on_a_phone(page: Page, phone_admin, skin):
    """ "Search notes by titl" stood there: the box had less than half of the width. """
    _login(page, phone_admin, skin)
    _go(page, "notes")
    room = """(box) => {
        const look = getComputedStyle(box), pen = document.createElement('canvas').getContext('2d');
        pen.font = `${look.fontWeight} ${look.fontSize} ${look.fontFamily}`;
        return box.clientWidth - parseFloat(look.paddingLeft) - parseFloat(look.paddingRight)
            - pen.measureText(box.placeholder).width;
    }"""
    box, new, tabs = (page.locator(f"#notes-section {one}") for one in ("#notes-search", "#note-new-btn", ".tabs"))
    for width in (320, 390, 768):
        page.set_viewport_size({"width": width, "height": 844})
        assert box.evaluate(room) >= 4, width
        if width < 640:                                 # the box and the button end where the tabs below them end
            ends = [one.bounding_box() for one in (box, new, tabs)]
            assert len({round(b["x"] + b["width"]) for b in ends}) == 1, (width, ends)
            assert ends[0]["y"] + ends[0]["height"] < ends[1]["y"], (width, ends)


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_nothing_of_the_top_bar_is_cut_on_a_small_phone(page: Page, phone_admin, skin):
    """The bar is as wide as the phone and clips nothing itself, so the page's width does not tell: each of its
    controls is on the screen, none lies over another, and only the name gives way, to an ellipsis."""
    _login(page, phone_admin, skin)
    controls = ("#mobile-nav-toggle", ".navbar-brand img", "[data-brand-name]", "#topsearch-open", "#theme-toggle",
                "#notif-btn", "#profile-btn")
    page.evaluate("() => { document.getElementById('topsearch').hidden = false; }")      # as with chats on
    for width in (375, 320):
        page.set_viewport_size({"width": width, "height": 700})
        for name in ("DockVault", "Papadopoulos & Sons Shipping Company"):
            page.evaluate("(n) => { document.querySelector('.navbar [data-brand-name]').textContent = n; }", name)
            boxes = [page.locator(f".navbar {c}").first.bounding_box() for c in controls]
            at = [(c, round(b["x"]), round(b["x"] + b["width"])) for c, b in zip(controls, boxes)]
            assert at[0][1] >= 0 and at[-1][2] <= width, (skin, width, name, at)
            assert all(a[2] <= b[1] for a, b in zip(at, at[1:])), (skin, width, name, at)
            assert all(b["width"] >= 20 for c, b in zip(controls, boxes) if c != "[data-brand-name]"), at
        cut = page.evaluate("""() => { const n = document.querySelector('.navbar [data-brand-name]');
            n.textContent = 'DockVault'; return n.scrollWidth > n.clientWidth + 1; }""")
        assert width < 375 or not cut, (skin, at)                        # the usual name stands whole at 375


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_file_row_shows_its_actions_on_the_phone(page: Page, phone_admin, skin):
    from conftest import ApiClient

    client = ApiClient()
    client.login(phone_admin["_username"], phone_admin["_password"])
    v = client.create_vault(name=unique("phone"))
    try:
        name = "Quarterly board meeting notes and appendices.txt"
        r = client.post(f"/vaults/{v['id']}/files", files=[("files", (name, b"x", "text/plain"))])
        assert r.status_code in (200, 201), r.text
        _login(page, phone_admin, skin)
        _go(page, "vaults")
        page.click(f'.open-vault-btn[data-vault-id="{v["id"]}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        page.click('[data-files-view="table"]')
        row = page.locator("#vault-files-table-body tr", has_text="Quarterly")
        expect(row).to_be_visible(timeout=10000)
        fit = page.evaluate("""() => {
            const t = document.querySelector('.files-table'), w = t.parentElement;
            const row = [...document.querySelectorAll('#vault-files-table-body tr')].find(r => r.innerText.includes('Quarterly'));
            const acts = row.querySelector('.file-actions').getBoundingClientRect();
            return {table: t.getBoundingClientRect().width, frame: w.clientWidth, actsRight: acts.right,
                    vw: document.documentElement.clientWidth};
        }""")
        assert fit["table"] <= fit["frame"] + 1, f"the file table is wider than its frame: {fit}"
        assert fit["actsRight"] <= fit["vw"], f"the row's actions are off screen: {fit}"
    finally:
        client.delete_vault(v["id"])


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_the_notifications_panel_stays_on_the_phone_screen(page: Page, phone_admin, skin):
    _login(page, phone_admin, skin)
    page.click("#notif-btn")
    panel = page.locator("#notif-dropdown")
    expect(panel).to_be_visible()
    page.wait_for_timeout(300)                                   # its open transition
    box = panel.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], f"panel off screen: {box}"


# A provisional passkey that something older on the account can confirm: its row has Confirm, Rename and Remove.
@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_passkey_rows_buttons_go_under_its_text_on_the_phone(page: Page, phone_admin, skin):
    """Squeezed beside three buttons, the passkey's name and details broke after nearly every word."""
    page.route("**/users/me/passkeys", lambda route: route.fulfill(status=200, json=PASSKEYS))
    _login(page, phone_admin, skin)
    open_account(page, "sign-in")
    expect(page.locator("#user-settings-modal")).to_be_visible(timeout=8000)
    row = page.locator("#us-passkeys-body .passkey-row")
    expect(row).to_have_count(1, timeout=8000)
    row.scroll_into_view_if_needed()
    fit = page.evaluate("""() => {
        const row = document.querySelector('#us-passkeys-body .passkey-row');
        const text = row.querySelector(':scope > .flex-1');
        const buttons = [...row.querySelectorAll(':scope > button')];
        const remove = buttons.find((b) => b.textContent === 'Remove');
        return {row: row.getBoundingClientRect().width, text: text.getBoundingClientRect().width,
                textBottom: text.getBoundingClientRect().bottom, removeTop: remove.getBoundingClientRect().top,
                buttons: buttons.map((b) => b.textContent)};
    }""")
    assert fit["buttons"] == ["Confirm", "Rename", "Remove"], fit
    assert fit["text"] >= 0.9 * fit["row"], f"the passkey's text is squeezed beside its buttons: {fit}"
    assert fit["removeTop"] >= fit["textBottom"], f"the buttons are not under the text: {fit}"



@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_top_bar_menu_opened_over_the_drawer_is_usable(page: Page, phone_admin, skin):
    # The top bar is its own stacking layer; its menus used to open under the drawer and backdrop.
    _login(page, phone_admin, skin)
    page.click("#mobile-nav-toggle")
    _wait_drawer_open(page)
    page.click("#notif-btn")
    expect(page.locator("#mobile-nav-toggle")).to_have_attribute("aria-expanded", "false")
    panel = page.locator("#notif-dropdown")
    expect(panel).to_be_visible()
    page.wait_for_timeout(300)                                   # its open transition
    on_top = page.evaluate("""() => {
        const p = document.getElementById('notif-dropdown'), r = p.getBoundingClientRect();
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + Math.min(20, r.height / 2));
        return !!hit && p.contains(hit);
    }""")
    assert on_top, "the notifications panel is covered by something else"

def _open_synthetic_pdf(page: Page, pdf_viewer: bool):
    """Preview a listing entry that names a PDF; no real file exists, so any /download is observable."""
    page.evaluate(
        """() => {
            if (!Array.isArray(state.currentFiles)) state.currentFiles = [];
            state.currentFiles.push({ id: 'phone-pdf', name: 'report.pdf', type: 'file', size: 4096 });
            openFilePreview('phone-pdf', 'report.pdf', 'application/pdf');
        }"""
    )
    expect(page.locator("#file-preview-modal")).to_be_visible(timeout=8000)


@pytest.mark.ui
@pytest.mark.parametrize("pdf_viewer", [False, True])
def test_a_pdf_preview_without_a_pdf_viewer_points_at_download(page: Page, phone_admin, pdf_viewer):
    # Chrome on Android reports navigator.pdfViewerEnabled === false and paints an empty frame for a
    # PDF. Pinned both ways: without a viewer the page says so and fetches nothing; with one it
    # fetches the file to show it (the entry is synthetic, so that fetch fails, which is fine here).
    page.add_init_script(
        "Object.defineProperty(navigator, 'pdfViewerEnabled', { get: () => %s });" % ("true" if pdf_viewer else "false"))
    from conftest import ApiClient

    client = ApiClient()
    client.login(phone_admin["_username"], phone_admin["_password"])
    v = client.create_vault(name=unique("pdfphone"))
    downloads = []
    page.on("request", lambda r: downloads.append(r.url) if "/preview" in r.url or "/download" in r.url else None)
    try:
        _login(page, phone_admin, "v2")
        _go(page, "vaults")
        page.click(f'.open-vault-btn[data-vault-id="{v["id"]}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        body = page.locator("#file-preview-body")
        if pdf_viewer:
            with page.expect_request(lambda r: "/preview" in r.url, timeout=8000):
                _open_synthetic_pdf(page, pdf_viewer)
            expect(body).not_to_contain_text("can't show PDFs")
        else:
            _open_synthetic_pdf(page, pdf_viewer)
            expect(body).to_contain_text("This browser can't show PDFs inside the page.")
            assert page.locator("#file-preview-body iframe").count() == 0
            assert not downloads, f"no file should be fetched for a PDF the page cannot show: {downloads}"
    finally:
        client.delete_vault(v["id"])


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_toasts_have_room_between_icon_and_text(page: Page, phone_admin, skin):
    _login(page, phone_admin, skin, viewport={"width": 1280, "height": 800})
    page.evaluate("() => showToast('Copied: report.pdf', 'info', 60000)")
    toast = page.locator("#toast-container .toast").first
    expect(toast).to_be_visible()
    gaps = page.evaluate("""() => {
        const t = document.querySelector('#toast-container .toast');
        const icon = t.querySelector('.toast-icon').getBoundingClientRect();
        const text = t.querySelector('.toast-content').getBoundingClientRect();
        return {between: text.left - icon.right, padLeft: parseFloat(getComputedStyle(t).paddingLeft)};
    }""")
    assert gaps["between"] >= 8, f"the icon runs into the text: {gaps}"
    assert gaps["padLeft"] >= 8, f"the toast has no padding: {gaps}"
