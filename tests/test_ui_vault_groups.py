"""A person's own groups on the Vaults page (static/js/vault-groups.js), in real browsers: made and changed from a
card's menu and from a group's heading, by hand and by keyboard, in both interfaces and at both sizes; the main vault
above them and "No group" last; search, filter and sort over all of them; folded and shown as the person left them.
What the server keeps, and for whom, is in tests/test_vault_groups.py and tests/test_api_vault_groups.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from _account_change_helpers import psql
from _ui_hand_over import ON_ITS_WAY, sign_out, sign_out_as
from conftest import ApiClient, personal, unique
from test_ui_accessibility import _findings, _said

pytestmark = pytest.mark.ui

DESKTOP, PHONE = {"width": 1280, "height": 800}, {"width": 375, "height": 812}
EVERYWHERE = pytest.mark.parametrize("skin,size", [("v1", DESKTOP), ("v1", PHONE), ("v2", DESKTOP), ("v2", PHONE)],
                                     ids=["v1-desktop", "v1-phone", "v2-desktop", "v2-phone"])
GROUPS = "#vaults-list .vault-group"
DIALOG = "#vault-group-modal"
MENU = ".vault-group-menu"

# The page as it reads: the cards above the groups, then each group with its name and its cards.
READ = """() => {
    const cards = (box) => Array.from(box.children).filter((c) => c.matches('.vault-card'))
        .map((c) => c.dataset.vaultId);
    const list = document.getElementById('vaults-list');
    return { above: cards(list), groups: Array.from(list.querySelectorAll('.vault-group')).map((g) => ({
        name: g.querySelector('.vault-group-word').textContent, open: g.querySelector('button').ariaExpanded,
        cards: cards(g.querySelector('.vault-group-cards')) })) };
}"""


@pytest.fixture
def person(admin):
    """Someone with a main vault and three more, "aaa", "mmm" and "zzz" by name."""
    p = admin.create_user(role="user")
    client = ApiClient()
    client.login(p["_username"], p["_password"])
    main = client.get("/vaults/default").json()
    assert main["available"], main
    vaults = {n: client.create_vault(name=unique(n)) for n in ("aaa", "mmm", "zzz")}
    p.update(client=client, main=main["vault_id"], names={n: v["name"] for n, v in vaults.items()},
             **{n: v["id"] for n, v in vaults.items()})
    yield p
    for v in vaults.values():
        client.delete_vault(v["id"])
    admin.delete_user(p["id"])


def _put(person, **groups):
    for vault, word in groups.items():
        r = person["client"].put(f"/vaults/{person[vault]}/group", json={"group": word})
        assert r.status_code == 200, r.text


def _sign_in(page: Page, username, password, skin="v2", theme="light"):
    page.emulate_media(reduced_motion="reduce")
    page.add_init_script(f"localStorage.setItem('ui', '{skin}'); localStorage.setItem('theme', '{theme}');")
    page.goto("/")
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _vaults(page: Page, cards=4):
    page.evaluate("() => navigateToSection('vaults')")
    expect(page.locator("#vaults-list .vault-card")).to_have_count(cards, timeout=15000)


def _reloaded(page: Page, cards=4):
    """The page loaded again on the list. It opens the list by itself once it knows who is signed in; opened from here
    as well, the list would be read twice, and the second reading takes the cards away until its answer is there."""
    page.reload()
    expect(page.locator("#vaults-section")).to_be_visible(timeout=15000)
    expect(page.locator("#vaults-list .vault-card")).to_have_count(cards, timeout=15000)


def _open(page: Page, person, **how):
    _sign_in(page, person["_username"], person["_password"], **how)
    _vaults(page)


def _card(page: Page, person, vault):
    return page.locator(f'#vaults-list .vault-card[data-vault-id="{person[vault]}"]')


def _menu_of(page: Page, person, vault):
    _card(page, person, vault).get_by_role("button", name=f"Move {person['names'][vault]} to a group").click()
    expect(page.locator(MENU)).to_be_visible()
    return page.locator(MENU)


def _no_sideways(page: Page):
    assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth"), "the page scrolls sideways"


@EVERYWHERE
def test_a_vault_is_put_into_a_new_group_and_the_list_shows_it(page: Page, person, skin, size):
    page.set_viewport_size(size)
    _open(page, person, skin=skin)
    expect(page.locator(GROUPS)).to_have_count(0)
    expect(page.locator("#vault-groups-switch")).to_be_hidden()
    expect(page.locator("#vaults-list .is-main .vault-more")).to_have_count(0)

    menu = _menu_of(page, person, "mmm")
    assert [i.strip() for i in menu.locator("button").all_inner_texts()] == ["New group\u2026"]
    menu.get_by_role("menuitem", name="New group").click()
    dialog = page.get_by_role("dialog", name="New group")
    expect(dialog).to_be_visible()
    name = dialog.get_by_label("Name")
    expect(name).to_be_focused()
    expect(name).to_have_accessible_description(re.compile(r"Administrators could read its name\."))
    asked = []
    page.on("request", lambda r: asked.append((r.method, r.url.split("/", 3)[-1])) if "/vault" in r.url else None)
    dialog.get_by_role("button", name="Create group").click()
    expect(dialog.get_by_role("alert")).to_have_text("Type a name for the group.")
    name.fill("Finance")
    name.press("Enter")
    expect(dialog).to_be_hidden()
    assert page.evaluate(READ) == {"above": [person["main"]], "groups": [
        {"name": "Finance", "open": "true", "cards": [person["mmm"]]},
        {"name": "No group", "open": "true", "cards": [person["aaa"], person["zzz"]]}]}
    expect(_card(page, person, "mmm").locator(".vault-more")).to_be_focused()
    assert asked == [("PUT", f"vaults/{person['mmm']}/group")], "one request, and the list is not asked for again"
    expect(page.get_by_role("region", name="Finance 1 vault")).to_be_visible()
    expect(page.get_by_role("switch", name="Show groups")).to_be_checked()
    _no_sideways(page)

    # Another vault, into the group there is.
    menu = _menu_of(page, person, "zzz")
    expect(menu.get_by_role("menuitemradio", name="No group")).to_have_attribute("aria-checked", "true")
    menu.get_by_role("menuitemradio", name="Finance").click()
    expect(page.get_by_role("region", name="Finance 2 vaults")).to_be_visible()
    # Out of it again, and the same on another device.
    menu = _menu_of(page, person, "mmm")
    expect(menu.get_by_role("menuitemradio", name="Finance")).to_have_attribute("aria-checked", "true")
    menu.get_by_role("menuitemradio", name="No group").click()
    expect(page.get_by_role("region", name="No group 2 vaults")).to_be_visible()
    _reloaded(page)
    assert page.evaluate(READ)["groups"] == [
        {"name": "Finance", "open": "true", "cards": [person["zzz"]]},
        {"name": "No group", "open": "true", "cards": [person["aaa"], person["mmm"]]}]


@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width", [1920, 1440, 1280, 1024, 768])
def test_the_bar_above_the_list_cuts_nothing(page: Page, person, skin, width):
    """With "Show groups" in it the bar takes a second line where one is not enough. Nothing in it is squeezed, and
    what opens or makes a vault stays together."""
    _put(person, aaa="Finance")
    page.set_viewport_size({"width": width, "height": 800})
    _open(page, person, skin=skin)
    expect(page.locator("#vault-groups-switch")).to_be_visible()
    bar = page.evaluate("""() => {
        const head = document.querySelector('#vaults-section > .flex'), edge = head.getBoundingClientRect();
        const all = Array.from(head.querySelectorAll('h2, .seg-filter, button, select, .vault-groups-switch'))
            .filter((e) => e.offsetWidth);
        const words = document.createRange();
        // Firefox counts the room after the words in scrollWidth as well: words that end inside are not cut.
        const inside = (e) => { words.selectNodeContents(e); const w = words.getBoundingClientRect();
            return w.width > 0 && w.right <= e.getBoundingClientRect().right; };
        const cut = all.filter((e) => e.scrollWidth > e.clientWidth + 1 && !inside(e));
        words.selectNodeContents(head.querySelector('h2'));
        const top = (id) => document.getElementById(id).getBoundingClientRect();
        const open = top('vaults-open-mode'), make = top('create-vault-btn');
        return {count: all.length, title: words.getClientRects().length,
            cut: all.filter((e) => cut.includes(e) || e.getBoundingClientRect().right > edge.right + 1
                || e.getBoundingClientRect().left < edge.left - 1
                || e.getBoundingClientRect().right > e.parentElement.getBoundingClientRect().right + 1)
                .map((e) => e.id || e.className || e.tagName),
            together: Math.abs((open.top + open.bottom) - (make.top + make.bottom)) < 4};
    }""")
    assert bar == {"count": 13, "title": 1, "cut": [], "together": True}, bar
    _no_sideways(page)


@EVERYWHERE
def test_every_control_stands_apart_in_both_views(page: Page, person, skin, size):
    """A long name is cut short, no button of a card or a heading lies on another, and every card shows its name."""
    word = "W" * 40
    _put(person, aaa=word, mmm="Finance")
    page.set_viewport_size(size)
    _open(page, person, skin=skin)
    for view in ("grid", "list"):
        page.click(f'[data-vaults-view="{view}"]')
        _no_sideways(page)
        apart = page.evaluate("""() => {
            const bad = [];
            document.querySelectorAll('#vaults-list .vault-card, .vault-group-head').forEach((box) => {
                const all = Array.from(box.querySelectorAll('button, .vault-name, .vault-meta, .vault-badge'), (b) =>
                    [b.className, b.getBoundingClientRect()]).filter(([, r]) => r.width);
                const edge = box.getBoundingClientRect(), title = box.querySelector('.vault-name');
                if (title && title.getBoundingClientRect().width < 60) bad.push('no room for the name');
                all.forEach(([name, r], i) => {
                    if (r.left < edge.left - 1 || r.right > edge.right + 1) bad.push(name + ' leaves its box');
                    all.slice(i + 1).forEach(([other, s]) => {
                        if (r.left < s.right - 1 && s.left < r.right - 1
                            && r.top < s.bottom - 1 && s.top < r.bottom - 1) bad.push(name + ' on ' + other);
                    });
                });
            });
            return bad;
        }""")
        assert apart == [], (view, apart)
    menu = _menu_of(page, person, "zzz")
    box = menu.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= size["width"], box
    assert box["y"] >= 0 and box["y"] + box["height"] <= size["height"], box


def test_the_menu_by_keyboard(page: Page, person):
    _put(person, aaa="Alpha", mmm="Beta")
    _open(page, person)
    opener = _card(page, person, "mmm").locator(".vault-more")
    opener.focus()
    page.keyboard.press("Enter")
    items = page.locator(MENU).locator("button")
    assert [i.strip() for i in items.all_inner_texts()] == ["Alpha", "Beta", "No group", "New group\u2026"]
    expect(opener).to_have_attribute("aria-expanded", "true")
    expect(items.nth(1)).to_be_focused()                       # the group it is in
    for key, at in (("ArrowDown", 2), ("End", 3), ("ArrowDown", 0), ("ArrowUp", 3), ("Home", 0)):
        page.keyboard.press(key)
        expect(items.nth(at)).to_be_focused()
    page.keyboard.press("Escape")
    expect(page.locator(MENU)).to_have_count(0)
    expect(opener).to_be_focused()
    expect(opener).to_have_attribute("aria-expanded", "false")
    page.keyboard.press("Space")
    page.keyboard.press("Home")
    page.keyboard.press("Enter")
    expect(page.get_by_role("region", name="Alpha 2 vaults")).to_be_visible()
    expect(_card(page, person, "mmm").locator(".vault-more")).to_be_focused()
    # A press elsewhere closes it, and a second press on its own button too.
    _menu_of(page, person, "aaa")
    page.locator("#vaults-section h2").first.click()
    expect(page.locator(MENU)).to_have_count(0)
    _menu_of(page, person, "aaa")
    _card(page, person, "aaa").locator(".vault-more").click()
    expect(page.locator(MENU)).to_have_count(0)


@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_the_list_a_menu_and_a_dialog_have_no_serious_finding(page: Page, person, skin, theme):
    """The whole list is read in the light theme only, as test_ui_accessibility.py reads every screen; what the
    groups bring to it is read in both."""
    _put(person, aaa="Finance", mmm="Finance")
    page.set_viewport_size(DESKTOP)
    _open(page, person, skin=skin, theme=theme)
    if theme == "light":
        found = _findings(page, "the list", "#vaults-section")
    else:
        found = _findings(page, "a group's heading", ".vault-group-head")
        found += _findings(page, "the main vault's word", ".vault-badge-main")
    menu = _menu_of(page, person, "zzz")
    found += _findings(page, "a card's menu", MENU)
    menu.get_by_role("menuitem", name="New group").click()
    expect(page.locator(DIALOG)).to_be_visible()
    found += _findings(page, "a new group", DIALOG)
    assert found == [], _said(found)


def test_with_many_groups_the_menu_shows_the_one_the_vault_is_in(page: Page, person):
    """Mutation: the ticked group given the focus alone: it stands below the menu's edge, caught."""
    def many(route):
        rows = route.fetch().json()
        one = next(r for r in rows if r["id"] == person["mmm"])
        rows += [{**one, "id": f"more-{i}", "group": f"Group {i}"} for i in range(10, 30)]
        one["group"] = "Group 28"
        route.fulfill(json=rows)
    page.route(re.compile(r"/vaults$"), many)
    page.set_viewport_size({"width": 1280, "height": 500})
    _sign_in(page, person["_username"], person["_password"])
    _vaults(page, cards=24)
    menu = _menu_of(page, person, "mmm")
    ticked = menu.get_by_role("menuitemradio", name="Group 28")
    expect(ticked).to_be_focused()
    expect(ticked).to_have_attribute("aria-checked", "true")
    box, item = menu.bounding_box(), ticked.bounding_box()
    assert menu.evaluate("(m) => m.scrollHeight > m.clientHeight"), "the menu does not scroll, so this proves nothing"
    assert box["y"] <= item["y"] and item["y"] + item["height"] <= box["y"] + box["height"], (box, item)


def test_the_menu_stays_at_its_button(page: Page, person):
    """An answer that draws the list again, or a page still moving, leaves the menu open and at its button."""
    _put(person, aaa="Alpha", mmm="Beta")
    # All of the list is on the screen, so the page does not jump while the list is empty for a moment.
    page.set_viewport_size({"width": 1280, "height": 1600})
    _open(page, person)
    menu = _menu_of(page, person, "mmm")

    def beside():
        return page.evaluate("""(id) => {
            const at = document.querySelector(`.vault-card[data-vault-id="${id}"] .vault-more`).getBoundingClientRect();
            const m = document.querySelector('.vault-group-menu').getBoundingClientRect();
            const apart = Math.min(Math.abs(m.top - at.bottom), Math.abs(at.top - m.bottom));
            return Math.abs(m.right - at.right) < 2 && apart < 6;
        }""", person["mmm"])

    assert beside()
    page.evaluate("() => loadVaults()")
    expect(page.locator("#vaults-list .vault-card")).to_have_count(4)
    expect(menu).to_be_visible()
    assert beside()
    expect(_card(page, person, "mmm").locator(".vault-more")).to_have_attribute("aria-expanded", "true")
    page.keyboard.press("Escape")
    expect(menu).to_have_count(0)
    # On a phone the page moves under it.
    page.set_viewport_size({"width": 375, "height": 500})
    menu = _menu_of(page, person, "mmm")
    page.mouse.move(100, 300)
    page.mouse.wheel(0, -40)
    page.wait_for_timeout(300)
    expect(menu).to_be_visible()
    assert beside()
    menu.get_by_role("menuitemradio", name="Alpha").click()
    expect(page.get_by_role("region", name="Alpha 2 vaults")).to_be_visible()
    expect(menu).to_have_count(0)
    # Gone from the screen, the button takes its menu with it.
    menu = _menu_of(page, person, "mmm")
    page.evaluate("() => navigateToSection('dashboard')")
    page.evaluate("() => window.dispatchEvent(new Event('resize'))")
    expect(menu).to_have_count(0)


def test_rename_and_delete_from_the_heading(page: Page, person):
    _put(person, aaa="Finance", mmm="Finance", zzz="Travel")
    _open(page, person)
    page.get_by_role("button", name="Rename the group Finance").click()
    dialog = page.get_by_role("dialog", name="Rename group")
    name = dialog.get_by_label("Name")
    expect(name).to_have_value("Finance")
    name.fill("travel")
    dialog.get_by_role("button", name="Rename").click()
    expect(dialog.get_by_role("alert")).to_have_text("You have a group with that name already.")
    expect(name).to_be_focused()
    name.fill("Accounts")
    dialog.get_by_role("button", name="Rename").click()
    expect(dialog).to_be_hidden()
    groups = page.evaluate(READ)["groups"]
    assert [(g["name"], len(g["cards"])) for g in groups] == [("Accounts", 2), ("Travel", 1)]
    expect(page.locator(".toast")).to_have_count(0)                      # seen in the list, so it is not said too
    expect(page.locator(GROUPS).first.locator(".vault-group-toggle")).to_be_focused()

    ask = page.locator("#confirm-modal")
    page.get_by_role("button", name="Delete the group Accounts").click()
    expect(ask).to_contain_text("Its 2 vaults stay")
    ask.get_by_role("button", name="Cancel").click()
    expect(page.get_by_role("region", name="Accounts 2 vaults")).to_be_visible()
    page.get_by_role("button", name="Delete the group Accounts").click()
    ask.get_by_role("button", name="Delete", exact=True).click()
    expect(page.get_by_role("region", name="No group 2 vaults")).to_be_visible()
    # The last one: without a group the list is what it was, and the switch has nothing to do.
    page.get_by_role("button", name="Delete the group Travel").click()
    ask.get_by_role("button", name="Delete", exact=True).click()
    expect(page.locator(GROUPS)).to_have_count(0)
    expect(page.locator("#vaults-list > .vault-card")).to_have_count(4)
    expect(page.locator("#vault-groups-switch")).to_be_hidden()


def _names(page: Page):
    return [g["name"] for g in page.evaluate(READ)["groups"]]


@pytest.mark.parametrize("how", ["Escape", "Cancel"])
def test_a_rename_that_was_sent_is_told_though_its_dialog_was_closed(page: Page, person, how):
    """Closing the dialog does not stop what was sent: the list then shows another name, and the page says why."""
    _put(person, aaa="Travel")
    _open(page, person)
    held = []
    page.route(re.compile(r"/vault-groups/rename$"), lambda route: held.append(route))
    page.get_by_role("button", name="Rename the group Travel").click()
    page.fill("#vault-group-name", "Trips")
    page.keyboard.press("Enter")
    dialog = page.locator(DIALOG)
    expect(dialog.get_by_role("button", name="Rename")).to_be_disabled()
    if how == "Escape":
        page.keyboard.press("Escape")
    else:
        dialog.get_by_role("button", name="Cancel").click()
    expect(dialog).to_have_count(0)
    expect(page.locator(".toast")).to_have_count(0)
    assert _names(page) == ["Travel", "No group"] and len(held) == 1
    held[0].continue_()
    expect(page.locator(".toast")).to_contain_text("The group Travel was renamed to Trips")
    assert _names(page) == ["Trips", "No group"]
    # The focus was on the button in the heading, which was drawn anew with the name.
    expect(page.get_by_role("button", name="Trips 1 vault")).to_be_focused()


@pytest.mark.parametrize("what", ["Rename", "Delete"])
def test_a_group_changed_on_another_device_is_shown_as_it_is_now(page: Page, person, what):
    _put(person, aaa="Travel", mmm="Beta")
    _open(page, person)
    r = person["client"].post("/vault-groups/rename", json={"group": "Travel", "to": "Holidays"})
    assert r.status_code == 200, r.text
    page.get_by_role("button", name=f"{what} the group Travel").click()
    if what == "Rename":
        page.fill("#vault-group-name", "Trips")
        page.keyboard.press("Enter")
    else:
        page.locator("#confirm-modal").get_by_role("button", name="Delete", exact=True).click()
    expect(page.locator(".toast")).to_contain_text("The group Travel was changed or deleted on another device.")
    expect(page.locator(DIALOG)).to_have_count(0)
    assert _names(page) == ["Beta", "Holidays", "No group"]
    expect(page.locator(".vault-group-toggle").first).to_be_focused()


def test_filter_and_sort_go_over_all_groups_and_the_switch_is_kept(page: Page, person):
    _put(person, aaa="Beta", zzz="Beta", mmm="Alpha")
    assert person["client"].put(f"/vaults/{person['zzz']}/favorite").status_code in (200, 204)
    _open(page, person)
    page.select_option("#vault-fav-group", "mixed")
    assert [g["cards"] for g in page.evaluate(READ)["groups"]] == [[person["mmm"]], [person["aaa"], person["zzz"]]]
    page.click("#vault-sort-dir")
    read = page.evaluate(READ)
    assert [g["cards"] for g in read["groups"]] == [[person["mmm"]], [person["zzz"], person["aaa"]]]
    assert read["above"] == [person["main"]]
    # A group none of whose vaults the filter lets through is left out.
    page.click("#vault-filter-fav")
    assert page.evaluate(READ) == {"above": [], "groups": [{"name": "Beta", "open": "true", "cards": [person["zzz"]]}]}
    page.click("#vault-filter-all")

    show = page.get_by_role("switch", name="Show groups")
    with page.expect_response(lambda r: r.url.endswith("/users/me/preferences") and r.request.method == "PUT"):
        show.focus()
        page.keyboard.press("Space")
    expect(page.locator(GROUPS)).to_have_count(0)
    assert page.evaluate(READ)["above"] == [person[v] for v in ("main", "zzz", "mmm", "aaa")]
    _reloaded(page)
    expect(page.locator(GROUPS)).to_have_count(0)
    expect(show).not_to_be_checked()
    # A vault moved meanwhile says where it went, though the groups stay out of sight.
    _menu_of(page, person, "mmm").get_by_role("menuitemradio", name="Beta").click()
    expect(page.locator(".toast")).to_contain_text("Moved to Beta. Turn on Show groups to see your groups.")
    show.focus()
    page.keyboard.press("Space")
    expect(show).to_be_checked()
    assert [g["name"] for g in page.evaluate(READ)["groups"]] == ["Beta"]


def test_a_folded_group_stays_folded_here_and_its_word_is_not_left_in_the_browser(page: Page, person):
    _put(person, aaa="Project Falcon", mmm="Travel")
    _open(page, person)
    heading = page.get_by_role("button", name="Project Falcon 1 vault")
    heading.focus()
    page.keyboard.press("Enter")
    expect(heading).to_have_attribute("aria-expanded", "false")
    expect(_card(page, person, "aaa")).to_be_hidden()
    _reloaded(page)
    expect(heading).to_have_attribute("aria-expanded", "false")
    expect(_card(page, person, "aaa")).to_be_hidden()
    expect(_card(page, person, "mmm")).to_be_visible()
    # Moved into it, a vault is out of sight: the heading has the focus, and says there are two.
    _menu_of(page, person, "mmm").get_by_role("menuitemradio", name="Project Falcon").click()
    expect(page.get_by_role("button", name="Project Falcon 2 vaults")).to_be_focused()
    # Renamed, it stays folded.
    page.get_by_role("button", name="Rename the group Project Falcon").click()
    page.fill("#vault-group-name", "Falcon")
    page.keyboard.press("Enter")
    renamed = page.get_by_role("button", name="Falcon 2 vaults", exact=True)
    expect(renamed).to_have_attribute("aria-expanded", "false")
    kept = page.evaluate("() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
    assert "falcon" not in kept.lower(), kept
    renamed.click()
    expect(_card(page, person, "aaa")).to_be_visible()


def test_a_browser_that_stores_nothing_keeps_the_folding_until_the_page_is_loaded_again(page: Page, person):
    page.add_init_script("""{ const real = Storage.prototype.setItem;
        Storage.prototype.setItem = function (key, value) {
            if (key === 'dv_vault_groups_folded') throw new DOMException('full', 'QuotaExceededError');
            return real.call(this, key, value); }; }""")
    _put(person, aaa="Finance", mmm="Travel")
    _open(page, person)
    finance, travel = (page.get_by_role("button", name=f"{n} 1 vault") for n in ("Finance", "Travel"))
    for heading in (finance, travel):
        heading.click()
    page.evaluate("() => renderVaults()")                                # as a quiet read of the list does
    for heading in (finance, travel):
        expect(heading).to_have_attribute("aria-expanded", "false")
    travel.click()
    page.evaluate("() => renderVaults()")
    expect(travel).to_have_attribute("aria-expanded", "true")
    expect(finance).to_have_attribute("aria-expanded", "false")
    _reloaded(page)
    expect(finance).to_have_attribute("aria-expanded", "true")


def test_a_vault_just_made_is_seen_though_no_group_was_folded(page: Page, person):
    """Mutation: "No group" left folded after a vault is made: its card is out of sight, caught."""
    _put(person, aaa="Finance")
    _open(page, person)
    none = page.locator(GROUPS).last.locator(".vault-group-toggle")
    none.click()
    expect(none).to_have_attribute("aria-expanded", "false")
    name = unique("made")
    page.click("#create-vault-btn")
    page.fill("#vault-name", name)
    page.click("#create-vault-form button[type=submit]")
    card = page.locator("#vaults-list .vault-card", has_text=name)
    try:
        expect(card).to_be_visible(timeout=15000)
        expect(none).to_have_attribute("aria-expanded", "true")
    finally:
        for v in person["client"].get("/vaults").json():
            if v["name"] == name:
                person["client"].delete_vault(v["id"])


def test_a_folded_group_is_folded_for_the_one_who_folded_it(page: Page, person, admin):
    """Two people of one browser, each with a group by the same name. Mutation: the account left out of what is kept
    of a folded group: it is folded for both, caught."""
    other = admin.create_user(role="user")
    client = ApiClient()
    client.login(other["_username"], other["_password"])
    assert client.get("/vaults/default").json()["available"]    # their main vault, which is in no group
    vault = client.create_vault(name=unique("other"))
    try:
        assert client.put(f"/vaults/{vault['id']}/group", json={"group": "Finance"}).status_code == 200
        _put(person, aaa="Finance")
        _open(page, person)
        heading = page.get_by_role("button", name="Finance 1 vault")
        heading.click()
        expect(heading).to_have_attribute("aria-expanded", "false")
        sign_out(page)
        _sign_in(page, other["_username"], other["_password"])
        page.evaluate("() => navigateToSection('vaults')")
        expect(heading).to_have_attribute("aria-expanded", "true", timeout=15000)
        sign_out(page)
        _open(page, person)
        expect(heading).to_have_attribute("aria-expanded", "false")
    finally:
        client.delete_vault(vault["id"])
        admin.delete_user(other["id"])


def test_the_main_vaults_older_word_makes_no_group(page: Page, person):
    """A word given to a vault before it became the main one. Mutation: the page asks only for the word: a group
    without a vault is offered, caught."""
    psql(f"INSERT INTO personal_vault_groups (user_id, vault_id, name) "
         f"VALUES ('{person['id']}', '{person['main']}', 'Old')")
    _open(page, person)
    expect(page.locator(GROUPS)).to_have_count(0)
    expect(page.locator("#vault-groups-switch")).to_be_hidden()
    menu = _menu_of(page, person, "aaa")
    assert [i.strip() for i in menu.locator("button").all_inner_texts()] == ["New group\u2026"]
    page.keyboard.press("Escape")
    # The word is free: a group by it is a new one, without the main vault.
    _put(person, aaa="old")
    _reloaded(page)
    assert page.evaluate(READ) == {"above": [person["main"]], "groups": [
        {"name": "old", "open": "true", "cards": [person["aaa"]]},
        {"name": "No group", "open": "true", "cards": [person["mmm"], person["zzz"]]}]}


# ---- the list read again quietly as somebody's access changes (static/js/follow.js) --------------------------------

@pytest.fixture
def given(admin, person):
    """given(page, word) gives the person access to a vault of the administrator's that carries their word ``word``
    from an earlier time (None: no word), and waits until the open list has it. Returns the vault's id."""
    made = []

    def one(page, word=None):
        vault = admin.create_vault(name=unique("given"))
        made.append(vault["id"])
        if word:
            psql(f"INSERT INTO personal_vault_groups (user_id, vault_id, name) "
                 f"VALUES ('{person['id']}', '{vault['id']}', '{word}')")
        r = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": person["id"], "level": "read"})
        assert r.status_code in (200, 201), r.text
        expect(page.locator(f'#vaults-list .vault-card[data-vault-id="{vault["id"]}"]')).to_have_count(1, timeout=15000)
        return vault["id"]
    yield one
    for vault in made:
        admin.delete_vault(vault)


def _followed(page: Page, person):
    """The list open and at rest, its page listening, and its cards marked, so that a card drawn again is told apart.
    A sign-in may load the list more than once: at rest means that no answer to it has been waited for in a while."""
    asked = set()
    page.on("request", lambda r: asked.add(r) if r.url.endswith("/vaults") else None)
    page.on("requestfinished", lambda r: asked.discard(r))
    page.on("requestfailed", lambda r: asked.discard(r))
    _open(page, person)
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    rest = 0
    while rest < 10:
        page.wait_for_timeout(50)
        rest = 0 if asked else rest + 1
    page.evaluate("() => document.querySelectorAll('.vault-card').forEach((c) => { c.dataset.mine = '1'; })")


def _same_cards(page: Page, count=4):
    expect(page.locator("#vaults-list .vault-card[data-mine]")).to_have_count(count)


def test_a_vault_that_comes_stands_in_its_group_and_a_folded_group_stays_folded(page: Page, person, given):
    _put(person, aaa="Travel", mmm="Beta")
    _followed(page, person)
    travel = page.get_by_role("button", name=re.compile("^Travel"))
    travel.click()
    grouped, alone = given(page, "Alpha"), given(page)
    read = page.evaluate(READ)
    assert [g["name"] for g in read["groups"]] == ["Alpha", "Beta", "Travel", "No group"]
    assert read["above"] == [person["main"]]
    assert [g["open"] for g in read["groups"]] == ["true", "true", "false", "true"]
    assert [sorted(g["cards"]) for g in read["groups"]] == [[grouped], [person["mmm"]], [person["aaa"]],
                                                            sorted([person["zzz"], alone])]
    expect(_card(page, person, "aaa")).to_be_hidden()
    _same_cards(page)
    given(page, "Travel")
    expect(page.get_by_role("button", name="Travel 2 vaults")).to_have_attribute("aria-expanded", "false")


def test_an_open_menu_stays_as_a_vault_comes(page: Page, person, given):
    """The card is the same element after the list was read again, and so is the menu's button. Mutation: the button
    looked for only as the list is drawn, not as the menu closes: the focus is lost and the button stays marked as
    open, caught."""
    _put(person, mmm="Beta")
    _followed(page, person)
    menu = _menu_of(page, person, "mmm")
    page.keyboard.press("End")
    last = menu.get_by_role("menuitem", name="New group")
    expect(last).to_be_focused()
    given(page, "Alpha")
    expect(page.get_by_role("region", name="Alpha 1 vault")).to_be_visible()
    _same_cards(page)
    expect(menu).to_be_visible()
    expect(last).to_be_focused()
    opener = _card(page, person, "mmm").locator(".vault-more")
    expect(opener).to_have_attribute("aria-expanded", "true")
    at, box = opener.bounding_box(), menu.bounding_box()
    assert abs(box["x"] + box["width"] - at["x"] - at["width"]) < 2, (at, box)
    page.keyboard.press("Escape")
    expect(menu).to_have_count(0)
    expect(opener).to_be_focused()
    expect(page.locator('.vault-more[aria-expanded="true"]')).to_have_count(0)
    # A second press on the button closes it all the same.
    _menu_of(page, person, "mmm")
    given(page)
    opener.click()
    expect(menu).to_have_count(0)


def test_the_menu_of_a_button_pushed_out_of_the_window_stays(page: Page, person, given):
    """A group that comes above pushes the menu's button below the window: nobody moved the page, so the menu stays,
    in sight. Mutation: closed as when the page is scrolled, caught."""
    _put(person, zzz="Beta")
    page.set_viewport_size({"width": 375, "height": 700})
    _followed(page, person)
    opener = _card(page, person, "zzz").locator(".vault-more")
    # The window ends right under the button.
    down = opener.evaluate("(b) => { window.scrollTo(0, 0); return b.getBoundingClientRect().bottom; }")
    page.set_viewport_size({"width": 375, "height": int(down) + 6})
    menu = _menu_of(page, person, "zzz")
    assert page.evaluate("() => window.scrollY") == 0
    given(page, "Alpha")
    assert opener.bounding_box()["y"] > int(down) + 6, "the button is still in the window, so this proves nothing"
    expect(menu).to_be_visible()
    box = menu.bounding_box()
    assert box["y"] >= 0 and box["y"] + box["height"] <= int(down) + 6, box


@pytest.mark.parametrize("control", ["Beta 1 vault", "Rename the group Beta", "Delete the group Beta"])
def test_the_focus_stays_on_a_headings_control_as_a_group_comes_before_it(page: Page, person, given, control):
    """Mutation: the control looked for by its place among all the headings' controls: the one of the group that came
    has the focus, caught."""
    _put(person, mmm="Beta")
    _followed(page, person)
    at = page.get_by_role("button", name=control)
    at.focus()
    given(page, "Alpha")
    expect(page.get_by_role("region", name="Alpha 1 vault")).to_be_visible()
    expect(at).to_be_focused()


@pytest.mark.parametrize("what", ["a new group", "another name"])
def test_a_half_typed_name_stays_as_a_vault_comes(page: Page, person, given, what):
    """And Cancel leaves the focus where the question was asked, though that heading is drawn anew by then. Mutation:
    the focus left to the dialog alone: after another name it is nowhere, caught."""
    _put(person, mmm="Beta")
    _followed(page, person)
    if what == "a new group":
        _menu_of(page, person, "mmm").get_by_role("menuitem", name="New group").click()
    else:
        page.get_by_role("button", name="Rename the group Beta").click()
    name = page.locator("#vault-group-name")
    name.fill("Half a na")
    given(page, "Alpha")
    expect(name).to_have_value("Half a na")
    expect(name).to_be_focused()
    page.keyboard.type("me")
    expect(name).to_have_value("Half a name")
    page.locator(DIALOG).get_by_role("button", name="Cancel").click()
    expect(page.locator(DIALOG)).to_have_count(0)
    back = (_card(page, person, "mmm").locator(".vault-more") if what == "a new group"
            else page.get_by_role("button", name="Beta 1 vault"))
    expect(back).to_be_focused()


def test_an_answer_of_no_leaves_the_focus_on_its_group_as_a_vault_comes(page: Page, person, given):
    """Mutation: the focus left to the question alone: its button was drawn anew meanwhile, so it is nowhere,
    caught."""
    _put(person, mmm="Beta")
    _followed(page, person)
    page.get_by_role("button", name="Delete the group Beta").click()
    ask = page.locator("#confirm-modal")
    expect(ask).to_be_visible()
    given(page, "Alpha")
    expect(ask).to_be_visible()
    ask.get_by_role("button", name="Cancel").click()
    expect(ask).to_be_hidden()
    expect(page.get_by_role("button", name="Beta 1 vault")).to_be_focused()


def test_the_cards_headings_follow_the_first_group_that_comes(page: Page, person, given):
    """Without a group a card's heading is of the third level, under a group's heading of the fourth. Mutation: the
    unchanged cards put back as they were: theirs stays the third, caught."""
    _followed(page, person)
    expect(page.locator("#vaults-list h3:not([aria-level])")).to_have_count(4)
    given(page, "Alpha")
    expect(page.locator(GROUPS)).to_have_count(2)
    expect(page.locator('.vault-group-cards h3[aria-level="4"]')).to_have_count(4)


def test_a_name_is_text_and_none_is_left_after_a_sign_out(page: Page, person):
    word = "<img src=x onerror=alert(1)>"
    _put(person, aaa=word)
    page.on("dialog", lambda d: pytest.fail("a name ran as a script"))
    _open(page, person)
    expect(page.locator(GROUPS).first.locator(".vault-group-word")).to_have_text(word)
    expect(_menu_of(page, person, "aaa").locator("button").first).to_have_text(word)
    assert page.locator("#vaults-list img, .vault-group-menu img").count() == 0
    page.keyboard.press("Escape")
    page.get_by_role("button", name=f"Rename the group {word}").click()
    expect(page.locator("#vault-group-name")).to_have_value(word)
    held = sign_out_as(page, ON_ITS_WAY, markers=["onerror"])
    assert page.locator(f"{DIALOG}, {GROUPS}, {MENU}").count() == 0
    held.release()


def test_nobody_else_sees_a_group_and_a_temporary_credential_has_none(page: Page, person, admin, new_context):
    other = admin.create_user(role="user")
    try:
        r = person["client"].post(f"/vaults/{person['aaa']}/permissions",
                                  json={"user_id": other["id"], "level": "read"})
        assert r.status_code in (200, 201), r.text
        _put(person, aaa="Finance", mmm="Finance")
        _sign_in(page, other["_username"], other["_password"])
        _vaults(page, cards=2)
        expect(page.locator(GROUPS)).to_have_count(0)
        assert "Finance" not in page.evaluate("() => document.body.innerHTML + JSON.stringify(state.allVaults)")

        r = person["client"].post("/auth/temp-credentials", json={"validity_minutes": 30, "note": unique("grp")})
        if personal():                  # a personal deployment makes no temporary credentials
            assert r.status_code == 403, r.text
            return
        made = r.json()
        temporary = new_context().new_page()
        _sign_in(temporary, made["temp_username"], made["credential"])
        temporary.evaluate("() => navigateToSection('vaults')")
        expect(_card(temporary, person, "aaa")).to_be_visible(timeout=15000)
        expect(temporary.locator(f"{GROUPS}, .vault-more")).to_have_count(0)
        expect(temporary.locator("#vault-groups-switch")).to_be_hidden()
    finally:
        admin.delete_user(other["id"])


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_the_words_read_at_four_and_a_half_to_one(page: Page, person, skin, theme):
    _put(person, aaa="Finance")
    _open(page, person, skin=skin, theme=theme)
    _menu_of(page, person, "mmm")
    ratios = page.evaluate(r"""() => {
        const paint = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
        const rgb = (layers) => {
            layers.forEach((c) => { paint.fillStyle = c; paint.fillRect(0, 0, 1, 1); });
            return Array.from(paint.getImageData(0, 0, 1, 1).data).slice(0, 3);
        };
        const lum = (c) => c.map((v) => v / 255).map((v) => (v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4))
            .reduce((sum, v, i) => sum + v * [.2126, .7152, .0722][i], 0);
        const out = {};
        ['.vault-group-word', '.is-none .vault-group-word', '.vault-group-count', '.vault-group-menu-title',
            '.vault-groups-switch > span:last-child', '.vault-group-menu-word', '.vault-group-act',
            '.vault-more'].forEach((sel) => {
            const node = document.querySelector(sel), under = ['#fff'];
            for (let n = node; n; n = n.parentElement) under.splice(1, 0, getComputedStyle(n).backgroundColor);
            const ground = rgb(under), ink = rgb(under.concat(getComputedStyle(node).color));
            const [x, y] = [lum(ink), lum(ground)].sort((p, q) => q - p);
            out[sel] = (x + .05) / (y + .05);
        });
        return out;
    }""")
    assert len(ratios) == 8 and all(r >= 4.5 for r in ratios.values()), ratios
