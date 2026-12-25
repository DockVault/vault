"""The person's own main vault on the Vaults page, in real browsers: the first card under every sort, direction and
favorites setting, told apart by a soft ring in the accent colour and by the word "Main", never by colour alone, and
with nothing that moves. The Favorites filter applies to it like to any other vault.

A Vaults page opened right after the sign-in, while the page still asks which vault is the main one, is loaded once.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, unique

pytestmark = pytest.mark.ui

MAIN = "#vaults-list .vault-card.is-main"


@pytest.fixture
def person(admin):
    """Someone with a main vault and two more whose names sort on either side of it."""
    p = admin.create_user(role="user")
    client = ApiClient()
    client.login(p["_username"], p["_password"])
    main = client.get("/vaults/default").json()
    assert main["available"], main
    others = [client.create_vault(name=unique(n)) for n in ("aaa", "zzz")]
    assert client.put(f"/vaults/{others[1]['id']}/favorite").status_code in (200, 204)
    p.update(client=client, main=main["vault_id"], others=[v["id"] for v in others])
    yield p
    for v in others:
        client.delete_vault(v["id"])
    admin.delete_user(p["id"])


def _open_vaults(page: Page, person, skin="v2", theme="light"):
    page.add_init_script(f"localStorage.setItem('ui', '{skin}'); localStorage.setItem('theme', '{theme}');")
    page.goto("/")
    page.fill("#username", person["_username"])
    page.fill("#password", person["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.click('.sidebar-item[data-section="vaults"]') if page.viewport_size["width"] > 700 else \
        page.evaluate("() => navigateToSection('vaults')")
    expect(page.locator("#vaults-list .vault-card")).to_have_count(3, timeout=15000)


def _cards(page: Page):
    return page.eval_on_selector_all("#vaults-list .vault-card", "cards => cards.map((c) => c.dataset.vaultId)")


def test_it_is_first_under_every_order_and_a_filter_applies_to_it(page: Page, person):
    _open_vaults(page, person)
    seen = set()
    for key in ("name", "size", "files", "created", "viewed"):
        page.select_option("#vault-sort", key)
        for favorites in ("first", "last", "mixed"):
            page.select_option("#vault-fav-group", favorites)
            for _ in range(2):
                page.click("#vault-sort-dir")
                order = _cards(page)
                assert order[0] == person["main"], (key, favorites, order)
                seen.add(tuple(order))
    assert len(seen) == 2, "the other vaults follow the order chosen"
    expect(page.locator(MAIN)).to_have_count(1)

    page.click("#vault-filter-fav")
    expect(page.locator("#vaults-list .vault-card")).to_have_count(1)
    assert _cards(page) == [person["others"][1]], "the main vault is no favorite, so the filter leaves it out"
    page.click("#vault-filter-all")
    page.select_option("#vault-fav-group", "last")
    page.locator(MAIN).get_by_role("button", name="Toggle favorite").click()
    page.click("#vault-filter-fav")
    expect(page.locator("#vaults-list .vault-card")).to_have_count(2)
    assert _cards(page)[0] == person["main"]


@pytest.mark.parametrize("known", [True, False], ids=["in the list", "made since"])
def test_opened_right_after_the_sign_in_the_list_is_loaded_once(page: Page, person, known):
    """The main vault is told while the list is still on its way. The list is asked for again only where it came
    without that vault. Mutation: the page looked at before the list is there: it is loaded and drawn twice, caught."""
    told, lists = [], []
    page.route(re.compile(r"/vaults/default$"), lambda r: told.append(r))
    page.route(re.compile(r"/vaults$"), lambda r: lists.append(r))
    page.goto("/")
    page.fill("#username", person["_username"])
    page.fill("#password", person["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.evaluate("() => navigateToSection('vaults')")
    page.wait_for_timeout(500)
    assert (len(told), len(lists)) == (1, 1)
    with page.expect_response(re.compile(r"/vaults/default$")):
        told[0].continue_()
    page.wait_for_timeout(500)
    # The dashboard would count the vaults now that the main one is there, but nobody looks at it any more.
    assert len(lists) == 1, "asked for again while it is on its way, or for a dashboard that was left"

    first = lists[0]
    page.unroute(re.compile(r"/vaults$"))
    if known:
        first.continue_()
        expect(page.locator("#vaults-list .vault-card")).to_have_count(3)
        page.evaluate("() => document.querySelectorAll('.vault-card').forEach((c) => { c.dataset.mine = '1'; })")
        page.wait_for_timeout(1000)
        expect(page.locator("#vaults-list .vault-card[data-mine]")).to_have_count(3)
    else:
        first.fulfill(json=[v for v in first.fetch().json() if v["id"] != person["main"]])
        expect(page.locator("#vaults-list .vault-card")).to_have_count(3)
    assert _cards(page)[0] == person["main"]


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("size", [(1280, 800), (375, 812)], ids=["desktop", "phone"])
def test_a_ring_and_the_word(page: Page, person, skin, theme, size):
    page.emulate_media(reduced_motion="reduce")
    page.set_viewport_size({"width": size[0], "height": size[1]})
    _open_vaults(page, person, skin, theme)
    main, plain = page.locator(MAIN), page.locator("#vaults-list .vault-card:not(.is-main)").first
    expect(main).to_have_attribute("data-vault-id", person["main"])
    label = main.get_by_text("Main", exact=True)
    expect(page.locator("#vaults-list").get_by_text("Main", exact=True)).to_have_count(1)
    ring = "(card) => getComputedStyle(card).boxShadow"
    for view in ("grid", "list"):
        page.click(f'[data-vaults-view="{view}"]')
        expect(label).to_be_visible()
        # Read together: the list may be drawn again between two readings.
        card, box, kind = main.evaluate("""(card) => [card, card.querySelector('.vault-badge-main'),
            card.querySelector('.vault-badge:not(.vault-badge-main)')].map((e) => e.getBoundingClientRect().toJSON())""")
        assert card["x"] <= box["x"] and box["x"] + box["width"] <= card["x"] + card["width"], (view, box, card)
        assert abs(box["y"] - kind["y"]) < 1 and abs(box["height"] - kind["height"]) < 1, (view, box, kind)
        assert "0px 0px 0px 3px" in main.evaluate(ring), main.evaluate(ring)
        assert "0px 0px 0px 3px" not in plain.evaluate(ring)
        assert main.evaluate("(card) => card.getAnimations({ subtree: true }).length") == 0
        assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")

    # The ring is the accent's: another accent, another ring. Resting the pointer on the card keeps it.
    before = main.evaluate(ring)
    page.evaluate("() => { document.documentElement.dataset.accent = 'rose'; }")
    page.wait_for_function("([card, was]) => getComputedStyle(card).boxShadow !== was",
                           arg=[main.element_handle(), before])
    main.hover()
    page.wait_for_timeout(300)
    assert "0px 0px 0px 3px" in main.evaluate(ring)

    # The word reads at 4.5:1 on its own ground.
    ratio = label.evaluate(r"""(label) => {
        const paint = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
        const rgb = (...layers) => {
            layers.forEach((c) => { paint.fillStyle = c; paint.fillRect(0, 0, 1, 1); });
            return Array.from(paint.getImageData(0, 0, 1, 1).data).slice(0, 3);
        };
        const lum = (c) => c.map((v) => v / 255).map((v) => (v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4))
            .reduce((sum, v, i) => sum + v * [.2126, .7152, .0722][i], 0);
        const own = getComputedStyle(label), card = getComputedStyle(label.closest('.vault-card'));
        const [x, y] = [lum(rgb(own.color)), lum(rgb('#fff', card.backgroundColor, own.backgroundColor))]
            .sort((p, q) => q - p);
        return (x + .05) / (y + .05);
    }""")
    assert ratio >= 4.5, ratio
