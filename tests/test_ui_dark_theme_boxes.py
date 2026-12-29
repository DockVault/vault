"""UI: nothing on a dark page is drawn for a light one, in both looks (static/css/theme.css, components.css).

What the browser draws by itself, a tick box, a round button, a list, the sign in a date field, it draws white unless
the page says that it is dark. A button that no rule gives a ground gets the browser's near white one: so were the
people found in the share window, "Revoke" and "Remove" under Shared, the pill that locks zero-knowledge vaults and
"Dismiss" at a notice about updates. And a rule that asked for a colour that does not exist got its second choice,
white: so was the band of a group call that is going on.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, to_its_people, unique

pytestmark = pytest.mark.ui

# Every button and every field the page has, in sight or not: a computed colour does not wait for a window to open.
LIGHT = """() => {
    const light = (c) => { const v = (c.match(/[\\d.]+/g) || []).map(Number);
        return (v.length < 4 || v[3] > .5) && Math.min(v[0], v[1], v[2]) > 160 && Math.max(v[0], v[1], v[2])
            - Math.min(v[0], v[1], v[2]) < 40; };
    const say = (n) => n.id ? '#' + n.id : n.tagName.toLowerCase() + '.' + [...n.classList].join('.')
        + ' ' + n.textContent.trim().slice(0, 30);
    return [...document.querySelectorAll('button')].filter((n) => light(getComputedStyle(n).backgroundColor)).map(say);
}"""
FIELDS = """() => { const out = {};
    for (const n of document.querySelectorAll('input, select, textarea')) {
        const s = getComputedStyle(n), at = n.type + ' ' + s.colorScheme
            + (/checkbox|radio/.test(n.type) ? (s.accentColor === 'auto' ? ' no accent' : ' accent') : '');
        out[at] = (out[at] || 0) + 1; }
    return out; }"""
RATIO = """(n) => {
    const at = (c) => { const v = c.match(/[\\d.]+/g).map(Number);
        return c.startsWith('color(srgb') ? v.slice(0, 3).map((x) => x * 255) : v.slice(0, 3); };
    const lum = (c) => { const f = (x) => { x /= 255; return x <= .03928 ? x / 12.92 : ((x + .055) / 1.055) ** 2.4; };
        const [r, g, b] = at(c); return .2126 * f(r) + .7152 * f(g) + .0722 * f(b); };
    const ground = lum(getComputedStyle(n.closest('.group-call-card')).backgroundColor);
    const words = lum(getComputedStyle(n).color);
    return (Math.max(ground, words) + .05) / (Math.min(ground, words) + .05); }"""


@pytest.fixture
def fresh_admin(admin):
    u = admin.create_user(role="admin")
    c = ApiClient()
    c.login(u["_username"], u["_password"])
    u["_client"] = c
    yield u
    admin.delete_user(u["id"])


def _sign_in(page: Page, user, skin, theme):
    page.add_init_script(f"localStorage.setItem('ui', '{skin}'); localStorage.setItem('theme', '{theme}')")
    page.goto("/")
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    expect(page.locator("html")).to_have_attribute("data-theme", theme)


@pytest.mark.parametrize("skin", ["v2", "v1"])
def test_no_button_and_no_field_is_drawn_for_a_light_page(page: Page, admin, fresh_admin, skin):
    admin.put("/settings", json={"sharing_enabled": True})
    tag = admin.post("/share-tags", json={"name": unique("dark"), "auto_enroll_new_users": True,
                                          "allowed_audiences": ["anyone_internal", "users"]}).json()
    fc = fresh_admin["_client"]
    vault = fc.create_vault(name=unique("dark"))
    person = admin.create_user(username=unique("nell"))
    try:
        share = fc.post("/shares", json=to_its_people({
            "vault_id": vault["id"], "tag_id": tag["id"], "target_type": "vault",
            "claim_audience": "anyone_internal"}, person["id"])).json()
        there = ApiClient()
        there.login(person["_username"], person["_password"])
        assert there.post("/shares/claim", json={"token": share["link_token"]}).status_code == 200
        _sign_in(page, fresh_admin, skin, "dark")
        assert page.evaluate(LIGHT) == []
        kinds = page.evaluate(FIELDS)
        assert {k for k in kinds if " dark" not in k or "no accent" in k} == set(), kinds
        assert sum(n for k, n in kinds.items() if k.startswith("checkbox")) > 50        # the settings' among them

        page.click('.sidebar-item[data-section="shared"]')
        page.click('.tab-btn[data-shared-tab="by-me"]')
        card = page.locator(f'#shared-by-me-list .vault-card[data-share-id="{share["id"]}"]')
        card.locator('button:has-text("Recipients")').click()
        expect(card.locator('button:has-text("Remove")')).to_be_visible(timeout=10000)
        expect(card.locator('button:has-text("Revoke")')).to_be_visible()
        assert page.evaluate(LIGHT) == []

        page.click('.sidebar-item[data-section="vaults"]')
        page.locator(f'.vault-card[data-vault-id="{vault["id"]}"] .open-vault-btn').click()
        page.click("#share-vault-btn")
        expect(page.locator("#share-tag-select option", has_text=tag["name"])).to_have_count(1, timeout=10000)
        page.select_option("#share-tag-select", label=tag["name"])
        page.select_option("#share-audience-select", "users")
        page.locator("#share-user-search").press_sequentially(person["_username"])
        found = page.locator("#share-user-results .person-row", has_text=person["_username"])
        expect(found).to_be_visible(timeout=10000)
        assert page.evaluate(LIGHT) == []
        # A row like the others: from side to side of its list, without the raised edge of the browser's own button.
        assert found.evaluate("""(n) => { const list = getComputedStyle(n.parentElement);
            return [getComputedStyle(n).borderTopWidth, n.offsetWidth === n.parentElement.clientWidth
                - parseFloat(list.paddingLeft) - parseFloat(list.paddingRight)]; }""") == ["0px", True]
    finally:
        admin.delete_user(person["id"])
        fc.delete_vault(vault["id"])


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("theme", ["dark", "light"])
def test_the_band_of_a_group_call_can_be_read(page: Page, fresh_admin, skin, theme):
    """The band as group_calls.js makes it, without a call: its words on its own ground."""
    _sign_in(page, fresh_admin, skin, theme)
    page.evaluate("""() => { const bar = document.createElement('div'); bar.className = 'group-call-bar';
        bar.innerHTML = '<div class="group-call-card"><div class="group-call-card-words">'
        + '<div class="group-call-card-title">A group call is going on'
        + '<span class="group-call-preview">Preview</span></div><div class="group-call-card-sub">2 of 6</div>'
        + '</div></div>'; document.querySelector('#dashboard-section').prepend(bar); }""")
    for part in ("title", "sub"):
        assert page.locator(f".group-call-card-{part}").evaluate(RATIO) >= 4.5, part
    assert page.locator(".group-call-preview").evaluate(RATIO) >= 4.5


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_a_button_that_no_rule_names_stands_on_the_pages_ground(page: Page, fresh_admin, theme):
    """The next one that somebody writes without a class is no box in the browser's own grey or white either."""
    _sign_in(page, fresh_admin, "v2", theme)
    page.evaluate("""() => { const b = document.createElement('button'); b.id = 'no-rule'; b.textContent = 'Here';
        document.querySelector('#dashboard-section').prepend(b); }""")
    ground, inked = page.locator("#no-rule").evaluate("(n) => { const s = getComputedStyle(n);"
                                                      " return [s.backgroundColor, s.color]; }")
    assert ground == "rgba(0, 0, 0, 0)"
    assert inked == page.locator("#dashboard-section").evaluate("(n) => getComputedStyle(n).color")


def test_the_light_theme_keeps_its_own_fields(page: Page, fresh_admin):
    _sign_in(page, fresh_admin, "v2", "light")
    kinds = page.evaluate(FIELDS)
    assert {k for k in kinds if " dark" in k or "no accent" in k} == set(), kinds
    page.evaluate("() => document.documentElement.setAttribute('data-theme', 'dark')")
    assert {k for k in page.evaluate(FIELDS) if " dark" not in k} == set()
