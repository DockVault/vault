"""UI-skin switch (Classic v1 / Console v2) end-to-end tests.

The app ships two peer skins over the same DOM: ui-v2.css (v2 "Console", the
DEFAULT) and redesign.css (v1 "Classic"), selected pre-paint by js/ui-boot.js
from localStorage `ui` and toggled from the profile dropdown (theme.js). The
choice — and the theme/accent/background axes — also persist server-side per
account (GET/PUT /users/me/preferences) so they follow the user across devices.

Each test gets a fresh browser context (pytest-playwright) AND a fresh throwaway
user (no saved server preferences), so the default-skin assertions are isolated
from state other tests may have persisted for the shared admin account.
"""
import re

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui


def _submit_login(page: Page, username: str, password: str):
    """Fill + submit the login form (login screen already visible)."""
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _login(page: Page, username: str, password: str):
    page.goto("/")
    _submit_login(page, username, password)


@pytest.fixture
def fresh_user(admin):
    """A throwaway non-admin user with NO saved preferences, deleted on teardown."""
    u = admin.create_user(role="user")
    yield u
    admin.delete_user(u["id"])


@pytest.fixture
def fresh_admin(admin):
    """A throwaway ADMIN user (for tests needing admin-only sidebar sections),
    with no saved preferences so the default skin is deterministic."""
    u = admin.create_user(role="admin")
    yield u
    admin.delete_user(u["id"])


@pytest.fixture
def logged_in(page: Page, fresh_user):
    _login(page, fresh_user["_username"], fresh_user["_password"])
    return page


def _wait_server_prefs(page: Page, timeout: int = 8000, **expected):
    """Wait until the server has persisted the expected preferences. Preference PUTs
    are fire-and-forget from the client, so a fresh-device reload must not race them."""
    page.wait_for_function(
        """async (exp) => {
            const t = localStorage.getItem('authToken'); if (!t) return false;
            const r = await fetch('/users/me/preferences', { headers: { Authorization: 'Bearer ' + t } });
            if (!r.ok) return false;
            const p = await r.json();
            return Object.keys(exp).every(k => p[k] === exp[k]);
        }""",
        arg=expected, timeout=timeout,
    )


def _skin_state(page: Page):
    return page.evaluate(
        """() => ({
            ui: document.documentElement.getAttribute('data-ui'),
            v1disabled: document.getElementById('skin-v1').disabled,
            v2disabled: document.getElementById('skin-v2').disabled,
        })"""
    )


def _open_profile_dropdown(page: Page):
    page.click("#profile-btn")
    expect(page.locator(".profile-menu.active")).to_be_visible()


def _switch_skin(page: Page, choice: str):
    _open_profile_dropdown(page)
    with page.expect_navigation(wait_until="load", timeout=15000):
        page.click(f'.ui-choice[data-ui-choice="{choice}"]')
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def test_default_skin_is_console(logged_in: Page):
    """Out of the box (fresh account, empty localStorage) the Console skin is active."""
    st = _skin_state(logged_in)
    assert st["ui"] == "v2"
    assert st["v2disabled"] is False
    assert st["v1disabled"] is True
    # The switcher shows Console as selected.
    _open_profile_dropdown(logged_in)
    expect(logged_in.locator('.ui-choice[data-ui-choice="v2"]')).to_have_class(
        re.compile(r"\bselected\b")
    )


def test_switch_to_classic_persists_and_back(logged_in: Page):
    """Choosing Classic swaps the stylesheet, survives a reload, and the
    switcher can return to Console."""
    page = logged_in
    _switch_skin(page, "v1")
    st = _skin_state(page)
    assert st["ui"] is None
    assert st["v1disabled"] is False and st["v2disabled"] is True

    # Persistence: a hard reload keeps the Classic skin.
    page.reload(wait_until="load")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    st = _skin_state(page)
    assert st["ui"] is None and st["v1disabled"] is False

    # The switcher reflects the choice and can switch back to Console.
    _open_profile_dropdown(page)
    expect(page.locator('.ui-choice[data-ui-choice="v1"]')).to_have_class(
        re.compile(r"\bselected\b")
    )
    with page.expect_navigation(wait_until="load", timeout=15000):
        page.click('.ui-choice[data-ui-choice="v2"]')
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    st = _skin_state(page)
    assert st["ui"] == "v2"
    assert st["v2disabled"] is False and st["v1disabled"] is True


def test_skin_syncs_from_server_on_fresh_device(page: Page, fresh_user):
    """A skin choice saved on one device is applied on a brand-new device (empty
    localStorage) via the server preference — the cross-device sync contract."""
    u, p = fresh_user["_username"], fresh_user["_password"]
    _login(page, u, p)
    _switch_skin(page, "v1")            # persists ui=v1 to the server
    assert _skin_state(page)["ui"] is None
    _wait_server_prefs(page, ui="v1")   # ensure the PUT landed before wiping local state

    # Simulate a brand-new device: wipe ALL local state, then log in again.
    page.evaluate("localStorage.clear(); sessionStorage.clear();")
    page.reload(wait_until="load")
    _submit_login(page, u, p)

    # Despite empty localStorage, the server preference (Classic) is applied.
    assert _skin_state(page)["ui"] is None


def test_theme_accent_background_sync_from_server(page: Page, fresh_user):
    """Theme/accent/background chosen on one device are restored on a fresh one."""
    u, p = fresh_user["_username"], fresh_user["_password"]
    _login(page, u, p)

    # Deterministically set DARK: ensure light first so the toggle definitely flips to
    # (and persists) dark regardless of the test browser's default color scheme — a bare
    # "if != dark: toggle" would no-op on a dark-defaulting browser and persist nothing.
    if page.get_attribute("html", "data-theme") != "light":
        page.click("#theme-toggle")
    assert page.get_attribute("html", "data-theme") == "light"
    page.click("#theme-toggle")
    assert page.get_attribute("html", "data-theme") == "dark"
    _open_profile_dropdown(page)
    page.click('.accent-swatch[data-accent="indigo"]')
    page.click('.bg-swatch[data-bg="navy"]')
    assert page.get_attribute("html", "data-accent") == "indigo"
    assert page.get_attribute("html", "data-bg") == "navy"

    # Ensure all three actually reached the server before wiping local state (the PUTs are
    # fire-and-forget, so a bare reload would race them).
    _wait_server_prefs(page, theme="dark", accent="indigo", background="navy")

    # Fresh device (Chromium headless defaults to LIGHT, so dark can only come from the
    # server): clear local state, log in again — the server restores all three.
    page.evaluate("localStorage.clear(); sessionStorage.clear();")
    page.reload(wait_until="load")
    _submit_login(page, u, p)
    html = page.locator("html")
    expect(html).to_have_attribute("data-theme", "dark")
    expect(html).to_have_attribute("data-accent", "indigo")
    expect(html).to_have_attribute("data-bg", "navy")


def test_console_keeps_theme_accent_and_background_axes(logged_in: Page):
    """Dark/light, accent and background pickers still work under Console (default)."""
    page = logged_in
    assert _skin_state(page)["ui"] == "v2"  # Console is the default now

    # Start from a known light theme, capture its background, then toggle to dark.
    if page.get_attribute("html", "data-theme") != "light":
        page.click("#theme-toggle")
    assert page.get_attribute("html", "data-theme") == "light"
    light_bg = _settled_body_colour(page)
    page.click("#theme-toggle")
    assert page.get_attribute("html", "data-theme") == "dark"
    dark_bg = _settled_body_colour(page)
    assert dark_bg != light_bg

    # Accent picker: choosing indigo re-tints the brand token.
    _open_profile_dropdown(page)
    page.click('.accent-swatch[data-accent="indigo"]')
    assert page.get_attribute("html", "data-accent") == "indigo"
    brand = page.evaluate(
        "getComputedStyle(document.documentElement).getPropertyValue('--brand-secondary').trim()"
    )
    assert brand == "#818cf8"  # v2 dark indigo

    # Background picker: navy retints the surface ramp.
    # Both samples must be SETTLED values. Waiting only for "different from the previous sample"
    # made this pass vacuously: dark_bg was captured mid-ramp, so the dark transition moved past
    # it on its own and the wait was already satisfied before navy did anything — meaning this
    # assertion held even if [data-bg="navy"] had no CSS ramp at all, which is the exact defect
    # test_every_background_swatch_retints_the_page exists to catch.
    page.click('.bg-swatch[data-bg="navy"]')
    assert page.get_attribute("html", "data-bg") == "navy"
    navy_bg = _settled_body_colour(page)
    assert navy_bg != dark_bg

    # All axes persist together with the skin across a reload.
    page.reload(wait_until="load")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    html = page.locator("html")
    expect(html).to_have_attribute("data-ui", "v2")
    expect(html).to_have_attribute("data-theme", "dark")
    expect(html).to_have_attribute("data-accent", "indigo")
    expect(html).to_have_attribute("data-bg", "navy")


def _settled_body_colour(page: Page, timeout: int = 5000) -> str:
    """The body background colour once its transition has FINISHED.

    The previous approach waited only until the colour differed from the previous swatch's, which
    is not the same thing: the ramp is animated, so on a loaded machine that returns an
    intermediate frame. Two swatches with different targets can pass through the same intermediate
    value on the way, and the test then reports them as rendering identically — which is exactly
    how this failed in CI, claiming navy and forest collided at a colour that is neither of them.

    Sampling until the value stops changing is stable however slow the machine is: a transition in
    progress moves between samples, a finished one repeats.

    Polled on a timer rather than through requestAnimationFrame. Headless Chromium throttles or
    suspends animation frames when the page is not visible, so an rAF-driven wait resolves late or
    not at all depending on load — which would trade one flake for another.
    """
    page.evaluate("() => { window.__bgSamples = []; }")
    page.wait_for_function(
        """() => {
             const s = window.__bgSamples;
             s.push(getComputedStyle(document.body).backgroundColor);
             const n = s.length;
             // Three equal samples at the polling interval below: a transition in progress moves
             // between them, a finished one repeats.
             return n >= 3 && s[n - 1] === s[n - 2] && s[n - 2] === s[n - 3];
           }""",
        polling=100,
        timeout=timeout,
    )
    return page.evaluate("() => getComputedStyle(document.body).backgroundColor")


def test_every_background_swatch_retints_the_page(logged_in: Page):
    """Each swatch in the picker must actually change the rendered surface.

    A swatch whose [data-bg] name has no CSS block still sets the attribute and
    still looks "selected" — it just silently renders as slate. Comparing the
    computed background per option is the only check that catches that, and it
    is what makes the two added options (ocean, ember) real rather than
    decorative.
    """
    page = logged_in
    if page.get_attribute("html", "data-theme") != "dark":
        page.click("#theme-toggle")
    assert page.get_attribute("html", "data-theme") == "dark"

    _open_profile_dropdown(page)
    names = page.eval_on_selector_all(
        ".bg-swatch[data-bg]", "els => els.map(e => e.getAttribute('data-bg'))"
    )
    assert "ocean" in names and "ember" in names, (
        f"the two added options are not in the picker: {names}"
    )

    seen = {}
    for name in names:
        page.click(f'.bg-swatch[data-bg="{name}"]')
        assert page.get_attribute("html", "data-bg") == (
            None if name == "slate" else name
        )
        seen[name] = _settled_body_colour(page)

    by_colour = {}
    for name, colour in seen.items():
        by_colour.setdefault(colour, []).append(name)
    collided = {c: ns for c, ns in by_colour.items() if len(ns) > 1}
    assert not collided, (
        f"these background options render identically, so at least one has no "
        f"CSS ramp and fell back to the default: {collided}"
    )


def test_cards_are_distinguishable_from_the_region_behind_them(logged_in: Page):
    """A card must not render the same colour as the surface it sits on.

    The static guard in tests/test_ui_theme_palette.py checks the stylesheet;
    this checks what the browser actually computes, which is what catches a
    later rule re-painting the content region from somewhere else.
    """
    page = logged_in
    if page.get_attribute("html", "data-theme") != "dark":
        page.click("#theme-toggle")
    page.wait_for_timeout(400)

    result = page.evaluate(
        """() => {
            const card = document.querySelector('.card');
            if (!card) return { error: 'no card on the dashboard' };
            // Walk up to the first ancestor that actually paints something.
            let el = card.parentElement, backdrop = null;
            while (el && el !== document.documentElement) {
                const bg = getComputedStyle(el).backgroundColor;
                if (bg && bg !== 'rgba(0, 0, 0, 0)' && bg !== 'transparent') {
                    backdrop = { sel: el.tagName + '.' + el.className, bg };
                    break;
                }
                el = el.parentElement;
            }
            return {
                card: getComputedStyle(card).backgroundColor,
                backdrop,
            };
        }"""
    )
    assert "error" not in result, result.get("error")
    assert result["backdrop"], "no painted ancestor found behind the card"
    assert result["card"] != result["backdrop"]["bg"], (
        f"the card renders {result['card']} on a backdrop of the same colour "
        f"({result['backdrop']['sel']}); only its border separates it from the "
        f"page, which is what makes the layout read flat"
    )


def test_selected_nav_item_picks_up_the_chosen_accent(logged_in: Page):
    """Choosing an accent must reach the navigation, not just buttons.

    --brand-glow is defined for every accent but was read by nothing in the
    Console skin, so the rail stayed neutral whatever the user picked.
    """
    page = logged_in
    if page.get_attribute("html", "data-theme") != "dark":
        page.click("#theme-toggle")

    def active_nav_layer():
        return page.evaluate(
            """() => {
                const el = document.querySelector('.sidebar-item.active');
                return el ? getComputedStyle(el).backgroundImage : null;
            }"""
        )

    _open_profile_dropdown(page)
    page.click('.accent-swatch[data-accent="teal"]')
    teal = active_nav_layer()
    assert teal and teal != "none", (
        "the active navigation item carries no accent layer at all"
    )

    page.click('.accent-swatch[data-accent="rose"]')
    rose = active_nav_layer()
    assert rose != teal, (
        f"switching accent left the active nav row unchanged ({teal!r}); the "
        f"accent is not reaching the rail"
    )


def test_console_nav_sections_still_work(page: Page, fresh_admin):
    """Under Console every sidebar section still activates its view, and the
    injected rail group labels are presentational extras."""
    _login(page, fresh_admin["_username"], fresh_admin["_password"])
    assert _skin_state(page)["ui"] == "v2"

    labels = page.eval_on_selector_all(
        "#sidebar > .sidebar-nav:not(.sidebar-settings-nav) .nav-group-label", "els => els.map(e => e.textContent)"
    )
    assert labels == ["Overview", "Storage", "Collaborate", "Access", "System"]

    for section in ["vaults", "temp-creds", "users", "groups", "activity",
                    "settings", "dashboard"]:
        page.evaluate(
            f"document.querySelector('.sidebar-item[data-section=\"{section}\"]').click()"
        )
        expect(page.locator(f"#{section}-section")).to_be_visible()
        assert "active" in page.get_attribute(
            f'.sidebar-item[data-section="{section}"]', "class"
        )
