"""The sign-in screens as a person sees them.

The two-factor set-up's QR code is drawn about 260 px wide on its white quiet zone (it was 180 px, and the newer skin
drew it 36 px tall at sign-in), never wider than the card, square, with a larger view a press away.

Lanes:
  * unit -- what the browser lane rests on and can be read from the files: the stylesheets' rules.
  * ui   -- the page in Chromium, both skins, desktop and phone width. The server's answers for the sign-in are stood in
            for (the server's side has its own tests), so these need the page and nothing of an account.
"""
import re
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
DESKTOP = {"width": 1280, "height": 800}
PHONE = {"width": 390, "height": 844}
NARROW = {"width": 320, "height": 640}
WIDTHS = {"desktop": DESKTOP, "phone": PHONE, "narrow": NARROW}


def _css(name: str) -> str:
    return (STATIC / "css" / name).read_text(encoding="utf-8")


def _rule(css: str, selector: str) -> str:
    """The declarations of the rule whose selector list is exactly ``selector``."""
    found = re.search(r"(?:^|[}\s])" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert found, selector
    return found.group(1)


# --------------------------------------------------------------------------- unit lane: the QR code

@pytest.mark.unit
def test_the_newer_skin_sizes_only_the_brand_logo_on_the_sign_in_screen():
    """The newer skin set every image of the sign-in screen 36 px tall, the two-factor set-up's QR code with it: the
    code a phone had to read was drawn 36 px tall at sign-in. The rule names the brand's logo alone."""
    css = _css("ui-v2.css")
    assert "#login-screen img[data-brand-logo] { height: 36px !important; }" in css
    assert not re.search(r"#login-screen\s+img\s*\{", css), "a rule for every image of the sign-in screen is back"
    assert not re.search(r"#login-screen\s+img\s*\{", _css("redesign.css"))


@pytest.mark.unit
def test_the_qr_code_is_drawn_about_260_px_on_its_quiet_zone_and_never_wider_than_its_card():
    css = _css("components.css")
    img = _rule(css, ".sf-qr img")
    assert "width: 280px;" in img and "max-width: 100%;" in img and "padding: 10px;" in img, img
    assert "aspect-ratio: 1 / 1;" in img and "background: #fff;" in img and "height: auto;" in img, img
    assert "max-width: 100%;" in _rule(css, ".sf-qr")
    large = _rule(css, ".sf-qr-large")
    # Over every dialog (a lifted one stops at 10000) and under the session's warning (10500).
    z = int(re.search(r"z-index:\s*(\d+)", large).group(1))
    assert 10000 < z < 10500, z
    app = (STATIC / "js" / "app.js").read_text(encoding="utf-8")
    assert "img.style.width = '180px'" not in app


# --------------------------------------------------------------------------- ui lane: shared

def _open(page: Page, skin: str, viewport: dict, path: str = "/"):
    page.set_viewport_size(viewport)
    page.add_init_script(f"try {{ localStorage.setItem('ui', '{skin}'); }} catch (e) {{}}")
    page.goto(path)
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.wait_for_function("() => document.documentElement.hasAttribute('data-sign-in-ready')", timeout=30000)


def _no_wider_than_the_page(page: Page):
    assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth"), "the page scrolls sideways"


# A dense code, as an authenticator's address with the vault's and the account's names makes one: 41 modules a side,
# drawn as the server draws it (a viewBox, sized by its box).
def _qr_svg() -> str:
    dots = "".join(f'<rect x="{x}" y="{y}" width="1" height="1"/>'
                    for y in range(2, 39) for x in range(2, 39) if (x * 7 + y * 13) % 3 == 0)
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 41 41">'
            f'<rect width="41" height="41" fill="#fff"/><g fill="#000">{dots}</g></svg>')


ENROLL = {"secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "otpauth_uri": "otpauth://totp/x", "qr_svg": _qr_svg()}


def _to_the_qr_step(page: Page):
    """A sign-in held for the set-up of an authenticator app (the server's answers stood in for), up to its QR code."""
    page.route("**/auth/login", lambda route: route.fulfill(status=200, json={
        "second_factor_required": True, "enrollment_required": True, "enrollment_methods": ["totp"],
        "pre_auth_token": "held-sign-in"}))
    page.route("**/users/me/second-factor/totp/enroll", lambda route: route.fulfill(status=200, json=ENROLL))
    page.fill("#username", "someone")
    page.fill("#password", "a password")
    page.click("#login-submit")
    expect(page.locator("#login-second-factor")).to_contain_text("Scan this QR code", timeout=15000)


def _drawn(page: Page, selector: str) -> dict:
    """The image's box, the code inside its quiet zone, and the box it sits in."""
    return page.evaluate("""(sel) => {
        const img = document.querySelector(sel);
        const cs = getComputedStyle(img);
        const pad = parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight);
        const r = img.getBoundingClientRect();
        const holder = img.closest('.card-body, .modal-content, .sf-qr-large') || document.body;
        const hs = getComputedStyle(holder);
        const room = holder.clientWidth - parseFloat(hs.paddingLeft) - parseFloat(hs.paddingRight);
        return { width: r.width, height: r.height, code: r.width - pad, pad: parseFloat(cs.paddingLeft),
                 background: cs.backgroundColor, room, left: r.left, right: r.right, top: r.top, bottom: r.bottom,
                 innerWidth: window.innerWidth, innerHeight: window.innerHeight };
    }""", selector)


# --------------------------------------------------------------------------- ui lane: the QR code

@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width", ["desktop", "phone", "narrow"])
def test_the_qr_code_at_sign_in_is_drawn_about_260_px_square_and_inside_its_card(page: Page, skin, width):
    _open(page, skin, WIDTHS[width])
    _to_the_qr_step(page)
    qr = page.locator("#sf-enroll-qr img")
    expect(qr).to_be_visible()
    page.wait_for_function("() => { const i = document.querySelector('#sf-enroll-qr img'); return i && i.complete; }")
    d = _drawn(page, "#sf-enroll-qr img")
    assert abs(d["width"] - d["height"]) <= 1, d                       # square
    assert d["background"] == "rgb(255, 255, 255)" and d["pad"] >= 8, d    # on its white quiet zone, in either theme
    assert d["width"] <= d["room"] + 1, d                              # never wider than the card
    # About 260 px where there is room for it (it was 164, and 20 px tall in the newer skin); as wide as the card where
    # there is not (on a 320 px screen it was wider than the card).
    assert d["code"] >= min(255, d["room"] - 2 * d["pad"] - 1), d
    if width == "desktop":
        assert d["code"] >= 255, d
    _no_wider_than_the_page(page)


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width", ["desktop", "phone"])
def test_a_press_on_the_qr_code_shows_it_larger_and_escape_gives_the_focus_back(page: Page, skin, width):
    _open(page, skin, WIDTHS[width])
    _to_the_qr_step(page)
    show = page.locator("#sf-enroll-qr")
    expect(show).to_have_accessible_name("Two-factor QR code: show it larger")
    small = _drawn(page, "#sf-enroll-qr img")
    show.focus()
    page.keyboard.press("Enter")                                       # by keyboard, as by a press
    large = page.locator("#sf-qr-large")
    expect(large).to_be_visible()
    expect(large).to_have_attribute("role", "dialog")
    expect(page.get_by_role("dialog", name="Two-factor QR code, larger")).to_be_visible()
    expect(large.get_by_role("button", name="Close")).to_be_focused()
    big = _drawn(page, "#sf-qr-large img")
    assert abs(big["width"] - big["height"]) <= 1 and big["background"] == "rgb(255, 255, 255)", big
    assert big["code"] > small["code"] * (1.4 if width == "desktop" else 1.05), (small, big)
    assert big["left"] >= 0 and big["right"] <= big["innerWidth"] and big["top"] >= 0, big
    assert big["bottom"] <= big["innerHeight"], big
    page.keyboard.press("Tab")                                         # the keys stay with it while it is open
    expect(large.get_by_role("button", name="Close")).to_be_focused()
    page.keyboard.press("Escape")
    expect(large).to_have_count(0)
    expect(show).to_be_focused()
    # The set-up is still there to finish: a press anywhere on the larger view puts it away too.
    show.click()
    expect(large).to_be_visible()
    large.click(position={"x": 5, "y": 5})
    expect(large).to_have_count(0)
    expect(page.locator("#sf-enroll-code")).to_be_visible()
