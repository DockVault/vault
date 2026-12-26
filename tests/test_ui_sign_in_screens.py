"""The sign-in screens as a person sees them.

The two-factor set-up's QR code is drawn about 260 px wide on its white quiet zone (it was 180 px, and the newer skin
drew it 36 px tall at sign-in), never wider than the card, square, with a larger view a press away.

A sign-in through the organisation's sign-in never shows the username and password form while it goes on: on the way
to the provider (its button, or a link handed out) the screen says where the page is going, and back from it the
screen says the sign-in is being finished, from the first paint until the server has answered. The form comes back
only when the sign-in ends here (refused, or a step that is typed in), with why.

With passkeys and several providers on, every way in has a row of its own, one below the other: two providers are in
view and any more wait behind "More ways to sign in", every way in is reached by the keyboard in the order it is shown,
and nothing is wider than the form at any width. They are known only once the vault has said what it offers: what is
on the page by then keeps its place and its size as they come in.

Lanes:
  * unit -- what the browser lane rests on and can be read from the files: the stylesheets' rules, and the first
            paint's decision (static/js/auth-boot.js, run in Node).
  * ui   -- the page in Chromium, both skins, desktop and phone width. The server's answers for the sign-in are stood in
            for (the server's side has its own tests), so these need the page and nothing of an account.
"""
import json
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


# --------------------------------------------------------------------------- unit lane: the sign-in under way

AUTH_BOOT = STATIC / "js" / "auth-boot.js"
PROVIDER = "11111111-1111-4111-8111-111111111111"

_BOOT = r"""
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(PATH, 'utf8');
const out = {};
for (const [name, c] of Object.entries(CASES)) {
  const attrs = {};
  const session = Object.assign({}, c.session || {});
  const local = Object.assign({}, c.local || {});
  const store = (s) => ({ getItem: (k) => (Object.prototype.hasOwnProperty.call(s, k) ? s[k] : null) });
  const sandbox = {
    document: { addEventListener: () => {}, documentElement: { setAttribute: (k, v) => { attrs[k] = v; } } },
    location: { search: c.search || '', hash: c.hash || '' },
    localStorage: store(local), sessionStorage: store(session),
    performance: { getEntriesByType: () => [{ type: c.nav || 'navigate' }] },
    Date,
  };
  vm.runInNewContext(src, sandbox, { filename: 'auth-boot.js' });
  out[name] = attrs;
}
process.stdout.write(JSON.stringify(out));
"""


def _flow(**more) -> str:
    import time
    flow = {"purpose": "sign_in", "verifier": "v" * 43, "at": int(time.time() * 1000), "provider": PROVIDER}
    flow.update(more)
    return json.dumps(flow)


@pytest.mark.unit
def test_before_the_first_paint_the_screen_holds_only_for_a_sign_in_that_goes_on_from_this_page():
    """auth-boot.js marks the page before the first paint (data-sign-in-hold) for a provider's answer to a sign-in this
    tab started, and for a hand-out link opened with no session stored; for nothing else, so the screen is never held
    where app.js would not go on (it also takes the mark away then)."""
    import shutil
    import subprocess
    import time
    stale = int(time.time() * 1000) - 16 * 60 * 1000
    cases = {
        "back": {"hash": "#sso=code-1", "session": {"dv_sso_flow": _flow()}},
        "back to a view": {"hash": "#sso=code-1&return_to=profile", "session": {"dv_sso_flow": _flow()}},
        "back, a session stored": {"hash": "#sso=code-1", "session": {"dv_sso_flow": _flow()},
                                   "local": {"authToken": "t"}},
        "no flow in this tab": {"hash": "#sso=code-1"},
        "a link's flow": {"hash": "#sso=code-1", "session": {"dv_sso_flow": _flow(purpose="link")}},
        "an old flow": {"hash": "#sso=code-1", "session": {"dv_sso_flow": _flow(at=stale)}},
        "not a flow": {"hash": "#sso=code-1", "session": {"dv_sso_flow": "{"}},
        "by Back": {"hash": "#sso=code-1", "session": {"dv_sso_flow": _flow()}, "nav": "back_forward"},
        "a refusal": {"hash": "#sso-error=no_account", "session": {"dv_sso_flow": _flow()}},
        "a link": {"hash": "#sso-linked=code-1", "session": {"dv_sso_flow": _flow()}},
        "hand-out": {"search": f"?sso={PROVIDER}"},
        "hand-out, a session stored": {"search": f"?sso={PROVIDER}", "session": {"authToken": "t"}},
        "hand-out, not an id": {"search": "?sso=Contoso"},
        "an invitation": {"search": f"?invite=abc&sso={PROVIDER}", "hash": "#sso=code-1",
                          "session": {"dv_sso_flow": _flow()}},
        "a reset": {"search": "?reset=abc", "hash": "#sso=code-1", "session": {"dv_sso_flow": _flow()}},
        "plain": {},
    }
    node = shutil.which("node")
    assert node, "Node is required"
    script = (_BOOT.replace("PATH", json.dumps(str(AUTH_BOOT))).replace("CASES", json.dumps(cases)))
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    got = json.loads(done.stdout)
    holds = {name: attrs.get("data-sign-in-hold") for name, attrs in got.items()}
    assert holds == {
        "back": "back", "back to a view": "back", "back, a session stored": "back", "no flow in this tab": None,
        "a link's flow": None, "an old flow": None, "not a flow": None, "by Back": None, "a refusal": None,
        "a link": None, "hand-out": "out", "hand-out, a session stored": None, "hand-out, not an id": None,
        "an invitation": None, "a reset": None, "plain": None,
    }, holds
    # The screens chosen before stay as they were.
    assert got["back, a session stored"]["data-auth"] == "pending"
    assert got["an invitation"] == {"data-invite": "1"} and got["a reset"] == {"data-reset": "1"}


@pytest.mark.unit
def test_the_hold_shows_in_place_of_every_form_of_the_sign_in_screen():
    css = _css("theme.css")
    assert re.search(r"(?:^|\n)#sign-in-hold \{ display: none; \}", css)
    assert "html[data-sign-in-hold] #sign-in-hold { display: block; }" in css
    hidden = re.search(r"((?:html\[data-sign-in-hold\] #[a-z-]+,\s*)+html\[data-sign-in-hold\] #[a-z-]+)"
                       r" \{ display: none !important; \}", css)
    assert hidden, "the forms are not hidden under the hold"
    ids = set(re.findall(r"#([a-z-]+)", hidden.group(1)))
    assert ids == {"login-form", "login-error", "login-second-factor", "forgot-toggle", "forgot-form",
                   "signup-toggle", "signup-form"}, ids
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    box = re.search(r'<div id="sign-in-hold"[^>]*>', html).group(0)
    assert 'role="status"' in box and 'aria-live="polite"' in box and 'tabindex="-1"' in box, box


# --------------------------------------------------------------------------- ui lane: the sign-in under way

# Every frame the page paints, from the first: whether the password form, the username field and the hold are seen.
# Kept in the page, and also told to the test as it changes (window.__report, when the test exposes it): a page on its
# way to another address cannot be asked anything until that address answers.
_WATCH = r"""
(() => {
  window.__frames = [];
  let last = '';
  const seen = (id) => { const el = document.getElementById(id); return !!el && el.getClientRects().length > 0; };
  const look = () => {
    const hold = document.getElementById('sign-in-hold');
    const frame = { form: seen('login-form'), user: seen('username'), password: seen('password'),
                    hold: seen('sign-in-hold'), text: hold ? hold.innerText.replace(/\s+/g, ' ').trim() : '' };
    window.__frames.push(frame);
    const said = JSON.stringify(frame);
    if (typeof window.__report === 'function' && said !== last) { last = said; window.__report(frame); }
    requestAnimationFrame(look);
  };
  requestAnimationFrame(look);
})();
"""

# The tab's flow for a sign-in it started at the provider (static/js/sso.js keeps it), as the page left it.
_FLOW_KEPT = r"""
(() => { try {
  if (location.hash.indexOf('#sso=') === 0) sessionStorage.setItem('dv_sso_flow', JSON.stringify(
    { purpose: 'sign_in', verifier: 'v'.repeat(43), at: Date.now(), provider: 'PROVIDER', label: 'Contoso' }));
} catch (e) {} })();
""".replace("PROVIDER", PROVIDER)

POLICY = {"signup_enabled": False, "password_reset_enabled": False, "login_identifier": "username",
          "email_requirement": "optional", "password_policy": {},
          "methods": {"password": "visible", "passkeys": False, "origin": None,
                      "providers": [{"id": PROVIDER, "label": "Contoso", "kind": "oidc", "icon": "generic",
                                     "order": 1}]}}


def _watch(page: Page, skin: str, viewport: dict):
    page.set_viewport_size(viewport)
    page.add_init_script(f"try {{ localStorage.setItem('ui', '{skin}'); }} catch (e) {{}}")
    page.add_init_script(_WATCH)


def _frames(page: Page) -> list:
    return page.evaluate("() => window.__frames.splice(0)")


def _until(page: Page, held: list, what: str, timeout_ms: int = 15000):
    """Waits until a request the test holds has arrived."""
    waited = 0
    while not held and waited < timeout_ms:
        page.wait_for_timeout(50)
        waited += 50
    assert held, f"{what} was never asked for"


def _never_the_form(frames: list):
    assert frames, "no frame was painted"
    shown = [f for f in frames if f["form"] or f["user"] or f["password"]]
    assert not shown, f"the password form was on screen in {len(shown)} of {len(frames)} frames"


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width", ["desktop", "phone"])
def test_a_providers_answer_never_shows_the_password_form_while_it_is_finished(page: Page, skin, width):
    """The provider sends the browser back with a sign-in's code. From the first paint (before the page's scripts have
    run, here held back on purpose) until the server answers, the screen says the sign-in is going on and the
    password form is never on screen; a refusal then shows the form, with why."""
    _watch(page, skin, WIDTHS[width])
    page.add_init_script(_FLOW_KEPT)
    scripts, finish = [], []
    page.route(re.compile(r".*/static/js/app\.js.*"), lambda route: scripts.append(route))
    page.route("**/auth/finish", lambda route: finish.append(route))
    page.goto("/#sso=code-1", wait_until="commit")
    _until(page, scripts, "app.js")
    page.wait_for_function("() => window.__frames.some((f) => f.hold)", timeout=15000)
    page.wait_for_timeout(300)
    before = _frames(page)                                 # painted before app.js has run
    _never_the_form(before)
    assert before[-1]["hold"] and before[-1]["text"] == "Signing you in…", before[-1]
    scripts[0].continue_()
    _until(page, finish, "the finish")
    page.wait_for_timeout(300)
    during = _frames(page)
    _never_the_form(during)
    assert during[-1]["hold"] and during[-1]["text"] == "Signing you in with Contoso…", during[-1]
    assert page.evaluate("() => location.hash") == ""      # the code has left the address
    _no_wider_than_the_page(page)
    finish[0].fulfill(status=400, json={"detail": "That sign-in has expired. Start again."})
    expect(page.locator("#login-error")).to_have_text("That sign-in has expired. Start again.")
    expect(page.locator("#username")).to_be_visible()
    expect(page.locator("#sign-in-hold")).to_be_hidden()


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("step", ["code", "password"])
def test_a_providers_answer_that_asks_a_second_step_goes_from_the_hold_to_that_step(page: Page, skin, step):
    """A provider's sign-in that still asks for a step goes from the hold straight to that step, with the keyboard's
    place in the step's field: the code of the second factor, or the password where the vault asks for it too."""
    _watch(page, skin, DESKTOP)
    page.add_init_script(_FLOW_KEPT)
    answer = {"second_factor_required": True, "pre_auth_token": "held-sign-in"}
    answer.update({"methods": ["totp", "recovery"]} if step == "code" else {"stage": "password", "username": "ada"})
    page.route("**/auth/finish", lambda route: route.fulfill(status=200, json=answer))
    page.goto("/#sso=code-1")
    field = page.locator("#sf-code-input" if step == "code" else "#password")
    expect(field).to_be_visible(timeout=15000)
    page.wait_for_timeout(200)
    frames = _frames(page)
    if step == "code":
        _never_the_form(frames)
    else:
        # The form is the step here: never on screen while the screen still said the sign-in was going on.
        assert not [f for f in frames if f["hold"] and (f["form"] or f["password"])], frames
    expect(page.locator("#sign-in-hold")).to_be_hidden()
    expect(field).to_be_focused()


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("answer", ["leaves", "refused"])
def test_a_press_on_a_provider_says_where_the_page_is_going_until_it_goes(page: Page, skin, answer):
    """The way out: from the press until the provider's page replaces this one, the screen says where it is going
    (the form is out of sight, and the keyboard's place is on that sentence). A start that fails shows the form
    again, with why, and the keyboard's place back on the button."""
    _watch(page, skin, PHONE)
    told = []
    page.expose_function("__report", lambda frame: told.append(frame))
    page.route("**/auth/policy", lambda route: route.fulfill(status=200, json=POLICY))
    start, provider = [], []
    page.route(f"**/auth/sso/{PROVIDER}/start", lambda route: start.append(route))
    page.route("**/provider-stand-in/**", lambda route: provider.append(route))
    _open(page, skin, PHONE)
    button = page.get_by_role("button", name="Contoso")
    expect(button).to_be_visible()
    button.focus()
    page.keyboard.press("Enter")
    _until(page, start, "the start")
    _frames(page)
    page.wait_for_timeout(300)
    expect(page.locator("#sign-in-hold")).to_have_text("Taking you to Contoso…")
    expect(page.locator("#sign-in-hold")).to_be_focused()
    _never_the_form(_frames(page))
    if answer == "refused":
        start[0].fulfill(status=503, json={"detail": "Contoso is not answering. Try again in a moment."})
        expect(page.locator("#login-error")).to_have_text("Contoso is not answering. Try again in a moment.")
        expect(page.locator("#sign-in-hold")).to_be_hidden()
        expect(button).to_be_enabled()
        expect(button).to_be_focused()
        return
    origin = page.evaluate("() => location.origin")
    start[0].fulfill(status=200, json={"authorization_url": origin + "/provider-stand-in/authorize?state=s"})
    pressed = len(told)
    _until(page, provider, "the provider's page")
    page.wait_for_timeout(300)
    # Still this page, on its way to the provider: told by the page itself (it cannot be asked meanwhile).
    assert told[-1]["hold"] and told[-1]["text"] == "Taking you to Contoso…", told[-1]
    _never_the_form(told[pressed - 1:])
    provider[0].fulfill(status=200, content_type="text/html", body="<title>Provider</title><p>Provider</p>")
    page.wait_for_url("**/provider-stand-in/**")


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_hand_out_link_never_shows_the_password_form_on_its_way_to_the_provider(page: Page, skin):
    _watch(page, skin, DESKTOP)
    page.route("**/auth/policy", lambda route: route.fulfill(status=200, json=POLICY))
    start = []
    page.route(f"**/auth/sso/{PROVIDER}/start", lambda route: start.append(route))
    page.goto(f"/?sso={PROVIDER}")
    _until(page, start, "the start")
    page.wait_for_timeout(300)
    frames = _frames(page)
    _never_the_form(frames)
    assert frames[-1]["text"] == "Taking you to Contoso…", frames[-1]
    assert page.evaluate("() => location.search") == ""   # the link's parameter has left the address
    start[0].fulfill(status=409, json={"detail": "Signing in through Contoso is turned off."})
    expect(page.locator("#login-error")).to_have_text("Signing in through Contoso is turned off.")
    expect(page.locator("#username")).to_be_visible()


@pytest.mark.ui
def test_a_reload_while_a_providers_answer_is_finished_shows_the_form_and_says_why(page: Page):
    """A reload while the server turns the provider's answer into the session: the code has left the address and the
    tab's proof is spent, so this sign-in cannot be finished. The new page shows the form, and says why."""
    _watch(page, "v2", DESKTOP)
    page.add_init_script(_FLOW_KEPT)
    finish = []
    page.route("**/auth/finish", lambda route: finish.append(route))
    page.goto("/#sso=code-1")
    _until(page, finish, "the finish")
    page.reload()
    expect(page.locator("#login-error")).to_have_text(
        "The page was reloaded before your sign-in with Contoso finished. Start again.", timeout=15000)
    expect(page.locator("#username")).to_be_visible()
    expect(page.locator("#sign-in-hold")).to_be_hidden()
    # Said once: the next load is an ordinary one.
    page.reload()
    page.wait_for_function("() => document.documentElement.hasAttribute('data-sign-in-ready')", timeout=30000)
    expect(page.locator("#login-error")).to_be_hidden()


def _stand_in_session_holds(page: Page, token: str):
    """No request made with the stand-in session's token reaches the vault: each is answered as one with nothing
    there. The vault would refuse the token at the app's first request, and the page then signs out to the sign-in
    screen, form and all, as at any sign-out: before the app is shown or just after it, in a race with the frames the
    test reads. Answered so, nothing signs out, and every frame the test reads is this sign-in's. Routes added after
    this one answer their own requests first."""
    def nothing_there(route):
        if route.request.headers.get("authorization") == f"Bearer {token}":
            route.fulfill(status=404, json={"detail": "Not Found"})
        else:
            route.fallback()
    page.route("**/*", nothing_there)


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_providers_answer_goes_from_the_hold_to_the_app_without_the_password_form(page: Page, skin):
    """The answer is a session: the page opens the app, and the password form was never on screen on the way. The
    hold is over with the app shown (a sign-in screen shown later on this page, at a sign-out, has its form)."""
    _watch(page, skin, DESKTOP)
    page.add_init_script(_FLOW_KEPT)
    _stand_in_session_holds(page, "stand.in.token")
    page.route("**/auth/finish", lambda route: route.fulfill(status=200, json={"session": "stand.in.token"}))
    page.route("**/users/me", lambda route: route.fulfill(status=200, json={
        "id": "u-1", "username": "alice", "role": "user", "is_active": True}))
    page.goto("/#sso=code-1")
    page.wait_for_function("() => document.getElementById('dashboard-screen').classList.contains('active')",
                           timeout=15000)
    _never_the_form(_frames(page))
    assert page.evaluate("() => document.documentElement.hasAttribute('data-sign-in-hold')") is False
    # The session held: still the app, a moment on, and the form never came after it.
    page.wait_for_timeout(500)
    assert page.evaluate("() => document.getElementById('dashboard-screen').classList.contains('active')")
    _never_the_form(_frames(page))


@pytest.mark.ui
def test_a_page_that_cannot_finish_a_providers_answer_is_never_left_holding(page: Page):
    """The screen was held before the first paint, and the page then cannot go on (here the single sign-on script did
    not load): the screen is as it always is, never a sentence about a sign-in that nothing finishes."""
    _watch(page, "v2", DESKTOP)
    page.add_init_script(_FLOW_KEPT)
    page.route(re.compile(r".*/static/js/sso\.js.*"), lambda route: route.fulfill(status=404, body=""))
    page.goto("/#sso=code-1")
    page.wait_for_function("() => document.documentElement.hasAttribute('data-sign-in-ready')", timeout=30000)
    expect(page.locator("#username")).to_be_visible()
    expect(page.locator("#sign-in-hold")).to_be_hidden()
    assert any(f["hold"] for f in _frames(page)), "the screen was not held before the page's scripts ran"


@pytest.mark.ui
def test_a_hand_out_link_the_page_cannot_follow_is_never_left_holding(page: Page):
    """A link an organisation hands out holds the screen before the first paint, and the single sign-on script then did
    not load, so nothing can start the provider: the screen is as it always is, with the form, and no sign-in was
    started."""
    _watch(page, "v2", DESKTOP)
    page.route(re.compile(r".*/static/js/sso\.js.*"), lambda route: route.fulfill(status=404, body=""))
    start = []
    page.route("**/auth/sso/*/start", lambda route: start.append(route))
    page.goto(f"/?sso={PROVIDER}")
    page.wait_for_function("() => document.documentElement.hasAttribute('data-sign-in-ready')", timeout=30000)
    expect(page.locator("#username")).to_be_visible()
    expect(page.locator("#sign-in-hold")).to_be_hidden()
    assert page.evaluate("() => document.documentElement.hasAttribute('data-sign-in-hold')") is False
    assert any(f["hold"] for f in _frames(page)), "the screen was not held before the page's scripts ran"
    assert start == []


# --------------------------------------------------------------------------- ui lane: every way in, on one short page

_NAMES = ["Company sign-in", "Contractors", "Northwind Traders Single Sign-On", "Suppliers", "Auditors"]


def _every_way_in(count: int = 5, password: str = "visible") -> dict:
    """A policy with the password form, passkeys, the reset link and `count` providers, in the administrator's order."""
    return {"signup_enabled": False, "password_reset_enabled": True, "login_identifier": "username",
            "email_requirement": "optional", "password_policy": {},
            "methods": {"password": password, "passkeys": True, "origin": None,
                        "providers": [{"id": f"{n + 1}" * 8 + "-1111-4111-8111-111111111111", "label": _NAMES[n],
                                       "kind": "oidc", "icon": "generic", "order": n + 1} for n in range(count)]}}


# A browser without passkeys (the Safari engine these tests run in) shows no button for them. The page only asks
# whether they are there, and the button then stands in its place as in the others; nothing here presses it.
_PASSKEYS = """() => { if (!window.PublicKeyCredential) window.PublicKeyCredential = function () {};
  if (!navigator.credentials) Object.defineProperty(navigator, 'credentials',
    { value: { get: async () => null } }); }"""


def _open_every_way_in(page: Page, skin: str, viewport: dict, count: int = 5):
    page.add_init_script(f"({_PASSKEYS})()")
    page.route("**/auth/policy", lambda route: route.fulfill(status=200, json=_every_way_in(count)))
    _open(page, skin, viewport)
    expect(page.locator("#passkey-sign-in-btn")).to_be_visible(timeout=8000)
    expect(page.locator("#sso-sign-in .sso-sign-in-btn").first).to_be_visible(timeout=8000)


# Where each part is.
_PLACES = r"""() => {
  const box = (el) => { const r = el.getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; };
  const submit = document.getElementById('login-submit'), passkey = document.getElementById('passkey-sign-in-btn');
  return { form: box(document.getElementById('login-form')), submit: box(submit), passkey: box(passkey),
           providers: [...document.querySelectorAll('#sso-sign-in .sso-sign-in-btn')]
               .filter((b) => b.getClientRects().length).map((b) => ({ text: b.textContent, ...box(b) })) };
}"""


def _a_row_each(parts: list, form: dict):
    """The buttons stand one below the other, each from the form's left edge to its right."""
    for part in parts:
        assert abs(part["x"] - form["x"]) <= 1 and abs(part["w"] - form["w"]) <= 1, (part, form)
    for above, below in zip(parts, parts[1:]):
        assert below["y"] >= above["y"] + above["h"] + 4, (above, below)


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width", ["desktop", "phone", "narrow"])
def test_every_way_in_has_a_row_of_its_own(page: Page, skin, width):
    """With passkeys and five providers on: the sign-in, the passkey and two providers stand one below the other, each
    as wide as the form, on a computer's screen and on a phone's, and the other three wait behind "More ways to sign
    in", which shows them. Nothing is wider than the form, at any width."""
    _open_every_way_in(page, skin, WIDTHS[width])
    places = page.evaluate(_PLACES)
    form, in_view = places["form"], places["providers"]
    assert [p["text"] for p in in_view] == _NAMES[:2], in_view
    _a_row_each([places["submit"], places["passkey"], *in_view], form)
    _no_wider_than_the_page(page)
    toggle = page.get_by_role("button", name="More ways to sign in")
    expect(toggle).to_have_attribute("aria-expanded", "false")
    for name in _NAMES[2:]:
        expect(page.get_by_role("button", name=name)).to_be_hidden()
    toggle.click()
    expect(toggle).to_have_attribute("aria-expanded", "true")
    shown = page.evaluate(_PLACES)["providers"]
    assert [p["text"] for p in shown] == _NAMES, shown
    if width == "desktop":
        # Every name is on one line.
        assert max(p["h"] for p in shown) - min(p["h"] for p in shown) <= 1, shown
    _a_row_each(shown, form)
    _no_wider_than_the_page(page)


# Everything of the sign-in card that is there before the vault has said what it offers: where it stands, its size.
_STANDS = r"""() => Object.fromEntries([['card', '#login-screen .card'], ['logo', '#login-screen img[data-brand-logo]'],
    ['name', '#login-screen h1'], ['words', '#login-screen [data-brand-tagline]'], ['username', '#username'],
    ['password', '#password'], ['sign in', '#login-submit']].map(([name, at]) => {
  const r = document.querySelector(at).getBoundingClientRect();
  return [name, [r.x, r.y + window.scrollY, r.width, name === 'card' ? 0 : r.height]]; }))"""


def _moved(before: dict, now: dict) -> dict:
    """What stands elsewhere, or has another size, than before (the brand's logo comes in a hair wider)."""
    return {name: (before[name], now[name]) for name in before
            if any(abs(a - b) > 0.5 for a, b in zip(before[name], now[name]))}


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width", ["desktop", "low", "phone", "narrow"])
def test_what_is_on_the_page_stays_where_it_is_as_the_other_ways_in_arrive(page: Page, skin, width):
    """What the vault offers is held back until the page can sign in, then a passkey, five providers, the reset link and
    the way to an account come in at once. Nothing that was there moves or changes its size, from the first look while
    the page was still loading: a pointer that rests on Sign in rests on it afterwards. The card stood about the middle
    of the window before, not at its top."""
    viewport = {"width": 1280, "height": 700} if width == "low" else WIDTHS[width]
    policy, app = [], []
    page.set_viewport_size(viewport)
    page.add_init_script(f"try {{ localStorage.setItem('ui', '{skin}'); }} catch (e) {{}}")
    page.add_init_script(f"({_PASSKEYS})()")
    page.route("**/auth/policy", lambda route: policy.append(route))
    page.route("**/static/js/app.js*", lambda route: app.append(route))
    page.goto("/", wait_until="commit")
    expect(page.locator("#login-submit")).to_contain_text("Loading", timeout=30000)
    expect(page.locator("#login-screen .card")).to_be_visible()
    for _ in range(300):
        if app:
            break
        page.wait_for_timeout(100)
    # As a browser first paints it: with every style sheet, which Firefox lets a script measure without, and with the
    # words in their own type (fonts.ready would wait for the whole page in Safari and Firefox).
    page.wait_for_function("""() => [...document.querySelectorAll('link[rel="stylesheet"]')].every((link) => {
        try { return link.disabled || link.sheet.cssRules.length >= 0; } catch (_) { return false; } })""",
                           timeout=30000)
    page.evaluate("() => Promise.all([...document.fonts].map((font) => font.load().catch(() => null))).then(() => 0)")
    loading = page.evaluate(_STANDS)
    app[0].continue_()
    page.wait_for_function("() => document.documentElement.hasAttribute('data-sign-in-ready')", timeout=30000)
    for _ in range(300):
        if policy:
            break
        page.wait_for_timeout(100)
    ready = page.evaluate(_STANDS)
    assert _moved(loading, ready) == {}, "as the page became able to sign in"
    card = page.locator("#login-screen .card").bounding_box()
    middle = card["y"] + card["height"] / 2
    assert card["y"] >= 0 and abs(middle - viewport["height"] / 2) <= viewport["height"] * 0.14, (card, viewport)
    sign_in = page.locator("#login-submit").bounding_box()
    x, y = sign_in["x"] + sign_in["width"] * 0.8, sign_in["y"] + sign_in["height"] * 0.75
    page.mouse.move(x, y)
    # A button under the mouse lifts by a hair; that is not a move of the page.
    page.wait_for_function("""() => { const button = document.getElementById('login-submit');
        return button.matches(':hover') && !button.getAnimations().length; }""", timeout=8000)
    page.locator("#login-submit").focus()
    before = page.evaluate(_STANDS)
    answer = _every_way_in()
    answer["signup_enabled"] = True
    policy[0].fulfill(status=200, json=answer)
    for part in ("#passkey-sign-in-btn", "#show-forgot-link", "#show-signup-link"):
        expect(page.locator(part)).to_be_visible(timeout=8000)
    expect(page.locator("#sso-sign-in .sso-sign-in-btn").first).to_be_visible(timeout=8000)
    assert _moved(before, page.evaluate(_STANDS)) == {}, "as the other ways in came"
    expect(page.locator("#login-submit")).to_be_focused()
    assert page.evaluate("([x, y]) => document.elementFromPoint(x, y).closest('button').id", [x, y]) == "login-submit"
    _no_wider_than_the_page(page)


@pytest.mark.ui
@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width", ["desktop", "phone"])
def test_every_way_in_is_reached_by_the_keyboard_in_the_order_it_is_shown(page: Page, skin, width):
    """Tab goes through every way in, in the order the page shows them: the name, the password, the sign-in, the
    passkey, the two providers in view, then "More ways to sign in"; Enter there shows the other providers, next in
    Tab's order, and Enter again puts them away. Nothing of the sign-in form is sent meanwhile."""
    sent = []
    page.on("request", lambda request: sent.append(request.url) if request.method == "POST" else None)
    _open_every_way_in(page, skin, WIDTHS[width])
    where = "() => { const a = document.activeElement; return a.id || a.textContent.trim(); }"

    def tabs(count: int) -> list:
        seen = []
        for _ in range(count):
            page.keyboard.press("Tab")
            seen.append(page.evaluate(where))
        return seen

    page.locator("#username").focus()
    assert tabs(7) == ["password", "login-submit", "passkey-sign-in-btn", *_NAMES[:2], "More ways to sign in",
                       "show-forgot-link"]
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Enter")
    toggle = page.get_by_role("button", name="More ways to sign in")
    expect(toggle).to_have_attribute("aria-expanded", "true")
    expect(toggle).to_be_focused()
    assert tabs(4) == [*_NAMES[2:], "show-forgot-link"]
    toggle.focus()
    page.keyboard.press("Enter")
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(page.get_by_role("button", name=_NAMES[2])).to_be_hidden()
    assert sent == [], sent
