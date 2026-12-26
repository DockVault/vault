"""Profile photos in a real browser (static/js/profile-photo.js).

  * a person chooses a picture under "My photo", moves and enlarges it in its square, and saves: only a 256 by 256 PNG
    leaves the browser, of the part of the picture in the square, and their account menu shows it;
  * a drag and the arrow keys move the picture the same way;
  * a photo with much detail is made to fit, and a file that is no picture is refused in words;
  * someone who sees their name in a chat sees the photo there, and only initials for a person without one;
  * the administrator's switch, on Settings, Accounts & Access, hides it from everyone and shows it again; while it is
    off, the person and an administrator can still remove one;
  * an administrator removes one from the Users page, their own among them;
  * a sign-out leaves none of it on the page.
"""
import io
import re
import struct
import time
import zlib

import pytest
from playwright.sync_api import Page, expect

from _sf_helpers import confirm_with_the_password
from conftest import ApiClient, BASE_URL, unique
from test_api_profile_photo import picture, send_photo
from test_ui_sso_sign_in import kept_in

pytestmark = pytest.mark.ui


@pytest.fixture
def pair(admin):
    made = [admin.create_user(username=unique(n)) for n in ("ada", "bob")]
    yield made
    for u in made:
        try:
            admin.delete_user(u["id"])
        except Exception:  # noqa: BLE001
            pass


@pytest.fixture
def errors(page: Page):
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", kept_in(seen))
    return seen


# What the page sends as a photo: its type and its first bytes (the browser's own request log leaves out a Blob's body).
SENT = """(() => {
    window.__photosSent = [];
    const real = window.fetch;
    window.fetch = async function (url, options) {
        if (options && options.method === 'PUT' && String(url).endsWith('/account/photo')) {
            const bytes = new Uint8Array(await options.body.arrayBuffer());
            window.__photosSent.push([options.headers['Content-Type'], Array.from(bytes.slice(0, 24))]);
        }
        return real.apply(this, arguments);
    };
})();"""


def _login(page: Page, username, password):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _client(user):
    c = ApiClient(BASE_URL)
    c.login(user["_username"], user["_password"])
    return c


def _halves(wide=600, high=300, noise=False, grain=0):
    """A picture file, wider than high: its left half red, its right half blue; or fine noise all over; or a grey with
    a grain of so many steps up and down."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    out = io.BytesIO()
    if grain:
        import random
        rnd = random.Random(11)
        for _ in range(high):
            out.write(b"\0" + bytes(128 + rnd.randint(-grain, grain) for _ in range(wide * 3)))
    elif noise:
        import random
        rnd = random.Random(7)
        for _ in range(high):
            out.write(b"\0" + rnd.randbytes(wide * 3))
    else:
        row = b"\0" + bytes([220, 20, 20]) * (wide // 2) + bytes([20, 20, 220]) * (wide - wide // 2)
        out.write(row * high)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", wide, high, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(out.getvalue())) + chunk(b"IEND", b""))


def _open_mine(page: Page):
    page.click("#profile-btn")
    item = page.locator("#my-photo-btn")
    expect(item).to_be_visible(timeout=15000)
    item.click()
    modal = page.locator("#my-photo-modal")
    expect(modal).to_be_visible()
    return modal


def _choose(page: Page, modal, data, name="me.png"):
    modal.locator("#my-photo-file").set_input_files({"name": name, "mimeType": "image/png", "buffer": data})


def _pixels(page: Page, selector):
    """The colours at the left, the right and just past the middle of the picture drawn in ``selector``, and its
    size."""
    return page.evaluate("""async (sel) => {
        const img = document.querySelector(sel);
        await img.decode();
        const c = document.createElement('canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
        const x = c.getContext('2d'); x.drawImage(img, 0, 0);
        const at = (px) => Array.from(x.getImageData(px, c.height / 2, 1, 1).data).slice(0, 3);
        return { size: [c.width, c.height], left: at(8), right: at(c.width - 9), past: at(Math.round(c.width * 0.6)) };
    }""", selector)


def _red(rgb):
    return rgb[0] > 180 and rgb[2] < 80


def _blue(rgb):
    return rgb[2] > 180 and rgb[0] < 80


def test_a_person_adds_moves_changes_and_removes_their_photo(page: Page, pair, errors):
    ada, _bob = pair
    page.add_init_script(SENT)
    _login(page, ada["_username"], ada["_password"])
    modal = _open_mine(page)
    expect(modal.get_by_role("button", name="Choose a photo")).to_be_visible()
    expect(modal.get_by_role("button", name="Remove")).to_have_count(0)
    _choose(page, modal, _halves())
    square = modal.locator(".my-photo-square")
    expect(square).to_be_focused()
    # The arrow keys move the picture to the left until its right end, which is blue, fills the square, and no further.
    for _ in range(40):
        page.keyboard.press("ArrowLeft")
    modal.get_by_role("button", name="Save").click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is saved.", timeout=15000)
    page.wait_for_function("() => window.__photosSent.length === 1", timeout=5000)
    kind, body = page.evaluate("() => window.__photosSent[0]")
    body = bytes(body)
    assert kind == "image/png" and body[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", body[16:24]) == (256, 256), "only the finished square leaves the browser"
    drawn = page.locator("#profile-avatar img.person-photo")
    expect(drawn).to_have_count(1, timeout=10000)
    got = _pixels(page, "#profile-avatar img.person-photo")
    assert got["size"] == [256, 256] and _blue(got["left"]) and _blue(got["right"]), got

    # Another, dragged to the right: more of its red left half shows, past the middle, and its blue is still there.
    was = drawn.get_attribute("src")
    _choose(page, modal, _halves())
    expect(square).to_be_visible()
    box = square.bounding_box()
    x, y = box["x"] + box["width"] / 3, box["y"] + box["height"] / 2
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x + box["width"] * 0.3, y, steps=5)
    page.mouse.up()
    page.mouse.move(x, y, steps=3)          # let go: it moves no more
    modal.get_by_role("button", name="Save").click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is saved.", timeout=15000)
    expect(drawn).not_to_have_attribute("src", was, timeout=10000)
    got = _pixels(page, "#profile-avatar img.person-photo")
    assert _red(got["left"]) and _red(got["past"]) and _blue(got["right"]), got

    modal.get_by_role("button", name="Remove").click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is removed.", timeout=15000)
    expect(drawn).to_have_count(0)
    expect(page.locator("#profile-avatar")).to_have_text(ada["_username"][:2].upper())
    assert errors == []


def test_a_photo_full_of_detail_is_made_to_fit_and_no_picture_is_refused(page: Page, pair):
    ada, _bob = pair
    page.add_init_script("""(() => {
        window.__photoTries = 0;
        const real = HTMLCanvasElement.prototype.toBlob;
        HTMLCanvasElement.prototype.toBlob = function () {
            window.__photoTries += 1;
            return real.apply(this, arguments);
        };
    })();""")
    _login(page, ada["_username"], ada["_password"])
    modal = _open_mine(page)
    _choose(page, modal, b"this is no picture", name="notes.txt")
    said = modal.locator(".my-photo-said")
    expect(said).to_contain_text("could not be read as a picture")
    # A fine grain: more than a photo may hold at its full colours, whatever the browser's encoder does, and less once
    # they are rounded. It is saved, after more than one try.
    _choose(page, modal, _halves(256, 256, grain=8))
    expect(modal.locator(".my-photo-square")).to_be_visible()
    modal.get_by_role("button", name="Save").click()
    expect(said).to_have_text("Your photo is saved.", timeout=20000)
    expect(page.locator("#profile-avatar img.person-photo")).to_have_count(1, timeout=10000)
    assert page.evaluate("() => window.__photoTries") > 1
    # Pure noise is the worst there is: it is made to fit, or refused by the page's own words, never by an error.
    _choose(page, modal, _halves(256, 256, noise=True))
    expect(modal.locator(".my-photo-square")).to_be_visible()
    modal.get_by_role("button", name="Save").click()
    expect(said).not_to_be_empty(timeout=20000)
    assert said.inner_text() in ("Your photo is saved.",
                                 "This picture has too much detail for a photo. Choose another one."), said.inner_text()


def test_zoom_draws_a_smaller_part_of_the_picture(page: Page, pair, errors):
    ada, _bob = pair
    _login(page, ada["_username"], ada["_password"])
    modal = _open_mine(page)
    _choose(page, modal, _halves())
    expect(modal.locator(".my-photo-square")).to_be_visible()
    # The picture a little to the right: at first both colours show; from close by, red alone.
    for _ in range(4):
        page.keyboard.press("ArrowRight")
    modal.locator("#my-photo-zoom").fill("5")
    modal.get_by_role("button", name="Save").click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is saved.", timeout=15000)
    expect(page.locator("#profile-avatar img.person-photo")).to_have_count(1, timeout=10000)
    got = _pixels(page, "#profile-avatar img.person-photo")
    assert _red(got["left"]) and _red(got["right"]), got
    assert errors == []


def test_the_dialog_fits_a_phone(page: Page, pair, errors):
    ada, _bob = pair
    page.set_viewport_size({"width": 375, "height": 700})
    _login(page, ada["_username"], ada["_password"])
    modal = _open_mine(page)
    _choose(page, modal, _halves())
    expect(modal.locator(".my-photo-square")).to_be_visible()
    save = modal.get_by_role("button", name="Save")
    expect(save).to_be_in_viewport(ratio=1)
    assert page.evaluate("""() => { const c = document.querySelector('#my-photo-modal .modal-content');
        return [document.documentElement.scrollWidth - window.innerWidth,
                c.scrollWidth - c.clientWidth]; }""") == [0, 0]
    save.click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is saved.", timeout=15000)
    assert errors == []


def _open_chat(page: Page, name):
    page.click("#nav-chats")
    item = page.locator(".chat-item", has_text=name)
    expect(item.first).to_be_visible(timeout=10000)
    return item.first


def test_who_sees_the_name_in_a_chat_sees_the_photo_and_a_sign_out_leaves_none(page: Page, pair, errors):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    assert send_photo(ada_c, picture(20, 200, 40)).status_code == 200
    conv = ada_c.post("/chat/conversations", json={"people": [bob["id"]]}).json()["conversation"]["id"]
    sent = ada_c.post(f"/chat/conversations/{conv}/messages", json={"text": "hello", "client_id": unique("c")})
    assert sent.status_code == 200, sent.text
    _login(page, bob["_username"], bob["_password"])
    item = _open_chat(page, ada["_username"])
    expect(item.locator("img.person-photo")).to_have_count(1, timeout=10000)
    item.click()
    gutter = page.locator(".chat-avatar img.person-photo").first
    expect(gutter).to_be_visible(timeout=10000)
    box = gutter.evaluate("""n => { const a = n.getBoundingClientRect(), b = n.parentNode.getBoundingClientRect();
        return [a.width - b.width, a.height - b.height, a.width]; }""")
    assert abs(box[0]) < 1 and abs(box[1]) < 1 and box[2] > 10, "the photo fills the avatar, no more"
    # Bob has none: the account menu keeps the initials, and nothing was asked for him.
    expect(page.locator("#profile-avatar img.person-photo")).to_have_count(0)
    assert errors == []
    page.click("#profile-btn")
    page.click("#dropdown-logout-btn")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    expect(page.locator("img.person-photo")).to_have_count(0)


@pytest.mark.only_browser("chromium")            # what it asks the vault for is read with its own tools
def test_the_browser_keeps_a_photo_without_asking_and_when_it_asks_is_told_304_or_refused(page: Page, pair):
    """What the browser itself does with the answer's headers: the next load asks nothing; made to ask, as it does
    after a day, it is told 304, and signed out it is refused, although the picture is still on its disk."""
    ada, bob = pair
    version = send_photo(_client(ada), picture(200, 30, 30)).json()["photo"]
    path = f"/people/{ada['id']}/photo/{version}"
    wire, urls = [], {}
    cdp = page.context.new_cdp_session(page)
    cdp.send("Network.enable")
    cdp.on("Network.requestWillBeSent", lambda e: urls.__setitem__(e["requestId"], e["request"]["url"]))
    # The answer as it came over the network: to the page, a 304 is the kept picture with a 200.
    cdp.on("Network.responseReceivedExtraInfo", lambda e: urls.get(e["requestId"], "").endswith(path)
           and wire.append(e["statusCode"]))
    ask = """async ([path, signedIn, cache]) => {
        const r = await fetch(`${API_BASE}${path}`,
            Object.assign({ cache }, signedIn ? { headers: authHeaders(authToken) } : {}));
        return [r.status, (await r.blob()).type];
    }"""
    _login(page, bob["_username"], bob["_password"])
    # A browser with a route of a test's own keeps nothing: the suite's, which finishes the sign-in on a personal
    # deployment, has done its work.
    page.context.unroute_all(behavior="wait")
    assert page.evaluate(ask, [path, True, "default"]) == [200, "image/png"]
    page.reload()
    page.wait_for_selector("#dashboard-screen.active", timeout=15000)
    assert page.evaluate(ask, [path, True, "default"]) == [200, "image/png"]
    page.wait_for_timeout(300)
    assert wire == [200], "asked again within the day"
    for _ in range(2):                                          # the 304 does not make the browser drop it
        assert page.evaluate(ask, [path, True, "no-cache"]) == [200, "image/png"]
    page.wait_for_timeout(300)
    assert wire == [200, 304, 304]
    page.context.clear_cookies()
    status, kind = page.evaluate(ask, [path, False, "no-cache"])
    assert status in (401, 403) and kind != "image/png"


def _switch(page: Page, admin_creds, on):
    row = page.locator('#people-settings-groups [data-setting="profile_photos_enabled"]')
    expect(row).to_be_visible(timeout=10000)
    row.locator("input[type=checkbox]").set_checked(on)
    row.locator(".retention-save").click()
    confirm_with_the_password(page, admin_creds["username"], admin_creds["password"])


def _find_on_users(page: Page, user):
    """The person's row on the Users page, opened."""
    page.click('.sidebar-item[data-section="users"]')
    row = page.locator(f'#users-list .exp-row[data-id="{user["id"]}"]')
    search = page.locator("#users-search")
    if search.count():
        search.fill(user["_username"])
    expect(row).to_be_visible(timeout=15000)
    row.locator(".exp-toggle").click()
    return row


def _press_remove_photo(page: Page, user):
    page.locator(f'.remove-photo-btn[data-user-id="{user["id"]}"]').click()
    expect(page.locator("#confirm-modal")).to_have_class(re.compile(r"\bactive\b"), timeout=10000)
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(f'.remove-photo-btn[data-user-id="{user["id"]}"]')).to_have_count(0, timeout=15000)


def test_the_switch_on_accounts_and_access_hides_every_photo_and_shows_them_again(page: Page, pair, admin, admin_creds,
                                                                                  browser, browser_context_args):
    """Off, no page draws one, and what is stored can still be removed: by the person, and by an administrator, who may
    have turned photos off because of one. On again, those left are back."""
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    version = send_photo(ada_c, picture(20, 200, 40)).json()["photo"]
    assert send_photo(bob_c, picture(200, 20, 40)).status_code == 200
    address = f"/people/{ada['id']}/photo/{version}"
    assert bob_c.get(address).status_code == 200
    _login(page, admin_creds["username"], admin_creds["password"])

    def settings():
        page.click('.sidebar-item[data-section="settings"]')
        page.locator('#sidebar .sidebar-settings-item[data-tab="accounts"]').click()

    def answers(status):
        end = time.monotonic() + 30
        while not all(bob_c.get(address).status_code == status for _ in range(4)):
            assert time.monotonic() < end, f"the photo does not answer {status}"
            time.sleep(0.5)
    other = browser.new_context(**{**browser_context_args, "base_url": BASE_URL})     # where a person signs in
    try:
        settings()
        _switch(page, admin_creds, False)
        answers(404)
        assert send_photo(ada_c, picture(1, 2, 3)).status_code == 403
        # The person's own page: no photo in the menu, and "My photo" offers the removal alone.
        hers = other.new_page()
        _login(hers, ada["_username"], ada["_password"])
        modal = _open_mine(hers)
        expect(modal.get_by_role("button", name="Remove")).to_be_visible()
        expect(modal.get_by_role("button", name="Choose another")).to_have_count(0)
        expect(modal).to_contain_text("turned profile photos off")
        expect(hers.locator("img.person-photo")).to_have_count(0)
        # An administrator finds who has one on the Users page, without seeing it, and removes it.
        page.click("#sidebar-settings-back")          # the settings menu stands in the place of the sidebar's own
        row = _find_on_users(page, bob)
        expect(row.locator("img.person-photo")).to_have_count(0)
        _press_remove_photo(page, bob)
        assert bob_c.get("/account/photo").json()["photo"] is None
        settings()
        _switch(page, admin_creds, True)
        answers(200)
    finally:
        other.close()
        if admin.get("/account/photo").json()["enabled"] is not True:
            step = admin.post("/auth/second-factor/step-up", json={"action": "admin.people.write",
                                                                 "method": "password", "code": admin._credentials[1]})
            admin.put("/settings/managed/profile_photos_enabled", json={"value": None},
                      headers={"X-Second-Factor": step.json()["receipt"]})


def test_an_administrator_removes_a_photo_on_the_users_page(page: Page, pair, admin_creds, errors):
    ada, _bob = pair
    ada_c = _client(ada)
    assert send_photo(ada_c, picture(20, 200, 40)).status_code == 200
    _login(page, admin_creds["username"], admin_creds["password"])
    row = _find_on_users(page, ada)
    expect(row.locator("img.person-photo")).to_have_count(1, timeout=15000)
    _press_remove_photo(page, ada)
    expect(row.locator("img.person-photo")).to_have_count(0, timeout=15000)
    assert ada_c.get("/account/photo").json()["photo"] is None
    assert errors == []


def test_an_administrator_who_removes_their_own_there_sees_it_gone_from_the_menu(page: Page, admin, admin_creds,
                                                                                 errors):
    me = {"id": admin.get("/users/me").json()["id"], "_username": admin_creds["username"]}
    assert send_photo(admin, picture(20, 200, 40)).status_code == 200
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        expect(page.locator("#profile-avatar img.person-photo")).to_have_count(1, timeout=15000)
        _find_on_users(page, me)
        _press_remove_photo(page, me)
        expect(page.locator("#profile-avatar img.person-photo")).to_have_count(0, timeout=10000)
        assert errors == []
    finally:
        admin.delete("/account/photo")
