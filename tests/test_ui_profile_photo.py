"""Profile photos in a real browser (static/js/profile-photo.js).

  * a person chooses a picture under "My photo", moves and enlarges it in its square, and saves: only a 256 by 256 PNG
    leaves the browser, of the part of the picture in the square, and their account menu shows it;
  * a photo with much detail is made to fit, and a file that is no picture is refused in words;
  * someone who sees their name in a chat sees the photo there, and only initials for a person without one;
  * the administrator's switch, on Settings, Accounts & Access, hides it from everyone and shows it again;
  * an administrator removes one from the Users page;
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
    page.on("pageerror", lambda e: seen.append(str(e)))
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


def _halves(wide=600, high=300, noise=False):
    """A picture file, wider than high: its left half red, its right half blue; or fine noise all over."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    out = io.BytesIO()
    if noise:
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
    """The colours at the left and the right of the picture drawn in ``selector``, and its size."""
    return page.evaluate("""async (sel) => {
        const img = document.querySelector(sel);
        await img.decode();
        const c = document.createElement('canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
        const x = c.getContext('2d'); x.drawImage(img, 0, 0);
        const at = (px) => Array.from(x.getImageData(px, c.height / 2, 1, 1).data).slice(0, 3);
        return { size: [c.width, c.height], left: at(8), right: at(c.width - 9) };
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
    # The arrow keys move the square to the picture's right end, which is blue, and no further.
    for _ in range(40):
        page.keyboard.press("ArrowRight")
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

    # Another, left in the middle: half red, half blue.
    was = drawn.get_attribute("src")
    _choose(page, modal, _halves())
    expect(square).to_be_visible()
    modal.get_by_role("button", name="Save").click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is saved.", timeout=15000)
    expect(drawn).not_to_have_attribute("src", was, timeout=10000)
    got = _pixels(page, "#profile-avatar img.person-photo")
    assert _red(got["left"]) and _blue(got["right"]), got

    modal.get_by_role("button", name="Remove").click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is removed.", timeout=15000)
    expect(drawn).to_have_count(0)
    expect(page.locator("#profile-avatar")).to_have_text(ada["_username"][:2].upper())
    assert errors == []


def test_a_photo_full_of_detail_is_made_to_fit_and_no_picture_is_refused(page: Page, pair):
    ada, _bob = pair
    _login(page, ada["_username"], ada["_password"])
    modal = _open_mine(page)
    _choose(page, modal, b"this is no picture", name="notes.txt")
    expect(modal.locator(".my-photo-said")).to_contain_text("could not be read as a picture")
    _choose(page, modal, _halves(256, 256, noise=True))
    expect(modal.locator(".my-photo-square")).to_be_visible()
    modal.get_by_role("button", name="Save").click()
    said = modal.locator(".my-photo-said")
    expect(said).not_to_be_empty(timeout=20000)
    # Noise is the worst there is: it is made to fit, or refused by the page's own words, never by an error.
    assert said.inner_text() in ("Your photo is saved.",
                                 "This picture has too much detail for a photo. Choose another one."), said.inner_text()


def test_zoom_draws_a_smaller_part_of_the_picture(page: Page, pair, errors):
    ada, _bob = pair
    _login(page, ada["_username"], ada["_password"])
    modal = _open_mine(page)
    _choose(page, modal, _halves())
    expect(modal.locator(".my-photo-square")).to_be_visible()
    # A little to the left of the middle: at first both colours show; from close by, red alone.
    for _ in range(4):
        page.keyboard.press("ArrowLeft")
    modal.locator("#my-photo-zoom").fill("5")
    modal.get_by_role("button", name="Save").click()
    expect(modal.locator(".my-photo-said")).to_have_text("Your photo is saved.", timeout=15000)
    expect(page.locator("#profile-avatar img.person-photo")).to_have_count(1, timeout=10000)
    got = _pixels(page, "#profile-avatar img.person-photo")
    assert _red(got["left"]) and _red(got["right"]), got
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


def _switch(page: Page, admin_creds, on):
    row = page.locator('#people-settings-groups [data-setting="profile_photos_enabled"]')
    expect(row).to_be_visible(timeout=10000)
    row.locator("input[type=checkbox]").set_checked(on)
    row.locator(".retention-save").click()
    confirm_with_the_password(page, admin_creds["username"], admin_creds["password"])


def test_the_switch_on_accounts_and_access_hides_every_photo_and_shows_them_again(page: Page, pair, admin, admin_creds):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    version = send_photo(ada_c, picture(20, 200, 40)).json()["photo"]
    address = f"/people/{ada['id']}/photo/{version}"
    assert bob_c.get(address).status_code == 200
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="settings"]')
    page.locator('#sidebar .sidebar-settings-item[data-tab="accounts"]').click()

    def answers(status):
        end = time.monotonic() + 30
        while not all(bob_c.get(address).status_code == status for _ in range(4)):
            assert time.monotonic() < end, f"the photo does not answer {status}"
            time.sleep(0.5)
    try:
        _switch(page, admin_creds, False)
        answers(404)
        assert send_photo(ada_c, picture(1, 2, 3)).status_code == 403
        _switch(page, admin_creds, True)
        answers(200)
    finally:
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
    page.click('.sidebar-item[data-section="users"]')
    row = page.locator(f'#users-list .exp-row[data-id="{ada["id"]}"]')
    search = page.locator("#users-search")
    if search.count():
        search.fill(ada["_username"])
    expect(row.locator("img.person-photo")).to_have_count(1, timeout=15000)
    row.locator(".exp-toggle").click()
    page.locator(f'.remove-photo-btn[data-user-id="{ada["id"]}"]').click()
    expect(page.locator("#confirm-modal")).to_have_class(re.compile(r"\bactive\b"), timeout=10000)
    page.click("#confirm-modal-confirm-btn")
    expect(row.locator("img.person-photo")).to_have_count(0, timeout=15000)
    assert ada_c.get("/account/photo").json()["photo"] is None
    assert errors == []
