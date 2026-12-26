"""The box "From a terminal" on a link's own page, in a browser: who sees it, what it prints, that it reads well in
light and dark and on a phone, and that the printed commands do what the page says when the real curl and wget run
them.

tests/test_link_terminal_page.py holds what is printed for hostile names offline.
"""
import json
import uuid

import pytest
from playwright.sync_api import Page, expect

from _real_tools import bash, needs_linux, typed
from conftest import unique
from test_api_link_terminal import PASSWORD, _uses, share  # noqa: F401
from test_api_link_terminal_upload import RECEIPT, receive  # noqa: F401
from test_api_public_links_redeem import _file_id, _mk_folder, _mk_tag, _upload, files_enabled  # noqa: F401
from test_api_receiver_upload import receivers_enabled  # noqa: F401
from test_ui_accessibility import _findings, _said

pytestmark = pytest.mark.ui

TOKEN = "stubbedtoken0123456789"
FILE_ID = "0b7c2f4e-5a1d-4c3b-9e8f-112233445566"
HOSTILE = "$(touch x) `id` <img src=x onerror=alert(1)> '\"\u202e.pdf"


def _answer(page: Page, pattern, body):
    page.route(pattern, lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps(body)))


def _upload_page(page: Page, **said):
    _answer(page, "**/receivers/*/page",
            {"brand": "", "message": None, "secret_kind": "none", "terminal": True, **said})
    page.goto(f"/u/{TOKEN}")
    expect(page.locator("#form")).to_be_visible(timeout=15000)


def _file_page(page: Page, **said):
    _answer(page, "**/public-links/*/redeem", {"kind": "file", "file_id": FILE_ID, "name": "report.pdf", "size": 5,
                                               "terminal": True, **said})
    page.goto(f"/p/{TOKEN}")
    expect(page.locator("#content")).to_be_visible(timeout=15000)


def _folder_page(page: Page, **said):
    entries = [{"id": str(uuid.uuid4()), "name": name, "size": 5, "is_folder": False}
               for name in ("first.txt", "a-rather-long-file-name-that-has-to-break-somewhere-on-a-phone.txt", HOSTILE)]
    folder = {"id": "x", "name": "Sub", "is_folder": True}
    _file_page(page, kind="folder", name="Papers", entries=[folder, *entries], **said)
    return entries


def _commands(page: Page):
    """The commands that are on screen, by the place each has."""
    return {one.get_attribute("data-command"): one.locator("code").inner_text()
            for one in page.locator("#terminal [data-command]").all() if one.is_visible()}


# --------------------------------------------------------------------------- who sees it

def test_the_box_is_closed_until_it_is_asked_for(page: Page):
    for opened in (_upload_page, _file_page):
        opened(page)
        box = page.locator("#terminal")
        expect(box).to_be_visible()
        assert box.evaluate("el => el.open") is False and _commands(page) == {}
        box.locator("summary").click()
        assert len(_commands(page)) == 4


@pytest.mark.parametrize("why", ["switched off", "an older vault", "a page that is not encrypted"])
def test_no_box_and_no_button_where_the_commands_do_not_work(page: Page, why):
    said = {"switched off": {"terminal": False}, "an older vault": {"terminal": None}}.get(why, {})
    if why == "a page that is not encrypted":
        page.add_init_script("Object.defineProperty(window, 'isSecureContext', { value: false })")
    _upload_page(page, **said)
    expect(page.locator("#terminal")).to_be_hidden()
    _file_page(page, **said)
    expect(page.locator("#terminal")).to_be_hidden()
    _folder_page(page, **said)
    expect(page.locator("#listing button")).to_have_text(["Download"] * 3)


# --------------------------------------------------------------------------- what it prints

def test_a_link_with_a_password_asks_for_it_and_needs_no_private_form(page: Page, base_url):
    _upload_page(page, secret_kind="password")
    page.locator("#terminal summary").click()
    link = f"{base_url}/u/{TOKEN}"
    assert _commands(page) == {"file": f"curl -u link -F file=@FILE {link}", "text": f"curl -u link -F file=@- {link}"}
    expect(page.locator("#terminal")).to_contain_text("curl asks for a host password. That is the password or PIN")
    _upload_page(page)
    page.locator("#terminal summary").click()
    assert len(_commands(page)) == 4
    expect(page.locator("#terminal [data-with-password]")).to_be_hidden()

    answers = [{"status": 401, "json": {"detail": {"error": "secret_required", "secret_kind": "password"}}},
               {"status": 200, "json": {"kind": "file", "file_id": FILE_ID, "name": "report.pdf", "size": 5,
                                        "terminal": True}}]
    page.route("**/public-links/*/redeem", lambda route: route.fulfill(**answers.pop(0)))
    page.goto(f"/p/{TOKEN}")
    expect(page.locator("#secret-form")).to_be_visible(timeout=15000)
    expect(page.locator("#terminal")).to_be_hidden()
    page.fill("#secret-input", PASSWORD)
    page.click("#secret-submit")
    page.locator("#terminal summary").click()
    link = f"{base_url}/p/{TOKEN}"
    assert _commands(page) == {
        "curl": f"curl -u link -fd get -o download-report.pdf {link}",
        "wget": f"wget -t1 --user=link --ask-password --post-data=get -O download-report.pdf {link}"}
    assert PASSWORD not in page.locator("#terminal").inner_text()


def test_each_file_of_a_folder_has_its_own_commands(page: Page):
    entries = _folder_page(page)
    buttons = page.locator("#listing button.command")
    expect(buttons).to_have_count(3)                 # the folder in the folder has none
    expect(page.locator("#terminal")).to_be_hidden()
    for index, saved in enumerate(["download-first.txt", None, "download-touchxidimgsrcxonerroralert1.pdf"]):
        buttons.nth(index).click()
        shown = _commands(page)
        assert len(shown) == 4 and all(entries[index]["id"] in command for command in shown.values())
        assert saved is None or f" -o {saved} " in shown["curl"], shown
        row = "document.getElementById('terminal').previousElementSibling.querySelector('.name').textContent"
        assert page.evaluate(row) == entries[index]["name"]
        assert [b.get_attribute("aria-expanded") for b in buttons.all()] == [
            "true" if n == index else "false" for n in range(3)]
    assert page.locator("img[src=x]").count() == 0
    buttons.nth(2).click()
    expect(page.locator("#terminal")).to_be_hidden()
    expect(buttons.nth(2)).to_have_attribute("aria-expanded", "false")


def test_copy_puts_the_command_on_the_clipboard(page: Page, base_url, browser_name):
    if browser_name == "chromium":                          # the others ask nobody after a press
        page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=base_url)
    _file_page(page)
    page.locator("#terminal summary").click()
    for place, command in _commands(page).items():
        button = page.locator(f'[data-command="{place}"] button')
        button.click()
        expect(button).to_have_text("Copied")
        if browser_name == "chromium":                      # only there may a test read it back
            assert page.evaluate("navigator.clipboard.readText()") == command
    # Where the browser refuses, the command is marked for the person's own copy key.
    page.evaluate("() => { navigator.clipboard.writeText = () => Promise.reject(new Error('no')); }")
    button = page.locator('[data-command="wget"] button')
    expect(button).to_have_text("Copy", timeout=5000)
    button.click()
    expect(button).to_have_text("Selected")
    assert page.evaluate("getSelection().toString()") == _commands(page)["wget"]


# --------------------------------------------------------------------------- how it looks

@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width", [320, 390, 1280])
def test_it_reads_well_in_light_and_dark_and_fits_a_phone(page: Page, theme, width):
    page.set_viewport_size({"width": width, "height": 844})
    page.add_init_script(f"try {{ localStorage.setItem('theme', '{theme}'); }} catch (e) {{}}")
    problems = []
    for name, opened in (("upload", _upload_page), ("file", _file_page), ("folder", _folder_page)):
        opened(page)
        if name == "folder":
            page.locator("#listing button.command").nth(1).click()
        else:
            page.locator("#terminal summary").click()
        assert page.locator("html").get_attribute("data-theme") == theme and len(_commands(page)) == 4
        wide = page.evaluate("""() => { const w = document.documentElement.clientWidth;
            return [document.scrollingElement.scrollWidth - w, ...[...document.querySelectorAll('.card *')]
                .filter((el) => el.getBoundingClientRect().right > w + 1).map((el) => el.outerHTML.slice(0, 80))]; }""")
        assert wide == [0], (name, wide)
        code = page.locator("#terminal .cmd code").first
        assert code.evaluate("el => el.scrollWidth > el.clientWidth"), "the control: longer than its place"
        assert code.evaluate("el => { el.scrollLeft = 40; return el.scrollLeft; }") == 40
        assert code.evaluate("el => el.getClientRects().length") == 1
        for part in ("#terminal", "#listing") if name == "folder" else ("#terminal",):
            problems += _findings(page, f"{name} page, {theme}, {width}", part)
    assert problems == [], _said(problems)


# --------------------------------------------------------------------------- the printed commands, run

@needs_linux
def test_the_printed_commands_download_the_file(page: Page, admin, share, base_url, tmp_path):  # noqa: F811
    link = share(b"the file", max_uses=10)
    page.goto(link["url"])
    page.locator("#terminal summary").click(timeout=15000)
    shown = _commands(page)
    assert set(shown) == {"curl", "wget", "private-curl", "private-wget"}
    for count, command in enumerate(shown.values(), 1):
        ran = bash(command, tmp_path)
        assert ran.code == 0, (command, ran.err)
        [saved] = tmp_path.iterdir()
        assert saved.name.startswith("download-shared") and saved.read_bytes() == b"the file"
        saved.unlink()
        assert _uses(admin, link) == count, "each command is one download, and looking at the page is none"

    folder = _mk_folder(admin, share.vault, unique("folder"))
    for name in ("one.txt", "Ετήσια έκθεση.txt"):
        _upload(admin, share.vault, name, name.encode(), folder)
    made = admin.post("/public-links", json={"vault_id": share.vault, "target_type": "folder", "max_uses": 5,
                                             "target_folder_id": folder, "tag_id": _mk_tag(admin)["id"]}).json()
    page.goto(f"{base_url}/p/{made['token']}")
    for name, saved in (("one.txt", "download-one.txt"), ("Ετήσια έκθεση.txt", "download.txt")):
        page.get_by_role("button", name=f"Command for {name}").click(timeout=15000)
        assert bash(_commands(page)["curl"], tmp_path).code == 0
        assert (tmp_path / saved).read_bytes() == name.encode()


@needs_linux
def test_the_printed_commands_send_a_file_and_text(page: Page, receive, tmp_path):  # noqa: F811
    link = receive()
    (tmp_path / "report.pdf").write_bytes(b"a report")
    page.goto(link.url)
    page.locator("#terminal summary").click(timeout=15000)
    shown = _commands(page)
    assert set(shown) == {"file", "text", "private-file", "private-text"}
    for place, command in shown.items():
        ran = bash(command.replace("FILE", "report.pdf").replace("curl ", "curl -s ", 1), tmp_path, stdin=b"some text")
        assert RECEIPT.fullmatch(ran.out), (command, ran)
    assert sorted(link.files().values()) == [b"a report"] * 2 + [b"some text"] * 2

    protected = receive(secret_kind="password", password=PASSWORD)
    page.goto(protected.url)
    page.locator("#terminal summary").click(timeout=15000)
    ran = typed(_commands(page)["file"].replace("FILE", "report.pdf"), PASSWORD, tmp_path)
    assert "Received, 8 bytes." in ran.shown and protected.files() == {"report.pdf": b"a report"}


def test_a_form_of_another_site_is_refused_and_asks_for_no_password(page: Page, admin, share, receive):  # noqa: F811
    """A page elsewhere that posts to a link in a visitor's browser: refused before the link is looked at, with an
    answer that opens no password window, so the browser neither guesses for that site nor keeps a password for it."""
    file_link = share(b"x", max_uses=1, secret_kind="password", password=PASSWORD)
    upload_link = receive(secret_kind="password", password=PASSWORD)
    for address in (file_link["url"], upload_link.url):
        page.route("https://elsewhere.example/**", lambda route, _request, to=address: route.fulfill(
            status=200, content_type="text/html",
            body=f'<form method="post" action="{to}" enctype="multipart/form-data">'
                 '<input name="file" value="x"><button>Go</button></form>'))
        page.goto("https://elsewhere.example/")
        with page.expect_navigation() as went:
            page.click("button")
        assert went.value.status == 403 and "www-authenticate" not in went.value.headers
        expect(page.locator("body")).to_contain_text("Open the link in the browser instead.")
        page.unroute("https://elsewhere.example/**")
    assert _uses(admin, file_link) == 0 and upload_link.files() == {}
