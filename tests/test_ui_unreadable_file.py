"""A chosen file that the browser cannot read any more: moved, changed or removed, or not on the device yet.

An encrypted upload showed the program's own name for it ("CryptoError(...)"), an ordinary one and an upload link said
what they say of a lost connection, and on a link the files after it were not sent. The file is told from a lost
connection by reading one byte of it, once the upload has failed.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from _ui_encryption_key import set_up_a_key
from test_ui_upload_link_tried_again import PART, _Link
from test_ui_link_terminal import _upload_page
from test_ui_upload_question import _asked_about, _content, _row, opened  # noqa: F401 - a fixture
from test_ui_zk_unlocked_names import PASSPHRASE, _create_zk, _login, person, zk_on  # noqa: F401

pytestmark = pytest.mark.ui

NOT_READ = ("DockVault could not read this file. It may have been moved, changed or removed, or it is not on this "
            "device yet. Open it on your device, then choose it again.")
BODY = b"kept on a stick\n"
OPENING = re.compile(r"/vaults/[^/]+/uploads$")


def _gone_on_its_way(page: Page, path):
    """The file leaves the disk between the choice and the first part."""
    def opening(route):
        if route.request.method == "POST":
            path.unlink(missing_ok=True)
        route.continue_()

    page.route(OPENING, opening)
    page.set_input_files("#file-upload-input", str(path))


def _chosen_again(page: Page, path):
    page.unroute(OPENING)
    path.write_bytes(BODY)
    page.set_input_files("#file-upload-input", str(path))
    _asked_about(page, path.name)
    expect(page.locator("#uc-title")).to_have_text("An upload did not finish")
    expect(page.locator("#uc-what")).to_have_text("did not finish uploading to this folder.")
    page.get_by_text("Replace that upload").click()
    page.click("#uc-confirm")


def test_an_ordinary_upload_says_that_the_file_could_not_be_read(page: Page, admin, opened, tmp_path):  # noqa: F811
    """Mutations: the byte is not asked for; the question calls the failed upload one on its way."""
    vault = opened("v2")
    path = tmp_path / "stick.txt"
    path.write_bytes(BODY)
    _gone_on_its_way(page, path)
    expect(_row(page, "stick.txt").locator(".up-error")).to_have_text(NOT_READ, timeout=20000)
    _chosen_again(page, path)
    expect(page.locator("#vault-files-table-body").get_by_text("stick.txt", exact=True)).to_be_visible(timeout=20000)
    assert _content(admin, vault, "stick.txt") == BODY


def test_a_lost_connection_is_not_said_to_be_the_file(page: Page, opened, tmp_path):  # noqa: F811
    """Mutation: every failure without a word of the server's is the file's."""
    opened("v2")
    path = tmp_path / "stick.txt"
    path.write_bytes(BODY)
    page.route("**/uploads/*/chunks/0", lambda route: route.abort("connectionreset"))
    page.set_input_files("#file-upload-input", str(path))
    failed = _row(page, "stick.txt").locator(".up-error")
    expect(failed).to_be_visible(timeout=20000)
    assert "could not read" not in failed.inner_text(), failed.inner_text()


def test_an_encrypted_upload_says_that_the_file_could_not_be_read(page: Page, person, tmp_path):  # noqa: F811
    """Mutation: the failure's own name is shown."""
    user, client = person
    _login(page, user)
    set_up_a_key(page, PASSPHRASE)
    _create_zk(page, "Sealed", "", "sealed")
    vault = client.get("/vaults").json()[0]["id"]
    page.click(f'.open-vault-btn[data-vault-id="{vault}"]')
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    path = tmp_path / "stick.txt"
    path.write_bytes(BODY)
    _gone_on_its_way(page, path)
    expect(_row(page, "stick.txt").locator(".up-error")).to_have_text(NOT_READ, timeout=20000)
    _chosen_again(page, path)
    expect(page.locator("#vault-files-table-body").get_by_text("stick.txt", exact=True)).to_be_visible(timeout=20000)


def _two_chosen(page: Page, tmp_path):
    big, small = tmp_path / "big.bin", tmp_path / "small.txt"
    big.write_bytes(b"\0" * (PART + 5))
    small.write_bytes(BODY)
    page.set_input_files("#file-input", [str(big), str(small)])
    return big


@pytest.mark.parametrize("gone", ["before it is sent", "while it is sent"])
def test_a_link_sends_the_files_after_one_it_could_not_read(page: Page, tmp_path, gone):
    """And the file chosen again goes on with the upload that is there, every part anew.

    Mutations: the byte is not asked for before a part, or not after it; it stops at the first; the file chosen again
    is taken for the one in the list; it opens an upload; it goes on after the parts that were sent; the file as it was
    first chosen is sent."""
    _upload_page(page)
    link = _Link(page)
    page.route(re.compile(r"/upload-session$"), lambda route: _open_one_more(route, link))
    big = _two_chosen(page, tmp_path)

    def breaks_off(route):
        big.unlink()
        route.abort("connectionreset")

    if gone == "before it is sent":
        big.unlink()
    else:
        page.route(re.compile(r"/s1/chunks/1$"), breaks_off, times=1)
    page.click("#upload-btn")
    expect(page.locator("#files li", has_text="small.txt").locator(".state")).to_have_text("Delivered", timeout=20000)
    row = page.locator("#files li", has_text="big.bin").locator(".state")
    expect(row).to_have_text("Could not be read")
    expect(page.locator("#msg")).to_contain_text(
        "1 delivered, 1 not. A file that could not be read may have been moved, changed or removed, or it is not on "
        "this device yet. Open it on your device, then choose it again.")

    big.write_bytes(b"\1" * (PART + 5))
    page.set_input_files("#file-input", str(big))
    expect(page.locator("#files li", has_text="big.bin")).to_have_count(1)
    expect(row).to_have_text("")
    link.asked.clear()
    # The answers are made up here, and come before a body is read: so what each part holds is read beside it.
    page.evaluate("""() => { window.__first = []; const real = window.fetch; window.fetch = async (url, o) => {
        if (o && o.method === 'PUT') window.__first.push(
            await o.body.slice(0, 1).arrayBuffer().then((b) => new Uint8Array(b)[0], () => 'cannot be read'));
        return real(url, o); }; }""")
    page.click("#upload-btn")
    expect(page.locator("#receipt")).to_be_visible(timeout=20000)
    assert link.asked == [("s1", "chunk_0"), ("s1", "chunk_1"), ("s1", "complete")], link.asked
    assert link.opened == 2
    assert page.evaluate("window.__first") == [1, 1], "the file as it was first chosen is sent"


def _open_one_more(route, link):
    link.opened += 1
    route.fulfill(status=200, json={"session_id": f"s{link.opened}", "message": None})


def test_a_link_calls_a_lost_connection_what_it_is(page: Page, tmp_path):
    """Mutation: every request that broke off is the file's."""
    _upload_page(page)
    _Link(page, chunk_0=["lost"])
    path = tmp_path / "stick.txt"
    path.write_bytes(BODY)
    page.set_input_files("#file-input", str(path))
    page.click("#upload-btn")
    expect(page.locator("#msg")).to_have_text("Network error. Please try again.", timeout=15000)
