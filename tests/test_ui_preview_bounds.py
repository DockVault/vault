"""Bounded-memory preview: refuse huge media inline, window big text.

  * unit — the media size guard + the windowed big-text reader are wired in.
  * ui   — a real browser: a huge media file is refused for inline preview WITHOUT fetching its body;
           a big (>2 MB) Standard-vault text file is previewed from just its first window (a Range
           request), with a truncation note, instead of being loaded whole.
"""
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

from conftest import unique

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- unit lane

@pytest.mark.unit
def test_preview_bounds_are_wired():
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "MEDIA_PREVIEW_MAX_BYTES" in app
    assert "TEXT_PREVIEW_WINDOW_BYTES" in app
    assert "function _renderTextWindow(" in app
    assert "function _renderPreviewTooLarge(" in app
    assert "'Range': `bytes=0-" in app                 # the windowed read is a real Range request
    assert "reader.cancel()" in app                    # and stops after the first window


# --------------------------------------------------------------------------- ui lane


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _open_vault(page: Page, vault_id: str):
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{vault_id}"]')
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)


@pytest.mark.ui
def test_huge_media_is_refused_without_fetching(page: Page, admin, admin_creds):
    """A media file over the cap shows a 'too large to preview inline' message and does NOT fetch
    the body (bounded memory). Driven with a synthetic large-media listing entry so no multi-hundred-
    MB upload is needed; a fetch to /download would fail the no-network assertion if one happened."""
    v = admin.create_vault(name=unique("pbig"))
    requested = []
    page.on("request", lambda r: requested.append(r.url) if "/download" in r.url else None)
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        _open_vault(page, v["id"])
        page.evaluate(
            """() => {
                if (!Array.isArray(state.currentFiles)) state.currentFiles = [];
                state.currentFiles.push({ id: 'huge-media', name: 'huge.mp4', type: 'file',
                    size: 500 * 1024 * 1024 });
                openFilePreview('huge-media', 'huge.mp4', 'video/mp4');
            }"""
        )
        expect(page.locator("#file-preview-modal")).to_be_visible(timeout=8000)
        expect(page.locator("#file-preview-body")).to_contain_text("too large to preview inline")
        page.wait_for_timeout(400)
        assert not requested, f"a huge media preview must not fetch the body, but did: {requested}"
    finally:
        admin.delete_vault(v["id"])


@pytest.mark.ui
def test_big_text_in_a_zero_knowledge_vault_is_refused_without_fetching(page: Page, admin, admin_creds):
    """There the browser would have to fetch and unlock all of it, only to show nothing: its size is told at once,
    with the Download button. Driven with a listing entry of its own, as the film above."""
    v = admin.create_vault(name=unique("pzk"))
    asked = []
    page.on("request", lambda r: asked.append(r.url) if "/preview" in r.url or "/download" in r.url else None)
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        _open_vault(page, v["id"])
        page.evaluate(
            """() => {
                state.currentVault = Object.assign({}, state.currentVault, { type: 'zero_knowledge' });
                state.currentFiles = [{ id: 'long-log', name: 'long.log', type: 'file', size: 3 * 1024 * 1024 }];
                openFilePreview('long-log', 'long.log', 'text/plain');
            }"""
        )
        expect(page.locator("#file-preview-body")).to_contain_text("3 MB, too large to preview inline")
        expect(page.locator("#file-preview-body")).to_contain_text("Use Download to save it")
        expect(page.locator("#file-preview-download")).to_be_visible()
        page.wait_for_timeout(400)
        assert not asked, asked
    finally:
        admin.delete_vault(v["id"])


@pytest.mark.ui
def test_big_text_is_previewed_from_its_first_window(page: Page, admin, admin_creds):
    """A >2 MB Standard-vault text file is previewed from just its first ~512 KB via a Range request,
    with a truncation note -- not loaded whole."""
    v = admin.create_vault(name=unique("ptxt"))
    vid = v["id"]
    # ~2.6 MB of line-numbered text, so the window boundary is deterministic and visibly truncated.
    body = ("".join(f"line {i:07d} ................................................\n"
                    for i in range(45000))).encode()
    assert len(body) > 2 * 1024 * 1024
    admin.post(f"/vaults/{vid}/files", files=[("files", ("big.txt", body, "text/plain"))]).raise_for_status()
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        _open_vault(page, vid)
        expect(page.locator(".file-name[data-file-id]").first).to_be_visible(timeout=10000)
        fid = page.locator(".file-name[data-file-id]").first.get_attribute("data-file-id")
        page.evaluate("(fid) => openFilePreview(fid, 'big.txt', 'text/plain')", fid)
        expect(page.locator("#file-preview-modal")).to_be_visible(timeout=8000)
        # the truncation note + the leading content are shown ...
        expect(page.locator("#file-preview-body .preview-window-note")).to_contain_text("Showing the first")
        pre = page.locator("#file-preview-body .preview-text")
        expect(pre).to_contain_text("line 0000000")
        # ... but only the first window, not the whole 2.6 MB (well under the full size).
        length = pre.evaluate("el => el.textContent.length")
        assert length < 700 * 1024, f"windowed preview rendered too much text: {length}"
        assert length > 100 * 1024, f"windowed preview rendered too little: {length}"
    finally:
        admin.delete_vault(vid)


@pytest.mark.ui
def test_a_text_of_a_zero_knowledge_vault_just_under_the_limit_is_shown(page: Page, admin):
    """Its sealed size, the one the list has, is a few bytes over the limit; the text is not."""
    from conftest import ApiClient
    from test_ui_e2e import _create_zk_vault_via_ui

    admin.put("/settings", json={"zero_knowledge_enabled": True}).raise_for_status()
    person = admin.create_user(role="user")
    owner = ApiClient()
    owner.login(person["_username"], person["_password"])
    vid = None
    limit = 2 * 1024 * 1024
    try:
        _login(page, person["_username"], person["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "just-under-the-limit-1")
        _open_vault(page, vid)
        page.set_input_files("#file-upload-input", files=[
            {"name": "long.log", "mimeType": "text/plain", "buffer": b"first words\n" + b"x" * (limit - 12)}])
        name = page.locator(".file-name[data-file-id]", has_text="long.log")
        expect(name).to_be_visible(timeout=60000)
        listed = owner.get(f"/vaults/{vid}/files").json()["items"][0]
        assert listed["size"] > limit, "the sealed size is what the list says"
        page.evaluate("(fid) => { openFilePreview(fid, 'long.log', 'text/plain'); }", listed["id"])
        expect(page.locator("#file-preview-body .preview-text")).to_contain_text("first words", timeout=30000)
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(person["id"])


@pytest.mark.ui
def test_a_file_whose_size_the_page_does_not_know_is_not_read_when_it_is_too_large(page: Page, admin, admin_creds):
    """The answer says how long the file is; the page used to read all of it and only then say that it is too large."""
    vid = admin.create_vault(name=unique("punk"))["id"]
    body = b"line of a long log\n" * 150_000
    admin.post(f"/vaults/{vid}/files", files=[("files", ("big.log", body, "text/plain"))]).raise_for_status()
    fid = admin.get(f"/vaults/{vid}/files").json()["items"][0]["id"]
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        _open_vault(page, vid)
        expect(page.locator(".file-name[data-file-id]").first).to_be_visible(timeout=10000)
        page.evaluate("""(fid) => {
            window.bodies = [];
            for (const how of ['blob', 'arrayBuffer', 'text']) {
                const read = Response.prototype[how];
                Response.prototype[how] = function () {
                    if (this.url.includes('/preview')) window.bodies.push(how);
                    return read.apply(this, arguments);
                };
            }
            state.currentFiles = [];
            openFilePreview(fid, 'big.log', 'text/plain');
        }""", fid)
        told = page.locator("#file-preview-body")
        expect(told).to_contain_text("2.72 MB, too large to preview inline", timeout=15000)
        assert page.evaluate("() => window.bodies") == []
    finally:
        admin.delete_vault(vid)
