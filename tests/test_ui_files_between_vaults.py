"""UI: files copied and moved where a zero-knowledge vault is on either side, in a real browser against a running vault
(static/js/between-vaults.js, with the uploader of static/js/app.js).

The browser reads the file from the one vault, and stores it in the other. What is checked is what a person has
afterwards: the same bytes in the vault the file went to, read back as that vault's people read them, and the original
where it was, or gone only once the copy stands. And what they are told before a file goes where administrators can open
it.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import time
import uuid

import pytest
from playwright.sync_api import Page, expect

from _chat_settings_live import forget_step_ups
from conftest import BASE_URL, personal, unique
from test_ui_e2e import _create_zk_vault_via_ui, _login
from test_ui_zk_key_proof import PASSPHRASE, _psql, zk  # noqa: F401 (zk is a fixture)
from test_ui_zk_rekey_notice import _open_vault

pytestmark = pytest.mark.ui

MIB = 1024 * 1024
FILES = "#vault-view-section .file-name[data-file-id]"

# The SHA-256 of a file of the open vault, read as a download reads it: opened, where the vault is zero-knowledge.
READ_BACK = """async (id) => {
    const r = await fetch(`${API_BASE}/vaults/${state.currentVault.id}/files/${id}/download`,
        { headers: authHeaders(authToken) });
    const out = await zkMaybeDecryptBlob(await r.blob(), state.currentVault, zkFileKeyVersion(id), id);
    const sum = await crypto.subtle.digest('SHA-256', await out.arrayBuffer());
    return Array.from(new Uint8Array(sum)).map((b) => b.toString(16).padStart(2, '0')).join('');
}"""


@contextlib.contextmanager
def changed(admin, key, value):
    """The managed setting ``key`` at ``value`` for a while, as an administrator changes it."""
    def put(to):
        forget_step_ups(admin)      # those of the tests before count too, and at the limit nothing is put back
        step = admin.post("/auth/second-factor/step-up",
                          json={"action": "admin.people.write", "method": "password", "code": admin._credentials[1]})
        assert step.status_code == 200, step.text
        said = admin.put(f"/settings/managed/{key}", json={"value": to},
                         headers={"X-Second-Factor": step.json()["receipt"]})
        assert said.status_code == 200, said.text
        # The process of the web address reads what the administration's saved within its refresh interval.
        end = time.monotonic() + 15
        while admin.get("/zk-enabled").json()["files_may_leave_zero_knowledge"] is (to is False):
            assert time.monotonic() < end, "the setting never came into force"
            time.sleep(0.3)
    put(value)
    try:
        yield
    finally:
        put(None)


def _sum(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _until(page, check, what, tries=80):
    """Waits in the page's own time: what a test does to the page's requests runs only while the page is waited on."""
    for _ in range(tries):
        if check():
            return
        page.wait_for_timeout(250)
    pytest.fail(f"timed out waiting for {what}")


class _World:
    """One person with an ordinary vault and a zero-knowledge one, signed in, their key open."""

    def __init__(self, page, person, client):
        self.page, self.person, self.client = page, person, client
        self.vaults = []

    def until(self, check, what, tries=80):
        _until(self.page, check, what, tries)

    def ordinary(self):
        vault = self.client.create_vault(name=unique("ordinary"))
        self.vaults.append(vault["id"])
        return vault["id"], vault["name"]

    def sealed(self):
        vid = _create_zk_vault_via_ui(self.page, self.client, PASSPHRASE)
        self.vaults.append(vid)
        return vid

    def rows(self, vid):
        """Its files, those still arriving left out, and the folder "Shared" that a person's one vault is given on a
        personal vault, once the page has asked for their main vault."""
        return [row for row in self.client.get(f"/vaults/{vid}/files").json()["items"]
                if row["type"] != "folder" and not row.get("in_progress")]

    def put(self, vid, name, content):
        """A file picked from the computer into the open vault ``vid``; its id."""
        before = {row["id"] for row in self.rows(vid)}
        if content:
            self.page.set_input_files("#file-upload-input", files=[
                {"name": name, "mimeType": "application/octet-stream", "buffer": content}])
        else:                                               # the page's uploader takes none; other ways in do
            self.client.post(f"/vaults/{vid}/files", files=[("files", (name, content))]).raise_for_status()
        self.until(lambda: len(self.rows(vid)) > len(before), f"{name} in the vault", tries=240)
        (new,) = {row["id"] for row in self.rows(vid)} - before
        expect(self.page.locator(f'{FILES}[data-file-id="{new}"]')).to_be_visible(timeout=20000)
        return new

    def staged(self, src, fid, action, dst):
        """``fid`` of ``src`` staged, ``dst`` opened and its paste pressed."""
        page = self.page
        _open_vault(page, src)
        page.locator(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="more"]').first.click()
        page.locator(f'#file-context-menu button[data-action="{action}-file"]').click()
        _open_vault(page, dst)
        self.press(action)

    def press(self, action):
        self.choose()
        self.go(action)

    def choose(self):
        page = self.page
        page.locator("#copied-items-btn").click()
        expect(page.locator("#copied-items-panel")).to_be_visible()
        page.mouse.move(5, 300)             # a message that came under the pointer stays while it is on it
        page.locator("#ci-select-all").check()

    def go(self, action):
        self.page.locator("#ci-action-buttons button", has_text="Paste" if action == "copy" else "Move").click()

    def arrived(self, dst, before=()):
        """The id of the one file that is new in ``dst``, once it is there."""
        self.until(lambda: {row["id"] for row in self.rows(dst)} - set(before), "the copy", tries=480)
        (new,) = {row["id"] for row in self.rows(dst)} - set(before)
        return new

    def read(self, vid, fid):
        _open_vault(self.page, vid)
        expect(self.page.locator(f'{FILES}[data-file-id="{fid}"]')).to_be_visible(timeout=20000)
        return self.page.evaluate(READ_BACK, fid)

    def said(self, fid):
        """What the activity has about the file ``fid``, first to last."""
        out = _psql("SELECT string_agg(action || ':' || status, ',' ORDER BY timestamp, id) FROM audit_logs "
                    f"WHERE resource_id = '{uuid.UUID(fid)}' AND action LIKE 'file\\_%' "
                    "AND action NOT LIKE 'file\\_download%' AND action <> 'file_upload'")
        return [part for part in out.split(",") if part]


@pytest.fixture
def w(browser, zk):  # noqa: F811
    person, client = zk()
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda exc: None if "ResizeObserver loop" in str(exc) else errors.append(str(exc)))
    world = _World(page, person, client)
    try:
        _login(page, person["_username"], person["_password"])
        yield world
        assert not errors, errors
    finally:
        ctx.close()
        for vid in world.vaults:
            client.delete_vault(vid)


# The row of the uploads list a carried file has.
def _row(page: Page, name: str):
    return page.locator(".up-row", has=page.locator(".up-name", has_text=name))


SIZES = [0, 5, MIB, 3 * MIB + 17]


@pytest.mark.parametrize("action", ["copy", "move"])
def test_into_a_zero_knowledge_vault(w, action):
    """Every size at once: nothing, a few bytes, exactly one sealed piece, several. Mutations: the plain bytes sent as
    they are; a move that leaves the original, or a copy that takes it: caught."""
    src, _name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    for size in SIZES:
        body, name = os.urandom(size), unique("in") + ".bin"
        fid = w.put(src, name, body)
        before = [row["id"] for row in w.rows(dst)]
        w.staged(src, fid, action, dst)
        new = w.arrived(dst, before)
        gone = action == "move"
        w.until(lambda: (fid not in {row["id"] for row in w.rows(src)}) == gone, "the original", tries=60)
        assert w.read(dst, new) == _sum(body), size
        stored = w.client.get(f"/vaults/{dst}/files/{new}/download").content
        assert stored[:4] == b"DVZ2" and (size < 16 or body[:64] not in stored)
        expect(w.page.locator(f'{FILES}[data-file-id="{new}"]')).to_have_text(re.compile(re.escape(name)))
        w.until(lambda: w.said(fid) == [f"file_{action}:success"], "the activity", tries=20)
        w.page.evaluate("() => { state.moveCopyClip = []; updateCopiedItemsButton(); }")
        _open_vault(w.page, src)


@pytest.mark.parametrize("action", ["copy", "move"])
def test_out_to_an_ordinary_vault_says_who_can_open_it_first(w, action):
    """Cancelled: nothing goes. Pressed: the same bytes, readable in the ordinary vault, and the activity of the vault
    it came from says so twice. Mutations: the question left out; Cancel taken for yes: caught."""
    src = w.sealed()
    dst, dst_name = w.ordinary()
    _open_vault(w.page, src)
    body, name = os.urandom(2 * MIB + 5), unique("out") + ".bin"
    fid = w.put(src, name, body)
    w.staged(src, fid, action, dst)
    modal = w.page.locator("#confirm-modal")
    expect(modal).to_be_visible(timeout=10000)
    verb = {"copy": "Copy", "move": "Move"}[action]
    who = "The people who run this service" if personal() else "Administrators"
    expect(modal).to_contain_text(f"{who} will be able to see this file")
    expect(modal).to_contain_text(f'"{dst_name}" is an ordinary vault. {who} can open the files in it. '
                                  "Where the file is now, only the people in its vault can open it. Moving it back "
                                  "later does not undo this.")
    text = modal.inner_text().lower()
    assert not [word for word in ("server", "encrypt", "key", "zero-knowledge", "plaintext") if word in text], text
    modal.get_by_role("button", name="Cancel").click()
    expect(modal).to_be_hidden()
    w.page.wait_for_timeout(1500)
    assert w.rows(dst) == [] and w.said(fid) == []

    w.press(action)
    modal.get_by_role("button", name=f"{verb} it anyway").click()
    new = w.arrived(dst)
    w.until(lambda: len(w.said(fid)) == 2, "the activity", tries=40)
    done = {"copy": "file_copied_to_ordinary", "move": "file_moved_to_ordinary"}[action]
    assert w.said(fid) == ["file_leaving_zero_knowledge:authorized", f"{done}:success"]
    assert [row["id"] for row in w.rows(src)] == ([fid] if action == "copy" else [])
    (row,) = w.rows(dst)
    assert (row["id"], row["name"], row["size"]) == (new, name, len(body))
    assert _sum(w.client.get(f"/vaults/{dst}/files/{new}/download").content) == _sum(body)


def test_between_two_zero_knowledge_vaults_and_a_copy_inside_one(w):
    """Sealed anew for the other vault, so its people open it. Mutation: the stored bytes sent on as they are."""
    one, two = w.sealed(), w.sealed()
    _open_vault(w.page, one)
    body, name = os.urandom(MIB + 1), unique("across") + ".bin"
    fid = w.put(one, name, body)
    w.staged(one, fid, "move", two)
    new = w.arrived(two)
    w.until(lambda: w.rows(one) == [], "the original gone", tries=60)
    assert w.read(two, new) == _sum(body)
    expect(w.page.locator("#confirm-modal")).to_be_hidden()

    # A copy beside it, under its own name: asked, as for a file from the computer.
    w.staged(two, new, "copy", two)
    asks = w.page.locator("#upload-conflict-modal")
    expect(asks).to_be_visible(timeout=20000)
    asks.locator('input[value="autorename"]').check()
    asks.get_by_role("button", name="Go on").click()
    second = w.arrived(two, [new])
    assert w.read(two, second) == w.read(two, new) == _sum(body)
    assert w.said(new) == ["file_copy:success"]


def test_where_an_administrator_refuses_it_the_panel_says_so_and_nothing_goes(w, admin):
    """The page as it stands when the switch goes off, and a page that had not heard yet: the server refuses it.
    Mutations: the refusal hidden on the page only; the page asking who can see the file and then failing: caught."""
    src = w.sealed()
    dst, _dst_name = w.ordinary()
    _open_vault(w.page, src)
    name = unique("stays") + ".txt"
    fid = w.put(src, name, b"stays here")
    with changed(admin, "zero_knowledge_files_may_leave", False):
        w.page.evaluate("() => BetweenVaults.reset()")
        _open_vault(w.page, src)
        w.page.locator(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="more"]').first.click()
        w.page.locator('#file-context-menu button[data-action="move-file"]').click()
        _open_vault(w.page, dst)
        w.page.locator("#copied-items-btn").click()
        expect(w.page.locator(".ci-item-refused")).to_have_text(
            "Not into this vault: files of a zero-knowledge vault may not go to an ordinary one here, where "
            f"{'the people who run this service' if personal() else 'administrators'} could open them.")
        w.page.locator("#ci-select-all").check()
        expect(w.page.locator("#ci-action-buttons button", has_text="Move")).to_be_disabled()
        said = w.client.post(f"/vaults/{src}/files/{fid}/carry", json={"dest_vault_id": dst, "action": "move"})
        assert said.status_code == 403 and "An administrator decided this" in said.json()["detail"]
    assert w.rows(dst) == [] and [row["id"] for row in w.rows(src)] == [fid] and w.said(fid) == []


def test_a_tab_closed_in_the_middle_of_a_move_leaves_the_file_where_it_was(w):
    """Closed (reloaded) with the copy half sent. Mutation: the original removed as the copy begins: caught."""
    src, _name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    body = os.urandom(16 * MIB)
    fid = w.put(src, unique("half") + ".bin", body)
    put = []

    def slow(route):
        put.append(1)
        if len(put) > 2:
            return                                          # never answered
        route.continue_()
    w.page.route(re.compile(r"/uploads/[^/]+/chunks/"), slow)
    w.staged(src, fid, "move", dst)
    w.until(lambda: len(put) > 2, "the copy under way", tries=120)
    w.page.goto("about:blank")
    assert [row["id"] for row in w.rows(src)] == [fid]
    assert w.rows(dst) == []
    assert _sum(w.client.get(f"/vaults/{src}/files/{fid}/download").content) == _sum(body)
    assert w.said(fid) == []


def test_a_connection_lost_while_reading_is_waited_for_and_the_copy_is_whole(w):
    """The line gone before an answer, and in the middle of one. Mutations: no second try: the row says it failed; an
    answer that ended early taken for whole: other bytes."""
    src, _name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    body = os.urandom(20 * MIB + 3)
    fid = w.put(src, unique("line") + ".bin", body)
    asked = []

    def breaks(route):
        asked.append(route.request.headers.get("range"))
        if len(asked) == 2:
            route.abort("connectionreset")
        elif len(asked) == 3:
            whole = route.fetch()
            route.fulfill(status=206, body=whole.body()[:5000], headers={
                k: v for k, v in whole.headers.items() if k.lower() != "content-length"})
        else:
            route.continue_()
    w.page.route(re.compile(rf"/files/{fid}/download"), breaks)
    w.staged(src, fid, "copy", dst)
    new = w.arrived(dst)
    assert asked[1] == asked[2] == asked[3] and len(asked) == 5, asked
    w.page.unroute(re.compile(rf"/files/{fid}/download"))
    assert w.read(dst, new) == _sum(body)


def test_an_original_that_could_not_be_removed_is_said_and_removed_at_the_second_press(w):
    """Mutation: a failed removal shown as Done: the person believes the file is no longer in the ordinary vault."""
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    name = unique("left") + ".txt"
    fid = w.put(src, name, b"left behind")
    fails = re.compile(rf"/files/{fid}/carried")
    w.page.route(fails, lambda route: route.fulfill(status=500, json={"detail": "Something went wrong."}))
    w.staged(src, fid, "move", dst)
    row = _row(w.page, name)
    expect(row).to_contain_text(f'Copied, but not removed from "{src_name}".', timeout=20000)
    assert [r["id"] for r in w.rows(src)] == [fid] and len(w.rows(dst)) == 1
    w.page.unroute(fails)
    row.get_by_role("button", name="Remove the original").click()
    w.until(lambda: w.rows(src) == [], "the original gone", tries=60)
    assert len(w.rows(dst)) == 1 and w.said(fid) == ["file_move:success"]


@pytest.mark.parametrize("then", ["refused", "lost again"])
def test_where_the_answer_to_the_removal_was_lost_the_row_does_not_say_that_it_failed(w, then):
    """The server removed the original, and the page never heard of it. Mutation: "not removed": it was."""
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    name = unique("unheard") + ".txt"
    fid = w.put(src, name, b"went, and nobody was told")
    asked = []

    def unheard(route):
        asked.append(1)
        if len(asked) == 1:
            route.fetch()
        if len(asked) == 1 or then == "lost again":
            route.abort("connectionreset")
        else:
            route.fulfill(status=403, json={"detail": "Not for you."})
    w.page.route(re.compile(rf"/files/{fid}/carried"), unheard)
    w.staged(src, fid, "move", dst)
    row = _row(w.page, name)
    why = "Not for you." if then == "refused" else "The connection was lost."
    expect(row).to_contain_text(f'Copied. It is not known whether it was removed from "{src_name}". {why}',
                                timeout=90000)
    assert w.rows(src) == [] and len(w.rows(dst)) == 1


@pytest.mark.parametrize("answer", ["late", "lost"])
def test_a_move_cancelled_while_its_copy_is_being_stored_leaves_the_original(w, answer):
    """Cancel and the storing crossed: the copy stands. Mutations: the original removed all the same, though the person
    took the move back; the row gone with nothing said about the two files: caught."""
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    name = unique("crossed") + ".bin"
    fid = w.put(src, name, os.urandom(MIB))
    held = []
    complete = re.compile(r"/uploads/[^/]+/complete$")
    w.page.route(complete, lambda route: held.append((route, route.fetch())))
    w.staged(src, fid, "move", dst)
    w.until(lambda: held, "the copy stored", tries=120)
    row = _row(w.page, name)
    row.get_by_role("button", name="Cancel").click()
    expect(row).to_contain_text("Cancelling")
    w.page.wait_for_timeout(1000)
    ((route, stored),) = held
    route.fulfill(response=stored) if answer == "late" else route.abort("connectionreset")
    expect(row).to_contain_text(f'Copied before you cancelled, so it was not removed from "{src_name}".', timeout=20000)
    assert [r["id"] for r in w.rows(src)] == [fid] and len(w.rows(dst)) == 1
    row.get_by_role("button", name="Remove the original").click()
    w.until(lambda: w.rows(src) == [], "the original gone", tries=60)
    assert w.said(fid) == ["file_copy:success", "file_move:success"]


@pytest.mark.parametrize("first", ["the refusal", "the copy"])
def test_a_cancel_that_failed_still_takes_the_move_back(w, first):
    """The cancel got no answer, and the copy was stored. Mutations: the cancel forgotten with its answer: the original
    is removed; the row that says where both files are written over by "could not be cancelled"."""
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    name = unique("unsure") + ".bin"
    fid = w.put(src, name, os.urandom(MIB))
    storing, cancelling = [], []
    w.page.route(re.compile(r"/uploads/[^/]+/complete$"),
                 lambda route: storing.append((route, route.fetch())))
    w.page.route(re.compile(r"/uploads/[^/]+$"), lambda route: cancelling.append(route)
                 if route.request.method == "DELETE" else route.continue_())
    w.staged(src, fid, "move", dst)
    w.until(lambda: storing, "the copy stored", tries=120)
    row = _row(w.page, name)
    row.get_by_role("button", name="Cancel").click()
    w.until(lambda: cancelling, "the cancel sent")
    ((route, stored),) = storing
    says = f'Copied before you cancelled, so it was not removed from "{src_name}".'
    if first == "the refusal":
        cancelling[0].abort("connectionreset")
        expect(row).to_contain_text("The copy could not be cancelled just now. Try again.")
        route.fulfill(response=stored)
        expect(row).to_contain_text(says, timeout=20000)
    else:
        route.fulfill(response=stored)
        expect(row).to_contain_text(says, timeout=20000)
        cancelling[0].abort("connectionreset")
    w.page.wait_for_timeout(1500)
    expect(row).to_contain_text(says)
    assert [r["id"] for r in w.rows(src)] == [fid] and len(w.rows(dst)) == 1
    row.get_by_role("button", name="Remove the original").click()
    w.until(lambda: w.rows(src) == [], "the original gone", tries=60)


@pytest.mark.parametrize("action", ["copy", "move"])
@pytest.mark.parametrize("answer", ["late", "lost"])
def test_a_copy_that_was_stored_in_an_ordinary_vault_after_a_cancel_is_named(w, action, answer):
    """Its administrators can read it, so the row says where it is, and so does the activity. Mutations: a copy's row
    gone as if it were done; which file it is, as the server names it, not looked at: nothing in the activity, and no
    way to remove the original."""
    src = w.sealed()
    dst, dst_name = w.ordinary()
    _open_vault(w.page, src)
    name = unique("stays") + ".bin"
    fid = w.put(src, name, os.urandom(MIB))
    held = []
    w.page.route(re.compile(r"/uploads/[^/]+/complete$"), lambda route: held.append((route, route.fetch())))
    w.staged(src, fid, action, dst)
    w.page.locator("#confirm-modal .btn-primary, #confirm-modal .btn-danger").first.click()
    w.until(lambda: held, "the copy stored", tries=120)
    row = _row(w.page, name)
    row.get_by_role("button", name="Cancel").click()
    w.page.wait_for_timeout(1000)
    ((route, stored),) = held
    route.fulfill(response=stored) if answer == "late" else route.abort("connectionreset")
    expect(row).to_contain_text("Copied before you cancelled", timeout=20000)
    w.until(lambda: w.said(fid) == ["file_leaving_zero_knowledge:authorized", "file_copied_to_ordinary:success"],
            "the activity", tries=20)
    assert [r["id"] for r in w.rows(src)] == [fid] and len(w.rows(dst)) == 1
    remove = row.get_by_role("button", name="Remove the original")
    if action == "copy":
        expect(row).to_contain_text(f'The copy is in "{dst_name}". Delete it there if you do not want it.')
        w.page.wait_for_timeout(5000)
        expect(row).to_be_visible()
        expect(remove).to_have_count(0)
    else:
        remove.click()
        w.until(lambda: w.rows(src) == [], "the original gone", tries=60)


def test_a_file_whose_name_is_hidden_is_not_taken_anywhere(w):
    """The list shows a line in place of a name that the person's key does not open. Mutation: carried all the same: the copy is
    called what the list said, and with the original its name is gone for good."""
    src = w.sealed()
    dst, _name = w.ordinary()
    _open_vault(w.page, src)
    page, name = w.page, unique("named") + ".txt"
    fid = w.put(src, name, b"with a name")
    _psql(f"UPDATE files SET enc_name = (SELECT enc_name FROM vaults WHERE id = '{src}') "
          f"WHERE id = '{uuid.UUID(fid)}'")
    page.evaluate("() => loadVaultFiles()")
    shown = page.locator(f'{FILES}[data-file-id="{fid}"]')
    expect(shown).to_contain_text("Encrypted name")
    page.click(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="share-in-vault"]')
    expect(page.get_by_text("The name of this file is hidden while its vault is locked.").first).to_be_visible()
    expect(page.locator("#create-vault-modal")).to_be_hidden()
    page.locator(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="more"]').first.click()
    page.locator('#file-context-menu button[data-action="move-file"]').click()
    _open_vault(page, dst)
    page.locator("#copied-items-btn").click()
    expect(page.locator(".ci-item-refused")).to_have_text(
        "Not into this vault: its name was hidden when you picked it. Unlock its vault, then pick it again.")
    page.locator("#ci-select-all").check()
    expect(page.locator("#ci-action-buttons button", has_text="Move")).to_be_disabled()
    assert w.rows(dst) == [] and [r["id"] for r in w.rows(src)] == [fid]


def test_the_question_comes_before_anything_of_the_same_paste(w):
    """An ordinary file and one of a zero-knowledge vault pasted together. Mutation: the ordinary ones first: the
    question comes minutes later, over whatever the person does by then."""
    plain, _name = w.ordinary()
    src = w.sealed()
    dst, _name = w.ordinary()
    page = w.page
    _open_vault(page, plain)
    easy = w.put(plain, unique("easy") + ".txt", b"the server copies this one")
    _open_vault(page, src)
    hers = w.put(src, unique("sealed") + ".txt", b"and the browser this one")
    for vid, fid in ((plain, easy), (src, hers)):
        _open_vault(page, vid)
        page.locator(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="more"]').first.click()
        page.locator('#file-context-menu button[data-action="copy-file"]').click()
    _open_vault(page, dst)
    w.press("copy")
    modal = page.locator("#confirm-modal")
    expect(modal).to_contain_text("will be able to see this file", timeout=10000)
    page.wait_for_timeout(1500)
    assert w.rows(dst) == []
    modal.get_by_role("button", name="Cancel").click()
    new = w.arrived(dst)
    page.wait_for_timeout(1500)
    (row,) = w.rows(dst)
    assert row["id"] == new and row["name"].startswith("easy") and w.said(hers) == []


def test_a_password_changed_meanwhile_is_named_and_not_tried_over_and_over(w):
    """The row says so, and its button asks for the password and removes the original. Mutations: any refusal without a
    number taken for a lost line: four tries, and "The connection was lost."; the button not asking."""
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    name = unique("word") + ".txt"
    fid = w.put(src, name, b"kept")
    held, asked = [], []
    step = re.compile(rf"/files/{fid}/carried")
    w.page.on("request", lambda r: asked.append(_opens(r)) if step.search(r.url) else None)
    w.page.route(step, lambda route: held.append(route) if not held else route.continue_())
    w.staged(src, fid, "move", dst)
    w.until(lambda: held, "the last step")
    with _passwords(w, {src: "the-first-word-1"}):
        held[0].continue_()
        expect(_row(w.page, name)).to_contain_text(
            f'Copied, but not removed from "{src_name}". The password of a vault is needed again. Press Remove '
            'the original, and you are asked for it.', timeout=20000)
        w.page.wait_for_timeout(1500)
        expect(w.page.locator(ASKS)).to_be_hidden()            # nobody pressed anything: no question out of nowhere
        there = f"SELECT count(*) FROM files WHERE id = '{uuid.UUID(fid)}'"
        assert asked == [(None, None)] and _psql(there) == "1"
        _row(w.page, name).get_by_role("button", name="Remove the original").click()
        _answer(w.page, src_name, "the-first-word-1")
        w.until(lambda: _psql(there) == "0", "the original gone")
    assert asked == [(None, None), (None, None), ("receipt", None)]


def test_reading_goes_on_with_a_session_that_another_tab_renewed(w):
    """Uploads did; a copy stopped until Resume was pressed. Mutation: the refused read final."""
    src, _name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    body = os.urandom(MIB)
    fid = w.put(src, unique("renewed") + ".bin", body)
    asked = []

    def spent(route):
        asked.append(1)
        if len(asked) == 1:
            route.fulfill(status=401, json={"detail": "Session is no longer valid"})
        else:
            route.continue_()
    w.page.route(re.compile(rf"/files/{fid}/download"), spent)
    w.page.evaluate("() => { SessionWatch.carriesOn = async () => true; }")
    w.staged(src, fid, "copy", dst)
    new = w.arrived(dst)
    assert len(asked) == 2
    w.page.unroute(re.compile(rf"/files/{fid}/download"))
    assert w.read(dst, new) == _sum(body)


def test_a_copy_paused_and_one_whose_vault_changed_its_key_are_whole(w):
    """Paused in the middle of being read, and then told by the server, at the end, that the vault got another key: it
    is sealed and sent again from the start. Mutation: the row given up as one the person has to pick again."""
    src, _name = w.ordinary()
    dst = w.sealed()
    _open_vault(w.page, src)
    body, name = os.urandom(20 * MIB + 9), unique("again") + ".bin"
    fid = w.put(src, name, body)
    held, ended = [], []
    reads = re.compile(rf"/files/{fid}/download")
    w.page.route(reads, lambda route: held.append(route) if len(held) == 1 else (held.append(None), route.continue_()))

    def other_key(route):
        ended.append(1)
        if len(ended) == 1:
            route.fulfill(status=409, json={"detail": {"code": "stale_zk_epoch", "message": "The key changed."}})
        else:
            route.continue_()
    w.page.route(re.compile(r"/uploads/[^/]+/complete$"), other_key)
    w.staged(src, fid, "copy", dst)
    w.until(lambda: len(held) == 2, "the second stretch asked for", tries=120)
    row = _row(w.page, name)
    row.get_by_role("button", name="Pause").click()
    held[1].continue_()
    resume = row.get_by_role("button", name="Resume")
    expect(resume).to_be_visible(timeout=20000)
    assert w.rows(dst) == [] and not ended
    resume.click()
    new = w.arrived(dst)
    assert len(ended) == 2
    w.page.unroute(reads)
    assert w.read(dst, new) == _sum(body)


ASKS = "#confirm-modal"


def _opens(request):
    """What the request carries for the vault it comes from, and for the one it goes to."""
    def kind(other):
        assert not request.headers.get(f"x-{other}vault-password"), "a password went with a request"
        given = request.headers.get(f"x-{other}vault-receipt")
        assert given is None or given.startswith("dvv1"), given
        return given and "receipt"
    return kind(""), kind("dest-")


# Every string the page can be led to from its list of uploads and from what it knows of the open vault.
HELD = """(word) => {
    const seen = new Set(), found = [], at = [[uploadManager, 'uploads'], [state, 'state']];
    while (at.length) {
        const [it, path] = at.pop();
        if (typeof it === 'string') { if (it.includes(word)) found.push(path); continue; }
        if (!it || typeof it !== 'object' || it instanceof Node || seen.has(it)) continue;
        seen.add(it);
        const parts = it instanceof Map ? [...it] : it instanceof Set ? [...it].map((v, n) => [n, v])
            : ArrayBuffer.isView(it) ? [] : Object.keys(it).map((k) => [k, it[k]]);
        for (const [k, v] of parts) at.push([v, `${path}.${String(k)}`]);
    }
    return found;
}"""


def _answer(page, vault_name, word):
    """The question for that vault's password, answered; None: Cancel."""
    expect(page.locator(ASKS)).to_contain_text(f'Password of "{vault_name}"', timeout=20000)
    if word is None:
        page.locator(ASKS).get_by_role("button", name="Cancel").click()
    else:
        page.fill("#confirm-modal-input", word)
        page.locator(ASKS).get_by_role("button", name="Go on").click()


@contextlib.contextmanager
def _passwords(w, words):
    """The vaults of ``words`` get these passwords, behind the page's back, and lose them at the end."""
    like = {vid: w.client.create_vault(name=unique("lock"), password=word)["id"] for vid, word in words.items()}
    try:
        for vid, other in like.items():
            _psql(f"UPDATE vaults SET password_hash = (SELECT password_hash FROM vaults WHERE id = '{other}') "
                  f"WHERE id = '{vid}'")
        yield
    finally:
        for vid, other in like.items():
            _psql(f"UPDATE vaults SET password_hash = NULL WHERE id = '{vid}'")
            w.client.delete_vault(other, words[vid])


def _stage(w, src, fids, action):
    _open_vault(w.page, src)
    for fid in fids:
        w.page.locator(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="more"]').first.click()
        w.page.locator(f'#file-context-menu button[data-action="{action}-file"]').click()


def test_two_vaults_whose_passwords_are_not_known_both_ask_and_the_move_goes_on(w):
    """One question for each vault, and then the move goes on by itself. What was typed for the vault that is not open
    is kept nowhere. Mutations: the refusal of either taken for the end; the wrong vault named; the password kept."""
    page = w.page
    src, src_name = w.ordinary()
    dst = w.sealed()
    dst_name = w.client.get(f"/vaults/{dst}").json()["name"]
    _open_vault(page, src)
    body = os.urandom(MIB + 5)
    fid = w.put(src, unique("asked") + ".bin", body)
    _stage(w, src, [fid], "move")
    _open_vault(page, dst)
    w.choose()                       # now: once the page hears of the new password it covers the vault, and this list
    with _passwords(w, {src: "the-first-word-1", dst: "the-second-word-2"}):
        w.go("move")
        _answer(page, src_name, "the-first-word-1")
        _answer(page, dst_name, "the-second-word-2")
        w.until(lambda: w.said(fid) == ["file_move:success"], "the original gone", tries=120)
        assert "the-first-word-1" not in page.evaluate("() => JSON.stringify([{...sessionStorage}, {...localStorage}])")
        expect(page.locator("#vault-covered")).to_be_hidden()
    (new,) = w.rows(dst)
    assert w.rows(src) == [] and w.read(dst, new["id"]) == _sum(body)


def test_a_password_that_is_not_given_leaves_the_files_and_a_wrong_one_is_asked_again(w):
    """Two files of one vault: one question. Cancel, and both stay where they are and are still there to be pasted.
    Mutations: asked for each file; the first refusal the last; asked without an end."""
    page = w.page
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(page, src)
    fids = [w.put(src, unique(f"stay{n}") + ".txt", b"here") for n in (1, 2)]
    _stage(w, src, fids, "move")
    _open_vault(page, dst)
    with _passwords(w, {src: "the-first-word-1"}):
        w.press("move")
        _answer(page, src_name, None)
        expect(page.get_by_text("Could not paste 2").first).to_contain_text(
            f'The password of "{src_name}" was not given, so the file was left where it is.', timeout=10000)
        page.wait_for_timeout(1000)
        expect(page.locator(ASKS)).to_be_hidden()
        assert _psql(f"SELECT count(*) FROM files WHERE vault_id = '{src}'") == "2" and w.rows(dst) == []

        page.keyboard.press("Escape")
        w.press("move")
        _answer(page, src_name, "not-this-one")
        expect(page.locator("#confirm-modal-problem")).to_have_text("That is not the password of this vault.",
                                                                    timeout=10000)
        _answer(page, src_name, "the-first-word-1")
        w.until(lambda: len(w.rows(dst)) == 2, "both moved", tries=120)
        w.until(lambda: _psql(f"SELECT count(*) FROM files WHERE vault_id = '{src}'") == "0", "both originals gone")
        expect(page.locator(ASKS)).to_be_hidden()


def test_no_password_is_asked_for_over_another_window(w):
    """The person began something else meanwhile. Mutation: the question opened all the same, over what they were
    writing: caught."""
    page = w.page
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(page, src)
    fid = w.put(src, unique("busy") + ".txt", b"here")
    _stage(w, src, [fid], "copy")
    _open_vault(page, dst)
    held = []
    page.route(re.compile(rf"/files/{fid}/carry$"), lambda route: held.append(route))
    w.choose()
    with _passwords(w, {src: "the-first-word-1"}):
        w.go("copy")
        w.until(lambda: held, "the first step")
        page.evaluate("() => document.getElementById('create-vault-modal').classList.add('active')")
        held[0].continue_()
        expect(page.get_by_text("Could not paste 1").first).to_contain_text(
            f'Another window was open when the password of "{src_name}" was needed. Try again.', timeout=10000)
        expect(page.locator(ASKS)).to_be_hidden()
        expect(page.locator("#create-vault-modal")).to_be_visible()
    assert w.rows(dst) == []


def test_three_wrong_passwords_are_enough(w):
    """The server refuses everybody who was wrong five times, the right one included. Mutation: asked without an end."""
    page = w.page
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(page, src)
    fid = w.put(src, unique("wrong") + ".txt", b"here")
    _stage(w, src, [fid], "copy")
    _open_vault(page, dst)
    with _passwords(w, {src: "the-first-word-1"}):
        w.press("copy")
        for n in range(3):
            if n:
                expect(page.locator("#confirm-modal-problem")).to_be_visible(timeout=10000)
            _answer(page, src_name, f"not-this-{n}")
            expect(page.locator(ASKS)).to_be_hidden() if n == 2 else page.wait_for_timeout(300)
        expect(page.get_by_text("Could not paste 1").first).to_contain_text(
            f'That was not the password of "{src_name}"', timeout=10000)
        assert w.rows(dst) == []


@pytest.mark.parametrize("before", [None, "the-word-before-1"], ids=["it had none", "it had another"])
def test_a_password_changed_while_a_file_is_read_is_asked_for_when_resume_is_pressed(w, before):
    """Mutations: Resume reading again without it: refused again, and nowhere to type it; the password kept beside the
    file, or sent with a request."""
    page = w.page
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(page, src)
    body, name = os.urandom(MIB), unique("reread") + ".bin"
    fid = w.put(src, name, body)
    _stage(w, src, [fid], "copy")
    _open_vault(page, dst)
    w.choose()
    held, sent = [], []
    reads = re.compile(rf"/files/{fid}/download")
    page.on("request", lambda r: sent.append(_opens(r)[0]) if reads.search(r.url) else None)
    page.route(reads, lambda route: held.append(route) if not held else route.continue_())
    with _passwords(w, {src: before} if before else {}):
        w.go("copy")
        if before:
            _answer(page, src_name, before)
        w.until(lambda: held, "the file asked for")
        assert page.evaluate(HELD, before or "no such word") == []
        with _passwords(w, {src: "the-new-word-2"}):
            held[0].continue_()
            row = _row(page, name)
            expect(row).to_contain_text("was changed. Press Resume, and you are asked for it.", timeout=20000)
            expect(page.locator(ASKS)).to_be_hidden()
            row.get_by_role("button", name="Resume").click()
            _answer(page, src_name, "the-new-word-2")
            new = w.arrived(dst)
            assert page.evaluate(HELD, "the-new-word-2") == []
    assert sent == [before and "receipt", "receipt"]
    page.unroute(reads)
    assert w.read(dst, new) == _sum(body)


# What the vault says once the time of a receipt is over.
OVER = {"detail": "Vault password is required", "reason": "latest_end", "hours": 12}


@pytest.mark.parametrize("step", ["carry", "download", "carried"])
def test_a_password_that_was_given_too_long_ago_is_asked_for_again_and_is_not_called_wrong(w, step):
    """At the first step of a move, while the file is read, and at the last. Mutations: said to be wrong, or changed;
    the move given up; what was refused sent again."""
    page = w.page
    src, src_name = w.ordinary()
    dst = w.sealed()
    _open_vault(page, src)
    body, name = os.urandom(MIB), unique("late") + ".bin"
    fid = w.put(src, name, body)
    _stage(w, src, [fid], "move")
    _open_vault(page, dst)
    refused = []

    def over(route):
        given = route.request.headers.get("x-vault-receipt")
        if given and (not refused or given in refused):
            refused.append(given)
            route.fulfill(status=401, json={**OVER, "vault_id": src})
        else:
            route.continue_()
    with _passwords(w, {src: "the-first-word-1"}):
        w.press("move")
        page.route(re.compile(rf"/files/{fid}/{step}$"), over)
        _answer(page, src_name, "the-first-word-1")
        w.until(lambda: refused, "the refusal")
        if step != "carry":
            row = _row(page, name)
            expect(row).to_contain_text("is needed again. Press " + ("Resume" if step == "download" else "Remove the"),
                                        timeout=20000)
            expect(page.locator(ASKS)).to_be_hidden()
            row.get_by_role("button", name="Resume" if step == "download" else "Remove the original").click()
        expect(page.locator(ASKS)).to_contain_text(f'Password of "{src_name}"', timeout=20000)
        expect(page.locator("#confirm-modal-problem")).to_be_hidden()
        page.wait_for_timeout(1100)             # a receipt given in the same second as another is the same one
        _answer(page, src_name, "the-first-word-1")
        w.until(lambda: w.said(fid) == ["file_move:success"], "the original gone", tries=120)
        assert len(refused) == 1
    (new,) = w.rows(dst)
    assert w.read(dst, new["id"]) == _sum(body)


def test_two_vaults_that_each_have_a_password_both_get_their_own(w):
    """Every request of the move carries what the vaults ask for. Mutation: the password of either left out of what is
    asked before, or after, or of a read: refused by the server."""
    page = w.page
    src, _name = w.ordinary()
    dst, lock = w.sealed(), w.client.create_vault(name=unique("lock"), password="the-second-word-2")["id"]
    first = w.client.create_vault(name=unique("lock"), password="the-first-word-1")["id"]
    _open_vault(page, src)
    body = os.urandom(MIB + 3)
    fid = w.put(src, unique("both") + ".bin", body)
    try:
        for vid, like in ((src, first), (dst, lock)):
            _psql(f"UPDATE vaults SET password_hash = (SELECT password_hash FROM vaults WHERE id = '{like}') "
                  f"WHERE id = '{vid}'")
        words = {src: "the-first-word-1", dst: "the-second-word-2"}
        for vid, word in words.items():                     # as after opening each: the tab has a receipt for it
            page.evaluate("async ([id, word]) => { await vaultKeyFrom(id, { password: word }); }", [vid, word])
        page.click('.sidebar-item[data-section="vaults"]')
        page.evaluate("() => loadVaults()")                 # the page hears that they have one
        sent = []
        steps = re.compile(rf"/files/{fid}/(carry|carried|download)$")
        page.on("request", lambda r: sent.append((steps.search(r.url).group(1), *_opens(r)))
                if steps.search(r.url) else None)
        w.staged(src, fid, "move", dst)
        w.until(lambda: w.said(fid) == ["file_move:success"], "the original gone", tries=120)
        both = ("receipt", "receipt")
        assert [said for said in sent if said[0] != "download"] == [("carry", *both), ("carried", *both)], sent
        assert {said[1:] for said in sent if said[0] == "download"} == {("receipt", None)}
        assert _psql(f"SELECT count(*) FROM files WHERE vault_id = '{dst}'") == "1"
    finally:
        _psql(f"UPDATE vaults SET password_hash = NULL WHERE id IN ('{src}', '{dst}')")
        w.client.delete_vault(lock, "the-second-word-2")
        w.client.delete_vault(first, "the-first-word-1")
