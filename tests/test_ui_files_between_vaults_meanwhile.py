"""UI: what becomes of a file that is copied or moved where a zero-knowledge vault is on either side when something
happens to it, or to one of the vaults, meanwhile (static/js/between-vaults.js): it gets another name, a vault is
deleted, the setting changes, the file is damaged or exchanged, the vaults are locked, there is no room. In a real
browser against a running vault.
"""
from __future__ import annotations

import os
import re
import subprocess

import pytest
from playwright.sync_api import expect

from conftest import personal, unique
from test_ui_files_between_vaults import FILES, MIB, _row, changed, w  # noqa: F401 (w is a fixture)
from test_ui_zk_key_proof import PASSPHRASE, _psql, zk  # noqa: F401
from test_ui_zk_rekey_notice import _open_vault

pytestmark = pytest.mark.ui
_API = os.environ.get("VAULT_API_CONTAINER", "vault-api")
WAYS = ["ordinary to sealed", "sealed to sealed", "sealed to ordinary"]


def _vaults(w, way):
    """The ids of the two vaults of ``way``."""
    return [w.sealed() if kind == "sealed" else w.ordinary()[0] for kind in way.split(" to ")]


def _pick(page, fid, action):
    page.locator(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="more"]').first.click()
    page.locator(f'#file-context-menu button[data-action="{action}"]').click()


def _go_on(page):
    """Yes to the question before a file leaves a zero-knowledge vault."""
    page.locator("#confirm-modal").get_by_role("button", name=re.compile("anyway$")).click()


def _held(page, step):
    """The requests of this step of the copy, each kept until it is let go."""
    held = []
    page.route(re.compile(step), lambda route: held.append(route))
    return held


def _shown(w, vault):
    _open_vault(w.page, vault)
    names = w.page.locator(FILES)
    expect(names.first).to_be_visible(timeout=20000)
    return names.all_inner_texts()


@pytest.mark.parametrize("way", WAYS)
def test_a_name_given_after_cut_arrives_with_the_file(w, way):
    """In the same list, before the paste. Mutation: the copy named as when it was picked: the new name is gone with
    the original, caught."""
    src, dst = _vaults(w, way)
    page = w.page
    _open_vault(page, src)
    old, new = unique("draft"), unique("signed")
    fid = w.put(src, f"{old}.txt", b"the text")
    _pick(page, fid, "move-file")
    _pick(page, fid, "rename-file")
    page.fill("#rename-name-input", new)
    page.keyboard.press("Enter")
    expect(page.locator(f'{FILES}[data-file-id="{fid}"]')).to_contain_text(new, timeout=20000)
    _open_vault(page, dst)
    w.press("move")
    if way.endswith("ordinary"):
        _go_on(page)
    w.until(lambda: w.rows(src) == [], "the original gone", tries=120)
    (shown,) = _shown(w, dst)
    assert new in shown and old not in shown


def test_a_file_renamed_while_it_is_copied_stays_with_its_new_name(w):
    """Mutation: the mark of the name not sent back: the original goes with its new name, caught."""
    src, dst = _vaults(w, WAYS[0])
    page = w.page
    _open_vault(page, src)
    name, new = unique("draft") + ".txt", unique("signed") + ".txt"
    fid = w.put(src, name, b"the text")
    held = _held(page, r"/uploads/[^/]+/complete$")
    w.staged(src, fid, "move", dst)
    w.until(lambda: held, "the end of the copy", tries=120)
    w.client.put(f"/vaults/{src}/files/{fid}/rename", json={"new_name": new}).raise_for_status()
    held[0].continue_()
    row = _row(page, name)
    expect(row).to_contain_text("It was renamed while it was being copied, so nothing was removed. Both are still "
                                "there.", timeout=20000)
    expect(row).not_to_contain_text("Copied, but")
    expect(row.get_by_role("button", name="Remove the original")).to_have_count(0)
    assert [(r["id"], r["name"]) for r in w.rows(src)] == [(fid, new)] and len(w.rows(dst)) == 1


@pytest.mark.parametrize("which", ["source", "destination", "both"])
def test_a_vault_deleted_at_the_last_moment_is_said_as_it_is(w, which):
    """Mutations: both said as "not removed": where the copy went with its vault, a person is told that the only file
    left is a leftover; only the first looked at where both went: "Copied.", caught."""
    src, src_name = w.ordinary()
    dst = w.sealed()
    page = w.page
    _open_vault(page, src)
    name = unique("vaultgone") + ".txt"
    fid = w.put(src, name, b"where am I")
    held = _held(page, r"/carried$")
    w.staged(src, fid, "move", dst)
    w.until(lambda: held, "the copy stored", tries=120)
    for vault in {"source": [src], "destination": [dst], "both": [src, dst]}[which]:
        w.client.delete_vault(vault)
    held[0].continue_()
    row = _row(page, name)
    expect(row).to_contain_text(
        f'Copied. "{src_name}" was deleted meanwhile, and the original with it.' if which == "source" else
        "Neither the original nor the copy is there any more." if which == "both" else
        "The copy is not in the vault it went to any more, so nothing was removed. The file is still where it was.",
        timeout=20000)
    expect(row).not_to_contain_text("not removed from")
    expect(row.get_by_role("button", name="Remove the original")).to_have_count(0)
    if which != "both":
        assert len(w.rows(dst if which == "source" else src)) == 1


def test_a_move_that_is_forbidden_meanwhile_offers_no_second_press_and_no_other_move(w, admin):
    """Mutations: "Remove the original" offered, which can only be refused again; the list going on for a minute as if
    files might still leave: caught."""
    src = w.sealed()
    dst, _name = w.ordinary()
    page = w.page
    _open_vault(page, src)
    first, second = unique("first") + ".txt", unique("second") + ".txt"
    fid, other = w.put(src, first, b"on its way"), w.put(src, second, b"not yet")
    held = _held(page, r"/uploads/[^/]+/complete$")
    w.staged(src, fid, "move", dst)
    _go_on(page)
    w.until(lambda: held, "the end of the copy", tries=120)
    _open_vault(page, src)
    _pick(page, other, "move-file")
    _open_vault(page, dst)
    w.choose()
    move = page.locator("#ci-action-buttons button", has_text="Move")
    expect(move).to_be_enabled()
    with changed(admin, "zero_knowledge_files_may_leave", False):
        held[0].continue_()
        row = _row(page, first)
        expect(row).to_contain_text("Copied, but not removed from", timeout=20000)
        expect(row).to_contain_text("An administrator decided this.")
        expect(row.get_by_role("button", name="Remove the original")).to_have_count(0)
        expect(move).to_be_disabled()
    assert {r["id"] for r in w.rows(src)} == {fid, other}


def test_a_copy_whose_last_step_is_refused_says_where_it_is(w, admin):
    """Mutation: the refusal passed over, as a lost answer is: the person is told that all is well: caught."""
    src = w.sealed()
    dst, dst_name = w.ordinary()
    page = w.page
    _open_vault(page, src)
    name = unique("left") + ".txt"
    fid = w.put(src, name, b"for its people only")
    held = _held(page, r"/uploads/[^/]+/complete$")
    w.staged(src, fid, "copy", dst)
    _go_on(page)
    w.until(lambda: held, "the end of the copy", tries=120)
    with changed(admin, "zero_knowledge_files_may_leave", False):
        held[0].continue_()
        expect(_row(page, name)).to_contain_text(
            f'Copied into "{dst_name}". Files of a zero-knowledge vault may not be copied or moved to an ordinary '
            "vault. An administrator decided this. Delete the copy there if it should not stay.", timeout=20000)
    assert len(w.rows(dst)) == 1 and [r["id"] for r in w.rows(src)] == [fid]


def test_what_ends_with_a_move_is_asked_about_before_it(w):
    """Mutations: no question; Cancel taken for yes; asked before a copy, with which nothing ends: caught."""
    src, dst = _vaults(w, WAYS[0])
    page = w.page
    _open_vault(page, src)
    dated, plain = unique("dated") + ".txt", unique("plain") + ".txt"
    first, second = w.put(src, dated, b"with an end date"), w.put(src, plain, b"without")
    _psql(f"UPDATE files SET expires_at = now() + interval '1 day' WHERE id = '{first}'")
    modal = page.locator("#confirm-modal")
    elsewhere = w.sealed()
    w.staged(src, first, "copy", elsewhere)
    w.arrived(elsewhere)
    expect(modal).to_be_hidden()

    page.evaluate("() => { state.moveCopyClip = []; updateCopiedItemsButton(); }")
    _open_vault(page, src)
    _pick(page, second, "move-file")
    w.staged(src, first, "move", dst)
    expect(modal).to_contain_text("Move this file?", timeout=20000)
    expect(modal).to_contain_text(f'"{dated}" is set to be deleted on a date. That ends with the move.')
    modal.get_by_role("button", name="Cancel").click()
    w.until(lambda: [r["id"] for r in w.rows(src)] == [first], "the other one moved", tries=120)
    read = f"SELECT count(*) FROM audit_logs WHERE resource_id = '{first}' AND action = 'file_download'"
    assert _psql(read) == "1", "the copy before; nobody read it for the move"
    page.wait_for_timeout(1500)
    assert len(w.rows(dst)) == 1 and w.said(first)[-1] == "file_copy:success"

    w.press("move")
    modal.get_by_role("button", name="Move it").click(timeout=20000)
    w.until(lambda: w.rows(src) == [], "it moved", tries=120)
    assert len(w.rows(dst)) == 2 and _psql(read) == "2"


@pytest.mark.parametrize("how", ["lock", "left alone"])
def test_names_go_from_copied_items_when_the_vaults_are_locked_and_come_back_with_the_key(w, how):
    """Mutations: the names left there at either way of locking, on the page or in its memory; not read again once the
    key is open; the copy called what is shown meanwhile: caught."""
    src, dst = w.sealed(), w.sealed()
    page = w.page
    _open_vault(page, src)
    name = unique("private-name") + ".txt"
    fid = w.put(src, name, b"x")
    # What the server calls the vault is another word than its name, which only its people can read.
    _psql(f"UPDATE vaults SET name = 'the-label' WHERE id = '{src}'")
    page.click('.sidebar-item[data-section="vaults"]')
    _open_vault(page, src)
    _pick(page, fid, "copy-file")
    page.locator("#copied-items-btn").click()
    panel = page.locator("#copied-items-panel")
    expect(panel).to_contain_text(name)
    place = panel.locator(".ci-item-loc").text_content().split(" · ")[0]
    assert place and place != "the-label"
    page.evaluate("(how) => how === 'lock' ? zkLockAllVaults() : zkIdleLock()", how)
    expect(panel).to_contain_text("Encrypted name")
    expect(panel).not_to_contain_text(name)
    staged = page.evaluate("() => JSON.stringify(state.moveCopyClip)")
    assert name not in staged and place not in staged
    page.evaluate("() => closeCopiedItems()")
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{dst}"]')
    page.fill("#confirm-modal-input", PASSPHRASE)
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator("#confirm-modal")).to_be_hidden()
    page.wait_for_function("(name) => state.moveCopyClip[0].name === name", arg=name, timeout=10000)
    page.locator("#copied-items-btn").click()
    expect(panel.locator(".ci-item-name")).to_have_text(name)
    expect(panel.locator(".ci-item-loc")).to_have_text(place)
    page.evaluate("() => closeCopiedItems()")
    w.press("copy")
    w.arrived(dst)
    (shown,) = _shown(w, dst)
    assert name in shown


@pytest.mark.parametrize("window", ["none", "Paste and Move", "Move this file?"])
def test_no_window_and_no_closed_list_keeps_a_name_after_a_lock(w, window):
    """What stood open over the lock goes, as a no, and what is out of sight is empty too. Mutations: the list drawn
    only where it is open; either window left: caught."""
    src, dst = w.sealed(), w.sealed()
    page = w.page
    _open_vault(page, src)
    names = [unique("private-one") + ".txt", unique("private-two") + ".txt"]
    fids = [w.put(src, name, b"x") for name in names]
    _pick(page, fids[0], "move-file")
    if window == "Move this file?":
        _psql(f"UPDATE files SET expires_at = now() + interval '1 day' WHERE id = '{fids[0]}'")
    else:
        _pick(page, fids[1], "copy-file")
    _open_vault(page, dst)
    w.choose()
    if window == "none":
        page.evaluate("() => closeCopiedItems()")
    elif window == "Paste and Move":
        page.locator("#ci-action-buttons button", has_text="Paste/Move").click()
        expect(page.locator("#ci-mixed-modal")).to_contain_text(names[0])
    else:
        w.go("move")
        expect(page.locator("#confirm-modal")).to_contain_text(names[0], timeout=20000)
    page.evaluate("() => zkLockAllVaults()")
    expect(page.locator("#ci-mixed-modal")).to_be_hidden()
    expect(page.locator("#confirm-modal")).to_be_hidden()
    held = page.evaluate("""() => ['ci-list', 'ci-mixed-body', 'file-context-menu'].map((id) =>
        document.getElementById(id)).map((el) => el.outerHTML).join(' ')""")
    assert "Encrypted name" in held and not any(name in held for name in names)
    page.wait_for_timeout(1000)
    assert {r["id"] for r in w.rows(src)} == set(fids) and w.rows(dst) == []


def test_a_file_there_is_no_room_for_is_said_to_be_where_it_was(w):
    """Mutation: "File would exceed the vault size limit" alone: nothing says that a move left the original: caught."""
    src = w.sealed()
    dst, dst_name = w.ordinary()
    page = w.page
    _open_vault(page, src)
    name = unique("large") + ".bin"
    fid = w.put(src, name, os.urandom(2 * MIB))
    _psql(f"UPDATE vaults SET size_limit = {MIB} WHERE id = '{dst}'")
    w.staged(src, fid, "move", dst)
    _go_on(page)
    expect(_row(page, name)).to_contain_text(
        f'There is no room for it in "{dst_name}", so it was not moved. The file is still where it was.', timeout=30000)
    assert [r["id"] for r in w.rows(src)] == [fid] and w.rows(dst) == []


def test_the_parts_of_a_copied_file_say_that_they_are(w):
    """So the activity has one row for its reading. Mutation: the page not saying so: a row for each part, caught."""
    src, dst = _vaults(w, WAYS[0])
    page = w.page
    _open_vault(page, src)
    fid = w.put(src, unique("parts") + ".bin", os.urandom(20 * MIB))
    said = []
    page.on("request", lambda r: said.append(r.headers.get("x-carried-file"))
            if f"/files/{fid}/download" in r.url else None)
    w.staged(src, fid, "copy", dst)
    w.arrived(dst)
    assert len(said) >= 3 and set(said) == {"1"}
    rows = f"SELECT count(*) FROM audit_logs WHERE resource_id = '{fid}' AND action LIKE 'file_download%'"
    page.wait_for_timeout(1000)
    assert _psql(rows) == "1"


def test_a_file_damaged_on_the_disk_is_called_that_and_not_a_lost_connection(w):
    """Mutation: tried over and over for two minutes, and then the line is blamed: caught."""
    src, dst = _vaults(w, WAYS[0])
    page = w.page
    _open_vault(page, src)
    name = unique("rotten") + ".bin"
    fid = w.put(src, name, os.urandom(12 * MIB))
    at = _psql(f"SELECT storage_path FROM files WHERE id = '{fid}'").strip()
    spoil = ("import pathlib, sys\n"
             "from app.core.config import settings\n"
             "with open(pathlib.Path(settings.file_storage_path) / sys.argv[1], 'r+b') as f:\n"
             "    f.seek(10 * 1024 * 1024); byte = f.read(1); f.seek(-1, 1); f.write(bytes([byte[0] ^ 1]))\n")
    done = subprocess.run(["docker", "exec", _API, "python3", "-c", spoil, at], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    w.staged(src, fid, "move", dst)
    expect(_row(page, name)).to_contain_text(f'"{name}" is damaged where it is now, so it was not copied.',
                                             timeout=45000)
    assert w.rows(dst) == [] and [r["id"] for r in w.rows(src)] == [fid]


def test_a_move_without_room_for_both_says_that_it_needs_it(w, admin):
    """Mutation: only that the file does not fit: it is stored there already, caught."""
    src, dst = _vaults(w, WAYS[0])
    page = w.page
    _open_vault(page, src)
    name = unique("room") + ".bin"
    fid = w.put(src, name, os.urandom(3 * MIB))
    _psql(f"UPDATE users SET storage_quota_bytes = {4 * MIB} WHERE username = '{w.person['_username']}'")
    admin.put("/settings", json={"storage_counts_stored_bytes": True}).raise_for_status()
    try:
        twice = "A move keeps both until it is through, so it needs room for the file twice."
        w.staged(src, fid, "copy", dst)
        expect(_row(page, name)).to_contain_text("Your storage limit leaves room for", timeout=20000)
        expect(_row(page, name)).not_to_contain_text(twice)
        _row(page, name).get_by_role("button", name=re.compile("Cancel|Dismiss|Remove")).first.click()
        w.staged(src, fid, "move", dst)
        expect(page.locator(".up-row", has_text=twice)).to_be_visible(timeout=20000)
        assert w.rows(dst) == [] and [r["id"] for r in w.rows(src)] == [fid]
    finally:
        if not personal():                              # pinned on there
            admin.put("/settings", json={"storage_counts_stored_bytes": False}).raise_for_status()


@pytest.mark.parametrize("how", ["another length", "another file", "a byte of it", "deleted"])
@pytest.mark.parametrize("way", [WAYS[0], WAYS[2]])
def test_a_file_that_changes_while_it_is_read_arrives_nowhere(w, way, how):
    """Mutations: the whole length that comes with each part not compared; an answer of the whole file taken after a
    part of it: caught. A byte that changed on the way from an ordinary vault nobody can tell, so that is not asked."""
    out = way == WAYS[2]
    if how == "a byte of it" and not out:
        pytest.skip("nothing in the file itself says so")
    src, dst = _vaults(w, way)
    page = w.page
    _open_vault(page, src)
    size = 20 * MIB + 3
    name = unique("changes") + ".bin"
    fid = w.put(src, name, os.urandom(size))
    asked = []

    def answered(route):
        asked.append(route)
        # Out of a zero-knowledge vault the last piece is read after the first stretch, then the next stretch.
        if len(asked) != (3 if out else 2):
            route.continue_()
            return
        if how == "deleted":
            _psql(f"DELETE FROM files WHERE id = '{fid}'")
            route.continue_()
            return
        got = route.fetch()
        heads = {k: v for k, v in got.headers.items() if k.lower() not in ("content-length", "content-encoding")}
        if how == "another length":
            heads["content-range"] = re.sub(r"/(\d+)$", lambda m: f"/{int(m[1]) + 5}", heads["content-range"])
            route.fulfill(status=206, headers=heads, body=got.body())
        elif how == "another file":
            heads.pop("content-range", None)
            route.fulfill(status=200, headers=heads, body=os.urandom(size))
        else:
            body = bytearray(got.body())
            body[len(body) // 2] ^= 1
            route.fulfill(status=206, headers=heads, body=bytes(body))
    page.route(re.compile(rf"/files/{fid}/download"), answered)
    w.staged(src, fid, "move", dst)
    if out:
        _go_on(page)
    says = {"deleted": "is not in its vault any more, so it was not copied.",
            "a byte of it": "is damaged where it is now, so it was not copied."}.get(
        how, "was changed while it was being copied, so it was left where it is.")
    expect(_row(page, name)).to_contain_text(f'"{name}" {says}', timeout=60000)
    assert w.rows(dst) == [] and len(w.rows(src)) == (0 if how == "deleted" else 1)
