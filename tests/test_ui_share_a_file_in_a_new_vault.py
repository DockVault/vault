"""UI: "Share" on a file of a zero-knowledge vault, in a real browser against a running vault (shareInNewVault in
static/js/app.js).

One file of such a vault cannot be opened for a person by itself: what opens it opens the whole vault. So the page
copies the file into a vault of its own and has the person choose who comes in. What is checked is what the other
person has afterwards, in a browser of their own: this file, whole, and nothing else of where it came from.
"""
from __future__ import annotations

import re

import pytest
from playwright.sync_api import expect

from conftest import BASE_URL, host_command, personal, unique
from _ui_encryption_key import set_up_a_key
from test_ui_e2e import _login
from test_ui_files_between_vaults import MIB, READ_BACK, _sum, w  # noqa: F401 (w is a fixture)
from test_ui_zk_key_proof import zk  # noqa: F401 (a fixture)
from test_ui_zk_rekey_notice import _open_vault

pytestmark = pytest.mark.ui

MAKING = "#create-vault-modal"
CHOOSING = "#vault-grant-modal"
# Words of the program, which the windows of this path do not use: they say who can open the file.
PROGRAM = re.compile(r"\b(server|encrypt\w*|keys?|zero-knowledge)\b", re.I)


def _share(w, fid):
    w.page.click(f'tr:has(.file-name[data-file-id="{fid}"]) button[data-action="share-in-vault"]')


def _from_the_host(what, person, *options):
    """``person``'s limits or extras, where they are set from the host and not by an administrator."""
    name = person["_username"]
    code, answer = host_command(what, "--username", name, "--confirm-username", name, *options)
    assert code == 0, answer


def _vaults(client):
    return {row["id"] for row in client.get("/vaults").json()}


def test_the_other_person_opens_the_file_and_nothing_else(w, zk, browser):  # noqa: F811
    """Mutations: the person added to the vault the file is in; the new vault made without the file; the people
    asked for and the copy left out."""
    page = w.page
    other, theirs = zk()
    ctx = browser.new_context(base_url=BASE_URL)
    try:
        page_b = ctx.new_page()
        _login(page_b, other["_username"], other["_password"])
        set_up_a_key(page_b, "the-other-person-1")
        src = w.sealed()
        _open_vault(page, src)
        content = bytes(range(256)) * (4 * 1024) * 3 + b"the end"
        name = unique("offer") + ".final.pdf"
        fid = w.put(src, name, content)
        w.put(src, unique("private") + ".txt", b"not for them")
        had, theirs_before = _vaults(w.client), _vaults(theirs)

        _share(w, fid)
        expect(page.locator(MAKING)).to_be_visible()
        said = page.locator(f"{MAKING} .modal-content").inner_text()
        assert "Share this file" in said and name in said and "stays as it is" in said
        assert not PROGRAM.search(said), said
        assert page.input_value("#vault-name") == name[:-len(".pdf")]
        page.click(f"{MAKING} button[type=submit]")

        expect(page.locator(CHOOSING)).to_be_visible(timeout=20000)
        (new,) = _vaults(w.client) - had
        w.vaults.append(new)
        about = page.locator("#vault-grant-about")
        # True while it is on its way and once it is there: the window may stand open longer than the copy takes.
        expect(about).to_contain_text(f'Choose who can open "{name}". You can add people or')
        assert not PROGRAM.search(about.inner_text())
        page.fill("#vault-grant-search", other["_username"])
        page.check(f'#vault-grant-list input[value="{other["id"]}"]')
        page.click("#vault-grant-confirm")
        expect(page.locator(CHOOSING)).to_be_hidden(timeout=15000)

        copy = w.arrived(new)
        assert {row["id"] for row in w.rows(src)} >= {fid} and len(w.rows(src)) == 2, "the original is not touched"
        assert _vaults(theirs) - theirs_before == {new}, "they see the new vault, and not the one the file came from"
        page_b.reload()
        page_b.click('.sidebar-item[data-section="vaults"]')
        page_b.click(f'.open-vault-btn[data-vault-id="{new}"]')
        page_b.fill("#confirm-modal-input", "the-other-person-1")
        page_b.click("#confirm-modal-confirm-btn")
        row = page_b.locator(f'.file-name[data-file-id="{copy}"]')
        expect(row).to_have_text(re.compile(re.escape(name)), timeout=20000)
        assert page_b.evaluate(READ_BACK, copy) == _sum(content)
    finally:
        ctx.close()


def test_people_are_chosen_while_a_large_file_is_still_on_its_way(w):  # noqa: F811
    """Mutation: the people asked for only once the whole file is copied: minutes of nothing for a large one."""
    page = w.page
    src = w.sealed()
    _open_vault(page, src)
    fid = w.put(src, unique("film") + ".mp4", b"\x07" * (9 * MIB))
    held = []
    page.route(re.compile(rf"/files/{fid}/download"), lambda route: held.append(route))
    had = _vaults(w.client)
    _share(w, fid)
    page.click(f"{MAKING} button[type=submit]")
    expect(page.locator(CHOOSING)).to_be_visible(timeout=20000)
    (new,) = _vaults(w.client) - had
    w.vaults.append(new)
    w.until(lambda: held, "the file being read")
    assert w.rows(new) == []
    page.unroute(re.compile(rf"/files/{fid}/download"))         # lets go of what it held, too
    page.click(f"{CHOOSING} .modal-footer .close-modal-btn")
    w.arrived(new)


def test_a_copy_that_is_refused_is_said_and_nobody_is_asked_for(w):  # noqa: F811
    """Mutation: the failure swallowed: people are added to an empty vault, and nobody knows that the file
    is not there."""
    page = w.page
    src = w.sealed()
    _open_vault(page, src)
    name = unique("no") + ".txt"
    fid = w.put(src, name, b"stays")
    page.route(re.compile(r"/carry$"), lambda route: route.fulfill(status=403, json={"detail": "Not this one."}))
    had = _vaults(w.client)
    _share(w, fid)
    page.click(f"{MAKING} button[type=submit]")
    expect(page.get_by_text(f'The new vault is there, but "{name}" is not in it: Not this one.').first).to_be_visible(
        timeout=20000)
    (new,) = _vaults(w.client) - had
    w.vaults.append(new)
    expect(page.locator(CHOOSING)).to_be_hidden()
    assert w.rows(new) == []


def test_where_no_such_vault_can_be_made_it_says_so_before_anything_is_asked(w, admin):  # noqa: F811
    """Mutation: the answer about the new vault not asked for first: the refusal comes after a name was typed."""
    page = w.page
    src = w.sealed()
    _open_vault(page, src)
    fid = w.put(src, unique("off") + ".txt", b"stays")
    if personal():                          # such vaults are offered there, and each person is given them or not
        _from_the_host("set-entitlements", w.person, "--zero-knowledge", "off")
    else:
        admin.put("/settings", json={"zero_knowledge_enabled": False})
    try:
        _share(w, fid)
        expect(page.get_by_text("a vault of that kind cannot be made here").first).to_be_visible()
        expect(page.locator(MAKING)).to_be_hidden()
    finally:
        if not personal():
            admin.put("/settings", json={"zero_knowledge_enabled": True})


def test_a_person_with_no_vault_left_is_told_before_a_name_is_typed(w, admin):  # noqa: F811
    """Mutation: the limit not looked at: it is said once the name is typed and Continue pressed."""
    page = w.page
    src = w.sealed()
    _open_vault(page, src)
    fid = w.put(src, unique("full") + ".txt", b"stays")
    w.ordinary()                                                      # so there are two at the least
    have = w.client.get("/account/plan").json()["use"]["vaults"]      # those shared with them do not count
    person = f"/users/{w.client.get('/users/me').json()['id']}"

    def may_own(vaults):
        if personal():
            _from_the_host("set-limits", w.person, "--vaults", str(vaults))
        else:
            admin.patch(person, json={"vault_limit": vaults}).raise_for_status()
    may_own(have)
    _share(w, fid)
    whom = "whoever runs this vault" if personal() else "an administrator"
    expect(page.get_by_text(f"you have as many as you may own ({have}). Delete one you no longer need, or ask {whom} "
                            "for more.").first).to_be_visible()
    expect(page.locator(MAKING)).to_be_hidden()
    may_own(have + 1)
    _share(w, fid)
    expect(page.locator(MAKING)).to_be_visible()


def test_a_person_who_never_set_up_is_named_in_plain_words(w, admin):  # noqa: F811
    """Ticked in the window that gives access, and then in the list of people. Mutation: the words of before."""
    page = w.page
    vid = w.sealed()
    other = admin.create_user(username=unique("newone"), role="user")
    try:
        _open_vault(page, vid)
        page.click('[data-vault-tab="permissions"]')
        page.click("#add-permission-btn")
        page.fill("#vault-grant-search", other["_username"])
        row = page.locator("#vault-grant-list .person-row", has_text=other["_username"])
        row.locator("input[type=checkbox]").check()
        expect(row.locator(".grant-key-info")).to_have_text(
            "Has never opened a vault like this. Ask them to sign in once and follow the steps.")
        page.click("#vault-grant-confirm")
        expect(page.locator("tr", has_text=other["_username"]).get_by_text("Has to sign in once")).to_be_visible()
    finally:
        admin.delete_user(other["id"])


def test_the_window_is_the_ordinary_one_again_afterwards(w):  # noqa: F811
    """Mutation: what the window was opened for kept when it is closed: the next new vault takes a copy of the file."""
    page = w.page
    src = w.sealed()
    _open_vault(page, src)
    fid = w.put(src, unique("once") + ".txt", b"stays")
    _share(w, fid)
    expect(page.locator("#vault-type-group")).to_be_hidden()
    expect(page.locator("#vault-desc")).to_be_hidden()
    page.click(f"{MAKING} .modal-footer .close-modal-btn")
    page.click('.sidebar-item[data-section="vaults"]')
    page.click("#create-vault-btn")
    expect(page.locator(f"{MAKING} h3")).to_have_text("Create New Vault")
    expect(page.locator(f"{MAKING} button[type=submit]")).to_have_text("Create Vault")
    expect(page.locator("#create-vault-about")).to_be_hidden()
    expect(page.locator("#vault-type-group")).to_be_visible()
    expect(page.locator("#vault-desc")).to_be_visible()
    assert page.input_value("#vault-name") == ""
    name = unique("plain")
    page.fill("#vault-name", name)
    page.click(f"{MAKING} button[type=submit]")
    expect(page.locator(MAKING)).to_be_hidden()
    (made,) = [row["id"] for row in w.client.get("/vaults").json() if row["name"] == name]
    w.vaults.append(made)
    page.wait_for_timeout(1500)
    assert w.rows(made) == []


def test_the_new_vault_is_offered_large_enough_for_the_file(w):  # noqa: F811
    """Mutation: the usual ten gigabytes offered for a file of twenty: the vault is made, and the copy refused."""
    page = w.page
    page.click('.sidebar-item[data-section="vaults"]')
    page.evaluate("() => showCreateVault({ forFile: { name: 'large.iso', size: 20 * 1024 ** 3, made: () => {} } })")
    expect(page.locator(MAKING)).to_be_visible()
    offered = page.evaluate(
        "() => { const f = document.getElementById('vault-size-gb'); return [+f.value, +f.max || 1e9]; }")
    assert offered[0] == min(22, offered[1])


def test_continue_pressed_twice_makes_one_vault(w):  # noqa: F811
    """Mutation: the second press not held back: two vaults, and a copy of the file in each."""
    page = w.page
    src = w.sealed()
    _open_vault(page, src)
    fid = w.put(src, unique("twice") + ".txt", b"one copy")
    had = _vaults(w.client)
    _share(w, fid)
    expect(page.locator(MAKING)).to_be_visible()
    page.evaluate(
        "() => { const f = document.getElementById('create-vault-form'); f.requestSubmit(); f.requestSubmit(); }")
    expect(page.locator(CHOOSING)).to_be_visible(timeout=20000)
    page.wait_for_timeout(2000)
    made = _vaults(w.client) - had
    w.vaults.extend(made)
    assert len(made) == 1
    w.arrived(*made)


def test_the_new_vault_left_before_the_copy_began_is_said_in_whole_words(w):  # noqa: F811
    """Mutation: the reason cut as though it began with the file's name: a sentence without its beginning."""
    page = w.page
    src = w.sealed()
    _open_vault(page, src)
    name = unique("away") + ".txt"
    fid = w.put(src, name, b"stays")
    held = []
    page.route(re.compile(r"/carry$"), lambda route: held.append(route))
    had = _vaults(w.client)
    _share(w, fid)
    page.click(f"{MAKING} button[type=submit]")
    w.until(lambda: held, "the copy asked for")
    (new,) = _vaults(w.client) - had
    w.vaults.append(new)
    _open_vault(page, src)
    held[0].continue_()
    expect(page.get_by_text(f'"{name}" is not in it: the folder they were going to is no longer open').first
           ).to_be_visible(timeout=20000)
    assert w.rows(new) == []
