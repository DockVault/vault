"""Replacing a file from the web app, with two people in two browsers.

The page deleted the old file and then asked the server to store the new one. Refused, or cut off between the two,
that left neither; and a file that a colleague had stored under the name meanwhile was replaced without a word. The
server replaces the file now, in the step that stores the new one, and only the file the person was asked about.

The page's own code, case by case: test_upload_tray_controls.py and test_upload_guards_driven.py. The server's step:
test_replacing_a_file_pg.py.
"""
import re
import uuid

import pytest
from playwright.sync_api import Page, expect

from conftest import BASE_URL, ApiClient
from test_id_scope_enforcement import _file_id, _mkfolder, _upload
from test_ui_e2e import _create_zk_vault_via_ui
from test_ui_vault_origin import _login
from test_ui_zk_key_proof import PASSPHRASE, _psql, zk  # noqa: F401 (zk is a fixture)

pytestmark = pytest.mark.ui

ROWS = "#vault-files-table-body"
QUESTION = "#upload-conflict-modal"
ACTIVE = re.compile(r"\bactive\b")
# The upload stands still when every byte is on the server, before the request that stores it, until __go().
HOLD = """() => {
    const send = uploadManager._send;
    window.__held = 0; window.__open = false;
    uploadManager._send = async function (it, url, ...rest) {
        if (/\\/complete$/.test(url)) {
            window.__held++;
            while (!window.__open) await new Promise((r) => setTimeout(r, 20));
        }
        return send.call(this, it, url, ...rest);
    };
    window.__go = () => { window.__open = true; };
}"""


def _file(name, content):
    return {"name": name, "mimeType": "text/plain", "buffer": content}


def _pick(page: Page, name, content):
    page.set_input_files("#file-upload-input", files=[_file(name, content)])


def _row(page: Page, name):
    called = page.locator(".up-name", has_text=re.compile(f"^{re.escape(name)}$"))
    return page.locator("#upload-tray .up-row", has=called)


def _done(page: Page, name):
    expect(_row(page, name)).to_contain_text("Done", timeout=20000)


def _held(page: Page):
    page.wait_for_function("() => window.__held > 0", timeout=20000)


def _choose(page: Page, value, confirm=True):
    expect(page.locator(QUESTION)).to_have_class(ACTIVE, timeout=20000)
    page.locator(f'{QUESTION} input[name="uc-action"][value="{value}"]').check(force=True)
    if confirm:
        page.click("#uc-confirm")


def _listed(client, vault, folder=None):
    items = client.get(f"/vaults/{vault}/files", params={"folder_id": folder} if folder else {}).json()["items"]
    return {i["name"]: client.get(f"/vaults/{vault}/files/{i['id']}/download").content
            for i in items if i["type"] == "file" and re.fullmatch(r"[0-9a-f-]{36}", i["id"])}    # an upload on its way


def _bob_takes(name, vault, bob_is, content, folder=None):
    """Bob moves a file of his to the top of the vault, or into the folder, while an upload of its name is on its way
    there. (Another upload of that name would be told to wait.)"""
    bob = ApiClient()
    bob.login(bob_is["_username"], bob_is["_password"])
    aside = _mkfolder(bob, vault, f"Bob's folder {uuid.uuid4().hex[:6]}")
    _upload(bob, vault, name, content=content, folder_id=aside)
    moved = bob.post(f"/vaults/{vault}/files/{_file_id(bob, vault, name, folder_id=aside)}/move",
                     json={"dest_vault_id": vault, "dest_folder_id": folder})
    assert moved.status_code == 200, moved.text


@pytest.fixture
def two(admin, browser, request):
    """A vault with a.txt, and two people who may replace it, each in a browser of their own with the vault open."""
    vault = admin.create_vault()["id"]
    request.addfinalizer(lambda: admin.delete_vault(vault))
    _upload(admin, vault, "a.txt", content=b"the old one")
    people = []
    for _ in range(2):
        person = admin.create_user(role="user")
        request.addfinalizer(lambda p=person: admin.delete_user(p["id"]))
        given = admin.post(f"/vaults/{vault}/permissions", json={"user_id": person["id"], "level": "delete"})
        assert given.status_code in (200, 201), given.text
        context = browser.new_context(base_url=BASE_URL, viewport={"width": 1280, "height": 850})
        request.addfinalizer(context.close)
        page = context.new_page()
        page.goto("/")
        _login(page, person["_username"], person["_password"])
        page.wait_for_load_state("networkidle")
        page.evaluate("(id) => { openVault(id); }", vault)
        expect(page.locator(ROWS).get_by_text("a.txt", exact=True)).to_be_visible(timeout=20000)
        people.append((page, person))
    return vault, *people


def test_a_name_a_colleague_took_meanwhile_is_asked_about_and_nothing_is_lost(admin, two):
    vault, (ada, _), (_, bob_is) = two
    ada.evaluate(HOLD)
    _pick(ada, "plan.txt", b"from Ada")                              # the name is free: nobody asks
    _held(ada)
    _bob_takes("plan.txt", vault, bob_is, b"Bob's own plan")
    ada.evaluate("() => loadVaultFiles()")                          # her page lists it: still nobody asked her
    expect(ada.locator(ROWS).get_by_text("plan.txt", exact=True)).to_be_visible(timeout=20000)
    ada.evaluate("() => window.__go()")

    expect(ada.locator(QUESTION)).to_have_class(ACTIVE, timeout=20000)
    expect(ada.locator("#uc-title")).to_have_text("Another file has this name now")
    expect(ada.locator("#uc-what")).to_contain_text("14 B")
    expect(ada.locator("#uc-what")).to_contain_text(bob_is["_username"])
    assert _listed(admin, vault)["plan.txt"] == b"Bob's own plan", "a colleague's file was replaced without a word"
    # Closed: the row waits, and says why. Its button asks again.
    ada.locator(f"{QUESTION} .modal-close").click()
    row = _row(ada, "plan.txt")
    expect(row.locator(".up-sub")).to_contain_text("Another file with this name is in the folder now")
    expect(row.locator(".up-sub")).to_contain_text("Nothing was replaced.")
    row.get_by_role("button", name="Choose what happens with this file").click()
    # A name Rename would refuse is refused here too, in the window.
    _choose(ada, "rename", confirm=False)
    ada.fill("#uc-rename", "a/b.txt")
    ada.click("#uc-confirm")
    expect(ada.locator("#uc-error")).to_have_text('A name cannot contain "/".')
    ada.fill("#uc-rename", "Ada's plan.txt")
    sent = []
    ada.on("request", lambda r: sent.append(r.url) if "/chunks/" in r.url else None)
    ada.click("#uc-confirm")
    _done(ada, "Ada's plan.txt")
    assert sent == [], "what was on the server already was sent again"
    assert _listed(admin, vault) == {
        "a.txt": b"the old one", "plan.txt": b"Bob's own plan", "Ada's plan.txt": b"from Ada"}


def test_the_same_answer_for_all_is_for_the_files_the_window_names(admin, two):
    vault, (ada, _), (_, bob_is) = two
    plans = _mkfolder(admin, vault, "Plans")
    ada.evaluate("() => loadVaultFiles()")
    ada.evaluate(HOLD)
    ada.locator(ROWS).get_by_text("Plans", exact=True).click()
    ada.wait_for_function("(id) => state.currentFolderId === id && listedHere()", arg=plans, timeout=20000)
    _pick(ada, "one.txt", b"mine, among the plans")
    _held(ada)
    ada.locator("#vault-breadcrumb .breadcrumb-item").first.click()
    ada.wait_for_function("() => !state.currentFolderId && listedHere()", timeout=20000)
    names = ("one.txt", "two.txt")
    for name in names:
        _pick(ada, name, b"mine")
    ada.wait_for_function("() => window.__held === 3", timeout=20000)
    for name in names:
        _bob_takes(name, vault, bob_is, b"Bob's " + name.encode())
    _bob_takes("one.txt", vault, bob_is, b"Bob's plan", folder=plans)
    ada.evaluate("() => window.__go()")
    # The first question may come before the others wait: closed, and asked for again when they do.
    expect(ada.locator(QUESTION)).to_have_class(ACTIVE, timeout=20000)
    for _ in range(3):
        if ACTIVE.search(ada.locator(QUESTION).get_attribute("class")):
            ada.locator(f"{QUESTION} .modal-close").click()
        ada.wait_for_timeout(700)
    assert not ACTIVE.search(ada.locator(QUESTION).get_attribute("class"))
    ada.locator("#upload-tray").get_by_role("button", name="Choose what happens with this file").last.click()
    expect(ada.locator(QUESTION)).to_have_class(ACTIVE, timeout=20000)
    expect(ada.locator("#uc-applyall-label")).to_have_text("Do the same with the other file that waits in this folder:")
    expect(ada.locator("#uc-others li")).to_have_count(1)
    expect(ada.locator("#uc-others")).to_contain_text("13 B")
    expect(ada.locator("#uc-others")).to_contain_text(bob_is["_username"])
    ada.locator("#uc-applyall").check(force=True)
    _choose(ada, "overwrite")
    for name in names:
        expect(_row(ada, name).filter(has_text="Done")).to_have_count(1, timeout=20000)
    at_the_top = _listed(admin, vault)
    assert {name: at_the_top[name] for name in names} == dict.fromkeys(names, b"mine"), at_the_top
    assert _listed(admin, vault, plans) == {"one.txt": b"Bob's plan"}, "a file in another folder, never shown, was replaced"
    assert not ACTIVE.search(ada.locator(QUESTION).get_attribute("class")), "asked about a file that has its answer"


def test_a_folder_pressed_while_another_is_being_opened_has_its_own_path(admin, two):
    vault, (ada, _), _ = two
    plans, beta = (_mkfolder(admin, vault, name) for name in ("Plans", "Beta"))
    ada.evaluate("() => loadVaultFiles()")
    ada.locator(ROWS).get_by_text("Beta", exact=True).wait_for()
    ada.route(re.compile(rf"/vaults/{vault}/files\?.*folder_id={plans}"), lambda route: None)
    for name in ("Plans", "Beta"):
        ada.locator(ROWS).get_by_text(name, exact=True).click()
        ada.wait_for_timeout(300)
    ada.wait_for_function("(id) => state.currentFolderId === id && listedHere()", arg=beta, timeout=20000)
    assert ada.evaluate("() => state.currentPath.map((p) => p.name)") == ["Beta"]
    ada.unroute_all(behavior="ignoreErrors")


def test_two_people_replace_one_file_at_once(admin, two):
    vault, (ada, _), (bob, _) = two
    for page, content in ((ada, b"Ada's version"), (bob, b"Bob's version")):
        _pick(page, "a.txt", content)
        _choose(page, "overwrite", confirm=False)
    bob.click("#uc-confirm")
    _done(bob, "a.txt")
    ada.click("#uc-confirm")
    # The file Ada was asked about is gone; Bob's stands there, and Ada is asked about that one.
    expect(ada.locator("#uc-title")).to_have_text("Another file has this name now", timeout=20000)
    assert _listed(admin, vault) == {"a.txt": b"Bob's version"}
    # A colleague takes the next free name too: "Keep both" goes on to the one after it by itself.
    _upload(admin, vault, "a - 1.txt", content=b"a third one")
    _choose(ada, "autorename")
    _done(ada, "a - 2.txt")
    assert _listed(admin, vault) == {
        "a.txt": b"Bob's version", "a - 1.txt": b"a third one", "a - 2.txt": b"Ada's version"}


def test_replacing_after_the_second_question_replaces_that_file(admin, two):
    vault, (ada, _), (_, bob_is) = two
    ada.evaluate(HOLD)
    _pick(ada, "plan.txt", b"from Ada")
    _held(ada)
    _bob_takes("plan.txt", vault, bob_is, b"from Bob")
    ada.evaluate("() => window.__go()")
    _choose(ada, "overwrite")
    _done(ada, "plan.txt")
    assert _listed(admin, vault) == {"a.txt": b"the old one", "plan.txt": b"from Ada"}


@pytest.mark.parametrize("how", ["refused", "cut off", "answer lost"])
def test_a_replacement_that_is_not_stored_leaves_the_old_file(admin, two, how):
    vault, (ada, _), _ = two

    def finish(route):
        if how == "refused":
            route.fulfill(status=507, json={"detail": "There is no room for this file."})
        elif how == "cut off":
            route.abort()
        else:
            assert route.fetch().status == 200
            route.abort()

    ada.route("**/uploads/*/complete", finish, times=1)
    _pick(ada, "a.txt", b"the new one")
    _choose(ada, "overwrite")
    expect(_row(ada, "a.txt").locator(".up-error")).to_be_visible(timeout=20000)
    assert _listed(admin, vault) == {"a.txt": b"the new one" if how == "answer lost" else b"the old one"}
    _row(ada, "a.txt").get_by_role("button", name="Resume").click()
    _done(ada, "a.txt")
    assert _listed(admin, vault) == {"a.txt": b"the new one"}


def test_somebody_who_lost_the_right_to_write_meanwhile_stores_and_replaces_nothing(admin, two):
    vault, (ada, ada_is), (_, bob_is) = two
    ada.evaluate(HOLD)
    _pick(ada, "plan.txt", b"from Ada")
    _held(ada)
    _bob_takes("plan.txt", vault, bob_is, b"from Bob")
    ada.evaluate("() => window.__go()")
    _choose(ada, "overwrite", confirm=False)                         # the question stands
    lowered = admin.post(f"/vaults/{vault}/permissions", json={"user_id": ada_is["id"], "level": "read"})
    assert lowered.status_code in (200, 201), lowered.text
    ada.click("#uc-confirm")
    expect(_row(ada, "plan.txt").locator(".up-error")).to_be_visible(timeout=20000)
    assert _listed(admin, vault) == {"a.txt": b"the old one", "plan.txt": b"from Bob"}


MAY_NOT = "You can add files here, but only somebody who may delete them can replace one."
REPLACE = f'{QUESTION} label:has(input[value="overwrite"])'


def _level(admin, vault, person, level):
    given = admin.post(f"/vaults/{vault}/permissions", json={"user_id": person["id"], "level": level})
    assert given.status_code in (200, 201), given.text


def _uploading(page, name):
    return page.locator(ROWS).locator("tr", has_text=name).filter(has_text="Uploading…")


def _open_again(page, vault):
    """The page loaded again, and the vault opened in it."""
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    page.wait_for_load_state("networkidle")
    page.evaluate("(id) => { openVault(id); }", vault)
    expect(page.locator(ROWS).get_by_text("a.txt", exact=True)).to_be_visible(timeout=20000)


def _pick_again(page, name, content):
    """Resume, on the row the page built from the server's list: it asks for the file again."""
    with page.expect_file_chooser() as chooser:
        _row(page, name).get_by_role("button", name="Resume").click()
    chooser.value.set_files(_file(name, content))


def _listed_soon(page, client, vault, wanted):
    """The vault's files, once an upload has come to its end. Not told by its row: one that the page built from the
    server's list goes with the next look at that list."""
    for _ in range(40):
        if _listed(client, vault) == wanted:
            break
        page.wait_for_timeout(500)
    assert _listed(client, vault) == wanted


def test_somebody_who_may_not_delete_is_not_offered_replace_and_is_told_why(admin, two):
    vault, (ada, ada_is), _ = two
    _level(admin, vault, ada_is, "write")                            # her page is open, and stays so
    _pick(ada, "a.txt", b"from Ada")
    expect(ada.locator(QUESTION)).to_have_class(ACTIVE, timeout=20000)
    expect(ada.locator("#uc-may-not")).to_have_text(MAY_NOT)
    expect(ada.locator("#uc-may-not")).to_be_visible()
    expect(ada.locator(REPLACE)).to_be_hidden()
    expect(ada.locator("#uc-links-end")).to_be_hidden()
    _choose(ada, "autorename")
    _done(ada, "a - 1.txt")
    assert _listed(admin, vault) == {"a.txt": b"the old one", "a - 1.txt": b"from Ada"}
    # Given the right, she is offered it at the next question, on the same page.
    _level(admin, vault, ada_is, "delete")
    _pick(ada, "a.txt", b"Ada's version")
    expect(ada.locator(REPLACE)).to_be_visible(timeout=20000)
    expect(ada.locator(REPLACE).get_by_role("radio")).to_have_accessible_description(
        "If you replace a file, shares and links of the old one stop working.")
    expect(ada.locator("#uc-links-end")).to_be_visible()
    expect(ada.locator("#uc-may-not")).to_be_hidden()
    _choose(ada, "overwrite")
    _done(ada, "a.txt")
    assert _listed(admin, vault) == {"a.txt": b"Ada's version", "a - 1.txt": b"from Ada"}


@pytest.mark.parametrize("question", ["the first one", "the one after its name was taken"])
def test_the_right_taken_away_while_the_question_is_open(admin, two, question):
    """She answers "Replace" to a window that still offers it: nothing is replaced, and she is asked without it."""
    vault, (ada, ada_is), (_, bob_is) = two
    if question == "the first one":
        name, stands = "a.txt", b"the old one"
        _pick(ada, name, b"from Ada")
    else:
        name, stands = "plan.txt", b"from Bob"
        ada.evaluate(HOLD)
        _pick(ada, name, b"from Ada")
        _held(ada)
        _bob_takes(name, vault, bob_is, stands)
        ada.evaluate("() => window.__go()")
    expect(ada.locator(REPLACE)).to_be_visible(timeout=20000)
    _level(admin, vault, ada_is, "write")
    _choose(ada, "overwrite")
    expect(ada.locator("#uc-may-not")).to_be_visible(timeout=20000)
    expect(ada.locator(QUESTION)).to_have_class(ACTIVE)
    expect(ada.locator("#uc-title")).to_have_text("A file with this name is already in this folder")
    expect(ada.locator(REPLACE)).to_be_hidden()
    assert _listed(admin, vault)[name] == stands
    _choose(ada, "autorename")
    kept = name.replace(".txt", " - 1.txt")
    _done(ada, kept)
    listed = _listed(admin, vault)
    assert (listed[name], listed[kept]) == (stands, b"from Ada")


def test_an_upload_refused_for_the_right_alone_waits_and_nobody_sees_it_uploading(admin, two):
    vault, (ada, ada_is), (bob, _) = two
    ada.evaluate(HOLD)
    _pick(ada, "a.txt", b"from Ada")
    _choose(ada, "overwrite")
    _held(ada)
    expect(_uploading(bob, "a.txt")).to_have_count(1, timeout=20000)  # every byte is there, and nothing stored yet
    expect(_uploading(bob, "a.txt")).to_contain_text(ada_is["_username"])
    _level(admin, vault, ada_is, "write")
    ada.evaluate("() => window.__go()")
    # Nobody has put another file there: it is the one she was shown, and she is not told anything else.
    expect(ada.locator("#uc-title")).to_have_text("A file with this name is already in this folder", timeout=20000)
    expect(ada.locator("#uc-what")).to_contain_text("is already in this folder (11 B")
    expect(ada.locator("#uc-may-not")).to_be_visible()
    expect(ada.locator(REPLACE)).to_be_hidden()
    ada.locator(f"{QUESTION} .modal-close").click()
    row = _row(ada, "a.txt")
    expect(row.locator(".up-sub")).to_contain_text("A file with this name is already in this folder")
    # It waits for her: Bob's list does not call it an upload, and he can put his own there.
    expect(_uploading(bob, "a.txt")).to_have_count(0, timeout=20000)
    # The right given meanwhile: her own button asks again, with Replace, on the same page.
    _level(admin, vault, ada_is, "delete")
    row.get_by_role("button", name="Choose what happens with this file").click()
    expect(ada.locator(REPLACE)).to_be_visible(timeout=20000)
    _choose(ada, "overwrite")
    _done(ada, "a.txt")
    assert _listed(admin, vault) == {"a.txt": b"from Ada"}


def test_what_was_chosen_is_known_after_the_page_was_loaded_again(admin, two):
    vault, (ada, _), _ = two
    ada.evaluate(HOLD)
    _pick(ada, "a.txt", b"from Ada")
    _choose(ada, "overwrite")
    _held(ada)
    kept = ada.evaluate("() => sessionStorage.getItem('dv_upload_choices')")
    assert kept and "a.txt" not in kept and _file_id(admin, vault, "a.txt") in kept, kept
    _open_again(ada, vault)
    _pick_again(ada, "a.txt", b"from Ada")
    _listed_soon(ada, admin, vault, {"a.txt": b"from Ada"})          # chosen already: not asked a second time
    assert not ACTIVE.search(ada.locator(QUESTION).get_attribute("class"))
    # Nothing of it is left once the person has signed out.
    ada.evaluate("() => { sessionStorage.setItem('dv_upload_choices', '{\"x\":{}}'); logout('asked'); }")
    expect(ada.locator("#login-screen")).to_be_visible(timeout=20000)
    assert ada.evaluate("() => sessionStorage.getItem('dv_upload_choices')") is None


@pytest.mark.parametrize("how", ["nobody knows", "a colleague replaced it"])
def test_a_file_they_were_not_shown_is_never_replaced_after_the_page_was_loaded_again(admin, two, how):
    vault, (ada, _), (_, bob_is) = two
    ada.evaluate(HOLD)
    _pick(ada, "a.txt", b"from Ada")
    _choose(ada, "overwrite")
    _held(ada)
    if how == "nobody knows":                                        # as in another browser, or a tab closed since
        ada.evaluate("() => sessionStorage.removeItem('dv_upload_choices')")
        title, stands = "A file with this name is already in this folder", b"the old one"
    else:
        gone = admin.post(f"/vaults/{vault}/files/{_file_id(admin, vault, 'a.txt')}/delete", json={})
        assert gone.status_code in (200, 204), gone.text
        _bob_takes("a.txt", vault, bob_is, b"Bob's version")
        title, stands = "Another file has this name now", b"Bob's version"
    _open_again(ada, vault)
    _pick_again(ada, "a.txt", b"from Ada")
    expect(ada.locator("#uc-title")).to_have_text(title, timeout=20000)
    assert _listed(admin, vault) == {"a.txt": stands}
    _choose(ada, "autorename")
    _listed_soon(ada, admin, vault, {"a.txt": stands, "a - 1.txt": b"from Ada"})


def test_an_upload_whose_time_ran_out_while_it_waited_can_be_sent_again(admin, two):
    vault, (ada, _), (_, bob_is) = two
    ada.evaluate(HOLD)
    _pick(ada, "plan.txt", b"from Ada")
    _held(ada)
    _bob_takes("plan.txt", vault, bob_is, b"from Bob")
    ada.evaluate("() => window.__go()")
    expect(ada.locator(QUESTION)).to_have_class(ACTIVE, timeout=20000)
    _psql("UPDATE chunked_upload_sessions SET expires_at = now() - interval '1 minute' "
          f"WHERE vault_id = '{vault}' AND status = 'active'")
    _choose(ada, "overwrite")
    row = _row(ada, "plan.txt")
    expect(row.locator(".up-error")).to_contain_text("waited too long", timeout=20000)
    row.get_by_role("button", name="Upload the file again from the start").click()
    _done(ada, "plan.txt")
    assert _listed(admin, vault) == {"a.txt": b"the old one", "plan.txt": b"from Ada"}


def test_a_file_goes_into_the_folder_on_the_screen_or_nowhere(admin, two):
    vault, (ada, _), _ = two
    plans = _mkfolder(admin, vault, "Plans")
    ada.evaluate("() => loadVaultFiles()")
    crumbs = ada.locator("#vault-breadcrumb .breadcrumb-item")
    listing = re.compile(rf"/vaults/{vault}/files\?.*folder_id={plans}")
    waiting = []
    ada.route(listing, lambda route: waiting.append(route))
    ada.locator(ROWS).get_by_text("Plans", exact=True).click()
    ada.wait_for_timeout(500)
    # The folder is being opened: the page still shows the top. Nothing is put into either meanwhile.
    for put in ("createFolder", "pasteMoveCopy"):
        ada.evaluate("(f) => { state.moveCopyClip = [{ kind: 'file', id: 'x', action: 'copy', selected: true }]; "
                     "window[f](); }", put)
        expect(ada.locator("#toast-container")).to_contain_text("Try again when you see what is in it", timeout=8000)
        ada.evaluate("() => { document.getElementById('toast-container').replaceChildren(); }")
    expect(ada.locator("#confirm-modal")).not_to_have_class(ACTIVE)
    _pick(ada, "a.txt", b"for which folder?")
    expect(ada.locator("#toast-container")).to_contain_text("The folder is still being opened", timeout=8000)
    assert ada.locator("#upload-tray .up-row").count() == 0
    # It cannot be opened: the page is in the one it shows, and says so.
    assert waiting, "the folder's list was not asked for"
    for route in waiting:
        route.fulfill(status=500, json={"detail": "no"})
    expect(ada.locator("#toast-container")).to_contain_text("you are still in the one before", timeout=8000)
    expect(crumbs).to_have_count(1)
    ada.unroute(listing)
    _pick(ada, "a.txt", b"for the top")
    _choose(ada, "overwrite")
    _done(ada, "a.txt")
    assert _listed(admin, vault) == {"a.txt": b"for the top"} and _listed(admin, vault, plans) == {}


def test_the_late_list_of_another_vault_is_not_this_ones(admin, two, request):
    vault, (ada, ada_is), _ = two
    other = admin.create_vault()["id"]
    request.addfinalizer(lambda: admin.delete_vault(other))
    given = admin.post(f"/vaults/{other}/permissions", json={"user_id": ada_is["id"], "level": "delete"})
    assert given.status_code in (200, 201), given.text
    _upload(admin, other, "a.txt", content=b"the other vault's")
    _upload(admin, vault, "only here.txt", content=b"x")
    late = []
    listing = re.compile(rf"/vaults/{vault}/files(\?.*)?$")
    ada.route(listing, lambda route: late.append((route, route.fetch())))
    ada.evaluate("() => { loadVaultFiles(); }")
    ada.wait_for_timeout(500)
    ada.evaluate("(id) => { openVault(id); }", other)
    ada.wait_for_function("(id) => state.currentVault && state.currentVault.id === id && listedHere()", arg=other,
                          timeout=20000)
    assert late, "the first vault's list was not asked for"
    for route, answer in late:
        route.fulfill(response=answer)
    ada.wait_for_timeout(500)
    expect(ada.locator(ROWS).get_by_text("only here.txt", exact=True)).to_have_count(0)
    _pick(ada, "only here.txt", b"new here")                         # its name is free in this vault
    _done(ada, "only here.txt")
    _pick(ada, "a.txt", b"mine")
    _choose(ada, "overwrite")
    _done(ada, "a.txt")
    assert _listed(admin, other) == {"a.txt": b"mine", "only here.txt": b"new here"}
    assert _listed(admin, vault) == {"a.txt": b"the old one", "only here.txt": b"x"}


def test_files_that_wait_for_a_question_are_in_the_tray(admin, two):
    vault, (ada, _), _ = two
    ada.evaluate("""() => { const file = (name) => new File(['new'], name, { type: 'text/plain' });
        uploadFiles([file('a.txt')]); uploadFiles([file('next.txt'), file('not wanted.txt')]); }""")
    expect(ada.locator(QUESTION)).to_have_class(ACTIVE, timeout=8000)
    expect(_row(ada, "next.txt").locator(".up-sub")).to_have_text("Waiting for the files before them")
    unwanted = _row(ada, "not wanted.txt")
    ada.evaluate("(row) => row.querySelector('button').click()", unwanted.element_handle())    # behind the window
    expect(unwanted).to_have_count(0)
    ada.click("#uc-skip")
    _done(ada, "next.txt")
    assert _listed(admin, vault) == {"a.txt": b"the old one", "next.txt": b"new"}


@pytest.mark.parametrize("size", [(390, 780), (768, 1024), (1280, 620)], ids=lambda s: f"{s[0]}x{s[1]}")
def test_the_questions_buttons_are_free_on_a_small_screen(admin, two, size):
    """A taken name always has a row in the tray: on a telephone it lay over the buttons."""
    vault, (ada, _), _ = two
    ada.set_viewport_size({"width": size[0], "height": size[1]})
    _pick(ada, "a.txt", b"new")
    expect(ada.locator(QUESTION)).to_have_class(ACTIVE, timeout=8000)
    expect(ada.locator("#upload-tray .up-row")).to_have_count(1)
    for button in ("#uc-skip", "#uc-confirm"):
        ada.locator(button).scroll_into_view_if_needed()
        assert ada.locator(button).evaluate("""(b) => { const r = b.getBoundingClientRect();
            return document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === b; }"""), button
    ada.click("#uc-skip", timeout=3000)
    expect(ada.locator(QUESTION)).not_to_have_class(ACTIVE)


def test_a_zero_knowledge_file_gets_its_new_name_after_it_was_sent(page: Page, browser, request, zk):  # noqa: F811
    person, client = zk()
    page.goto("/")
    _login(page, person["_username"], person["_password"])
    vault = _create_zk_vault_via_ui(page, client, PASSPHRASE)
    request.addfinalizer(lambda: client.delete_vault(vault))
    context = browser.new_context(base_url=BASE_URL)
    request.addfinalizer(context.close)
    second = context.new_page()
    second.goto("/")
    _login(second, person["_username"], person["_password"])
    second.wait_for_load_state("networkidle")
    for one in (page, second):
        one.evaluate("(id) => { openVault(id); }", vault)
        prompt = one.locator("#confirm-modal-input")
        if one is second:
            expect(prompt).to_be_visible(timeout=15000)
            one.fill("#confirm-modal-input", PASSPHRASE)
            one.click("#confirm-modal-confirm-btn")
        one.wait_for_function("() => listedHere()", timeout=20000)
    page.evaluate(HOLD)
    _pick(page, "secret.txt", b"from the first")
    _held(page)
    _pick(second, "secret.txt", b"from the second")
    _done(second, "secret.txt")
    page.evaluate("() => window.__go()")
    _choose(page, "autorename")
    _done(page, "secret - 1.txt")
    # Both are there, each under a name the other browser can read, and with its own content.
    second.evaluate("() => loadVaultFiles()")
    for name in ("secret.txt", "secret - 1.txt"):
        expect(second.locator(ROWS).get_by_text(name, exact=True)).to_be_visible(timeout=20000)
    found = client.get(f"/vaults/{vault}/files").json()["items"]
    assert len(found) == 2 and all("secret" not in str(i.get("name")) for i in found), found
