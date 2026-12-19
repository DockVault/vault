"""A compliance case's picker, in a real browser (static/js/compliance.js): of a secure room the person found is in,
"Its channels" chosen without "Its vaults" says that a hold keeps the files the channels point at, but that the case
opens them only with the room's vaults; choosing the vaults takes the note away, and leaving the channels out too. A
legal hold placed on its own offers no room's vaults, and says nothing of them.

Waits are on state, never on time (the timing rules of the browser tests).
"""
import pytest
from playwright.sync_api import Browser, expect

from _auditor_helpers import forget_grants, grant_right, new_auditor_account, two_admins
from _owner_notice_helpers import owner_with_vault
from test_ui_compliance import JUSTIFICATION, NOTE, _close, _compliance, _errors, _login, _page, _tab

pytestmark = pytest.mark.ui

NOTE_TEXT = ("A hold keeps the files these channels point at, but the case can open them only if it also covers this "
             "room's vaults.")


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


@pytest.fixture(scope="module")
def world(admin):
    with two_admins(admin) as admins:
        uma, uma_c, codes = new_auditor_account(admin)
        grant_right(admins, uma["id"])
        olga, olga_c, vid = owner_with_vault(admin)
        _ok(admin.post(f"/permissions/users/{olga['id']}/grant", json={"endpoint_group": "ROOM_CREATE"}))
        room = _ok(olga_c.post("/rooms", json={"name": "Harbour deal"}))
        _ok(olga_c.post(f"/rooms/{room['id']}/vaults", json={"name": "Deal papers"}))
        try:
            yield {"admins": admins, "uma": uma, "codes": codes, "olga": olga, "olga_c": olga_c, "vid": vid,
                   "rid": room["id"]}
        finally:
            for step in (lambda: olga_c.post(f"/rooms/{room['id']}/close"),
                         lambda: olga_c.delete(f"/rooms/{room['id']}")):
                try:
                    step()
                except Exception:  # noqa: BLE001 -- best-effort cleanup
                    pass
            forget_grants(uma["id"])
            try:
                admin.delete_user(olga["id"])
            except Exception:  # noqa: BLE001 -- best-effort cleanup
                pass


def _found(sheet, olga):
    sheet.locator(".cmp-pick-row input").fill(olga["_username"])
    sheet.get_by_role("button", name="Find vaults").click()


def test_the_note_shows_for_its_channels_without_its_vaults_and_hides_once_its_vaults_is_picked(
        browser: Browser, world):
    rid = world["rid"]
    page = _page(browser, "v2")
    try:
        _login(page, world["uma"], world["codes"])
        _compliance(page)
        page.locator(".cmp-new-case").click()
        sheet = page.locator("#cmp-new-case.active")
        _found(sheet, world["olga"])
        channels = sheet.locator(f'.cmp-vault-picker input[data-picks="room_chats:{rid}"]')
        vaults = sheet.locator(f'.cmp-vault-picker input[data-picks="room:{rid}"]')
        note = sheet.locator(f'.cmp-vault-picker [data-room-note="{rid}"]')
        expect(channels).to_be_visible(timeout=15000)
        expect(vaults).to_be_visible()
        expect(note).to_be_hidden()                          # nothing chosen yet
        channels.check()
        expect(note).to_be_visible()
        expect(note).to_have_text(NOTE_TEXT)
        vaults.check()
        expect(note).to_be_hidden()
        vaults.uncheck()
        expect(note).to_be_visible()
        channels.uncheck()
        expect(note).to_be_hidden()
        vaults.check()
        expect(note).to_be_hidden()                          # the vaults alone: nothing to say
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)


def test_a_hold_placed_on_its_own_offers_no_rooms_vaults_and_no_note(browser: Browser, world):
    ada, _ada_c, codes = world["admins"]["ada"]
    rid = world["rid"]
    page = _page(browser, "v2")
    try:
        _login(page, ada, codes)
        _compliance(page)
        _tab(page, "holds")
        page.locator(".cmp-place-hold").click()
        sheet = page.locator("#cmp-hold-sheet.active")
        sheet.locator("textarea").nth(0).fill(JUSTIFICATION)
        sheet.locator("textarea").nth(1).fill(NOTE)
        _found(sheet, world["olga"])
        channels = sheet.locator(f'input[data-picks="room_chats:{rid}"]')
        expect(channels).to_be_visible(timeout=15000)
        channels.check()
        expect(sheet.locator(f'input[data-picks="room:{rid}"]')).to_have_count(0)
        expect(sheet.locator(f'[data-room-note="{rid}"]')).to_have_count(0)
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)
