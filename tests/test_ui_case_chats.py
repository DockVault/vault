"""Chats in a compliance case, in a real browser (static/js/compliance.js): the auditor finds a person's chats beside
their vaults and asks for both; the approver reads whose chats they are; the auditor reads a conversation in the
workspace, with the earlier text of a message changed under the hold, opens a file sent in it and exports it; the
person sees on Access to my vaults that messages were read. Then a phone, one screen at a time, and a hold of its own.

Waits are on state, never on time (the timing rules of the browser tests).
"""
import io
import json
import zipfile

import pytest
from playwright.sync_api import Browser, expect

from _auditor_helpers import forget_grants, grant_right, new_auditor_account, two_admins
from _owner_notice_helpers import approved_case, forget_cases, owner_with_vault, signed_in
from conftest import BASE_URL
from test_api_chat import _ok, _send, _start, _upload, _wait_delivered
from test_ui_compliance import (
    JUSTIFICATION, NOTE, PHONE, _close, _compliance, _confirm_dialog, _errors, _fits, _login, _page, _step_up, _tab)

pytestmark = pytest.mark.ui

# The auditor and the administrators open BASE_URL, which names the administration's address where that is another
# one (conftest.place_the_browser); the person whose chats are read opens the web address.
WEB_ADDRESS = BASE_URL


@pytest.fixture(scope="module")
def sharing_on(admin):
    """A file is sent in a message only while sharing is on, whatever an earlier test left."""
    before = admin.get("/settings").json()["sharing_enabled"]
    if before is not True:
        admin.put("/settings", json={"sharing_enabled": True})
    yield
    if before is not True:
        admin.put("/settings", json={"sharing_enabled": before})


@pytest.fixture(scope="module")
def world(admin, sharing_on):
    with two_admins(admin) as admins:
        uma, uma_c, codes = new_auditor_account(admin)
        grant_right(admins, uma["id"])
        olga, olga_c, vid = owner_with_vault(admin)
        otto = admin.create_user()
        fid = _upload(olga_c, vid, "ledger.txt", b"the ledger")
        conv = _start(olga_c, otto["id"])["id"]
        _send(olga_c, conv, "the first words")
        changed = _send(olga_c, conv, "a second thought")["id"]
        sent = _send(olga_c, conv, "see this", files=[{"vault_id": vid, "file_id": fid}])
        _wait_delivered(signed_in(otto), conv, sent["id"])
        made = []
        try:
            yield {"admins": admins, "uma": uma, "uma_c": uma_c, "codes": codes, "olga": olga, "olga_c": olga_c,
                   "otto": otto, "vid": vid, "conv": conv, "changed": changed, "cases": made}
        finally:
            forget_cases(made, [vid])
            forget_grants(uma["id"])
            for u in (olga, otto):
                try:
                    admin.delete_user(u["id"])
                except Exception:  # noqa: BLE001 -- best-effort cleanup
                    pass


def _read_first(page, world):
    page.locator(f'.cmp-chat-item[data-chat-id="{world["conv"]}"]').click()
    expect(page.locator(".cmp-chat-msg", has_text="the first words")).to_be_visible(timeout=15000)


def test_chats_are_asked_for_approved_read_and_exported(browser: Browser, world):
    uma, codes, olga = world["uma"], world["codes"], world["olga"]
    bob, _bob_c, bob_codes = world["admins"]["bob"]
    u, b = (_page(browser, "v2", at=BASE_URL) for _ in range(2))
    o = _page(browser, "v2", at=WEB_ADDRESS)
    try:
        # Asked for: olga's vault and her chats, found by her name; the hold and the preview say chats.
        _login(u, uma, codes)
        _compliance(u)
        u.locator(".cmp-new-case").click()
        sheet = u.locator("#cmp-new-case.active")
        sheet.locator("select").nth(0).select_option("internal_investigation")
        sheet.locator("select").nth(1).select_option("legal_obligation")
        sheet.locator("textarea").nth(0).fill(JUSTIFICATION)
        sheet.locator("textarea").nth(1).fill(NOTE)
        sheet.locator(".cmp-pick-row input").fill(olga["_username"])
        sheet.locator(".cmp-pick").click()
        chats = sheet.locator(f'.cmp-vault-picker input[data-picks="person_chats:{olga["id"]}"]')
        expect(chats).to_be_visible(timeout=15000)
        chats.check()
        hold = sheet.locator(".cmp-check", has_text="Place a legal hold").locator("input")
        expect(hold).not_to_be_checked()                # chats on their own are read, not held
        expect(sheet.locator(".cmp-new-summary")).to_contain_text(f"asks to read the chats of {olga['_username']} for")
        sheet.locator(f'.cmp-vault-picker input[data-vault-id="{world["vid"]}"]').check()
        expect(hold).to_be_checked()
        sheet.locator(".cmp-check", has_text="Allow exports").locator("input").check()
        expect(sheet.locator(".cmp-new-summary")).to_contain_text("read and export the chats of " + olga["_username"])
        expect(sheet.locator(".cmp-preview")).to_contain_text("each time messages are read")
        # Taken out of the list, the box beside the name is cleared with it.
        sheet.locator(f'.cmp-picked-row[data-picked="person_chats:{olga["id"]}"] button').click()
        expect(chats).not_to_be_checked()
        chats.check()
        sheet.locator(".cmp-send").scroll_into_view_if_needed()
        sheet.locator(".cmp-send").click()
        _step_up(u, uma, codes)
        head = u.locator(".cmp-case .cmp-case-head .cmp-status")
        expect(head).to_have_attribute("data-status", "pending", timeout=15000)
        case_id = u.locator(".cmp-case").get_attribute("data-case-id")
        world["cases"].append(case_id)

        # bob reads whose chats, and approves.
        _login(b, bob, bob_codes)
        _compliance(b)
        b.locator(f'.cmp-case-row[data-case-id="{case_id}"]').click()
        expect(b.locator(".cmp-case-chats")).to_contain_text(olga["_username"], timeout=15000)
        expect(b.locator(".cmp-summary-line")).to_contain_text("read and export the chats of " + olga["_username"])
        b.locator(".cmp-approve").click()
        _confirm_dialog(b)
        _step_up(b, bob, bob_codes)
        expect(b.locator(".cmp-case-head .cmp-status")).to_have_attribute("data-status", "active", timeout=15000)

        # Under the hold, olga changes a message.
        _ok(world["olga_c"].patch(f"/chat/messages/{world['changed']}", json={"text": "another thought"}))

        # uma reads the conversation.
        _compliance(u)
        u.locator(f'.cmp-case-row[data-case-id="{case_id}"]').click()
        u.locator(".cmp-open-ws").click()
        u.locator('.cmp-ws-tab[data-tab="chats"]').click()
        _read_first(u, world)
        line = u.locator(f'.cmp-chat-msg[data-message-id="{world["changed"]}"]')
        expect(line).to_contain_text("another thought")
        expect(line.locator(".cmp-chat-was")).to_contain_text("a second thought")
        expect(u.locator(".cmp-chat-stage .cmp-watermark")).to_contain_text(uma["_username"])
        expect(u.locator(".cmp-chat-newer")).to_be_hidden()
        u.locator(".cmp-chat-open-file", has_text="ledger.txt").click()
        expect(u.locator(".cmp-ws-viewer .cmp-viewer-text")).to_have_text("the ledger", timeout=15000)
        u.locator(".cmp-back-to-chat").click()
        expect(u.locator(".cmp-chat-msg", has_text="the first words")).to_be_visible()

        # The conversation open now, exported alone.
        u.locator(".cmp-ws-export").click()
        sheet = u.locator("#cmp-export-sheet.active")
        expect(sheet.locator(".cmp-check", has_text="The conversation open now").locator("input")).to_be_checked()
        sheet.locator(".cmp-export-go").click()
        with u.expect_download(timeout=60000) as got:
            _step_up(u, uma, codes)
        with open(got.value.path(), "rb") as fh:
            archive = zipfile.ZipFile(io.BytesIO(fh.read()))
        whole = [n for n in archive.namelist() if n.startswith("chats/") and n.endswith(".json")]
        assert len(whole) == 1 and not [n for n in archive.namelist() if n.endswith("ledger.txt")], archive.namelist()
        assert "the first words" in [m["text"] for m in json.loads(archive.read(whole[0]))["messages"]]

        # olga sees it on her page.
        _login(o, olga)
        expect(o.locator('#notice-banners .notice-banner[data-notice="compliance-access"]')).to_be_visible(timeout=15000)
        o.evaluate("() => openMyAccess()")
        card = o.locator(f'#my-access-modal .my-access-case[data-case-id="{case_id}"]')
        expect(card.locator(".my-access-chats-covers")).to_contain_text("It covers your chats; a legal hold keeps",
                                                                         timeout=15000)
        expect(card.locator(".my-access-chat-read").first).to_contain_text("with " + world["otto"]["_username"])
        for p in (u, b, o):
            assert _errors(p) == [], _errors(p)
    finally:
        for p in (u, b, o):
            _close(p)


@pytest.mark.parametrize("ui", ["v2", "v1"])
def test_a_case_of_chats_alone_on_a_phone(browser: Browser, world, ui):
    case = approved_case(world["admins"], (world["uma"], world["uma_c"], world["codes"]), [], hold=False,
                         scope=[{"kind": "person_chats", "target_id": world["olga"]["id"]}])
    world["cases"].append(case["id"])
    page = _page(browser, ui, PHONE, at=BASE_URL)
    try:
        _login(page, world["uma"], world["codes"])
        _compliance(page, drawer=True)
        page.locator(f'.cmp-case-row[data-case-id="{case["id"]}"]').click()
        expect(page.locator(".cmp-case-chats")).to_be_visible(timeout=15000)
        expect(page.locator(".cmp-case .cmp-vaults")).to_have_count(0)
        _fits(page)
        page.locator(".cmp-open-ws").click()
        expect(page.locator(".cmp-chat-list")).to_be_visible(timeout=15000)
        expect(page.locator('.cmp-ws-tab[data-tab="files"]')).to_have_count(0)
        _read_first(page, world)
        expect(page.locator(".cmp-chat-list")).to_be_hidden()
        _fits(page)
        page.locator(".cmp-chat-back").click()
        expect(page.locator(".cmp-chat-list")).to_be_visible()
        expect(page.locator(".cmp-chat-read")).to_be_hidden()
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)


def test_a_hold_placed_on_its_own_can_keep_chats(browser: Browser, world):
    ada, _ada_c, codes = world["admins"]["ada"]
    page = _page(browser, "v2", at=BASE_URL)
    try:
        _login(page, ada, codes)
        _compliance(page)
        _tab(page, "holds")
        page.locator(".cmp-place-hold").click()
        sheet = page.locator("#cmp-hold-sheet.active")
        sheet.locator("textarea").nth(0).fill(JUSTIFICATION)
        sheet.locator("textarea").nth(1).fill(NOTE)
        sheet.locator(".cmp-pick-row input").fill(world["olga"]["_username"])
        sheet.get_by_role("button", name="Find vaults").click()
        sheet.locator(f'input[data-picks="person_chats:{world["olga"]["id"]}"]').check()
        sheet.locator(".cmp-hold-go").click()
        expect(sheet).to_contain_text("Choose at least one vault.")
        sheet.locator(f'input[data-vault-id="{world["vid"]}"]').check()
        sheet.locator(".cmp-hold-go").click()
        _step_up(page, ada, codes)
        card = page.locator('.cmp-hold:has(.cmp-status[data-status="hold_only"])',
                            has_text="the chats of " + world["olga"]["_username"])
        expect(card).to_be_visible(timeout=15000)
        world["cases"].append(card.get_attribute("data-case-id"))
        assert _errors(page) == [], _errors(page)
    finally:
        _close(page)
