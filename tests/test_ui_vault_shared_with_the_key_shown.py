"""UI: an encrypted vault is shared with the key whose security code stands in the dialog, in real browsers with real
keys: a vault that names another one at the press gets nothing locked for it. The dialog's cases one by one:
tests/test_vault_shared_with_the_key_shown.py."""
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.sync_api import expect

from conftest import BASE_URL, unique
from test_ui_e2e import _create_zk_vault_via_ui, _login
from test_ui_zk_background import _people
from test_ui_zk_key_proof import PASSPHRASE, _keyed, zk  # noqa: F401 (zk is a fixture)
from test_ui_zk_rekey_notice import _open_vault

pytestmark = pytest.mark.ui


def _another_key():
    key = ec.generate_private_key(ec.SECP384R1()).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def test_a_key_that_was_never_shown_gets_nothing(browser, admin, zk):  # noqa: F811
    """Two people are ticked, and at the press the vault names another key for one. Mutations: the answer of the press
    used, so the vault's key is locked for it; the other person shared with all the same: caught."""
    owner, co = zk()
    tag = unique("shown")
    people = _people(admin, tag, 2)
    (changed, cc), (same, cs) = people
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()
    vid = None
    try:
        for _person, client in people:
            _keyed(client)
        _login(page, owner["_username"], owner["_password"])
        vid = _create_zk_vault_via_ui(page, co, PASSPHRASE)
        _open_vault(page, vid)
        sent, looks, false = [], [], _another_key()
        page.on("request", lambda r: sent.append(json.loads(r.post_data)["user_id"]) if r.method == "POST"
                and r.url.endswith(("/members", f"/vaults/{vid}/permissions")) else None)

        def look(route):
            looks.append(1)
            answer = route.fetch()
            route.fulfill(response=answer, json={**answer.json(), **({"public_key": false} if len(looks) == 2 else {})})
        page.route(f"**/ecc/users/{changed['id']}/public-key", look)
        page.click('[data-vault-tab="permissions"]')
        page.click("#add-permission-btn")
        page.fill("#vault-grant-search", tag)
        rows = [page.locator("#vault-grant-list .person-row", has_text=one["_username"]) for one in (changed, same)]
        for row in rows:
            row.locator("input").check()
        codes = [row.locator("[data-key-fingerprint]") for row in rows]
        for code in codes:
            expect(code).to_be_visible()
        before = codes[0].inner_text()

        page.click("#vault-grant-confirm")
        expect(rows[0].get_by_role("alert")).to_have_text(
            "Their security code changed. Compare it again before sharing.")
        expect(page.get_by_text(f"There is a new security code for {changed['_username']}: compare it")).to_be_visible()
        expect(codes[0]).not_to_have_text(before)
        expect(rows[1].get_by_role("alert")).to_have_count(0)
        assert sent == [] and [c.get(f"/ecc/vaults/{vid}/keys").status_code for c in (cc, cs)] == [403, 403]

        # The vault names the right one again: that one, too, is looked at first.
        page.click("#vault-grant-confirm")
        expect(codes[0]).to_have_text(before)
        assert sent == []
        page.click("#vault-grant-confirm")
        expect(page.locator("#vault-grant-modal")).to_be_hidden(timeout=15000)
        assert sorted(sent) == sorted([changed["id"], same["id"]] * 2)
        assert [c.get(f"/ecc/vaults/{vid}/keys").json()["has_access"] for c in (cc, cs)] == [True, True]
    finally:
        ctx.close()
        if vid:
            co.delete_vault(vid)
        for person, _client in people:
            admin.delete_user(person["id"])


# How long the button stays off once a person's code stands there, and what the button was at that moment.
MEASURE = """(id) => new Promise((done) => {
    const button = document.getElementById('vault-grant-confirm');
    const box = document.querySelector(`#vault-grant-list input[value="${id}"]`).closest('.person-row')
        .querySelector('.grant-key-info');
    let at = 0, was;
    const look = () => {
        if (!at && box.querySelector('[data-key-fingerprint]')) { at = performance.now(); was = button.disabled; }
        if (at && !button.disabled) { watch.disconnect(); done([was, performance.now() - at]); }
    };
    const watch = new MutationObserver(look);
    watch.observe(document.getElementById('vault-grant-modal'), { subtree: true, childList: true, attributes: true });
    box.closest('.person-row').querySelector('input').click();
})"""


def test_new_codes_are_looked_at_named_and_leave_the_keyboard_beside_them(browser, admin, zk):  # noqa: F811
    """Three people, whose codes are all others at the press. Mutations: a code that came by a tick counts at once; the
    second made ten milliseconds; the third person only counted; the keyboard put on the tick box, or taken out of the
    search; the next opening says what the last one waited for: caught."""
    owner, co = zk()
    tag = unique("looked")
    people = _people(admin, tag, 3)
    names = [one["_username"] for one, _client in people]
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()
    vid = None
    try:
        for _person, client in people:
            _keyed(client)
        _login(page, owner["_username"], owner["_password"])
        vid = _create_zk_vault_via_ui(page, co, PASSPHRASE)
        _open_vault(page, vid)
        sent, named, held = [], {}, []
        page.on("request", lambda r: sent.append(r.url) if r.method == "POST"
                and r.url.endswith(("/members", f"/vaults/{vid}/permissions")) else None)

        def look(route):
            who = route.request.url.split("/")[-2]
            answer = route.fetch()
            got = {**answer.json(), **({"public_key": named[who]} if who in named else {})}
            if held:
                held.append(lambda: route.fulfill(response=answer, json=got))
            else:
                route.fulfill(response=answer, json=got)
        page.route("**/ecc/users/*/public-key", look)
        page.click('[data-vault-tab="permissions"]')
        page.click("#add-permission-btn")
        page.fill("#vault-grant-search", tag)
        rows = [page.locator("#vault-grant-list .person-row", has_text=name) for name in names]
        confirm = page.locator("#vault-grant-confirm")
        for row, (person, _client) in zip(rows, people):
            expect(row).to_be_visible()
            was_off, stayed = page.evaluate(MEASURE, person["id"])
            assert was_off and 900 < stayed < 5000, stayed

        def others():
            named.update({person["id"]: _another_key() for person, _client in people})

        others()
        confirm.focus()
        page.keyboard.press("Space")
        for name in names:
            expect(page.locator("#toast-container")).to_contain_text(name)
        for row in rows:
            expect(row.get_by_role("alert")).to_have_text(
                "Their security code changed. Compare it again before sharing.")
        expect(rows[0].locator(".grant-key-info")).to_be_focused()
        expect(rows[0]).to_be_in_viewport()
        page.keyboard.press("Space")
        for row in rows:
            expect(row.locator("input")).to_be_checked()

        # Somebody who types in the search while the vault is asked goes on typing there.
        expect(confirm).to_be_enabled()
        others()
        held.append(None)
        confirm.click()
        expect(page.locator("#vault-grant-count")).to_contain_text("once more")
        page.locator("#vault-grant-search").focus()
        while len(held) < 4:
            page.wait_for_timeout(20)
        answers, held[:] = held[1:], []
        for go in answers:
            go()
        expect(confirm).to_be_enabled(timeout=10000)
        page.keyboard.type(" x")
        expect(page.locator("#vault-grant-search")).to_be_focused()
        expect(page.locator("#vault-grant-search")).to_have_value(tag + " x")

        # Closed while the vault is asked, and opened again where the people cannot be loaded.
        page.fill("#vault-grant-search", tag)
        for row in rows:
            row.locator("input").check()
        expect(confirm).to_be_enabled(timeout=10000)
        held.append(None)
        confirm.click()
        expect(page.locator("#vault-grant-count")).to_contain_text("once more")
        page.route(f"**/vaults/{vid}/permissions", lambda route: route.fulfill(status=500, json={"detail": "no"}))
        page.click("#vault-grant-modal .close-modal-btn >> nth=0")
        page.evaluate("() => openVaultGrantModal()")
        expect(page.locator("#vault-grant-list")).to_contain_text("Failed to load users")
        expect(page.locator("#vault-grant-count")).to_have_text("")
        answers, held[:] = held[1:], []
        for go in answers:
            go()
        assert sent == []
    finally:
        ctx.close()
        if vid:
            co.delete_vault(vid)
        for person, _client in people:
            admin.delete_user(person["id"])
