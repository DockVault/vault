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
        rows = [page.locator("#vault-grant-list .pick-row", has_text=one["_username"]) for one in (changed, same)]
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
