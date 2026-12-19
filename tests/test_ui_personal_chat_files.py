"""UI on a personal deployment (DEPLOYMENT_PROFILE=personal, ADMIN_SURFACE=on_demand, at its web address): a copy
received in Chats, moved from the Shared folder into a folder of the person's main vault with "Move to a folder…",
is the same file in a new place. The person stores no more than before, and their own limits (1 vault, 1 GB, the
profile's defaults) are the same after the move.

These run against such a stack only (they skip elsewhere): the CI lanes do not start one, so run them on a stack
started with that profile. People are invited from the host, as tests/test_ui_personal_profile.py does, and become
each other's contacts at the web address.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL
from test_ui_chat_files import _copy_of, _names_in, _send, _upload_one
from test_ui_personal_profile import person, personal_stack, sign_in  # noqa: F401 -- fixtures of this module too

pytestmark = pytest.mark.ui

GB = 1024 ** 3


def _client(name, password):
    c = ApiClient(BASE_URL)
    c.login(name, password)
    return c


def _contacts(a, a_name, b, b_name):
    """Make ``b`` a contact of ``a``: ``a`` findable by anyone, ``b`` asks, ``a`` accepts."""
    assert a.put("/account/privacy", json={"findable_by": "anyone"}).status_code == 200
    assert b.post("/contacts/requests", json={"username": a_name}).status_code == 202
    waiting = [r for r in a.get("/contacts/requests").json().get("incoming", []) if r["from"]["username"] == b_name]
    assert waiting, "the request did not arrive"
    assert a.post(f"/contacts/requests/{waiting[0]['id']}/accept").status_code == 200


def test_a_received_copy_moved_to_a_folder_leaves_the_persons_limit_untouched(page: Page, person):
    ada_name, password = person("ada")
    bob_name, _ = person("bob")
    ada, bob = _client(ada_name, password), _client(bob_name, password)
    _contacts(ada, ada_name, bob, bob_name)
    ada_main = ada.get("/vaults/default").json()["vault_id"]
    home = bob.get("/vaults/default").json()
    bob_main, shared = home["vault_id"], home["shared_folder_id"]
    bob_id = bob.get("/users/me").json()["id"]
    cid = ada.post("/chat/conversations", json={"people": [bob_id]}).json()["conversation"]["id"]
    _send(ada, cid, "the plan", ada_main, _upload_one(ada, ada_main, "plan.txt", b"the plan" * 64))
    copy = _copy_of(bob, cid, "plan.txt")
    made = bob.post(f"/vaults/{bob_main}/folders", json={"name": "Reports"})
    assert made.status_code in (200, 201), made.text
    reports = made.json()["folder"]["id"]
    before = bob.get("/account/plan").json()
    assert before["limits"]["storage_bytes"] == GB and before["limits"]["vaults"] == 1, before["limits"]
    assert before["use"]["stored_bytes"] >= 512                                   # the copy counts once

    page.set_viewport_size({"width": 390, "height": 844})
    sign_in(page, bob_name, password)
    page.goto(f"/#chat={cid}")
    expect(page.locator(".chat-main .chat-input")).to_be_visible(timeout=15000)
    card = page.locator(".chat-main .chat-file.is-delivered", has_text="plan.txt")
    expect(card).to_contain_text("in your Shared folder")
    card.locator('.chat-file-btn[title="Move to a folder…"]').click()             # in sight and free to press
    picker = page.locator("#chat-picker-modal")
    expect(picker).to_be_visible()
    picker.locator(".chat-picker-folder", has_text="Reports").click()
    picker.locator(".btn-primary", has_text="Move here").click()
    expect(picker).to_have_count(0)
    expect(page.locator(".toast", has_text="Moved to Reports")).to_be_visible()

    assert "plan.txt" not in _names_in(bob, bob_main, shared)
    assert _names_in(bob, bob_main, reports) == {"plan.txt": copy["file_id"]}
    assert bob.get("/account/plan").json() == before                              # same use, same 1 GB
    assert len(bob.get("/vaults").json()) == 1                                    # no vault was made for it
