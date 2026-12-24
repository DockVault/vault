"""The Upload links page of a person who must make zero-knowledge vaults (static/js/app.js, GET /receiver-policy).

An upload link's vault is a standard one, so such a person makes none: the page says why in place of "New upload link",
before a form is filled in, and the server refuses it in the same words. The link they made before stays in the list and
goes on receiving. Against the running vault, whose administrators require zero-knowledge vaults for the length of the
test. The rule itself, offline: tests/test_upload_link_needs_a_standard_vault.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import BASE_URL, ApiClient, unique
from test_api_receivers import _mk_receiver, _mk_tag, receivers_enabled  # noqa: F401

pytestmark = pytest.mark.ui

REQUIRED = "Your organization requires zero-knowledge vaults, and an upload link's vault is a standard one."


@pytest.fixture
def required(admin):
    """Turn the administrators' requirement on (``required(True)``) and off; as it was saved at the end."""
    saved = admin.get("/settings").json()
    before = {"zero_knowledge_enabled": saved.get("zero_knowledge_enabled") is not False,
              "force_zero_knowledge": saved.get("force_zero_knowledge") is True,
              "standard_vault_allowed_groups": saved.get("standard_vault_allowed_groups") or []}

    def put(values):
        answer = admin.put("/settings", json=values)
        assert answer.status_code in (200, 204), answer.text
    yield lambda on: put({"zero_knowledge_enabled": True, "force_zero_knowledge": on,
                          "standard_vault_allowed_groups": []})
    put(before)


@pytest.fixture
def person(admin):
    u = admin.create_user(role="user")
    yield u
    admin.delete_user(u["id"])


def _open_links(page: Page):
    page.click('.sidebar-item[data-section="uploadlinks"]')
    expect(page.locator("#receivers-list .spinner")).to_have_count(0, timeout=15000)


def test_the_page_says_why_no_link_can_be_made_and_keeps_the_one_there(page: Page, admin, anon, person, required,
                                                                       receivers_enabled):  # noqa: F811
    required(False)
    tag = _mk_tag(admin)
    mine = ApiClient(BASE_URL)
    mine.login(person["_username"], person["_password"])
    label = unique("before")
    made = _mk_receiver(mine, tag, label=label)

    required(True)
    vaults = {v["id"] for v in mine.get("/vaults").json()}
    refused = mine.post("/receivers", json={"tag_id": tag["id"], "max_total_bytes": 1024 * 1024})
    assert (refused.status_code, refused.json()["detail"]) == (403, REQUIRED)
    assert {v["id"] for v in mine.get("/vaults").json()} == vaults, "nothing is made"

    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", person["_username"])
    page.fill("#password", person["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    expect(page.locator("#nav-uploadlinks")).to_be_visible(timeout=15000)
    _open_links(page)
    expect(page.locator("#receiver-new-reason")).to_have_text(REQUIRED)
    expect(page.locator("#receiver-new-btn")).to_be_hidden()
    expect(page.locator("#receivers-list")).to_contain_text(label)
    expect(page.locator("#qa-upload-link")).to_have_count(0)

    started = anon.post(f"/receivers/{made['token']}/upload-session",
                        json={"filename": "a.txt", "total_size": 1, "total_chunks": 1})
    assert started.status_code == 200, started.text

    required(False)
    page.reload()
    expect(page.locator("#nav-uploadlinks")).to_be_visible(timeout=15000)
    _open_links(page)
    expect(page.locator("#receiver-new-btn")).to_be_visible()
    expect(page.locator("#receiver-new-btn")).to_have_text(re.compile("upload link", re.I))
    expect(page.locator("#receiver-new-reason")).to_be_hidden()
