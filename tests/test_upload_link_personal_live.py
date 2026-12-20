"""Live, on a personal deployment (DEPLOYMENT_PROFILE=personal): someone who already has their one vault makes an
upload link beside it, and what a sender uploads goes into that vault with one press.

Their own limits are the profile's (1 vault, 1 GB) throughout. The link's vault is not a second vault of theirs and
sets nothing aside; only the bytes stored count, once, wherever they are. Their one vault becomes their main vault as
it is, a folder of theirs named Shared included, and the audit log says so once. Revoking the link, its vault empty,
deletes both.

It runs on such a stack only: people are invited from the host, as in tests/test_ui_personal_profile.py.
"""
import pytest

from conftest import ApiClient, BASE_URL, unique
from _account_change_helpers import psql
from test_api_upload_links_collect import _upload
from test_ui_personal_profile import host, person, personal_stack  # noqa: F401 -- fixtures of this module too

pytestmark = pytest.mark.integration

GB = 1024 ** 3
MB = 1024 ** 2


def _plan(client):
    answer = client.get("/account/plan")
    assert answer.status_code == 200, answer.text
    return answer.json()


@pytest.fixture
def tag(admin):
    """A tag every account made after it may use, asking for nothing but the link. Deleted after."""
    made = admin.post("/receiver-tags", json={"name": unique("rtag"), "min_token_len": 6, "require_secret": "none",
                                              "max_total_bytes_cap": GB, "auto_enroll_new_users": True})
    assert made.status_code == 200, made.text
    yield made.json()["id"]
    admin.delete(f"/receiver-tags/{made.json()['id']}")


def test_a_link_beside_the_persons_one_vault_collects_and_moves_into_it(tag, person):
    name, password = person("link")
    host("set-entitlements", "--username", name, "--confirm-username", name, "--public-links", "on")
    me = ApiClient(BASE_URL)
    me.login(name, password)
    made = me.post("/vaults", json={"name": "Home", "size_limit": 512 * MB})
    assert made.status_code in (200, 201), made.text
    home = (made.json().get("vault") or made.json())["id"]
    mine = me.post(f"/vaults/{home}/folders", json={"name": "Shared"})
    assert mine.status_code in (200, 201), mine.text
    mine = mine.json()["folder"]["id"]
    plan = _plan(me)
    assert plan["limits"]["vaults"] == 1 and plan["limits"]["storage_bytes"] == GB, plan["limits"]
    assert plan["use"]["vaults"] == 1, plan["use"]

    link = me.post("/receivers", json={"tag_id": tag, "label": "Tax papers", "max_total_bytes": 100 * MB})
    assert link.status_code == 200, link.text
    link = link.json()
    assert _plan(me)["use"] == plan["use"], "the link's vault is no second vault of theirs and stores nothing yet"
    content = b"a page" * 200
    sent = _upload(ApiClient(BASE_URL), link["token"], "page.txt", content)
    assert sent.status_code == 200, sent.text
    assert _plan(me)["use"]["stored_bytes"] == plan["use"]["stored_bytes"] + len(content)

    main = me.get("/vaults/default").json()
    assert main["vault_id"] == home and main["shared_folder_id"] != mine
    assert me.get("/vaults/default").json() == main
    assert psql("SELECT count(*) FROM audit_logs WHERE action = 'default_vault_taken' "
                f"AND resource_id = '{home}'") == "1"
    moved = me.post(f"/receivers/{link['id']}/move-to-main-vault", json={})
    assert moved.status_code == 200, moved.text
    moved = moved.json()
    assert (moved["moved_count"], moved["not_moved_count"], moved["vault_deleted"]) == (1, 0, False), moved
    items = me.get(f"/vaults/{home}/files", params={"folder_id": moved["folder_id"]}).json()["items"]
    assert [i["name"] for i in items if i["type"] == "file"] == ["page.txt"]
    got = me.get(f"/vaults/{home}/files/{next(i['id'] for i in items if i['type'] == 'file')}/download")
    assert got.content == content
    assert _plan(me)["use"]["stored_bytes"] == plan["use"]["stored_bytes"] + len(content), "counted once, moved"

    ended = me.post(f"/receivers/{link['id']}/revoke", json={})
    assert ended.status_code == 200 and ended.json()["vault_deleted"] is True, ended.text
    assert psql(f"SELECT count(*) FROM vaults WHERE id = '{link['vault_id']}'") == "0"
    assert [v["id"] for v in me.get("/vaults").json()] == [home]
    assert _plan(me)["use"]["vaults"] == 1


def test_the_profiles_five_links_fit_beside_a_full_size_main_vault_and_a_sixth_is_refused(tag, person):
    name, password = person("five")
    host("set-entitlements", "--username", name, "--confirm-username", name, "--public-links", "on")
    me = ApiClient(BASE_URL)
    me.login(name, password)
    main = me.get("/vaults/default").json()
    assert main["vault_id"], main
    assert int(psql(f"SELECT size_limit FROM vaults WHERE id = '{main['vault_id']}'")) == GB
    links = []
    for n in range(5):
        made = me.post("/receivers", json={"tag_id": tag, "label": f"Link {n}", "max_total_bytes": GB})
        assert made.status_code == 200, made.text
        links.append(made.json()["id"])

    def one_more():
        return me.post("/receivers", json={"tag_id": tag, "label": "One more", "max_total_bytes": GB})
    sixth = one_more()
    assert sixth.status_code == 409 and "5" in sixth.text, sixth.text
    assert _plan(me)["use"]["vaults"] == 1
    # A link that ended leaves its place to a new one, and to one alone.
    ended = me.post(f"/receivers/{links[0]}/revoke", json={})
    assert ended.status_code == 200, ended.text
    again = one_more()
    assert again.status_code == 200, again.text
    assert one_more().status_code == 409
