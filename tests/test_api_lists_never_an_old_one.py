"""A page that asks for its lists of vaults and chats says which one it has. Whatever the person changed themselves, and
whatever was taken from them since, the answer is then the new list: never the word that nothing is new.
"""
import pytest

from conftest import ApiClient, unique

pytestmark = pytest.mark.integration

VAULTS, CHATS = "/vaults", "/chat/conversations"


def _ok(answer):
    assert answer.status_code in (200, 201, 204), (answer.status_code, answer.text)
    return answer.json() if answer.content else None


class Page:
    """Somebody's page with one of the lists: what it has, and its mark."""

    def __init__(self, client, path):
        self.client, self.path = client, path
        self._take(client.get(path))

    def _take(self, answer):
        assert answer.status_code == 200, answer.text
        self.tag, self.has = answer.headers["ETag"], answer.json()

    def rows(self):
        return {one["id"]: one for one in (self.has if self.path == VAULTS else self.has["conversations"])}

    def new(self, what):
        """After ``what``: a new list, and the one that somebody without a mark gets."""
        answer = self.client.get(self.path, headers={"If-None-Match": self.tag})
        assert answer.status_code == 200, f"after {what}: the old list counts as the newest"
        self._take(answer)
        self.same(what)
        return self.rows()

    def same(self, what):
        """Nothing is new, and that is true."""
        answer = self.client.get(self.path, headers={"If-None-Match": self.tag})
        whole = self.client.get(self.path)
        if answer.status_code == 304:
            assert whole.json() == self.has, f"after {what}: told that nothing is new"
        else:
            self._take(answer)
            assert whole.json() == self.has


@pytest.fixture
def two(admin):
    made = [admin.create_user(username=unique(name)) for name in ("ada", "bob")]
    clients = []
    for user in made:
        clients.append(ApiClient())
        clients[-1].login(user["_username"], user["_password"])
    yield clients[0], clients[1], made[1]["id"]
    for user in made:
        admin.delete_user(user["id"])


def test_the_list_of_vaults(two):
    ada, bob, bobs_id = two
    page = Page(ada, VAULTS)
    vid = ada.create_vault(name="before")["id"]
    assert page.new("making a vault")[vid]["name"] == "before"
    _ok(ada.patch(f"/vaults/{vid}", json={"name": "after"}))
    assert page.new("a new name")[vid]["name"] == "after"
    _ok(ada.put(f"/vaults/{vid}/favorite"))
    page.new("a star")
    _ok(ada.post(f"/vaults/{vid}/files", files=[("files", ("one.txt", b"x", "text/plain"))]))
    page.new("an upload")

    others = Page(bob, VAULTS)
    _ok(ada.post(f"/vaults/{vid}/permissions", json={"user_id": bobs_id, "level": "write"}))
    assert vid in others.new("being let in")
    _ok(ada.post(f"/vaults/{vid}/permissions", json={"user_id": bobs_id, "level": "read"}))
    others.new("a lesser right")
    _ok(ada.delete(f"/vaults/{vid}/permissions/{bobs_id}"))
    assert vid not in others.new("being taken out")

    _ok(ada.delete_vault(vid))
    assert vid not in page.new("deleting it")


def test_the_list_of_chats(two):
    ada, bob, bobs_id = two
    page, others = Page(ada, CHATS), Page(bob, CHATS)
    made = _ok(ada.post(CHATS, json={"title": "before", "people": [bobs_id]}))
    cid = made["conversation"]["id"]
    assert made["invited"] == [] and page.new("making a group")[cid]["title"] == "before"
    assert cid in others.new("being let in")
    _ok(ada.patch(f"{CHATS}/{cid}", json={"title": "after"}))
    assert page.new("a new name")[cid]["title"] == "after"
    assert others.new("somebody else's new name")[cid]["title"] == "after"
    _ok(ada.patch(f"{CHATS}/{cid}", json={"muted": True}))
    assert page.new("muting it")[cid]["muted"] is True
    sent = _ok(ada.post(f"{CHATS}/{cid}/messages", json={"text": "a word"}))["message"]
    page.new("writing")
    assert others.new("a message")[cid]["unread"] == 1
    _ok(bob.post(f"{CHATS}/{cid}/read", json={"seq": sent["seq"]}))
    assert others.new("reading it")[cid]["unread"] == 0
    _ok(ada.delete(f"{CHATS}/{cid}/members/{bobs_id}"))
    assert cid not in others.new("being taken out")
    page.new("taking somebody out")
    _ok(ada.post(f"{CHATS}/{cid}/leave"))
    assert cid not in page.new("leaving")
