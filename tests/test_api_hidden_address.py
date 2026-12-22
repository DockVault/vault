"""Whoever hides from their contacts too, on the running vault (PostgreSQL): the contact who runs a vault and a secure
room with them is shown no email address of theirs in either list of people, and finds them by it in no search, not
where the chat reaches everyone either. One who lets their contacts find them, and a guest of the room, are the
controls. tests/test_hidden_address.py holds the rule offline."""
import time
import uuid

import pytest

from _chat_settings_live import put_chat_setting
from conftest import BASE_URL, ApiClient, personal, unique

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(personal(), reason="a personal vault shows no address to anybody but administrators, "
                                                    "whatever a person chose")]


def _ok(r, *codes):
    assert r.status_code in (codes or (200, 201, 202)), (r.request.method, r.request.url, r.status_code, r.text)
    return r.json()


def _chose(client, findable_by):
    _ok(client.put("/account/privacy", json={"findable_by": findable_by}))


@pytest.fixture
def circle(admin):
    """ada's vault and room, with hugo and cleo, both her contacts, and a guest of the room. Every address begins with
    letters of its own, which no username holds."""
    made, clients = {}, {}

    def person(name, role="user", domain="example.com"):
        email = f"{uuid.uuid4().hex[:12]}@{domain}"
        user = admin.create_user(username=unique(name), email=email, role=role)
        clients[name] = ApiClient(BASE_URL)
        clients[name].login(user["_username"], user["_password"])
        made[name] = dict(user, address=email)
    outside = f"{uuid.uuid4().hex[:10]}.example"
    vault = None
    try:
        for name in ("ada", "hugo", "cleo"):
            person(name)
        person("gale", role="external", domain=outside)
        ada = clients["ada"]
        _ok(admin.post(f"/permissions/users/{made['ada']['id']}/grant", json={"endpoint_group": "ROOM_CREATE"}))
        vault = ada.create_vault()
        room = _ok(ada.post("/rooms", json={"name": "Hidden addresses"}))["id"]
        for name in ("hugo", "cleo"):
            _chose(clients[name], "anyone")
            _ok(ada.post("/contacts/requests", json={"username": made[name]["_username"]}))
            asked, = _ok(clients[name].get("/contacts/requests"))["incoming"]
            _ok(clients[name].post(f"/contacts/requests/{asked['id']}/accept"))
            _ok(ada.post(f"/vaults/{vault['id']}/permissions", json={"user_id": made[name]["id"], "level": "read"}))
            _ok(ada.post(f"/rooms/{room}/members", json={"user_id": made[name]["id"], "role": "member"}))
        _ok(ada.post(f"/rooms/{room}/allow", json={"kind": "domain", "value": outside}))
        _ok(ada.post(f"/rooms/{room}/members", json={"user_id": made["gale"]["id"], "role": "member"}))
        yield {"made": made, "clients": clients, "vault": vault["id"], "room": room}
    finally:
        if vault is not None:
            clients["ada"].delete_vault(vault["id"])
        for user in made.values():
            admin.delete_user(user["id"])


def _addresses(circle, client):
    """The address each list of people gives ``client``: {name: address or None}, of the vault and of the room."""
    name_of = {user["id"]: name for name, user in circle["made"].items()}
    vault = _ok(client.get(f"/vaults/{circle['vault']}/permissions"))
    room = _ok(client.get(f"/rooms/{circle['room']}/members"))["members"]
    return ({name_of[row["user_id"]]: row["email"] for row in vault},
            {name_of[row["id"]]: row.get("email") for row in room})


def _the_addresses(circle, *hidden):
    everybodys = {name: None if name in hidden else user["address"] for name, user in circle["made"].items()}
    return {name: everybodys[name] for name in ("hugo", "cleo")}, everybodys


def test_the_people_of_a_vault_and_of_a_room_are_listed_without_the_address_of_one_who_hid(circle, admin):
    ada, clients = circle["clients"]["ada"], circle["clients"]
    assert _addresses(circle, ada) == _the_addresses(circle), "nobody hid"
    for name in ("hugo", "gale"):
        _chose(clients[name], "nobody")
    _chose(clients["cleo"], "contacts")
    assert _addresses(circle, ada) == _the_addresses(circle, "hugo"), "a guest's stays with who let it in"
    _chose(ada, "nobody")
    assert _addresses(circle, ada) == _the_addresses(circle, "hugo"), "her own she still sees"
    listed = _ok(admin.get(f"/vaults/{circle['vault']}/permissions"))
    assert {row["email"] for row in listed} == {circle["made"][name]["address"] for name in ("hugo", "cleo")}, \
        "an administrator sees them all"


def _found(circle, client, text):
    """Who each search finds for ``text``: people to share with, to message, in the search box, to add to a room."""
    names = {user["_username"]: name for name, user in circle["made"].items()}
    answers = {
        "share": _ok(client.get("/users/search", params={"q": text})),
        "message": _ok(client.get("/chat/people", params={"q": text}))["people"],
        "search box": _ok(client.get("/search", params={"q": text}))["people"],
        "room": _ok(client.get(f"/rooms/{circle['other_room']}/people", params={"q": text}))["people"]}
    return {where: [names.get(p["username"], p["username"]) for p in found] for where, found in answers.items()}


def test_no_search_finds_one_who_hid_by_the_address(circle, admin):
    ada, clients, made = circle["clients"]["ada"], circle["clients"], circle["made"]
    circle["other_room"] = _ok(ada.post("/rooms", json={"name": "Nobody in it yet"}))["id"]
    everywhere = ("share", "message", "search box", "room")

    def nobody_by(name):
        for text in (made[name]["address"][:4], made[name]["address"]):
            assert _found(circle, ada, text) == {where: [] for where in everywhere}, text
    assert _found(circle, ada, made["hugo"]["address"][:4]) == {where: ["hugo"] for where in everywhere}, "the control"
    _chose(clients["hugo"], "nobody")
    _chose(clients["cleo"], "contacts")
    nobody_by("hugo")
    _ok(put_chat_setting(admin, "chat_reach", "everyone"))
    try:
        time.sleep(6)                           # each process reads a changed setting again within five seconds
        found = _found(circle, ada, made["hugo"]["_username"])
        assert found["message"] == found["search box"] == ["hugo"], "his name finds him where the chat reaches everyone"
        nobody_by("hugo")
        assert _found(circle, ada, made["cleo"]["address"][:4]) == {where: ["cleo"] for where in everywhere}
    finally:
        _ok(put_chat_setting(admin, "chat_reach", None))
        time.sleep(6)
