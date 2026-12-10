"""Secure rooms on the running app (app/api/rooms_router.py).

  * a room made, named, listed for its members only; anyone else (the vault's own or from outside) is answered as if
    it did not exist, for every route;
  * the allow list: an account from outside joins only once its address's domain (or the address) is on it, a public
    mail domain asks to be confirmed, taking an entry off names who no longer qualifies;
  * roles: a person from outside is never an admin, an overseer is a manager, the last admin keeps the role;
  * a manager from outside adds only people from outside the list lets in;
  * the room's guest maximum;
  * an account from outside sees the rooms it is in and may not make one; a request without a session is refused
    (a temporary credential: tests/test_rooms_core.py).
"""
import uuid

import pytest

from conftest import ApiClient, BASE_URL, unique

pytestmark = pytest.mark.integration


@pytest.fixture
def people(admin):
    made = []

    def make(first="ada", *, role="user", domain="example.com"):
        name = unique(first)
        user = admin.create_user(username=name, role=role, email=f"{name}@{domain}")
        made.append(user["id"])
        c = ApiClient(BASE_URL)
        c.login(user["_username"], user["_password"])
        return c, user
    yield make
    for uid in made:
        try:
            admin.delete_user(uid)
        except Exception:  # noqa: BLE001 -- best-effort cleanup
            pass


@pytest.fixture
def room_of(people):
    """A room made by a person of the vault, removed with that person's account."""
    def make(name="Deal room"):
        c, user = people("ada")
        room = _ok(c.post("/rooms", json={"name": name}))
        return c, user, room
    return make


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _domain():
    return f"{uuid.uuid4().hex[:10]}.example"


def _add(c, rid, uid, role="member"):
    return c.post(f"/rooms/{rid}/members", json={"user_id": str(uid), "role": role})


def test_a_room_is_seen_by_its_members_only(room_of, people):
    ada, ada_u, room = room_of("Project  Falcon")
    rid = room["id"]
    assert room["name"] == "Project Falcon" and room["role"] == "admin" and room["guests"] == 0
    assert [r["id"] for r in _ok(ada.get("/rooms"))["rooms"]] == [rid]
    bob, _ = people("bob")
    dom = _domain()
    eve, _ = people("eve", role="external", domain=dom)
    entry = _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))["allow"][0]
    for stranger in (bob, eve):
        assert all(r["id"] != rid for r in _ok(stranger.get("/rooms"))["rooms"])
        for r in (stranger.get(f"/rooms/{rid}"), stranger.get(f"/rooms/{rid}/members"),
                  stranger.patch(f"/rooms/{rid}", json={"name": "x"}),
                  _add(stranger, rid, ada_u["id"]),
                  stranger.patch(f"/rooms/{rid}/members/{ada_u['id']}", json={"role": "member"}),
                  stranger.delete(f"/rooms/{rid}/members/{ada_u['id']}"),
                  stranger.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": "x.example"}),
                  stranger.delete(f"/rooms/{rid}/allow/{entry['id']}"),
                  stranger.get(f"/rooms/{uuid.uuid4()}"), stranger.get("/rooms/not-an-id")):
            assert r.status_code == 404 and r.json()["detail"] == "Room not found.", (r.request.url, r.text)


def test_people_from_outside_join_only_through_the_list(room_of, people):
    ada, _, room = room_of()
    rid = room["id"]
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    erin, erin_u = people("erin", role="external", domain=dom)
    olga, olga_u = people("olga", role="external", domain=_domain())
    assert _add(ada, rid, eve_u["id"]).status_code == 403
    r = ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": "gmail.com"})
    assert r.status_code == 409 and "lets anyone in" in r.json()["detail"]
    entry = _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom.upper()}))["allow"][0]
    assert entry["value"] == dom
    assert _add(ada, rid, eve_u["id"], role="admin").status_code == 403
    members = _ok(_add(ada, rid, eve_u["id"], role="manager"))["members"]
    assert {m["username"]: m["side"] for m in members if m["external"]} == {eve_u["_username"]: dom}

    # The guest sees the room and its people, but not their addresses; it may not make a room.
    config = _ok(eve.get("/rooms/config"))
    assert config["available"] and not config["may_create"] and config["external"]
    assert eve.post("/rooms", json={"name": "mine"}).status_code == 403
    seen = _ok(eve.get(f"/rooms/{rid}"))
    assert seen["role"] == "manager" and seen["allow"][0]["value"] == dom

    # A manager from outside adds only people from outside the list lets in.
    assert _add(eve, rid, olga_u["id"]).status_code == 403
    _ok(_add(eve, rid, erin_u["id"]))
    assert "email" not in _ok(erin.get(f"/rooms/{rid}/members"))["members"][0]
    assert _add(eve, rid, erin_u["id"], role="manager").status_code == 403

    # Taking the domain off the list names who no longer qualifies, and removes nobody.
    out = _ok(ada.delete(f"/rooms/{rid}/allow/{entry['id']}"))
    assert set(out["no_longer_allowed"]) == {eve_u["id"], erin_u["id"]} and out["guests"] == 2
    assert olga.get(f"/rooms/{rid}").status_code == 404


def test_roles_and_the_last_admin(room_of, people):
    ada, ada_u, room = room_of()
    rid = room["id"]
    bob, bob_u = people("bob")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "address", "value": eve_u["email"]}))
    _ok(_add(ada, rid, eve_u["id"]))
    _ok(_add(ada, rid, bob_u["id"], role="manager"))
    assert ada.delete(f"/rooms/{rid}/members/{ada_u['id']}").status_code == 409
    assert ada.patch(f"/rooms/{rid}/members/{eve_u['id']}", json={"role": "admin"}).status_code == 403
    assert ada.patch(f"/rooms/{rid}/members/{eve_u['id']}", json={"overseer": True}).status_code == 400
    people_now = _ok(ada.patch(f"/rooms/{rid}/members/{eve_u['id']}", json={"role": "manager", "overseer": True}))
    assert [(m["role"], m["overseer"]) for m in people_now["members"] if m["id"] == eve_u["id"]] == [("manager", True)]
    assert bob.patch(f"/rooms/{rid}/members/{eve_u['id']}", json={"role": "member"}).status_code == 403
    assert bob.delete(f"/rooms/{rid}/members/{eve_u['id']}").status_code == 403     # a manager, not a member
    _ok(ada.patch(f"/rooms/{rid}/members/{bob_u['id']}", json={"role": "admin"}))
    assert _ok(ada.delete(f"/rooms/{rid}/members/{ada_u['id']}")) == {"left": True}
    assert ada.get(f"/rooms/{rid}").status_code == 404


def test_the_guest_maximum(room_of, people):
    ada, _, room = room_of()
    rid = room["id"]
    dom = _domain()
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    assert _ok(ada.patch(f"/rooms/{rid}", json={"guest_maximum": 1}))["own_guest_maximum"] == 1
    assert ada.patch(f"/rooms/{rid}", json={"guest_maximum": -1}).status_code == 400
    assert ada.patch(f"/rooms/{rid}", json={"guest_maximum": "lots"}).status_code == 400
    _, eve_u = people("eve", role="external", domain=dom)
    _, erin_u = people("erin", role="external", domain=dom)
    _ok(_add(ada, rid, eve_u["id"]))
    r = _add(ada, rid, erin_u["id"])
    assert r.status_code == 409 and r.json()["detail"] == "This room holds as many guests as it allows."
    assert _ok(ada.patch(f"/rooms/{rid}", json={"guest_maximum": "plan"}))["own_guest_maximum"] is None
    _ok(_add(ada, rid, erin_u["id"]))


def test_no_session_is_refused():
    for path in ("/rooms", "/rooms/config", f"/rooms/{uuid.uuid4()}"):
        assert ApiClient(BASE_URL).get(path).status_code == 401
