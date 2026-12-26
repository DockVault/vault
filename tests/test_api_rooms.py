"""Secure rooms on the running app (app/api/rooms_router.py).

  * a room made, named, listed for its members only; anyone else (the vault's own or from outside) is answered as if
    it did not exist, for every route;
  * the allow list: an account from outside joins only once its address's domain (or the address) is on it, a public
    mail domain asks to be confirmed, taking an entry off names who no longer qualifies;
  * roles: a person from outside is never an admin, an overseer is a manager, the last admin keeps the role;
  * a manager from outside adds only people from outside the list lets in; the vault's own are looked up and added
    through the room's own lookup, with the chat off too;
  * the room's guest maximum;
  * an account from outside sees the rooms it is in and may not make one; a request without a session is refused
    (a temporary credential: tests/test_rooms_core.py).
"""
import uuid

import pytest

from _chat_settings_live import put_chat_setting
from conftest import ApiClient, BASE_URL, unique

pytestmark = pytest.mark.integration


@pytest.fixture
def people(admin):
    made = []

    def make(first="ada", *, role="user", domain="example.com", may_make_rooms=True):
        name = unique(first)
        user = admin.create_user(username=name, role=role, email=f"{name}@{domain}")
        made.append(user["id"])
        if role == "user" and may_make_rooms:
            # Who makes rooms is an administrator's choice; by default, the people given the permission.
            r = admin.post(f"/permissions/users/{user['id']}/grant", json={"endpoint_group": "ROOM_CREATE"})
            assert r.status_code == 200, (r.status_code, r.text)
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
    r = _add(ada, rid, eve_u["id"])
    assert r.status_code == 404 and r.json()["detail"] == "No one you may add has that account.", r.text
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
    assert seen["role"] == "manager" and "allow" not in seen        # the list names the other sides: not shown

    # A manager from outside adds only people from outside the list lets in.
    r = _add(eve, rid, olga_u["id"])           # one answer for every account they may not add: nothing to probe
    assert r.status_code == 404 and r.json()["detail"] == "No one you may add has that account.", r.text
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


@pytest.fixture
def chat_off(admin, room_of):
    """The chat turned off, as an administrator may while keeping secure rooms; put back afterwards."""
    import time
    key = "chat_enabled"
    body = _ok(admin.get("/settings/managed"))
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == key)
    _ok(put_chat_setting(admin, key, False))
    probe, _, _ = room_of("Probe room")
    end = time.monotonic() + 15          # each web process reads a changed setting within its refresh interval
    while probe.get("/chat/people", params={"q": "zz"}).status_code != 403 and time.monotonic() < end:
        time.sleep(0.5)
    assert probe.get("/chat/people", params={"q": "zz"}).status_code == 403, "the chat is still on"
    yield
    put_chat_setting(admin, key, before)


def test_a_rooms_manager_adds_the_vaults_own_with_the_chat_off(room_of, people, chat_off):
    """The room's own lookup answers with the chat off, by the deployment's discovery rules: the person found is
    added by the username it lists. A member looks up nobody, and nobody already in is listed again."""
    ada, _, room = room_of()
    rid = room["id"]
    bob, bob_u = people("bob")
    assert ada.get("/chat/people", params={"q": bob_u["_username"]}).status_code == 403
    found = _ok(ada.get(f"/rooms/{rid}/people", params={"q": bob_u["_username"]}))
    assert found["discovery"] in ("prefix", "exact_username")
    assert [p["username"] for p in found["people"]] == [bob_u["_username"]] and set(found["people"][0]) == {"id",
                                                                                                         "username"}
    members = _ok(ada.post(f"/rooms/{rid}/members", json={"username": bob_u["_username"], "role": "member"}))["members"]
    assert [m["role"] for m in members if m["id"] == bob_u["id"]] == ["member"]
    assert _ok(ada.get(f"/rooms/{rid}/people", params={"q": bob_u["_username"]}))["people"] == []
    assert bob.get(f"/rooms/{rid}/people").status_code == 403
    r = ada.post(f"/rooms/{rid}/members", json={"username": "nobody-" + uuid.uuid4().hex[:8]})
    assert r.status_code == 404 and r.json()["detail"] == "No one you may add has that account.", r.text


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


# --------------------------------------------------------------------------- channels

def _texts(c, cid):
    return [m["text"] for m in _ok(c.get(f"/chat/conversations/{cid}/messages"))["messages"] if m["kind"] == "text"]


def test_channels_reach_their_people_and_people_from_outside_reach_nothing_else(room_of, people):
    ada, ada_u, room = room_of()
    rid, general = room["id"], room["general_id"]
    bob, bob_u = people("bob")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(_add(ada, rid, bob_u["id"]))
    _ok(_add(ada, rid, eve_u["id"], role="manager"))

    # Everyone talks in General through the chat's own routes.
    _ok(eve.post(f"/chat/conversations/{general}/messages", json={"text": "hello from outside"}))
    assert _texts(bob, general) == ["hello from outside"]
    assert _ok(bob.get(f"/rooms/{rid}"))["unread"] == 1
    assert [c["id"] for c in _ok(eve.get(f"/rooms/{rid}/channels"))["channels"]] == [general]

    # The Chats page stays closed to people from outside, and lists no channel for anyone.
    for r in (eve.get("/chat/conversations"), eve.get("/chat/people", params={"q": "a"}),
              eve.post("/chat/conversations", json={"people": [ada_u["id"]]})):
        assert r.status_code == 403, (r.request.url, r.text)
    assert _ok(eve.get("/chat/unread")) == {"unread": 0}
    assert all(c["id"] != general for c in _ok(ada.get("/chat/conversations"))["conversations"])

    # A private channel by the manager from outside; an internal-only one they never see.
    made = _ok(eve.post(f"/rooms/{rid}/channels", json={"name": "Due diligence", "people": [bob_u["id"]]}))
    dd = [c for c in made["channels"] if c["title"] == "Due diligence"][0]
    assert dd["channel"] == "private" and dd["room_id"] == rid and made["made"] == dd["id"]
    assert eve.post(f"/rooms/{rid}/channels", json={"name": "x", "internal_only": True}).status_code == 403
    staff = [c for c in _ok(ada.post(f"/rooms/{rid}/channels", json={"name": "Staff", "people": [bob_u["id"]],
                                                                    "internal_only": True}))["channels"]
             if c["title"] == "Staff"][0]
    _ok(bob.post(f"/chat/conversations/{staff['id']}/messages", json={"text": "between us"}))
    for r in (eve.get(f"/chat/conversations/{staff['id']}/messages"), eve.get(f"/chat/conversations/{staff['id']}"),
              eve.post(f"/chat/conversations/{staff['id']}/messages", json={"text": "hi"}),
              eve.patch(f"/rooms/{rid}/channels/{staff['id']}", json={"name": "x"})):
        assert r.status_code == 404, (r.request.url, r.text)
    assert all(c["id"] != staff["id"] for c in _ok(eve.get(f"/rooms/{rid}/channels"))["channels"])
    r = ada.post(f"/rooms/{rid}/channels/{staff['id']}/members", json={"people": [eve_u["id"]]})
    assert r.status_code == 403

    # A channel is managed from its room, and its messages point only at the room's own files: a file of a personal
    # vault, like one that does not exist, is no such file, and nothing is written.
    assert ada.patch(f"/chat/conversations/{dd['id']}", json={"title": "x"}).status_code == 409
    assert ada.post(f"/chat/conversations/{dd['id']}/leave").status_code == 409
    own = bob.create_vault(name=unique("own"))
    r = _upload(bob, own["id"], "personal.txt", b"not the room's")
    assert r.status_code == 200, r.text
    personal = {"vault_id": own["id"], "file_id": r.json()["files"][0]["id"]}
    before = _texts(bob, dd["id"])
    for named in (personal, {"vault_id": str(uuid.uuid4()), "file_id": str(uuid.uuid4())}):
        r = bob.post(f"/chat/conversations/{dd['id']}/messages", json={"text": "file", "files": [named]})
        assert (r.status_code, r.json().get("detail")) == (404, "No such file."), r.text
    assert _texts(bob, dd["id"]) == before

    # Out of the room, out of every channel at once.
    _ok(ada.delete(f"/rooms/{rid}/members/{eve_u['id']}"))
    for cid in (general, dd["id"]):
        assert eve.get(f"/chat/conversations/{cid}/messages").status_code == 404
        assert eve.post(f"/chat/conversations/{cid}/messages", json={"text": "still here?"}).status_code == 404


def test_channel_people_and_deleting_a_channel(room_of, people):
    ada, _, room = room_of()
    rid = room["id"]
    bob, bob_u = people("bob")
    cy, cy_u = people("cy")
    for u in (bob_u, cy_u):
        _ok(_add(ada, rid, u["id"]))
    ch = [c for c in _ok(ada.post(f"/rooms/{rid}/channels", json={"name": "Deal"}))["channels"]
          if c["title"] == "Deal"][0]
    assert bob.get(f"/chat/conversations/{ch['id']}/messages").status_code == 404
    assert _ok(ada.post(f"/rooms/{rid}/channels/{ch['id']}/members", json={"people": [bob_u["id"]]}))["added"] == [bob_u["id"]]
    _ok(bob.post(f"/chat/conversations/{ch['id']}/messages", json={"text": "in"}))
    assert bob.delete(f"/rooms/{rid}/channels/{ch['id']}/members/{bob_u['id']}").json() == {"left": True}
    assert bob.get(f"/chat/conversations/{ch['id']}/messages").status_code == 404
    assert ada.delete(f"/rooms/{rid}/channels/{room['general_id']}").status_code == 409
    assert cy.delete(f"/rooms/{rid}/channels/{ch['id']}").status_code == 404     # not in it
    _ok(ada.delete(f"/rooms/{rid}/channels/{ch['id']}"))
    assert ada.get(f"/chat/conversations/{ch['id']}/messages").status_code == 404


# --------------------------------------------------------------------------- the room's vaults

STAYS = "Files of a secure room stay in the room."


def _vaults(c):
    data = _ok(c.get("/vaults"))
    return data if isinstance(data, list) else data.get("vaults", [])


def _upload(c, vault_id, name, content):
    return c.post(f"/vaults/{vault_id}/files", files=[("files", (name, content, "text/plain"))])


@pytest.fixture
def sharing_on(admin):
    before = admin.get("/settings").json().get("sharing_enabled")
    assert admin.put("/settings", json={"sharing_enabled": True}).status_code == 200
    yield
    admin.put("/settings", json={"sharing_enabled": bool(before)})


def test_a_rooms_files_reach_its_people_and_stay_in_the_room(room_of, people, sharing_on):
    ada, ada_u, room = room_of()
    rid = room["id"]
    bob, bob_u = people("bob")
    olga, _ = people("olga")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(_add(ada, rid, bob_u["id"]))
    _ok(_add(ada, rid, eve_u["id"]))

    made = _ok(ada.post(f"/rooms/{rid}/vaults", json={"name": "Deal papers"}))["vaults"]
    vid = made[0]["id"]
    assert eve.post(f"/rooms/{rid}/vaults", json={"name": "x"}).status_code == 403
    assert [v["id"] for v in _ok(eve.get(f"/rooms/{rid}/vaults"))["vaults"]] == [vid]

    # Someone from outside adds and takes files through the vault's own routes; the room decides.
    r = _upload(eve, vid, "from-acme.txt", b"hello from outside")
    assert r.status_code == 200, r.text
    fid = r.json()["files"][0]["id"]
    assert eve.get(f"/vaults/{vid}/files/{fid}/download").content == b"hello from outside"
    assert bob.get(f"/vaults/{vid}/files/{fid}/download").content == b"hello from outside"
    detail = _ok(bob.get(f"/vaults/{vid}"))
    assert detail["owner_id"] is None and detail["room_id"] == rid
    _ok(bob.get(f"/vaults/{vid}/storage"))
    for r in (olga.get(f"/vaults/{vid}/files"), olga.get(f"/vaults/{vid}/files/{fid}/download")):
        assert r.status_code in (403, 404), r.text
    assert all(v["id"] != vid for v in _vaults(bob))          # not among anyone's own vaults

    # Nothing takes the room's files out: copies to one's own vault, shares, public links, chat sends.
    own = _ok(bob.post("/vaults", json={"name": "Bob's own"}))["id"]
    r = bob.post(f"/vaults/{vid}/files/{fid}/copy", json={"dest_vault_id": own})
    assert r.status_code == 403 and r.json()["detail"] == STAYS, r.text
    r = bob.post("/shares", json={"vault_id": vid, "tag_id": str(uuid.uuid4()), "target_type": "file",
                                  "target_file_id": fid, "claim_audience": "users", "audience_user_ids": [ada_u["id"]]})
    assert r.status_code == 409 and r.json()["detail"] == STAYS, r.text
    r = bob.post("/public-links", json={"vault_id": vid, "tag_id": str(uuid.uuid4()), "target_type": "file",
                                        "target_file_id": fid})
    assert r.status_code == 409 and r.json()["detail"] == STAYS, r.text
    dm = _ok(bob.post("/chat/conversations", json={"people": [ada_u["id"]]}))
    dm_id = (dm.get("conversation") or dm)["id"]
    r = bob.post(f"/chat/conversations/{dm_id}/messages",
                 json={"text": "see this", "files": [{"vault_id": vid, "file_id": fid}]})
    assert r.status_code == 409 and r.json()["detail"] == STAYS, r.text
    # Nobody grants access to it, or deletes it, from the vault's own routes: the room does.
    r = ada.post(f"/vaults/{vid}/permissions", json={"user_id": bob_u["id"], "level": "read"})
    assert r.status_code == 403, r.text
    r = ada.post(f"/vaults/{vid}/delete")
    assert r.status_code == 403 and r.json()["detail"] == "A secure room's vault is deleted from its room.", r.text

    # Read-only: people from outside see the files listed and view them in the browser, but download none, take nothing
    # away and add nothing. The vault tells the web app so, which then offers no Download.
    assert _ok(eve.get(f"/vaults/{vid}"))["view_only"] is False
    _ok(ada.patch(f"/rooms/{rid}/vaults/{vid}", json={"read_only": True}))
    assert any(f["id"] == fid for f in _ok(eve.get(f"/vaults/{vid}/files"))["items"])
    seen = eve.get(f"/vaults/{vid}/files/{fid}/preview")
    assert seen.status_code == 200 and seen.headers["content-disposition"].startswith("inline"), seen.headers
    assert "no-store" in seen.headers["cache-control"]
    for path in ("download", "download?purpose=preview", "preview-render"):
        assert eve.get(f"/vaults/{vid}/files/{fid}/{path}").status_code == 403, path
    assert _ok(eve.get(f"/vaults/{vid}"))["view_only"] is True
    assert _ok(bob.get(f"/vaults/{vid}"))["view_only"] is False
    assert _ok(eve.get(f"/vaults/{vid}/files/{fid}/info"))["checksum_sha256"] is None
    assert _upload(eve, vid, "more.txt", b"x").status_code == 403
    assert bob.get(f"/vaults/{vid}/files/{fid}/download").status_code == 200      # the vault's own people

    # Out of the room, out of its vaults.
    _ok(ada.delete(f"/rooms/{rid}/members/{eve_u['id']}"))
    assert eve.get(f"/vaults/{vid}/files").status_code in (403, 404)
    _ok(ada.delete(f"/rooms/{rid}/vaults/{vid}"))
    assert bob.get(f"/vaults/{vid}/files").status_code in (403, 404)


def test_a_channels_files_reach_its_people_only(room_of, people):
    ada, _, room = room_of()
    rid = room["id"]
    bob, bob_u = people("bob")
    cy, cy_u = people("cy")
    for u in (bob_u, cy_u):
        _ok(_add(ada, rid, u["id"]))
    ch = [c for c in _ok(ada.post(f"/rooms/{rid}/channels", json={"name": "Deal", "people": [bob_u["id"]]}))[
        "channels"] if c["title"] == "Deal"][0]
    v = _ok(bob.post(f"/rooms/{rid}/channels/{ch['id']}/vault"))
    assert _ok(ada.post(f"/rooms/{rid}/channels/{ch['id']}/vault"))["id"] == v["id"]
    assert cy.post(f"/rooms/{rid}/channels/{ch['id']}/vault").status_code == 404
    fid = _upload(bob, v["id"], "deal.txt", b"for the deal only").json()["files"][0]["id"]
    assert cy.get(f"/vaults/{v['id']}/files/{fid}/download").status_code in (403, 404)
    general = _ok(cy.post(f"/rooms/{rid}/channels/{room['general_id']}/vault"))
    r = bob.post(f"/vaults/{v['id']}/files/{fid}/copy", json={"dest_vault_id": general["id"]})
    assert r.status_code == 200, r.text            # within the room: someone in the channel chose to
    _ok(ada.delete(f"/rooms/{rid}/channels/{ch['id']}"))
    assert bob.get(f"/vaults/{v['id']}/files").status_code in (403, 404)


KEPT = ("This channel's files are kept from people from outside, so they are not copied or moved to a vault people "
        "from outside can open. One of the room's admins or managers may do it, if they are not a person from outside "
        "themselves.")
VIEW_ONLY = ("People from outside may only view this vault's files, so they are not copied or moved to a vault where "
             "people from outside could download them. One of the room's admins or managers may do it, if they are "
             "not a person from outside themselves.")


def test_a_copy_inside_a_room_reaches_no_more_people_from_outside_than_its_vault(room_of, people):
    """An internal-only channel's files go to no vault people from outside open, and a vault's read-only for them to
    none where they may download; the room's admins may. A 403 with words that name neither vault's files."""
    ada, _, room = room_of()
    rid = room["id"]
    bob, bob_u = people("bob")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(_add(ada, rid, bob_u["id"]))
    _ok(_add(ada, rid, eve_u["id"]))
    staff = [c for c in _ok(ada.post(f"/rooms/{rid}/channels", json={"name": "Staff", "people": [bob_u["id"]],
                                                                    "internal_only": True}))["channels"]
             if c["title"] == "Staff"][0]
    kept = _ok(bob.post(f"/rooms/{rid}/channels/{staff['id']}/vault"))["id"]
    open_v = [v for v in _ok(ada.post(f"/rooms/{rid}/vaults", json={"name": "Open"}))["vaults"]
              if v["channel_id"] is None][0]["id"]
    viewed_v = [v for v in _ok(ada.post(f"/rooms/{rid}/vaults", json={"name": "Viewed"}))["vaults"]
                if v["channel_id"] is None and v["id"] != open_v][0]["id"]
    _ok(ada.patch(f"/rooms/{rid}/vaults/{viewed_v}", json={"read_only": True}))

    fid = _upload(bob, kept, "terms.txt", b"internal terms").json()["files"][0]["id"]
    for dest in (open_v, viewed_v):
        r = bob.post(f"/vaults/{kept}/files/{fid}/copy", json={"dest_vault_id": dest})
        assert r.status_code == 403 and r.json()["detail"] == KEPT, r.text
    assert bob.post(f"/vaults/{kept}/files/{fid}/move", json={"dest_vault_id": open_v}).status_code == 403
    r = ada.post(f"/vaults/{kept}/files/{fid}/copy", json={"dest_vault_id": open_v})
    assert r.status_code == 200, r.text
    assert eve.get(f"/vaults/{open_v}/files/{r.json()['id']}/download").content == b"internal terms"

    vid = _upload(bob, viewed_v, "plan.txt", b"view only").json()["files"][0]["id"]
    r = bob.post(f"/vaults/{viewed_v}/files/{vid}/copy", json={"dest_vault_id": open_v})
    assert r.status_code == 403 and r.json()["detail"] == VIEW_ONLY, r.text
    r = bob.post(f"/vaults/{viewed_v}/files/{vid}/copy", json={"dest_vault_id": kept})
    assert r.status_code == 200, r.text            # into an internal-only channel's vault: nobody from outside
    r = ada.post(f"/vaults/{viewed_v}/files/{vid}/move", json={"dest_vault_id": open_v})
    assert r.status_code == 200, r.text


def test_a_room_vault_takes_no_password_and_a_rooms_only_admin_stays_one_of_the_vaults_own(admin, people):
    """No password on a room vault, from the vault's own administrator either: the room decides who reaches it. And
    the room's only admin is not made an account from outside (which is never a room's admin)."""
    ada, ada_u = people("ada")
    rid = _ok(ada.post("/rooms", json={"name": "Lock room"}))["id"]
    vid = _ok(ada.post(f"/rooms/{rid}/vaults", json={"name": "Papers"}))["vaults"][0]["id"]
    r = ada.put(f"/vaults/{vid}/password", json={"new_password": f"Pw-{uuid.uuid4().hex}"})
    assert r.status_code == 403, r.text
    r = admin.patch(f"/api/user-management/users/{ada_u['id']}/role", json={"new_role": "external"})
    assert r.status_code == 409 and "Lock room" in r.json()["detail"], r.text
    assert _ok(ada.get(f"/rooms/{rid}"))["role"] == "admin"


def _stored_setting(admin, key):
    body = _ok(admin.get("/settings/managed"))
    rows = body if isinstance(body, list) else body.get("settings", [])
    return next(row.get("stored") for row in rows if row.get("key") == key)


def _until(check, seconds=15):
    """Each web process reads a changed setting within its refresh interval: ask again until it holds."""
    import time
    end = time.monotonic() + seconds
    while True:
        out = check()
        if out or time.monotonic() > end:
            return out
        time.sleep(0.5)


def test_only_the_people_an_administrator_chose_make_rooms(admin, people):
    bob, bob_u = people("bob", may_make_rooms=False)
    eve, eve_u = people("eve", role="external", domain="acme.example")
    r = bob.post("/rooms", json={"name": "Not yet"})
    assert r.status_code == 403 and "permission to make secure rooms" in r.json()["detail"], r.text
    config = _ok(bob.get("/rooms/config"))
    assert config["may_create"] is False and "permission to make secure rooms" in config["create_reason"]
    _ok(admin.post(f"/permissions/users/{bob_u['id']}/grant", json={"endpoint_group": "ROOM_CREATE"}))
    assert _ok(bob.get("/rooms/config"))["may_create"] is True
    _ok(bob.post("/rooms", json={"name": "Now"}))
    r = admin.post(f"/permissions/users/{eve_u['id']}/grant", json={"endpoint_group": "ROOM_CREATE"})
    assert r.status_code == 409 and "cannot make rooms" in r.json()["detail"], r.text


def test_how_many_people_have_only_rooms_is_told_to_whoever_may_list_people_alone(admin, people):
    bob, _ = people("bob")
    eve, _ = people("eve", role="external", domain="acme.example")
    told = _ok(admin.get("/admin/rooms/from-outside"))
    assert set(told) == {"rooms_on", "only_rooms", "people"} and told["rooms_on"] is True
    assert isinstance(told["people"], int)
    assert admin.get("/users").status_code == 200
    for who, code in ((bob, 403), (eve, 403), (ApiClient(BASE_URL), 401)):
        assert who.get("/users").status_code == code
        refused = who.get("/admin/rooms/from-outside")
        assert refused.status_code == code and "people" not in refused.json(), refused.text


def test_with_the_rules_on_people_from_outside_get_nothing_outside_their_rooms(admin, people):
    keys = ("externals_only_through_rooms", "external_temp_credentials")
    before = {k: _stored_setting(admin, k) for k in keys}
    eve, eve_u = people("eve", role="external", domain="acme.example")
    group = _ok(admin.post("/groups", json={"name": unique("Partners")}), 200)
    try:
        _ok(put_chat_setting(admin, "externals_only_through_rooms", True))
        _ok(put_chat_setting(admin, "external_temp_credentials", False))
        r = _until(lambda: (lambda r: r if r.status_code == 409 else None)(
            admin.post(f"/groups/{group['id']}/members", json={"user_ids": [eve_u["id"]]})))
        assert r is not None and "secure rooms" in r.json()["detail"], "an account from outside joined a group"
        # Refused: by the room rule, or before it by the permission an account from outside is never granted.
        r = _until(lambda: (lambda r: r if r.status_code == 403 else None)(eve.post("/auth/temp-credentials", json={})))
        assert r is not None, "an account from outside made a temporary credential"
        assert ("temporary credentials" in r.json()["detail"] or "TEMP_CREDS_MANAGE" in r.json()["detail"]), r.text
    finally:
        for k, v in before.items():
            put_chat_setting(admin, k, v)
        admin.delete(f"/groups/{group['id']}")
