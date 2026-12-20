"""The search box's route on the running app (GET /search, app/api/search_router.py).

  * people: the same people the chat's own people search finds for the same text, never an account from outside;
  * channels: a room's member finds its channels, someone outside the room or not seated in a channel does not; a
    person from outside the vault finds the channels of their own rooms, never an internal-only one, and no people;
  * a temporary credential and a request without a session are refused;
  * every answer comes no sooner than the lookup's least time, and past the chat's search limit it is 429.

What a room that asks for a second factor, a closed room, a temporary administrator and the limiter's absence get:
tests/test_search_core.py.
"""
import time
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
        if role == "user":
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


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _search(c, q):
    return _ok(c.get("/search", params={"q": q}))


@pytest.fixture
def deal(people):
    """A room by ada with a domain of its own let in, bob a member, eve from that domain a member; a channel ada and
    bob share, a private one of ada's alone, and an internal-only one of ada and bob. Channel names carry a word of
    their own, so other tests' rooms never match."""
    word = "kx" + uuid.uuid4().hex[:8]
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    dom = f"{uuid.uuid4().hex[:10]}.example"
    eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": f"Deal {word}"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": bob_u["id"], "role": "member"}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "member"}))

    def channel(name, people_ids=(), internal_only=False):
        out = _ok(ada.post(f"/rooms/{rid}/channels", json={"name": name, "people": [str(p) for p in people_ids],
                                                           "internal_only": internal_only}))
        return next(c["id"] for c in out["channels"] if c.get("title") == name or c.get("name") == name)

    shared = channel(f"Plans {word}", [bob_u["id"], eve_u["id"]])
    private = channel(f"Notes {word}")
    board = channel(f"Board {word}", [bob_u["id"]], internal_only=True)

    class D:
        pass
    d = D()
    d.__dict__.update(word=word, ada=ada, ada_u=ada_u, bob=bob, bob_u=bob_u, eve=eve, eve_u=eve_u, rid=rid,
                      general=room["general_id"], shared=shared, private=private, board=board)
    return d


def _ids(out):
    return {c["id"] for c in out["channels"]}


def test_people_are_what_the_chats_own_search_finds(people):
    ada, _ = people("ada")
    _, bob_u = people("bob")
    prefix = bob_u["_username"][:-2]
    found = _search(ada, prefix)
    assert bob_u["id"] in {p["id"] for p in found["people"]}
    chat = _ok(ada.get("/chat/people", params={"q": prefix}))["people"]
    assert found["people"] == chat
    assert set(found["people"][0]) == {"id", "username", "contact"}     # nothing more than the chat's search shows
    assert found["people_limited"] is False                             # within the lookup's limits


def test_a_member_finds_the_channels_of_their_room_and_no_one_else_does(deal, people):
    d = deal
    assert _ids(_search(d.ada, d.word)) == {d.shared, d.private, d.board}
    assert _ids(_search(d.bob, d.word)) == {d.shared, d.board}            # not seated in ada's own channel
    out = _search(d.ada, f"plans {d.word}")
    assert [(c["title"], c["room"], c["room_id"]) for c in out["channels"]] == [
        (f"Plans {d.word}", f"Deal {d.word}", d.rid)]
    stranger, _ = people("cy")
    assert _search(stranger, d.word)["channels"] == []
    # Out of the room: nothing of it.
    _ok(d.ada.delete(f"/rooms/{d.rid}/members/{d.bob_u['id']}"))
    assert _search(d.bob, d.word)["channels"] == []


def test_a_person_from_outside_finds_their_rooms_channels_only(deal):
    d = deal
    out = _search(d.eve, d.word)
    assert _ids(out) == {d.shared}                                       # never the internal-only one
    assert out["people"] == []
    # Not found by the vault's own people either.
    assert d.eve_u["id"] not in {p["id"] for p in _search(d.ada, d.eve_u["_username"][:-2])["people"]}
    assert d.general in _ids(_search(d.eve, "general"))


def test_no_session_is_refused():
    assert ApiClient(BASE_URL).get("/search", params={"q": "ad"}).status_code == 401


def test_a_temporary_credential_is_refused(admin):
    body = admin.post("/auth/temp-credentials", json={
        "validity_minutes": 30,
        "scope": {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": [], "temp": {}},
        "vault_access_mode": "all", "selected_vaults": []}).json()
    temp = ApiClient(BASE_URL)
    temp.login(body["temp_username"], body["credential"])
    assert temp.get("/search", params={"q": "ad"}).status_code == 403


def test_every_answer_waits(people):
    ada, _ = people("ada")
    started = time.monotonic()
    _search(ada, "zz-nobody-" + uuid.uuid4().hex[:6])
    assert time.monotonic() - started >= 0.1                             # the lookup's least time, found or not


def test_the_chats_search_limit_holds(people):
    # A search for nothing looks nobody up: only the chat's search count is charged, on their account alone.
    ada, _ = people("ada")
    answers = [ada.get("/search", params={"q": " "}).status_code for _ in range(61)]
    assert answers[:60] == [200] * 60 and answers[60] == 429, answers
    r = ada.get("/search", params={"q": " "})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


def test_the_chats_search_limit_holds_for_someone_from_outside(deal):
    d = deal
    # Someone from outside looks nobody up: only the chat's search count is charged, on their account alone.
    answers = [d.eve.get("/search", params={"q": d.word}).status_code for _ in range(61)]
    assert answers[:60] == [200] * 60 and answers[60] == 429, answers
    r = d.eve.get("/search", params={"q": d.word})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
