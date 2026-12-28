"""The card with a person's details over HTTP, on the running vault: what a stranger, a contact, a temporary credential,
somebody from outside and an administrator are given, that every refusal is one answer in words, headers and time, and
that the lists people read carry neither the full name nor the number, but a search that finds the person, which gives
the full name. tests/test_person_card.py holds the rule offline, tests/test_person_card_pg.py on PostgreSQL."""
import time
import uuid

import pytest

from app.core import contacts
from conftest import BASE_URL, ApiClient, personal, unique

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(personal(), reason="people of one organisation; a personal vault's strangers are in "
                                                    "tests/test_person_card.py")]

NAME, PHONE = "Bob Noyce of the Card", "0044 20 7946 0018"


@pytest.fixture
def people(admin):
    made = []

    def make(name, role="user"):
        user = admin.create_user(username=unique(name), role=role)
        made.append(user)
        client = ApiClient(BASE_URL)
        client.login(user["_username"], user["_password"])
        return user, client
    yield make
    for user in made:
        try:
            admin.delete_user(user["id"])
        except Exception:  # noqa: BLE001 -- one the test deleted itself
            pass


def _card(client, person_id):
    return client.get(f"/people/{person_id}/card")


def _hidden(client):
    """Nobody finds this person: from here on only who is shown their name by something they share has a card."""
    r = client.put("/account/privacy", json={"findable_by": "nobody"})
    assert r.status_code == 200, r.text


def test_one_refusal_whatever_the_reason_in_words_headers_and_time(admin, people):
    _ada, ada = people("ada")
    bob, bob_c = people("bob")
    cy, cy_c = people("cy")
    gone, _gone_c = people("gone")
    for client in (bob_c, cy_c):
        _hidden(client)
        assert client.patch("/users/me", json={"full_name": NAME, "phone": PHONE}).status_code == 200
    assert admin.patch(f"/users/{cy['id']}", json={"is_active": False}).status_code == 200
    admin.delete_user(gone["id"])
    who = {"hidden": bob["id"], "suspended": cy["id"], "deleted": gone["id"], "never was": str(uuid.uuid4())}
    said = {}
    for _ in range(3):
        for name, person_id in who.items():
            started = time.perf_counter()
            r = _card(ada, person_id)
            # No answer comes sooner than the least time, which every reason's work fits in.
            assert time.perf_counter() - started >= contacts.MIN_ANSWER_SECONDS, name
            assert r.status_code == 404, (name, r.status_code, r.text)
            headers = {k.lower(): v for k, v in r.headers.items()
                       if k.lower() not in ("date", "x-request-id") and not k.lower().startswith("x-ratelimit")}
            said.setdefault(name, []).append((r.text, headers))
    assert len({str(answer) for answers in said.values() for answer in answers}) == 1, said
    assert "no-store" in said["hidden"][0][1]["cache-control"]


def test_a_chat_gives_the_name_and_a_temporary_credential_or_somebody_from_outside_gets_nothing(admin, people):
    ada, ada_c = people("ada")
    bob, bob_c = people("bob")
    _eve, eve_c = people("eve", role="external")
    assert bob_c.patch("/users/me", json={"full_name": NAME, "phone": PHONE}).status_code == 200
    said = ada_c.post("/chat/conversations", json={"people": [bob["id"]]})
    assert said.status_code in (200, 201), said.text
    card = _card(ada_c, bob["id"])
    assert card.status_code == 200 and card.json()["full_name"] == NAME and "phone" not in card.json(), card.text
    # His own choice: she is shown the name in the chat still, and nothing of him.
    _hidden(bob_c)
    card = _card(ada_c, bob["id"])
    assert card.status_code == 200 and not {"full_name", "email", "phone"} & set(card.json()), card.text
    # An administrator sees all of it, whatever he chose.
    card = _card(admin, bob["id"]).json()
    assert (card["full_name"], card["phone"]) == (NAME, PHONE)
    refusal = _card(ada_c, str(uuid.uuid4()))
    assert refusal.status_code == 404
    minted = ada_c.post("/auth/temp-credentials", json={"validity_minutes": 30, "password": ada["_password"]})
    from_outside = [eve_c]
    if personal():                              # it makes no temporary credentials
        assert minted.status_code == 403, minted.text
    else:
        assert minted.status_code in (200, 201), minted.text
        temp = ApiClient(BASE_URL)
        temp.login(minted.json()["temp_username"], minted.json()["credential"])
        from_outside.append(temp)
    for client in from_outside:
        for person_id in (bob["id"], str(uuid.uuid4())):
            r = _card(client, person_id)
            assert (r.status_code, r.text) == (404, refusal.text)


def test_a_search_gives_the_full_name_and_no_other_list_does(admin, people):
    _ada, ada = people("ada")
    bob, bob_c = people("bob")
    assert bob_c.patch("/users/me", json={"full_name": NAME, "phone": PHONE}).status_code == 200
    conversation = ada.post("/chat/conversations", json={"people": [bob["id"]]}).json()["conversation"]
    vault = ada.create_vault()
    try:
        given = ada.post(f"/vaults/{vault['id']}/permissions", json={"user_id": bob["id"], "level": "read"})
        assert given.status_code in (200, 201), given.text
        found = bob["_username"][:6]
        for path in (f"/users/search?q={found}", f"/search?q={found}", f"/chat/people?q={found}"):
            r = ada.get(path)
            assert NAME in r.text and PHONE not in r.text, path
        for path in ("/chat/conversations", "/contacts",
                     f"/chat/conversations/{conversation['id']}/messages", f"/vaults/{vault['id']}/permissions",
                     f"/vaults/{vault['id']}", "/vaults", "/users/me", "/shares/mine", "/notes"):
            r = ada.get(path)
            assert NAME not in r.text and PHONE not in r.text, path
        # What an administrator reads is the control.
        assert NAME in admin.get(f"/users/{bob['id']}").text
    finally:
        ada.delete_vault(vault["id"])


def test_a_credential_an_administrator_made_sees_no_address_while_they_are_hidden(admin, people):
    """An administrator's vault with two members, and a credential for it handed to somebody else. While addresses are
    shown it reads and finds what its maker does; with "Email address" off it reads none and spells none out."""
    from test_ui_person_card_places import SEES, set_what_people_see
    boss, boss_c = people("boss", role="admin")
    tag = unique("mark")
    made = [admin.create_user(username=unique("m"), email=f"{tag}-{i}@example.com") for i in (1, 2)]
    vault = boss_c.create_vault()
    every = {f"{tag}-{i}@example.com" for i in (1, 2)}

    def members(client):
        r = client.get(f"/vaults/{vault['id']}/permissions")
        assert r.status_code == 200, r.text
        return {row["email"] for row in r.json() if row["user_id"] in {u["id"] for u in made}}

    def found(client, typed):
        r = client.get("/users/search", params={"q": typed})
        assert r.status_code == 200, r.text
        return {row["username"] for row in r.json()} & {u["_username"] for u in made}
    try:
        for user in made:
            given = boss_c.post(f"/vaults/{vault['id']}/permissions", json={"user_id": user["id"], "level": "read"})
            assert given.status_code in (200, 201), given.text
        minted = boss_c.post("/auth/temp-credentials", json={
            "validity_minutes": 30, "scope": {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": []},
            "vault_access_mode": "selected", "selected_vaults": [{"vault_id": vault["id"], "caps": [
                "vault.see_files", "vault.see_permissions", "vault.change_permissions"]}]})
        assert minted.status_code in (200, 201), minted.text
        temp = ApiClient(BASE_URL)
        temp.login(minted.json()["temp_username"], minted.json()["credential"])
        first = {made[0]["_username"]}
        both = first | {made[1]["_username"]}
        for client in (boss_c, temp):
            assert members(client) == every and found(client, tag) == both
        set_what_people_see(admin, people_see_email=False)
        try:
            assert members(boss_c) == every and found(boss_c, tag) == both
            assert members(temp) == {None} and found(temp, tag) == set()
            assert found(temp, f"{tag}-1@example.com") == first
        finally:
            set_what_people_see(admin, **{key: None for key in SEES})
    finally:
        boss_c.delete_vault(vault["id"])
        for user in made:
            admin.delete_user(user["id"])
