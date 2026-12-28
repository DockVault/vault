"""The card with a person's details (app/core/person_card.py), offline, through the whole app on a database.

  * whose card there is: somebody the viewer is shown by name somewhere, each way on its own, and nothing that comes
    close to one (a request sent, a share only addressed, a chat left, another member of a vault);
  * what is on it: each kind of viewer against each field, each switch and each choice of the person's own;
  * one refusal for everything else, the same words, the same statements and no sooner than the same time;
  * people from outside, temporary credentials, a deployment of strangers, and the counts of what is asked.
"""
import ast
import itertools
import re
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env
from _route_walk import served_routes

set_bare_api_env()

from test_contacts import _befriend, _policy, town  # noqa: E402,F401
from test_host_accounts import _insert, _person, _rows, _vault, world  # noqa: E402,F401
from test_profile_photos import _as, _json, _photo, _send  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import config as config_module  # noqa: E402
from app.core import contacts as C  # noqa: E402
from app.core import deployment_profile as profile  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import person_card, person_card_settings as pcs, person_details as pd  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402

pytestmark = pytest.mark.unit

settings = config_module.settings
APP = Path(__file__).resolve().parents[1] / "app"

FULL, EMAIL, PHONE = "Bob Builder", "bob@example.com", "+30 210 555 0142"
VALUES = {"full_name": FULL, "email": EMAIL, "phone": PHONE}
REFUSED = (404, {"detail": person_card.NOT_FOUND})
NOW = datetime(2026, 12, 1, 12, 0)


@pytest.fixture
def square(town, monkeypatch):
    """The town, where bob wrote down everything there is, and the vault shows all of it."""
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    reg.all_specs()
    saved = {}
    monkeypatch.setattr(reg, "resolve", _resolver(saved))
    town.saved = saved
    town.show = lambda full=True, email=True, phone=True, outside=False: saved.update(
        dict(zip(pcs.KEYS, (full, email, phone, outside))))
    town.show()
    saved["rooms_enabled"] = True
    with town.factory() as db:
        pd.put(db, town.bob, {"full_name": FULL, "phone": PHONE}, pd.PERSON)
        db.commit()
    return town


def _resolver(saved):
    """What an administrator saved (``saved``), under what the deployment's profile holds. The registry's own reading,
    which it does every few seconds, is left out: it would come and go in what a request asks of the database."""
    def resolve(key):
        held = profile.registered_value(key)
        if held is not None:
            return held
        return saved[key] if key in saved else reg.spec_for(key).default
    return resolve


def _card(w, viewer, person, **kw):
    with _as(w, viewer, **kw):
        return _json("GET", f"/people/{person}/card")


def _shown(answer) -> set:
    """The fields of an answer, each with the value it must have."""
    status, body = answer
    assert status == 200, answer
    found = {name for name in VALUES if name in body}
    assert {name: body[name] for name in found} == {name: VALUES[name] for name in found}
    return found


def _change(w, table, where, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(*(t.c[k] == v for k, v in where.items())).values(**values))


# --------------------------------------------------------------------------- the ways to be shown a name

def _member(w, vault, user, *, manage=False):
    _insert(w, "vault_members", vault_id=vault, user_id=user, read_permission=True, manage_permission=manage)


def _department(w, *people):
    group = _insert(w, "groups", name=f"dep-{uuid.uuid4().hex[:6]}")
    for user in people:
        _insert(w, "user_groups", user_id=user, group_id=group, group_role="member")
    return group


def _written(w, vault, by, **changed):
    _insert(w, "files", vault_id=vault, original_name="plan.txt", storage_path=uuid.uuid4().hex, size_bytes=1,
            mime_type="text/plain", checksum_sha256="0" * 64, uploaded_by=by, **changed)


def _chat(w, *people, room=None):
    conv = _insert(w, "chat_conversations", kind="group", room_id=room)
    for user in people:
        _insert(w, "chat_members", conversation_id=conv, user_id=user, place="member")
    return conv


def _room(w, *people, state="active", second=False, roles=(), sides=()):
    room = _insert(w, "rooms", enc_name="sealed", state=state, require_second_factor=second)
    for n, user in enumerate(people):
        _insert(w, "room_members", room_id=room, user_id=user, room_role=(tuple(roles) + ("member",) * 9)[n],
                side=(tuple(sides) + (None,) * 9)[n])
    return room


def _share(w, maker, claimed_by=None, *, addressed=(), revoked=False, status="active", ends=None):
    vault = _vault(w, maker, "shared")
    tag = _insert(w, "share_tags", name=uuid.uuid4().hex, is_active=True)
    share = _insert(w, "shares", creator_id=maker, vault_id=vault, tag_id=tag, target_type="vault",
                    claim_audience="users", audience_user_ids=[str(a) for a in addressed], status=status,
                    expires_at=ends or datetime.utcnow() + timedelta(days=3))
    if claimed_by is not None:
        _insert(w, "share_claims", share_id=share, user_id=claimed_by, revoked=revoked)
    return share


def _request(w, sender, to, state="pending"):
    _insert(w, "contact_requests", from_user_id=sender, to_user_id=to, state=state, created_at=NOW)


def _bobs_vault(w):
    vault = _vault(w, w.bob, "bob's")
    _member(w, vault, w.ada)


def _adas_vault(w, *, by_key=False):
    vault = _vault(w, w.ada, "ada's")
    if by_key:
        _key(w, vault, w.bob)
    else:
        _member(w, vault, w.bob)


def _cys_vault(w, *, manager=False, wrote=None, ada=True, active=True):
    vault = _vault(w, w.cy, "cy's")
    if ada:
        _member(w, vault, w.ada, manage=manager)
    _member(w, vault, w.bob)
    if wrote == "added":
        _written(w, vault, w.bob)
    if wrote == "changed":
        _written(w, vault, w.cy, modified_by=w.bob)
    if not active:
        _change(w, "vaults", {"id": vault}, is_active=False)


def _by_department(w):
    """Ada is in cy's vault through her department only, and so was bob, who left it: his file still names him."""
    vault = _vault(w, w.cy, "cy's")
    _insert(w, "vault_group_access", vault_id=vault, group_id=_department(w, w.ada), permission="read")
    _written(w, vault, w.bob)


def _key(w, vault, user, *, active=True):
    _insert(w, "vault_member_keys", vault_id=vault, user_id=user, encrypted_dek="x", ephemeral_public_key="x",
            is_active=active)


def _the_vault_of_a_room_that_is_gone(w):
    """A room's vault still names its people in its own rows after the room let them go: they are the room's."""
    vault = _vault(w, w.bob, "a room's")
    _member(w, vault, w.ada, manage=True)
    _written(w, vault, w.bob)
    _change(w, "vaults", {"id": vault}, room_id=_room(w, w.bob, state="erased"))


WAYS = {
    "a contact": lambda w: _befriend(w, w.ada, w.bob),
    "who asked to be one": lambda w: _request(w, w.bob, w.ada),
    "the owner of a vault she is in": _bobs_vault,
    "a member of her vault": _adas_vault,
    "a key holder of her vault": lambda w: _adas_vault(w, by_key=True),
    "a member of a vault she manages": lambda w: _cys_vault(w, manager=True),
    "who added a file where she is a member": lambda w: _cys_vault(w, wrote="added"),
    "who changed a file where she is a member": lambda w: _cys_vault(w, wrote="changed"),
    "who added a file where her department is": _by_department,
    "a member of her chat": lambda w: _chat(w, w.ada, w.bob, w.cy),
    "a member of her room": lambda w: _room(w, w.ada, w.bob),
    "a member of her closed room": lambda w: _room(w, w.ada, w.bob, state="closed"),
    "who shared with her": lambda w: _share(w, w.bob, w.ada),
    "whom she shared with": lambda w: _share(w, w.ada, w.bob),
    "who shared with her once": lambda w: _share(w, w.bob, w.ada, revoked=True, status="revoked"),
    "who sent her a note": lambda w: _insert(w, "notes", owner_id=w.ada, title="t", body="b", sent_from_user_id=w.bob),
}


@pytest.mark.parametrize("way", list(WAYS))
def test_there_is_a_card_of_whoever_is_named_to_the_viewer(square, way):
    """Discovery is off, so nobody finds anybody: each way alone gives the card."""
    w = square
    _policy(w, directory_discovery="off")
    assert _card(w, w.ada, w.bob) == REFUSED
    WAYS[way](w)
    status, body = _card(w, w.ada, w.bob)
    assert status == 200 and body["id"] == str(w.bob) and body["username"] == "bob", body
    assert body["full_name"] == FULL
    # An address goes no further than the search and the member lists take it: here, to a contact.
    assert _shown((status, body)) == (set(VALUES) if way == "a contact" else {"full_name"})


def test_who_sent_her_a_file_is_named_beside_it(square):
    w = square
    _policy(w, directory_discovery="off")
    vault = _vault(w, w.ada, "ada's")
    _written(w, vault, w.ada)
    file_id = _rows(w, "files")[0]["id"]
    assert _card(w, w.ada, w.bob) == REFUSED
    _insert(w, "shared_items", file_id=file_id, holder_id=w.ada, sender_id=w.bob, via="chat", shared_at=NOW)
    assert _card(w, w.ada, w.bob)[0] == 200


NEARLY = {
    "nothing": lambda w: None,
    "a request she sent": lambda w: _request(w, w.ada, w.bob),
    "a request she declined": lambda w: _request(w, w.bob, w.ada, "declined"),
    "a request he took back": lambda w: _request(w, w.bob, w.ada, "withdrawn"),
    "another member of a vault she does not manage": _cys_vault,
    "a member of a vault that is gone": lambda w: _cys_vault(w, manager=True, wrote="added", active=False),
    "a member of her vault whose key was taken back": lambda w: _key(w, _vault(w, w.ada, "ada's"), w.bob, active=False),
    "the owner of a vault whose key was taken back": lambda w: _key(w, _vault(w, w.bob, "bob's"), w.ada, active=False),
    "the vault of a room that is gone": _the_vault_of_a_room_that_is_gone,
    "a file in a vault she is not in": lambda w: _cys_vault(w, wrote="added", ada=False),
    "a share she only addressed to him": lambda w: _share(w, w.ada, addressed=[w.bob]),
    "a share he only addressed to her": lambda w: _share(w, w.bob, addressed=[w.ada]),
    "a share of both from somebody else": lambda w: (_share(w, w.cy, w.bob), _share(w, w.cy, w.ada)),
    "another chat of each": lambda w: (_chat(w, w.ada, w.cy), _chat(w, w.bob, w.cy)),
    "an erased room": lambda w: _room(w, w.ada, w.bob, state="erased"),
    "a room that asks for more than her sign-in": lambda w: _room(w, w.ada, w.bob, second=True),
    "a channel of such a room": lambda w: _chat(w, w.ada, w.bob, room=_room(w, w.ada, w.bob, second=True)),
    "his department": lambda w: _department(w, w.ada, w.bob),
    "a contact of a contact": lambda w: (_befriend(w, w.ada, w.cy), _befriend(w, w.cy, w.bob)),
    "a note she sent him": lambda w: _insert(w, "notes", owner_id=w.bob, title="t", body="b", sent_from_user_id=w.ada),
}


@pytest.mark.parametrize("near", list(NEARLY))
def test_there_is_no_card_of_whoever_is_named_to_her_nowhere(square, near):
    w = square
    _policy(w, directory_discovery="off")
    NEARLY[near](w)
    assert _card(w, w.ada, w.bob) == REFUSED


def test_a_file_that_has_expired_names_nobody(square, monkeypatch):
    from app.core import file_expiry
    monkeypatch.setattr(file_expiry, "enforcement_enabled", lambda: True)
    w = square
    _policy(w, directory_discovery="off")
    vault = _vault(w, w.ada, "ada's")
    _written(w, vault, w.bob, expires_at=datetime.utcnow() + timedelta(days=1))
    assert _card(w, w.ada, w.bob)[0] == 200
    _change(w, "files", {"vault_id": vault}, expires_at=datetime.utcnow() - timedelta(days=1))
    assert _card(w, w.ada, w.bob) == REFUSED


@pytest.mark.parametrize("default", ["contacts", "nobody"])
def test_somebody_who_chose_nothing_is_under_the_vaults_own_default(square, default):
    w = square
    _policy(w, directory_discovery="prefix", default_findable_by=default)
    _chat(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == set()
    _befriend(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == (set(VALUES) if default == "contacts" else set())
    _change(w, "users", {"id": w.bob}, findable_by="anyone")
    assert _shown(_card(w, w.ada, w.bob)) == set(VALUES), "his own choice comes before the default"


@pytest.mark.parametrize("off, way", [
    ("chat_enabled", "a member of her chat"), ("rooms_enabled", "a member of her room")])
def test_a_chat_or_a_room_turned_off_names_nobody(square, off, way):
    w = square
    _policy(w, directory_discovery="off")
    WAYS[way](w)
    assert _card(w, w.ada, w.bob)[0] == 200
    w.saved[off] = False
    assert _card(w, w.ada, w.bob) == REFUSED


def test_an_id_given_a_place_in_her_vault_does_not_become_a_name(square):
    """Under exact usernames an account id alone could be given access to a vault of one's own. The member list keeps
    the name back from whoever could not find it, and the card must not hand it over."""
    w = square
    _policy(w, directory_discovery="exact_username")
    _adas_vault(w)
    _written(w, _rows(w, "vaults", name="ada's")[0]["id"], w.bob)
    assert _card(w, w.ada, w.bob) == REFUSED
    _befriend(w, w.ada, w.bob)
    assert _card(w, w.ada, w.bob)[0] == 200


@pytest.mark.parametrize("mode, finds", [("prefix", True), ("exact_username", False), ("off", False)])
def test_somebody_the_search_lists_has_a_card_and_somebody_named_exactly_has_none(square, mode, finds):
    """The search by the start of a name lists people to anyone. One who has to be named exactly is not listed: their
    card would answer for an id."""
    w = square
    _policy(w, directory_discovery=mode)
    answer = _card(w, w.ada, w.bob)
    assert (answer[0] == 200) is finds and (finds or answer == REFUSED)


@pytest.mark.parametrize("choice", ["contacts", "nobody"])
def test_somebody_who_hides_from_the_search_has_no_card_for_a_stranger(square, choice):
    w = square
    _change(w, "users", {"id": w.bob}, findable_by=choice)
    assert _card(w, w.ada, w.bob) == REFUSED


def test_the_search_scope_of_departments_is_the_cards_too(square):
    w = square
    _policy(w, directory_search_scope="same_department")
    assert _card(w, w.ada, w.bob) == REFUSED
    _chat(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == {"full_name"}, "named in a chat, and an address the search would not find"
    _department(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == set(VALUES)


# --------------------------------------------------------------------------- the matrix

SWITCHES = list(itertools.product((True, False), repeat=4))
CHOICES = ("anyone", "contacts", "nobody")
EVERY, NONE_AT_ALL = ("full_name", "email", "phone"), None


def _root(w):
    return _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")


def _guest_in_a_room(w):
    _room(w, w.eve, w.bob, sides=("acme.test",))
    return w.eve


# Who looks: how they stand to bob, how people are found, and which fields the switches may show them, for each
# choice of bob's own. None: no card at all. ``always``: whatever the switches say.
VIEWERS = {
    "an administrator": (_root, "off", {c: EVERY for c in CHOICES}, "always"),
    "himself": (lambda w: w.bob, "off", {c: EVERY for c in CHOICES}, "always"),
    "a contact": (lambda w: _befriend(w, w.ada, w.bob) or w.ada, "off",
                  {"anyone": EVERY, "contacts": EVERY, "nobody": ()}, "switches"),
    "a member of his vault, where people are listed": (
        lambda w: _bobs_vault(w) or w.ada, "prefix", {"anyone": EVERY, "contacts": (), "nobody": ()}, "switches"),
    "a member of his vault, where nobody is listed": (
        lambda w: _bobs_vault(w) or w.ada, "exact_username",
        {"anyone": ("full_name",), "contacts": (), "nobody": ()}, "switches"),
    "a stranger, where people are listed": (
        lambda w: w.ada, "prefix", {"anyone": EVERY, "contacts": NONE_AT_ALL, "nobody": NONE_AT_ALL}, "switches"),
    "a stranger, where nobody is listed": (
        lambda w: w.ada, "exact_username", {c: NONE_AT_ALL for c in CHOICES}, "switches"),
    "somebody from outside in a room with him": (
        _guest_in_a_room, "prefix", {"anyone": EVERY, "contacts": (), "nobody": ()}, "outside"),
    "somebody from outside in a room with him, where nobody is listed": (
        _guest_in_a_room, "exact_username", {"anyone": ("full_name",), "contacts": (), "nobody": ()}, "outside"),
    "somebody from outside with nothing of his": (
        lambda w: w.eve, "prefix", {c: NONE_AT_ALL for c in CHOICES}, "outside"),
}


@pytest.mark.parametrize("choice", CHOICES)
@pytest.mark.parametrize("kind", list(VIEWERS))
def test_each_viewer_sees_exactly_the_fields_the_switches_and_he_allow(square, kind, choice):
    w = square
    make, mode, by_choice, counts = VIEWERS[kind]
    _policy(w, directory_discovery=mode)
    _change(w, "users", {"id": w.bob}, findable_by=choice)
    viewer = make(w)
    for full, email, phone, outside in SWITCHES:
        w.show(full, email, phone, outside)
        allowed = by_choice[choice]
        answer = _card(w, viewer, w.bob)
        if allowed is None or (counts == "outside" and not outside):
            assert answer == REFUSED, (kind, choice, full, email, phone, outside)
            continue
        on = {name for name, switch in zip(EVERY, (full, email, phone)) if switch or counts == "always"}
        assert _shown(answer) == set(allowed) & on, (kind, choice, full, email, phone, outside)


@pytest.mark.parametrize("personal", [False, True], ids=["an organization's vault", "personal accounts"])
def test_ones_own_privacy_names_the_fields_a_card_shows_here(square, monkeypatch, personal):
    """The page where he chooses who finds him says what that shows of him: what a contact's card then holds."""
    w = square
    if personal:
        monkeypatch.setattr(settings, "deployment_profile", profile.PERSONAL)
        monkeypatch.setattr(settings, "admin_surface", "on_demand")
    _change(w, "users", {"id": w.bob}, findable_by="anyone")
    _befriend(w, w.ada, w.bob)
    seen = []
    for full, email, phone, outside in SWITCHES:
        w.show(full, email, phone, outside)
        with _as(w, w.bob):
            status, own = _json("GET", "/account/privacy")
        assert status == 200, own
        assert own["others_see"] == [f for f in EVERY if f in _shown(_card(w, w.ada, w.bob))]
        seen.append(own["others_see"])
    assert max(seen, key=len) == (["full_name"] if personal else list(EVERY)) and [] in seen


@pytest.mark.parametrize("way", ["a contact", "who shared with her", "a member of her room", "himself"])
def test_a_temporary_credential_sees_no_card_at_all(square, way):
    w = square
    if way != "himself":
        WAYS[way](w)
    assert _card(w, w.bob if way == "himself" else w.ada, w.bob, temp=True) == REFUSED


def test_a_temporary_credential_of_an_administrator_sees_none_either(square):
    assert _card(square, _root(square), square.bob, temp=True) == REFUSED


@pytest.mark.parametrize("choice", [None, *CHOICES])
def test_among_strangers_only_an_accepted_contact_sees_a_name_and_nobody_an_address_or_a_number(
        square, monkeypatch, choice):
    w = square
    monkeypatch.setattr(settings, "deployment_profile", profile.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    _policy(w, directory_discovery="prefix", default_findable_by="anyone")       # what an administrator saved before
    w.show(outside=True)
    _change(w, "users", {"id": w.bob}, findable_by=choice)
    assert _card(w, w.ada, w.bob) == REFUSED
    _chat(w, w.ada, w.bob)
    _share(w, w.bob, w.ada)
    status, body = _card(w, w.ada, w.bob)
    assert status == 200 and set(body) == {"id", "username", "can"}, body
    _befriend(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == (set() if choice == "nobody" else {"full_name"})
    # Not to somebody from outside, however it is set.
    _share(w, w.bob, w.eve)
    assert _card(w, w.eve, w.bob) == REFUSED


# --------------------------------------------------------------------------- people from outside

@pytest.mark.parametrize("what, seen", [
    ("a room", True), ("a closed room", False), ("a room that asks for more", False), ("a live share", True),
    ("a share he made", True), ("a share that ended", False), ("a share taken back", False),
    ("a share she lost", False), ("his vault", False), ("a file in a vault", False), ("a note", False),
    ("a contact row of before", False)])
def test_somebody_from_outside_sees_only_who_is_in_an_open_room_or_a_live_share_with_them(square, what, seen):
    w = square
    w.show(outside=True)
    vault = _vault(w, w.bob, "bob's")
    past = datetime.utcnow() - timedelta(minutes=1)
    {"a room": lambda: _room(w, w.eve, w.bob), "a closed room": lambda: _room(w, w.eve, w.bob, state="closed"),
     "a room that asks for more": lambda: _room(w, w.eve, w.bob, second=True),
     "a live share": lambda: _share(w, w.bob, w.eve), "a share he made": lambda: _share(w, w.bob, w.eve),
     "a share that ended": lambda: _share(w, w.bob, w.eve, ends=past),
     "a share taken back": lambda: _share(w, w.bob, w.eve, status="revoked"),
     "a share she lost": lambda: _share(w, w.bob, w.eve, revoked=True),
     "his vault": lambda: _member(w, vault, w.eve),
     "a file in a vault": lambda: (_member(w, vault, w.eve), _written(w, vault, w.bob)),
     "a note": lambda: _insert(w, "notes", owner_id=w.eve, title="t", body="b", sent_from_user_id=w.bob),
     "a contact row of before": lambda: _befriend(w, w.eve, w.bob)}[what]()
    answer = _card(w, w.eve, w.bob)
    assert (answer[0] == 200) is seen and (seen or answer == REFUSED), answer
    w.show(outside=False)
    assert _card(w, w.eve, w.bob) == REFUSED


def test_a_contact_from_before_somebody_became_one_from_outside_counts_for_nothing(square):
    """Contacts are among the vault's own people. A row left from when Eve was one of them opens nothing."""
    w = square
    w.show(outside=True)
    _policy(w, directory_discovery="exact_username")
    _befriend(w, w.eve, w.bob)
    _room(w, w.eve, w.bob)
    assert _shown(_card(w, w.eve, w.bob)) == {"full_name"}
    _change(w, "users", {"id": w.bob}, findable_by="contacts")
    assert _shown(_card(w, w.eve, w.bob)) == set()


@pytest.mark.parametrize("role", ["admin", "manager"])
def test_an_own_persons_address_does_not_go_to_a_rooms_admin_as_a_guests_does(square, role):
    w = square
    _policy(w, directory_discovery="exact_username")
    _room(w, w.ada, w.bob, roles=(role,))
    assert _shown(_card(w, w.ada, w.bob)) == {"full_name"}


def test_where_people_deal_with_their_contacts_only_an_address_goes_to_them_alone(square):
    w = square
    _policy(w, directory_discovery="prefix", share_with_contacts_only=True)
    _chat(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == {"full_name"}
    _befriend(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == set(VALUES)


@pytest.fixture
def guest(square):
    """Bob is from outside: a guest whose address the room's own people let in."""
    _change(square, "users", {"id": square.bob}, role=m.RoleEnum.EXTERNAL)
    square.show(outside=True)
    return square


@pytest.mark.parametrize("role, sees", [("member", False), ("manager", True), ("admin", True)])
def test_a_guests_address_goes_to_the_rooms_admins_and_managers(guest, role, sees):
    w = guest
    _room(w, w.ada, w.bob, roles=(role,), sides=(None, "acme.test"))
    answer = _card(w, w.ada, w.bob)
    assert _shown(answer) == (set(VALUES) if sees else {"full_name"})
    assert answer[1]["outside"] is True
    _policy(w, directory_discovery="off")
    assert _shown(_card(w, w.ada, w.bob)) == (set(VALUES) if sees else {"full_name"}), "as the room's list has it"
    _change(w, "users", {"id": w.bob}, findable_by="nobody")
    assert _shown(_card(w, w.ada, w.bob)) == set()


@pytest.mark.parametrize("mine, his, role, sees", [
    ("acme.test", "acme.test", "manager", True), ("acme.test", "acme.test", "member", False),
    ("acme.test", "other.test", "manager", False), (None, None, "manager", False),
    (None, "acme.test", "manager", False)])
def test_a_manager_from_outside_reads_the_addresses_of_their_own_side_only(guest, mine, his, role, sees):
    w = guest
    _room(w, w.eve, w.bob, roles=(role,), sides=(mine, his))
    assert _shown(_card(w, w.eve, w.bob)) == (set(VALUES) if sees else {"full_name"})


def test_a_guests_address_goes_to_who_manages_a_vault_they_are_in_as_its_member_list_shows_it(guest):
    w = guest
    _chat(w, w.ada, w.bob)
    assert _shown(_card(w, w.ada, w.bob)) == {"full_name"}, "the search finds nobody from outside"
    _adas_vault(w)
    assert _shown(_card(w, w.ada, w.bob)) == set(VALUES)
    _policy(w, directory_discovery="exact_username")
    assert _shown(_card(w, w.ada, w.bob)) == {"full_name"}


def test_somebody_from_outside_who_manages_a_vault_reads_no_guests_address_by_it(guest):
    w = guest
    vault = _vault(w, w.cy, "cy's")
    _member(w, vault, w.eve, manage=True)
    _member(w, vault, w.bob)
    _room(w, w.eve, w.bob, sides=("acme.test", "other.test"))
    assert _shown(_card(w, w.eve, w.bob)) == {"full_name"}


# --------------------------------------------------------------------------- one refusal

GONE = ["nobody by that id", "suspended", "a temporary administrator", "a stranger", "a deleted account"]


def _gone(w, why):
    if why == "nobody by that id":
        return uuid.uuid4()
    if why == "suspended":
        _change(w, "users", {"id": w.bob}, is_active=False)
    if why == "a temporary administrator":
        _change(w, "users", {"id": w.bob}, admin_run_id="run-1", role=m.RoleEnum.ADMIN)
    if why == "a deleted account":
        with w.engine.begin() as c:
            t = w.md.tables["users"]
            c.execute(t.delete().where(t.c.id == w.bob))
    return w.bob


def _asked_of_the_database(w, viewer, person):
    """The statements one request runs, without their values, from the reading of the viewer's own account on: what the
    app reads for itself every few seconds comes before it."""
    said = []

    def note(conn, cursor, statement, parameters, context, executemany):
        said.append(statement)
    sa.event.listen(w.engine, "before_cursor_execute", note)
    try:
        answer = _card(w, viewer, person)
    finally:
        sa.event.remove(w.engine, "before_cursor_execute", note)
    return answer, said[next(n for n, statement in enumerate(said) if "users.password_hash" in statement):]


@pytest.mark.parametrize("mode", ["off", "exact_username"])
def test_not_allowed_and_not_there_are_one_answer_in_words_work_and_time(square, monkeypatch, mode):
    w = square
    _policy(w, directory_discovery=mode)
    if mode == "off":
        _cys_vault(w)
    monkeypatch.setattr(C, "MIN_ANSWER_SECONDS", 0.12)
    found = []
    assert _card(w, w.ada, uuid.uuid4()) == REFUSED      # what the first request of a process reads once
    for why in GONE:
        person = _gone(w, why)
        started = time.monotonic()
        answer, statements = _asked_of_the_database(w, w.ada, person)
        assert time.monotonic() - started >= 0.12, why
        assert answer == REFUSED, why
        found.append(statements)
        if why == "suspended":
            _change(w, "users", {"id": w.bob}, is_active=True)
        if why == "a temporary administrator":
            _change(w, "users", {"id": w.bob}, admin_run_id=None, role=m.RoleEnum.USER)
    assert len(found[0]) > 3, "the rule was asked"
    for why, statements in zip(GONE, found):
        assert statements == found[0], f"the same statements, whatever the reason: {why}"


def test_a_card_that_is_shown_takes_as_long(square, monkeypatch):
    _befriend(square, square.ada, square.bob)
    monkeypatch.setattr(C, "MIN_ANSWER_SECONDS", 0.12)
    started = time.monotonic()
    assert _card(square, square.ada, square.bob)[0] == 200
    assert time.monotonic() - started >= 0.12


@pytest.mark.parametrize("why", ["suspended", "a temporary administrator"])
def test_a_contact_whose_account_is_out_of_use_has_no_card(square, why):
    w = square
    WAYS["a contact"](w)
    WAYS["who shared with her"](w)
    assert _card(w, w.ada, _gone(w, why)) == REFUSED


def test_an_administrator_sees_an_account_out_of_use_and_is_told_nothing_of_it(square):
    w = square
    root = _root(w)
    status, body = _card(w, root, _gone(w, "suspended"))
    assert status == 200 and set(body) == {"id", "username", "full_name", "email", "phone", "role", "can"}
    assert body["role"] == "user" and body["can"] == []
    assert _card(w, root, uuid.uuid4()) == REFUSED


def test_an_administrators_account_sees_as_anybody_does_where_no_administration_is_served(square, monkeypatch):
    from app.core import surfaces
    w = square
    root = _root(w)
    _policy(w, directory_discovery="off")
    assert _shown(_card(w, root, w.bob)) == set(VALUES)
    monkeypatch.setattr(settings, "admin_surface", "separate")
    surfaces.serve_as(surfaces.USER)
    assert _card(w, root, w.bob) == REFUSED
    _chat(w, root, w.bob)
    answer = _card(w, root, w.bob)
    assert _shown(answer) == {"full_name"} and "role" not in answer[1]


def test_something_that_is_no_id_is_refused_before_anything_is_asked(square):
    with _as(square, square.ada):
        status, body = _json("GET", "/people/bob/card")
    assert status == 422 and "bob" not in str(body)


# --------------------------------------------------------------------------- what is never on it

def test_a_card_holds_these_and_nothing_else_whoever_looks(square, monkeypatch):
    """No sign-in, no presence, no role but to an administrator, nothing of how the account is protected."""
    from app.core import profile_photo_settings
    monkeypatch.setattr(profile_photo_settings, "enabled", lambda: True)
    w = square
    version = _photo(w, w.bob)
    _change(w, "users", {"id": w.bob}, last_login=NOW)
    _befriend(w, w.ada, w.bob)
    status, body = _card(w, w.ada, w.bob)
    can = body.pop("can")
    assert body == {"id": str(w.bob), "username": "bob", "photo": version, **VALUES}
    assert set(can) <= {"message", "call"}
    own = _card(w, w.bob, w.bob)[1]
    assert own == {"id": str(w.bob), "username": "bob", "photo": version, **VALUES, "own": True}


def test_a_field_with_nothing_in_it_is_absent_as_one_that_is_off(square):
    w = square
    _befriend(w, w.ada, w.cy)
    assert set(_card(w, w.ada, w.cy)[1]) == {"id", "username", "email", "can"}


def test_what_may_be_started_follows_the_chats_own_rule(square):
    w = square
    w.saved["chat_calls_enabled"] = False
    _chat(w, w.ada, w.bob)
    assert _card(w, w.ada, w.bob)[1]["can"] == ["message"]
    w.saved["chat_calls_enabled"] = True
    assert _card(w, w.ada, w.bob)[1]["can"] == ["message", "call"]
    _policy(w, share_with_contacts_only=True)
    assert _card(w, w.ada, w.bob)[1]["can"] == []
    _befriend(w, w.ada, w.bob)
    w.saved["chat_enabled"] = False
    assert _card(w, w.ada, w.bob)[1]["can"] == []


def test_a_switch_that_cannot_be_read_shows_nothing(square, monkeypatch):
    w = square
    _befriend(w, w.ada, w.bob)
    real = reg.resolve

    def resolve(key):
        if key in pcs.KEYS:
            raise RuntimeError("no database")
        return real(key)
    monkeypatch.setattr(reg, "resolve", resolve)
    assert _shown(_card(w, w.ada, w.bob)) == set()
    _room(w, w.eve, w.bob)
    assert _card(w, w.eve, w.bob) == REFUSED


# --------------------------------------------------------------------------- the counts, and the one door

def test_asking_is_counted_for_the_account_and_refused_past_it_or_while_nothing_counts(square):
    w = square
    _befriend(w, w.ada, w.bob)
    w.charged.clear()
    assert _card(w, w.ada, w.bob)[0] == 200
    assert (person_card.LIMIT[2], str(w.ada)) in w.charged
    w.refuse.add(person_card.LIMIT[2])
    for person in (w.bob, uuid.uuid4()):
        assert _card(w, w.ada, person)[0] == 429
    w.refuse.clear()
    w.down.add(person_card.LIMIT[2])
    for person in (w.bob, uuid.uuid4()):
        assert _card(w, w.ada, person)[0] == 503


def test_a_temporary_credential_spends_nothing_of_its_owners_count(square, monkeypatch):
    """It is answered as for nobody, whatever is left of the count, and no sooner than any other question."""
    w = square
    _befriend(w, w.ada, w.bob)
    w.charged.clear()
    assert _card(w, w.ada, w.bob, temp=True) == REFUSED
    assert person_card.LIMIT[2] not in {prefix for prefix, _who in w.charged}
    w.refuse.add(person_card.LIMIT[2])
    monkeypatch.setattr(C, "MIN_ANSWER_SECONDS", 0.2)
    started = time.monotonic()
    assert _card(w, w.ada, w.bob, temp=True) == REFUSED
    assert time.monotonic() - started >= 0.2


def test_the_count_is_asked_to_refuse_when_it_cannot_be_kept(square, monkeypatch):
    from app.core import rate_limiter as limiter
    asked, real = [], limiter.rate_limiter.check_rate_limit

    def check(*args, **kw):
        asked.append(kw)
        return real(*args, **kw)
    monkeypatch.setattr(limiter.rate_limiter, "check_rate_limit", check)
    _card(square, square.ada, square.bob)
    mine = [kw for kw in asked if kw.get("prefix") == person_card.LIMIT[2]]
    assert len(mine) == 1 and mine[0]["fail_open"] is False


def test_no_browser_or_proxy_keeps_a_card_or_a_refusal(square):
    w = square
    _policy(w, directory_discovery="off")
    _befriend(w, w.ada, w.bob)
    for person, status in ((w.bob, 200), (w.cy, 404)):
        with _as(w, w.ada):
            answer = _send("GET", f"/people/{person}/card")
        assert answer[0] == status
        kept = answer[1]["cache-control"]
        assert "no-store" in kept and "private" in kept, (status, kept)


def test_nothing_is_written_down_about_who_looked_at_whom(square):
    w = square
    _befriend(w, w.ada, w.bob)
    before = len(_rows(w, "audit_logs"))
    assert _card(w, w.ada, w.bob)[0] == 200 and _card(w, w.ada, w.dee)[0] == 200
    assert len(_rows(w, "audit_logs")) == before


def _said_of_bob(w, viewer, places, **kw) -> tuple:
    """Every GET route of the app, asked by ``viewer`` about bob, their vault, file, department, chat and room:
    ({route: the details of bob in its answer}, how many answered)."""
    held, answered = {}, 0
    with _as(w, viewer, **kw):
        for path in sorted({path for path, route in served_routes(api.app.routes)
                            if "GET" in (getattr(route, "methods", None) or ())}):
            url = re.sub(r"\{(\w+)[^}]*\}", lambda m: str(places.get(m.group(1), uuid.uuid4())), path)
            for query in (b"", b"q=bob&search=bob&query=bob&username=bob"):
                try:
                    status, _headers, body = _send("GET", url, query=query)
                except Exception:  # noqa: BLE001 -- a route this bare database cannot serve
                    continue
                answered += status == 200
                text = body.decode("utf-8", "replace")
                held.setdefault(path, set()).update(name for name in ("full_name", "phone") if VALUES[name] in text)
    return {path: names for path, names in held.items() if names}, answered


def test_no_other_answer_of_the_app_carries_a_full_name_or_a_number(square, monkeypatch):
    """Ada meets bob in every way there is. Whatever she asks for, his number comes on the card alone, and his full name
    on the card and in the searches that find him for her (tests/test_people_found.py), and neither ever to a temporary
    credential of hers or to somebody from outside. The administrator's sweep is the control."""
    w = square
    vault = _vault(w, w.ada, "ada's")
    _member(w, vault, w.bob, manage=True)
    _written(w, vault, w.bob, modified_by=w.bob)
    _befriend(w, w.ada, w.bob)
    _share(w, w.bob, w.ada)
    _share(w, w.ada, w.bob)
    places = {"user_id": w.bob, "person_id": w.bob, "vault_id": vault, "file_id": _rows(w, "files")[0]["id"],
              "group_id": _department(w, w.ada, w.bob), "conversation_id": _chat(w, w.ada, w.bob),
              "room_id": _room(w, w.ada, w.bob, w.eve, roles=("admin",))}
    card = "/people/{user_id}/card"
    found, answered = _said_of_bob(w, w.ada, places)
    searches = {"/users/search", "/chat/people", "/search"}
    assert found == {card: {"full_name", "phone"}, **{path: {"full_name"} for path in searches}} and answered > 60
    assert _said_of_bob(w, w.ada, places, temp=True)[0] == {}
    assert _said_of_bob(w, w.eve, places)[0] == {}
    own = _said_of_bob(w, w.bob, places)[0]
    assert set(own) == {card, "/users/me", "/users/search"}
    root = _said_of_bob(w, _root(w), places)[0]
    assert {card, "/users", "/users/{user_id}"} <= set(root), root
    assert set(root) <= {card, "/users", "/users/{user_id}", "/users/page", "/api/user-management/users",
                         *searches}, root


def test_the_rule_has_one_door():
    """Whoever asks for a card asks the rule, and nobody else reads the switches."""
    callers, readers = set(), set()
    for path in sorted(APP.rglob("*.py")):
        name = path.relative_to(APP).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                called = ast.unparse(node.func)
                if called == "person_card.card":
                    callers.add(name)
                if called.endswith("person_card_settings.in_force"):
                    readers.add(name)
    assert callers == {"api/person_card_router.py"} and readers == {"core/person_card.py"}
