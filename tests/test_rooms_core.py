"""Secure rooms, offline on a real database (app/core/rooms.py, app/core/room_settings.py).

  * who may use rooms and who may make one: turned off, a temporary credential, an account from outside, the
    creators setting, an account whose vault creation was taken away;
  * a room someone is not in answers as not found, the same as one that does not exist, for every action;
  * the name is sealed at rest;
  * the allow list: domains and addresses cleaned, a public mail domain asks to be confirmed, only a confirmed
    address counts, exactly the domain listed (not a subdomain), taking an entry off names who no longer qualifies;
  * roles: only the deployment's own people are admins, a room keeps one, an overseer is a manager, only admins
    give roles;
  * managers from outside add only people from outside of their own side whom the list lets in, and remove only
    their own side;
  * the limits: PLAN_MAX_ROOMS, the room's guest maximum within PLAN_MAX_GUESTS_PER_ROOM, PLAN_MAX_GUESTS_TOTAL
    counting each person from outside once;
  * a closed room changes nothing.

tests/test_rooms_pg.py runs some of these on a real PostgreSQL.
"""
import secrets
import uuid
from datetime import datetime

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _call_keyed import V1, key_of  # noqa: E402
from test_host_accounts import _person, _rows, world  # noqa: E402,F401

from app.core import email_confirmation  # noqa: E402
from app.core import legal_holds  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import room_settings as rs  # noqa: E402
from app.core import rooms as R  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def place(world, monkeypatch):
    """ada and bob (people of the vault), eve and erin (from acme.example, confirmed), olga (from other.example,
    confirmed), una (from acme.example, never confirmed), sid (suspended)."""
    w = world
    w.ada = _person(w, "ada", email="ada@vault.example")
    w.bob = _person(w, "bob", email="bob@vault.example")
    w.eve = _outside(w, "eve", "eve@acme.example")
    w.erin = _outside(w, "erin", "erin@acme.example")
    w.olga = _outside(w, "olga", "olga@other.example")
    w.una = _outside(w, "una", "una@acme.example", confirmed=False)
    w.sid = _person(w, "sid", active=False, email="sid@vault.example")
    w.values = {}
    real = rs.value
    monkeypatch.setattr(rs, "value", lambda key: w.values[key] if key in w.values else real(key))
    w.denied = set()
    from app.core import endpoint_permissions as ep
    monkeypatch.setattr(ep, "endpoint_permission_denial",
                        lambda db, user, group, kwargs=None: "missing_required_group" if group in w.denied else None)
    for name in ("plan_max_rooms", "plan_max_guests_per_room", "plan_max_guests_total"):
        monkeypatch.setattr(settings, name, -1)
    return w


def _outside(w, name, email, *, confirmed=True):
    uid = _person(w, name, role=m.RoleEnum.EXTERNAL, email=email)
    if confirmed:
        with w.factory() as s:
            u = s.get(m.User, uid)
            email_confirmation.confirm(u)
            s.commit()
    return uid


def _me(db, uid, *, temp=False):
    user = db.get(m.User, uid)
    if temp:
        user._is_temp_session = True
    return user


def _status(fn, *a, **kw):
    with pytest.raises(R.RoomError) as e:
        fn(*a, **kw)
    return e.value.status, e.value.detail


def _room(w, owner=None, name="Deal room"):
    with w.factory() as db:
        return R.create(db, _me(db, owner or w.ada), name).id


def _add(w, room_id, by, who, role=R.MEMBER):
    with w.factory() as db:
        return R.add_member(db, _me(db, by), room_id, who, role=role).side


def _allow(w, room_id, kind, value, by=None, **kw):
    with w.factory() as db:
        entry, made = R.add_allow(db, _me(db, by or w.ada), room_id, kind, value, **kw)
        return entry.id, entry.value, made


def _role(w, room_id, who):
    with w.factory() as db:
        mine = R.membership(db, room_id, who)
        return None if mine is None else (mine.room_role, mine.overseer)


def test_who_is_removed_as_they_close_the_room_is_told_there_is_no_such_room(place, monkeypatch):
    """The room is closed and recorded, and then its maker is in it no more: an answer, not an internal error."""
    from fastapi import HTTPException
    from app.api import rooms_router
    w = place
    rid = _room(w)
    recorded = []

    def removed_meanwhile(db, request, user, action, **kw):
        recorded.append(action)
        with w.factory() as other:
            other.query(m.RoomMember).filter_by(room_id=rid, user_id=w.ada).delete()
            other.commit()
    monkeypatch.setattr(rooms_router, "_audit", removed_meanwhile)
    monkeypatch.setattr(rooms_router, "_charge", lambda *a: None)
    monkeypatch.setattr(rooms_router, "_nudge_room", lambda *a, **kw: None)
    with w.factory() as db, pytest.raises(HTTPException) as told:
        rooms_router.close_room(str(rid), None, current_user=_me(db, w.ada), db=db)
    assert (told.value.status_code, told.value.detail) == (404, R.NOT_FOUND)
    with w.factory() as db:
        assert db.get(m.Room, rid).state == R.CLOSED and recorded == ["room_closed"]


# --------------------------------------------------------------------------- who may

def test_turned_off_a_temporary_credential_and_an_inactive_account_are_refused(place):
    w = place
    with w.factory() as db:
        w.values[rs.ENABLED] = False
        assert _status(R.create, db, _me(db, w.ada), "x")[0] == 403
        assert _status(R.my_rooms, db, _me(db, w.ada))[0] == 403
        w.values[rs.ENABLED] = True
        assert _status(R.create, db, _me(db, w.ada, temp=True), "x") == (
            403, "A temporary credential cannot use secure rooms.")
        assert _status(R.my_rooms, db, _me(db, w.sid))[0] == 403


def test_who_may_make_a_room(place, monkeypatch):
    w = place
    granted = "An administrator has not given this account the permission to make secure rooms."
    with w.factory() as db:
        assert _status(R.create, db, _me(db, w.eve), "x") == (
            403, "Accounts from outside this vault cannot make rooms.")
        # The default: the people an administrator gave the permission (an administrator passes the same ask).
        w.denied.add("ROOM_CREATE")
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, granted)
        w.denied = {"VAULT_CREATE"}
        assert R.create(db, _me(db, w.bob), "granted") is not None          # creating vaults is not the ask
        w.values[rs.CREATORS] = rs.CREATORS_PEOPLE
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, "This account may not make rooms.")
        w.denied = {"ROOM_CREATE"}
        assert R.create(db, _me(db, w.bob), "people") is not None
        w.denied.clear()
        w.values[rs.CREATORS] = rs.CREATORS_ADMINS
        from app.core import admin_power
        monkeypatch.setattr(admin_power, "acts_as_admin", lambda user: user.username == "ada")
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, "Only administrators may make rooms on this vault.")
        assert R.create(db, _me(db, w.ada), "x") is not None
        # An administrator's account where the administration is not served is told where to make the room.
        w.values[rs.CREATORS] = rs.CREATORS_GRANTED
        w.denied = {"ROOM_CREATE"}
        monkeypatch.setattr(admin_power, "administration_elsewhere",
                            lambda user: "own_address" if user.username.startswith("bob") else None)
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, R.ROOMS_WHERE_ADMINISTERED)
        monkeypatch.setattr(admin_power, "administration_elsewhere", lambda user: None)
        w.denied.clear()
        w.values[rs.CREATORS] = rs.CREATORS_ADMINS
        # A setting that cannot be read: administrators only.
        w.values.pop(rs.CREATORS)
        monkeypatch.setattr(rs, "value", lambda key: (_ for _ in ()).throw(RuntimeError("unreadable"))
                            if key == rs.CREATORS else w.values.get(key, True))
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, "Only administrators may make rooms on this vault.")


def test_under_granted_the_real_permission_decides_and_a_refusal_is_recorded(place, monkeypatch):
    """Not the fixture's stand-in: the permission row an administrator grants, revoked again; an administrator."""
    w = place
    monkeypatch.setattr(_ep, "endpoint_permission_denial", _REAL_DENIAL)
    monkeypatch.setattr(_ep, "acts_as_admin", lambda user: user.username.startswith("ada"))
    recorded = []
    monkeypatch.setattr(_ep, "_audit_endpoint_denial", lambda db, user, group, reason: recorded.append((user.id, group)))
    with w.factory() as db:
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, R.NOT_GIVEN_ROOMS)
        assert recorded == [(w.bob, "ROOM_CREATE")]
        assert R.creation_refusal(db, _me(db, w.bob)) == R.NOT_GIVEN_ROOMS and len(recorded) == 1  # asking: no row
        db.add(m.UserEndpointPermission(user_id=w.bob, endpoint_group="ROOM_CREATE", granted_by=w.ada))
        db.commit()
        assert R.create(db, _me(db, w.bob), "given") is not None
        db.query(m.UserEndpointPermission).filter(m.UserEndpointPermission.user_id == w.bob).delete()
        db.commit()
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, R.NOT_GIVEN_ROOMS)        # taken back
        assert R.create(db, _me(db, w.ada), "an administrator's") is not None                 # holds no row
        w.values[rs.CREATORS] = rs.CREATORS_PEOPLE
        db.add(m.UserEndpointPermission(user_id=w.bob, endpoint_group="ROOM_CREATE", granted_by=w.ada))
        db.commit()
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, "This account may not make rooms.")
        assert len(recorded) == 2                                         # only the permission's refusal is recorded


def test_a_person_held_to_rooms_does_not_resume_a_paused_upload_link():
    import importlib
    src = open(importlib.import_module("app.api.api_server").__file__, encoding="utf-8").read()
    route = src[src.index("async def pause_receiver("):]
    route = route[:route.index("\n@app.")]
    assert route.index("if not want and r.paused and rooms_core.refused_outside_rooms(current_user):") < route.index(
        "r.paused = want")


def test_the_permission_to_make_rooms_is_guarded_and_given_to_no_role():
    import importlib
    from app.core import api_catalog, endpoint_permissions as ep
    importlib.import_module("app.api.rooms_router")                   # the route's module registers the guard
    group = api_catalog.GRANTABLE_API_CATALOG["ROOM_CREATE"]
    assert group.default_for_roles == [] and group.dependencies == []
    assert "ROOM_CREATE" in ep.GUARDED_ENDPOINT_GROUPS
    assert reg.spec_for(rs.CREATORS).default == rs.CREATORS_GRANTED
    with pytest.raises(ValueError):
        ep.guarded_in_code("NO_SUCH_GROUP")


def test_the_maker_is_its_admin_and_the_name_is_sealed(place):
    w = place
    rid = _room(w, name="  Project   Falcon ")
    assert _role(w, rid, w.ada) == (R.ADMIN, False)
    with w.factory() as db:
        room = db.get(m.Room, rid)
        assert "Falcon" not in room.enc_name and room.enc_name.startswith("chenc1:")
        assert R.name_of(room) == "Project Falcon"
        assert _status(R.create, db, _me(db, w.ada), "   ") == (400, "A room needs a name.")
        assert _status(R.create, db, _me(db, w.ada), "x" * (R.NAME_MAX + 1))[0] == 400


def test_a_room_one_is_not_in_answers_as_one_that_does_not_exist(place):
    w = place
    rid = _room(w)
    missing = uuid.uuid4()
    with w.factory() as db:
        bob = _me(db, w.bob)
        for target in (rid, missing, "not-an-id"):
            assert _status(R.find, db, bob, target) == (404, R.NOT_FOUND)
            assert _status(R.rename, db, bob, target, "y") == (404, R.NOT_FOUND)
            assert _status(R.members, db, bob, target) == (404, R.NOT_FOUND)
            assert _status(R.add_allow, db, bob, target, "domain", "acme.example") == (404, R.NOT_FOUND)
            assert _status(R.add_member, db, bob, target, w.bob) == (404, R.NOT_FOUND)
            assert _status(R.set_role, db, bob, target, w.ada, role=R.MEMBER) == (404, R.NOT_FOUND)
            assert _status(R.remove_member, db, bob, target, w.ada) == (404, R.NOT_FOUND)
            assert _status(R.set_guest_maximum, db, bob, target, 3) == (404, R.NOT_FOUND)
        assert R.my_rooms(db, bob) == []


# --------------------------------------------------------------------------- the allow list

@pytest.mark.parametrize("raw,clean", [("Acme.Example", "acme.example"), ("@acme.example.", "acme.example"),
                                       ("bücher.example", "xn--bcher-kva.example")])
def test_a_domain_is_kept_in_one_form(raw, clean):
    assert R.clean_domain(raw) == clean


@pytest.mark.parametrize("raw", ["acme", "", "a..example", "-a.example", "acme.123", "a b.example", "x" * 64 + ".com"])
def test_what_is_not_a_domain_is_refused(raw):
    with pytest.raises(R.RoomError):
        R.clean_domain(raw)


def test_a_public_mail_domain_asks_to_be_confirmed(place):
    w = place
    rid = _room(w)
    with w.factory() as db:
        status, detail = _status(R.add_allow, db, _me(db, w.ada), rid, "domain", "Gmail.com")
        assert status == 409 and "lets anyone in" in detail
    first, value, made = _allow(w, rid, "domain", "gmail.com", confirm_public=True)
    assert made and value == "gmail.com"
    again, _, made = _allow(w, rid, "domain", "GMAIL.com", confirm_public=True)
    assert not made and again == first


def test_only_a_confirmed_address_at_exactly_the_listed_domain_counts(place):
    w = place
    rid = _room(w)
    with w.factory() as db:
        assert not R.qualifies(db, rid, _me(db, w.eve))       # nothing listed yet
        assert R.qualifies(db, rid, _me(db, w.bob))           # the vault's own need no entry
    _allow(w, rid, "domain", "acme.example")
    with w.factory() as db:
        assert R.qualifies(db, rid, _me(db, w.eve))
        assert not R.qualifies(db, rid, _me(db, w.una))       # never confirmed
        assert not R.qualifies(db, rid, _me(db, w.olga))
        sub = _me(db, w.olga)
        sub.email = "olga@sales.acme.example"
        email_confirmation.confirm(sub)
        db.commit()
        assert not R.qualifies(db, rid, _me(db, w.olga))      # a subdomain is not the domain
    _allow(w, rid, "address", "Olga@Sales.Acme.Example")
    with w.factory() as db:
        assert R.qualifies(db, rid, _me(db, w.olga))
        o = _me(db, w.olga)
        o.email = "olga@elsewhere.example"                    # a changed address is unconfirmed
        db.commit()
        assert not R.qualifies(db, rid, _me(db, w.olga))


def test_only_admins_change_the_list_and_removing_an_entry_names_who_no_longer_qualifies(place):
    w = place
    rid = _room(w)
    entry, _, _ = _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.bob, R.MANAGER)
    _add(w, rid, w.ada, w.eve)
    with w.factory() as db:
        assert _status(R.add_allow, db, _me(db, w.bob), rid, "domain", "x.example")[0] == 403
        assert _status(R.remove_allow, db, _me(db, w.bob), rid, entry)[0] == 403
        assert _status(R.add_allow, db, _me(db, w.ada), rid, "other", "x.example")[0] == 400
        removed, stranded = R.remove_allow(db, _me(db, w.ada), rid, entry)
        assert removed == {"kind": "domain", "value": "acme.example"}
        assert [str(s) for s in stranded] == [str(w.eve)]
    assert _role(w, rid, w.eve) == (R.MEMBER, False)          # nobody leaves by it


# --------------------------------------------------------------------------- people and roles

def test_a_person_from_outside_joins_only_through_the_list_and_never_as_admin(place):
    w = place
    rid = _room(w)
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.eve) == (404, R.NOBODY_TO_ADD)
    _allow(w, rid, "domain", "acme.example")
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.una) == (404, R.NOBODY_TO_ADD)
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.eve, role=R.ADMIN) == (
            403, "A room's admins are people of this vault.")
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.sid)[0] == 404
        assert _status(R.add_member, db, _me(db, w.ada), rid, "nope")[0] == 400
    assert _add(w, rid, w.ada, w.eve, R.MANAGER) == "acme.example"
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.eve)[0] == 409
        assert _status(R.set_role, db, _me(db, w.ada), rid, w.eve, role=R.ADMIN)[0] == 403


def _discovery(w, **values):
    """Set these keys of the deployment's general settings (discovery, the department scope), the others kept."""
    import sqlalchemy as sa
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        row = c.execute(sa.select(t.c.value).where(t.c.key == "global")).first()
        blob = dict(row[0] or {}) if row is not None else {}
        blob.update(values)
        c.execute(t.delete().where(t.c.key == "global"))
        c.execute(t.insert().values(key="global", value=blob))


def _addresses(w, rid, viewer):
    """The addresses ``viewer`` reads in the room's list, by username."""
    with w.factory() as db:
        return {p["username"]: p.get("email") for p in R.members(db, _me(db, viewer), rid)}


def test_one_of_the_vaults_own_is_added_only_by_someone_who_may_reach_and_find_them(place):
    """Putting someone in a room shows everyone in it their name, so an admin or a manager of the vault's own adds one
    of the vault's own only as a vault's access is given and the search would find them: under exact_username a
    contact (a stranger's id is nobody), with share_with_contacts_only a contact, under the department scope someone
    of their departments. No account, one switched off, someone from outside the list does not let in, and one out of
    reach are answered alike, and the list shows an address of the vault's own only as a vault's member list would.
    Mutations: the reach or the names rule not asked; a refusal answered apart; every address shown: caught."""
    from test_host_accounts import _insert
    from app.core import contacts
    w = place
    rid = _room(w)
    stan = _person(w, "stan", email="stan@vault.example")             # nobody's contact
    cora = _person(w, "cora", email="cora@vault.example")             # ada's contact
    first, second = contacts.ordered(w.ada, cora)
    _insert(w, "contacts", user_a_id=first, user_b_id=second, created_at=datetime.utcnow())
    _add(w, rid, w.ada, w.bob, R.MANAGER)

    def refused(by, who):
        with w.factory() as db:
            return _status(R.add_member, db, _me(db, by), rid, who)

    _discovery(w, directory_discovery="exact_username")
    for by in (w.ada, w.bob):
        assert refused(by, stan) == (404, R.NOBODY_TO_ADD)
    for nobody in (uuid.uuid4(), w.sid, w.eve):                       # none, switched off, not on the list
        assert refused(w.bob, nobody) == (404, R.NOBODY_TO_ADD)
    assert _role(w, rid, stan) is None
    assert _add(w, rid, w.ada, cora) is None                          # a contact
    assert _addresses(w, rid, w.ada) == {"ada": "ada@vault.example", "bob": None, "cora": "cora@vault.example"}
    assert _addresses(w, rid, w.bob) == {"ada": None, "bob": "bob@vault.example", "cora": None}

    _discovery(w, directory_discovery="prefix", share_with_contacts_only=True)
    assert refused(w.ada, stan) == (404, R.NOBODY_TO_ADD)
    assert _addresses(w, rid, w.ada)["bob"] is None

    _discovery(w, share_with_contacts_only=False, directory_search_scope="same_department")
    mine, other = _insert(w, "groups", name="Mine"), _insert(w, "groups", name="Other")
    _insert(w, "user_groups", user_id=w.ada, group_id=mine, group_role="member")
    _insert(w, "user_groups", user_id=stan, group_id=other, group_role="member")
    assert refused(w.ada, stan) == (404, R.NOBODY_TO_ADD)
    _insert(w, "user_groups", user_id=stan, group_id=mine, group_role="member")
    _add(w, rid, w.ada, stan)
    assert _addresses(w, rid, w.ada) == {"ada": "ada@vault.example", "bob": None, "cora": "cora@vault.example",
                                         "stan": "stan@vault.example"}
    _discovery(w, directory_search_scope="deployment")                # the control: as before, everyone's
    assert set(_addresses(w, rid, w.bob).values()) == {"ada@vault.example", "bob@vault.example",
                                                       "cora@vault.example", "stan@vault.example"}


def test_the_rooms_own_lookup_lists_whom_the_vaults_own_may_add_whether_or_not_the_chat_is_on(place, monkeypatch):
    """"Add someone from this vault" asks the room's own lookup, not the chat's, so it answers with the chat off and
    by the deployment's discovery rules: under prefix the start of a username or address, under exact_username the
    exact username (then the caller's contacts), under off the caller's contacts only, with nothing typed the
    caller's contacts; never someone from outside, someone switched off, one already in, or one out of reach. Each
    person listed is added by the username listed; a name typed by any other byte, or one the caller would not find,
    is nobody. Someone from outside and a member look up nobody. Mutations: the lookup gated on the chat, the rules
    not asked of a name, a name compared as a sign-in compares it, a stranger listed under off: caught."""
    from test_host_accounts import _insert
    from app.core import chat_settings as cs
    from app.core import contacts
    w = place
    real = cs.value
    monkeypatch.setattr(cs, "value", lambda key: False if key == cs.ENABLED else real(key))
    rid = _room(w)
    stan = _person(w, "stan", email="stan@vault.example")
    cora = _person(w, "cora", email="cora@vault.example")
    first, second = contacts.ordered(w.ada, cora)
    _insert(w, "contacts", user_a_id=first, user_b_id=second, created_at=datetime.utcnow())
    _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.bob, R.MANAGER)
    _add(w, rid, w.ada, w.eve, R.MANAGER)

    def look(by, text=""):
        with w.factory() as db:
            got = R.people_to_add(db, _me(db, by), rid, text)
        return got["discovery"], [p["username"] for p in got["people"]]

    def by_name(by, name):
        with w.factory() as db:
            return _status(R.add_member, db, _me(db, by), rid, username=name)

    assert look(w.ada, "st") == ("prefix", ["stan"])
    assert look(w.ada, "stan@vault") == ("prefix", ["stan"]), "by the start of an address too"
    assert look(w.ada, "s") == ("prefix", []) and look(w.ada) == ("prefix", ["cora"])
    for gone in ("bo", "ev", "er", "si"):                            # in already, from outside, switched off
        assert look(w.ada, gone) == ("prefix", [])
    with w.factory() as db:
        assert _status(R.people_to_add, db, _me(db, w.eve), rid, "st") == (403, R.NOT_FOR_OUTSIDE)
        assert _status(R.add_member, db, _me(db, w.eve), rid, username="stan") == (404, R.NOBODY_TO_ADD)
        assert _status(R.add_member, db, _me(db, w.ada), rid) == (400, "Name one account: its id or its username.")
        assert _status(R.add_member, db, _me(db, w.ada), rid, stan, username="stan")[0] == 400

    _discovery(w, directory_discovery="exact_username")
    assert look(w.bob, "sta") == ("exact_username", []) and look(w.bob, "stan") == ("exact_username", ["stan"])
    assert look(w.ada, "co") == ("exact_username", ["cora"]), "a contact by the start of their username"
    assert by_name(w.bob, "Stan") == (404, R.NOBODY_TO_ADD), "byte for byte, unlike a sign-in"
    assert by_name(w.bob, "sid") == (404, R.NOBODY_TO_ADD) and by_name(w.bob, "eve") == (404, R.NOBODY_TO_ADD)
    with w.factory() as db:
        R.add_member(db, _me(db, w.bob), rid, username="stan")    # the name typed, as the lookup lists him
    assert _role(w, rid, stan) == (R.MEMBER, False)
    assert look(w.bob, "stan") == ("exact_username", []), "in already"
    with w.factory() as db:
        assert _status(R.people_to_add, db, _me(db, stan), rid, "co")[0] == 403      # a member adds nobody

    _discovery(w, directory_discovery="off")
    assert look(w.bob) == ("off", []) and look(w.ada, "co") == ("off", ["cora"]) and look(w.ada) == ("off", ["cora"])
    newt = _person(w, "newt", email="newt@vault.example")
    assert look(w.ada, "ne") == ("off", []) and by_name(w.ada, "newt") == (404, R.NOBODY_TO_ADD)
    assert by_name(w.bob, "cora") == (404, R.NOBODY_TO_ADD), "not bob's contact"
    with w.factory() as db:
        R.add_member(db, _me(db, w.ada), rid, username="cora")
    assert _role(w, rid, cora) == (R.MEMBER, False) and _role(w, rid, newt) is None

    _discovery(w, directory_discovery="prefix", directory_search_scope="same_department")
    assert look(w.ada, "ne") == ("prefix", []), "outside ada's departments"
    mine = _insert(w, "groups", name="Mine")
    for who in (w.ada, newt):
        _insert(w, "user_groups", user_id=who, group_id=mine, group_role="member")
    assert look(w.ada, "ne") == ("prefix", ["newt"])
    _discovery(w, share_with_contacts_only=True)
    assert look(w.ada, "ne") == ("prefix", []) and by_name(w.ada, "newt") == (404, R.NOBODY_TO_ADD)


def test_only_admins_give_roles_and_managers_add_members(place):
    w = place
    rid = _room(w)
    _add(w, rid, w.ada, w.bob, R.MANAGER)
    _allow(w, rid, "domain", "acme.example")
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.bob), rid, w.eve, role=R.MANAGER) == (
            403, "Only the room's admins may give a role.")
        assert _status(R.set_role, db, _me(db, w.bob), rid, w.eve, role=R.MANAGER)[0] == 403
    _add(w, rid, w.bob, w.eve)
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.eve), rid, w.erin)[0] == 403    # a member adds nobody


def test_a_room_keeps_an_admin_of_the_vaults_own(place):
    w = place
    rid = _room(w)
    with w.factory() as db:
        assert _status(R.remove_member, db, _me(db, w.ada), rid, w.ada)[0] == 409   # the last cannot leave
        assert _status(R.set_role, db, _me(db, w.ada), rid, w.ada, role=R.MEMBER)[0] == 409
    _add(w, rid, w.ada, w.bob, R.ADMIN)
    with w.factory() as db:
        R.set_role(db, _me(db, w.bob), rid, w.ada, role=R.MEMBER)
    assert _role(w, rid, w.ada) == (R.MEMBER, False)
    with w.factory() as db:
        assert _status(R.remove_member, db, _me(db, w.bob), rid, w.bob)[0] == 409
        # A suspended admin does not count as the one the room keeps.
        R.set_role(db, _me(db, w.bob), rid, w.ada, role=R.ADMIN)
        ada = _me(db, w.ada)
        ada.is_active = False
        db.commit()
        assert _status(R.set_role, db, _me(db, w.bob), rid, w.bob, role=R.MEMBER)[0] == 409


def test_an_overseer_is_a_manager(place):
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.eve)
    with w.factory() as db:
        assert _status(R.set_role, db, _me(db, w.ada), rid, w.eve, overseer=True) == (400, "An overseer is a manager.")
        R.set_role(db, _me(db, w.ada), rid, w.eve, role=R.MANAGER, overseer=True)
    assert _role(w, rid, w.eve) == (R.MANAGER, True)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), rid, w.eve, role=R.MEMBER)
    assert _role(w, rid, w.eve) == (R.MEMBER, False)


def test_a_manager_from_outside_adds_only_listed_people_from_outside_and_removes_only_their_side(place):
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _allow(w, rid, "domain", "other.example")
    _add(w, rid, w.ada, w.eve, R.MANAGER)
    with w.factory() as db:
        # One answer for every account they may not add: an internal one, an unconfirmed one, none, a suspended one.
        nobody = (404, "No one you may add has that account.")
        for target in (w.bob, w.una, uuid.uuid4(), w.sid):
            assert _status(R.add_member, db, _me(db, w.eve), rid, target) == nobody
    _add(w, rid, w.eve, w.erin)
    _add(w, rid, w.ada, w.olga)
    _add(w, rid, w.ada, w.bob)
    with w.factory() as db:
        eve = _me(db, w.eve)
        assert _status(R.remove_member, db, eve, rid, w.olga)[0] == 403     # another side
        assert _status(R.remove_member, db, eve, rid, w.bob)[0] == 403      # the vault's own
        assert _status(R.remove_member, db, eve, rid, w.ada)[0] == 403      # an admin
        R.remove_member(db, eve, rid, w.erin)
    assert _role(w, rid, w.erin) is None


def test_a_manager_from_outside_adds_only_their_own_sides_people(place):
    """A manager from outside adds people from outside of their own side only: someone of another side whom the list
    lets in gets the one answer every account they may not add gets, and the room's admin still adds them. A manager
    whose side is not known adds nobody. In a channel the manager makes or is in, they seat the room's people of any
    side, and nobody who is not in the room. Mutation: the target's side not compared with the manager's: caught."""
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _allow(w, rid, "domain", "other.example")
    _add(w, rid, w.ada, w.eve, R.MANAGER)
    nobody = (404, "No one you may add has that account.")
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.eve), rid, w.olga) == nobody
    assert _role(w, rid, w.olga) is None
    _add(w, rid, w.eve, w.erin)                                    # their own side
    _add(w, rid, w.ada, w.olga)                                    # an admin adds any side the list lets in
    assert _role(w, rid, w.erin) == (R.MEMBER, False) and _role(w, rid, w.olga) == (R.MEMBER, False)
    cid = _channel(w, rid, w.eve, "Both sides", people=[w.olga, w.erin])
    assert _seat(w, cid, w.olga) is not None and _seat(w, cid, w.erin) is not None
    nina = _outside(w, "nina", "nina@other.example")
    with w.factory() as db:
        assert _status(R.add_to_channel, db, _me(db, w.eve), rid, cid, [nina])[0] == 400
    assert _seat(w, cid, nina) is None and _role(w, rid, nina) is None
    mona = _person(w, "mona", email="mona@localhost")
    _add(w, rid, w.ada, mona, R.MANAGER)
    _made_external(w, mona)
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, mona), rid, nina) == nobody
    assert _role(w, rid, nina) is None


def test_anyone_may_leave_and_an_internal_manager_removes_members_only(place):
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.bob, R.MANAGER)
    _add(w, rid, w.ada, w.eve, R.MANAGER)
    _add(w, rid, w.ada, w.erin)
    with w.factory() as db:
        assert _status(R.remove_member, db, _me(db, w.bob), rid, w.eve)[0] == 403
        removed, leaving = R.remove_member(db, _me(db, w.bob), rid, w.erin)
        assert removed == {"role": R.MEMBER, "external": True, "invitations_withdrawn": 0} and not leaving
        removed, leaving = R.remove_member(db, _me(db, w.eve), rid, w.eve)
        assert leaving
    assert _role(w, rid, w.eve) is None and _role(w, rid, w.erin) is None


# --------------------------------------------------------------------------- limits

def test_plan_max_rooms(place, monkeypatch):
    w = place
    monkeypatch.setattr(settings, "plan_max_rooms", 1)
    _room(w)
    with w.factory() as db:
        assert _status(R.create, db, _me(db, w.bob), "second") == (
            409, "This vault holds as many rooms as its plan allows.")


def test_the_rooms_guest_maximum_within_the_plans(place, monkeypatch):
    w = place
    monkeypatch.setattr(settings, "plan_max_guests_per_room", 2)
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _allow(w, rid, "domain", "other.example")
    with w.factory() as db:
        assert _status(R.set_guest_maximum, db, _me(db, w.ada), rid, 3)[0] == 400
        assert _status(R.set_guest_maximum, db, _me(db, w.ada), rid, -1)[0] == 400
        assert _status(R.set_guest_maximum, db, _me(db, w.ada), rid, True)[0] == 400
        R.set_guest_maximum(db, _me(db, w.ada), rid, 1)
    _add(w, rid, w.ada, w.bob)                               # the vault's own are no guests
    _add(w, rid, w.ada, w.eve)
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.erin) == (
            409, "This room holds as many guests as it allows.")
        R.set_guest_maximum(db, _me(db, w.ada), rid, None)     # back to the plan's 2
        room = db.get(m.Room, rid)
        assert R.guest_maximum(room) == 2
        R.add_member(db, _me(db, w.ada), rid, w.erin)
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.olga)[0] == 409
        R.set_guest_maximum(db, _me(db, w.ada), rid, 0)        # lower than present: nobody leaves
    assert _role(w, rid, w.erin) == (R.MEMBER, False)


def test_plan_max_guests_total_counts_each_person_from_outside_once(place, monkeypatch):
    w = place
    monkeypatch.setattr(settings, "plan_max_guests_total", 1)
    one, two = _room(w), _room(w, name="Second")
    for rid in (one, two):
        _allow(w, rid, "domain", "acme.example")
    _add(w, one, w.ada, w.eve)
    _add(w, two, w.ada, w.eve)                               # already a guest: no new place
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.ada), two, w.erin) == (
            409, "This vault holds as many guests as its plan allows.")


# --------------------------------------------------------------------------- views and a closed room

def test_what_a_member_sees(place):
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.eve, R.MANAGER)
    _add(w, rid, w.ada, w.erin)
    with w.factory() as db:
        room, mine = R.find(db, _me(db, w.ada), rid)
        admin = R.view(db, room, mine)
        assert admin["name"] == "Deal room" and admin["guests"] == 2 and admin["members"] == 3
        assert "own_guest_maximum" in admin and admin["allow"][0]["value"] == "acme.example"
        room, mine = R.find(db, _me(db, w.eve), rid)
        manager = R.view(db, room, mine)
        assert "allow" not in manager and "own_guest_maximum" not in manager      # a manager from outside
        _add(w, rid, w.ada, w.bob, R.MANAGER)
        room, mine = R.find(db, _me(db, w.bob), rid)
        assert "allow" in R.view(db, room, mine)                                   # one of the vault's own
        room, mine = R.find(db, _me(db, w.erin), rid)
        member = R.view(db, room, mine)
        assert "allow" not in member
        people = R.members(db, _me(db, w.erin), rid)
        assert {p["username"] for p in people} == {"ada", "bob", "eve", "erin"}
        assert all("email" not in p for p in people)
        assert {p["side"] for p in people if p["external"]} == {"acme.example"}
        # A manager from outside sees their own side's addresses, nobody else's.
        seen = {p["username"]: p for p in R.members(db, _me(db, w.eve), rid)}
        assert "email" in seen["erin"] and "email" in seen["eve"] and "email" not in seen["ada"]
        assert all("email" in p for p in R.members(db, _me(db, w.bob), rid))
        assert [r.id for r, _ in R.my_rooms(db, _me(db, w.erin))] == [rid]


def test_a_closed_room_changes_nothing_but_one_may_still_leave(place):
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.eve)
    _add(w, rid, w.ada, w.bob)
    with w.factory() as db:
        room = db.get(m.Room, rid)
        room.state = R.CLOSED
        room.closed_at = datetime.utcnow()
        db.commit()
        ada = _me(db, w.ada)
        for call in (lambda: R.rename(db, ada, rid, "y"),
                     lambda: R.add_allow(db, ada, rid, "domain", "x.example"),
                     lambda: R.add_member(db, ada, rid, w.erin),
                     lambda: R.set_role(db, ada, rid, w.eve, role=R.MANAGER),
                     lambda: R.remove_member(db, ada, rid, w.eve),
                     lambda: R.set_guest_maximum(db, ada, rid, 1)):
            with pytest.raises(R.RoomError) as e:
                call()
            assert e.value.status == 409 and e.value.detail == R.READ_ONLY
        R.remove_member(db, _me(db, w.bob), rid, w.bob)            # someone from outside no longer reaches it
        assert _status(R.remove_member, db, _me(db, w.eve), rid, w.eve) == (404, R.NOT_FOUND)
    assert _role(w, rid, w.bob) is None and _role(w, rid, w.eve) is not None


def test_the_settings_are_registered_on_the_chat_page():
    for key in rs.KEYS:
        spec = reg.spec_for(key)
        assert spec.page == "chat" and spec.group == "rooms" and spec.since
    assert reg.spec_for(rs.ENABLED).default is True
    assert reg.spec_for(rs.CREATORS).choices == rs.CREATORS_CHOICES


# --------------------------------------------------------------------------- channels

from app.core import chat  # noqa: E402


def _seat(w, conv_id, who):
    with w.factory() as db:
        seat = db.get(m.ChatMember, (conv_id, who))
        return None if seat is None else (bool(seat.by_role), int(seat.joined_seq or 0))


def _general(w, rid):
    with w.factory() as db:
        return R._general(db, rid).id


def _channel(w, rid, by, name="Due diligence", people=(), internal_only=False):
    with w.factory() as db:
        return R.create_channel(db, _me(db, by), rid, name, people=list(people), internal_only=internal_only).id


def _say(w, conv_id, who, text="hello"):
    with w.factory() as db:
        return chat.post(db, _me(db, who), conv_id, text).message.seq


def _chat_status(fn, *a, **kw):
    with pytest.raises(chat.ChatError) as e:
        fn(*a, **kw)
    return e.value.status, e.value.detail


@pytest.fixture
def deal(place):
    """A room by ada with acme.example and other.example let in, bob a member, eve a manager from acme."""
    w = place
    w.rid = _room(w)
    _allow(w, w.rid, "domain", "acme.example")
    _allow(w, w.rid, "domain", "other.example")
    _add(w, w.rid, w.ada, w.bob)
    _add(w, w.rid, w.ada, w.eve, R.MANAGER)
    w.general = _general(w, w.rid)
    return w


def test_everyone_in_the_room_is_in_general_from_when_they_joined(deal):
    w = deal
    assert _seat(w, w.general, w.ada) is not None and _seat(w, w.general, w.eve) is not None
    first = _say(w, w.general, w.ada, "before erin")
    _add(w, w.rid, w.ada, w.erin)
    assert _seat(w, w.general, w.erin)[1] >= first             # sees from when they joined
    with w.factory() as db:
        texts = [msg["text"] for msg in chat.page(db, _me(db, w.erin), w.general)["messages"] if msg["kind"] == "text"]
        assert "before erin" not in texts
        lines = [msg["system"]["event"] for msg in chat.page(db, _me(db, w.ada), w.general)["messages"]
                 if msg["kind"] == "system"]
        assert lines.count("added") == 3
    with w.factory() as db:
        R.remove_member(db, _me(db, w.erin), w.rid, w.erin)
    assert _seat(w, w.general, w.erin) is None


def test_a_private_channel_holds_its_people_and_the_rooms_admins_and_overseers(deal):
    w = deal
    _add(w, w.rid, w.ada, w.olga)
    cid = _channel(w, w.rid, w.eve, people=[w.erin])              # erin is not in the room: not added
    assert _seat(w, cid, w.eve) == (False, 0)
    assert _seat(w, cid, w.ada) == (True, 0)                     # the admin, by role, from its start
    assert _seat(w, cid, w.bob) is None and _seat(w, cid, w.olga) is None and _seat(w, cid, w.erin) is None
    with w.factory() as db:
        assert _chat_status(chat.page, db, _me(db, w.bob), cid) == (404, chat.NOT_FOUND)
        assert [c["id"] for c in R.channels(db, _me(db, w.bob), w.rid)] == [str(w.general)]
        R.set_role(db, _me(db, w.ada), w.rid, w.olga, role=R.MANAGER, overseer=True)
    assert _seat(w, cid, w.olga) is None                         # an overseer from outside: not beside eve's side
    staff = _channel(w, w.rid, w.ada, "Staff", people=[w.bob])
    assert _seat(w, staff, w.olga) == (True, 0)                  # by role where nobody else from outside is
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.olga, role=R.MEMBER)
    assert _seat(w, staff, w.olga) is None                       # the role went, and the seat with it
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.eve), w.rid, cid, [w.bob])
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.MEMBER)
    assert _seat(w, cid, w.bob) == (False, _seat(w, cid, w.bob)[1])   # added by someone: stays


def test_each_channel_says_whether_its_reader_may_leave_it(deal):
    """As remove_from_channel then answers them: not General, nor a channel their role in the room puts them in, also
    where they were added to it before they had the role. Mutation: may_leave for every channel but General: caught."""
    w = deal
    _add(w, w.rid, w.ada, w.olga)
    plans = _channel(w, w.rid, w.eve, "Plans", people=[w.bob])
    staff = _channel(w, w.rid, w.ada, "Staff", people=[w.bob], internal_only=True)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.MANAGER, overseer=True)
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    said = {}
    for who in ("ada", "bob", "eve", "olga"):
        uid = getattr(w, who)
        with w.factory() as db:
            said[who] = {c["title"] or "General": c["may_leave"] for c in R.channels(db, _me(db, uid), w.rid)}
        for name, cid in (("Plans", plans), ("Staff", staff), ("General", w.general)):
            if name in said[who] and not said[who][name]:
                with w.factory() as db:
                    assert _status(R.remove_from_channel, db, _me(db, uid), w.rid, cid, uid)[0] == 409, (who, name)
    assert said == {"ada": {"General": False, "Plans": False, "Staff": False},
                    "bob": {"General": False, "Plans": False, "Staff": True},     # an overseer, not of internal ones
                    "eve": {"General": False, "Plans": False}, "olga": {"General": False}}
    with w.factory() as db:
        assert R.remove_from_channel(db, _me(db, w.bob), w.rid, staff, w.bob)


def test_a_channel_deleted_while_the_list_is_read_is_no_error(deal, monkeypatch):
    """Its row is gone when the list asks whether it may be left: it may not, and the others are answered."""
    w = deal
    listed = chat.list_for
    monkeypatch.setattr(chat, "list_for", lambda *a, **k: listed(*a, **k) + [{"id": "gone", "title": "Gone"}])
    with w.factory() as db:
        said = {c["title"]: c["may_leave"] for c in R.channels(db, _me(db, w.ada), w.rid)}
    assert said.pop("Gone") is False and said


def _last(w, conv_id):
    with w.factory() as db:
        return int(db.get(m.ChatConversation, conv_id).last_seq or 0)


def test_an_overseer_from_outside_reads_only_where_everyone_from_outside_is_of_their_side(deal):
    """An overseer from outside is in a channel by their role only where nobody else from outside is of another side:
    seated where only their own side or the vault's own are, not where another side is, taken out when another side
    is added and back when they go; while another side has an overseer too, neither reads a channel with nobody from
    outside in it. A side that is not known matches none. The channel's page answers as for any channel they are not
    in. Seated from its start only in a channel made while their role put them in it: seated in any other (back
    after another side went), from its newest message, with its files closed. Mutations: the other side not counted;
    another side's overseer not counted; the seat not followed when a channel's people change; a late seat from the
    channel's start; its files open: caught."""
    w = deal
    _add(w, w.rid, w.ada, w.erin)
    _add(w, w.rid, w.ada, w.olga)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    acme = _channel(w, w.rid, w.ada, "Acme", people=[w.erin])
    staff = _channel(w, w.rid, w.ada, "Staff", people=[w.bob])
    other = _channel(w, w.rid, w.ada, "Other", people=[w.olga])
    both = _channel(w, w.rid, w.ada, "Both", people=[w.erin, w.olga])
    seats = lambda who: [_seat(w, c, who) for c in (acme, staff, other, both)]  # noqa: E731
    assert seats(w.eve) == [(True, 0), (True, 0), None, None]
    with w.factory() as db:
        eve = _me(db, w.eve)
        assert _chat_status(chat.page, db, eve, other) == (404, chat.NOT_FOUND)
        assert _status(R.find_channel, db, eve, w.rid, both) == (404, R.CHANNEL_NOT_FOUND)
        assert {c["id"] for c in R.channels(db, eve, w.rid)} == {str(w.general), str(acme), str(staff)}
        R.add_to_channel(db, _me(db, w.ada), w.rid, acme, [w.olga])
    assert _seat(w, acme, w.eve) is None                         # another side came in: the seat went
    _say(w, acme, w.olga, "olga in acme")
    with w.factory() as db:
        R.remove_from_channel(db, _me(db, w.ada), w.rid, acme, w.olga)
    back = _last(w, acme)
    assert _seat(w, acme, w.eve) == (True, back)                 # and came back, from its newest message on
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.olga, role=R.MANAGER, overseer=True)
    assert seats(w.eve) == [(True, back), None, None, None]      # two sides' overseers: neither in Staff
    assert seats(w.olga) == [None, None, (False, 0), (False, 0)]  # olga's own seats, by hand, stay
    _say(w, staff, w.bob, "while olga oversaw")
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.olga, role=R.MEMBER)
    assert seats(w.eve) == [(True, back), (True, _last(w, staff)), None, None]
    # What the other side said and shared stays theirs when they go.
    _say(w, other, w.olga, "olga in other")
    files, _ = _channel_vault(w, w.rid, w.ada, other)
    with w.factory() as db:
        R.remove_member(db, _me(db, w.ada), w.rid, w.olga)
    assert seats(w.eve) == [(True, back), (True, _last(w, staff)), (True, _last(w, other)), (True, _last(w, both))]
    _say(w, other, w.ada, "after olga")
    with w.factory() as db:
        eve = _me(db, w.eve)
        for cid in (acme, staff, other, both):
            texts = [msg.get("text") for msg in chat.page(db, eve, cid)["messages"] if msg["kind"] == "text"]
            assert not any(t and t.startswith(("olga", "while")) for t in texts), (cid, texts)
        assert [msg["text"] for msg in chat.page(db, eve, other)["messages"] if msg["kind"] == "text"] == \
            ["after olga"]                                           # what is said now, she reads
        assert R.vault_powers(db, eve, db.get(m.Vault, files)) is None
        assert str(files) not in {v["id"] for v in R.vaults(db, eve, w.rid)}
        assert _status(R.channel_vault, db, eve, w.rid, other) == (403, R.CHANNEL_FILES_CLOSED)
        assert R.vault_powers(db, _me(db, w.ada), db.get(m.Vault, files))["read"] is True
    # Someone from outside whose side is not known is of no side: eve does not read beside them.
    mona = _person(w, "mona", email="mona@localhost")
    _add(w, w.rid, w.ada, mona)
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.ada), w.rid, staff, [mona])
    _made_external(w, mona)
    assert _seat(w, staff, mona) is not None and _seat(w, staff, w.eve) is None


def test_a_case_on_an_overseer_from_outside_covers_a_channel_only_from_when_they_read_it(deal):
    """An overseer from outside comes back to a channel late, with no line saying so, and reads from its newest
    message on. When another side's person is added they are taken out, with a line. A case on their chats covers that
    time from where they read, not from the channel's start, where another side wrote; a line about them in between
    (a call they started) does not move it. Mutations: the line without where the seat began; the reader not reading
    it: caught."""
    import json
    from app.core import case_chats
    w = deal
    _add(w, w.rid, w.ada, w.olga)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    cid = _channel(w, w.rid, w.ada, "Files", people=[w.olga])
    _say(w, cid, w.olga, "olga's side")
    with w.factory() as db:
        R.remove_from_channel(db, _me(db, w.ada), w.rid, cid, w.olga)
    came = _last(w, cid)
    assert _seat(w, cid, w.eve) == (True, came) and came > 1
    with w.factory() as db:
        chat._system(db, chat._lock(db, cid), _me(db, w.eve), "group_call",
                     call={"id": "c", "kind": "group", "outcome": "ended", "seconds": 1})
        db.commit()
        R.add_to_channel(db, _me(db, w.ada), w.rid, cid, [w.olga])
    assert _seat(w, cid, w.eve) is None
    with w.factory() as db:
        lines = db.query(m.ChatMessage).filter_by(conversation_id=cid, kind="system").order_by(m.ChatMessage.seq).all()
        gone = [ln for ln in lines if str(w.eve) in json.loads(chat.unseal(ln.id, ln.enc_body, "body"))["targets"]]
        assert len(gone) == 1
        assert case_chats._stints(db, [w.eve])[str(w.eve)][cid] == [(came, int(gone[0].seq))]
        shown = [msg for msg in chat.page(db, _me(db, w.olga), cid)["messages"] if msg["kind"] == "system"]
        assert shown and all("since" not in (msg.get("system") or {}) for msg in shown)


def test_an_overseer_who_came_late_and_is_then_added_by_hand_ends_where_they_began(deal):
    """An overseer from outside back in a channel late, by their role, is then added to it by hand: the channel's
    earlier files open to them, so the channel is told; they still read from where they came. Out of it again later
    (no overseer any more, and removed), a case on their chats covers that time alone, and not what another side wrote
    before it. Mutations: no line as they are added; the removal's line without where the seat began: caught."""
    import json
    from app.core import case_chats
    w = deal
    _add(w, w.rid, w.ada, w.olga)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    cid = _channel(w, w.rid, w.ada, "Files", people=[w.olga])
    _say(w, cid, w.olga, "olga's side")
    with w.factory() as db:
        R.remove_from_channel(db, _me(db, w.ada), w.rid, cid, w.olga)
    came = _last(w, cid)
    assert _seat(w, cid, w.eve) == (True, came) and came > 1
    _say(w, cid, w.ada, "read by eve before she was added")
    with w.factory() as db:
        assert R.add_to_channel(db, _me(db, w.ada), w.rid, cid, [w.eve]) == [str(w.eve)]
        assert R.add_to_channel(db, _me(db, w.ada), w.rid, cid, [w.eve]) == []      # there already, by hand
    assert _seat(w, cid, w.eve) == (False, came)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=False)
        R.remove_from_channel(db, _me(db, w.ada), w.rid, cid, w.eve)
    assert _seat(w, cid, w.eve) is None
    with w.factory() as db:
        lines = db.query(m.ChatMessage).filter_by(conversation_id=cid, kind="system").order_by(m.ChatMessage.seq).all()
        about = [(ln.seq, json.loads(chat.unseal(ln.id, ln.enc_body, "body"))) for ln in lines]
        about = [(seq, said["event"]) for seq, said in about if str(w.eve) in (said.get("targets") or [])]
        assert [event for _seq, event in about] == ["added", "removed"]
        assert case_chats._stints(db, [w.eve])[str(w.eve)][cid] == [(came, int(about[1][0]))]


def test_the_rooms_of_a_changed_account_are_taken_in_one_order(deal, monkeypatch):
    """Two accounts in the same two rooms changed at the same moment each lock a channel of both: in one order,
    whatever order their memberships were written in."""
    w = deal
    with w.factory() as db:
        rooms = [w.rid] + [uuid.UUID(str(R.create(db, _me(db, w.ada), f"Room {n}").id)) for n in range(4)]
    with w.factory() as db:
        db.query(m.RoomMember).filter_by(user_id=w.bob).delete()
        db.commit()
    for rid in sorted(rooms, reverse=True):
        _add(w, rid, w.ada, w.bob)
    taken = []
    real = R._sync
    monkeypatch.setattr(R, "_sync", lambda db, room_id, *a, **kw: taken.append(room_id) or real(db, room_id, *a, **kw))
    with w.factory() as db:
        with db.no_autoflush:
            R.account_changed(db, db.get(m.User, w.bob))
        db.rollback()
    assert sorted(taken) == taken and set(taken) == set(rooms), taken


def test_an_internal_only_channel_never_reaches_anyone_from_outside(deal):
    w = deal
    with w.factory() as db:
        assert _status(R.create_channel, db, _me(db, w.eve), w.rid, "ours", internal_only=True)[0] == 403
        assert _status(R.create_channel, db, _me(db, w.ada), w.rid, "ours", people=[w.eve],
                       internal_only=True)[0] == 403
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    cid = _channel(w, w.rid, w.ada, "Internal", people=[w.bob], internal_only=True)
    assert _seat(w, cid, w.bob) is not None and _seat(w, cid, w.eve) is None   # an overseer from outside: no
    with w.factory() as db:
        eve = _me(db, w.eve)
        assert _status(R.find_channel, db, eve, w.rid, cid) == (404, R.CHANNEL_NOT_FOUND)
        assert _status(R.add_to_channel, db, _me(db, w.ada), w.rid, cid, [w.eve])[0] == 403
        # A seat planted by hand still opens nothing: the chat's gate asks the room.
        db.add(m.ChatMember(conversation_id=cid, user_id=w.eve, place="member"))
        db.commit()
        assert _chat_status(chat.page, db, eve, cid) == (404, chat.NOT_FOUND)
        assert _chat_status(chat.post, db, eve, cid, "let me in") == (404, chat.NOT_FOUND)
    open_ = _channel(w, w.rid, w.ada, "Open")
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.ada), w.rid, open_, [w.eve])
        # eve is an overseer: her role holds her in the channel however she was seated, so removing her is refused
        # and the refusal names the step that works.
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, open_, internal_only=True) == (
            409, R.OUTSIDE_OVERSEER_IN_CHANNEL)
        assert _status(R.remove_from_channel, db, _me(db, w.ada), w.rid, open_, w.eve)[0] == 409
        assert _status(R.change_channel, db, _me(db, w.eve), w.rid, open_, internal_only=True)[0] == 403
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, w.general, internal_only=True)[0] == 409


def test_an_overseer_from_outside_who_blocks_internal_only_is_told_to_change_their_role(deal):
    """An overseer from outside is in every channel by their role and cannot be removed from one: the refusal names
    the step that works, a change of their role in the room, and not a removal. Someone added by hand: remove them."""
    w = deal
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    cid = _channel(w, w.rid, w.ada, "Pricing", people=[w.bob])
    assert _seat(w, cid, w.eve) == (True, 0)
    with w.factory() as db:
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, cid, internal_only=True) == (
            409, R.OUTSIDE_OVERSEER_IN_CHANNEL)
        assert "change their role in the room" in R.OUTSIDE_OVERSEER_IN_CHANNEL
        assert "remove" not in R.OUTSIDE_OVERSEER_IN_CHANNEL
        # Removing them is refused, as the message says.
        assert _status(R.remove_from_channel, db, _me(db, w.ada), w.rid, cid, w.eve)[0] == 409
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=False)
    assert _seat(w, cid, w.eve) is None
    with w.factory() as db:
        R.change_channel(db, _me(db, w.ada), w.rid, cid, internal_only=True)
        assert db.get(m.ChatConversation, cid).internal_only is True
    # Someone from outside added by hand, beside an overseer from outside: removing them comes first.
    both = _channel(w, w.rid, w.ada, "Freight")
    _add(w, w.rid, w.ada, w.olga)
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.ada), w.rid, both, [w.olga])
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, both, internal_only=True) == (
            409, R.OUTSIDE_IN_CHANNEL)


def test_someone_added_by_hand_then_made_an_overseer_is_told_to_change_their_role(deal):
    """Added to a channel by hand, then made an overseer: their role now holds them in it and removal is refused, so
    Make internal says to change their role, as it does for an overseer seated by the role."""
    w = deal
    cid = _channel(w, w.rid, w.ada, "Pricing", people=[w.bob])
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.ada), w.rid, cid, [w.eve])
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    with w.factory() as db:
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, cid, internal_only=True) == (
            409, R.OUTSIDE_OVERSEER_IN_CHANNEL)
        # As the message says: removal is refused, a change of role works.
        assert _status(R.remove_from_channel, db, _me(db, w.ada), w.rid, cid, w.eve)[0] == 409
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=False)
    with w.factory() as db:
        # Back to a seat added by hand: now removing them is the step, and it works.
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, cid, internal_only=True) == (
            409, R.OUTSIDE_IN_CHANNEL)
        R.remove_from_channel(db, _me(db, w.ada), w.rid, cid, w.eve)
    with w.factory() as db:
        R.change_channel(db, _me(db, w.ada), w.rid, cid, internal_only=True)
        assert db.get(m.ChatConversation, cid).internal_only is True


def test_an_internal_only_channel_never_opens_its_history_to_people_from_outside(deal):
    """Lifting internal-only would give an overseer from outside a seat from the channel's start: refused."""
    w = deal
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    cid = _channel(w, w.rid, w.ada, "Internal", people=[w.bob], internal_only=True)
    _say(w, cid, w.ada, "between us")
    with w.factory() as db:
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, cid, internal_only=False) == (
            409, R.INTERNAL_STAYS)
        R.change_channel(db, _me(db, w.ada), w.rid, cid, name="Still internal", internal_only=True)   # no change
    assert _seat(w, cid, w.eve) is None
    with w.factory() as db:
        assert db.get(m.ChatConversation, cid).internal_only is True
        assert _chat_status(chat.page, db, _me(db, w.eve), cid) == (404, chat.NOT_FOUND)


def test_people_from_outside_talk_in_their_rooms_channels_and_nowhere_else(deal):
    w = deal
    seq = _say(w, w.general, w.eve, "hello from acme")
    with w.factory() as db:
        eve = _me(db, w.eve)
        assert [msg["text"] for msg in chat.page(db, _me(db, w.bob), w.general)["messages"]
                if msg["kind"] == "text"] == ["hello from acme"]
        # An ordinary chat: never, even with a seat planted by hand.
        conv = chat.create_group(db, _me(db, w.ada), "staff", [str(w.bob)])
        db.add(m.ChatMember(conversation_id=conv.id, user_id=w.eve, place="member"))
        db.commit()
        assert _chat_status(chat.page, db, eve, conv.id) == (404, chat.NOT_FOUND)
        # The Chats page lists no channel; the room lists its own.
        assert all(c["room_id"] is None for c in chat.list_for(db, _me(db, w.ada)))
        assert [c["id"] for c in R.channels(db, eve, w.rid)] == [str(w.general)]
        assert R.channels(db, eve, w.rid)[0]["channel"] == R.GENERAL
        room, mine = R.find(db, _me(db, w.bob), w.rid)
        assert R.view(db, room, mine)["unread"] == 1
        # Out of the room, out of its channels: a planted seat opens nothing either.
        R.remove_member(db, _me(db, w.ada), w.rid, w.eve)
        db.add(m.ChatMember(conversation_id=w.general, user_id=w.eve, place="member"))
        db.commit()
        assert _chat_status(chat.page, db, eve, w.general) == (404, chat.NOT_FOUND)
        assert _chat_status(chat.get_message, db, eve, chat.page(db, _me(db, w.bob), w.general)["messages"][-1]["id"])[0] == 404
        w.values[rs.ENABLED] = False
        assert _chat_status(chat.page, db, _me(db, w.bob), w.general)[0] == 403
    assert seq > 0


def test_a_channel_is_managed_from_its_room_and_takes_files_of_the_room_alone(deal):
    w = deal
    cid = _channel(w, w.rid, w.ada, people=[w.bob])
    with w.factory() as db:
        ada = _me(db, w.ada)
        for call in (lambda: chat.rename(db, ada, cid, "x"), lambda: chat.add_members(db, ada, cid, [str(w.eve)]),
                     lambda: chat.remove_member(db, ada, cid, w.bob), lambda: chat.leave(db, ada, cid)):
            with pytest.raises(chat.ChatError) as e:
                call()
            assert e.value.status == 409
        # A file of no vault of the room: no such file (a channel's message points at files of the room's vaults).
        status, detail = _chat_status(chat.post, db, ada, cid, "see attached", files=[(str(uuid.uuid4()), str(uuid.uuid4()))])
        assert (status, detail) == (404, "No such file.")


def test_who_may_change_a_channels_people(deal):
    w = deal
    _add(w, w.rid, w.ada, w.erin)
    _add(w, w.rid, w.ada, w.olga)
    cid = _channel(w, w.rid, w.eve, people=[w.erin, w.olga, w.bob])
    with w.factory() as db:
        eve = _me(db, w.eve)
        assert _status(R.remove_from_channel, db, eve, w.rid, cid, w.olga)[0] == 403     # another side
        assert _status(R.remove_from_channel, db, eve, w.rid, cid, w.bob)[0] == 403      # the vault's own
        assert _status(R.remove_from_channel, db, eve, w.rid, cid, w.ada)[0] == 409      # an admin, by role
        assert R.remove_from_channel(db, eve, w.rid, cid, w.erin) is False
        assert _status(R.remove_from_channel, db, _me(db, w.bob), w.rid, cid, w.olga)[0] == 403   # a member
        assert R.remove_from_channel(db, _me(db, w.bob), w.rid, cid, w.bob) is True          # leaving
        assert _status(R.remove_from_channel, db, eve, w.rid, w.general, w.eve)[0] == 409
        assert _status(R.add_to_channel, db, eve, w.rid, w.general, [w.erin])[0] == 409
        assert _status(R.add_to_channel, db, _me(db, w.bob), w.rid, cid, [w.bob])[0] == 404     # not in it now
        assert _status(R.change_channel, db, eve, w.rid, w.general, name="x")[0] == 403
        R.change_channel(db, eve, w.rid, cid, name="Renamed")
        assert _status(R.delete_channel, db, eve, w.rid, cid)[0] == 403
        assert _status(R.delete_channel, db, _me(db, w.ada), w.rid, w.general)[0] == 409
        R.delete_channel(db, _me(db, w.ada), w.rid, cid)
        assert db.get(m.ChatConversation, cid) is None
        assert _status(R.find_channel, db, _me(db, w.ada), w.rid, cid)[0] == 404


def test_a_channel_of_another_room_is_not_found(deal):
    w = deal
    other = _room(w, w.bob, "Other")
    theirs = _general(w, other)
    with w.factory() as db:
        assert _status(R.find_channel, db, _me(db, w.ada), w.rid, theirs) == (404, R.CHANNEL_NOT_FOUND)
        assert _status(R.add_to_channel, db, _me(db, w.ada), w.rid, theirs, [w.bob])[0] == 404


def test_a_closed_rooms_channels_take_nothing_new(deal):
    w = deal
    cid = _channel(w, w.rid, w.ada, people=[w.bob])
    with w.factory() as db:
        mid = chat.post(db, _me(db, w.bob), cid, "earlier").message.id
        room = db.get(m.Room, w.rid)
        room.state = R.CLOSED
        db.commit()
        bob = _me(db, w.bob)
        for call in (lambda: chat.post(db, bob, cid, "later"), lambda: chat.edit(db, bob, mid, "changed"),
                     lambda: chat.delete(db, bob, mid, "everyone")):
            with pytest.raises(chat.ChatError) as e:
                call()
            assert e.value.status == 409 and e.value.detail == R.READ_ONLY
        assert [msg["text"] for msg in chat.page(db, bob, cid)["messages"] if msg["kind"] == "text"] == ["earlier"]
        chat.delete(db, bob, mid, "me")                         # hiding for oneself is still one's own
        for call in (lambda: R.create_channel(db, _me(db, w.ada), w.rid, "x"),
                     lambda: R.add_to_channel(db, _me(db, w.ada), w.rid, cid, [w.eve]),
                     lambda: R.remove_from_channel(db, _me(db, w.ada), w.rid, cid, w.bob)):
            with pytest.raises(R.RoomError) as e:
                call()
            assert e.value.status == 409


def test_an_account_made_external_leaves_the_internal_only_channels_at_the_next_change(deal):
    w = deal
    cid = _channel(w, w.rid, w.ada, "Internal", people=[w.bob], internal_only=True)
    with w.factory() as db:
        bob = _me(db, w.bob)
        bob.role = m.RoleEnum.EXTERNAL          # an administrator changed the account
        db.commit()
        assert _chat_status(chat.page, db, _me(db, w.bob), cid) == (404, chat.NOT_FOUND)   # the gate, at once
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.MEMBER)                       # any change of theirs
    assert _seat(w, cid, w.bob) is None


# --------------------------------------------------------------------------- the room's vaults

from app.core import endpoint_permissions as _ep  # noqa: E402
from app.core.authorization import PermissionDeniedError, PermissionService  # noqa: E402

_REAL_DENIAL = _ep.endpoint_permission_denial      # the fixture replaces it; the stand-in is asked of the real one


def _vault_of(w, rid, by, name="Deal papers"):
    with w.factory() as db:
        return R.create_vault(db, _me(db, by), rid, name).id


def _channel_vault(w, rid, by, cid):
    with w.factory() as db:
        vault, made = R.channel_vault(db, _me(db, by), rid, cid)
        return vault.id, made


def _own_vault(w, who, name="Mine"):
    from app.services.vault_service import VaultService
    with w.factory() as db:
        return VaultService(db, PermissionService(db)).create_vault(name, _me(db, who)).id


def _powers(w, who, vid, **marks):
    with w.factory() as db:
        user = _me(db, who)
        for k, v in marks.items():
            setattr(user, k, v)
        return PermissionService(db).get_vault_permissions(user, vid)


def test_a_room_vault_reaches_the_rooms_people_and_takes_its_powers_from_the_room(deal):
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    with w.factory() as db:
        vault = db.get(m.Vault, vid)
        assert vault.owner_id is None and vault.room_id == w.rid and vault.type == "standard"
    assert _powers(w, w.ada, vid) == {"read": True, "write": True, "delete": True, "manage": False, "download": True}
    assert _powers(w, w.bob, vid) == {"read": True, "write": True, "delete": False, "manage": False, "download": True}
    assert _powers(w, w.eve, vid)["delete"] is True                      # a manager, from outside
    assert _powers(w, w.olga, vid) is None                               # not in the room
    assert _powers(w, w.ada, vid, _is_temp_session=True) is None          # never a temporary credential
    assert _powers(w, w.ada, vid, _via_sftp=True) is None                 # never over SFTP
    with w.factory() as db:
        # A member row or a group grant planted by hand opens nothing: the room decides alone.
        db.execute(m.vault_members.insert().values(vault_id=vid, user_id=w.olga, read_permission=True,
                                                   write_permission=True, delete_permission=True,
                                                   manage_permission=True))
        db.commit()
        many = PermissionService(db).get_vault_permissions_many(_me(db, w.olga), [vid])
        assert many == {vid: None}
        assert PermissionService(db).get_vault_permissions_many(_me(db, w.bob), [vid])[vid]["write"] is True
    assert _powers(w, w.olga, vid) is None
    with w.factory() as db:
        R.remove_member(db, _me(db, w.ada), w.rid, w.bob)
    assert _powers(w, w.bob, vid) is None
    with w.factory() as db:
        room = db.get(m.Room, w.rid)
        room.state = R.CLOSED
        db.commit()
    assert _powers(w, w.ada, vid) == {"read": True, "write": False, "delete": False, "manage": False,
                                       "download": True}


def test_a_channels_vault_reaches_the_channels_people_only(deal):
    w = deal
    _add(w, w.rid, w.ada, w.olga)
    cid = _channel(w, w.rid, w.eve)
    vid, made = _channel_vault(w, w.rid, w.eve, cid)
    assert made and _channel_vault(w, w.rid, w.ada, cid) == (vid, False)     # made once
    assert _powers(w, w.eve, vid) is not None and _powers(w, w.ada, vid) is not None
    assert _powers(w, w.bob, vid) is None and _powers(w, w.olga, vid) is None
    with w.factory() as db:
        assert _status(R.channel_vault, db, _me(db, w.bob), w.rid, cid) == (404, R.CHANNEL_NOT_FOUND)
        assert [v["id"] for v in R.vaults(db, _me(db, w.bob), w.rid)] == []
        assert [v["id"] for v in R.vaults(db, _me(db, w.eve), w.rid)] == [str(vid)]
    staff = _channel(w, w.rid, w.ada, "Staff", people=[w.bob], internal_only=True)
    svid, _ = _channel_vault(w, w.rid, w.bob, staff)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
        db.add(m.ChatMember(conversation_id=staff, user_id=w.eve, place="member"))    # planted
        db.commit()
    assert _powers(w, w.eve, svid) is None                       # an internal-only channel's files: never outside
    with w.factory() as db:
        assert _status(R.find_vault, db, _me(db, w.eve), w.rid, svid) == (404, R.VAULT_NOT_FOUND)
        R.delete_channel(db, _me(db, w.ada), w.rid, cid)
        assert db.get(m.Vault, vid) is None                      # the channel's files went with it


def test_people_from_outside_view_a_read_only_vault_but_take_nothing_away(deal):
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    _add(w, w.rid, w.ada, w.erin)
    with w.factory() as db:
        assert _status(R.change_vault, db, _me(db, w.eve), w.rid, vid, read_only=True)[0] == 403   # from outside
        assert _status(R.change_vault, db, _me(db, w.bob), w.rid, vid, read_only=True)[0] == 403   # a member
        R.change_vault(db, _me(db, w.ada), w.rid, vid, read_only=True)
        assert R.download_refused(db, _me(db, w.erin), vid) is True
        assert R.download_refused(db, _me(db, w.bob), vid) is False          # the vault's own people
        assert R.download_refused(db, _me(db, w.olga), vid) is True          # not in the room at all
    assert _powers(w, w.erin, vid) == {"read": True, "write": False, "delete": False, "manage": False,
                                        "download": False}
    assert _powers(w, w.bob, vid)["download"] is True


def test_the_room_stands_in_for_the_file_groups_of_people_from_outside_in_its_vaults_only(deal):
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    with w.factory() as db:
        theirs = db.get(m.Vault, _own_vault(w, w.bob))   # bob's own vault: the stand-in never reaches it
        eve = _me(db, w.eve)
        for group in ("FILE_VIEW", "FILE_DOWNLOAD", "FILE_UPLOAD", "FOLDER_MANAGE", "VAULT_VIEW"):
            assert _REAL_DENIAL(db, eve, group, {"vault_id": vid}) is None
            assert _REAL_DENIAL(db, eve, group, {"vault_id": str(vid)}) is None
            assert _REAL_DENIAL(db, eve, group, {}) == "missing_required_group"
            assert _REAL_DENIAL(db, eve, group, {"vault_id": theirs.id}) == "missing_required_group"
        for group in ("VAULT_CREATE", "VAULT_PERMISSIONS", "TEMP_CREDS_MANAGE"):
            assert _REAL_DENIAL(db, eve, group, {"vault_id": vid}) == "missing_required_group"
        assert _REAL_DENIAL(db, _me(db, w.olga), "FILE_DOWNLOAD", {"vault_id": vid}) == "missing_required_group"
        # One of the vault's own people goes by their own groups, in a room's vault too: the room stands in for
        # nobody but people from outside.
        if not _ep.holds_groups(db, _me(db, w.bob), "FILE_DOWNLOAD"):
            assert _REAL_DENIAL(db, _me(db, w.bob), "FILE_DOWNLOAD", {"vault_id": vid}) == "missing_required_group"
        else:
            pytest.fail("the fixture's people hold no groups; this check needs one who lacks FILE_DOWNLOAD")
        eve._is_temp_session = True
        assert _REAL_DENIAL(db, eve, "FILE_DOWNLOAD", {"vault_id": vid}) is not None


def test_who_may_make_change_and_delete_a_rooms_vaults(deal):
    w = deal
    with w.factory() as db:
        assert _status(R.create_vault, db, _me(db, w.eve), w.rid, "x")[0] == 403
        assert _status(R.create_vault, db, _me(db, w.bob), w.rid, "x")[0] == 403
    vid = _vault_of(w, w.rid, w.ada)
    with w.factory() as db:
        R.change_vault(db, _me(db, w.eve), w.rid, vid, name="Renamed by eve")
        assert db.get(m.Vault, vid).name == "Renamed by eve"
        assert _status(R.delete_vault, db, _me(db, w.eve), w.rid, vid)[0] == 403
        # Never through the vault's own routes, even for an administrator of the vault: the room deletes it.
        from app.services.vault_service import VaultService
        with pytest.raises(PermissionDeniedError):
            VaultService(db, PermissionService(db)).delete_vault(vid, _me(db, w.ada))
        with pytest.raises(PermissionDeniedError):
            VaultService(db, PermissionService(db)).delete_vault_rows(vid, _me(db, w.ada))
        assert db.get(m.Vault, vid) is not None
        R.delete_vault(db, _me(db, w.ada), w.rid, vid)
        assert db.get(m.Vault, vid) is None
        general_files, _ = R.channel_vault(db, _me(db, w.ada), w.rid, w.general)
        assert _status(R.delete_vault, db, _me(db, w.ada), w.rid, general_files.id) == (
            409, "A channel's files go with the channel.")
        monkey = R.MAX_ROOM_VAULTS
        try:
            R.MAX_ROOM_VAULTS = 1
            R.create_vault(db, _me(db, w.ada), w.rid, "one")
            assert _status(R.create_vault, db, _me(db, w.ada), w.rid, "two")[0] == 409
        finally:
            R.MAX_ROOM_VAULTS = monkey


def test_a_vault_is_owned_or_a_rooms_and_never_neither(deal):
    w = deal
    from app.services.vault_service import VaultService
    with w.factory() as db:
        service = VaultService(db, PermissionService(db))
        with pytest.raises(ValueError):
            service.create_vault("x", None)
        with pytest.raises(ValueError):
            service.create_vault("x", _me(db, w.ada), room_id=w.rid)
        with pytest.raises(ValueError):
            service.create_vault("x", None, room_id=w.rid, vault_type="zero_knowledge")
        with pytest.raises(ValueError):
            service.create_vault("x", None, room_id=w.rid, password=secrets.token_urlsafe(16))
        mine = db.get(m.Vault, _own_vault(w, w.ada))
        mine.owner_id = None                     # the database keeps every vault without a room owned
        with pytest.raises(Exception, match="ck_vault_owner_or_room|CHECK constraint"):
            db.commit()
        db.rollback()


# --------------------------------------------------------------------------- what holds while a change waits, and accounts that change

def _meanwhile(monkeypatch, w, other):
    """Run ``other(db)`` in a session of its own, committed, while the change under test waits for the room's turn:
    the interleaving PostgreSQL's lock would give when ``other`` holds the turn first."""
    real = R._turn
    fired = []

    def turn(db, *keys):
        if not fired:
            fired.append(1)
            with w.factory() as s:
                other(s)
        return real(db, *keys)
    monkeypatch.setattr(R, "_turn", turn)
    return fired


def test_an_account_made_external_keeps_no_admin_power_and_sees_no_internal_only_channel(deal):
    w = deal
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
    cid = _channel(w, w.rid, w.ada, "Board", internal_only=True)
    _say(w, cid, w.ada, "the walk-away price")
    with w.factory() as db:
        # The row as it stood before the room heard of the change: no admin power, and nothing of the channel.
        bob = _me(db, w.bob)
        bob.role = m.RoleEnum.EXTERNAL
        db.commit()
        bob = _me(db, w.bob)
        assert all(c["id"] != str(cid) for c in R.channels(db, bob, w.rid))
        room, mine = R.find(db, bob, w.rid)
        assert R.view(db, room, mine)["unread"] == 0 and "allow" not in R.view(db, room, mine)
        assert _status(R.add_allow, db, bob, w.rid, "domain", "gmail.com", confirm_public=True)[0] == 403
        assert _status(R.set_role, db, bob, w.rid, w.eve, role=R.MANAGER, overseer=True)[0] == 403
        assert _status(R.delete_channel, db, bob, w.rid, cid)[0] == 404
        # The account's change reaches the room at once: no admin role, no seat in the channel.
        R.account_changed(db, bob)
        db.commit()
    assert _role(w, w.rid, w.bob) == (R.MEMBER, False)
    assert _seat(w, cid, w.bob) is None


def test_an_administrators_role_change_reaches_the_rooms(deal, monkeypatch):
    """The one place an account's role changes (an administrator's route and single sign-on's group sync) tells the
    rooms."""
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    cid = _channel(w, w.rid, w.ada, "Board", internal_only=True)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
    assert _seat(w, cid, w.bob) is not None
    with w.factory() as db:
        api._set_role(db, _me(db, w.bob), m.RoleEnum.EXTERNAL, actor=_me(db, w.ada))
        db.commit()
    assert _role(w, w.rid, w.bob) == (R.MEMBER, False) and _seat(w, cid, w.bob) is None


def test_a_channel_made_internal_only_while_someone_from_outside_is_added_keeps_them_out(deal, monkeypatch):
    w = deal
    cid = _channel(w, w.rid, w.ada, "Pricing")
    _meanwhile(monkeypatch, w, lambda s: R.change_channel(s, _me(s, w.ada), w.rid, cid, internal_only=True))
    with w.factory() as db:
        held = R.find_channel(db, _me(db, w.ada), w.rid, cid)    # the channel as it was, read before the wait (kept:
        assert held[2].internal_only is False                     # the session holds only what is referenced)
        assert _status(R.add_to_channel, db, _me(db, w.ada), w.rid, cid, [w.eve])[0] == 403
    assert _seat(w, cid, w.eve) is None


def test_a_manager_removed_while_their_change_waits_changes_nothing(deal, monkeypatch):
    w = deal
    _meanwhile(monkeypatch, w, lambda s: R.remove_member(s, _me(s, w.ada), w.rid, w.eve))
    with w.factory() as db:
        held = R.find(db, _me(db, w.eve), w.rid)                  # eve's place as it was, read before the wait
        assert _status(R.add_member, db, _me(db, w.eve), w.rid, w.erin) == (404, R.NOT_FOUND)
        assert R.membership(db, w.rid, w.erin) is None


def test_a_room_closed_while_someone_is_added_takes_nobody(deal, monkeypatch):
    w = deal

    def close(s):
        s.get(m.Room, w.rid).state = R.CLOSED
        s.commit()
    _meanwhile(monkeypatch, w, close)
    with w.factory() as db:
        held = R.find(db, _me(db, w.ada), w.rid)                  # the room as it was, read before the wait
        assert held[0].state == R.ACTIVE
        assert _status(R.add_member, db, _me(db, w.ada), w.rid, w.erin) == (409, R.READ_ONLY)


def test_a_planted_seat_in_an_internal_only_channel_finds_nothing(deal):
    w = deal
    cid = _channel(w, w.rid, w.ada, "Board", people=[w.bob], internal_only=True)
    with w.factory() as db:
        db.add(m.ChatMember(conversation_id=cid, user_id=w.eve, place="member"))
        db.commit()
        assert _status(R.find_channel, db, _me(db, w.eve), w.rid, cid) == (404, R.CHANNEL_NOT_FOUND)
        assert all(c["id"] != str(cid) for c in R.channels(db, _me(db, w.eve), w.rid))


def test_leaving_a_channel_stays_open_in_a_closed_room(deal):
    w = deal
    cid = _channel(w, w.rid, w.ada, people=[w.bob])
    with w.factory() as db:
        db.get(m.Room, w.rid).state = R.CLOSED
        db.commit()
        assert R.remove_from_channel(db, _me(db, w.bob), w.rid, cid, w.bob) is True


def test_a_demoted_admin_from_outside_is_made_manager_while_their_change_waits(deal, monkeypatch):
    """Eve's role read before the wait was manager; she is made a member meanwhile: she adds nobody."""
    w = deal

    def demote(s):
        R.set_role(s, _me(s, w.ada), w.rid, w.eve, role=R.MEMBER)
    _meanwhile(monkeypatch, w, demote)
    with w.factory() as db:
        held = R.find(db, _me(db, w.eve), w.rid)
        assert held[1].room_role == R.MANAGER
        assert _status(R.add_member, db, _me(db, w.eve), w.rid, w.erin)[0] == 403
        assert R.membership(db, w.rid, w.erin) is None


def test_an_admin_row_on_an_account_from_outside_seats_it_nowhere(deal):
    """Whatever left the row (a change the rooms have not heard of), no admin seat goes to someone from outside."""
    w = deal
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
    with w.factory() as db:
        db.query(m.ChatMember).filter(m.ChatMember.conversation_id == cid, m.ChatMember.user_id == w.bob).delete()
        bob = _me(db, w.bob)
        bob.role = m.RoleEnum.EXTERNAL                        # straight on the row, no hook
        db.flush()
        R._sync(db, w.rid, w.bob)
        db.commit()
    assert _seat(w, cid, w.bob) is None


def test_people_from_outside_learn_no_other_sides_company_or_addresses(deal):
    w = deal
    _add(w, w.rid, w.ada, w.olga)
    _add(w, w.rid, w.ada, w.erin)
    with w.factory() as db:
        as_erin = {p["username"]: p for p in R.members(db, _me(db, w.erin), w.rid)}
        assert as_erin["eve"]["side"] == "acme.example" and as_erin["olga"]["side"] is None
        assert as_erin["olga"]["external"] is True                 # who is in the room stays known
        as_eve = {p["username"]: p for p in R.members(db, _me(db, w.eve), w.rid)}
        assert "email" not in as_eve["olga"] and as_eve["olga"]["side"] is None
        as_ada = {p["username"]: p for p in R.members(db, _me(db, w.ada), w.rid)}
        assert as_ada["olga"]["side"] == "other.example" and "email" in as_ada["olga"]


def _made_external(w, uid):
    """The account made one from outside the vault, as an administrator's change of its role tells the rooms."""
    with w.factory() as db:
        user = _me(db, uid)
        user.role = m.RoleEnum.EXTERNAL
        db.flush()
        R.account_changed(db, user)
        db.commit()


def test_a_side_that_is_not_known_matches_no_side(deal):
    """Two people from outside whose side is not known (each made external by an administrator, with an address no
    side can be read from) are not of one side: the manager among them removes the other from neither the room nor a
    channel, and sees neither the other's address nor company. A manager of a known side still does all of it for
    their own side. Mutation: two sides that are not known taken as one: caught."""
    w = deal
    mona = _person(w, "mona", email="mona@localhost")
    nell = _person(w, "nell", email="nell@localhost")
    _add(w, w.rid, w.ada, mona, R.MANAGER)
    _add(w, w.rid, w.ada, nell)
    _add(w, w.rid, w.ada, w.erin)
    _made_external(w, mona)
    _made_external(w, nell)
    assert _role(w, w.rid, mona) == (R.MANAGER, False)
    with w.factory() as db:
        assert R.membership(db, w.rid, mona).side is None and R.membership(db, w.rid, nell).side is None
    cid = _channel(w, w.rid, mona, "Ours", people=[nell])
    theirs = _channel(w, w.rid, w.eve, "Acme", people=[w.erin])
    own_side = (403, "A manager from outside this vault removes only people from their own side.")
    with w.factory() as db:
        as_mona = {p["username"]: p for p in R.members(db, _me(db, mona), w.rid)}
        assert "email" not in as_mona["nell"] and as_mona["nell"]["side"] is None
        assert _status(R.remove_from_channel, db, _me(db, mona), w.rid, cid, nell) == own_side
        assert _status(R.remove_member, db, _me(db, mona), w.rid, nell) == own_side
        as_eve = {p["username"]: p for p in R.members(db, _me(db, w.eve), w.rid)}
        assert as_eve["erin"]["email"] == "erin@acme.example" and as_eve["erin"]["side"] == "acme.example"
        assert R.remove_from_channel(db, _me(db, w.eve), w.rid, theirs, w.erin) is False
        R.remove_member(db, _me(db, w.eve), w.rid, w.erin)
    assert _role(w, w.rid, nell) == (R.MEMBER, False) and _seat(w, cid, nell) is not None
    assert _role(w, w.rid, w.erin) is None


def test_the_chat_lock_gives_the_row_as_it_is_once_locked(deal):
    """A conversation this session read before the wait is read again under the lock, not taken from memory."""
    w = deal
    cid = _channel(w, w.rid, w.ada, "Plans")
    with w.factory() as db:
        held = db.get(m.ChatConversation, cid)
        before = held.last_seq
        with w.factory() as other:
            other.get(m.ChatConversation, cid).internal_only = True
            other.get(m.ChatConversation, cid).last_seq = before + 5
            other.commit()
        locked = chat._lock(db, cid)
        assert locked is held and locked.internal_only is True and locked.last_seq == before + 5


# --------------------------------------------------------------------------- invitations

def _invite(w, rid, by, email, role=R.MEMBER):
    with w.factory() as db:
        inv, token = R.invite(db, _me(db, by), rid, email, role=role)
        return inv.id, token


def _code(w, token):
    with w.factory() as db:
        return R.send_code(db, token)[1]


def _inv(w, inv_id):
    with w.factory() as db:
        inv = db.get(m.RoomInvitation, inv_id)
        db.expunge(inv)
        return inv


def _new(w, token, code, username="nina"):
    """(account id, room id)."""
    with w.factory() as db:
        user, room_id = R.accept_as_new(db, token, code=code, username=username, password_hash="h" * 60)
        return user.id, room_id


def test_a_guest_account_keeps_who_stood_behind_its_invitation_as_it_was_made(deal):
    """Who could sign in as the one who invited (somebody set ada's password, and it became her own again 13 days
    before) is kept with the invitation when it is made, and given to the account a guest makes with it six days
    later, when ada's own record of it is older than 14 days. An invitation whose maker is gone answers as withdrawn,
    so what it kept is all there is of who stood behind it. Mutations: nothing kept at the invitation, or what it kept
    not given on: caught."""
    from datetime import timedelta
    from app.core import password_origin
    w = deal
    setter = _person(w, "sam", role=m.RoleEnum.ADMIN)

    def her_own_since(days):
        with w.factory() as db:
            ada = db.get(m.User, w.ada)
            if ada.password_set_by is None:
                password_origin.set_by_other(ada, setter)
                password_origin.set_by_self(ada)
            ada.password_set_by_other_ended_at = R._now() - timedelta(days=days)
            db.commit()
    her_own_since(13)
    inv_id, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    assert _inv(w, inv_id).made_as == {"requester": str(w.ada), "asked_as": [str(setter)]}
    her_own_since(19)                    # six days go by
    user_id, _room = _new(w, token, _code(w, token))
    with w.factory() as db:
        made = db.get(m.User, user_id)
        assert made.created_by == w.ada
        assert made.made_as == {"requester": str(w.ada), "asked_as": [str(setter)]}


def test_a_manager_from_outside_invites_only_their_own_sides_addresses(deal):
    """As they add people, a manager from outside invites only addresses at their own side's domain that the list
    lets in; any other address, of another side on the list or off it, is answered as nobody they may add, and no
    invitation is made. The vault's own invite any address the list lets in. Mutation: the side not asked: caught."""
    from app.core.models import RoomInvitation
    w = deal

    def made():
        with w.factory() as db:
            return db.query(RoomInvitation).filter(RoomInvitation.room_id == w.rid).count()
    with w.factory() as db:
        for address in ("pat@other.example", "Pat@Other.Example", "x@elsewhere.example"):
            assert _status(R.invite, db, _me(db, w.eve), w.rid, address) == (404, R.NOBODY_TO_ADD)
    assert made() == 0
    _invite(w, w.rid, w.eve, "nina@acme.example")                     # her own side
    _invite(w, w.rid, w.ada, "pat@other.example")                     # the vault's own: any side the list lets in
    assert made() == 2


def test_an_invitation_goes_only_to_an_address_the_list_lets_in_by_its_admins_and_managers(deal):
    w = deal
    with w.factory() as db:
        assert _status(R.invite, db, _me(db, w.ada), w.rid, "x@elsewhere.example")[0] == 403
        assert _status(R.invite, db, _me(db, w.bob), w.rid, "x@acme.example")[0] == 403          # a member
        assert _status(R.invite, db, _me(db, w.eve), w.rid, "x@acme.example", role=R.MANAGER)[0] == 403
        assert _status(R.invite, db, _me(db, w.ada), w.rid, "x@acme.example", role=R.ADMIN)[0] == 400
    inv_id, token = _invite(w, w.rid, w.eve, "Nina@Acme.Example")                                # a manager from outside
    assert _inv(w, inv_id).email == "nina@acme.example" and _inv(w, inv_id).created_by == w.eve
    assert _inv(w, inv_id).token_hash != token and token not in _inv(w, inv_id).token_hash
    with w.factory() as db:
        assert R.resolve(db, token).id == inv_id
        assert R.resolve(db, token[:-1] + ("A" if token[-1] != "A" else "B")) is None
        assert R.resolve(db, "") is None and R.resolve(db, None) is None
        seen = R.describe(db, token)
        assert seen == {"email_hint": "n***@acme.example", "expires_at": seen["expires_at"], "role": R.MEMBER}
    # Inviting the address again replaces the open invitation.
    again_id, again = _invite(w, w.rid, w.ada, "nina@acme.example", role=R.MANAGER)
    assert _inv(w, inv_id).revoked_at is not None
    with w.factory() as db:
        assert R.resolve(db, token) is None and R.resolve(db, again).id == again_id


def test_an_invitation_goes_with_its_makers_place(deal):
    """Taken out of the room, leaving it, or given a role that no longer gives an invitation's role: the open
    invitations their place no longer gives are withdrawn in that change, the others stay, and the answer says how
    many went. Mutations: no withdrawal on removal, on leaving, or on a change of role; every invitation withdrawn on
    any change of role: caught."""
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal

    def _role_of(uid, role):
        return lambda db: R.set_role(db, _me(db, w.ada), w.rid, uid, role=role)
    by_eve, eve_token = _invite(w, w.rid, w.eve, "nina@acme.example")
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
    bob_member, _ = _invite(w, w.rid, w.bob, "otto@acme.example")
    bob_manager, _ = _invite(w, w.rid, w.bob, "pam@acme.example", role=R.MANAGER)
    ada_own, _ = _invite(w, w.rid, w.ada, "quin@acme.example")
    with w.factory() as db:
        removed, leaving = R.remove_member(db, _me(db, w.ada), w.rid, w.eve)
    assert removed["invitations_withdrawn"] == 1 and leaving is False
    assert _inv(w, by_eve).revoked_at is not None
    with w.factory() as db:
        assert R.resolve(db, eve_token) is None
        member, before = _role_of(w.bob, R.MANAGER)(db)
    assert before == (R.ADMIN, False) and member.invitations_withdrawn == 1
    assert _inv(w, bob_manager).revoked_at is not None and _inv(w, bob_member).revoked_at is None
    with w.factory() as db:
        assert _role_of(w.bob, R.MANAGER)(db)[0].invitations_withdrawn == 0       # the same role again: nothing goes
        assert _role_of(w.bob, R.MEMBER)(db)[0].invitations_withdrawn == 1
    assert _inv(w, bob_member).revoked_at is not None and _inv(w, ada_own).revoked_at is None
    # Leaving takes them too, and an administrator making an admin one from outside.
    _add(w, w.rid, w.ada, w.erin, R.MANAGER)
    by_erin, _ = _invite(w, w.rid, w.erin, "rita@acme.example")
    with w.factory() as db:
        removed, leaving = R.remove_member(db, _me(db, w.erin), w.rid, w.erin)
    assert leaving is True and removed["invitations_withdrawn"] == 1 and _inv(w, by_erin).revoked_at is not None
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
    bob_again, _ = _invite(w, w.rid, w.bob, "sam@acme.example")
    with w.factory() as db:
        api._set_role(db, _me(db, w.bob), m.RoleEnum.EXTERNAL, actor=_me(db, w.ada))
        db.commit()
    assert _role(w, w.rid, w.bob) == (R.MEMBER, False) and _inv(w, bob_again).revoked_at is not None
    assert _inv(w, ada_own).revoked_at is None


def test_an_invitation_whose_maker_lost_their_place_is_answered_as_withdrawn(deal):
    """Joining asks again that the invitation's maker is in the room with a role that gives its role, their account
    active: a place changed straight on its row (no withdrawal ran), a maker deactivated, and one deleted, are each
    answered as a withdrawn invitation is, by both ways in, and nobody joins. The invitation of a maker who keeps their
    place still works. Mutation: the maker's place not read at joining: caught."""
    w = deal
    gone = (404, R.INVITATION_NOT_FOUND)
    by_eve, eve_token = _invite(w, w.rid, w.eve, "nina@acme.example")
    eve_code = _code(w, eve_token)
    with w.factory() as db:
        R.membership(db, w.rid, w.eve).room_role = R.MEMBER                    # straight on the row
        db.commit()
    with w.factory() as db:
        assert _status(R.accept_as_new, db, eve_token, code=eve_code, username="nina", password_hash="h" * 60) == gone
    with w.factory() as db:
        assert db.query(m.User).filter(m.User.username == "nina").first() is None
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
    _, manager_token = _invite(w, w.rid, w.bob, "erin@acme.example", role=R.MANAGER)
    with w.factory() as db:
        R.membership(db, w.rid, w.bob).room_role = R.MANAGER                   # a manager gives no manager's role
        db.commit()
    with w.factory() as db:
        assert _status(R.accept_signed_in, db, _me(db, w.erin), manager_token) == gone
    assert _role(w, w.rid, w.erin) is None
    with w.factory() as db:
        R.membership(db, w.rid, w.bob).room_role = R.ADMIN
        db.commit()
    _, olga_token = _invite(w, w.rid, w.bob, "olga@other.example")
    with w.factory() as db:
        _me(db, w.bob).is_active = False
        db.commit()
    with w.factory() as db:
        assert _status(R.accept_signed_in, db, _me(db, w.olga), olga_token) == gone
    assert _role(w, w.rid, w.olga) is None
    with w.factory() as db:
        _me(db, w.bob).is_active = True
        db.commit()
    with w.factory() as db:
        R.accept_signed_in(db, _me(db, w.olga), olga_token)                    # the maker has their place again
    assert _role(w, w.rid, w.olga) == (R.MEMBER, False)
    _, una_token = _invite(w, w.rid, w.ada, "una@acme.example")
    una_code = _code(w, una_token)
    with w.factory() as db:
        db.query(m.RoomInvitation).filter(m.RoomInvitation.email == "una@acme.example",
                                          m.RoomInvitation.revoked_at.is_(None)).update({"created_by": None})
        db.commit()                                                            # its maker's account deleted
    with w.factory() as db:
        assert _status(R.accept_signed_in, db, _me(db, w.una), una_token, code=una_code) == gone
    assert _role(w, w.rid, w.una) is None


def test_open_invitations_hold_guest_places(deal):
    w = deal
    with w.factory() as db:
        R.set_guest_maximum(db, _me(db, w.ada), w.rid, 2)          # eve is one guest already
    _invite(w, w.rid, w.ada, "nina@acme.example")
    with w.factory() as db:
        assert _status(R.invite, db, _me(db, w.ada), w.rid, "omar@acme.example") == (
            409, "This room holds as many guests as it allows.")
        assert _status(R.add_member, db, _me(db, w.ada), w.rid, w.erin) == (
            409, "This room holds as many guests as it allows.")


def test_a_new_account_is_made_with_the_code_sent_to_the_address(deal):
    w = deal
    inv_id, token = _invite(w, w.rid, w.eve, "nina@acme.example")
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code="000000", username="nina", password_hash="h" * 60) == (
            400, R.WRONG_CODE)                                       # no code sent yet
    code = _code(w, token)
    with w.factory() as db:
        assert _status(R.send_code, db, token)[0] == 429           # one a minute
        assert _status(R.accept_as_new, db, token, code="999999" if code != "999999" else "111111",
                       username="nina", password_hash="h" * 60) == (400, R.WRONG_CODE)
    assert _inv(w, inv_id).code_attempts == 1                       # kept, though the request failed
    uid, room_id = _new(w, token, code)
    assert room_id == w.rid
    with w.factory() as db:
        nina = db.get(m.User, uid)
        assert nina.role == m.RoleEnum.EXTERNAL and nina.room_guest is True and email_confirmation.confirmed(nina)
        assert R.membership(db, w.rid, nina.id).side == "acme.example"
        assert R.membership(db, w.rid, nina.id).room_role == R.MEMBER
        assert _seat(w, w.general, nina.id) is not None
        assert R.resolve(db, token) is None                         # single use
    assert _inv(w, inv_id).accepted_user_id == uid and _inv(w, inv_id).code_hash is None


def test_a_code_is_spent_by_too_many_wrong_guesses(deal):
    w = deal
    inv_id, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    wrong = "123456" if code != "123456" else "654321"
    for _ in range(R.CODE_ATTEMPTS):
        with w.factory() as db:
            assert _status(R.accept_as_new, db, token, code=wrong, username="nina", password_hash="h" * 60)[0] == 400
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code=code, username="nina", password_hash="h" * 60) == (
            400, R.WRONG_CODE)
        assert db.query(m.User).filter(m.User.username == "nina").count() == 0


def test_codes_per_invitation_are_limited_and_expire(deal):
    from datetime import timedelta
    w = deal
    inv_id, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    for _ in range(R.CODES_PER_INVITATION):
        code = _code(w, token)
        with w.factory() as db:
            db.get(m.RoomInvitation, inv_id).code_sent_at -= timedelta(seconds=R.CODE_WAIT_SECONDS)
            db.commit()
    with w.factory() as db:
        assert _status(R.send_code, db, token)[0] == 429
        db.get(m.RoomInvitation, inv_id).code_expires_at = R._now() - timedelta(seconds=1)
        db.commit()
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code=code, username="nina", password_hash="h" * 60) == (
            400, R.WRONG_CODE)


def test_a_taken_username_or_address_makes_no_account(deal):
    w = deal
    _, token = _invite(w, w.rid, w.ada, "erin@acme.example")       # erin has an account with that address
    code = _code(w, token)
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code=code, username="nina", password_hash="h" * 60)[0] == 409
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code=code, username="bob", password_hash="h" * 60) == (
            409, "That username is taken.")
        assert _status(R.accept_as_new, db, token, code=code, username="ada@vault.example",
                       password_hash="h" * 60)[0] == 409
        assert db.query(m.User).filter(m.User.email == "nina@acme.example").count() == 0


def test_the_code_takes_the_address_from_a_sign_up_that_never_proved_it(deal):
    """Anyone can sign up with an address that is not theirs. Who holds the invitation and the code sent to it reads
    that mailbox: the new account gets the address, and the sign-up keeps all else, its account never handed over.
    Asked first: the sign-up may be the same person's (who is then told the ways on that work). Mutations: taken
    without asking, the code spent by the question, or an account of another kind, confirmed, made by an
    administrator or a provider's: caught."""
    w = deal
    with w.factory() as db:
        squat = m.User(username="squatter", email="nina@acme.example", password_hash="s" * 60, role=m.RoleEnum.USER)
        db.add(squat)
        db.commit()
        squat_id = squat.id
    inv_id, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)

    def accept(db, **kw):
        return R.accept_as_new(db, token, code=code, username="nina", password_hash="h" * 60, **kw)
    with w.factory() as db:
        with pytest.raises(R.RoomError) as asked:
            accept(db)
        assert (asked.value.status, asked.value.code) == (409, R.UNCONFIRMED_SIGN_UP)
        # Nothing is said, or taken, without the code.
        with pytest.raises(R.RoomError) as wrong:
            R.accept_as_new(db, token, code="000000" if code != "000000" else "111111", username="nina",
                            password_hash="h" * 60, take_address=True)
        assert (wrong.value.detail, wrong.value.code) == (R.WRONG_CODE, None)

    def kept(change):
        """The sign-up with ``change`` made to it is no unconfirmed sign-up: its address stays."""
        with w.factory() as db:
            db.info.clear()
            change(db, db.get(m.User, squat_id))
            db.commit()
        with w.factory() as db:
            with pytest.raises(R.RoomError) as refused:
                accept(db, take_address=True)
            assert (refused.value.status, refused.value.code) == (409, None), refused.value.detail
            assert db.get(m.User, squat_id).email == "nina@acme.example"

    def back(change):
        with w.factory() as db:
            change(db, db.get(m.User, squat_id))
            db.commit()
    kept(lambda db, u: email_confirmation.confirm(u))
    back(lambda db, u: (setattr(u, "email_confirmed_at", None), setattr(u, "email_confirmed_for", None)))
    for field, value, was in (("created_by", w.ada, None), ("role", m.RoleEnum.ADMIN, m.RoleEnum.USER),
                              ("role", m.RoleEnum.EXTERNAL, m.RoleEnum.USER), ("is_active", False, True),
                              ("is_locked", True, False), ("sso_only", True, False)):
        kept(lambda db, u: setattr(u, field, value))
        back(lambda db, u: setattr(u, field, was))
    provider = uuid.uuid4()
    with w.factory() as db:
        db.add(m.SsoProvider(id=provider, kind="oidc", name="A provider"))
        db.commit()
    kept(lambda db, u: db.add(m.ExternalIdentity(user_id=u.id, provider_id=provider, issuer="i", subject="s",
                                                 subject_source="oidc:sub", linked_by="self")))
    back(lambda db, u: db.query(m.ExternalIdentity).delete())

    with w.factory() as db:
        made, room_id = accept(db, take_address=True)
        assert room_id == w.rid and made.id != squat_id and made.email == "nina@acme.example"
        assert email_confirmation.confirmed(made) and made.taken_from == squat_id
        squat = db.get(m.User, squat_id)
        assert squat.email is None and squat.username == "squatter" and squat.password_hash == "s" * 60
        assert squat.is_active and R.membership(db, w.rid, squat_id) is None
    assert _inv(w, inv_id).accepted_user_id == made.id


def test_the_route_asks_before_it_takes_an_address_and_tells_the_sign_up(deal, monkeypatch):
    """The question has a code of its own for the page; the sign-up hears of it in the app, never by email (the
    address is somebody else's), and the record names it."""
    import importlib
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.api import rooms_router as RR
    api = importlib.import_module("app.api.api_server")
    w = deal
    with w.factory() as db:
        squat = m.User(username="squatter", email="nina@acme.example", password_hash="s" * 60, role=m.RoleEnum.USER)
        db.add(squat)
        db.commit()
        squat_id = squat.id
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    told, recorded = [], []
    monkeypatch.setattr(RR, "_public_charge", lambda *a, **k: None)
    monkeypatch.setattr(RR, "_audit_public", lambda db, req, action, room, details, **k: recorded.append((action, details)))
    monkeypatch.setattr(api, "_validate_password_policy", lambda *a, **k: None)
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, **k: told.append((ids, k["title"])))
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: pytest.fail("an email"))
    body = dict(token=token, code=code, username="nina", password="Aa1!" + uuid.uuid4().hex)
    with w.factory() as db:
        with pytest.raises(HTTPException) as asked:
            RR.accept_invitation(RR.InvitationAccount(**body), SimpleNamespace(), db)
        assert asked.value.status_code == 409 and asked.value.detail["code"] == "unconfirmed_sign_up"
        assert "never confirmed it" in asked.value.detail["message"] and not told and not recorded
    with w.factory() as db:
        assert RR.accept_invitation(RR.InvitationAccount(**body, take_address=True), SimpleNamespace(), db) == {
            "ok": True, "username": "nina"}
    assert told == [([str(squat_id)], "Your account's email address was removed")]
    assert recorded == [("room_invitation_accepted", {"new_account": True, "address_taken_from": str(squat_id)})]


def test_an_address_is_not_taken_by_an_acceptance_that_fails(deal):
    """A username somebody has, after the address was let go: the sign-up has its address again."""
    w = deal
    with w.factory() as db:
        db.add(m.User(username="squatter", email="nina@acme.example", password_hash="s" * 60, role=m.RoleEnum.USER))
        db.commit()
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code=code, username="bob", password_hash="h" * 60,
                       take_address=True) == (409, "That username is taken.")
    with w.factory() as db:
        assert db.query(m.User.email).filter(m.User.username == "squatter").scalar() == "nina@acme.example"


def test_an_account_with_the_address_joins_signed_in(deal):
    w = deal
    _, token = _invite(w, w.rid, w.ada, "erin@acme.example")
    with w.factory() as db:
        assert _status(R.accept_signed_in, db, _me(db, w.olga), token) == (403, R.NOT_YOUR_INVITATION)
        room = R.accept_signed_in(db, _me(db, w.erin), token)                       # confirmed: no code
        assert room.id == w.rid and R.membership(db, w.rid, w.erin) is not None
        assert R.resolve(db, token) is None
    # An address not confirmed yet is proven by the code.
    _, token = _invite(w, w.rid, w.ada, "una@acme.example")
    with w.factory() as db:
        assert _status(R.accept_signed_in, db, _me(db, w.una), token, code=None) == (400, R.WRONG_CODE)
    code = _code(w, token)
    with w.factory() as db:
        R.accept_signed_in(db, _me(db, w.una), token, code=code)
        assert R.membership(db, w.rid, w.una) is not None and email_confirmation.confirmed(_me(db, w.una))


def test_an_account_of_the_vaults_own_is_refused_and_the_invitation_waits_for_one_from_outside(deal, monkeypatch):
    """An invitation lets someone from outside in. An account of the vault's own with the invited address (made with
    the wrong role, say) joined as one of the vault's own, internal-only channels open to it. It is refused before its
    code is looked at, the refusal is kept, and the invitation and its code stay for the account from outside."""
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.api import rooms_router as RR
    w = deal
    kim = _person(w, "kim", email="kim@acme.example")           # one of the vault's own, the address not confirmed
    _, token = _invite(w, w.rid, w.ada, "kim@acme.example")
    code = _code(w, token)
    with w.factory() as db:
        assert _status(R.accept_signed_in, db, _me(db, kim), token, code="wrong") == (403, R.ONLY_FROM_OUTSIDE)
        assert _status(R.accept_signed_in, db, _me(db, kim), token, code=code) == (403, R.ONLY_FROM_OUTSIDE)
    recorded = []
    monkeypatch.setattr(RR, "_public_charge", lambda *a, **k: None)
    monkeypatch.setattr(RR, "_audit_public", lambda db, req, action, room, details, **k: recorded.append(
        (action, room, details, k.get("status"), k["user"].id)))
    with w.factory() as db:
        with pytest.raises(HTTPException) as asked:
            RR.join_with_invitation(RR.InvitationCode(token=token, code=code), SimpleNamespace(), _me(db, kim), db)
        assert (asked.value.status_code, asked.value.detail) == (403, R.ONLY_FROM_OUTSIDE)
    with w.factory() as db:
        inv = R.resolve(db, token)
        refused = {"invitation_id": str(inv.id), "reason": R.NOT_FROM_OUTSIDE}
        assert recorded == [("room_invitation_refused", w.rid, refused, "failure", kim)]
        # The Activity page's words are the action's; the row's reason says why.
        from app.core import audit_catalog
        assert audit_catalog.row_label("room_invitation_refused", refused) == "Invitation into a secure room refused"
        # Nothing was used: no seat, the address not confirmed, the code neither spent nor counted as a wrong one.
        assert R.membership(db, w.rid, kim) is None and not email_confirmation.confirmed(_me(db, kim))
        assert inv.code_hash is not None and not inv.code_attempts and inv.accepted_at is None
        # Even past the acceptance's own check, the join takes nobody of the vault's own.
        assert _status(R._join, db, R._hold_invitation(db, token), _me(db, kim)) == (403, R.ONLY_FROM_OUTSIDE)
        db.rollback()
    # An administrator gives the account the role it should have had: the same invitation and code let it in.
    with w.factory() as db:
        db.get(m.User, kim).role = m.RoleEnum.EXTERNAL
        db.commit()
    with w.factory() as db:
        R.accept_signed_in(db, _me(db, kim), token, code=code)
        assert R.membership(db, w.rid, kim).side == "acme.example" and R.resolve(db, token) is None


def test_an_address_another_account_holds_is_answered_with_the_ways_on_that_work(deal):
    """Only someone from outside joins through an invitation. The words for an address another account holds sent
    that account to sign in and join, which is then refused: a sign-up (an account of the vault's own) was told "if
    that was you, sign in with that account". They name the two ways on that work, the same whoever holds the address:
    someone from outside has an administrator give the account the role External, after which the same link and code
    let it in, and one of the vault's own people asks a manager. Mutation: the old words: caught."""
    w = deal
    ways = ("give it the role External", "ask a manager of the room to add you")
    nina = _person(w, "nina", email="nina@acme.example")        # signed up with the address, never confirmed it
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    with w.factory() as db:
        with pytest.raises(R.RoomError) as asked:
            R.accept_as_new(db, token, code=code, username="newcomer", password_hash="h" * 60)
        said = asked.value.detail
        assert (asked.value.status, asked.value.code, said) == (409, R.UNCONFIRMED_SIGN_UP, R.SIGNED_UP_UNCONFIRMED)
        assert all(way in said for way in ways) and "sign in with that account" not in said.lower()
        # What the old words advised, the sign-up signed in and joining, is refused; the refusal names the same ways.
        assert _status(R.accept_signed_in, db, _me(db, nina), token, code=code) == (403, R.ONLY_FROM_OUTSIDE)
        assert "give your account the role External" in R.ONLY_FROM_OUTSIDE and ways[1] in R.ONLY_FROM_OUTSIDE
    # The first way, taken: an administrator gives the sign-up the role External, and the same link and code let it in.
    with w.factory() as db:
        db.get(m.User, nina).role = m.RoleEnum.EXTERNAL
        db.commit()
    with w.factory() as db:
        R.accept_signed_in(db, _me(db, nina), token, code=code)
        assert R.membership(db, w.rid, nina).side == "acme.example"
    # A confirmed account of the vault's own and one from outside hold their addresses: the same words for both. The
    # one from outside signs in and joins, as they say; the vault's own is refused, as they also say.
    kim = _person(w, "kim", email="kim@acme.example")
    with w.factory() as db:
        email_confirmation.confirm(db.get(m.User, kim))
        db.commit()
    assert "Sign in with it, then open the invitation again" in R.ADDRESS_HELD
    assert all(way in R.ADDRESS_HELD for way in ways)
    for holder, joins in ((kim, False), (w.erin, True)):
        with w.factory() as db:
            address = db.get(m.User, holder).email
        _, token = _invite(w, w.rid, w.ada, address)
        code = _code(w, token)
        with w.factory() as db:
            assert _status(R.accept_as_new, db, token, code=code, username="newcomer",
                           password_hash="h" * 60) == (409, R.ADDRESS_HELD)
        with w.factory() as db:
            if joins:
                R.accept_signed_in(db, _me(db, holder), token, code=code)
                assert R.membership(db, w.rid, holder) is not None
            else:
                assert _status(R.accept_signed_in, db, _me(db, holder), token, code=code) == (
                    403, R.ONLY_FROM_OUTSIDE)


def test_the_address_is_looked_at_before_the_role_and_the_refusal_is_written(deal, monkeypatch):
    """An account of the vault's own that does not hold the invited address is told the invitation is another's:
    nothing is recorded against a room it was never invited to. The refusal of one that holds it is written to the
    audit log for real, by the route after its rollback, with the account, the room, the invitation and the reason.
    Mutations: the role looked at before the address; the refusal's row not written: caught."""
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.api import rooms_router as RR
    w = deal
    monkeypatch.setattr(RR, "_public_charge", lambda *a, **k: None)
    request = SimpleNamespace(client=None, headers={})

    def refused_rows(db):
        return db.query(m.AuditLog).filter(m.AuditLog.action == "room_invitation_refused").all()
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    with w.factory() as db:
        assert _status(R.accept_signed_in, db, _me(db, w.bob), token, code=code) == (403, R.NOT_YOUR_INVITATION)
        with pytest.raises(HTTPException) as asked:
            RR.join_with_invitation(RR.InvitationCode(token=token, code=code), request, _me(db, w.bob), db)
        assert (asked.value.status_code, asked.value.detail) == (403, R.NOT_YOUR_INVITATION)
    with w.factory() as db:
        assert refused_rows(db) == []
    kim = _person(w, "kim", email="kim@acme.example")
    _, token = _invite(w, w.rid, w.ada, "kim@acme.example")
    with w.factory() as db:
        with pytest.raises(HTTPException) as asked:
            RR.join_with_invitation(RR.InvitationCode(token=token, code=None), request, _me(db, kim), db)
        assert (asked.value.status_code, asked.value.detail) == (403, R.ONLY_FROM_OUTSIDE)
    with w.factory() as db:
        inv = R.resolve(db, token)
        (row,) = refused_rows(db)
        assert (row.status, row.user_id, row.resource_type, row.resource_id) == ("failure", kim, "room", str(w.rid))
        assert (row.details["invitation_id"], row.details["reason"]) == (str(inv.id), R.NOT_FROM_OUTSIDE)


def test_an_invitation_is_withdrawn_by_its_maker_or_an_admin(deal):
    w = deal
    _add(w, w.rid, w.ada, w.olga, R.MANAGER)
    eve_inv, eve_token = _invite(w, w.rid, w.eve, "nina@acme.example")
    with w.factory() as db:
        assert _status(R.revoke_invitation, db, _me(db, w.olga), w.rid, eve_inv) == (404, R.INVITATION_NOT_FOUND)
        assert [str(i.id) for i in R.room_invitations(db, _me(db, w.olga), w.rid)] == []
        assert [str(i.id) for i in R.room_invitations(db, _me(db, w.ada), w.rid)] == [str(eve_inv)]
        assert _status(R.room_invitations, db, _me(db, w.bob), w.rid)[0] == 403
        R.revoke_invitation(db, _me(db, w.eve), w.rid, eve_inv)
        assert R.resolve(db, eve_token) is None
        assert _status(R.revoke_invitation, db, _me(db, w.ada), w.rid, eve_inv)[0] == 409


def test_an_invitation_ends_with_its_room_or_its_entry(deal):
    w = deal
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    with w.factory() as db:
        entry = [e for e in R.allow_entries(db, w.rid) if e.value == "acme.example"][0]
        R.remove_allow(db, _me(db, w.ada), w.rid, entry.id)
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code=code, username="nina", password_hash="h" * 60) == (
            403, "This room's list no longer lets this address in.")
        assert db.query(m.User).filter(m.User.username == "nina").count() == 0
    _, token = _invite(w, w.rid, w.ada, "olga@other.example")
    with w.factory() as db:
        db.get(m.Room, w.rid).state = R.CLOSED
        db.commit()
        assert R.resolve(db, token) is None
        assert _status(R.accept_signed_in, db, _me(db, w.olga), token) == (404, R.INVITATION_NOT_FOUND)


def test_a_rooms_guest_takes_no_account_place_until_made_one_of_the_vaults_own(deal):
    import importlib
    from app.core import host_accounts
    api = importlib.import_module("app.api.api_server")
    w = deal
    with w.factory() as db:
        before = host_accounts.places_taken(db)[0]
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    with w.factory() as db:
        assert host_accounts.places_taken(db)[0] == before
        api._set_role(db, _me(db, uid), m.RoleEnum.USER, actor=_me(db, w.ada))
        db.commit()
        assert host_accounts.places_taken(db)[0] == before + 1 and _me(db, uid).room_guest is False


def _sso_provider(w, group="staff", role="user"):
    """A provider whose group ``group`` gives the role ``role`` at each sign-in."""
    with w.factory() as db:
        row = m.SsoProvider(id=uuid.uuid4(), state="enabled", kind="oidc", name=f"idp-{uuid.uuid4().hex[:8]}")
        db.add(row)
        db.flush()
        db.add(m.SsoGroupMapping(id=uuid.uuid4(), provider_id=row.id, provider_group=group, role=role))
        db.commit()
        return row.id


def test_a_rooms_guest_the_provider_makes_one_of_the_vaults_own_takes_a_place_the_plan_must_have(deal, monkeypatch):
    """A sign-in through single sign-on whose groups make a room's guest a user: the account takes a user place, judged
    last before the sign-in's commit, as every other path that makes a guest one of the vault's own: refused when no
    place is left, the account kept as it was; let through once there is one."""
    from types import SimpleNamespace
    from app.core import host_accounts
    from app.services import sso_groups
    from app.services import sso_sign_in as sso
    w = deal
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    pid = _sso_provider(w)
    answer = SimpleNamespace(groups=["staff"], groups_overage=False)
    with w.factory() as db:
        taken = host_accounts.places_taken(db)[0]
    for room_left, works in ((0, False), (1, True)):
        monkeypatch.setattr(settings, "plan_max_users", taken + room_left)
        with w.factory() as db:
            user = _me(db, uid)
            applied = sso_groups.apply(db, db.get(m.SsoProvider, pid), user, answer)
            assert applied.role_change == ("external", "user")
            found = SimpleNamespace(created=False, linked_now=False, invitation=None, user=user)
            if works:
                sso.take_its_place(db, found)
                db.commit()
            else:
                with pytest.raises(sso.Refusal) as refused:
                    sso.take_its_place(db, found)
                # The refusal names the account, whose failed sign-in it is.
                assert (refused.value.code, refused.value.detail) == (sso.GUEST_WITHOUT_A_PLACE, "user_cap")
                assert refused.value.about is user
                db.rollback()
        with w.factory() as db:
            after = _me(db, uid)
            assert (after.role == m.RoleEnum.USER) is works and (after.room_guest is False) is works
            assert host_accounts.places_taken(db)[0] == taken + (1 if works else 0)


def test_a_rooms_guest_kept_out_for_want_of_a_place_is_not_told_of_their_address_and_the_administrators_are(
        deal, monkeypatch):
    """A room's guest whose provider's groups would make them one of the vault's own, kept out because the plan has no
    user place left: the account's owner is not told that someone used their address (they signed in themselves),
    the vault's active administrators are told that the provider's groups need a place for that person, at most once
    a day for a provider and an account. Mutations: the refusal without the account, the notice for an address used:
    caught."""
    import importlib
    from app.api import sso_router
    from app.services import sso_sign_in as sso
    api = importlib.import_module("app.api.api_server")
    w = deal
    pid = _sso_provider(w)
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    _person(w, "gone", role=m.RoleEnum.ADMIN, active=False, email="gone@vault.example")
    told = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, **kw: told.append((sorted(ids), kind, kw)))
    with w.factory() as db:
        row = db.get(m.SsoProvider, pid)
        eve = _me(db, w.eve)
        sso_router._tell_of_a_sign_in_kept_out(db, row, sso.Refusal(sso.GUEST_WITHOUT_A_PLACE, "user_cap",
                                                                     about=eve))
        assert [ids for ids, _, _ in told] == [[str(sam)]]
        _, kind, said = told[0]
        assert kind == "sign_in_policy_change" and said["target"] == "#users" and said["once"] is True
        assert said["title"].endswith("needs a user place") and "eve, a guest of a secure room" in said["body"]
        assert said["dedup_prefix"].startswith(f"sso_kept_out:{pid}:") and said["dedup_prefix"].endswith(
            f":{w.eve}:place")
        assert "your email address" not in said["body"]
        # A refusal that names nobody tells nobody, as before.
        del told[:]
        sso_router._tell_of_a_sign_in_kept_out(db, row, sso.Refusal(sso.GUEST_WITHOUT_A_PLACE, "user_cap"))
        assert told == []


def test_a_rooms_guest_an_administrator_approves_through_the_provider_takes_a_place_the_plan_must_have(
        deal, monkeypatch):
    """A held request for the administrator role, opened by a room guest's sign-in through a group mapped to it:
    approved, the account becomes one of the vault's own and takes a user place, judged before the approval's
    commit: refused when no place is left, the account and the request kept as they were."""
    import importlib
    from datetime import timedelta
    from fastapi import HTTPException
    from app.core import host_accounts
    from app.services import sso_groups
    api = importlib.import_module("app.api.api_server")
    w = deal
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    pid = _sso_provider(w, group="admins", role="admin")
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    for name in ("_record_admin_grant", "_announce_admin_granted", "_notify_account_status_changes"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_take_back_password_at_promotion", lambda db, user, *, by, remove_added=True: None)
    monkeypatch.setattr(api, "_hand_over_promotion_reset", lambda db, taken, *, by, request=None: None)
    with w.factory() as db:
        held = m.SsoAdminRequest(id=uuid.uuid4(), user_id=uid, provider_id=pid, provider_group="admins",
                                 requested_at=datetime.utcnow(), expires_at=datetime.utcnow() + timedelta(days=7),
                                 state=sso_groups.HELD)
        db.add(held)
        db.commit()
        rid = held.id
        taken = host_accounts.places_taken(db)[0]
    monkeypatch.setattr(settings, "plan_max_users", taken)
    with w.factory() as db:
        with pytest.raises(HTTPException) as refused:
            sso_groups.approve(db, db.get(m.SsoAdminRequest, rid), _me(db, sam))
        assert refused.value.status_code == 400
    with w.factory() as db:
        assert _me(db, uid).role == m.RoleEnum.EXTERNAL and db.get(m.SsoAdminRequest, rid).state == sso_groups.HELD
        assert host_accounts.places_taken(db)[0] == taken
    monkeypatch.setattr(settings, "plan_max_users", taken + 1)
    with w.factory() as db:
        sso_groups.approve(db, db.get(m.SsoAdminRequest, rid), _me(db, sam))
    with w.factory() as db:
        assert _me(db, uid).role == m.RoleEnum.ADMIN and db.get(m.SsoAdminRequest, rid).state == sso_groups.APPROVED
        assert host_accounts.places_taken(db)[0] == taken + 1


def test_an_approval_the_plan_has_no_place_for_is_recorded_and_spends_no_confirmation(deal, monkeypatch):
    """Approving a room guest's request for the administrator role makes them one of the vault's own, which takes a
    user place. With none left the approval is refused before the approver's step-up is asked for, so no confirmation
    is spent on it; a place taken while the step-up was asked is refused at the approval's commit. Either way the
    refused approval is recorded, with why; another refusal of the same status is not recorded as a place wanting.
    Mutations: the place judged only at the commit, the refusal at the commit not recorded, any refusal of that status
    recorded as the cap's: caught."""
    import importlib
    from datetime import timedelta
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.api import sso_admin_router as routes
    from app.core import host_accounts
    from app.services import sso_groups
    api = importlib.import_module("app.api.api_server")
    w = deal
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    pid = _sso_provider(w, group="admins", role="admin")
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    for name in ("_record_admin_grant", "_announce_admin_granted", "_notify_account_status_changes"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_take_back_password_at_promotion", lambda db, user, *, by, remove_added=True: None)
    monkeypatch.setattr(api, "_hand_over_promotion_reset", lambda db, taken, *, by, request=None: None)
    monkeypatch.setattr(api, "get_client_ip", lambda request: "203.0.113.9")
    monkeypatch.setattr(sso_groups, "decision_refusal", lambda db, row, approver, **kw: None)
    with w.factory() as db:
        held = m.SsoAdminRequest(id=uuid.uuid4(), user_id=uid, provider_id=pid, provider_group="admins",
                                 requested_at=datetime.utcnow(), expires_at=datetime.utcnow() + timedelta(days=7),
                                 state=sso_groups.HELD)
        db.add(held)
        db.commit()
        rid = held.id
        taken = host_accounts.places_taken(db)[0]
    asked, written = [], []
    monkeypatch.setattr(routes, "_audit", lambda db, action, **kw: written.append(
        (action, kw["status_"], kw["details"].get("reason"), kw["details"].get("target_username"))))

    def decide(step_up=lambda: None):
        monkeypatch.setattr(routes, "_step_up", lambda db, user, request: (asked.append(user.id), step_up()))
        with w.factory() as db:
            request = SimpleNamespace(headers={}, client=None, state=SimpleNamespace(), cookies={})
            return routes._decide(db, str(rid), _me(db, sam), request, approve=True)

    def unchanged():
        with w.factory() as db:
            return (_me(db, uid).role == m.RoleEnum.EXTERNAL and db.get(m.SsoAdminRequest, rid).state == sso_groups.HELD
                    and host_accounts.places_taken(db)[0] == taken)
    monkeypatch.setattr(settings, "plan_max_users", taken)
    with pytest.raises(HTTPException) as refused:
        decide()
    assert refused.value.status_code == 400 and asked == [] and unchanged()
    assert written == [("sso_admin_approved", "failure", "user_cap", "nina")]
    # The place there when judged, gone while the step-up was asked.
    del written[:]
    monkeypatch.setattr(settings, "plan_max_users", taken + 1)
    with pytest.raises(HTTPException) as refused:
        decide(lambda: setattr(settings, "plan_max_users", taken))
    assert refused.value.status_code == 400 and asked == [sam] and unchanged()
    assert written == [("sso_admin_approved", "failure", "user_cap", "nina")]
    del written[:], asked[:]
    monkeypatch.setattr(settings, "plan_max_users", taken + 1)
    # Any other refusal of the approval, of the same status, is not recorded as a place wanting.
    real_approve = sso_groups.approve

    def refuse(*a, **k):
        raise HTTPException(status_code=400, detail="Some other reason.")
    monkeypatch.setattr(sso_groups, "approve", refuse)
    with pytest.raises(HTTPException) as refused:
        decide()
    assert refused.value.detail == "Some other reason." and written == [] and unchanged()
    monkeypatch.setattr(sso_groups, "approve", real_approve)
    del asked[:]
    decide()
    assert asked == [sam] and written == [("sso_admin_approved", "success", None, "nina")]
    with w.factory() as db:
        assert _me(db, uid).role == m.RoleEnum.ADMIN and host_accounts.places_taken(db)[0] == taken + 1


def test_a_post_to_a_channel_deleted_while_it_waited_is_told_it_is_gone(deal, monkeypatch):
    """A post that waited for a channel's lock while the channel was deleted finds no channel under the lock (what
    PostgreSQL answers once the deletion commits; tests/test_group_calls_pg.py forces it there): answered 404, no such
    conversation, and nothing written; not a server error. Mutation: the row read under the lock used as found:
    caught."""
    from app.core import chat
    w = deal
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    monkeypatch.setattr(chat, "_lock", lambda db, conversation_id: None)
    with w.factory() as db:
        with pytest.raises(chat.ChatError) as gone:
            chat.post(db, _me(db, w.bob), cid, "hello")
        assert (gone.value.status, gone.value.detail) == (404, chat.NOT_FOUND)
        db.rollback()
        assert db.query(m.ChatMessage).filter(m.ChatMessage.conversation_id == cid,
                                              m.ChatMessage.kind == "text").count() == 0


# --------------------------------------------------------------------------- the second factor

def _signed(db, uid, mfa=True):
    user = _me(db, uid)
    user._mfa_at = 1_700_000_000 if mfa else None
    return user


def test_a_room_that_asks_for_a_second_factor_refuses_every_sign_in_without_one(deal, monkeypatch):
    from app.core import webauthn_settings
    w = deal
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    with w.factory() as db:
        R.create_vault(db, _me(db, w.ada), w.rid, "Papers")
    _channel_vault(w, w.rid, w.ada, cid)
    with w.factory() as db:
        assert _status(R.set_second_factor, db, _signed(db, w.ada, mfa=False), w.rid, True)[0] == 409
        assert _status(R.set_second_factor, db, _signed(db, w.bob), w.rid, True)[0] == 403
        room, without = R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
        assert room.require_second_factor is True and without == 3        # ada, bob, eve: none holds a factor
        # Bob takes a passkey from the vault's offer: signing in with it opens the room to him.
        monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
        db.add(m.WebAuthnCredential(id=uuid.uuid4(), user_id=w.bob, credential_id=b"bobs", public_key_cose=b"key",
                                    cose_alg=-7, rp_id="vault.example.test", uv_initialized=True,
                                    created_at=datetime.utcnow(), asked_after_password=False))
        db.commit()
        assert R.set_second_factor(db, _signed(db, w.ada), w.rid, True)[1] == 2
    vaults = 0
    for mfa in (False, True):
        with w.factory() as db:
            bob = _signed(db, w.bob, mfa=mfa)
            room, mine = db.get(m.Room, w.rid), R.membership(db, w.rid, w.bob)
            if not mfa:
                assert _status(R.find, db, bob, w.rid) == (403, R.SECOND_FACTOR)
                assert _chat_status(chat.page, db, bob, cid) == (403, R.SECOND_FACTOR)
                assert R.listed(db, room, mine, bob) == {"id": str(w.rid), "name": "Deal room", "state": R.ACTIVE,
                                                          "role": R.MEMBER, "second_factor_needed": True}
            else:
                assert R.find(db, bob, w.rid)[0].id == w.rid
                assert chat.page(db, bob, cid)["messages"] is not None
                assert "unread" in R.listed(db, room, mine, bob)
            for vault in db.query(m.Vault).filter(m.Vault.room_id == w.rid).all():
                vaults += 1
                powers = R.vault_powers(db, bob, vault)
                assert (powers is None) if not mfa else powers["read"] is True
    assert vaults == 4                                                 # Papers and Plans' vault, both times


def test_a_code_past_its_attempts_is_refused_even_if_still_stored(deal):
    """Two locks on guessing: the count of wrong codes, and the code dropped at the last one. Either alone holds."""
    w = deal
    inv_id, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)
    with w.factory() as db:
        db.get(m.RoomInvitation, inv_id).code_attempts = R.CODE_ATTEMPTS
        db.commit()
    with w.factory() as db:
        assert _status(R.accept_as_new, db, token, code=code, username="nina", password_hash="h" * 60) == (
            400, R.WRONG_CODE)


# --------------------------------------------------------------------------- guest places, invitations, read-only vaults, leaving

def test_a_rooms_guest_in_no_room_keeps_a_guest_place_until_deactivated(deal, monkeypatch):
    """An account a room's invitation made takes no user place; out of every room it still holds a guest place, so
    inviting, accepting and removing again and again makes no account that no ceiling counts."""
    from app.core import host_accounts
    w = deal
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    with w.factory() as db:
        places = host_accounts.places_taken(db)[0]
        with_nina = R.guests_total(db)
        R.remove_member(db, _me(db, w.ada), w.rid, uid)
    with w.factory() as db:
        assert R.guests_total(db) == with_nina and host_accounts.places_taken(db)[0] == places
        assert R._guest_elsewhere(db, uid) is True              # counted already: joining again takes no new place
        monkeypatch.setattr(settings, "plan_max_guests_total", with_nina)
        room = db.get(m.Room, w.rid)
        assert R._seats_left(db, room) == "This vault holds as many guests as its plan allows."
        assert R._seats_left(db, room, already_guest=R._guest_elsewhere(db, uid)) is None
        _me(db, uid).is_active = False
        db.commit()
    with w.factory() as db:
        assert R.guests_total(db) == with_nina - 1 and R._guest_elsewhere(db, uid) is False


def test_a_rooms_guest_made_one_of_the_vaults_own_is_charged_a_place(deal):
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    with w.factory() as db:
        nina = _me(db, uid)
        api._set_role(db, nina, m.RoleEnum.USER, actor=_me(db, w.ada))
        assert getattr(nina, "_takes_a_place", False) is True
        db.rollback()
        eve = _me(db, w.eve)                                    # from outside, but not made by a room: no charge here
        api._set_role(db, eve, m.RoleEnum.USER, actor=_me(db, w.ada))
        assert getattr(eve, "_takes_a_place", False) is False
        db.rollback()
    with w.factory() as db:
        nina = _me(db, uid)                                     # deactivated: charged when switched on again
        nina.is_active = False
        api._set_role(db, nina, m.RoleEnum.USER, actor=_me(db, w.ada))
        assert getattr(nina, "_takes_a_place", False) is False
        db.rollback()
    src = open(api.__file__, encoding="utf-8").read()
    assert 'if back_on or getattr(user, "_takes_a_place", False):' in src
    from app.api import user_management_api as uma
    uma_src = open(uma.__file__, encoding="utf-8").read()
    assert uma_src.count('getattr(user, "_takes_a_place", False)') == 1
    assert uma_src.count('getattr(target_user, "_takes_a_place", False)') == 1


def test_the_only_admin_of_a_room_is_not_made_an_account_from_outside(deal):
    import importlib
    from fastapi import HTTPException
    api = importlib.import_module("app.api.api_server")
    w = deal
    with w.factory() as db:
        assert R.left_without_admin(db, _me(db, w.ada)) == ["Deal room"]
        assert R.left_without_admin(db, _me(db, w.bob)) == []
        with pytest.raises(HTTPException) as refused:
            api._set_role(db, _me(db, w.ada), m.RoleEnum.EXTERNAL, actor=_me(db, w.bob))
        assert refused.value.status_code == 409 and "Deal room" in refused.value.detail
        db.rollback()
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
    with w.factory() as db:
        assert R.left_without_admin(db, _me(db, w.ada)) == []
        api._set_role(db, _me(db, w.ada), m.RoleEnum.EXTERNAL, actor=_me(db, w.bob))
        db.commit()
    assert _role(w, w.rid, w.ada) == (R.MEMBER, False)


def test_an_invitation_replaces_only_one_its_maker_may_withdraw(deal):
    w = deal
    ada_inv, ada_token = _invite(w, w.rid, w.ada, "nina@acme.example", role=R.MANAGER)
    with w.factory() as db:
        assert _status(R.invite, db, _me(db, w.eve), w.rid, "nina@acme.example") == (
            409, "An invitation to that address is open already.")
        assert R.resolve(db, ada_token) is not None and _inv(w, ada_inv).revoked_at is None
    eve_inv, _ = _invite(w, w.rid, w.eve, "erika@acme.example")
    _invite(w, w.rid, w.eve, "erika@acme.example")                # her own: replaced
    assert _inv(w, eve_inv).revoked_at is not None
    _invite(w, w.rid, w.ada, "erika@acme.example")                # an admin's: replaces anyone's
    # One inviter's tries at an address do not use up another's.
    with w.factory() as db:
        for _ in range(R.INVITATIONS_PER_ADDRESS_DAY):
            R.invite(db, _me(db, w.ada), w.rid, "otto@acme.example")
        assert _status(R.invite, db, _me(db, w.ada), w.rid, "otto@acme.example")[0] == 429
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
        assert R.invite(db, _me(db, w.bob), w.rid, "otto@acme.example")[0].created_by == w.bob


def test_a_read_only_room_vault_lets_people_from_outside_view_its_files_and_not_take_them(deal):
    """The preview route alone (view_only_ok) opens a file for them; a download, a copy and a chat's send are refused.
    Someone who does not reach the vault views nothing either, and what they were told stays true: no checksum, no
    adding. Mutations: the download let through, the preview refused, or the vault's reach not asked: caught."""
    from app.services.vault_service import VaultService
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    _add(w, w.rid, w.ada, w.erin)
    fid = uuid.uuid4()
    with w.factory() as db:
        db.add(m.File(id=fid, vault_id=vid, size_bytes=3, storage_path=f"{vid}/{fid}", name="deal.txt",
                      original_name="deal.txt"))
        db.commit()
        R.change_vault(db, _me(db, w.ada), w.rid, vid, read_only=True)
    with w.factory() as db:
        service = VaultService(db, PermissionService(db))
        with pytest.raises(PermissionDeniedError) as refused:
            service._resolve_download(fid, _me(db, w.erin), None, False)
        assert str(refused.value) == R.PREVIEW_ONLY
        assert service._resolve_download(fid, _me(db, w.erin), None, False, view_only_ok=True)[0].id == fid
        for view_only_ok in (False, True):                        # not in the room at all: nothing
            with pytest.raises(PermissionDeniedError):
                service._resolve_download(fid, _me(db, w.olga), None, False, view_only_ok=view_only_ok)
        for view_only_ok in (False, True):                        # the vault's own people: both
            assert service._resolve_download(fid, _me(db, w.bob), None, False, view_only_ok=view_only_ok)[0].id == fid


def test_a_room_vault_takes_no_password_even_from_an_administrator(deal):
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    with w.factory() as db:
        vault = db.get(m.Vault, vid)
        admin = _me(db, w.bob)
        admin.role = m.RoleEnum.ADMIN
        assert api._is_vault_owner_or_admin(vault, admin) is False
    src = open(api.__file__, encoding="utf-8").read()
    route = src[src.index('@app.put("/vaults/{vault_id}/password")'):]
    route = route[:route.index("vault.password_hash = made")]
    assert route.count("if not _is_vault_owner_or_admin(vault, current_user):") == 2    # and after it waited
    assert "vault.owner_id != current_user.id" not in route


def test_a_channel_and_its_files_go_in_one_commit_and_a_hold_keeps_both(deal, monkeypatch):
    from sqlalchemy import event
    from app.core import hold_refusals
    w = deal
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    vid, _ = _channel_vault(w, w.rid, w.ada, cid)
    kept = []
    # A hold the room's admin is not told of by name (no case's scope names the vault): the room is kept.
    keeping = hold_refusals.Keeping(standing=[(uuid.uuid4(), "2026-0001")])
    monkeypatch.setattr(hold_refusals, "vault_keeping", lambda db, vault_id, now=None: keeping)
    monkeypatch.setattr(hold_refusals, "record", lambda db, actor, kind, keeping, **kw: kept.append(kw["vault_id"]))
    with w.factory() as db:
        assert _status(R.delete_channel, db, _me(db, w.ada), w.rid, cid) == (409, R.ROOM_KEPT)
    assert kept == [vid]
    with w.factory() as db:
        assert db.get(m.Vault, vid) is not None and db.get(m.ChatConversation, cid) is not None
    monkeypatch.setattr(hold_refusals, "vault_keeping", lambda db, vault_id, now=None: None)
    commits = []
    with w.factory() as db:
        event.listen(db, "after_commit", lambda s: commits.append(1))
        R.delete_channel(db, _me(db, w.ada), w.rid, cid)
    assert commits == [1]                                        # no commit (no lock let go) between the two
    with w.factory() as db:
        assert db.get(m.Vault, vid) is None and db.get(m.ChatConversation, cid) is None


def test_a_member_shut_out_by_the_second_factor_may_still_leave(deal):
    w = deal
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
    with w.factory() as db:
        assert _status(R.remove_member, db, _signed(db, w.eve, mfa=False), w.rid, w.bob) == (403, R.SECOND_FACTOR)
        R.remove_member(db, _signed(db, w.bob, mfa=False), w.rid, w.bob)
    assert _role(w, w.rid, w.bob) is None


def _frames(monkeypatch):
    """The frames published to the live sockets from now on, as each socket's frame_for reads them."""
    import json
    from app.api import api_server as api
    sent = []
    monkeypatch.setattr(api, "_guarded_publish_shared", lambda message: False)   # each person's frame by itself
    monkeypatch.setattr(api, "_guarded_publish_many", lambda channel, frames: sent.extend(json.loads(f) for f in frames))
    return sent


def _reach(frames, uid):
    """What each of ``frames`` gives a session of ``uid`` that signed in without a second factor, and one with."""
    from app.core import socket_frames as sf
    plain, strong = sf.Viewer(str(uid), False, False), sf.Viewer(str(uid), False, False, True)
    return ([sf.frame_for(plain, sf.EVENTS_CHANNEL, f) for f in frames],
            [sf.frame_for(strong, sf.EVENTS_CHANNEL, f) for f in frames])


def test_a_room_that_asks_for_a_second_factor_sends_its_chat_frames_only_to_sessions_with_one(deal, monkeypatch):
    """A member's session that the room turns away gets none of its chat frames, not even the ids, through every kind
    of sender: a route with its request's database, a worker with a session of its own. The frames of a direct chat
    between the same two people still reach every session. Mutations: the flag not read, read as False, or read
    after the room asks: caught."""
    from app.api import rooms_router
    w = deal
    sent = _frames(monkeypatch)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    with w.factory() as db:
        direct = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
        db.commit()

    def told():
        del sent[:]
        with w.factory() as db:
            rooms_router._nudge_room(db, w.rid)                          # General
            rooms_router._nudge_channel(db, cid, _me(db, w.ada))
            chat.nudge([w.bob], cid, "typing", actor=w.ada, db=db)
        chat.tell_files_changed(cid)                                      # a worker: a session of its own
        frames = [f for f in sent if f["event"]["owner_user_id"] == str(w.bob)]
        assert len(frames) == 4
        assert {f["event"]["conversation_id"] for f in frames} == {str(w.general), str(cid)}
        plain, strong = _reach(frames, w.bob)
        assert all(strong) and not [f for f in strong if "second_factor" in f["event"]]
        return plain
    assert all(told())
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
    assert told() == [None] * 4
    del sent[:]
    with w.factory() as db:
        chat.nudge([w.bob], direct, "message", seq=1, actor=w.ada, db=db)
    chat.nudge([w.bob], direct, "message", seq=1, actor=w.ada)
    plain, strong = _reach(sent, w.bob)
    assert len(plain) == 2 and all(plain) and all(strong)


def test_what_cannot_be_told_counts_as_a_room_that_asks_for_the_second_factor(deal, monkeypatch):
    """No such conversation, an id that is none, the database not answering: the frames are held from every session
    without a second factor."""
    import contextlib
    from app.core import database
    w = deal
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    with w.factory() as db:
        direct = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
        db.commit()
    with w.factory() as db:
        assert chat.asks_second_factor(db, cid) is False and chat.asks_second_factor(db, direct) is False
        R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
    with w.factory() as db:
        assert chat.asks_second_factor(db, cid) is True and chat.asks_second_factor(db, w.general) is True
        assert chat.asks_second_factor(db, str(direct)) is False
        assert chat.asks_second_factor(db, uuid.uuid4()) is True
        assert chat.asks_second_factor(db, "not an id") is True

    class Down:
        def query(self, *a, **k):
            raise RuntimeError("the database does not answer")
    assert chat.asks_second_factor(Down(), direct) is True
    assert chat.second_factor_of(None, direct) is False                 # a session of its own

    @contextlib.contextmanager
    def down():
        raise RuntimeError("the database does not answer")
        yield
    monkeypatch.setattr(database, "get_db_context", down)
    assert chat.second_factor_of(None, direct) is True
    sent = _frames(monkeypatch)
    chat.nudge([w.bob], direct, "message", seq=1, actor=w.ada)
    plain, strong = _reach(sent, w.bob)
    assert plain == [None] and all(strong)


def _members_told(sent, conv_id):
    """Whom a "members" nudge about ``conv_id`` went to, among the frames ``sent``."""
    return {f["event"]["owner_user_id"] for f in sent
            if f["event"].get("chat_event") == "members" and f["event"].get("conversation_id") == str(conv_id)}


def test_a_seat_lost_with_a_change_elsewhere_is_told_to_its_channel(deal, monkeypatch):
    """A seat in a private channel that goes with a change outside it (someone of another side added beside an
    overseer from outside, a removal from the room, a role, an account made external) is told to that channel once the
    change commits: to the person who lost it, whose open page then lets the channel go, and to its people. Nothing is
    told of a change that rolls back. Mutation: the lost seat not told: caught."""
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    _add(w, w.rid, w.ada, w.olga)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    board = _channel(w, w.rid, w.ada, "Board", people=[w.bob], internal_only=True)
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    assert _seat(w, cid, w.eve) == (True, _last(w, cid))         # made before her mark: from its newest message
    sent = _frames(monkeypatch)
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.ada), w.rid, cid, [w.olga])        # another side beside eve
    assert _seat(w, cid, w.eve) is None
    assert _members_told(sent, cid) == {str(w.ada), str(w.bob), str(w.olga), str(w.eve)}
    del sent[:]
    with w.factory() as db:
        R.remove_member(db, _me(db, w.ada), w.rid, w.olga)
    assert str(w.olga) in _members_told(sent, cid) and _seat(w, cid, w.eve) == (True, _last(w, cid))
    del sent[:]
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=False)
    assert _members_told(sent, cid) == {str(w.ada), str(w.bob), str(w.eve)}
    assert {f["event"]["conversation_id"] for f in sent} == {str(cid)}
    del sent[:]
    with w.factory() as db:
        api._set_role(db, _me(db, w.bob), m.RoleEnum.EXTERNAL, actor=_me(db, w.ada))
        db.commit()
    assert _seat(w, board, w.bob) is None and _members_told(sent, board) == {str(w.ada), str(w.bob)}
    tally = _channel(w, w.rid, w.ada, "Tally")
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.eve, role=R.MANAGER, overseer=True)
    start = _last(w, tally)
    assert _seat(w, tally, w.eve) == (True, start)
    del sent[:]
    with w.factory() as db:
        R.membership(db, w.rid, w.eve).overseer = False
        db.flush()
        R._sync(db, w.rid, w.eve)
        db.rollback()
    assert sent == [] and _seat(w, tally, w.eve) == (True, start)


def test_people_from_outside_hear_nothing_of_a_room_that_is_not_open(deal, monkeypatch):
    """Once a room is closed, nudges about its channels (a read receipt, a leaving, a line in General) go to the
    vault's own people in it and to nobody from outside, through every kind of sender: with the caller's database,
    with a session of its own, and the routes' own; only the closing itself reaches them, so their open pages let the
    room go. While it is open both hear. Roles that cannot be read tell nobody; a conversation outside rooms is not a
    room's. Mutations: the room's state not read; everyone kept when the roles cannot be read: caught."""
    from types import SimpleNamespace
    from app.api import rooms_router
    w = deal
    sent = _frames(monkeypatch)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob, w.eve])
    with w.factory() as db:
        direct = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
        db.commit()
    people = [w.ada, w.bob, w.eve]

    def told(conv):
        del sent[:]
        with w.factory() as db:
            chat.nudge(people, conv, "read", seq=1, db=db)
        chat.nudge(people, conv, "read", seq=1)                         # a worker: a session of its own
        return sorted(f["event"]["owner_user_id"] for f in sent)
    assert told(cid) == sorted(str(u) for u in people * 2)
    monkeypatch.setattr(rooms_router, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(rooms_router, "_audit", lambda *a, **k: None)
    request = SimpleNamespace(headers={}, state=SimpleNamespace(), cookies={}, client=None)
    del sent[:]
    with w.factory() as db:                     # the closing itself reaches them, so their open pages let it go
        rooms_router.close_room(str(w.rid), request, current_user=_signed(db, w.ada), db=db)
    assert {f["event"]["owner_user_id"] for f in sent} == {str(w.ada), str(w.bob), str(w.eve)}
    inside = sorted([str(w.ada), str(w.bob)] * 2)
    assert told(cid) == inside and told(w.general) == inside
    del sent[:]
    with w.factory() as db:
        rooms_router._nudge_room(db, w.rid)
    assert {f["event"]["owner_user_id"] for f in sent} == {str(w.ada), str(w.bob)}

    class Down:
        def query(self, *a, **k):
            raise RuntimeError("the database does not answer")
    with w.factory() as db:
        assert chat._facts(db, direct) == (False, False, None) and chat._facts(db, cid) == (False, True, w.rid)
        assert chat._facts(db, uuid.uuid4()) == (True, None, None) and chat._facts(Down(), cid) == (True, None, None)
    assert chat._from_this_vault(Down(), [w.ada, w.eve]) == []


def _quiet_routes(monkeypatch):
    """The rooms' routes called as functions: no rate, audit row, session or address to look up."""
    from types import SimpleNamespace
    from app.api import chat_router, rooms_router
    for name in ("_charge", "_audit"):
        monkeypatch.setattr(rooms_router, name, lambda *a, **k: None)
    monkeypatch.setattr(rooms_router, "_view", lambda *a, **k: {})
    monkeypatch.setattr(chat_router, "group_calls_member_gone", lambda *a, **k: None)
    return rooms_router, SimpleNamespace(headers={}, state=SimpleNamespace(), cookies={}, client=None)


def test_every_change_of_a_room_reaches_the_open_pages_of_its_people(deal, monkeypatch):
    """A new name, a guest maximum, a life, a second factor asked for, someone coming in with an invitation, a close
    by its date, a deletion and an erasure by its retention are told to the people in the room, by ids only: those from
    outside hear of the close by date, as they do of one by hand, and nothing after it. A second factor turned on is
    told also to sign-ins without one, whose pages must let the room go. Mutations: each telling left out; the second
    factor told only to sign-ins with one; the erased room's people read after it is gone: caught."""
    w = deal
    routes, request = _quiet_routes(monkeypatch)
    sent = _frames(monkeypatch)
    everyone, inside = {str(w.ada), str(w.bob), str(w.eve)}, {str(w.ada), str(w.bob)}

    def after(act):
        del sent[:]
        with w.factory() as db:
            act(db, _signed(db, w.ada))
        assert all("Deal" not in str(f) and "Renamed" not in str(f) for f in sent)
        assert {f["event"]["room_id"] for f in sent} <= {str(w.rid)}
        return _members_told(sent, w.general)
    assert after(lambda db, me: routes.change_room(str(w.rid), routes.RoomChange(name="Renamed"), request,
                                                   current_user=me, db=db)) == everyone
    assert after(lambda db, me: routes.change_life(str(w.rid), routes.RoomLife(retention_days=10), request,
                                                   current_user=me, db=db)) == everyone
    assert after(lambda db, me: routes.set_second_factor(str(w.rid), routes.SecondFactorRule(required=True), request,
                                                         current_user=me, db=db)) == everyone
    assert any(_reach(sent, w.bob)[0])
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada), w.rid, False)
        R.set_life(db, _me(db, w.ada), w.rid, closes_at=datetime.utcnow() + timedelta(hours=1))
    del sent[:]
    assert R.close_due(_pass(w)).cleared == 0 and sent == []
    assert R.close_due(_pass(w, datetime.utcnow() + timedelta(hours=2))).cleared == 1
    assert _members_told(sent, w.general) == everyone
    del sent[:]
    assert R.erase_due(_pass(w, datetime.utcnow() + timedelta(days=30))).deleted == 1
    assert _members_told(sent, w.general) == inside and {f["event"]["room_id"] for f in sent} == {str(w.rid)}
    second = _room(w, name="Second")
    _add(w, second, w.ada, w.bob)
    _close(w, second)
    with w.factory() as db:
        general = R._general(db, second).id
        del sent[:]
        routes.delete_room(str(second), request, current_user=_signed(db, w.ada), db=db)
    assert _members_told(sent, general) == inside
    # One that asks for a second factor: its erasing reaches only the sign-ins that have one.
    third = _room(w, name="Third")
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada), third, True)
        R.close(db, _signed(db, w.ada), third)
    del sent[:]
    with w.factory() as db:
        routes.delete_room(str(third), request, current_user=_signed(db, w.ada), db=db)
    assert sent and not any(_reach(sent, w.ada)[0])


def test_a_change_of_a_room_that_changes_nothing_or_is_refused_is_told_to_nobody(deal, monkeypatch):
    """A change with nothing in it is refused before anyone is told, whoever sends it. A new name is told also when the
    guest maximum sent with it is refused; one that is not a number refuses both. Mutations: the empty change let
    through; the telling left to the end of both: caught."""
    from fastapi import HTTPException
    w = deal
    routes, request = _quiet_routes(monkeypatch)
    sent = _frames(monkeypatch)
    out = _person(w, "nobody")

    def refused(who, **body):
        del sent[:]
        with w.factory() as db, pytest.raises(HTTPException) as e:
            routes.change_room(str(w.rid), routes.RoomChange(**body), request, current_user=_signed(db, who), db=db)
        return e.value.status_code, bool(sent)
    assert refused(out) == refused(w.ada) == (400, False)
    assert refused(out, name="Theirs") == (404, False)
    assert refused(w.ada, name="Renamed", guest_maximum="many") == (400, False)
    assert refused(w.ada, name="Renamed", guest_maximum=-1) == (400, True)


def test_who_joins_with_an_invitation_is_told_to_the_room_as_their_own_doing(deal, monkeypatch):
    """The people of the room hear of whoever comes in, and the joiner's own pages can tell it was they themselves.
    Mutations: the joining not told; told without who did it: caught."""
    w = deal
    routes, request = _quiet_routes(monkeypatch)
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    nina = _person(w, "nina", role=m.RoleEnum.EXTERNAL, email="nina@acme.example")
    code = _code(w, token)
    monkeypatch.setattr(routes, "_public_charge", lambda *a, **k: None)
    sent = _frames(monkeypatch)
    with w.factory() as db:
        routes.join_with_invitation(routes.InvitationCode(token=token, code=code), request, _signed(db, nina), db)
    assert _members_told(sent, w.general) == {str(w.ada), str(w.bob), str(w.eve), str(nina)}
    assert {f["event"]["actor_id"] for f in sent} == {str(nina)}


def test_a_new_admin_or_manager_is_told_in_the_bell_without_the_rooms_name(deal, monkeypatch):
    """Someone made admin or manager of a room (a role changed, a hand-over, added as a manager) gets one notice that
    opens Rooms and names nothing of it. Nobody is told of the role they had, of being a member, or of what they did
    themselves. Mutations: the notice left out of each route; given for the same role; given to the doer: caught."""
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    routes, request = _quiet_routes(monkeypatch)
    _frames(monkeypatch)
    told = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, **kw: told.append((ids, kind, kw)))

    def change(who, **body):
        del told[:]
        with w.factory() as db:
            routes.change_member(str(w.rid), str(who), routes.MemberChange(**body), request,
                                 current_user=_signed(db, w.ada), db=db)
        return [(ids, kind, kw["title"], kw["target"]) for ids, kind, kw in told]
    assert change(w.bob, role=R.MANAGER) == [
        ([str(w.bob)], "room_role", "You are now a manager of a secure room", "#rooms")]
    assert change(w.bob, role=R.MANAGER, overseer=True) == []                   # the role they had
    assert change(w.bob, role=R.ADMIN) == [
        ([str(w.bob)], "room_role", "You are now an admin of a secure room", "#rooms")]
    assert "Deal" not in str(told)
    with w.factory() as db:
        del told[:]
        routes._tell_of_role(w.ada, R.ADMIN, None, _me(db, w.ada))              # their own doing
    assert told == []
    assert change(w.bob, role=R.MEMBER) == []
    cara = _person(w, "cara2")
    with w.factory() as db:
        routes.add_member(str(w.rid), routes.NewMember(user_id=str(cara), role=R.MANAGER), request,
                          current_user=_signed(db, w.ada), db=db)
    assert [(ids, kw["title"]) for ids, _, kw in told] == [([str(cara)], "You are now a manager of a secure room")]
    del told[:]
    sam = _person(w, "samson", role=m.RoleEnum.ADMIN)
    monkeypatch.setattr(routes, "_hand_over_step_up", lambda *a, **k: None)
    _aged(w, w.bob)
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.1")
    with w.factory() as db:
        routes.hand_over_room(str(w.rid), routes.HandOver(user_id=str(w.bob)), request,
                              current_user=_signed(db, sam), db=db)
    assert ([str(w.bob)], "room_role", "You are now an admin of a secure room") in [
        (ids, kind, kw["title"]) for ids, kind, kw in told]


def test_a_frame_about_a_rooms_channel_says_which_room_and_nothing_more(deal, monkeypatch):
    """With the caller's database or a session of its own, and for a channel already deleted, whose row says nothing
    any more. A frame about a chat outside rooms names no room. Mutations: the id not read, not passed by the
    deletion, or not let through to the socket: caught."""
    from types import SimpleNamespace
    from app.api import rooms_router
    w = deal
    sent = _frames(monkeypatch)
    monkeypatch.setattr(rooms_router, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(rooms_router, "_audit", lambda *a, **k: None)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    with w.factory() as db:
        direct = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
        db.commit()
    for conv, room in ((cid, str(w.rid)), (direct, None)):
        del sent[:]
        with w.factory() as db:
            chat.nudge([w.bob], conv, "message", seq=3, actor=w.ada, message_id="m1", db=db)
        chat.nudge([w.bob], conv, "message", seq=3, actor=w.ada, message_id="m1")
        plain, _strong = _reach(sent, w.bob)
        want = {"type": "chat", "chat_event": "message", "conversation_id": str(conv), "seq": 3,
                "actor_id": str(w.ada), "message_id": "m1", "owner_user_id": str(w.bob)}
        assert plain == [{"event": {**want, "room_id": room} if room else want}] * 2
    del sent[:]
    request = SimpleNamespace(headers={}, state=SimpleNamespace(), cookies={}, client=None)
    with w.factory() as db:
        rooms_router.delete_channel(str(w.rid).upper(), str(cid), request, current_user=_signed(db, w.ada), db=db)
    plain, _strong = _reach([f for f in sent if f["event"]["owner_user_id"] == str(w.bob)], w.bob)
    assert [f["event"]["room_id"] for f in plain] == [str(w.rid)]


def _unread(w, who, *, strong=False):
    with w.factory() as db:
        got = R.unread(db, _signed(db, who) if strong else _me(db, who))
    return got["total"], {r["id"]: (r["unread"], {c["id"]: (c["unread"], c["muted"]) for c in r["channels"]})
                          for r in got["rooms"]}


def test_unread_counts_each_channel_of_each_room_by_id(deal):
    """The same numbers as the rooms' cards and channels, in the rooms and channels one is in, with nothing but ids;
    one's own messages are none; a muted channel keeps its number and is in no sum; a channel read goes to nothing;
    an internal-only channel is not there for someone from outside, even with a seat left in it. Mutations: a muted
    channel summed; the internal-only rule dropped; another room's channel counted: caught."""
    w = deal
    plans, tally = (_channel(w, w.rid, w.ada, n, people=[w.bob, w.eve]) for n in ("Plans", "Tally"))
    alone = _channel(w, w.rid, w.ada, "Alone")
    second = _room(w, name="Second")
    _add(w, second, w.ada, w.bob)
    other = _general(w, second)
    for conv, times in ((w.general, 1), (plans, 2), (tally, 4), (alone, 1), (other, 3)):
        last = [_say(w, conv, w.ada) for _ in range(times)][-1]
    assert last and _unread(w, w.ada)[0] == 0
    rid, sid, gid, pid, tid, oid = (str(x) for x in (w.rid, second, w.general, plans, tally, other))
    assert _unread(w, w.bob) == (10, {rid: (7, {gid: (1, False), pid: (2, False), tid: (4, False)}),
                                      sid: (3, {oid: (3, False)})})
    with w.factory() as db:
        for c in db.query(m.ChatMember).filter_by(user_id=w.bob, conversation_id=tally):
            c.muted = True
        db.get(m.ChatConversation, plans).internal_only = True      # eve's seat in it stays, as after a missed change
        db.commit()
        cards = {r["id"]: r["unread"] for r in (R.listed(db, room, mine, _me(db, w.bob))
                                               for room, mine in R.my_rooms(db, _me(db, w.bob)))}
    total, rooms = _unread(w, w.bob)
    assert total == 6 and rooms[rid] == (3, {gid: (1, False), pid: (2, False), tid: (4, True)})
    assert {r: n for r, (n, _) in rooms.items()} == cards
    assert _unread(w, w.eve) == (5, {rid: (5, {gid: (1, False), tid: (4, False)})})
    with w.factory() as db:
        chat.mark_read(db, _me(db, w.bob), w.general, 10 ** 6)
        db.commit()
    assert _unread(w, w.bob)[1][rid][1][gid] == (0, False)


def test_a_missed_call_of_a_channel_is_in_its_number_and_the_rooms(deal):
    """Beside the messages, with how many of the number are calls; not where the channel is muted, and not to who
    started it, whose seat says they were in it. Mutations: the calls left out of the room's sum: caught."""
    w = deal
    call = uuid.uuid4()
    _say(w, w.general, w.ada)
    with w.factory() as db:
        conv = db.get(m.ChatConversation, w.general)
        db.add(m.ChatGroupCall(id=call, conversation_id=w.general, kind="audio", state="ended", started_by=w.ada))
        db.flush()
        db.add(m.ChatGroupCallParticipant(call_id=call, user_id=w.ada, device="deviceAAAAAAAA"))
        chat._system(db, conv, db.get(m.User, w.ada), "group_call", sent_by_actor=False, missed=True,
                     call={"id": str(call), "kind": "audio", "outcome": "ended", "seconds": 3})
        db.commit()
        channel = {c["id"]: c for r in R.unread(db, _me(db, w.bob))["rooms"] for c in r["channels"]}[str(w.general)]
    assert (channel["unread"], channel["missed_calls"]) == (2, 1)
    rid = str(w.rid)
    assert _unread(w, w.bob)[0] == 2 and _unread(w, w.bob)[1][rid][0] == 2 and _unread(w, w.ada)[0] == 0
    with w.factory() as db:
        for c in db.query(m.ChatMember).filter_by(user_id=w.bob, conversation_id=w.general):
            c.muted = True
        db.commit()
    assert _unread(w, w.bob)[0] == 0


def test_unread_leaves_out_a_room_whose_second_factor_the_sign_in_lacks_and_refuses_a_temporary_credential(deal):
    """Mutations: the second factor not asked; a temporary credential let in: caught."""
    w = deal
    second = _room(w, name="Second")
    _add(w, second, w.ada, w.bob)
    _say(w, w.general, w.ada)
    _say(w, _general(w, second), w.ada)
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
    total, rooms = _unread(w, w.bob)
    assert total == 1 and set(rooms) == {str(second)}
    assert _unread(w, w.bob, strong=True)[0] == 2
    with w.factory() as db:
        assert _status(R.unread, db, _me(db, w.bob, temp=True))[0] == 403


def test_unread_says_how_many_people_each_room_has_in_one_statement_for_all_the_rooms(deal):
    """The page spreads its next question over a room's people, so the answer says how many there are: the number on
    the room's card, to someone from outside too; a room asking for a second factor the sign-in lacks is still left
    out; and thirty rooms take as many statements as one. Mutations: a statement per room; the number of another room;
    the people from outside left out: caught."""
    import sqlalchemy as sa
    w = deal
    statements = []

    def counted(who):
        listen = (lambda *a, **k: statements.append(1))
        sa.event.listen(w.engine, "before_cursor_execute", listen)
        try:
            with w.factory() as db:
                got = R.unread(db, _me(db, who))
        finally:
            sa.event.remove(w.engine, "before_cursor_execute", listen)
        count = len(statements)
        del statements[:]
        return count, {r["id"]: r["members"] for r in got["rooms"]}
    with w.factory() as db:
        card = [R.view(db, room, mine)["members"] for room, mine in R.my_rooms(db, _me(db, w.bob))]
    one, sizes = counted(w.bob)
    assert card == [3] and sizes == {str(w.rid): 3}
    assert counted(w.eve)[1] == {str(w.rid): 3}, "someone from outside is told the same"
    carl = _person(w, "carl", email="carl@vault.example")
    rooms = [_room(w, name=f"Room {i}") for i in range(29)]
    for i, room in enumerate(rooms):
        _add(w, room, w.ada, w.bob)
        if i % 2:
            _add(w, room, w.ada, carl)
    thirty, sizes = counted(w.bob)
    assert thirty == one, (one, thirty)
    assert sizes == {str(w.rid): 3, **{str(r): 3 if i % 2 else 2 for i, r in enumerate(rooms)}}
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
    assert str(w.rid) not in counted(w.bob)[1]


def test_the_unread_question_is_a_route_of_its_own_with_the_polling_allowance(deal):
    """Asked before a room's own route, which would take "unread" for a room's id. Mutations: declared after it; left
    in the default allowance: caught."""
    from app.api import rooms_router
    from app.core import rate_limiter
    paths = [r.path for r in rooms_router.router.routes if "GET" in r.methods]
    assert paths.index("/rooms/unread") < paths.index("/rooms/{room_id}")
    kind = rate_limiter.classify_api_rate_limit
    assert kind("GET", "/rooms/unread") == kind("GET", "/notifications/unread-count") != kind("GET", "/rooms")


def test_a_deleted_channel_of_such_a_room_is_told_only_to_sessions_with_the_second_factor(deal, monkeypatch):
    """The flag is read under the room's turn, before the channel is deleted: in a room that does not ask, its
    people's sessions are told it is gone; in one that asks, only sessions with a second factor. A group call deleted
    with a channel is told the same way, and as one that asks when nothing says otherwise."""
    from types import SimpleNamespace
    from app.api import chat_router, rooms_router
    w = deal
    sent = _frames(monkeypatch)
    monkeypatch.setattr(rooms_router, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(rooms_router, "_audit", lambda *a, **k: None)
    request = SimpleNamespace(headers={}, state=SimpleNamespace(), cookies={}, client=None)
    for asks in (False, True):
        cid = _channel(w, w.rid, w.ada, f"Plans {asks}", people=[w.bob])
        if asks:
            with w.factory() as db:
                R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
        del sent[:]
        with w.factory() as db:
            rooms_router.delete_channel(str(w.rid), str(cid), request, current_user=_signed(db, w.ada), db=db)
        frames = [f for f in sent if f["event"]["owner_user_id"] == str(w.bob)]
        plain, strong = _reach(frames, w.bob)
        assert len(frames) == 1 and frames[0]["event"]["chat_event"] == "members" and all(strong)
        assert (plain == [None]) is asks, asks
        for second_factor in (False, True):
            del sent[:]
            call = SimpleNamespace(id=uuid.uuid4(), conversation_id=cid, kind="audio", state="active",
                                   created_at=datetime.utcnow(), ended_at=None)
            with w.factory() as db:
                chat_router.group_call_deleted(db, (call, [], [w.bob]), second_factor=second_factor)
            plain, strong = _reach(sent, w.bob)
            assert len(plain) == 1 and all(strong) and (plain == [None]) is second_factor
    del sent[:]
    call = SimpleNamespace(id=uuid.uuid4(), conversation_id=uuid.uuid4(), kind="audio", state="active",
                           created_at=datetime.utcnow(), ended_at=None)
    with w.factory() as db:
        chat_router.group_call_deleted(db, (call, [], [w.bob]))
    plain, strong = _reach(sent, w.bob)
    assert plain == [None] and all(strong)


def test_a_second_factor_asked_while_a_channel_waits_to_be_deleted_holds_its_frames(deal, monkeypatch):
    """The room's rule is read under the room's turn, as the deletion is made: an admin who turns the second factor
    on while the deletion waits for the turn holds the deletion's frames from sessions without one. Mutation: the rule
    read before the wait: caught."""
    from types import SimpleNamespace
    from app.api import rooms_router
    w = deal
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    sent = _frames(monkeypatch)
    monkeypatch.setattr(rooms_router, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(rooms_router, "_audit", lambda *a, **k: None)
    fired = _meanwhile(monkeypatch, w, lambda s: R.set_second_factor(s, _signed(s, w.ada), w.rid, True))
    request = SimpleNamespace(headers={}, state=SimpleNamespace(), cookies={}, client=None)
    with w.factory() as db:
        rooms_router.delete_channel(str(w.rid), str(cid), request, current_user=_signed(db, w.ada), db=db)
    assert fired
    frames = [f for f in sent if f["event"]["owner_user_id"] == str(w.bob)]
    plain, strong = _reach(frames, w.bob)
    assert len(frames) == 1 and frames[0]["event"]["chat_event"] == "members" and all(strong)
    assert plain == [None]


def test_a_group_call_started_while_a_channel_waits_to_be_deleted_is_told_ended_with_it(deal, monkeypatch):
    """What the deletion tells is read under the room's turn and the channel's lock: a group call started while the
    deletion waits goes with the channel, and its people are told it ended, as a normal end tells them; someone added
    to the channel meanwhile is told the channel is gone. Mutations: the call or the people read before the wait:
    caught."""
    from types import SimpleNamespace
    from app.api import rooms_router
    from app.core import chat_settings as cs
    from app.core import group_calls as gc
    w = deal
    real = cs.value
    monkeypatch.setattr(cs, "value", lambda key: True if key in (cs.CALLS, cs.GROUP_CALLS) else real(key))
    _add(w, w.rid, w.ada, w.olga)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    sent = _frames(monkeypatch)
    monkeypatch.setattr(rooms_router, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(rooms_router, "_audit", lambda *a, **k: None)
    started = []

    def meanwhile(s):
        started.append(gc.start(s, _me(s, w.bob), cid, "audio", "tabbobbAAAAAAAAA", V1, key_of("bob")).call.id)
        R.add_to_channel(s, _me(s, w.ada), w.rid, cid, [w.olga])
    fired = _meanwhile(monkeypatch, w, meanwhile)
    request = SimpleNamespace(headers={}, state=SimpleNamespace(), cookies={}, client=None)
    with w.factory() as db:
        rooms_router.delete_channel(str(w.rid), str(cid), request, current_user=_signed(db, w.ada), db=db)
    assert fired and started
    with w.factory() as db:
        assert db.get(m.ChatGroupCall, started[0]) is None              # deleted with the channel
    ended = [f["event"] for f in sent if f["event"].get("type") == "group_call"]
    assert [(e["owner_user_id"], e["call_event"], e["call_id"]) for e in ended if e["owner_user_id"] == str(w.bob)] == [
        (str(w.bob), "ended", str(started[0]))]
    told = {f["event"]["owner_user_id"] for f in sent if f["event"].get("chat_event") == "members"}
    assert {str(w.bob), str(w.olga)} <= told


def test_a_rooms_group_call_frames_reach_only_sessions_with_the_second_factor(deal, monkeypatch):
    """A group call in the channel of a room that asks for a second factor: its start, its people's comings and
    goings, its setup messages and its end reach a member's session only with a second factor, from a route and
    from the job that ends calls nobody is in (a session of its own). Mutations: the flag dropped, or read as False:
    caught."""
    from types import SimpleNamespace
    from app.api import chat_router
    from app.core import group_calls as gc
    w = deal
    sent = _frames(monkeypatch)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    call = SimpleNamespace(id=uuid.uuid4(), conversation_id=cid, kind="audio", state="active")

    def told():
        del sent[:]
        with w.factory() as db:
            gc.nudge([w.bob], call, "started", actor=w.ada, count=1, db=db)
            gc.nudge([w.bob], call, "signal", actor=w.ada, device="a" * 16, to_device="b" * 16,
                     data={"type": "offer", "sdp": "v=0"}, db=db)
            chat_router._group_told(db, None, None, call, joined=(w.ada, "a" * 16))
        gc.nudge([w.bob], call, "ended", count=0)                        # the job: a session of its own
        frames = [f for f in sent if f["event"]["owner_user_id"] == str(w.bob)]
        assert [f["event"]["call_event"] for f in frames] == ["started", "signal", "joined", "ended"]
        plain, strong = _reach(frames, w.bob)
        assert all(strong) and not [f for f in strong if "second_factor" in f["event"]]
        return plain
    assert all(told())
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada), w.rid, True)
    assert told() == [None] * 4


def test_an_invitation_withdrawn_while_its_acceptance_waits_is_not_used(deal, monkeypatch):
    w = deal
    inv_id, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    code = _code(w, token)

    def withdraw(s):
        s.get(m.RoomInvitation, inv_id).revoked_at = datetime.utcnow()
        s.commit()
    with w.factory() as db:
        held = R.resolve(db, token)                                # read before the wait, and kept
        assert held is not None
        _meanwhile(monkeypatch, w, withdraw)
        assert _status(R.accept_as_new, db, token, code=code, username="nina", password_hash="h" * 60) == (
            404, R.INVITATION_NOT_FOUND)
    with w.factory() as db:
        assert db.query(m.User).filter(m.User.username == "nina").first() is None


# --------------------------------------------------------------------------- a room's life

from datetime import timedelta  # noqa: E402


def _pass(w, now=None):
    from app.core import retention
    return retention.Pass(w.factory, now=now or datetime.utcnow(), batch_rows=100)


def _close(w, rid=None, by=None):
    with w.factory() as db:
        R.close(db, _me(db, by or w.ada), rid or w.rid)


def test_a_closed_room_is_read_only_and_gone_for_people_from_outside(deal):
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    inv, token = _invite(w, w.rid, w.ada, "erika@acme.example")
    with w.factory() as db:
        assert _status(R.close, db, _me(db, w.eve), w.rid) == (403, "Only the room's admins may do that.")
        assert _status(R.close, db, _me(db, w.bob), w.rid)[0] == 403
    _close(w)
    with w.factory() as db:
        eve = _me(db, w.eve)
        assert _status(R.find, db, eve, w.rid) == (404, R.NOT_FOUND)
        assert R.my_rooms(db, eve) == []
        assert R.vault_powers(db, eve, db.get(m.Vault, vid)) is None
        assert _chat_status(chat.page, db, eve, w.general) == (404, chat.NOT_FOUND)
        bob = _me(db, w.bob)                                        # the vault's own people still read it
        assert R.find(db, bob, w.rid)[0].state == R.CLOSED and len(R.my_rooms(db, bob)) == 1
        assert R.vault_powers(db, bob, db.get(m.Vault, vid))["write"] is False
        assert chat.page(db, bob, w.general)["messages"]
        assert _status(R.rename, db, _me(db, w.ada), w.rid, "New") == (409, R.READ_ONLY)
        assert _status(R.close, db, _me(db, w.ada), w.rid) == (409, R.READ_ONLY)
        assert _inv(w, inv).revoked_at is not None and R.resolve(db, token) is None
        lines = [msg["system"]["event"] for msg in chat.page(db, bob, w.general)["messages"] if msg["kind"] == "system"]
        assert lines[-1] == "room_closed"


def test_a_rooms_closing_date_and_retention_are_its_admins_within_the_vaults_limit(deal):
    w = deal
    soon = datetime.utcnow() + timedelta(days=3)
    with w.factory() as db:
        assert _status(R.set_life, db, _me(db, w.eve), w.rid, closes_at=soon)[0] == 403
        assert _status(R.set_life, db, _me(db, w.ada), w.rid, closes_at=datetime.utcnow() - timedelta(minutes=1)) == (
            400, "The closing date is in the past.")
        for bad in (0, -3, True, "9"):
            assert _status(R.set_life, db, _me(db, w.ada), w.rid, retention_days=bad)[0] == 400
        room = R.set_life(db, _me(db, w.ada), w.rid, closes_at=soon, retention_days=400)
        assert room.closes_at == soon and room.retention_days == 400 and R.retention_of(room) == 400
    w.values[rs.RETENTION_MAX] = 90
    with w.factory() as db:
        room = db.get(m.Room, w.rid)
        assert R.retention_of(room) == 90                           # the limit applies to what was chosen before
        assert _status(R.set_life, db, _me(db, w.ada), w.rid, retention_days=91) == (
            400, "This vault keeps a closed room at most 90 days.")
        room = R.set_life(db, _me(db, w.ada), w.rid, retention_days=None)
        assert R.retention_of(room) == 90
    _close(w)
    with w.factory() as db:
        assert _status(R.set_life, db, _me(db, w.ada), w.rid, closes_at=soon) == (409, R.READ_ONLY)
        assert R.set_life(db, _me(db, w.ada), w.rid, retention_days=30).retention_days == 30   # closed: still


def test_a_closing_date_with_a_time_zone_is_kept_in_utc(deal):
    from datetime import timezone
    w = deal
    athens = timezone(timedelta(hours=2))
    local = (datetime.utcnow() + timedelta(days=3)).replace(microsecond=0, tzinfo=timezone.utc).astimezone(athens)
    with w.factory() as db:
        room = R.set_life(db, _me(db, w.ada), w.rid, closes_at=local)
        assert room.closes_at.tzinfo is None
        assert room.closes_at == local.astimezone(timezone.utc).replace(tzinfo=None)


def test_the_pruner_closes_a_room_whose_date_has_come(deal):
    w = deal
    later = _room(w, name="Later")
    with w.factory() as db:
        R.set_life(db, _me(db, w.ada), w.rid, closes_at=datetime.utcnow() + timedelta(hours=1))
        R.set_life(db, _me(db, w.ada), later, closes_at=datetime.utcnow() + timedelta(days=5))
    assert R.close_due(_pass(w)).cleared == 0
    done = R.close_due(_pass(w, datetime.utcnow() + timedelta(hours=2)))
    assert done.cleared == 1
    with w.factory() as db:
        assert db.get(m.Room, w.rid).state == R.CLOSED and db.get(m.Room, later).state == R.ACTIVE
        assert db.query(m.AuditLog).filter(m.AuditLog.action == "retention_pruned").count() == 1


def test_the_closing_pass_goes_past_a_room_it_cannot_close(deal, monkeypatch):
    w = deal
    second = _room(w, name="Second")
    for rid in (w.rid, second):
        with w.factory() as db:
            R.set_life(db, _me(db, w.ada), rid, closes_at=datetime.utcnow() + timedelta(hours=1))
    real = R._close

    def failing(db, room, actor):
        if room.id == w.rid:
            raise RuntimeError("canceling statement due to statement timeout")
        return real(db, room, actor)
    monkeypatch.setattr(R, "_close", failing)
    assert R.close_due(_pass(w, datetime.utcnow() + timedelta(hours=2))).cleared == 1
    from contextlib import contextmanager
    from app.core import retention
    real_tx = retention.Pass.transaction
    calls = []

    @contextmanager
    def failing_at_commit(self):                            # each room's transaction fails as it commits: not counted
        calls.append(1)
        with real_tx(self) as db:
            yield db
            if len(calls) > 1:
                raise RuntimeError("could not serialize access")
    monkeypatch.setattr(R, "_close", real)
    third = _room(w, name="Third")
    with w.factory() as db:
        R.set_life(db, _me(db, w.ada), third, closes_at=datetime.utcnow() + timedelta(hours=1))
    monkeypatch.setattr(retention.Pass, "transaction", failing_at_commit)
    assert R.close_due(_pass(w, datetime.utcnow() + timedelta(hours=2))).cleared == 0
    with w.factory() as db:
        assert db.get(m.Room, third).state == R.ACTIVE
    with w.factory() as db:
        assert db.get(m.Room, w.rid).state == R.ACTIVE and db.get(m.Room, second).state == R.CLOSED


def test_a_closed_room_past_its_retention_is_erased_down_to_its_record(deal):
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    cvid, _ = _channel_vault(w, w.rid, w.ada, cid)
    _say(w, w.general, w.bob, "hello")
    _invite(w, w.rid, w.ada, "erika@acme.example")
    kept = _room(w, name="Kept")
    with w.factory() as db:
        R.set_life(db, _me(db, w.ada), w.rid, retention_days=10)
    _close(w)
    _close(w, kept)                                                 # no retention, no limit: kept until deleted
    assert R.erase_due(_pass(w, datetime.utcnow() + timedelta(days=9))).deleted == 0
    done = R.erase_due(_pass(w, datetime.utcnow() + timedelta(days=11)))
    assert done.deleted == 1
    with w.factory() as db:
        room = db.get(m.Room, w.rid)
        assert room.state == R.ERASED and room.erased_at is not None and R.name_of(room) == "Deal room"
        assert db.get(m.Room, kept).state == R.CLOSED
        assert db.get(m.Vault, vid) is None and db.get(m.Vault, cvid) is None
        assert db.query(m.ChatConversation).filter(m.ChatConversation.room_id == w.rid).count() == 0
        assert db.query(m.RoomInvitation).filter(m.RoomInvitation.room_id == w.rid).count() == 0
        assert db.query(m.RoomAllowEntry).filter(m.RoomAllowEntry.room_id == w.rid).count() == 0
        assert [mm.user_id for mm in db.query(m.RoomMember).filter(m.RoomMember.room_id == w.rid)] == [w.ada]
        assert _status(R.find, db, _me(db, w.ada), w.rid) == (404, R.NOT_FOUND)     # its admin too
        assert [r.id for r, _ in R.my_rooms(db, _me(db, w.ada))] == [kept]
    w.values[rs.RETENTION_MAX] = 5                                  # a limit set later reaches the kept room
    assert R.erase_due(_pass(w, datetime.utcnow() + timedelta(days=6))).deleted == 1


def test_a_legal_hold_keeps_a_whole_room(deal, monkeypatch):
    from app.core import hold_refusals
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    with w.factory() as db:
        R.set_life(db, _me(db, w.ada), w.rid, retention_days=1)
    _close(w)
    monkeypatch.setattr(hold_refusals, "vault_keeping", lambda db, vault_id, now=None: "kept" if vault_id == vid else None)
    later = datetime.utcnow() + timedelta(days=2)
    assert R.erase_due(_pass(w, later)).deleted == 0
    with w.factory() as db:
        assert _status(R.delete_room, db, _me(db, w.ada), w.rid) == (409, R.ROOM_KEPT)
        assert db.get(m.Room, w.rid).state == R.CLOSED and db.get(m.Vault, vid) is not None
    monkeypatch.setattr(hold_refusals, "vault_keeping", lambda db, vault_id, now=None: None)
    monkeypatch.setattr(hold_refusals, "custodian_keeping",
                        lambda db, user_id, now=None: "kept" if user_id == w.eve else None)
    assert R.erase_due(_pass(w, later)).deleted == 0                # someone in it held: kept too
    monkeypatch.setattr(hold_refusals, "custodian_keeping", lambda db, user_id, now=None: None)
    assert R.erase_due(_pass(w, later)).deleted == 1


def test_a_room_a_hold_keeps_keeps_each_of_its_vaults_and_channels_too(deal, monkeypatch):
    """While a hold keeps the room (here: someone in it is a held custodian), its admin can no more empty it than
    erase it: a room-wide vault and a channel with its files answer as the room's erasure does, and each refusal is
    recorded under the case; once nothing keeps it, they go."""
    from app.core import hold_refusals
    w = deal
    papers = _vault_of(w, w.rid, w.ada)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    files, _ = _channel_vault(w, w.rid, w.ada, cid)
    held = hold_refusals.Keeping(standing=[(uuid.uuid4(), "2026-0001")])
    recorded = []
    monkeypatch.setattr(hold_refusals, "custodian_keeping",
                        lambda db, user_id, now=None: held if user_id == w.eve else None)
    monkeypatch.setattr(hold_refusals, "record", lambda db, actor, kind, keeping, **kw: recorded.append(
        (kind, keeping.cases(), kw.get("target") and kw["target"].id)))
    with w.factory() as db:
        assert _status(R.delete_vault, db, _me(db, w.ada), w.rid, papers) == (409, R.ROOM_KEPT)
    with w.factory() as db:
        assert _status(R.delete_channel, db, _me(db, w.ada), w.rid, cid) == (409, R.ROOM_KEPT)
    assert recorded == [(hold_refusals.VAULT, held.standing, w.eve)] * 2
    with w.factory() as db:
        assert all(db.get(m.Vault, v) is not None for v in (papers, files)) and db.get(m.ChatConversation, cid)
    monkeypatch.setattr(hold_refusals, "custodian_keeping", lambda db, user_id, now=None: None)
    with w.factory() as db:
        R.delete_vault(db, _me(db, w.ada), w.rid, papers)
    with w.factory() as db:
        R.delete_channel(db, _me(db, w.ada), w.rid, cid)
    with w.factory() as db:
        assert db.get(m.Vault, papers) is None and db.get(m.Vault, files) is None
        assert db.get(m.ChatConversation, cid) is None


def _room_case(w, rid, held_vault, *, released=None):
    """A case that asked for a room's vaults when the room had none, and for ``held_vault`` (elsewhere), its hold
    standing there (or released at ``released``, its purge time passed)."""
    with w.factory() as db:
        case = m.ComplianceCase(id=uuid.uuid4(), status="active", purpose="internal_investigation", legal_basis="x",
                                justification_enc="x", owner_note_enc="x", auditor_id=w.carl,
                                auditor_username="carl", number="2026-0042")
        db.add(case)
        db.flush()
        db.add(m.ComplianceCaseScope(case_id=case.id, kind="room", target_id=rid))
        db.add(m.ComplianceCaseScope(case_id=case.id, kind="vault", target_id=held_vault))
        db.add(m.LegalHoldVault(case_id=case.id, vault_id=held_vault, placed_by_username="carl",
                                released_at=released, purge_after=released))
        db.flush()
        legal_holds.tie_rooms_of(db, case)                          # as the hold's placement ties the room
        db.commit()
        return case.id


def test_a_case_that_asked_for_a_rooms_vaults_keeps_those_made_in_it_after_the_case(deal):
    """The hold of a case that named the room is tied to the room, not to the vaults it had then: a room-wide vault
    and a channel made after the case, while the case's hold stands, are kept from deletion as the room is, and the
    refusals recorded under the case; a released hold whose purge time has passed keeps nothing."""
    w = deal
    w.carl = _person(w, "carl")
    case_id = _room_case(w, w.rid, _own_vault(w, w.carl))
    papers = _vault_of(w, w.rid, w.ada)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    files, _ = _channel_vault(w, w.rid, w.ada, cid)
    with w.factory() as db:
        assert _status(R.delete_vault, db, _me(db, w.ada), w.rid, papers) == (409, R.ROOM_KEPT)
    with w.factory() as db:
        assert _status(R.delete_channel, db, _me(db, w.ada), w.rid, cid) == (409, R.ROOM_KEPT)
    rows = _rows(w, "audit_logs", action="hold_blocked_delete")
    assert sorted((r["details"]["case_number"], r["details"].get("vault_id")) for r in rows) == sorted([
        ("2026-0042", str(papers)), ("2026-0042", str(files))])
    with w.factory() as db:
        assert db.get(m.Vault, papers) is not None and db.get(m.Vault, files) is not None
        db.query(m.LegalHoldVault).filter_by(case_id=case_id).update(
            {"released_at": datetime.utcnow() - timedelta(days=2), "purge_after": datetime.utcnow() - timedelta(days=1)})
        db.commit()
    with w.factory() as db:
        R.delete_channel(db, _me(db, w.ada), w.rid, cid)
    with w.factory() as db:
        R.delete_vault(db, _me(db, w.ada), w.rid, papers)
    with w.factory() as db:
        assert db.get(m.Vault, papers) is None and db.get(m.Vault, files) is None


def test_a_room_admin_is_told_of_a_hold_only_when_a_case_placed_it_on_that_vault_by_name(deal):
    """The room's admin deleting a room vault a case named and holds is told of the hold, as a vault's owner is, when
    they were told of the case; a hold the vault has only through the room (someone held in it) is told only as the
    room being kept."""
    w = deal
    w.carl = _person(w, "carl")
    papers = _vault_of(w, w.rid, w.ada)
    with w.factory() as db:
        case = m.ComplianceCase(id=uuid.uuid4(), status="active", purpose="internal_investigation", legal_basis="x",
                                justification_enc="x", owner_note_enc="x", auditor_id=w.carl,
                                auditor_username="carl", number="2026-0050")
        db.add(case)
        db.flush()
        db.add(m.ComplianceCaseScope(case_id=case.id, kind="vault", target_id=papers))
        db.add(m.LegalHoldVault(case_id=case.id, vault_id=papers, placed_by_username="carl"))
        db.commit()
        case_id = case.id
    with w.factory() as db:                 # nobody told ada of it: she came to run the room after the case's last step
        assert _status(R.delete_vault, db, _me(db, w.ada), w.rid, papers) == (409, R.ROOM_KEPT)
        db.add(m.ComplianceNoticeOutbox(case_id=case_id, user_id=w.ada, kind="hold_placed", dedup_key="told-ada"))
        db.commit()
    with w.factory() as db:
        status, said = _status(R.delete_vault, db, _me(db, w.ada), w.rid, papers)
    assert status == 409 and "2026-0050" in said and said != R.ROOM_KEPT
    _custodian_case(w, w.bob, _own_vault(w, w.carl), "2026-0051")         # bob, in the room, is held: it is tied
    with w.factory() as db:
        assert _status(R.delete_vault, db, _me(db, w.ada), w.rid, papers) == (409, R.ROOM_KEPT)


def test_someone_taken_out_of_a_room_gets_a_line_in_each_channel_and_a_case_covers_them_there_to_it(deal):
    """bob only reads a private channel, and is removed from the room; cy leaves the room herself. Each channel they
    were in (other than General, which has its own line) says so, so a case on their chats covers the channel to that
    line, not to its end."""
    from app.core import case_chats
    w = deal
    w.cy = _person(w, "cy")
    with w.factory() as db:
        R.add_member(db, _me(db, w.ada), w.rid, w.cy)
    cid = _channel(w, w.rid, w.ada, "Plans", people=[w.bob, w.cy])
    _say(w, cid, w.ada, "for bob and cy")
    with w.factory() as db:
        R.remove_member(db, _me(db, w.ada), w.rid, w.bob)
    with w.factory() as db:
        R.remove_member(db, _me(db, w.cy), w.rid, w.cy)
    _say(w, cid, w.ada, "after they went")
    with w.factory() as db:
        lines = [(msg.seq, chat._system_body(msg)) for msg in db.query(m.ChatMessage).filter_by(
            conversation_id=cid, kind="system").order_by(m.ChatMessage.seq)]
        said = [(body["event"], body["actor"], body["targets"]) for _seq, body in lines]
        assert said[-2:] == [("removed", str(w.ada), [str(w.bob)]), ("left", str(w.cy), [])]
        removed_at, left_at = lines[-2][0], lines[-1][0]
        places = case_chats._places(db, {case_chats.PERSON: [w.bob, w.cy], case_chats.ROOM: []})
        mine = {(through_id, frm, to) for conv, _through, through_id, frm, to in places if conv == cid}
        assert {(w.bob, removed_at), (w.cy, left_at)} == {(who, to) for who, _frm, to in mine}


def _custodian_case(w, who, held_vault, number):
    """A case about ``who`` (its custodian), its hold standing on ``held_vault``."""
    with w.factory() as db:
        case = m.ComplianceCase(id=uuid.uuid4(), status="active", purpose="internal_investigation", legal_basis="x",
                                justification_enc="x", owner_note_enc="x", auditor_id=w.carl,
                                auditor_username="carl", number=number)
        db.add(case)
        db.flush()
        db.add(m.ComplianceCaseScope(case_id=case.id, kind="custodian", target_id=who))
        db.add(m.LegalHoldVault(case_id=case.id, vault_id=held_vault, placed_by_username="carl"))
        db.flush()
        legal_holds.tie_rooms_of(db, case)                          # the rooms they are in, as at placement
        db.commit()
        return case.id


def test_someone_held_while_in_a_room_keeps_it_for_that_case_after_they_go(deal):
    """eve, held while in the room, leaves it; bob, held too, is removed by its admin: the room stays kept for both
    cases, as while they were in it (recorded as they go), so neither the room nor a vault of it can be emptied by
    taking the held people out first. Someone held only after leaving keeps nothing of it; once the cases' holds are
    released and their purge time has passed, the room's vault goes."""
    w = deal
    w.carl = _person(w, "carl")
    elsewhere = _own_vault(w, w.carl)
    papers = _vault_of(w, w.rid, w.ada)
    eves = _custodian_case(w, w.eve, elsewhere, "2026-0007")
    bobs = _custodian_case(w, w.bob, elsewhere, "2026-0008")
    with w.factory() as db:
        R.remove_member(db, _me(db, w.eve), w.rid, w.eve)
    with w.factory() as db:
        R.remove_member(db, _me(db, w.ada), w.rid, w.bob)
    assert sorted((r["case_id"], r["user_id"]) for r in _rows(w, "compliance_case_rooms", room_id=w.rid)) == sorted(
        [(eves, w.eve), (bobs, w.bob)])
    with w.factory() as db:
        assert _status(R.delete_vault, db, _me(db, w.ada), w.rid, papers) == (409, R.ROOM_KEPT)
    with w.factory() as db:
        db.query(m.LegalHoldVault).update({"released_at": datetime.utcnow() - timedelta(days=2),
                                           "purge_after": datetime.utcnow() - timedelta(days=1)})
        db.commit()
    _custodian_case(w, w.eve, elsewhere, "2026-0009")               # held again, now she is no longer in it
    with w.factory() as db:
        R.delete_vault(db, _me(db, w.ada), w.rid, papers)
    with w.factory() as db:
        assert db.get(m.Vault, papers) is None


def test_a_room_kept_for_a_held_member_tells_its_admins_only_that_it_is_kept(deal):
    """bob, in the room, is the custodian of a held case about his own vaults only. The room is kept for the case all
    the same, but its admin is told only that it cannot be deleted yet and to ask the vault's administrators: nothing
    tells the others in it that someone among them is being investigated. The vault's administrators are told the
    reason, and the refusal is recorded under the case for them."""
    w = deal
    w.carl = _person(w, "carl")
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _add(w, w.rid, w.ada, root, R.ADMIN)                           # one of the vault's administrators among its admins
    papers = _vault_of(w, w.rid, w.ada)
    case = _custodian_case(w, w.bob, _own_vault(w, w.bob), "2026-0011")
    with w.factory() as db:
        said = _status(R.delete_vault, db, _me(db, w.ada), w.rid, papers)
    assert said == (409, "This cannot be deleted yet. The vault's administrators can tell you why.")
    assert "hold" not in said[1].lower() and "room" not in said[1].lower()
    _close(w)
    with w.factory() as db:
        assert _status(R.delete_room, db, _me(db, w.ada), w.rid) == (409, R.ROOM_KEPT)
    with w.factory() as db:
        assert _status(R.delete_room, db, _me(db, root), w.rid) == (409, R.ROOM_HELD)
    assert case and any("2026-0011" in str(r["details"]) for r in _rows(w, "audit_logs", action="hold_blocked_delete"))
    assert {r["user_id"] for r in _rows(w, "audit_logs", action="hold_blocked_delete")} >= {w.ada}   # who tried
    # Nothing of it reaches the room's admin through her own views of her rows: no row, no name, no case number.
    for seen in _own_rows(w, w.ada):
        assert seen["action"] != "hold_blocked_delete" and "bob" not in str(seen) and "2026-0011" not in str(seen)


def test_no_step_on_a_hold_kept_through_a_room_is_told_to_the_rooms_admins(deal):
    """bob, in the room, is the custodian of two held cases about carl's vault only: their holds keep the room's vault
    through him. Confirming one, releasing it, undoing the release, and letting the other lapse tell the room's admins
    nothing: no notice in the app, no email in the outbox, no notice row in the audit. Only the administrators and the
    case's auditor are told. The room's admins are concerned by those holds all the same: none of them decides on
    them."""
    from datetime import timedelta
    w = deal
    w.carl = _person(w, "carl")
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    judge = _person(w, "judge", role=m.RoleEnum.ADMIN)
    _add(w, w.rid, w.ada, root, R.ADMIN)                           # an administrator among the room's admins
    papers = _vault_of(w, w.rid, w.ada)
    elsewhere = _own_vault(w, w.carl)
    kept = _custodian_case(w, w.bob, elsewhere, "2026-0061")
    lapsing = _custodian_case(w, w.bob, elsewhere, "2026-0062")
    admins = {w.ada, root}

    def told() -> set:
        return admins & ({r["user_id"] for r in _rows(w, "notifications")}
                         | {r["user_id"] for r in _rows(w, "compliance_notice_outbox")}
                         | {r["user_id"] for r in _rows(w, "audit_logs", action="owner_notice_written")})

    with w.factory() as db:
        case = db.get(m.ComplianceCase, kept)
        assert db.get(m.LegalHoldVault, (kept, papers)) is not None                    # held through the room
        assert {str(w.ada), str(root)} <= legal_holds.concerned(db, case)
        assert legal_holds.confirm(db, case, by=_me(db, judge)) == 2
        db.commit()
    assert told() == set()
    with w.factory() as db:
        assert legal_holds.release(db, db.get(m.ComplianceCase, kept), by=_me(db, judge), reason="done") == 2
        db.commit()
    assert told() == set()
    with w.factory() as db:
        assert legal_holds.undo_release(db, db.get(m.ComplianceCase, kept), by=_me(db, judge)) == 2
        db.commit()
    assert told() == set()
    with w.factory() as db:
        assert legal_holds.lapse_due(db, now=datetime.utcnow() + timedelta(days=400)) == 2
        db.commit()
    assert told() == set()
    assert {r["action"] for r in _rows(w, "audit_logs") if r["action"].startswith("hold_")} >= {
        "hold_confirmed", "hold_released", "hold_release_undone", "hold_lapsed"}
    with w.factory() as db:
        assert db.get(m.LegalHoldVault, (lapsing, papers)).lapsed_at is not None


def test_undoing_a_release_holds_what_a_tied_room_gained_while_the_hold_was_released(deal):
    """bob, in the room, is the custodian of a held case: the room is tied and its vault held. The hold is released by
    mistake. Meanwhile a vault is made in the room, and bob is added to a second room, which has a vault: nothing of
    them is held, as no hold stood. Undoing the release holds them as if it had never been: the room's new vault, and
    the second room, tied now, with its vault."""
    w = deal
    w.carl = _person(w, "carl")
    judge = _person(w, "judge", role=m.RoleEnum.ADMIN)
    papers = _vault_of(w, w.rid, w.ada)
    case_id = _custodian_case(w, w.bob, _own_vault(w, w.carl), "2026-0063")
    with w.factory() as db:
        assert legal_holds.release(db, db.get(m.ComplianceCase, case_id), by=_me(db, judge), reason="by mistake")
        db.commit()
    later = _vault_of(w, w.rid, w.ada, "Later papers")
    second = _room(w, w.ada, "Second room")
    _add(w, second, w.ada, w.bob)
    theirs = _vault_of(w, second, w.ada, "Second papers")
    assert not {later, theirs} & {r["vault_id"] for r in _rows(w, "legal_hold_vaults", case_id=case_id)}
    with w.factory() as db:
        assert legal_holds.undo_release(db, db.get(m.ComplianceCase, case_id), by=_me(db, judge))
        db.commit()
    with w.factory() as db:
        assert {papers, later, theirs} <= {h.vault_id for h in legal_holds.standing(db, case_id)}
    assert {r["room_id"] for r in _rows(w, "compliance_case_rooms", case_id=case_id)} == {w.rid, second}


def test_someone_made_one_from_outside_is_said_removed_from_an_internal_channel_never_to_have_left(deal):
    """bob, in an internal-only channel, is made one from outside. By an administrator: the channel's line says the
    administrator removed him. By nobody (single sign-on): it says he was taken out, naming no one. Never that he left,
    as the page, the case reader's export and a case on his chats read it."""
    from app.api import api_server as api
    from app.core import case_export, chat
    w = deal
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    for by in (root, None):
        cid = _channel(w, w.rid, w.ada, f"Internal {by is None}", people=[w.bob], internal_only=True)
        with w.factory() as db:
            api._set_role(db, db.get(m.User, w.bob), m.RoleEnum.EXTERNAL, actor=_me(db, by) if by else None)
            db.commit()
        with w.factory() as db:
            row = (db.query(m.ChatMessage).filter(m.ChatMessage.conversation_id == cid, m.ChatMessage.kind == "system")
                   .order_by(m.ChatMessage.seq.desc()).first())
            line = chat._system_out(chat._system_body(row), chat._names_for(db, [row]))
            api._set_role(db, db.get(m.User, w.bob), m.RoleEnum.USER, actor=None)
            db.commit()
        assert (line["event"], [t["id"] for t in line["targets"]], line["actor"]) == (
            "removed", [str(w.bob)], str(by) if by else None), line
        text = case_export.message_text({"kind": "system", "at": "2026-12-20T10:00:00Z", "system": line})
        assert ("root removed bob" in text) if by else ("bob was taken out" in text), text


def test_someone_held_who_is_added_to_a_room_ties_it_to_their_case_and_its_vaults_are_held(deal):
    """erin, in no room, is the custodian of a held case. ada adds her to the room: the room is tied to the case for
    her and its vault held, as for a room she was in when the hold was placed."""
    w = deal
    w.carl = _person(w, "carl")
    papers = _vault_of(w, w.rid, w.ada)
    case_id = _custodian_case(w, w.erin, _own_vault(w, w.carl), "2026-0064")
    assert _rows(w, "compliance_case_rooms", case_id=case_id) == []
    _add(w, w.rid, w.ada, w.erin)
    assert [(r["room_id"], r["user_id"]) for r in _rows(w, "compliance_case_rooms", case_id=case_id)] == [
        (w.rid, w.erin)]
    with w.factory() as db:
        assert papers in {h.vault_id for h in legal_holds.standing(db, case_id)}


def _own_rows(w, who) -> list:
    """What ``who`` reads of their own audit rows: the dashboard's recent events, and their activity."""
    from _async_run import run_coroutine
    import json
    from types import SimpleNamespace
    from app.api import dashboard_api, user_management_api

    def raw(endpoint):
        while hasattr(endpoint, "__wrapped__"):
            endpoint = endpoint.__wrapped__
        return endpoint
    req = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.10"), url=SimpleNamespace(path="/"),
                          method="GET", state=SimpleNamespace())
    with w.factory() as db:
        me = db.get(m.User, who)
        feed = run_coroutine(raw(dashboard_api.get_recent_events)(request=req, limit=100, current_user=me, db=db))
        mine = run_coroutine(raw(user_management_api.get_user_activity)(
            user_id=who, request=req, action_filter=None, days=30, limit=1000, current_user=me, db=db))
    rows = json.loads(feed.body)
    return rows + [dict(r) if isinstance(r, dict) else r.model_dump() for r in
                   (json.loads(mine.body) if hasattr(mine, "body") else mine)]


def test_the_erasure_pass_goes_past_a_room_it_cannot_erase_and_removes_the_vaults_folders(deal, monkeypatch):
    """A held room, or one that fails, is left for a later pass: those after it are erased all the same, with their
    vaults' folders on disk. The hold switch stops the pass."""
    from app.core import hold_refusals, retention
    from app.services.vault_service import VaultService
    w = deal
    second = _room(w, name="Second")
    third = _room(w, name="Third")
    held = _vault_of(w, w.rid, w.ada)
    others = [_vault_of(w, second, w.ada), _vault_of(w, third, w.ada)]
    for rid in (w.rid, second, third):
        with w.factory() as db:
            R.set_life(db, _me(db, w.ada), rid, retention_days=1)
        _close(w, rid)
    later = datetime.utcnow() + timedelta(days=2)
    removed = []
    monkeypatch.setattr(VaultService, "remove_vault_dir", lambda self, vault_id: removed.append(vault_id))
    monkeypatch.setattr(retention.Pass, "held_now", lambda self: True)
    assert R.erase_due(_pass(w, later)).deleted == 0                # the hold switch: nothing erased
    monkeypatch.setattr(retention.Pass, "held_now", lambda self: False)
    monkeypatch.setattr(hold_refusals, "vault_keeping",
                        lambda db, vault_id, now=None: "kept" if vault_id == held else None)
    real = R._erase

    def failing(db, room, actor):
        if room.id == second:
            raise RuntimeError("canceling statement due to statement timeout")
        return real(db, room, actor)
    monkeypatch.setattr(R, "_erase", failing)
    assert R.erase_due(_pass(w, later)).deleted == 1               # the held one and the failing one are passed
    with w.factory() as db:
        assert [db.get(m.Room, r).state for r in (w.rid, second, third)] == [R.CLOSED, R.CLOSED, R.ERASED]
    assert removed == [others[1]]
    monkeypatch.setattr(R, "_erase", real)
    assert R.erase_due(_pass(w, later)).deleted == 1 and removed == [others[1], others[0]]


def test_a_deleted_room_takes_its_vaults_folders_with_it(deal, monkeypatch):
    from app.services.vault_service import VaultService
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    _close(w)
    removed = []
    monkeypatch.setattr(VaultService, "remove_vault_dir", lambda self, vault_id: removed.append(vault_id))
    with w.factory() as db:
        R.delete_room(db, _me(db, w.ada), w.rid)
    assert removed == [vid]


def test_a_room_is_deleted_only_closed_and_only_by_its_admins(deal):
    w = deal
    vid = _vault_of(w, w.rid, w.ada)
    with w.factory() as db:
        assert _status(R.delete_room, db, _me(db, w.ada), w.rid) == (409, R.CLOSE_FIRST)
    _close(w)
    with w.factory() as db:
        assert _status(R.delete_room, db, _me(db, w.bob), w.rid)[0] == 403
        assert _status(R.delete_room, db, _me(db, w.eve), w.rid) == (404, R.NOT_FOUND)
        R.delete_room(db, _me(db, w.ada), w.rid)
    with w.factory() as db:
        assert db.get(m.Room, w.rid).state == R.ERASED and db.get(m.Vault, vid) is None


def test_only_an_open_room_keeps_its_only_admin_from_being_made_an_account_from_outside(deal):
    """A closed room changes nothing more (a vault administrator takes it over), an erased one holds nothing: neither
    may block a role change for good, nor a single sign-on sign-in that sets it."""
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    _close(w)
    with w.factory() as db:
        assert R.left_without_admin(db, _me(db, w.ada)) == []
        R.delete_room(db, _me(db, w.ada), w.rid)
    with w.factory() as db:
        assert R.left_without_admin(db, _me(db, w.ada)) == []
        api._set_role(db, _me(db, w.ada), m.RoleEnum.EXTERNAL, actor=_me(db, w.bob))
        db.commit()
    with w.factory() as db:                                     # the erased room's record keeps who ran it
        assert R.membership(db, w.rid, w.ada).room_role == R.ADMIN


def test_a_closed_rooms_admin_made_external_stays_its_admin_on_the_record(deal):
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    _close(w)
    with w.factory() as db:
        api._set_role(db, _me(db, w.ada), m.RoleEnum.EXTERNAL, actor=_me(db, w.bob))
        db.commit()
    with w.factory() as db:
        assert R.membership(db, w.rid, w.ada).room_role == R.ADMIN
        assert _status(R.find, db, _me(db, w.ada), w.rid) == (404, R.NOT_FOUND)    # from outside: closed to them


def test_single_sign_on_follows_the_provider_even_for_a_rooms_only_admin(deal):
    """The provider decides a role from outside: _set_role is told not to keep room admins, and the rooms left with
    no admin are named for the vault's administrators (app/services/sso_groups.py)."""
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = deal
    with w.factory() as db:
        api._set_role(db, _me(db, w.ada), m.RoleEnum.EXTERNAL, actor=None, keep_room_admins=False)
        db.commit()
    import inspect
    from app.services import sso_groups
    src = inspect.getsource(sso_groups)
    assert src.count("keep_room_admins=False") == 2 and src.count("applied.rooms_left = _rooms_left(db, user)") == 2


def _aged(w, *uids, days=30):
    """Make these accounts ``days`` old: a room is handed only to an account at least 14 days old."""
    from datetime import timedelta
    with w.factory() as db:
        for uid in uids:
            db.get(m.User, uid).created_at = datetime.utcnow() - timedelta(days=days)
        db.commit()


def test_a_vault_administrator_hands_a_room_over_and_reads_nothing_of_it(deal, monkeypatch):
    """Handing a room over makes one of the vault's own people its admin, said in its General channel with the new
    admin named. The administrator does not join it, so they read nothing of it: reading a room is a compliance case
    that names it. Not to themselves (told so), not to someone from outside, a temporary administrator, an inactive
    account, no account, nor to one of its admins already. Mutations: the administrator put in the room, the check of
    who it goes to dropped: caught."""
    from app.core import admin_power
    from test_run_admins import _by_hand
    w = deal
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    cara = _person(w, "cara", email="cara@vault.example")
    _aged(w, cara, w.bob, w.ada)
    temporary = _by_hand(w, "cd" * 16)
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    with w.factory() as db:
        assert _status(R.overview, db, _me(db, w.bob)) == (403, "Only the vault's administrators may do that.")
        assert _status(R.hand_over, db, _me(db, w.bob), w.rid, cara)[0] == 403
        assert _status(R.hand_over_people, db, _me(db, w.bob), w.rid)[0] == 403
        listed = R.overview(db, _me(db, sam))
        assert [(r["name"], [a["username"] for a in r["admins"]], r["members"], r["guests"]) for r in listed] == [
            ("Deal room", ["ada"], 3, 1)]
        assert set(listed[0]) >= {"state", "created_at", "closed_at", "erased_at", "retention_days"}
        assert _status(R.hand_over, db, _me(db, sam), w.rid, sam) == (403, R.HAND_OVER_TO_SELF)
        assert "compliance case" in R.HAND_OVER_TO_SELF
        for nobody in (w.eve, w.olga, w.sid, temporary, uuid.uuid4()):
            assert _status(R.hand_over, db, _me(db, sam), w.rid, nobody) == (400, R.HAND_OVER_TO_WHOM), nobody
        assert _status(R.hand_over, db, _me(db, sam), w.rid, w.ada) == (409, R.ALREADY_ITS_ADMIN)
        # Whom the page offers: the vault's own active people, not the administrator, not its admins, by the start of
        # a username or address; a wildcard typed finds nobody. Not whether each is in the room: the administrators
        # see how many are, never who.
        listed = R.hand_over_people(db, _me(db, sam), w.rid)
        people = listed["people"]
        assert [p["username"] for p in people] == ["bob", "cara"]
        assert {key for p in people for key in p} == {"id", "username", "email"}
        assert [p["username"] for p in R.hand_over_people(db, _me(db, sam), w.rid, "CA")["people"]] == ["cara"]
        assert [p["username"] for p in R.hand_over_people(db, _me(db, sam), w.rid, "bob@vault")["people"]] == ["bob"]
        for wild in ("%", "_ara"):
            assert R.hand_over_people(db, _me(db, sam), w.rid, wild) == {"people": [], "cut_short": False}
        room, target, before = R.hand_over(db, _me(db, sam), w.rid, cara)
        assert (room.id, target.id, before) == (w.rid, cara, None)
    assert _role(w, w.rid, cara) == (R.ADMIN, False)
    assert _seat(w, w.general, cara) is not None
    assert _role(w, w.rid, sam) is None and _seat(w, w.general, sam) is None
    with w.factory() as db:
        assert _status(R.find, db, _me(db, sam), w.rid) == (404, R.NOT_FOUND)     # the administrator reads nothing
        assert _chat_status(chat.page, db, _me(db, sam), w.general)[0] == 404
        lines = [msg["system"] for msg in chat.page(db, _me(db, cara), w.general)["messages"] if msg["kind"] == "system"]
        assert lines[-1]["event"] == "room_handed_over" and lines[-1]["actor"] == str(sam)
        assert [(t["id"], t["username"]) for t in lines[-1]["targets"]] == [(str(cara), "cara")]
        # Someone in the room already becomes its admin from the role they had.
        assert R.hand_over(db, _me(db, sam), w.rid, w.bob)[2] == R.MEMBER
    assert _role(w, w.rid, w.bob) == (R.ADMIN, False) and _role(w, w.rid, sam) is None
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: False)
    erin = _person(w, "erin2", email="erin2@vault.example")
    _aged(w, erin)
    with w.factory() as db:                                        # not where administration is not served
        assert _status(R.hand_over, db, _me(db, sam), w.rid, erin)[0] == 403
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    _close(w)
    with w.factory() as db:              # a closed room is not handed over: it is read through a compliance case
        for step in (lambda: R.hand_over(db, _me(db, sam), w.rid, erin),
                     lambda: R.may_hand_over(db, _me(db, sam), w.rid, erin),
                     lambda: R.hand_over_people(db, _me(db, sam), w.rid)):
            assert _status(step) == (409, R.HAND_OVER_CLOSED)
        assert R.membership(db, w.rid, erin) is None
        R.delete_room(db, _me(db, w.ada), w.rid)
        assert _status(R.hand_over, db, _me(db, sam), w.rid, w.bob) == (404, R.NOT_FOUND)
        assert _status(R.hand_over_people, db, _me(db, sam), w.rid) == (404, R.NOT_FOUND)
        assert R.overview(db, _me(db, sam))[0]["state"] == R.ERASED


def test_the_administrators_list_of_rooms_takes_the_same_statements_however_many_rooms_there_are(deal, monkeypatch):
    """Every room's admins, how many are in it, how many of them are from outside and what its files take are read
    for all the rooms at once: the list takes as many statements for three rooms as for one, and each room has its
    own figures. Mutation: a statement per room: caught."""
    import sqlalchemy as sa
    from app.core import admin_power
    w = deal
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    _stores(w, _vault_of(w, w.rid, w.ada), 5 * GB)
    statements = []

    def counted():
        listen = (lambda *a, **k: statements.append(1))
        sa.event.listen(w.engine, "before_cursor_execute", listen)
        try:
            with w.factory() as db:
                listed = R.overview(db, _me(db, sam))
        finally:
            sa.event.remove(w.engine, "before_cursor_execute", listen)
        count = len(statements)
        del statements[:]
        return count, {r["name"]: (sorted(a["username"] for a in r["admins"]), r["members"], r["guests"],
                                   r["storage_used"]) for r in listed}
    one, listed = counted()
    assert listed == {"Deal room": (["ada"], 3, 1, 5 * GB)}
    second = _room(w, w.bob, name="Second")
    _add(w, second, w.bob, w.ada, R.ADMIN)
    _stores(w, _vault_of(w, second, w.bob, name="Second papers"), GB)
    _room(w, w.ada, name="Third")
    three, listed = counted()
    assert three == one
    assert listed == {"Deal room": (["ada"], 3, 1, 5 * GB), "Second": (["ada", "bob"], 2, 0, GB),
                      "Third": (["ada"], 1, 0, 0)}


def test_a_room_is_handed_only_to_someone_the_administrator_could_not_sign_in_as(deal, monkeypatch):
    """Whoever a room goes to reads everything in it, so the administrator who hands it over must not be able to sign in
    as them: not an administrator, nor someone holding or proposed for the auditor right; not an account an
    administrator locked; not an account made in the last 14 days, whoever made it (an administrator who was deleted or
    demoted since, a sign-up, a provider's first sign-in); not one whose password someone else set, unless the account
    signs in only through a provider (a password nobody can type alone is not enough), or did until less than 14 days
    ago (the person set their own, or it was taken back at a promotion); not one for which a reset link someone else
    made is open (also one from before links recorded that); not one whose sign-in someone else changed in the last 14
    days (its address, its password); not one to which a provider's identity was linked in the last 14 days other than
    by the person (by address, by an administrator); not one with a change to its sign-in waiting for approval. Each is
    refused before anything changes, and none is among the people the page offers. Taken: an account the administrator
    made, 30 days old, with a password of its own; one that signs in only through a provider; one a step past each rule
    (a link expired, used, or asked for by the person, or from before links recorded who made them, made by the person;
    a password of its own for 15 days, or for 14 days and five minutes; a password taken back 15 days ago, or only an
    audit row saying so, which the rule does not read; an identity linked 15 days ago, or by the person; a held change
    expired, or denied). Mutations: each rule dropped, the 14 days shortened, an account of unknown age let through, the
    provider's exception dropped or widened to any password nobody can type, a used or expired link counted, a link the
    person asked for counted, a link the person made counted, an expired or decided request counted, the end of a
    password someone else set read as at most 14 days or not read: caught."""
    from datetime import timedelta
    from app.core import admin_power, password_origin
    w = deal
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    now = datetime.utcnow()
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    zed = _person(w, "zed", role=m.RoleEnum.ADMIN, email="zed@vault.example")
    hal = _person(w, "hal", role=m.RoleEnum.ADMIN, email="hal@vault.example")     # an administrator sam made
    with w.factory() as db:
        db.add(m.AdminGrant(user_id=hal, granted_by_id=sam, granted_by_name="sam", granted_at=now, lineage=[str(sam)]))
        db.commit()

    def person(name, days=30, nobody_knows=False, **columns):
        uid = _person(w, name, email=f"{name}@vault.example")
        with w.factory() as db:
            user = db.get(m.User, uid)
            user.created_at = None if days is None else now - timedelta(days=days)
            for key, value in columns.items():
                setattr(user, key, value)
            if nobody_knows:                       # made at a provider's first sign-in: a password nobody can type
                password_origin.set_by_other(user, None)
                password_origin.mark_nobody_knows(user)
            db.commit()
        return uid

    def changed(uid, days_ago, kind="email"):
        with w.factory() as db:
            db.add(m.CredentialChange(target_user_id=uid, kind=kind, status="made", requested_by_id=zed,
                                      requested_by_name="zed", requested_at=now - timedelta(days=days_ago),
                                      applied_at=now - timedelta(days=days_ago)))
            db.commit()
        return uid

    def link(uid, by=None, made_by_other=True, minutes=30, used=False):
        """A password reset link for ``uid``, made by ``by`` (None: the person, or the host operator; "self": the
        account itself, as recorded by links from before they said whether someone else made them)."""
        with w.factory() as db:
            db.add(m.PasswordResetToken(user_id=uid, token_prefix=secrets.token_hex(4),
                                        token_hash=secrets.token_hex(32), created_by=uid if by == "self" else by,
                                        made_by_other=made_by_other,
                                        expires_at=now + timedelta(minutes=minutes),
                                        consumed_at=now - timedelta(minutes=1) if used else None))
            db.commit()
        return uid

    provider = _sso_provider(w)

    def linked(uid, days_ago, by="email"):
        """An identity at the provider linked to ``uid`` ``days_ago``, ``by`` (the person: "self")."""
        with w.factory() as db:
            db.add(m.ExternalIdentity(user_id=uid, provider_id=provider, issuer="https://idp.example",
                                      subject=f"sub-{uid}", subject_source="oidc:sub", linked_by=by,
                                      linked_at=now - timedelta(days=days_ago)))
            db.commit()
        return uid

    def held(uid, days_left=6, status="held"):
        """A change to ``uid``'s password that zed asked for, held for another administrator's approval."""
        with w.factory() as db:
            db.add(m.CredentialChange(target_user_id=uid, kind="password", status=status, requested_by_id=zed,
                                      requested_by_name="zed", requested_at=now - timedelta(days=1),
                                      expires_at=now + timedelta(days=days_left)))
            db.commit()
        return uid

    def ended(uid, days_ago, minutes=0):
        """A password someone else set for ``uid``, replaced by one of their own ``days_ago`` (and ``minutes``)."""
        with w.factory() as db:
            db.get(m.User, uid).password_set_by_other_ended_at = now - timedelta(days=days_ago, minutes=minutes)
            db.commit()
        return uid

    def taken_back(uid, days_ago, row_only=False):
        """``uid``'s password taken back when zed made them an administrator, ``days_ago``, as the account keeps it
        (``row_only``: only the audit row of it, which the rule does not read)."""
        with w.factory() as db:
            if row_only:
                db.add(m.AuditLog(action="password_reset_at_promotion", status="success", user_id=zed,
                                  resource_type="user", resource_id=str(uid), timestamp=now - timedelta(days=days_ago)))
            else:
                password_origin.taken_back(db.get(m.User, uid), now - timedelta(days=days_ago))
            db.commit()
        return uid
    # Made through hal, who is then deleted (the account keeps no maker) or demoted (no grant left): still too new.
    by_deleted = person("dora", days=2, created_by=None)
    by_demoted = person("dex", days=5, created_by=hal)
    with w.factory() as db:
        db.get(m.User, hal).role = m.RoleEnum.USER
        db.query(m.AdminGrant).filter(m.AdminGrant.user_id == hal).delete()
        db.commit()
    refused = {
        zed: R.HAND_OVER_PRIVILEGED,
        person("aud"): R.HAND_OVER_PRIVILEGED,
        person("lou", is_locked=True, locked_until=None): R.HAND_OVER_LOCKED,
        by_deleted: R.HAND_OVER_NEW_ACCOUNT,
        by_demoted: R.HAND_OVER_NEW_ACCOUNT,
        person("sue", days=1, created_by=None): R.HAND_OVER_NEW_ACCOUNT,                  # a sign-up
        person("pip", days=1, nobody_knows=True): R.HAND_OVER_NEW_ACCOUNT,               # a provider's first sign-in
        person("ned", days=13, created_by=sam): R.HAND_OVER_NEW_ACCOUNT,
        person("nul", days=None): R.HAND_OVER_UNKNOWN_AGE,                                # of unknown age
        person("pam", password_set_by_other_at=now): R.HAND_OVER_PASSWORD_NOT_OWN,
        person("tak", nobody_knows=True): R.HAND_OVER_PASSWORD_NOT_OWN,        # nobody can type it, no provider
        ended(person("mae"), 3): R.HAND_OVER_PASSWORD_LATELY_OWN,
        ended(person("meg"), 13): R.HAND_OVER_PASSWORD_LATELY_OWN,
        ended(person("mev"), 14, minutes=-5): R.HAND_OVER_PASSWORD_LATELY_OWN,       # 14 days less five minutes
        link(person("lin"), zed): R.HAND_OVER_OPEN_LINK,
        link(person("lio"), zed, made_by_other=None): R.HAND_OVER_OPEN_LINK,  # from before links recorded it
        changed(person("ric"), 3): R.HAND_OVER_RECENT_CHANGE,
        changed(person("rue"), 13, kind="password"): R.HAND_OVER_RECENT_CHANGE,
        # Since made to sign in only through a provider: the password someone else set no longer refuses it.
        taken_back(person("tbk", nobody_knows=True, sso_only=True), 13): R.HAND_OVER_PASSWORD_LATELY_OWN,
        linked(person("lem"), 3): R.HAND_OVER_RECENT_LINK,                      # by a verified address
        linked(person("lad"), 13, by="admin"): R.HAND_OVER_RECENT_LINK,
        held(person("hel")): R.HAND_OVER_HELD_CHANGE,
    }
    with w.factory() as db:
        aud = db.query(m.User).filter(m.User.username == "aud").one()
        db.add(m.AuditorGrant(user_id=aud.id, username_at_grant="aud", status="proposed", proposed_by=zed,
                              proposed_by_username="zed", proposed_at=now))
        db.commit()
    taken = [person("auto", is_locked=True, locked_until=now + timedelta(minutes=5)), changed(person("old"), 15),
             person("mo", created_by=sam), person("max", days=15, created_by=hal),
             person("sso", nobody_knows=True, sso_only=True), person("kid", created_by=zed),
             link(person("lix"), zed, minutes=-1), link(person("liu"), zed, used=True),
             link(person("lis"), made_by_other=False), link(person("lit"), made_by_other=None),
             link(person("liw"), "self", made_by_other=None), ended(person("mew"), 14, minutes=5),
             ended(person("mel"), 15), taken_back(person("tbo", nobody_knows=True, sso_only=True), 15),
             taken_back(person("tba"), 3, row_only=True), linked(person("leo"), 15),
             linked(person("les"), 3, by="self"), held(person("hex"), days_left=-1),
             held(person("hed"), status="denied")]
    with w.factory() as db:
        assert password_origin.is_set_by_other(db.query(m.User).filter(m.User.username == "sso").one())
        for uid, why in refused.items():
            assert _status(R.hand_over, db, _me(db, sam), w.rid, uid) == (400, why), why
            assert _status(R.may_hand_over, db, _me(db, sam), w.rid, uid) == (400, why), why
        offered = {uuid.UUID(p["id"]) for p in R.hand_over_people(db, _me(db, sam), w.rid)["people"]}
        assert offered & set(refused) == set() and set(taken) <= offered, offered
        for uid in taken:
            R.hand_over(db, _me(db, sam), w.rid, uid)
    for uid in refused:
        assert _role(w, w.rid, uid) is None
    for uid in taken:
        assert _role(w, w.rid, uid) == (R.ADMIN, False)


def test_someone_made_an_administrator_and_at_once_made_one_no_more_is_not_handed_a_room(deal, monkeypatch):
    """pam's password was set by sam. Where no email can go, sam makes pam an administrator (her password is taken
    back, and he is handed the link that chooses her next one) and at once makes her one no more. Her password is now
    one nobody can type, but she does not sign in only through a provider: the hand-over, its check and the picker
    refuse her. sam then uses the link and, signed in as pam, changes the password again, so that it counts as her
    own: she is still refused, for the 14 days after that change. Mutations: the provider's exception widened to any
    password nobody can type: caught."""
    import importlib
    from datetime import timedelta
    from types import SimpleNamespace
    from _async_run import run_coroutine
    from app.api import user_management_api as um
    from app.core import admin_power, password_origin, password_reset
    from app.core import rate_limiter
    from app.core.security import hash_password
    api = importlib.import_module("app.api.api_server")
    w = deal
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    for name in ("_notify_users", "_notify_credential_change", "_announce_admin_granted", "_announce_lost_standing",
                 "_notify_account_status_changes", "_fire_action_email", "_enforce_step_up", "_revoke_sessions"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_user_cap", lambda db, **kw: None)
    monkeypatch.setattr(api, "_smtp_configured", lambda db: False)              # no email can go
    monkeypatch.setattr(api, "_reset_pepper", lambda: "r" * 48 + ":password_reset")
    monkeypatch.setattr(password_reset, "pepper_ok", lambda pepper: True)
    monkeypatch.setattr(api, "_validate_password_policy", lambda db, pw: None)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    for module in (api, um):
        monkeypatch.setattr(module, "removes_last_admin", lambda db, target: False)
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.44"), base_url="https://vault.example/")
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    pam = _person(w, "pam", email="pam@vault.example")
    _aged(w, sam, pam)
    with w.factory() as db:
        user = db.get(m.User, pam)
        user.password_hash = hash_password("Set-By-Sam-1!")
        password_origin.set_by_other(user, sam, datetime.utcnow() - timedelta(days=30))
        db.commit()

    def role(new):
        with w.factory() as db:
            return run_coroutine(um.change_user_role(user_id=pam, request=um.ChangeRoleRequest(new_role=new),
                                                     current_user=_me(db, sam), db=db, http_request=request))

    def refused(why):
        with w.factory() as db:
            assert _status(R.hand_over, db, _me(db, sam), w.rid, pam) == (400, why)
            assert _status(R.may_hand_over, db, _me(db, sam), w.rid, pam) == (400, why)
            assert str(pam) not in {p["id"] for p in R.hand_over_people(db, _me(db, sam), w.rid)["people"]}
            assert R.membership(db, w.rid, pam) is None
    link = role(m.RoleEnum.ADMIN).promotion_password_reset["reset_link"]
    assert link and "reset=" in link                                     # sam holds the link to her next password
    role(m.RoleEnum.USER)
    with w.factory() as db:
        user = db.get(m.User, pam)
        assert password_origin.nobody_knows(user) and password_origin.is_set_by_other(user) and not user.sso_only
    refused(R.HAND_OVER_PASSWORD_NOT_OWN)
    with w.factory() as db:
        assert run_coroutine(api.do_reset(token=link.split("reset=", 1)[1], request=request, db=db,
                                          body=api.ResetPasswordRequest(new_password="Chosen-By-Sam-2!"))) == {
            "ok": True}
    refused(R.HAND_OVER_PASSWORD_NOT_OWN)                                # the link sam made set it: his
    with w.factory() as db:
        run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password="Chosen-By-Sam-2!",
                                                                 new_password="Changed-As-Pam-3!"),
                                             request=request, current_user=_me(db, pam), db=db))
    with w.factory() as db:
        assert not password_origin.is_set_by_other(db.get(m.User, pam))  # the record now says her own
    refused(R.HAND_OVER_PASSWORD_LATELY_OWN)


def test_a_password_taken_back_at_a_promotion_holds_the_account_14_days_without_its_audit_row(deal, monkeypatch):
    """pam's password was set by sam. Where no email can go, sam makes pam an administrator (her password is taken
    back, and he is handed the link that chooses her next one) and at once makes her one no more; she is then made to
    sign in only through a provider, so the password someone else set no longer refuses her. The audit row of the
    take-back is deleted (retention may delete it after a day): the account keeps the take-back, and for the 14 days
    after it the hand-over, its check and the picker refuse her; 15 days on she is taken. Mutations: the take-back not
    kept on the account: caught."""
    import importlib
    from datetime import timedelta
    from types import SimpleNamespace
    from _async_run import run_coroutine
    from app.api import user_management_api as um
    from app.core import admin_power, password_origin, password_reset
    from app.core import credential_changes as cc
    from app.core import rate_limiter
    from app.core.security import hash_password
    api = importlib.import_module("app.api.api_server")
    w = deal
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    for name in ("_notify_users", "_notify_credential_change", "_announce_admin_granted", "_announce_lost_standing",
                 "_notify_account_status_changes", "_fire_action_email", "_enforce_step_up", "_revoke_sessions"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_user_cap", lambda db, **kw: None)
    monkeypatch.setattr(api, "_smtp_configured", lambda db: False)              # no email can go
    monkeypatch.setattr(api, "_reset_pepper", lambda: "r" * 48 + ":password_reset")
    monkeypatch.setattr(password_reset, "pepper_ok", lambda pepper: True)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    for module in (api, um):
        monkeypatch.setattr(module, "removes_last_admin", lambda db, target: False)
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.46"), base_url="https://vault.example/")
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    pam = _person(w, "pam", email="pam@vault.example")
    _aged(w, sam, pam)
    with w.factory() as db:
        user = db.get(m.User, pam)
        user.password_hash = hash_password("Set-By-Sam-1!")
        password_origin.set_by_other(user, sam, datetime.utcnow() - timedelta(days=30))
        db.commit()
    for new in (m.RoleEnum.ADMIN, m.RoleEnum.USER):
        with w.factory() as db:
            run_coroutine(um.change_user_role(user_id=pam, request=um.ChangeRoleRequest(new_role=new),
                                              current_user=_me(db, sam), db=db, http_request=request))
    start = cc.utcnow()
    with w.factory() as db:
        assert db.query(m.AuditLog).filter(m.AuditLog.action == "password_reset_at_promotion").delete() == 1
        db.get(m.User, pam).sso_only = True        # its password is already one nobody can type
        db.commit()
        assert R._signs_in_only_through_a_provider(db.get(m.User, pam))

    def refused():
        with w.factory() as db:
            for call in (R.hand_over, R.may_hand_over):
                assert _status(call, db, _me(db, sam), w.rid, pam) == (400, R.HAND_OVER_PASSWORD_LATELY_OWN)
            assert str(pam) not in {p["id"] for p in R.hand_over_people(db, _me(db, sam), w.rid)["people"]}
            assert R.membership(db, w.rid, pam) is None
    refused()
    monkeypatch.setattr(cc, "utcnow", lambda: start + timedelta(days=13))
    refused()
    monkeypatch.setattr(cc, "utcnow", lambda: start + timedelta(days=15))
    with w.factory() as db:
        R.hand_over(db, _me(db, sam), w.rid, pam)
    assert _role(w, w.rid, pam) == (R.ADMIN, False)


def test_a_password_someone_else_set_counts_as_the_persons_only_14_days_after_they_change_it(deal, monkeypatch):
    """sam made pam 30 days ago with a password he chose. He signs in as pam and changes it: it now counts as her own
    (whoever is signed in as her could have changed it), but for the 14 days after the change the hand-over, its check
    and the picker refuse her; 13 days on still, 15 days on she is taken. bea changed a password of her own the same
    day: she is offered. Mutations: the end not recorded, recorded on any change of one's own password, not read, the
    14 days shortened: caught."""
    import importlib
    from datetime import timedelta
    from types import SimpleNamespace
    from _async_run import run_coroutine
    from app.core import admin_power, password_origin, rate_limiter
    from app.core import credential_changes as cc
    from app.core.security import hash_password
    api = importlib.import_module("app.api.api_server")
    w = deal
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    for name in ("_notify_users", "_notify_credential_change", "_fire_action_email", "_enforce_step_up",
                 "_revoke_sessions"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_validate_password_policy", lambda db, pw: None)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.45"), base_url="https://vault.example/")
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    pam = _person(w, "pam", email="pam@vault.example")
    bea = _person(w, "bea", email="bea@vault.example")
    _aged(w, sam, pam, bea)
    with w.factory() as db:
        for uid, word in ((pam, "Set-By-Sam-1!"), (bea, "Her-Own-1!")):
            db.get(m.User, uid).password_hash = hash_password(word)
        password_origin.set_by_other(db.get(m.User, pam), sam, datetime.utcnow() - timedelta(days=30))
        db.commit()
    for uid, old, new in ((pam, "Set-By-Sam-1!", "Changed-As-Pam-2!"), (bea, "Her-Own-1!", "Her-Own-2!")):
        with w.factory() as db:
            run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password=old, new_password=new),
                                                 request=request, current_user=_me(db, uid), db=db))
    start = cc.utcnow()

    def days_on(days):
        monkeypatch.setattr(cc, "utcnow", lambda: start + timedelta(days=days))

    def refused():
        with w.factory() as db:
            for call in (R.hand_over, R.may_hand_over):
                assert _status(call, db, _me(db, sam), w.rid, pam) == (400, R.HAND_OVER_PASSWORD_LATELY_OWN)
            offered = {p["id"] for p in R.hand_over_people(db, _me(db, sam), w.rid)["people"]}
            assert str(pam) not in offered and str(bea) in offered
            assert R.membership(db, w.rid, pam) is None
    with w.factory() as db:
        assert not password_origin.is_set_by_other(db.get(m.User, pam))      # her own, for every other rule
    refused()
    days_on(13)
    refused()
    days_on(15)
    with w.factory() as db:
        R.hand_over(db, _me(db, sam), w.rid, pam)
    assert _role(w, w.rid, pam) == (R.ADMIN, False)


def test_an_account_a_provider_made_waits_14_days_after_its_first_password_of_its_own(deal, monkeypatch):
    """pam was made at her first sign-in through a provider: her password is one nobody knows, recorded as one she did
    not set, and she signs in only through the provider, so she is offered. The provider stops being her only way in,
    and she sets a password of her own through a reset link she asked for: for the 14 days after that the hand-over,
    its check and the picker refuse her, saying her password was one someone else set or one nobody knew (nobody set
    it); 15 days on she is taken. Mutations: no end recorded when the password replaced had no setter: caught."""
    import importlib
    from datetime import timedelta
    from types import SimpleNamespace
    from _async_run import run_coroutine
    from app.core import admin_power, password_origin, password_reset, rate_limiter
    from app.core import credential_changes as cc
    from app.core.sso_only import a_password_nobody_knows
    from app.services import sso_sign_in
    api = importlib.import_module("app.api.api_server")
    w = deal
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    for name in ("_notify_users", "_notify_credential_change", "_fire_action_email", "_revoke_sessions"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_reset_pepper", lambda: "r" * 48 + ":password_reset")
    monkeypatch.setattr(password_reset, "pepper_ok", lambda pepper: True)
    monkeypatch.setattr(api, "_validate_password_policy", lambda db, pw: None)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.47"), base_url="https://vault.example/")
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    pam = _person(w, "pam", email="pam@vault.example")
    _aged(w, sam, pam)
    with w.factory() as db:
        user = db.get(m.User, pam)
        user.password_hash = a_password_nobody_knows()
        sso_sign_in._password_is_nobodys(user, datetime.utcnow() - timedelta(days=30))
        user.sso_only = True
        db.commit()
    with w.factory() as db:
        assert password_origin.is_set_by_other(db.get(m.User, pam)) and db.get(m.User, pam).password_set_by is None
        R.may_hand_over(db, _me(db, sam), w.rid, pam)
        assert str(pam) in {p["id"] for p in R.hand_over_people(db, _me(db, sam), w.rid)["people"]}
    with w.factory() as db:
        user = db.get(m.User, pam)
        user.sso_only = False                                           # a password may now be set
        token = api._add_reset_token(db, user, created_by_id=None, made_by_other=False,
                                     expires_at=datetime.utcnow() + timedelta(minutes=30))
        db.commit()
    with w.factory() as db:
        assert run_coroutine(api.do_reset(token=token, request=request, db=db,
                                          body=api.ResetPasswordRequest(new_password="Her-Own-1!"))) == {"ok": True}
    start = cc.utcnow()
    with w.factory() as db:
        user = db.get(m.User, pam)
        assert not password_origin.is_set_by_other(user) and not password_origin.nobody_knows(user)

    def refused():
        with w.factory() as db:
            for call in (R.hand_over, R.may_hand_over):
                assert _status(call, db, _me(db, sam), w.rid, pam) == (400, R.HAND_OVER_PASSWORD_LATELY_OWN)
            assert str(pam) not in {p["id"] for p in R.hand_over_people(db, _me(db, sam), w.rid)["people"]}
            assert R.membership(db, w.rid, pam) is None
    refused()
    assert "or one nobody knew" in R.HAND_OVER_PASSWORD_LATELY_OWN
    monkeypatch.setattr(cc, "utcnow", lambda: start + timedelta(days=13))
    refused()
    monkeypatch.setattr(cc, "utcnow", lambda: start + timedelta(days=15))
    with w.factory() as db:
        R.hand_over(db, _me(db, sam), w.rid, pam)
    assert _role(w, w.rid, pam) == (R.ADMIN, False)


def test_the_hand_over_picker_reads_on_past_people_it_leaves_out_and_says_why(deal, monkeypatch):
    """The picker reads a page at a time until it has enough people, so the people it may not list (here accounts
    too new) never hide those it may; it says when it left people out. It stops after a set number read: when
    accounts were still unread and it had not listed enough, it says the search stopped short (not when it stopped
    exactly at the end, nor when the list was full). The route charges each look-up and gives the lines the page
    shows. Mutations: one page only, no limit on how many are read, the left-out flag never set, the cut-short flag
    never set, set whenever the cap is reached or set with a full list, the route not charged, a line not given:
    caught."""
    from app.api import rooms_router as routes
    from app.core import admin_power
    w = deal
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    monkeypatch.setattr(R, "HAND_OVER_LISTED", 2)
    monkeypatch.setattr(R, "HAND_OVER_PAGE", 3)
    monkeypatch.setattr(R, "HAND_OVER_SCANNED", 30)
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    for n in range(12):                                     # ahead of everyone else by name, and too new
        _person(w, f"a{n:02}", email=f"a{n:02}@vault.example")
    wanted = [_person(w, name, email=f"{name}@vault.example") for name in ("zz1", "zz2", "zz3")]
    _aged(w, *wanted)
    with w.factory() as db:
        listed = R.hand_over_people(db, _me(db, sam), w.rid)
        assert [p["username"] for p in listed["people"]] == ["zz1", "zz2"]
        assert listed["cut_short"] is False
        assert R.hand_over_people(db, _me(db, sam), w.rid, "zz") == {
            "people": [{"id": str(wanted[0]), "username": "zz1", "email": "zz1@vault.example"},
                       {"id": str(wanted[1]), "username": "zz2", "email": "zz2@vault.example"}],
            "cut_short": False}
        assert R.hand_over_people(db, _me(db, sam), w.rid, "a0") == {"people": [], "cut_short": False}
    monkeypatch.setattr(R, "HAND_OVER_SCANNED", 6)          # stopped before it reached anyone it may list
    with w.factory() as db:
        assert R.hand_over_people(db, _me(db, sam), w.rid) == {"people": [], "cut_short": True}
    for cap, short in ((9, True), (10, False)):             # "a0" matches ten: one still unread, or none
        monkeypatch.setattr(R, "HAND_OVER_SCANNED", cap)
        with w.factory() as db:
            assert R.hand_over_people(db, _me(db, sam), w.rid, "a0")["cut_short"] is short, cap
    monkeypatch.setattr(R, "HAND_OVER_SCANNED", 15)         # stopped at the cap with the list full: not short
    with w.factory() as db:
        listed = R.hand_over_people(db, _me(db, sam), w.rid)
        assert [p["username"] for p in listed["people"]] == ["zz1", "zz2"] and listed["cut_short"] is False
    charged = []
    monkeypatch.setattr(routes, "_charge", lambda user, limits: charged.append((user.id, limits)))
    monkeypatch.setattr(R, "HAND_OVER_SCANNED", 30)
    with w.factory() as db:
        answer = routes.hand_over_people(str(w.rid), "zz", current_user=_me(db, sam), db=db)
    assert answer["who"] == R.HAND_OVER_WHO == "People whose account you could get into yourself are left out."
    assert answer["missing"] == list(R.HAND_OVER_MISSING) and len(answer["people"]) == 2
    assert answer["narrow"] == R.HAND_OVER_NARROW and answer["cut_short"] is False
    assert "type more of a name" in R.HAND_OVER_NARROW
    assert charged == [(sam, R.CHANGE_LIMIT)]
    # Its reasons are the rule's: changes by anyone else (not only an administrator), and those the picker never reads:
    # administrators, inactive accounts, accounts from outside and the room's own admins. None names a person.
    most, age, password, sign_in, waiting, others = R.HAND_OVER_MISSING
    assert "At most 20 people are listed" in most and "is not recorded" in age
    assert "less than 14 days old" in age and "less than 14 days ago" in password
    assert "Someone else set their password" in password and "Someone else changed their sign-in" in sign_in
    assert "linked it to a provider" in sign_in and "reset link someone else made" in waiting
    assert "waits for approval" in waiting
    for kind in ("administrator", "auditor", "locked", "inactive", "from outside", "already an admin of this room"):
        assert kind in others, kind
    assert "Until less than 14 days ago" in R.HAND_OVER_PASSWORD_LATELY_OWN
    # A password nobody knew (an account a provider made) ends the same way: the text does not say someone set it.
    assert "one someone else set or one nobody knew" in R.HAND_OVER_PASSWORD_LATELY_OWN
    # And the accounts the upgrade holds after any change of their own, or from the upgrade itself, are told why.
    assert "or may have, in the 14 days before this vault's upgrade to 0.40.0" in R.HAND_OVER_PASSWORD_LATELY_OWN
    assert "is not recorded" in R.HAND_OVER_UNKNOWN_AGE and "wait" not in R.HAND_OVER_UNKNOWN_AGE


def test_a_line_written_when_an_administrator_took_a_room_over_still_reads(deal):
    """Before the hand-over an administrator made themselves a room's admin: the line that wrote in its General channel,
    and its audit row, still read as they did. Both rows record a vault administrator's power over a room, the control
    on it: they are administration rows, which the size cap never deletes and the administration minimum keeps.
    Mutations: either in the chat category, which retention can delete after a day: caught."""
    from app.core import audit_catalog, audit_retention
    w = deal
    with w.factory() as db:
        R._general_line(db, w.rid, _me(db, w.ada), "room_taken_over", ())
        db.commit()
        lines = [msg["system"] for msg in chat.page(db, _me(db, w.bob), w.general)["messages"] if msg["kind"] == "system"]
        assert lines[-1]["event"] == "room_taken_over" and lines[-1]["actor_name"] == "ada"
    old = audit_catalog.lookup("room_taken_over")
    assert (old.label, old.severity) == ("Administrator made themselves a secure room's admin", "warning")
    new = audit_catalog.lookup("room_handed_over")
    assert (new.category, new.severity) == (old.category, "warning") == ("administration", "warning")
    assert "administration" in audit_retention.PROTECTED_CATEGORIES
    protected = audit_retention.protected_actions()
    assert "room_handed_over" in protected and "room_taken_over" in protected


# --------------------------------------------------------------------------- people from outside, outside rooms

def test_with_the_rule_on_nobody_from_outside_is_reached_outside_a_room(place, monkeypatch):
    from app.core import admin_power, contacts
    w = place
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    mine = _own_vault(w, w.ada)
    with w.factory() as db:
        pol = contacts.policy(db)
        for actor in (w.ada, sam):
            assert contacts.reachable_account(db, _me(db, actor), w.eve, pol, standing=contacts.ONCE_SET) is not None
        w.values[rs.EXTERNALS_ONLY] = True
        for actor in (w.ada, sam):                                  # an administrator neither
            assert contacts.reachable_account(db, _me(db, actor), w.eve, pol, standing=contacts.ONCE_SET) is None
            assert contacts.reachable_account(db, _me(db, actor), w.bob, pol, standing=contacts.ONCE_SET) is not None
        db.execute(m.vault_members.insert().values(vault_id=mine, user_id=w.eve))
        db.flush()
        assert contacts.reachable_account(db, _me(db, w.ada), w.eve, pol, standing=contacts.ONCE_SET,
                                          exempt=contacts.member_of(mine)) is not None    # what they hold stays
        assert R.refused_outside_rooms(_me(db, w.eve)) and not R.refused_outside_rooms(_me(db, w.bob))


def test_temporary_credentials_and_sftp_for_people_from_outside_follow_their_settings(place):
    w = place
    with w.factory() as db:
        eve, bob = _me(db, w.eve), _me(db, w.bob)
        eve.sftp_enabled = bob.sftp_enabled = True
        assert R.temp_credentials_refusal(eve) is None and R.sftp_open_to(eve)          # an upgrade: as before
        w.values[rs.EXTERNAL_TEMP] = False
        w.values[rs.EXTERNAL_SFTP] = False
        assert R.temp_credentials_refusal(eve) == R.NO_TEMP_FOR_OUTSIDE and not R.sftp_open_to(eve)
        assert R.temp_credentials_refusal(bob) is None and R.sftp_open_to(bob)
        bob.sftp_enabled = False
        w.values[rs.EXTERNAL_SFTP] = True
        assert not R.sftp_open_to(bob) and R.sftp_open_to(eve)


def test_an_account_a_rooms_invitation_made_stays_in_the_rooms_whatever_the_settings(deal):
    """The upgrade defaults keep what accounts from before rooms could do; an account made by an invitation is new,
    so it is given nothing outside its rooms, makes no temporary credential and uses no SFTP, with every setting
    open."""
    from app.core import contacts
    w = deal
    w.values[rs.EXTERNALS_ONLY] = False
    w.values[rs.EXTERNAL_TEMP] = True
    w.values[rs.EXTERNAL_SFTP] = True
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    with w.factory() as db:
        nina, eve = _me(db, uid), _me(db, w.eve)
        assert nina.sftp_enabled is False
        nina.sftp_enabled = eve.sftp_enabled = True                 # switched on by hand: still closed
        assert R.refused_outside_rooms(nina) and not R.refused_outside_rooms(eve)
        assert R.temp_credentials_refusal(nina) == R.NO_TEMP_FOR_OUTSIDE and R.temp_credentials_refusal(eve) is None
        assert not R.sftp_open_to(nina) and R.sftp_open_to(eve)
        assert R.grant_refusal(nina, "VAULT_CREATE") == R.OUTSIDE_ONLY_IN_ROOMS and R.grant_refusal(eve, "VAULT_CREATE") is None
        pol = contacts.policy(db)
        ada = _me(db, w.ada)
        assert contacts.reachable_account(db, ada, uid, pol, standing=contacts.ONCE_SET) is None
        assert contacts.reachable_account(db, ada, w.eve, pol, standing=contacts.ONCE_SET) is not None
        assert db.query(m.User.id).filter(R.kept_in_rooms()).all() == [(uid,)]
        # How many would find nothing here with rooms turned off: who can sign in, by the rule in force.
        assert R.people_only_in_rooms(db) == 1
        w.values[rs.EXTERNALS_ONLY] = True
        outside = db.query(m.User).filter(m.User.role == m.RoleEnum.EXTERNAL)
        everyone = outside.count()
        assert everyone > 2 and R.people_only_in_rooms(db) == everyone
        nina.is_active = False
        db.flush()
        assert R.people_only_in_rooms(db) == everyone - 1


def test_how_many_people_have_only_rooms_is_counted_for_whoever_may_list_people_alone(monkeypatch):
    """The route asks for an administrator, and whether they may list people, before anybody is counted."""
    from fastapi import HTTPException
    from app.api import rooms_router as RR
    route = next(r for r in RR.router.routes if r.path == "/admin/rooms/from-outside")
    assert RR.require_interactive_admin in [d.call for d in route.dependant.dependencies]
    asked = []

    def may_not(db, user, permission):
        asked.append(permission)
        raise HTTPException(status_code=403)
    monkeypatch.setattr(RR, "check_endpoint_permission", may_not)
    monkeypatch.setattr(R, "people_only_in_rooms", lambda db: asked.append("counted"))
    with pytest.raises(HTTPException) as refused:
        RR.only_in_rooms(current_user=None, db=None)
    assert refused.value.status_code == 403 and asked == ["USER_VIEW"]


def test_only_people_kept_in_the_rooms_get_the_rooms_only_menu(deal, monkeypatch):
    """/rooms/config's guest_shell: an account from outside from before rooms keeps its whole menu while the rule is
    off (an upgrade), one an invitation made never does."""
    from app.api import rooms_router
    from app.core import email_send
    monkeypatch.setattr(email_send, "smtp_configured", lambda db: False)
    w = deal
    w.values[rs.EXTERNALS_ONLY] = False
    _, token = _invite(w, w.rid, w.ada, "nina@acme.example")
    uid, _ = _new(w, token, _code(w, token))
    with w.factory() as db:
        shell = {who: rooms_router.rooms_config(current_user=_me(db, who), db=db)["guest_shell"]
                 for who in (w.ada, w.eve, uid)}
        assert shell == {w.ada: False, w.eve: False, uid: True}
        w.values[rs.EXTERNALS_ONLY] = True
        assert rooms_router.rooms_config(current_user=_me(db, w.eve), db=db)["guest_shell"] is True
        assert rooms_router.rooms_config(current_user=_me(db, w.ada), db=db)["guest_shell"] is False


def test_a_new_deployment_starts_with_people_from_outside_only_in_rooms(place, monkeypatch):
    w = place
    assert reg.spec_for(rs.EXTERNALS_ONLY).default is False                   # the code's defaults: an upgrade
    assert reg.spec_for(rs.EXTERNAL_TEMP).default is True and reg.spec_for(rs.EXTERNAL_SFTP).default is True
    with w.factory() as db:
        reg.store(db, rs.EXTERNAL_SFTP, True, by_name="ada")                   # chosen already: kept
        db.commit()
        assert sorted(rs.seed_fresh(db)) == sorted([rs.EXTERNALS_ONLY, rs.EXTERNAL_TEMP])
        db.commit()
        rows = {r.key: r.value for r in db.query(m.ManagedSetting).all()}
        assert rows[rs.EXTERNALS_ONLY] is True and rows[rs.EXTERNAL_TEMP] is False and rows[rs.EXTERNAL_SFTP] is True
        assert rs.seed_fresh(db) == []                                          # once
    with w.factory() as db:
        real = reg.store
        monkeypatch.setattr(reg, "store", lambda *a, **k: (_ for _ in ()).throw(reg.SettingRefused("locked")))
        db.query(m.ManagedSetting).delete()
        assert rs.seed_fresh(db) == []                                          # a locked key is left alone
        monkeypatch.setattr(reg, "store", real)


@pytest.mark.parametrize("only_rooms", [True, False])
def test_people_from_outside_make_no_public_or_upload_link_while_rooms_are_the_only_way(deal, monkeypatch, only_rooms):
    """Note, file and upload links (and a new address for one) all pass _refuse_without_public_links."""
    import importlib
    from fastapi import HTTPException
    api = importlib.import_module("app.api.api_server")
    w = deal
    monkeypatch.setattr(api, "_publishes_links", lambda db, user, blob=None: True)
    monkeypatch.setattr(R, "externals_only_through_rooms", lambda: only_rooms)
    with w.factory() as db:
        api._refuse_without_public_links(db, _me(db, w.bob))             # one of the vault's own: never
        if only_rooms:
            with pytest.raises(HTTPException) as refused:
                api._refuse_without_public_links(db, _me(db, w.eve))
            assert refused.value.status_code == 403 and refused.value.detail == R.OUTSIDE_ONLY_IN_ROOMS
        else:
            api._refuse_without_public_links(db, _me(db, w.eve))
    src = open(api.__file__, encoding="utf-8").read()
    for route in ("async def create_note_link(", "async def create_receiver(", "async def create_public_link("):
        start = src.index(route)
        assert "_refuse_without_public_links(db, current_user)" in src[start:src.index("\n@app.", start)]


@pytest.mark.parametrize("only_rooms", [True, False])
def test_what_someone_held_to_rooms_made_is_not_made_to_last_longer(deal, monkeypatch, only_rooms):
    """A share, a note, file or upload link: every extension passes _extend_expiry, which refuses when the maker is held
    to the rooms, whether the maker or an administrator asks."""
    import importlib
    from types import SimpleNamespace
    from fastapi import HTTPException
    api = importlib.import_module("app.api.api_server")
    w = deal
    monkeypatch.setattr(R, "externals_only_through_rooms", lambda: only_rooms)
    monkeypatch.setattr("app.core.admin_power.acts_as_admin", lambda user: user.username.startswith("ada"))
    later = (datetime.utcnow() + timedelta(days=2)).replace(microsecond=0)

    def extend(caller, maker):
        item = SimpleNamespace(id=uuid.uuid4(), expires_at=datetime.utcnow() + timedelta(days=1))
        with w.factory() as db:
            api._extend_expiry(db, None, _me(db, caller), item=item, kind="public link", id_key="link_id",
                               owner_id=maker, body=SimpleNamespace(expires_at=later.isoformat()), ceiling=None,
                               lock=lambda: None)
        return item.expires_at

    for caller in (w.eve, w.ada):                                      # the maker, or an administrator
        if only_rooms:
            with pytest.raises(HTTPException) as refused:
                extend(caller, w.eve)
            assert refused.value.status_code == 403 and refused.value.detail == R.OUTSIDE_ONLY_IN_ROOMS
        else:
            assert extend(caller, w.eve) == later
    assert extend(w.bob, w.bob) == later                               # one of the vault's own: always
    with w.factory() as db:                                            # an account a room made: always held
        db.get(m.User, w.eve).room_guest = True
        db.commit()
    with pytest.raises(HTTPException):
        extend(w.ada, w.eve)
    src = open(api.__file__, encoding="utf-8").read()
    for route in ("async def extend_share(", "async def extend_public_link(", "async def extend_note_link(",
                  "async def extend_receiver("):
        start = src.index(route)
        assert "_extend_expiry(db, request, current_user," in src[start:src.index("\n@app.", start)]


def test_an_administrator_grants_no_way_out_of_the_rooms_to_people_from_outside(deal, monkeypatch):
    w = deal
    with w.factory() as db:
        eve, bob = _me(db, w.eve), _me(db, w.bob)
        monkeypatch.setattr(R, "externals_only_through_rooms", lambda: True)
        for group in sorted(R.OUTSIDE_ROOM_GROUPS):
            assert R.grant_refusal(eve, group) == R.OUTSIDE_ONLY_IN_ROOMS
            assert R.grant_refusal(bob, group) is None
        assert R.grant_refusal(eve, "FILE_DOWNLOAD") is None         # within the rooms' own vaults
        monkeypatch.setattr(R, "externals_only_through_rooms", lambda: False)
        assert R.grant_refusal(eve, "VAULT_CREATE") is None           # the rule off: as before
        # Making rooms is never given to someone from outside, whatever the rule says.
        assert R.grant_refusal(eve, "ROOM_CREATE") == "Accounts from outside this vault cannot make rooms."
        assert R.grant_refusal(bob, "ROOM_CREATE") is None
        w.values[rs.EXTERNAL_TEMP] = False
        assert R.grant_refusal(eve, "TEMP_CREDS_MANAGE") == R.NO_TEMP_FOR_OUTSIDE
        w.values[rs.EXTERNAL_TEMP] = True
        assert R.grant_refusal(eve, "TEMP_CREDS_MANAGE") is None
    import importlib
    api_src = open(importlib.import_module("app.api.api_server").__file__, encoding="utf-8").read()
    grant = api_src[api_src.index("async def grant_user_permission("):]
    assert grant.index("rooms_core.grant_refusal(target_user, request.endpoint_group)") < grant.index(
        "grant_endpoint_permission(")
    uma_src = open(importlib.import_module("app.api.user_management_api").__file__, encoding="utf-8").read()
    mint = uma_src[uma_src.index("async def create_temp_credential_for_user("):]
    assert mint.index("rooms_core.refused_outside_rooms(user)") < mint.index("user_reaches_active_zk_vault(")
    assert mint.index("rooms_core.temp_credentials_refusal(user)") < mint.index("user_reaches_active_zk_vault(")


def test_every_door_that_gives_access_asks_the_rooms_rules():
    """Each place that gives an account access outside a room, or the SFTP and temporary-credential doors, asks the
    rule; the behaviour of each check is pinned above, and the live suite drives the routes."""
    import importlib
    api_src = open(importlib.import_module("app.api.api_server").__file__, encoding="utf-8").read()

    def body(src, head, end_marker="\n@app."):
        start = src.index(head)
        return src[start:src.index(end_marker, start + len(head))]
    groups = body(api_src, "async def add_group_members(")
    assert "rooms_core.kept_in_rooms()" in groups and "OUTSIDE_ONLY_IN_ROOMS" in groups
    assert groups.index("OUTSIDE_ONLY_IN_ROOMS") < groups.index("user_groups.insert()")
    access = body(api_src, "async def grant_vault_group_access(")
    assert "rooms_core.kept_in_rooms()" in access
    assert access.index("OUTSIDE_ONLY_IN_ROOMS") < access.index("update(vault_group_access)") < access.index(
        "insert(vault_group_access)")
    claim = body(api_src, "def _claim_resolved_share(", "\n\n\n")
    assert claim.index("rooms_core.refused_outside_rooms(current_user)") < claim.index("ShareClaim(")
    temp = body(api_src, "async def create_temp_credentials(")
    assert temp.index("_refuse_temp_credentials_from(current_user)") < temp.index("AuthService(db)")
    assert "rooms_core.temp_credentials_refusal(current_user)" in body(
        api_src, "def _refuse_temp_credentials_from(", "\n\n\n")
    assert "_seed_rooms_settings(_admin_bootstrap_status)" in api_src
    seed = body(api_src, "def _seed_rooms_settings(", "\n\n\n")
    assert "should_seed_settings(bootstrap_status)" in seed and "room_settings.seed_fresh(db)" in seed
    sftp_src = open(importlib.import_module("app.sftp.sftp_server").__file__, encoding="utf-8").read()
    assert sftp_src.count("rooms.sftp_open_to(") == 4 and "sftp_enabled:" not in sftp_src.replace(
        "honour sftp_enabled", "")
    sso_src = open(importlib.import_module("app.services.sso_groups").__file__, encoding="utf-8").read()
    join = body(sso_src, "def _join(", "\n\n\ndef ")
    assert join.index("if external_after and (") < join.index("pg_insert(user_groups)")



def test_a_new_guest_account_takes_a_place_under_the_vaults_guest_total(deal, monkeypatch):
    """An account a room's invitation makes is counted as a guest the moment it exists: the vault's total is asked
    before it is made, so accepting cannot pass the ceiling (lowered since the invitations were sent)."""
    w = deal
    _, t1 = _invite(w, w.rid, w.ada, "nina@acme.example")
    _, t2 = _invite(w, w.rid, w.ada, "omar@acme.example")
    with w.factory() as db:
        before = R.guests_total(db)
        users = db.query(m.User).count()
    monkeypatch.setattr(settings, "plan_max_guests_total", before + 1)     # room for one; two invitations open
    code = _code(w, t1)
    with w.factory() as db:
        assert _status(R.accept_as_new, db, t1, code=code, username="nina", password_hash="h" * 60) == (
            409, "This vault holds as many guests as its plan allows.")
    with w.factory() as db:
        assert R.guests_total(db) == before and db.query(m.User).count() == users    # no account left behind
        db.query(m.RoomInvitation).filter(m.RoomInvitation.email == "omar@acme.example").one().revoked_at = R._now()
        db.commit()
    uid, _ = _new(w, t1, code)              # the other invitation withdrawn: it fits (a refusal spends no code)
    with w.factory() as db:
        assert R.guests_total(db) == before + 1 and R._guest_elsewhere(db, uid) is True


def test_a_database_an_earlier_build_of_the_rooms_made_is_brought_up_to_date():
    """The rooms table's first build had these columns and states; everything added since has an upgrade step."""
    import importlib
    src = open(importlib.import_module("app.api.api_server").__file__, encoding="utf-8").read()
    first_build = {"id", "enc_name", "state", "created_by", "created_at", "closes_at", "closed_at", "max_guests"}
    for column in m.Room.__table__.columns:
        if column.name not in first_build:
            assert f"ALTER TABLE rooms ADD COLUMN IF NOT EXISTS {column.name} " in src, column.name
    states = next(c for c in m.Room.__table__.constraints if c.name == "ck_room_state")
    step = src[src.index("conname = 'ck_room_state'"):]
    step = step[:step.index("END $$;")]
    assert str(states.sqltext) in step
    # Made whether the check names other states or is missing altogether, and left alone once it is right.
    asked = src[src.index("IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_room_state'"):]
    assert "AND pg_get_constraintdef(oid) LIKE '%erased%') THEN" in asked[:asked.index("ADD CONSTRAINT")]
    assert "DROP CONSTRAINT IF EXISTS ck_room_state" in asked[:asked.index("ADD CONSTRAINT")]


def test_the_vaults_own_delete_route_never_deletes_a_room_vault(monkeypatch):
    """Not even for an administrator in the room: the room deletes its vaults, asking its own rules."""
    import importlib
    from types import SimpleNamespace
    api = importlib.import_module("app.api.api_server")
    src = open(api.__file__, encoding="utf-8").read()
    route = src[src.index("async def delete_vault("):]
    route = route[:route.index("\n@app.")]
    assert route.index("if not _is_vault_owner_or_admin(vault, current_user):") < route.index(
        "vault_service.delete_vault_rows(vault_id, current_user, ")
    # A room vault is refused with its own words, before anything else is asked of it (a legal hold's record).
    refusal = route.index('detail="A secure room\'s vault is deleted from its room."')
    assert route.index('if getattr(vault, "room_id", None) is not None:') < refusal < route.index(
        "if not _is_vault_owner_or_admin(vault, current_user):")
    monkeypatch.setattr("app.core.admin_power.acts_as_admin", lambda user: True)
    an_administrator = SimpleNamespace(id=uuid.uuid4())
    assert api._is_vault_owner_or_admin(SimpleNamespace(room_id=uuid.uuid4(), owner_id=None), an_administrator) is False
    assert api._is_vault_owner_or_admin(SimpleNamespace(room_id=None, owner_id=uuid.uuid4()), an_administrator) is True


# --------------------------------------------------------------------------- temporary administrators

def test_a_temporary_administrator_sees_the_record_of_rooms_and_enters_none(place, monkeypatch):
    """An account made for one run of the administration on demand is deleted when the run ends: it makes no room, hands
    none over, is handed none and is put in none, so no room is left with an admin who is gone. The record of every
    room, which an administrator's page shows, stays open to it; an administrator with an account of their own hands
    a room over."""
    w = place
    from app.core import admin_power, run_admins
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    from test_run_admins import _by_hand
    rid = _room(w)
    temporary = _by_hand(w, "ab" * 16)
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    _aged(w, w.bob)
    with w.factory() as db:
        for step in (lambda me: R.create(db, me, "x"), lambda me: R.hand_over(db, me, rid, w.bob),
                     lambda me: R.hand_over_people(db, me, rid), lambda me: R.my_rooms(db, me)):
            assert _status(step, _me(db, temporary)) == (403, run_admins.NO_ROOMS)
        assert [r["name"] for r in R.overview(db, _me(db, temporary))] == ["Deal room"]
        assert _status(R.add_member, db, _me(db, w.ada), rid, temporary) == (404, R.NOBODY_TO_ADD)
        assert _status(R.hand_over, db, _me(db, sam), rid, temporary) == (400, R.HAND_OVER_TO_WHOM)
        assert temporary not in [uuid.UUID(p["id"]) for p in R.hand_over_people(db, _me(db, sam), rid)["people"]]
        assert R.membership(db, rid, temporary) is None
        R.hand_over(db, _me(db, sam), rid, w.bob)
        assert R.membership(db, rid, w.bob).room_role == R.ADMIN and R.membership(db, rid, sam) is None


# --------------------------------------------------------------------------- where only zero-knowledge vaults are made

def test_a_room_is_not_made_where_its_vaults_could_not_be(place, monkeypatch):
    """A room's vaults are standard ones. Where the deployment allows zero-knowledge vaults alone nobody makes a room,
    and an open room gets no new vault, its channels' included; a vault it has stays. Where the organization requires
    zero-knowledge vaults, a person it holds for makes neither a room nor a room-wide vault, and one it exempts does."""
    import importlib
    api = importlib.import_module("app.api.api_server")
    w = place
    rid = _room(w)
    with w.factory() as db:
        kept = R.create_vault(db, _me(db, w.ada), rid, "kept").id
        seat = R._general(db, rid).id
    monkeypatch.setattr(api, "_allowed_vault_types", lambda: {"zero_knowledge"})
    with w.factory() as db:
        ada = _me(db, w.ada)
        assert _status(R.create, db, ada, "x") == (403, R.ONLY_ZERO_KNOWLEDGE)
        assert _status(R.create_vault, db, ada, rid, "x") == (403, R.ONLY_ZERO_KNOWLEDGE)
        assert _status(R.channel_vault, db, ada, rid, seat) == (403, R.ONLY_ZERO_KNOWLEDGE)
        assert [v["id"] for v in R.vaults(db, ada, rid)] == [str(kept)]
    monkeypatch.setattr(api, "_allowed_vault_types", lambda: {"standard", "zero_knowledge"})
    monkeypatch.setattr(api, "_user_must_use_zk", lambda db, user: user.id == w.ada)
    monkeypatch.setattr(api, "_zk_entitled", lambda db, user: True)
    with w.factory() as db:
        ada = _me(db, w.ada)
        assert _status(R.create, db, ada, "x") == (403, R.REQUIRES_ZERO_KNOWLEDGE)
        assert _status(R.create_vault, db, ada, rid, "x") == (403, R.REQUIRES_ZERO_KNOWLEDGE)
        assert R.create(db, _me(db, w.bob), "exempt") is not None
        # Nor through a channel of a room a colleague made. Once one they do not hold has made it, Ada opens it and
        # works in it as the room allows: the requirement is about the vaults a person makes.
        assert _status(R.channel_vault, db, ada, rid, seat) == (403, R.CHANNEL_REQUIRES_ZERO_KNOWLEDGE)
        assert db.query(m.Vault).filter(m.Vault.channel_id == seat).count() == 0
        # The room's list of vaults says so, and the page offers Add files where the vault can be made only.
        from app.api import rooms_router
        assert rooms_router.list_room_vaults(str(rid), current_user=ada, db=db)["may_make_channel_vault"] is False
    with w.factory() as db:
        R.add_member(db, _me(db, w.ada), rid, w.bob)
        from app.api import rooms_router
        assert rooms_router.list_room_vaults(str(rid), current_user=_me(db, w.bob), db=db)[
            "may_make_channel_vault"] is True
        made, new = R.channel_vault(db, _me(db, w.bob), rid, seat)
        assert new is True
        again, new = R.channel_vault(db, _me(db, w.ada), rid, seat)
        assert (again.id, new) == (made.id, False)
        assert str(made.id) in [v["id"] for v in R.vaults(db, _me(db, w.ada), rid)]


def test_a_closed_room_offers_no_channel_vault_to_make(place):
    """A closed room makes no channel's vault (channel_vault: nothing in it changes). Its list of vaults still said
    the caller may make one, and only the page's own check of the room's state kept Add files away. The list says
    so for the room as it is. Mutation: the room's state left out of the answer: caught."""
    from app.api import rooms_router
    w = place
    rid = _room(w)
    with w.factory() as db:
        seat = R._general(db, rid).id
        listed = rooms_router.list_room_vaults(str(rid), current_user=_me(db, w.ada), db=db)
        assert listed["may_make_channel_vault"] is True and listed["vaults"] == []
        R.close(db, _me(db, w.ada), rid)
    with w.factory() as db:
        ada = _me(db, w.ada)
        assert rooms_router.list_room_vaults(str(rid), current_user=ada, db=db)["may_make_channel_vault"] is False
        assert _status(R.channel_vault, db, ada, rid, seat) == (409, R.READ_ONLY)
        assert db.query(m.Vault).filter(m.Vault.channel_id == seat).count() == 0


def test_making_a_channel_answers_with_the_channel_made(deal, monkeypatch):
    """The page opens the channel it made. It took the channel missing from the list it had drawn, which may be out
    of date: another manager's channel, made since, could come first and be opened instead. The answer names the
    channel made. Mutation: the answer without it: caught."""
    from types import SimpleNamespace
    from app.api import rooms_router as RR
    w = deal
    for name in ("_charge", "_audit", "_nudge_channel"):
        monkeypatch.setattr(RR, name, lambda *a, **k: None)
    with w.factory() as db:
        out = RR.create_channel(str(w.rid), RR.NewChannel(name="Pricing   desk"), SimpleNamespace(), _me(db, w.ada), db)
    with w.factory() as db:
        (made,) = [c for c in R.channels(db, _me(db, w.ada), w.rid) if c["title"] == "Pricing desk"]
    assert out["made"] == made["id"] and made["id"] in [c["id"] for c in out["channels"]]


# --------------------------------------------------------------------------- handing a room over is confirmed

def test_handing_a_room_over_asks_the_password_and_a_strong_second_factor_every_time(place, monkeypatch):
    """The route asks for the fixed step-up of its own before it changes anything, and only of someone who may hand
    the room over to that person: another account, a gone room and a person it may not go to are refused as before,
    and not asked. A receipt of another action does not count. The step-up is a compliance step's: the password and a
    TOTP code or a passkey every time, never an email code; an account with neither sets one up first. Mutations: the
    guard dropped, asked after the change, or asked before who may do it, the policy back to the password and any
    factor: caught."""
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.api import rooms_router as routes
    from app.core import active_factors as af
    from app.core import fixed_step_up
    from app.core import second_factor as sf
    from app.core import second_factor_actions as acts
    from app.core import second_factor_policy as pol
    assert acts.fixed_policy("admin.room.hand_over") == pol.POLICY_COMPLIANCE
    assert "admin.room.take_over" not in acts.FIXED_STEP_UP_ACTIONS
    w = place
    rid = _room(w)
    from app.core import admin_power
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    _aged(w, w.bob, w.ada)
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    with w.factory() as db:
        for method, passkeys, otp in ((None, 0, False), ("totp", 0, True), ("email", 0, False), (None, 1, True)):
            monkeypatch.setattr(af, "active_factors",
                                lambda db, uid, c=method, k=passkeys: af.ActiveFactors(code_method=c, passkeys=k))
            req, _ = fixed_step_up.requirement(db, _me(db, sam), "admin.room.hand_over")
            assert (req["password"], req["otp"], req["must_enroll"]) == (True, otp, not otp), method
    asked = []

    def consume(db, *, user, action, receipt, session_hash):
        asked.append((action, receipt))
        return (action, receipt) == ("admin.room.hand_over", "earned")
    monkeypatch.setattr(sf, "consume_step_up_receipt", consume)
    monkeypatch.setattr(routes, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(routes, "_nudge_room", lambda *a, **k: None)

    def call(who, receipt=None, room=rid, to=w.bob):
        with w.factory() as db:
            request = SimpleNamespace(headers={"X-Second-Factor": receipt} if receipt else {}, state=SimpleNamespace(),
                                      cookies={}, client=None)
            return routes.hand_over_room(str(room), routes.HandOver(user_id=str(to)), request,
                                         current_user=_me(db, who), db=db)

    def admin(who):
        with w.factory() as db:
            mine = R.membership(db, rid, who)
            return mine is not None and mine.room_role == R.ADMIN
    for receipt in (None, "another"):
        with pytest.raises(HTTPException) as refused:
            call(sam, receipt)
        assert refused.value.status_code == 403 and refused.value.detail["action"] == "admin.room.hand_over"
        assert not admin(w.bob)
    del asked[:]
    with pytest.raises(HTTPException) as refused:
        call(w.bob, "earned")
    assert refused.value.status_code == 403 and isinstance(refused.value.detail, str) and asked == []
    # Handed to themselves or to someone it may not go to: said so before anything is asked.
    for to, answer in ((sam, (403, R.HAND_OVER_TO_SELF)), (w.eve, (400, R.HAND_OVER_TO_WHOM)),
                       (w.ada, (409, R.ALREADY_ITS_ADMIN))):
        with pytest.raises(HTTPException) as refused:
            call(sam, "earned", to=to)
        assert (refused.value.status_code, refused.value.detail) == answer and asked == []
    # A room that is gone is said so before anything is asked: the answer would be spent for nothing.
    with w.factory() as db:
        gone = m.Room(id=uuid.uuid4(), state=R.ERASED, enc_name="")
        db.add(gone)
        db.commit()
        gone = gone.id
    for missing in (gone, uuid.uuid4()):
        with pytest.raises(HTTPException) as refused:
            call(sam, "earned", missing)
        assert (refused.value.status_code, refused.value.detail) == (404, R.NOT_FOUND) and asked == []
    closed = _room(w, name="Closed room")
    _close(w, closed)
    with pytest.raises(HTTPException) as refused:
        call(sam, "earned", closed)
    assert (refused.value.status_code, refused.value.detail) == (409, R.HAND_OVER_CLOSED) and asked == []
    assert call(sam, "earned") == {"id": str(rid), "admin": {"id": str(w.bob), "username": "bob"}}
    assert admin(w.bob) and not admin(sam)
    with w.factory() as db:
        assert R.membership(db, rid, sam) is None


def test_the_other_administrators_are_told_when_a_room_is_handed_over(place, monkeypatch):
    """The hand-over's record is what the design names as the control for what its rules do not stop, so the vault's
    other active administrators are told, in the app, once the hand-over is committed: who handed a room over and to
    whom, never the room's name (sealed at rest; a notice is not). Not the administrator who did it, not an inactive
    administrator, not a temporary administrator (its account ends with its run), and nobody when the hand-over is
    refused. Mutations: nobody told, the one who did it told, an inactive or a temporary administrator told, told
    before the commit, the room named: caught."""
    import importlib
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.api import rooms_router as routes
    from app.core import admin_power
    from test_run_admins import _by_hand
    api = importlib.import_module("app.api.api_server")
    w = place
    rid = _room(w)
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    zed = _person(w, "zed", role=m.RoleEnum.ADMIN, email="zed@vault.example")
    _person(w, "old", role=m.RoleEnum.ADMIN, email="old@vault.example", active=False)
    _by_hand(w, "ef" * 16)                                            # a temporary administrator
    _aged(w, w.bob, w.ada)
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    monkeypatch.setattr(routes, "_hand_over_step_up", lambda *a, **k: None)       # asked as its own test shows
    monkeypatch.setattr(routes, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(routes, "_nudge_room", lambda *a, **k: None)
    told = []

    def notify(user_ids, ntype, title, body=None, **kw):
        with w.factory() as db:                                     # what a separate session reads: committed
            mine = R.membership(db, rid, w.bob)
            committed = mine is not None and mine.room_role == R.ADMIN
        told.append((sorted(user_ids), ntype, title, body, committed, kw))
        return list(user_ids)
    monkeypatch.setattr(api, "_notify_users", notify)

    def call(to):
        with w.factory() as db:
            request = SimpleNamespace(headers={"X-Second-Factor": "earned"}, state=SimpleNamespace(), cookies={},
                                      client=None)
            return routes.hand_over_room(str(rid), routes.HandOver(user_id=str(to)), request,
                                         current_user=_me(db, sam), db=db)
    with pytest.raises(HTTPException):
        call(w.eve)
    assert told == []
    call(w.bob)
    ((ids, ntype, title, body, committed, kw),) = [t for t in told if t[1] != routes.NEW_ROLE]      # bob's own beside
    assert ids == [str(zed)] and ntype == routes.HANDED_OVER and committed and kw == {}
    assert title == "A secure room was handed over"
    assert body.startswith("sam handed a secure room over to bob, who is now one of its admins")
    assert "Deal room" not in body and "Deal room" not in title


def test_the_hand_over_is_written_in_the_audit_log_as_a_warning_in_its_own_commit(place, monkeypatch):
    """The row names who handed the room over and from where, the room by id and who it went to; never the room's
    name, nor whether the person was in the room or with which role (the administrators see how many are in a room,
    never who). It is written in the hand-over's own commit: a row that cannot be written undoes the hand-over, and
    nothing after the commit can lose it. Mutations: the row's action or its details changed, the room role written
    back into the row, the row added after the commit: caught."""
    from types import SimpleNamespace
    from app.api import rooms_router as routes
    from app.core import active_factors as af
    from app.core import admin_power
    from app.core import second_factor as sf
    from app.services.audit_logger import AuditLogger
    from test_host_accounts import _rows
    w = place
    rid = _room(w)
    sam = _person(w, "sam", role=m.RoleEnum.ADMIN, email="sam@vault.example")
    cara = _person(w, "cara", email="cara@vault.example")
    _aged(w, w.bob, cara)
    monkeypatch.setattr(admin_power, "administration_served_here", lambda: True)
    monkeypatch.setattr(sf, "consume_step_up_receipt", lambda db, **kw: kw["action"] == "admin.room.hand_over")
    monkeypatch.setattr(af, "active_factors", lambda db, uid: af.ActiveFactors(code_method="totp", passkeys=0))
    monkeypatch.setattr(routes, "_charge", lambda *a, **k: None)
    monkeypatch.setattr(routes, "_nudge_room", lambda *a, **k: None)
    with w.factory() as db:
        request = SimpleNamespace(headers={"X-Second-Factor": "earned"}, state=SimpleNamespace(), cookies={},
                                  client=SimpleNamespace(host="203.0.113.7"))
        routes.hand_over_room(str(rid), routes.HandOver(user_id=str(w.bob)), request, current_user=_me(db, sam), db=db)
    rows = [r for r in _rows(w, "audit_logs") if r["action"] == "room_handed_over"]
    assert [(r["user_id"], r["status"], r["ip_address"], r["resource_type"], r["resource_id"], r["details"])
            for r in rows] == [(sam, "success", "203.0.113.7", "room", str(rid), {"target_user_id": str(w.bob)})]
    from app.core import audit_catalog, audit_privacy
    assert audit_catalog.lookup("room_handed_over").severity == "warning"
    assert audit_privacy.DETAIL_KEYS["target_user_id"] == audit_privacy.IDENTIFIER
    # Nothing of whether, or how, the person was in the room: someone in it already gets the same row.
    dan = _person(w, "dan", email="dan@vault.example")
    _aged(w, dan)
    with w.factory() as db:
        db.add(m.RoomMember(room_id=rid, user_id=dan, room_role=R.MANAGER))
        db.commit()
        routes.hand_over_room(str(rid), routes.HandOver(user_id=str(dan)), request, current_user=_me(db, sam), db=db)
    assert [r["details"] for r in _rows(w, "audit_logs") if r["action"] == "room_handed_over"] == [
        {"target_user_id": str(w.bob)}, {"target_user_id": str(dan)}]
    assert _role(w, rid, dan) == (R.ADMIN, False)

    def unwritable(self, **kw):
        raise RuntimeError("the audit log cannot be written")
    monkeypatch.setattr(AuditLogger, "build_row", unwritable)
    with w.factory() as db:
        with pytest.raises(RuntimeError):
            R.hand_over(db, _me(db, sam), rid, cara)
    with w.factory() as db:
        assert R.membership(db, rid, cara) is None


# --------------------------------------------------------------------------- a guest's username

def test_a_guest_may_not_take_a_name_another_account_holds_in_another_case(deal, monkeypatch):
    """As every path that makes an account: "Ada" is not made beside "ada". Judged before the account is written, and
    again under the turn at the places, for a name taken meanwhile; a turn held too long is answered busy. Nothing of a
    refused attempt stays, so the code still works. Mutations: the first judgment byte for byte, the second left out,
    or its wait unbounded: caught."""
    from types import SimpleNamespace
    from sqlalchemy.exc import IntegrityError, OperationalError
    from app.core import host_accounts
    from app.services import sign_in
    w = deal
    _inv_id, token = _invite(w, w.rid, w.eve, "nina@acme.example")
    code = _code(w, token)

    def refused(username="nina"):
        with w.factory() as db:
            answer = _status(R.accept_as_new, db, token, code=code, username=username, password_hash="h" * 60)
        with w.factory() as db:
            assert db.query(m.User).filter(m.User.email == "nina@acme.example").count() == 0
        return answer
    assert refused("Ada") == refused("ada") == (409, "That username is taken.")
    real, waits = host_accounts.check_a_place, []
    monkeypatch.setattr(host_accounts, "check_a_place", lambda *a, **k: None)
    assert refused("Ada") == (409, "That username is taken.")            # by the first judgment alone

    def meanwhile(exc):
        def check(db, cap, *, account=None, wait=None, **kw):
            waits.append((cap, wait))
            raise exc(account)
        return check
    monkeypatch.setattr(host_accounts, "check_a_place", meanwhile(
        lambda account: host_accounts.NameTaken(account.username, "NINA")))
    assert refused() == (409, "That username is taken.")
    monkeypatch.setattr(host_accounts, "check_a_place", meanwhile(
        lambda account: OperationalError("lock", {}, SimpleNamespace(pgcode="55P03"))))
    assert refused()[0] == 503
    monkeypatch.setattr(host_accounts, "check_a_place", meanwhile(
        lambda account: IntegrityError("insert", {}, Exception("duplicate key"))))
    assert refused() == (409, R.JUST_TAKEN)
    # No limit of the places' own: the rooms' ceilings count a guest.
    assert waits == [(None, sign_in.with_a_short_wait)] * 3
    monkeypatch.setattr(host_accounts, "check_a_place", real)
    assert _new(w, token, code)[1] == w.rid


# --------------------------------------------------------------------------- how much a room holds

GB = 1024 ** 3


def _stores(w, vid, size):
    with w.factory() as db:
        db.get(m.Vault, vid).total_size_bytes = size
        db.commit()


def _finish(db, vid, size, *, credit=0):
    """finalize's own decision (VaultService._claim_room) about a file of ``size`` going into the vault ``vid``."""
    from app.services.vault_service import VaultService
    service = VaultService(db, PermissionService(db))
    removed = []
    service._remove_blobs = removed.extend
    vault = db.get(m.Vault, vid)
    try:
        service._claim_room({"vault": vault, "vault_id": vid, "storage_path": "new", "stored_credit": credit}, size)
    finally:
        assert removed in ([], ["new"])
    return removed


@pytest.fixture
def storage(deal, monkeypatch):
    """The deal's room with two vaults, 10 GB for the room, and no other limit in the way."""
    import app.services.vault_service as vs
    from app.core import free_space
    w = deal
    monkeypatch.setattr(vs, "deployment_storage_limit_bytes", lambda db: None)
    monkeypatch.setattr(free_space, "short_of", lambda *a, **k: None)
    monkeypatch.setattr(settings, "plan_room_storage_gb", -1)
    w.values[rs.STORAGE] = 10
    w.one, w.two = _vault_of(w, w.rid, w.ada, "One"), _vault_of(w, w.rid, w.ada, "Two")
    return w


def test_a_rooms_files_share_one_limit_the_administrator_sets(storage):
    """The total of the room's vaults, not each: what one holds leaves the other less. Another room's files, and a
    vault of someone's own, count for nothing here. Mutations: one vault's total read, every room's, or the limit
    not asked at the finish: caught."""
    from app.services.vault_service import StorageLimitExceeded
    w = storage
    other = _vault_of(w, _room(w, name="Another"), w.ada, "Elsewhere")
    _stores(w, w.one, 7 * GB)
    _stores(w, other, 9 * GB)
    with w.factory() as db:
        assert db.get(m.Vault, w.two).size_limit is None, "the room's limit is the only one"
        assert _finish(db, w.two, 3 * GB) == []                    # fills it exactly
        with pytest.raises(StorageLimitExceeded) as refused:
            _finish(db, w.two, 3 * GB + 1)
        assert (refused.value.kind, refused.value.used, refused.value.cap) == ("room", 7 * GB, 10 * GB)
        # The limit, never what is stored: that counts channels the sender may not be in.
        assert str(refused.value) == (
            "This room has no space left for this file: its files may take 10 GB in all. Delete files nobody needs, or "
            "ask an administrator of this vault for more storage for rooms.")
        assert _finish(db, w.two, 5 * GB, credit=5 * GB) == []     # moved from the room's other vault: no bytes more
        assert _finish(db, other, GB) == []
    w.values[rs.STORAGE] = 5                                       # lowered: nothing is deleted, nothing more goes in
    with w.factory() as db:
        with pytest.raises(StorageLimitExceeded):
            _finish(db, w.two, 1)
    w.values[rs.STORAGE] = 0                                       # no limit
    with w.factory() as db:
        assert _finish(db, w.two, 500 * GB) == []
        assert _finish(db, _own_vault(w, w.bob), GB) == []         # not a room's: the room's limit is never asked


def test_a_file_a_room_has_no_space_for_is_refused_before_it_is_sent(storage):
    """Every upload route's early answer and a copy's, with the same words as the finish's."""
    import importlib
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.services.vault_service import StorageLimitExceeded, VaultService
    api = importlib.import_module("app.api.api_server")
    w = storage
    _stores(w, w.one, 10 * GB)
    with w.factory() as db:
        two = db.get(m.Vault, w.two)
        with pytest.raises(HTTPException) as refused:
            api._refuse_over_owner_storage(db, two, 1, _me(db, w.eve))
        assert refused.value.status_code == 413 and refused.value.detail.startswith("This room has no space left")
        with pytest.raises(StorageLimitExceeded) as copied:
            VaultService(db, PermissionService(db))._refuse_a_copy_without_room(w.two, 1, user=_me(db, w.bob))
        assert copied.value.kind == "room"
        answer = api._no_room(copied.value, "the vault's own words")
        assert (answer.status_code, answer.detail) == (413, refused.value.detail)
        with pytest.raises(StorageLimitExceeded):
            VaultService(db, PermissionService(db))._refuse_a_copy_without_room(
                w.two, 2, user=_me(db, w.bob), stored_credit=1)


def test_the_rooms_limit_stays_within_the_deployments(storage, monkeypatch):
    """PLAN_ROOM_STORAGE_GB bounds what an administrator sets, "no limit" included."""
    from app.core import settings_registry as registry
    spec = registry.spec_for(rs.STORAGE)
    assert spec.default == 10 and spec.unlimited == 0
    cache = {}
    monkeypatch.setattr(registry._cache, "rows", cache)
    assert registry.resolve(rs.STORAGE) == 10
    for plan, chosen, held in ((-1, 0, 0), (-1, 400, 400), (50, 0, 50), (50, 400, 50), (50, 20, 20), (4, None, 4),
                               (0, 0, 1)):
        monkeypatch.setattr(settings, "plan_room_storage_gb", plan)
        cache.clear()
        if chosen is not None:
            cache[rs.STORAGE] = (chosen, 1)
        assert registry.resolve(rs.STORAGE) == held, (plan, chosen)


def test_a_room_tells_its_admins_how_much_of_its_storage_is_taken(storage):
    """Nobody else: the total counts the files of channels they may not be in."""
    w = storage
    _stores(w, w.one, 3 * GB)
    with w.factory() as db:
        for other in (w.bob, w.eve):
            assert not [k for k in R.view(db, *R.find(db, _me(db, other), w.rid)) if k.startswith("storage")]
        room, mine = R.find(db, _me(db, w.ada), w.rid)
        seen = R.view(db, room, mine)
        assert (seen["storage_used"], seen["storage_limit"]) == (3 * GB, 10 * GB)
        w.values[rs.STORAGE] = 0
        assert R.view(db, room, mine)["storage_limit"] is None


# --------------------------------------------------------------------------- copies and moves inside a room

def _stored_file(w, vid, uid, name="deal.txt", data=b"the deal", folder_id=None):
    """A file stored into the vault ``vid`` by ``uid`` through the real streaming upload and finish."""
    from app.services.vault_service import VaultService
    with w.factory() as db:
        svc = VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(vid, name, _me(db, uid), folder_id=folder_id, mime_type="text/plain")
        with ctx:
            ctx.write_chunk(data)
        return svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum()).id


def _carry(w, kind, uid, item_id, dest, into=None):
    """Copy or move the file ``item_id`` (or copy the folder ``item_id``, into the folder ``into``) into the vault
    ``dest`` as ``uid``: the new row's id, or the words of the refusal."""
    from app.services.vault_service import VaultService
    with w.factory() as db:
        svc = VaultService(db, PermissionService(db))
        user = _me(db, uid)
        try:
            if kind == "copy":
                return svc.copy_file(item_id, user, dest).id
            if kind == "move":
                return svc.move_file(item_id, user, dest).id
            return svc.copy_folder(item_id, user, dest, into).id
        except PermissionDeniedError as refused:
            return str(refused)


def _files_in(w, vid) -> int:
    with w.factory() as db:
        return db.query(m.File).filter(m.File.vault_id == vid).count()


def _contents(w, file_id, uid) -> bytes:
    from app.services.vault_service import VaultService
    with w.factory() as db:
        reader = VaultService(db, PermissionService(db)).open_download_stream(file_id, _me(db, uid), allow_share=False)
        return b"".join(reader.chunks())


@pytest.fixture
def carrying(storage):
    """The deal's room (``storage``: two room-wide vaults, ``one`` and ``two``) with ``two`` read-only for people from
    outside; Staff and Board, internal-only channels of ada's with bob, and their vaults; Due diligence, eve's channel
    with bob, and its vault; erin, from outside, in the room."""
    import sqlalchemy as sa
    w = storage

    @sa.event.listens_for(w.engine, "connect")
    def _greatest(connection, _record):
        # PostgreSQL's GREATEST, which a move's delete of its source sends (VaultService._adjust_vault_totals).
        connection.create_function("greatest", -1, lambda *values: max(values))
    w.engine.dispose()
    _add(w, w.rid, w.ada, w.erin)
    staff = _channel(w, w.rid, w.ada, "Staff", people=[w.bob], internal_only=True)
    board = _channel(w, w.rid, w.ada, "Board", people=[w.bob], internal_only=True)
    w.staff_v, _ = _channel_vault(w, w.rid, w.bob, staff)
    w.board_v, _ = _channel_vault(w, w.rid, w.bob, board)
    w.dd_v, _ = _channel_vault(w, w.rid, w.eve, _channel(w, w.rid, w.eve, "Due diligence", people=[w.bob]))
    with w.factory() as db:
        R.change_vault(db, _me(db, w.ada), w.rid, w.two, read_only=True)
    return w


def _anyone_deletes(monkeypatch):
    """Every person a room vault reaches holds its delete power: a cross-vault move then reaches the copy's own check,
    which today the room's delete power (its admins and managers) answers first for its members."""
    real = R.vault_powers

    def powers(db, user, vault):
        found = real(db, user, vault)
        return None if found is None else {**found, "delete": True}
    monkeypatch.setattr(R, "vault_powers", powers)


def test_a_file_kept_from_people_from_outside_is_not_copied_or_moved_where_they_can_open_it(carrying, monkeypatch):
    """From an internal-only channel's vault, a member copies into another internal-only channel's vault, or within
    its own (a folder too), never into a vault people from outside open: a room-wide vault, read-only or not, or a
    channel with them in it. The room's admins and managers of the vault's own decide who a channel keeps out, and
    may. Out of the room nothing goes, as before. The words name neither vault's files nor people. Mutations: the
    check dropped, the source's or the destination's reach not asked, the managers not let through, the rule asked
    again for each file of a copy within one vault: caught."""
    from app.services.vault_service import VaultService
    w = carrying
    secret = _stored_file(w, w.staff_v, w.bob, "terms.txt", b"internal terms")
    for dest in (w.one, w.two, w.dd_v):
        assert _carry(w, "copy", w.bob, secret, dest) == R.KEPT_FROM_GUESTS
        assert _files_in(w, dest) == 0
    assert _carry(w, "copy", w.bob, secret, _own_vault(w, w.bob)) == R.STAYS_IN_ROOM
    assert "terms" not in R.KEPT_FROM_GUESTS and "Staff" not in R.KEPT_FROM_GUESTS
    # The same people, or fewer: another internal-only channel's vault, the same vault, a folder within it.
    asked = []
    real_refusal = R.copy_refusal
    monkeypatch.setattr(R, "copy_refusal", lambda db, user, source, dest: (
        asked.append((source.id, dest.id)), real_refusal(db, user, source, dest))[1])
    into_board = _carry(w, "copy", w.bob, secret, w.board_v)
    assert isinstance(into_board, uuid.UUID) and _contents(w, into_board, w.bob) == b"internal terms"
    assert asked == [(w.staff_v, w.board_v)]
    # Within one vault (a file, a folder and its files) nobody new is reached, and the rule is not even asked.
    del asked[:]
    assert isinstance(_carry(w, "copy", w.bob, secret, w.staff_v), uuid.UUID)
    with w.factory() as db:
        service = VaultService(db, PermissionService(db))
        folder = service.create_folder(w.staff_v, "Drafts", _me(db, w.bob)).id
        into = service.create_folder(w.staff_v, "Kept", _me(db, w.bob)).id
    _stored_file(w, w.staff_v, w.bob, "draft.txt", b"a draft", folder_id=folder)
    before = _files_in(w, w.staff_v)
    assert isinstance(_carry(w, "folder", w.bob, folder, w.staff_v, into), uuid.UUID)
    assert _files_in(w, w.staff_v) == before + 1                 # the folder's file, copied with it
    assert asked == []
    monkeypatch.setattr(R, "copy_refusal", real_refusal)
    # A move: the room's delete power refuses a member first; given it, the copy's own check still refuses.
    assert _carry(w, "move", w.bob, secret, w.one) not in (R.KEPT_FROM_GUESTS, None)
    with monkeypatch.context() as patched:
        _anyone_deletes(patched)
        assert _carry(w, "move", w.bob, secret, w.one) == R.KEPT_FROM_GUESTS
    assert _files_in(w, w.one) == 0 and _contents(w, secret, w.bob) == b"internal terms"
    # The room's admins and managers of the vault's own: a copy, and a move, out of the channel.
    copied = _carry(w, "copy", w.ada, secret, w.one)
    assert isinstance(copied, uuid.UUID) and _contents(w, copied, w.erin) == b"internal terms"
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.MANAGER)
    assert isinstance(_carry(w, "copy", w.bob, secret, w.dd_v), uuid.UUID)
    moved = _carry(w, "move", w.bob, secret, w.two)
    assert isinstance(moved, uuid.UUID) and _files_in(w, w.two) == 1 and _contents(w, moved, w.bob) == b"internal terms"


def test_a_file_people_from_outside_may_only_view_is_not_copied_or_moved_where_they_could_download_it(
        carrying, monkeypatch):
    """From a vault read-only for people from outside, a member copies into another read-only vault, into an
    internal-only channel's vault, or within the vault, never into one where people from outside may download: a
    room-wide vault not marked, or a channel's. A file goes the other way freely. A manager from outside does not
    decide the mark and is refused; the room's admins and managers of the vault's own may. Mutations: the check
    dropped, the destination's mark not asked, a manager from outside let through: caught."""
    w = carrying
    three = _vault_of(w, w.rid, w.ada, "Three")
    with w.factory() as db:
        R.change_vault(db, _me(db, w.ada), w.rid, three, read_only=True)
    viewed = _stored_file(w, w.two, w.bob, "plan.txt", b"view only")
    for dest in (w.one, w.dd_v):
        assert _carry(w, "copy", w.bob, viewed, dest) == R.VIEW_ONLY_FOR_GUESTS
        assert _files_in(w, dest) == 0
    assert _carry(w, "copy", w.eve, viewed, w.one) == R.VIEW_ONLY_FOR_GUESTS          # a manager from outside
    assert "plan" not in R.VIEW_ONLY_FOR_GUESTS
    # The words tell a manager from outside why they are refused too: the admins and managers who may are not people
    # from outside. Never "the vault's own people" beside "a vault" of the room, which reads as the members of the
    # vault the file is going to (a room vault has none).
    for words in (R.VIEW_ONLY_FOR_GUESTS, R.KEPT_FROM_GUESTS):
        assert words.endswith("admins or managers may do it, if they are not a person from outside themselves."), words
        assert "vault's own" not in words
    for dest in (three, w.staff_v, w.two):
        made = _carry(w, "copy", w.bob, viewed, dest)
        assert isinstance(made, uuid.UUID) and _contents(w, made, w.bob) == b"view only", dest
    with monkeypatch.context() as patched:
        _anyone_deletes(patched)
        assert _carry(w, "move", w.bob, viewed, w.one) == R.VIEW_ONLY_FOR_GUESTS
    open_file = _stored_file(w, w.one, w.bob, "open.txt", b"for everyone")
    assert isinstance(_carry(w, "copy", w.bob, open_file, w.two), uuid.UUID)          # to fewer: allowed
    copied = _carry(w, "copy", w.ada, viewed, w.one)
    assert isinstance(copied, uuid.UUID) and _contents(w, copied, w.erin) == b"view only"
    moved = _carry(w, "move", w.ada, viewed, w.dd_v)
    assert isinstance(moved, uuid.UUID) and _contents(w, moved, w.eve) == b"view only"


def test_a_vault_whose_channel_cannot_be_read_counts_as_kept_from_people_from_outside_and_as_open_to_them(carrying):
    """Fail closed both ways: as a copy's source it keeps its files in, as a destination it reaches everyone.
    Mutations: either answer flipped: caught."""
    from types import SimpleNamespace
    w = carrying
    gone = SimpleNamespace(room_id=w.rid, channel_id=uuid.uuid4(), room_read_only=False)
    with w.factory() as db:
        bob = _me(db, w.bob)
        one, staff = db.get(m.Vault, w.one), db.get(m.Vault, w.staff_v)
        assert R.copy_refusal(db, bob, gone, one) == R.KEPT_FROM_GUESTS
        assert R.copy_refusal(db, bob, staff, gone) == R.KEPT_FROM_GUESTS
        assert R.copy_refusal(db, bob, one, gone) is None
        assert R.copy_refusal(db, bob, staff, db.get(m.Vault, w.board_v)) is None


# --------------------------------------------------------------------------- what the room's open pages go by

def test_every_change_of_a_room_is_told_to_its_open_pages(deal, monkeypatch):
    """Somebody let in, a vault, an invitation: the pages of the others who had the room open stood as they were until
    something else happened in it, and offered what was no longer there. Each is told to the room, a channel's vault
    to the channel's people alone, and a request that changes nothing to nobody. Mutations: any one of them not told,
    or a private channel's vault told to the whole room: caught."""
    from types import SimpleNamespace
    from app.api import rooms_router as RR
    w = deal
    for name in ("_charge", "_audit"):
        monkeypatch.setattr(RR, name, lambda *a, **k: None)
    plans = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    sent = _frames(monkeypatch)
    rid = str(w.rid)

    def told(conv, route, *args):
        """Who is told of ``route``, asked by ada, about ``conv`` (nothing is told of any other), and its answer."""
        del sent[:]
        with w.factory() as db:
            out = route(rid, *args, SimpleNamespace(), _me(db, w.ada), db)
        about = {f["event"]["conversation_id"] for f in sent if f["event"].get("chat_event") == "members"}
        assert about <= {str(conv)}, about
        return _members_told(sent, conv), out
    everyone = {str(w.ada), str(w.bob), str(w.eve)}
    new = RR.AllowEntry(kind="domain", value="new.example")
    who, out = told(w.general, RR.add_allow, new)
    assert who == everyone
    entry = next(e["id"] for e in out["allow"] if e["value"] == "new.example")
    assert told(w.general, RR.add_allow, new)[0] == set()                               # there already
    assert told(w.general, RR.remove_allow, entry)[0] == everyone
    who, out = told(w.general, RR.create_room_vault, RR.NewRoomVault(name="Papers"))
    assert who == everyone
    papers = out["vaults"][0]["id"]
    assert told(w.general, RR.change_room_vault, papers, RR.RoomVaultChange(read_only=True))[0] == everyone
    assert told(w.general, RR.delete_room_vault, papers)[0] == everyone
    assert told(plans, RR.channel_vault, str(plans))[0] == {str(w.ada), str(w.bob)}
    assert told(plans, RR.channel_vault, str(plans))[0] == set()                        # made already
    who, out = told(w.general, RR.create_invitation, RR.NewInvitation(email="ines@acme.example"))
    assert who == everyone
    assert told(w.general, RR.revoke_invitation, out["id"])[0] == everyone
