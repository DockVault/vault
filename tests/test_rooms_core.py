"""Secure rooms, offline on a real database (app/core/rooms.py, app/core/room_settings.py).

  * who may use rooms and who may make one: turned off, a temporary credential, an account from outside, the
    creators setting, an account whose vault creation was taken away;
  * a room someone is not in answers as not found, the same as one that does not exist, for every action;
  * the name is sealed at rest;
  * the allow list: domains and addresses cleaned, a public mail domain asks to be confirmed, only a confirmed
    address counts, exactly the domain listed (not a subdomain), taking an entry off names who no longer qualifies;
  * roles: only the deployment's own people are admins, a room keeps one, an overseer is a manager, only admins
    give roles;
  * managers from outside add only people from outside the list lets in and remove only their own side;
  * the limits: PLAN_MAX_ROOMS, the room's guest maximum within PLAN_MAX_GUESTS_PER_ROOM, PLAN_MAX_GUESTS_TOTAL
    counting each person from outside once;
  * a closed room changes nothing.
"""
import uuid
from datetime import datetime

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _person, world  # noqa: E402,F401

from app.core import email_confirmation  # noqa: E402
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
    with w.factory() as db:
        assert _status(R.create, db, _me(db, w.eve), "x") == (
            403, "Accounts from outside this vault cannot make rooms.")
        w.denied.add("VAULT_CREATE")
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, "This account may not make rooms.")
        w.denied.clear()
        w.values[rs.CREATORS] = rs.CREATORS_ADMINS
        from app.core import admin_power
        monkeypatch.setattr(admin_power, "acts_as_admin", lambda user: user.username == "ada")
        assert _status(R.create, db, _me(db, w.bob), "x") == (403, "Only administrators may make rooms on this vault.")
        assert R.create(db, _me(db, w.ada), "x") is not None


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
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.eve)[0] == 403
    _allow(w, rid, "domain", "acme.example")
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.una)[0] == 403
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.eve, role=R.ADMIN) == (
            403, "A room's admins are people of this vault.")
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.sid)[0] == 404
        assert _status(R.add_member, db, _me(db, w.ada), rid, "nope")[0] == 400
    assert _add(w, rid, w.ada, w.eve, R.MANAGER) == "acme.example"
    with w.factory() as db:
        assert _status(R.add_member, db, _me(db, w.ada), rid, w.eve)[0] == 409
        assert _status(R.set_role, db, _me(db, w.ada), rid, w.eve, role=R.ADMIN)[0] == 403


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
        assert _status(R.add_member, db, _me(db, w.eve), rid, w.bob) == (
            403, "A manager from outside this vault adds only people from outside it.")
        assert _status(R.add_member, db, _me(db, w.eve), rid, w.una)[0] == 403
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
        assert removed == {"role": R.MEMBER, "external": True} and not leaving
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
        assert "allow" in manager and "own_guest_maximum" not in manager
        room, mine = R.find(db, _me(db, w.erin), rid)
        member = R.view(db, room, mine)
        assert "allow" not in member
        people = R.members(db, _me(db, w.erin), rid)
        assert {p["username"] for p in people} == {"ada", "eve", "erin"}
        assert all("email" not in p for p in people)
        assert {p["side"] for p in people if p["external"]} == {"acme.example"}
        assert all("email" in p for p in R.members(db, _me(db, w.eve), rid))
        assert [r.id for r, _ in R.my_rooms(db, _me(db, w.erin))] == [rid]


def test_a_closed_room_changes_nothing_but_one_may_still_leave(place):
    w = place
    rid = _room(w)
    _allow(w, rid, "domain", "acme.example")
    _add(w, rid, w.ada, w.eve)
    with w.factory() as db:
        room = db.get(m.Room, rid)
        room.state = R.CLOSED
        room.closed_at = datetime.utcnow()
        db.commit()
        ada = _me(db, w.ada)
        for call in (lambda: R.rename(db, ada, rid, "y"),
                     lambda: R.add_allow(db, ada, rid, "domain", "x.example"),
                     lambda: R.add_member(db, ada, rid, w.bob),
                     lambda: R.set_role(db, ada, rid, w.eve, role=R.MANAGER),
                     lambda: R.remove_member(db, ada, rid, w.eve),
                     lambda: R.set_guest_maximum(db, ada, rid, 1)):
            with pytest.raises(R.RoomError) as e:
                call()
            assert e.value.status == 409 and e.value.detail == R.READ_ONLY
        R.remove_member(db, _me(db, w.eve), rid, w.eve)
    assert _role(w, rid, w.eve) is None


def test_the_settings_are_registered_on_the_chat_page():
    for key in rs.KEYS:
        spec = reg.spec_for(key)
        assert spec.page == "chat" and spec.group == "rooms" and spec.since
    assert reg.spec_for(rs.ENABLED).default is True
    assert reg.spec_for(rs.CREATORS).choices == rs.CREATORS_CHOICES
