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
    assert _seat(w, cid, w.olga) == (True, 0)                    # an overseer, from outside: by role
    with w.factory() as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.olga, role=R.MEMBER)
    assert _seat(w, cid, w.olga) is None                         # the role went, and the seat with it
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.eve), w.rid, cid, [w.bob])
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.ADMIN)
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.MEMBER)
    assert _seat(w, cid, w.bob) == (False, _seat(w, cid, w.bob)[1])   # added by someone: stays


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
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, open_, internal_only=True) == (
            409, "People from outside this vault are in this channel; remove them first.")
        assert _status(R.change_channel, db, _me(db, w.eve), w.rid, open_, internal_only=True)[0] == 403
        assert _status(R.change_channel, db, _me(db, w.ada), w.rid, w.general, internal_only=True)[0] == 409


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


def test_a_channel_is_managed_from_its_room_and_takes_no_vault_files(deal):
    w = deal
    cid = _channel(w, w.rid, w.ada, people=[w.bob])
    with w.factory() as db:
        ada = _me(db, w.ada)
        for call in (lambda: chat.rename(db, ada, cid, "x"), lambda: chat.add_members(db, ada, cid, [str(w.eve)]),
                     lambda: chat.remove_member(db, ada, cid, w.bob), lambda: chat.leave(db, ada, cid)):
            with pytest.raises(chat.ChatError) as e:
                call()
            assert e.value.status == 409
        status, detail = _chat_status(chat.post, db, ada, cid, "see attached", files=[(str(uuid.uuid4()), str(uuid.uuid4()))])
        assert status == 409 and "room's own vault" in detail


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
                     lambda: R.remove_from_channel(db, bob, w.rid, cid, w.bob)):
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
