"""A change that waited is judged on what stands when its wait is over, on a real PostgreSQL in a throwaway container
(docker). Another transaction holds a row or a turn the change needs, takes away what the change goes by, and lets go;
or two changes that each count on what the other takes away are sent at once. With the look taken before the wait, its
test fails: a removed member is a member again, a manager is lowered by another manager, nobody is left who could sign
in, a requirement names a department that is gone, a log stays on, a room has no admin, a promotion is undone, and a
withdrawn case is decided."""
import asyncio
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from test_host_compliance import _case, _user  # noqa: E402
from test_two_at_once_pg import _at_once, _bare, _person, _request, engine  # noqa: E402,F401
from app.api import api_server as api, compliance_router, ecc_router, sso_admin_router  # noqa: E402
from app.api import user_management_api as um  # noqa: E402
from app.config.effective import set_brand_overrides  # noqa: E402
from app.core import admin_grants, auditor_rights, host_compliance, models as m, rooms, settings_store  # noqa: E402
from app.core import credential_changes as cc, password_origin, sign_in_lockout  # noqa: E402
from app.services import sso_groups  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def sessions(engine, monkeypatch):  # noqa: F811
    for name in ("_audit_change", "_audit_access_change", "_notify_users", "_fire_action_email", "_enforce_step_up"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(ecc_router, "_ecc_rate_limit", lambda *a, **k: None)
    return sessionmaker(engine, autoflush=False)


# --------------------------------------------------------------------------- a vault's members

@pytest.fixture
def members(sessions):
    """A vault with two members, each with a level: ``row(who)`` is theirs, or None."""
    owner, one, other = _person(sessions), _person(sessions), _person(sessions)

    def made(kind="standard", **levels):
        vault = uuid.uuid4()
        with sessions() as db:
            db.add(m.Vault(id=vault, name="v", owner_id=owner, type=kind))
            db.flush()
            for who, manage in ((one, levels.get("one", False)), (other, levels.get("other", False))):
                db.execute(m.vault_members.insert().values(
                    vault_id=vault, user_id=who, read_permission=True, write_permission=True, delete_permission=True,
                    manage_permission=manage))
            db.commit()
        return vault

    def row(vault, who):
        with sessions() as db:
            got = db.execute(m.vault_members.select().where(
                m.vault_members.c.vault_id == vault, m.vault_members.c.user_id == who)).first()
        return got and got.manage_permission
    return SimpleNamespace(owner=owner, one=one, other=other, made=made, row=row)


def _change(which, vault, who, by):
    """``by`` grants or takes away ``who``'s access to ``vault``, by the route."""
    async def ask(db):
        me = db.get(m.User, by)
        if which == "a key":
            return await _bare(ecc_router.revoke_member_key)(str(vault), who, me, db)
        if which == "revoke":
            return await _bare(api.revoke_vault_permission)(vault, who, me, db)
        return await _bare(api.grant_vault_permission)(vault, api.VaultPermissionAdd(user_id=who, level=which), me, db)
    return ask


def test_an_administrator_removed_meanwhile_does_not_put_themselves_back(sessions, engine, members):  # noqa: F811
    with sessions() as db:
        db.get(m.User, members.one).role = m.RoleEnum.ADMIN
        db.commit()
    vault = members.made()
    gone = f"DELETE FROM vault_members WHERE vault_id = '{vault}' AND user_id = '{members.one}'"
    said = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'",
                    _change("delete", vault, members.one, members.one), then=lambda on: on.execute(text(gone)))
    assert said == [403] and members.row(vault, members.one) is None


@pytest.mark.parametrize("kind", ["standard", "zero_knowledge"])
@pytest.mark.parametrize("which", ["read", "revoke", "a key"])
def test_a_manager_made_meanwhile_is_not_touched_by_another(sessions, engine, members, which, kind):  # noqa: F811
    vault = members.made(kind, one=True)
    if which == "a key":
        with sessions() as db:
            db.add(m.VaultMemberKey(vault_id=vault, user_id=members.other, wrapped_dek="w", ephemeral_public_key="e",
                                    is_active=True))
            db.commit()
    made = ("UPDATE vault_members SET manage_permission = true "
            f"WHERE vault_id = '{vault}' AND user_id = '{members.other}'")
    said = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'",
                    _change(which, vault, members.other, members.one), then=lambda on: on.execute(text(made)))
    assert said == [403] and members.row(vault, members.other) is True
    if which == "a key":
        with sessions() as db:
            assert db.query(m.VaultMemberKey).filter_by(vault_id=vault, user_id=members.other).one().is_active


@pytest.mark.parametrize("which", ["read", "revoke", "a key"])
def test_a_manager_who_is_one_no_more_changes_nobody(sessions, engine, members, which):  # noqa: F811
    vault = members.made("zero_knowledge", one=True)
    ended = ("UPDATE vault_members SET manage_permission = false "
             f"WHERE vault_id = '{vault}' AND user_id = '{members.one}'")
    said = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'",
                    _change(which, vault, members.other, members.one), then=lambda on: on.execute(text(ended)))
    assert said == [403] and members.row(vault, members.other) is False


# --------------------------------------------------------------------------- the settings

def _settings(sessions, **values):
    """The general settings are ``values`` and nothing else."""
    with sessions() as db:
        settings_store.write(db, "global", values)
        db.commit()


def _global(sessions):
    with sessions() as db:
        return settings_store.fresh_global_settings(db)


def _save(who, **payload):
    async def ask(db):
        return await _bare(api.update_settings)(payload, _request(), db.get(m.User, who), db)
    return ask


@pytest.mark.parametrize("last_first", [True, False])
def test_the_last_address_goes_as_people_begin_to_sign_in_by_it(sessions, engine, last_first):  # noqa: F811
    with sessions() as db:
        db.query(m.User).update({"email": None})
        db.commit()
    last = _person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com")
    without = _person(sessions, m.RoleEnum.ADMIN)
    _settings(sessions, login_identifier="username")

    async def clear(db):
        user = db.get(m.User, last)
        if api._clearing_email_locks_out_all_admins(db, user):
            return "refused"
        user.email = None
        db.commit()
        return "cleared"
    both = [clear, _save(without, login_identifier="email")]
    held = f"SELECT 1 FROM system_settings, users WHERE system_settings.key = 'global' AND users.id = '{last}'"
    said = _at_once(sessions, engine, held, *(both if last_first else reversed(both)))
    with sessions() as db:
        addresses = [a for (a,) in db.query(m.User.email).filter(m.User.role == m.RoleEnum.ADMIN) if a]
    by_address = _global(sessions)["login_identifier"] == "email"
    assert addresses or not by_address, said
    assert "refused" in said or 400 in said


def test_an_administrator_reads_their_own_address_again_before_the_switch(sessions, engine):  # noqa: F811
    """The one who saves is the last with an address, and clears it in another tab."""
    with sessions() as db:
        db.query(m.User).update({"email": None})
        db.commit()
    last = _person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com")
    _settings(sessions, login_identifier="username")
    turn = "SELECT pg_advisory_xact_lock({}, {}) FROM users WHERE id = '{}'".format(*api.one_at_a_time.ADMIN_ADDRESSES,
                                                                                    last)
    said = _at_once(sessions, engine, turn, _save(last, login_identifier="email"),
                    then=lambda on: on.execute(text(f"UPDATE users SET email = NULL WHERE id = '{last}'")))
    assert said == [400] and _global(sessions)["login_identifier"] == "username"


# ---------------------------------------- the last administrator with an address, where people sign in by address

def _patch(**fields):
    return lambda who, me, db: _bare(api.update_user)(who, api.UserUpdate(**fields), None, None, me, db, _request())


def _put(**fields):
    return lambda who, me, db: _bare(um.update_user)(who, um.UserUpdateRequest(**fields), _request(), me, db)


OUT = {
    "PATCH, off": _patch(is_active=False), "PATCH, locked": _patch(is_locked=True), "PATCH, role": _patch(role="user"),
    "PATCH, address": _patch(email=None),
    "PUT, off": _put(is_active=False), "PUT, role": _put(role="user"), "PUT, address": _put(email=None),
    "role": lambda w, me, db: _bare(um.change_user_role)(w, um.ChangeRoleRequest(new_role="user"), me, db, _request()),
    "off and on": lambda w, me, db: _bare(um.toggle_user_active)(w, me, db, _request()),
    "locked and open": lambda w, me, db: _bare(um.toggle_user_locked)(w, me, db, _request()),
    "deleted": lambda w, me, db: _bare(api.delete_user)(w, me, db, _request()),
}


@pytest.fixture
def by_address(sessions):
    """The one administrator with an address, another without, and people who sign in by address only."""
    with sessions() as db:
        db.query(m.User).update({"email": None})
        db.commit()
    _settings(sessions, login_identifier="email")
    yield SimpleNamespace(last=_person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com"),
                          other=_person(sessions, m.RoleEnum.ADMIN))
    _settings(sessions, login_identifier="username")


def _done(sessions, how, them):
    with sessions() as db:
        try:
            run_coroutine(OUT[how](them.last, db.get(m.User, them.other), db))
        except HTTPException as refused:
            return refused.status_code, refused.detail
    return "done", None


@pytest.mark.parametrize("how", sorted(OUT))
def test_the_last_administrator_with_an_address_stays_one(sessions, by_address, how):
    """The other one could act, and could not sign in. Mutation: addresses not asked about."""
    code, said = _done(sessions, how, by_address)
    assert code == 400 and ("sign in by email address" in said or "sign-in identifier" in said), (code, said)
    with sessions() as db:
        them = db.get(m.User, by_address.last)
        assert (them.role, them.is_active, bool(them.is_locked)) == (m.RoleEnum.ADMIN, True, False) and them.email


@pytest.mark.parametrize("locked", [False, True])
def test_another_administrator_with_an_address_counts_only_if_they_can_act(sessions, by_address, locked):
    _person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com", is_locked=locked)
    assert [_done(sessions, how, by_address)[0] for how in ("PATCH, address", "role")] == (
        [400, 400] if locked else ["done", "done"])


def test_where_people_sign_in_by_name_an_address_is_not_asked_about(sessions, by_address):
    _settings(sessions, login_identifier="username")
    assert _done(sessions, "role", by_address)[0] == "done"


def test_people_do_not_begin_to_sign_in_by_an_address_only_a_locked_administrator_has(sessions, by_address):
    _settings(sessions, login_identifier="username")
    with sessions() as db:
        db.get(m.User, by_address.last).is_locked = True
        db.commit()
        with pytest.raises(HTTPException) as refused:
            run_coroutine(_save(by_address.other, login_identifier="email")(db))
    assert refused.value.status_code == 400 and _global(sessions)["login_identifier"] == "username"


def test_a_second_change_that_clears_the_last_address_is_refused_and_not_held(sessions, by_address):
    """Mutation: the rule asked only when the change is made, which this one would wait days for."""
    from app.core import credential_changes as cc
    with sessions() as db:
        cc.record_made(db, kind=cc.EMAIL, target_id=by_address.last, requester_id=by_address.other,
                       requester_name="x", summary="Change the email address", now=cc.utcnow())
        db.commit()
    assert _done(sessions, "PUT, address", by_address)[0] == 400


def test_disabling_the_last_one_with_an_address_is_not_offered_instead_of_a_deletion(sessions, by_address):
    from app.core import host_accounts
    with sessions() as db:
        last, other = db.get(m.User, by_address.last), db.get(m.User, by_address.other)
        assert (api._may_disable_instead(db, other, last), host_accounts.suspend_instead(db, last)) == (False, {})
        _settings(sessions, login_identifier="username")
    with sessions() as db:
        last, other = db.get(m.User, by_address.last), db.get(m.User, by_address.other)
        assert api._may_disable_instead(db, other, last) and host_accounts.suspend_instead(db, last)


def test_the_last_one_with_an_address_goes_as_people_begin_to_sign_in_by_it(sessions, engine, by_address):  # noqa: F811
    """Mutation: the turn at the addresses not taken for the demotion."""
    _settings(sessions, login_identifier="username")

    async def demote(db):
        await OUT["role"](by_address.last, db.get(m.User, by_address.other), db)
        return "demoted"
    turn = "SELECT pg_advisory_xact_lock({}, {}) FROM users WHERE id = '{}'".format(*api.one_at_a_time.ADMIN_ADDRESSES,
                                                                                    by_address.last)
    said = _at_once(sessions, engine, turn, demote, _save(by_address.other, login_identifier="email"))
    assert sorted(map(str, said)) in (["400", "demoted"], ["400", "saved"]), said


def _held_clearing(sessions, them):
    """Asked for while people signed in by name, and waiting for an approval."""
    from app.core import credential_changes as cc
    with sessions() as db:
        change = cc.hold(db, kind=cc.EMAIL, target_id=them.last, requester_id=them.other, requester_name="x",
                         summary="Remove the email address", payload={"email": None}, now=cc.utcnow())
        db.commit()
        return change.id


def _approve(change_id, by):
    async def ask(db):
        change, target = api._open_credential_request(db, change_id)
        api._approve_credential_change(db, change, target, approver=db.get(m.User, by))
        return "approved"
    return ask


@pytest.mark.parametrize("another", [False, True])
def test_a_held_clearing_is_judged_as_it_is_approved(sessions, by_address, another, monkeypatch):
    """Mutation: the rule asked only when the change is asked for."""
    monkeypatch.setattr(api, "_announce_decided_change", lambda *a, **k: None)
    if another:
        _person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com")
    held = _held_clearing(sessions, by_address)
    with sessions() as db:
        if another:
            assert run_coroutine(_approve(held, by_address.other)(db)) == "approved"
        else:
            with pytest.raises(HTTPException) as refused:
                run_coroutine(_approve(held, by_address.other)(db))
            assert refused.value.status_code == 400
    with sessions() as db:
        assert (db.get(m.CredentialChange, held).status, bool(db.get(m.User, by_address.last).email)) == (
            ("approved", False) if another else ("held", True))


def test_a_held_clearing_approved_as_another_administrator_is_taken_out(sessions, engine, by_address,  # noqa: F811
                                                                           monkeypatch):
    """Mutation: the approval takes the turn at the addresses after the account's row, and the database ends one."""
    monkeypatch.setattr(api, "_announce_decided_change", lambda *a, **k: None)
    _person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com")
    held, out = _held_clearing(sessions, by_address), _person(sessions, m.RoleEnum.ADMIN)

    async def take_out(db):
        await OUT["role"](out, db.get(m.User, by_address.other), db)
        return "demoted"

    async def approve_second(db):
        with engine.connect() as on:                                        # the other one asks for the turn first
            waits = text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
            while not on.execute(waits).scalar():
                await asyncio.sleep(0.01)
        return await _approve(held, by_address.other)(db)
    turn = "SELECT pg_advisory_xact_lock({}, {}) FROM users WHERE id = '{}'".format(*api.one_at_a_time.ADMIN_ADDRESSES,
                                                                                    out)
    assert _at_once(sessions, engine, turn, take_out, approve_second) == ["demoted", "approved"]


@pytest.mark.parametrize("key", ["sftp_require_temp_cred_groups", "mfa_required_group_ids"])
@pytest.mark.parametrize("named_first", [True, False])
def test_a_department_is_not_both_named_and_removed(sessions, engine, key, named_first):  # noqa: F811
    who, group = _person(sessions, m.RoleEnum.ADMIN), uuid.uuid4()
    with sessions() as db:
        db.add(m.Group(id=group, name=str(group)))
        db.commit()
    _settings(sessions, login_identifier="username")

    async def remove(db):
        return await _bare(api.delete_group)(group, db.get(m.User, who), db, _request())
    both = [_save(who, **{key: [str(group)]}), remove]
    held = f"SELECT 1 FROM system_settings, groups WHERE system_settings.key = 'global' AND groups.id = '{group}'"
    said = _at_once(sessions, engine, held, *(both if named_first else reversed(both)))
    with sessions() as db:
        there = db.get(m.Group, group) is not None
    assert there == (str(group) in _global(sessions).get(key, [])), said


@pytest.mark.parametrize("turn", ["DEPARTMENTS", "ADMIN_ADDRESSES"])
def test_the_servers_own_command_waits_for_both_turns_before_the_settings(sessions, engine, turn):  # noqa: F811
    """Held first, the settings and a turn would be two that a page's save and the command wait for in a circle."""
    from app.core import host_settings
    who = _person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com")
    _settings(sessions, login_identifier="username")
    free = []

    async def command(db):
        host_settings.set_from(db, api, json.dumps({"password_min_length": 14}))
        return "saved"

    def look(on):
        free.append(on.execute(text("SELECT count(*) FROM (SELECT 1 FROM system_settings WHERE key = 'global' "
                                    "FOR UPDATE SKIP LOCKED) AS held")).scalar())
    held = "SELECT pg_advisory_xact_lock({}, {}) FROM users WHERE id = '{}'".format(
        *getattr(api.one_at_a_time, turn), who)
    assert _at_once(sessions, engine, held, command, then=look) == ["saved"]
    assert free == [1] and _global(sessions)["password_min_length"] == 14


@pytest.mark.parametrize("key, one, other, save", [
    (api.LOGS_SETTINGS_KEY, "web", "sftp", api._set_logs_settings),
    ("brand", "org_name", "product_name", set_brand_overrides)])
def test_two_saves_of_two_parts_both_hold(sessions, engine, key, one, other, save):  # noqa: F811
    with sessions() as db:
        settings_store.write(db, key, {one: "old", other: "old"})
        db.commit()

    def change(part):
        async def ask(db):
            _held = db.get(m.SystemSetting, key)       # read before the wait, as a page's own look at it is
            save(db, {part: "new"})
            db.commit()
        return ask
    _at_once(sessions, engine, f"SELECT 1 FROM system_settings WHERE key = '{key}'", change(one), change(other))
    with sessions() as db:
        assert db.get(m.SystemSetting, key).value == {one: "new", other: "new"}


# --------------------------------------------------------------------------- an account's role

def test_a_rooms_last_two_admins_do_not_both_become_people_from_outside(sessions, engine):  # noqa: F811
    both = [_person(sessions), _person(sessions)]
    with sessions() as db:
        room = m.Room(id=uuid.uuid4(), enc_name="x")
        db.add(room)
        db.flush()
        for who in both:
            db.add(m.RoomMember(room_id=room.id, user_id=who, room_role=rooms.ADMIN))
        db.commit()
        rid = room.id

    def outside(who):
        async def ask(db):
            api._set_role(db, db.get(m.User, who), m.RoleEnum.EXTERNAL, actor=None)
            db.commit()
            return "outside"
        return ask
    ids = ", ".join(f"'{i}'" for i in both)
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id IN ({ids})", *(outside(who) for who in both))
    with sessions() as db:
        assert len(rooms._active_internal_admins(db, rid)) == 1, said
    assert sorted(said, key=str) == [409, "outside"]


def test_an_admin_who_leaves_and_one_who_becomes_a_person_from_outside(sessions, engine, monkeypatch):  # noqa: F811
    """Whichever comes first, the room keeps an admin."""
    stays, leaves = _person(sessions), _person(sessions)
    with sessions() as db:
        room = m.Room(id=uuid.uuid4(), enc_name="x")
        db.add(room)
        db.flush()
        for who in (stays, leaves):
            db.add(m.RoomMember(room_id=room.id, user_id=who, room_role=rooms.ADMIN))
        db.commit()
        rid = room.id

    async def outside(db):
        api._set_role(db, db.get(m.User, stays), m.RoleEnum.EXTERNAL, actor=None)
        db.commit()
        return "outside"
    turn = f"SELECT pg_advisory_xact_lock({rooms.LOCK}, hashtext(id::text)) FROM rooms WHERE id = '{rid}'"
    said = _at_once(sessions, engine, turn, outside, then=lambda on: on.execute(text(
        f"DELETE FROM room_members WHERE user_id = '{leaves}'")))
    with sessions() as db:
        assert said == [409] and rooms._active_internal_admins(db, rid) == [stays]


def test_a_sign_in_through_a_provider_does_not_undo_a_promotion(sessions, engine):  # noqa: F811
    who = _person(sessions)
    with sessions() as db:
        provider = m.SsoProvider(id=uuid.uuid4(), kind="oidc", name="P" + secrets.token_hex(4))
        db.add(provider)
        db.flush()
        db.add(m.SsoGroupMapping(provider_id=provider.id, provider_group="partners", role="external"))
        db.commit()
        pid = provider.id

    async def sign_in(db):
        user, row = db.get(m.User, who), db.get(m.SsoProvider, pid)
        assert user.role == m.RoleEnum.USER
        done = sso_groups.apply(db, row, user, SimpleNamespace(groups=["partners"], groups_overage=False))
        db.commit()
        return done.role_change
    said = _at_once(sessions, engine, _turn_of(who), sign_in, then=lambda on: on.execute(text(
        f"UPDATE users SET role = '{m.RoleEnum.ADMIN.name}' WHERE id = '{who}'")))
    with sessions() as db:
        assert db.get(m.User, who).role == m.RoleEnum.ADMIN and said == [None]


def _role(route, who, role, by, **answers):
    """``by`` gives ``who`` the ``role``, by one of the three routes that can; or approves that a group of a provider
    gives it ("approval"). ``answers``: what they said to the question before a promotion."""
    async def ask(db):
        me, wanted = db.get(m.User, by), m.RoleEnum(role)
        if route == "approval":
            sso_groups.approve(db, SimpleNamespace(user_id=who), me, **answers)
        elif route == "PATCH role":
            await _bare(um.change_user_role)(who, um.ChangeRoleRequest(new_role=wanted, **answers), me, db, _request())
        elif route == "PUT":
            await _bare(um.update_user)(who, um.UserUpdateRequest(role=wanted, **answers), _request(), me, db)
        else:
            await _bare(api.update_user)(who, api.UserUpdate(role=wanted, **answers), None, None, me, db, _request())
        return role
    return ask


@pytest.mark.parametrize("route", ["PATCH", "PUT", "PATCH role"])
def test_an_account_made_external_as_it_is_made_an_administrator_is_demoted(sessions, engine, route,  # noqa: F811
                                                                             monkeypatch):
    """It keeps no record of an administrator's making, and its demotion does what every one does. Mutation: the
    account judged as it was read before the turn."""
    demoted, real = [], api._account_lost_standing
    monkeypatch.setattr(api, "_account_lost_standing", lambda db, user, *, actor, because: (
        demoted.append((user.id, because)), real(db, user, actor=actor, because=because))[1])

    async def nothing(**k):
        return None
    monkeypatch.setattr(um, "get_user_detail", nothing)
    who, by = _person(sessions), _person(sessions, m.RoleEnum.ADMIN)

    def promoted(on):
        with sessions(bind=on) as db:
            admin_grants.record(db, who, granted_by_id=by, granted_by_name="x")
            db.execute(text(f"UPDATE users SET role = '{m.RoleEnum.ADMIN.name}' WHERE id = '{who}'"))
            db.flush()
            db.commit()
    said = _at_once(sessions, engine, _turn_of(who), _role(route, who, "external", by), then=promoted)
    with sessions() as db:
        assert said == ["external"] and db.get(m.User, who).role == m.RoleEnum.EXTERNAL
        assert db.query(m.AdminGrant).filter_by(user_id=who).count() == 0
    assert demoted == [(who, "demoted")]


@pytest.fixture
def promoting(sessions, monkeypatch):
    """What a promotion needs beside the database, and an account that had a password someone else set until lately."""
    async def nothing(**k):
        return None
    monkeypatch.setattr(um, "get_user_detail", nothing)
    for name in ("_notify_account_change", "_announce_admin_granted"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_smtp_configured", lambda db: False)
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    def taken(who):
        """Whether nobody can type the account's password now, and what the log calls the time of each one it lost."""
        with sessions() as db:
            user = db.get(m.User, who)
            assert user.role == m.RoleEnum.ADMIN and db.query(m.AdminGrant).filter_by(user_id=who).count() == 1
            rows = db.query(m.AuditLog).filter_by(action="password_reset_at_promotion", resource_id=str(who)).all()
            return (password_origin.nobody_knows(user) and password_origin.is_set_by_other(user),
                    sorted(key for row in rows for key in row.details if key.endswith("_at")))
    return SimpleNamespace(now=now, taken=taken)


@pytest.mark.parametrize("meanwhile, answer", [
    ("UPDATE users SET role = 'ADMIN'", 409), ("UPDATE users SET is_active = false", 409),
    ("UPDATE users SET is_locked = true", 409), ("DELETE FROM users", 404)],
    ids=["made one by another", "disabled", "locked", "deleted"])
def test_an_approval_judges_the_account_as_it_stands_by_then(sessions, engine, promoting, monkeypatch,  # noqa: F811
                                                             meanwhile, answer):
    """The approval of a provider's request waits for the account's turn. Mutations: the turn taken after the request's
    row: the deletion and the approval wait for each other, and the database ends one; the account not read again."""
    monkeypatch.setattr(sso_admin_router, "_step_up", lambda *a: None)
    monkeypatch.setattr(sso_groups, "approver_refusal", lambda *a, **k: None)
    who, by, asked = _person(sessions), _person(sessions, m.RoleEnum.ADMIN), uuid.uuid4()
    with sessions() as db:
        provider = m.SsoProvider(id=uuid.uuid4(), kind="oidc", name="P" + secrets.token_hex(4), state="enabled",
                                 policy={"sso_admin_mapping": True})
        db.add(provider)
        db.flush()
        db.add(m.SsoGroupMapping(provider_id=provider.id, provider_group="admins", role="admin"))
        db.add(m.SsoAdminRequest(id=asked, user_id=who, provider_id=provider.id, provider_group="admins",
                                 expires_at=datetime.utcnow() + timedelta(days=7)))
        db.commit()

    async def approve(db):
        done = sso_admin_router._decide(db, str(asked), db.get(m.User, by), _request(), approve=True)
        return done["request"]["state"]
    said = _at_once(sessions, engine, _turn_of(who), approve,
                    then=lambda on: on.execute(text(f"{meanwhile} WHERE id = '{who}'")))
    with sessions() as db:
        assert said == [answer] and db.query(m.AdminGrant).filter_by(user_id=who).count() == 0
        assert [r.state for r in db.query(m.SsoAdminRequest).filter_by(id=asked)] == (["held"] if answer == 409 else [])
        assert db.query(m.AuditLog).filter_by(action="password_reset_at_promotion", resource_id=str(who)).count() == 0


@pytest.mark.parametrize("route", ["PATCH", "PUT"])
def test_two_promotions_at_once_take_a_password_back_once(sessions, engine, promoting, route):  # noqa: F811
    """One that took the place of another's lately. The second finds an administrator, and ends nothing again."""
    by, other = _person(sessions, m.RoleEnum.ADMIN), _person(sessions, m.RoleEnum.ADMIN)
    who = _person(sessions, password_set_by=other, password_set_by_other_ended_at=promoting.now - timedelta(days=5))
    said = _at_once(sessions, engine, _turn_of(who), *(_role(route, who, "admin", x) for x in (by, other)))
    assert said == ["admin", "admin"] and promoting.taken(who) == (True, ["password_replaced_at"])


@pytest.mark.parametrize("route", ["PATCH", "PUT", "PATCH role", "approval"])
def test_a_password_that_became_the_persons_own_as_they_are_promoted_is_taken_back(sessions, engine,  # noqa: F811
                                                                                    promoting, route):
    """The promotion waits, and what the account says of its password by then counts. Mutation: the end of the earlier
    password not among password_origin.COLUMNS: caught by the approval, which reads the account again there alone."""
    who, by = _person(sessions), _person(sessions, m.RoleEnum.ADMIN)
    said = _at_once(sessions, engine, _turn_of(who), _role(route, who, "admin", by), then=lambda on: on.execute(text(
        f"UPDATE users SET password_hash = 'y', password_set_by = '{by}', password_set_by_other_ended_at = :now "
        f"WHERE id = '{who}'"), {"now": promoting.now}))
    assert said == ["admin"] and promoting.taken(who) == (True, ["password_replaced_at"])


@pytest.mark.parametrize("route", ["PATCH", "PUT", "PATCH role", "approval"])
@pytest.mark.parametrize("meanwhile, reason", [
    ("nothing", None), ("somebody else set the password", "set_by_other"),
    ("the account moved its address", "address_changed"),
    ("an administrator moved it on", "address_changed")])
def test_a_password_that_was_to_stay_goes_for_what_happens_as_they_are_promoted(sessions, engine,  # noqa: F811
                                                                                  promoting, route, meanwhile, reason):
    """The question was asked, the tick for a new password taken away, and then the account changes. What it says once
    the promotion has its turn decides. Mutation: whose the address is not read again there (caught by the approval),
    or the correction not looked for."""
    long_ago = promoting.now - timedelta(days=60)
    by = _person(sessions, m.RoleEnum.ADMIN)
    who = _person(sessions, email=f"{uuid.uuid4().hex}@example.com", password_set_by=by,
                  password_known_since=long_ago, password_set_by_other_ended_at=long_ago)

    def then(on):
        if meanwhile == "somebody else set the password":
            on.execute(text(f"UPDATE users SET password_set_by_other_at = :now WHERE id = '{who}'"),
                       {"now": promoting.now})
        elif meanwhile == "the account moved its address":
            on.execute(text(f"UPDATE users SET email_unproven_before = email, email = '{who.hex}@new.example', "
                            f"email_by_account_at = :now WHERE id = '{who}'"), {"now": promoting.now})
        elif meanwhile == "an administrator moved it on":
            with sessions(bind=on) as db:
                row = cc.record_made(db, kind=cc.EMAIL, target_id=who, requester_id=by, requester_name="x")
                row.payload = cc.applied_email_payload({"old_email": "a@x.example", "new_email": "b@x.example",
                                                        "old_chosen": True})
                db.flush()
                db.commit()
    said = _at_once(sessions, engine, _turn_of(who), _role(route, who, "admin", by, choose_new_password=False),
                    then=then)
    assert said == ["admin"]
    with sessions() as db:
        rows = db.query(m.AuditLog).filter(m.AuditLog.resource_id == str(who), m.AuditLog.action.in_(
            ["password_reset_at_promotion", "password_kept_at_promotion"])).all()
        assert [(row.action, row.details["reason"]) for row in rows] == [
            ("password_reset_at_promotion", reason) if reason else ("password_kept_at_promotion", "asked")]
        assert password_origin.nobody_knows(db.get(m.User, who)) is bool(reason)


def _turn_of(who):
    return ("SELECT pg_advisory_xact_lock({}, hashtext(id::text)) FROM users WHERE id = '{}'"
            .format(sign_in_lockout._SESSIONS_TURN_LOCK_CLASS, who))


def _by_put(who, by, **fields):
    async def ask(db):
        await _bare(um.update_user)(who, um.UserUpdateRequest(**fields), _request(), db.get(m.User, by), db)
        return "saved"
    return ask


def test_the_edit_form_does_not_take_the_role_of_the_one_administrator_there_is_by_now(sessions, engine):  # noqa: F811
    """The form sends the role the account had, which was no change when it was read. Mutation: whether it is one asked
    before the turn only."""
    who, by = _person(sessions), _person(sessions, m.RoleEnum.ADMIN)

    def the_only_one(on):
        on.execute(text(f"UPDATE users SET is_active = false WHERE role = '{m.RoleEnum.ADMIN.name}'"))
        on.execute(text(f"UPDATE users SET role = '{m.RoleEnum.ADMIN.name}' WHERE id = '{who}'"))
    said = _at_once(sessions, engine, _turn_of(who), _by_put(who, by, role=m.RoleEnum.USER), then=the_only_one)
    with sessions() as db:
        assert said == [400] and db.get(m.User, who).role == m.RoleEnum.ADMIN


def test_an_account_turned_on_as_the_edit_form_turns_it_off_loses_its_keys(sessions, engine, members,  # noqa: F811
                                                                            monkeypatch):
    """Mutation: the keys switched off only for an account that was on when it was read."""
    async def nothing(**k):
        return None
    monkeypatch.setattr(um, "get_user_detail", nothing)
    vault, by = members.made("zero_knowledge"), _person(sessions, m.RoleEnum.ADMIN)
    with sessions() as db:
        db.add(m.VaultMemberKey(vault_id=vault, user_id=members.one, wrapped_dek="w", ephemeral_public_key="e",
                                is_active=True))
        db.get(m.User, members.one).is_active = False
        db.commit()
    said = _at_once(sessions, engine, _turn_of(members.one), _by_put(members.one, by, is_active=False),
                    then=lambda on: on.execute(text(f"UPDATE users SET is_active = true WHERE id = '{members.one}'")))
    with sessions() as db:
        assert said == ["saved"] and db.get(m.User, members.one).is_active is False
        assert not db.query(m.VaultMemberKey).filter_by(vault_id=vault, user_id=members.one).one().is_active


# --------------------------------------------------------------------------- a compliance case

@pytest.fixture
def case(sessions):
    with sessions() as db:
        ada = _user(db, "ada" + secrets.token_hex(4), m.RoleEnum.ADMIN)
        uma = _user(db, "uma" + secrets.token_hex(4))
        grant = auditor_rights.propose(db, uma, proposer=ada)
        db.commit()
        return _case(db, uma, grant).id


@pytest.mark.parametrize("step", ["approve", "reject"])
def test_a_case_withdrawn_meanwhile_is_not_decided_at_the_server(sessions, engine, case, step, monkeypatch):  # noqa
    from app.core import case_eligibility
    from app.core.host_operator import _Answer
    monkeypatch.setattr(auditor_rights, "access_enabled", lambda: True)
    monkeypatch.setattr(case_eligibility, "independent_approvers", lambda *a, **k: [])
    seen = []

    def decided(db, held, reason=None):
        seen.append(held.status)
        held.status = "active"
        return {}
    monkeypatch.setitem(host_compliance.CASE_STEPS, step, decided)
    args = host_compliance.build_parser().parse_args(
        [step, "--case", str(case), "--confirm-case", host_compliance.reference(case),
         *(["--reason", "no"] if step == "reject" else [])])

    async def decide(db):
        try:
            host_compliance._act(db, args)
        except _Answer:
            pass
    _at_once(sessions, engine, f"SELECT 1 FROM compliance_cases WHERE id = '{case}'", decide,
             then=lambda on: on.execute(text(
                 f"UPDATE compliance_cases SET status = 'withdrawn' WHERE id = '{case}'")))
    assert seen == ["withdrawn"], json.dumps(seen)


def test_a_case_is_read_again_with_its_lock(sessions, case):
    """The step before may have changed the case this session holds already: it is closed once, not twice."""
    with sessions() as db:
        held = compliance_router._case_or_404(db, case)
        assert held.status == "pending"
        with sessions() as other:
            other.get(m.ComplianceCase, case).status = "closed"
            other.commit()
        assert compliance_router._case_or_404(db, case, lock=True) is held and held.status == "closed"
    with sessions() as db, pytest.raises(HTTPException):
        compliance_router._case_or_404(db, uuid.uuid4(), lock=True)
