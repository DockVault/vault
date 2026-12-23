"""A change that waited is judged on what stands when its wait is over, on a real PostgreSQL in a throwaway container
(docker). Another transaction holds a row or a turn the change needs, takes away what the change goes by, and lets go;
or two changes that each count on what the other takes away are sent at once. With the look taken before the wait, its
test fails: a removed member is a member again, a manager is lowered by another manager, nobody is left who could sign
in, a requirement names a department that is gone, a log stays on, a room has no admin, a promotion is undone, and a
withdrawn case is decided."""
import json
import secrets
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_compliance import _case, _user  # noqa: E402
from test_two_at_once_pg import _at_once, _bare, _person, _request, engine  # noqa: E402,F401
from app.api import api_server as api, compliance_router, ecc_router  # noqa: E402
from app.config.effective import set_brand_overrides  # noqa: E402
from app.core import auditor_rights, host_compliance, models as m, rooms, settings_store  # noqa: E402
from app.core import sign_in_lockout  # noqa: E402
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
    turn = ("SELECT pg_advisory_xact_lock({}, hashtext(id::text)) FROM users WHERE id = '{}'"
            .format(sign_in_lockout._SESSIONS_TURN_LOCK_CLASS, who))
    said = _at_once(sessions, engine, turn, sign_in, then=lambda on: on.execute(text(
        f"UPDATE users SET role = '{m.RoleEnum.ADMIN.name}' WHERE id = '{who}'")))
    with sessions() as db:
        assert db.get(m.User, who).role == m.RoleEnum.ADMIN and said == [None]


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
