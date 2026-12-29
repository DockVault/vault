"""A promotion that takes back a password somebody else knew, and the link of it shown again, beside what happens to the
account in the same moment. On a real PostgreSQL in a throwaway container (docker). Offline and without a second person:
test_password_known_by_others.py."""
import asyncio
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi import Request
from sqlalchemy import text

from test_judged_after_the_wait_pg import _role, _turn_of, promoting, sessions  # noqa: F401 -- fixtures, by name
from test_two_at_once_pg import _at_once, _bare, _person, _request, engine  # noqa: F401
from app.api import api_server as api
from app.core import models as m, password_origin, unproven_address
from app.core.session_hash_utils import hash_session_token

pytestmark = [pytest.mark.unit, pytest.mark.docker]
FROM_A_SCRIPT = Request({"type": "http", "method": "POST", "path": "/auth/temp-credentials", "query_string": b"",
                         "raw_path": b"/auth/temp-credentials", "headers": [(b"authorization", b"Bearer t")],
                         "scheme": "https", "server": ("vault.example.com", 443), "client": ("192.0.2.1", 1)})


@pytest.fixture
def account(sessions, promoting):  # noqa: F811
    """(the account, the administrator who set its password an hour ago and promotes it, a temporary credential of it, a
    device of it, and the credential that device signs in with); a session of each credential."""
    by = _person(sessions, m.RoleEnum.ADMIN)
    an_hour_ago = promoting.now - timedelta(hours=1)
    who = _person(sessions, email=f"{uuid.uuid4().hex}@example.com", password_set_by=by,
                  password_set_by_other_at=an_hour_ago, password_known_since=an_hour_ago)
    later = datetime.utcnow() + timedelta(days=1)
    with sessions() as db:
        credential, device, its_own = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        db.add(m.Device(id=device, user_id=who, label="Laptop", secret_hash=device.hex * 2, is_active=True))
        db.flush()
        for one, of in ((credential, None), (its_own, device)):
            db.add(m.TemporaryCredential(id=one, user_id=who, temp_username=one.hex, credential_hash="x", device_id=of,
                                         expires_at=later, deactivate_at=later, is_active=True))
            db.flush()
            db.add(m.ActiveSession(id=uuid.uuid4(), user_id=who, session_token=one.hex, is_active=True, revoked=False,
                                   ip_address="192.0.2.1", expires_at=later, temp_credential_id=one))
        db.commit()
    return who, by, credential, device, its_own


@pytest.mark.parametrize("route", ["PATCH", "PUT", "PATCH role", "approval"])
@pytest.mark.parametrize("ending", ["the credential", "the device"])
def test_neither_waits_for_the_other(sessions, engine, account, route, ending):  # noqa: F811
    """The end of a credential or a device takes its row, then writes its sessions. The promotion takes those rows
    first too. Mutation: added_meanwhile.hold taken out of the promotion: it holds the sessions, each waits for the
    other, and the database ends one."""
    who, by, credential, device, its_own = account
    row, ends = {"the credential": (f"temporary_credentials WHERE id = '{credential}'", credential),
                 "the device": (f"devices WHERE id = '{device}'", its_own)}[ending]
    said = _at_once(sessions, engine, f"SELECT 1 FROM {row}", _role(route, who, "admin", by),
                    then=lambda on: on.execute(text(
                        f"UPDATE active_sessions SET is_active = false WHERE temp_credential_id = '{ends}'")))
    assert said == ["admin"]
    with sessions() as db:
        assert db.get(m.User, who).role == m.RoleEnum.ADMIN
        assert not db.query(m.TemporaryCredential).filter_by(user_id=who, is_active=True).count()
        assert db.get(m.Device, device).is_active is False
        assert not db.query(m.ActiveSession).filter_by(user_id=who, is_active=True).count()


@pytest.mark.parametrize("route", ["PATCH", "PUT", "PATCH role", "approval"])
def test_a_key_added_as_they_are_promoted_goes_too(sessions, engine, account, route):  # noqa: F811
    """What was added is read with the turn held. Mutation: read before it."""
    who, by, *_ = account
    key = uuid.uuid4()
    said = _at_once(sessions, engine, _turn_of(who), _role(route, who, "admin", by), then=lambda on: on.execute(text(
        "INSERT INTO user_ssh_keys (id, user_id, name, public_key, fingerprint, created_at) VALUES "
        f"('{key}', '{who}', 'late', 'k', 'f', :now)"), {"now": datetime.utcnow()}))
    assert said == ["admin"]
    with sessions() as db:
        assert db.get(m.UserSSHKey, key) is None
        (row,) = db.query(m.AuditLog).filter_by(action="password_reset_at_promotion", resource_id=str(who)).all()
        assert f"ssh_key {key}" in row.details["removed"] and len(row.details["removed"]) == 3


def test_a_temporary_credential_asked_for_as_they_are_promoted_is_not_made(sessions, engine, account,  # noqa: F811
                                                                           monkeypatch):
    """The session that asks is read again in the account's turn, which the promotion holds as it ends that session.
    Mutation: judged_again not given or not run: the credential stays on the new administrator's account."""
    who, *_ = account
    monkeypatch.setattr(api, "_current_session_token", lambda request: "theirs")
    monkeypatch.setattr(api, "_comes_with_a_token", lambda request: True)
    later = datetime.utcnow() + timedelta(days=1)
    with sessions() as db:
        db.add(m.ActiveSession(id=uuid.uuid4(), user_id=who, session_token=hash_session_token("theirs"), is_active=True,
                               revoked=False, ip_address="192.0.2.1", expires_at=later))
        db.commit()
        before = db.query(m.TemporaryCredential).filter_by(user_id=who).count()

    async def asked(db):
        await _bare(api.create_temp_credentials)(None, None, None, None, db.get(m.User, who), db, FROM_A_SCRIPT)
        return "made"
    ends = f"UPDATE active_sessions SET is_active = false, revoked = true WHERE user_id = '{who}'"
    assert _at_once(sessions, engine, _turn_of(who), asked, then=lambda on: on.execute(text(ends))) == [401]
    with sessions() as db:
        assert db.query(m.TemporaryCredential).filter_by(user_id=who).count() == before


@pytest.mark.parametrize("route", ["PATCH", "PUT", "PATCH role", "approval"])
@pytest.mark.parametrize("meanwhile", ["the account moved it", "nothing"])
def test_an_address_the_account_moves_as_they_are_promoted_gets_no_link(sessions, engine, account, route,  # noqa: F811
                                                                        meanwhile, monkeypatch):
    """Where the link goes is read after the promotion, and whether the address waits from then on is judged with the
    turn held. Mutation: whose the address is not asked, or not read again: the next link goes there."""
    who, by, *_ = account
    with sessions() as db:
        unproven_address.give(db.get(m.User, who))
        db.commit()
    sent = []
    monkeypatch.setattr(api, "_smtp_configured", lambda db: True)
    monkeypatch.setattr(api, "_mint_and_send_reset", lambda *a, **k: sent.append(k["to"]) or True)
    moved = meanwhile != "nothing"
    said = _at_once(sessions, engine, _turn_of(who), _role(route, who, "admin", by), then=lambda on: on.execute(text(
        f"UPDATE users SET email = '{who.hex}@new.example', email_by_account_at = :now, email_unproven_at = :now, "
        f"email_unproven_before = email, email_given_for = NULL WHERE id = '{who}'"),
        {"now": datetime.utcnow()}) if moved else None)
    with sessions() as db:
        assert unproven_address.no_link_by_mail(db.get(m.User, who)) is moved
        assert (said, len(sent)) == (["admin"], 0 if moved else 1)


@pytest.mark.parametrize("meanwhile", ["made an administrator", "nothing"])
def test_a_link_asked_for_by_mail_as_they_are_promoted_is_not_sent(sessions, engine, account, meanwhile,  # noqa: F811
                                                                   monkeypatch):
    """"Forgot your password?" reads the account in its turn, which the promotion holds. Mutation: read before it: the
    link goes to an address that gets none once they are an administrator, and opens the account."""
    from contextlib import contextmanager
    from types import SimpleNamespace
    from app.core import database
    who, *_ = account
    with sessions() as db:                                  # moved long ago, with a password of their own since
        user = db.get(m.User, who)
        user.password_set_by_other_at = user.password_known_since = None
        unproven_address.change_by_the_account(user, f"{who.hex}@new.example")
        db.commit()
    sent = []
    monkeypatch.setattr(api, "_mint_and_send_reset", lambda *a, **k: sent.append(k["to"]) or True)
    monkeypatch.setattr(api, "threading", SimpleNamespace(
        Thread=lambda target, daemon: SimpleNamespace(start=target)))

    async def forgotten(db):
        @contextmanager
        def context():
            yield db
        monkeypatch.setattr(database, "get_db_context", context)
        await asyncio.to_thread(api._mint_and_send_reset_async, who, "https://vault.example.com")
        return "answered"

    def promoted(on):
        if meanwhile != "nothing":
            on.execute(text(f"UPDATE users SET role = 'ADMIN', email_waits_from = :now WHERE id = '{who}'"),
                       {"now": datetime.utcnow()})
    assert _at_once(sessions, engine, _turn_of(who), forgotten, then=promoted) == ["answered"]
    assert sent == ([] if meanwhile != "nothing" else [f"{who.hex}@new.example"])


@pytest.mark.parametrize("meanwhile", ["used", "signed in", "nothing"])
def test_a_link_used_as_it_is_asked_for_again_is_not_made_again(sessions, engine, account, meanwhile,  # noqa: F811
                                                                monkeypatch):
    """Judged with the turn held, which the use of a link takes too. Mutation: judged before it: whoever promoted holds
    a link to the account after the person chose their password."""
    from app.core import password_reset
    monkeypatch.setattr(api, "_reset_pepper", lambda: "p" * 48)
    monkeypatch.setattr(password_reset, "pepper_ok", lambda pepper: True)
    who, by, *_ = account

    async def again(db):
        shown = await _bare(api.admin_promotion_link_again)(who, _request(), db.get(m.User, by), db)
        return "shown" if shown["reset_link"] else "none"
    with sessions() as db:
        user = db.get(m.User, who)
        api._record_admin_grant(db, user, by=db.get(m.User, by))
        taken = api._take_back_password_at_promotion(db, user, by=db.get(m.User, by))
        user.role = m.RoleEnum.ADMIN
        db.commit()
        assert api._hand_over_promotion_reset(db, taken, by=db.get(m.User, by))["reset_link"]

    def moved_on(on):
        if meanwhile == "used":
            on.execute(text(f"UPDATE users SET password_hash = 'theirs' WHERE id = '{who}'"))
            on.execute(text(f"UPDATE password_reset_tokens SET consumed_at = now() WHERE user_id = '{who}'"))
        elif meanwhile == "signed in":
            on.execute(text(f"UPDATE users SET last_login = now() + interval '1 second' WHERE id = '{who}'"))
    said = _at_once(sessions, engine, _turn_of(who), again, then=moved_on)
    with sessions() as db:
        waiting = db.query(m.PasswordResetToken).filter_by(user_id=who, consumed_at=None).count()
        assert password_origin.is_set_by_other(db.get(m.User, who))
    assert (said, waiting) == {"used": ([409], 0), "signed in": ([409], 1), "nothing": (["shown"], 1)}[meanwhile]


def test_the_upgrade_reads_since_when_from_the_log(sessions, engine, account):  # noqa: F811
    """As a start on an earlier release's database, in one transaction that is not kept: when the time began, the
    address the account changed to in it, and from when an administrator who did that gets no links there. The start
    after that reads nothing again."""
    who, by, *_ = account
    with sessions() as db:
        db.execute(text("ALTER TABLE users DROP COLUMN password_known_since, DROP COLUMN email_given_for, "
                        "DROP COLUMN email_by_account_at, DROP COLUMN email_waits_from, "
                        "DROP COLUMN email_waits_told_at"))
        at, address = db.query(m.User.password_set_by_other_at, m.User.email).filter(m.User.id == who).one()
        changed = datetime.utcnow()
        db.add(m.AuditLog(user_id=who, action="email_change_confirmed", status="success", timestamp=changed,
                          details={"old_email": "first@example.com", "new_email": address}))
        db.add(m.AuditLog(user_id=by, resource_id=str(by), action="email_change_confirmed", status="success",
                          timestamp=changed - timedelta(days=9),
                          details={"old_email": "theirs@example.com", "new_email": f"{by.hex}@new.example"}))
        db.execute(text(f"UPDATE users SET email = '{by.hex}@new.example' WHERE id = '{by}'"))
        db.query(m.AdminGrant).filter(m.AdminGrant.user_id == by).delete()
        db.add(m.AdminGrant(user_id=by, granted_at=changed - timedelta(days=5), granted_by_name="somebody"))
        db.flush()
        assert password_origin.add_known_column_once(db) >= 1
        assert unproven_address.add_columns_once(db) >= 2
        names = (m.User.password_known_since, m.User.email_by_account_at, m.User.email_unproven_at,
                 m.User.email_unproven_before, m.User.email_waits_from)
        assert db.query(*names).filter(m.User.id == who).one() == (at, changed, changed, "first@example.com", None)
        _known, moved, _unproven, before, waits = db.query(*names).filter(m.User.id == by).one()
        assert (moved, before) == (changed - timedelta(days=9), "theirs@example.com")
        assert timedelta(days=13) < waits - changed < timedelta(days=15)
        assert password_origin.add_known_column_once(db) is None and unproven_address.add_columns_once(db) is None
        db.rollback()
