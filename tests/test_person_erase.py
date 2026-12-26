"""Asking for a per-person erase (app/core/person_erase.py), offline, on a throwaway SQLite database with a chain of
its own (tests/_erase_env.py):

- whose name: refused for an account's, a temporary credential's, a waiting invitation's, a name that starts
  with "erased-" in any case or form, and a name the server writes for itself (and no account can be named so, the
  server's names in any case or spacing either; an account an older release let take one is reported to every
  administrator); matched exactly;
- the name waits sealed: the token opens only for its request, the request seal's subject commits to it without
  revealing it, the placeholder is random, in its form, and drawn again on a clash;
- the request, the cancel and the audit rows never name the person; a cancel ends the request and deletes the name;
  a running or ended erase cannot be cancelled; an erase cannot be asked for while sealing is stopped;
- the preview counts every store, lists the near misses, and says what it does not reach;
- every table of the models, and every table the data inventory lists, has an entry in COVERAGE.
"""
import json
import re
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from _audit_chain_env import T0, failures
from _erase_env import EraseEnv
from app.core import audit_chain_policy_seals as ps
from app.core import audit_integrity as ai
from app.core import person_erase as pe
from app.core.models import (AccountInvitation, AuditLog, AuditSeal, Base, EraseRequest, Notification, RoleEnum,
                             SecurityAlert, SecurityRecord, TemporaryCredential, User)

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = EraseEnv(monkeypatch, tmp_path)
    yield e
    e.close()


def _seal(env, seq):
    return next(s for s in env.seals() if s.seq == seq)


# --------------------------------------------------------------------------- whose name

@pytest.mark.parametrize("name", ["erased-1234abcd", "Erased-x", "ERASED-", "ｅｒａｓｅｄ-12345678", "erased-"])
def test_a_name_that_starts_like_a_placeholder_is_reserved(name):
    assert pe.is_reserved_name(name) and pe.name_problem(name)


@pytest.mark.parametrize("name", ["erase-d", "erasedx", "my-erased-name", "eve"])
def test_other_names_are_not_reserved(name):
    assert not pe.is_reserved_name(name)


@pytest.mark.parametrize("name", ["Erased-abc", "erased-12345678"])
def test_no_account_invitation_or_signup_may_take_a_placeholder_name(name):
    from app.api.api_server import _validate_new_username
    with pytest.raises(ValueError, match="erased-"):
        _validate_new_username(name)
    assert _validate_new_username("eve") == "eve"


@pytest.mark.parametrize("name, why", [("", "Type the name"), ("x" * 256, "at most 255"), ("a\x00b", "NUL")])
def test_names_no_record_can_hold_are_refused(name, why):
    assert why in pe.name_problem(name)


def test_a_name_as_long_as_the_column_holds_may_be_erased():
    assert pe.name_problem("x" * 255) is None


def test_the_names_the_server_writes_for_itself_are_refused():
    names = pe.system_names()
    assert {"operator@host", "server configuration"} <= names
    for name in names:
        assert "writes for itself" in pe.name_problem(name)


SERVER_NAME_FORMS = ["system", "System", "SYSTEM", " system ", "sys tem", "ｓｙｓｔｅｍ", "server configuration",
                     "Server Configuration", "server_configuration", "server-configuration", "server.configuration",
                     "SERVERCONFIGURATION", "the server (AUDIT_LOG_RETENTION_DAYS in .env)",
                     "The Server (audit log retention days in env)"]


@pytest.mark.parametrize("name", SERVER_NAME_FORMS)
def test_no_account_invitation_or_signup_may_take_a_name_the_server_writes_in_any_case_or_spacing(name):
    """Such an account's rows and the server's would read alike, and once it is deleted its records could not be
    erased (an erase of a name the server writes is refused for good)."""
    from app.api.api_server import _validate_new_username
    assert pe.is_server_name(name)
    with pytest.raises(ValueError, match="server writes"):
        _validate_new_username(name)


@pytest.mark.parametrize("name", ["systems", "system1", "my system", "sysadmin", "server", "configuration", "eve"])
def test_names_near_the_servers_are_left_to_accounts(name):
    from app.api.api_server import _validate_new_username
    assert not pe.is_server_name(name) and _validate_new_username(name) == name


def test_every_name_the_server_writes_is_kept_from_accounts():
    assert pe.system_names() and all(pe.is_server_name(n) for n in pe.system_names())


def test_the_service_every_account_is_made_through_refuses_them_too(env):
    """Account creation, invitations, signup and the first administrator from ADMIN_USERNAME all make the account
    through AuthService.create_user."""
    from app.services.auth_service import AuthService
    with env.session() as db:
        for name in ("system", "Server Configuration", "Erased-1234abcd"):
            with pytest.raises(ValueError, match="server writes|erased-"):
                AuthService(db).create_user(username=name, email=None, password="Long-Enough-Pass-1")
        db.rollback()
        assert db.query(User).count() == 0


def test_the_erase_refuses_names_of_temporary_administrators(env):
    """A temporary administrator's name says who acted during a run of the administration on demand: no erase by name
    reaches its rows. Only the drawn form is kept, exactly as typed: a name that only starts with the prefix, or the
    drawn form in capitals, is a name an earlier release let a person take, and is erased as anyone's."""
    drawn = "run-admin-" + "0123456789abcdef0123"
    assert "Names of temporary administrators are kept" in pe.name_problem(drawn)
    env.run_until_sealed()
    with pytest.raises(pe.Refused, match="Names of temporary administrators are kept"):
        env.ask(drawn)
    with env.session() as db:
        assert db.query(EraseRequest).count() == 0
    for name in ("run-admin-sales", drawn.upper()):
        assert pe.name_problem(name) is None
        assert env.ask(name)["status"] == pe.PENDING


def test_the_first_administrator_cannot_be_named_like_the_server(env, monkeypatch):
    from app.core import admin_bootstrap
    monkeypatch.setattr(admin_bootstrap.settings, "admin_username", "System")
    monkeypatch.setattr(admin_bootstrap.settings, "admin_password", "A-Long-Enough-Pass-1")
    with env.session() as db:
        with pytest.raises(ValueError, match="server writes"):
            admin_bootstrap.bootstrap_admin(db)
        db.rollback()
        assert db.query(User).count() == 0


def _older_release_made(env, username, *, invitation=False, expires=None):
    with env.session() as db:
        if invitation:
            db.add(AccountInvitation(id=uuid.uuid4(), username=username, role="user", token_prefix="p" * 12,
                                     token_hash="h" * 64, expires_at=expires or T0 + timedelta(days=2),
                                     created_at=T0))
        else:
            db.add(User(id=uuid.uuid4(), username=username, email=None, password_hash="x", role=RoleEnum.USER,
                        is_active=True))
        db.commit()


def test_an_account_an_older_release_let_take_a_server_name_keeps_working_and_every_administrator_is_told(env):
    """An account exactly named like the server is listed (its rows and the server's read alike, and its erase is
    refused); one in another case is not (its rows are told apart by the name itself). A waiting invitation for
    any form of such a name can no longer be accepted, so it is listed too; an expired one is not."""
    _older_release_made(env, "system")
    _older_release_made(env, "System")
    _older_release_made(env, "Server Configuration", invitation=True)
    _older_release_made(env, "server configuration", invitation=True, expires=T0 - timedelta(hours=1))
    ada, bea = env.admin("ada"), env.admin("bea")
    found = pe.report_server_named(env.session, now=T0)
    assert found == {"accounts": ["system"], "invitations": ["Server Configuration"]}
    with env.session() as db:
        told = db.query(Notification).filter(Notification.type == pe.SERVER_NAMED_NOTICE).all()
        assert sorted(str(n.user_id) for n in told) == sorted([str(ada.id)] * 2 + [str(bea.id)] * 2)
        account = [n for n in told if n.user_id == ada.id and '"system"' in n.body]
        invitation = [n for n in told if n.user_id == ada.id and '"Server Configuration"' in n.body]
        assert len(account) == 1 and "keeps working" in account[0].body
        assert "compliance access" in account[0].body and "erase" in account[0].body
        assert len(invitation) == 1 and "can no longer be accepted" in invitation[0].body
        assert all(n.target == "#users" and n.dedup_key for n in told)
        assert db.query(User).filter(User.username == "system").one().is_active
    assert pe.name_problem("system") and pe.name_problem("System") is None


def test_with_no_such_account_nothing_is_told(env):
    env.admin("ada")
    _older_release_made(env, "sysadmin")
    assert pe.report_server_named(env.session, now=T0) == {"accounts": [], "invitations": []}
    with env.session() as db:
        assert db.query(Notification).count() == 0


@pytest.mark.parametrize("text, name, want", [
    ("An administrator changed it", "admin", "An administrator changed it"),
    ("eve.smith shared a file", "eve", "eve.smith shared a file"),
    ("john.eve shared a file", "eve", "john.eve shared a file"),
    ("Shared by eve.", "eve", "Shared by erased-0a0b0c0d."),
    ("eve, bob and eve", "eve", "erased-0a0b0c0d, bob and erased-0a0b0c0d"),
    ("mail eve@example.com", "eve", "mail eve@example.com"),
    ("(eve) was here", "eve", "(erased-0a0b0c0d) was here"),
    ("jo was here", "jo", "jo was here"),
    ("a+b* was here", "a+b*", "erased-0a0b0c0d was here"),
])
def test_a_name_in_free_text_is_replaced_as_a_whole_word_only(text, name, want):
    assert pe.replace_text(text, name, "erased-0a0b0c0d") == want


def test_a_json_value_equal_to_the_name_or_its_fingerprint_is_replaced_whatever_its_length():
    fp = "fp1:0a0b0c0d:" + "a" * 32
    value = {"user": "jo", "q": "jo smith", "fp": fp, "list": ["jo", "x"], "jo": 1, "who": "said eve did"}
    assert pe.replace_json(value, "jo", "erased-0", (fp,)) == {
        "user": "erased-0", "q": "jo smith", "fp": "erased-0", "list": ["erased-0", "x"], "erased-0": 1,
        "who": "said eve did"}
    assert pe.replace_json({"who": "said eve did"}, "eve", "erased-0") == {"who": "said erased-0 did"}


@pytest.mark.parametrize("who", ["account", "credential", "invitation"])
def test_a_name_someone_has_is_refused(env, who):
    env.run_until_sealed()
    with env.session() as db:
        if who == "account":
            db.add(User(id=uuid.uuid4(), username="eve", email="e@example.com", password_hash="x", is_active=False))
        elif who == "credential":
            db.add(TemporaryCredential(id=uuid.uuid4(), user_id=uuid.uuid4(), temp_username="eve", credential_hash="x",
                                       expires_at=env.clock() - timedelta(days=1),
                                       deactivate_at=env.clock() - timedelta(days=1)))
        else:
            db.add(AccountInvitation(id=uuid.uuid4(), username="eve", role="user", token_prefix="p",
                                     token_hash=uuid.uuid4().hex, expires_at=env.clock() + timedelta(days=1)))
        db.commit()
    with pytest.raises(pe.Refused, match="cannot be erased now"):
        env.ask("eve")
    with env.session() as db:
        assert db.query(EraseRequest).count() == 0
    assert [s.kind for s in env.seals()].count("request") == 0


@pytest.mark.parametrize("how", ["expired", "accepted", "revoked"])
def test_an_invitation_that_ended_does_not_hold_the_name(env, how):
    env.run_until_sealed()
    later = env.clock() + timedelta(days=1)
    with env.session() as db:
        db.add(AccountInvitation(id=uuid.uuid4(), username="eve", role="user", token_prefix="p",
                                 token_hash=uuid.uuid4().hex,
                                 expires_at=env.clock() - timedelta(days=1) if how == "expired" else later,
                                 accepted_at=env.clock() if how == "accepted" else None,
                                 revoked_at=env.clock() if how == "revoked" else None))
        db.commit()
    assert env.ask("eve")["status"] == pe.PENDING


def test_an_account_name_in_another_case_does_not_hold_the_name(env):
    env.run_until_sealed()
    env.admin("Eve")
    assert env.ask("eve")["status"] == pe.PENDING


# --------------------------------------------------------------------------- the name sealed and committed to

def test_the_token_opens_only_for_its_own_request(env):
    rid, other = uuid.uuid4(), uuid.uuid4()
    r = b"\x01" * 32
    token = pe.seal_name(env.settings, rid, r, "évé ✓")
    assert pe.open_name(env.settings, rid, token) == (r, "évé ✓")
    with pytest.raises(ValueError):
        pe.open_name(env.settings, other, token)
    raw = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(ValueError):
        pe.open_name(env.settings, rid, raw)
    with pytest.raises(ValueError):
        pe.open_name(env.settings, rid, None)


def test_the_subject_binds_the_request_r_and_the_exact_name():
    rid = uuid.uuid4()
    r = b"\x02" * 32
    s = pe.subject_of(rid, r, "eve")
    assert s != pe.subject_of(rid, r, "Eve") and s != pe.subject_of(rid, b"\x03" * 32, "eve")
    assert s != pe.subject_of(uuid.uuid4(), r, "eve") and len(s) == 32


def test_a_request_writes_its_row_its_seal_and_an_audit_row_that_never_name_the_person(env):
    env.run_until_sealed()
    name = "zelda.unique-person"
    actor = env.admin("ada")
    asked = env.ask(name, actor)
    assert re.fullmatch(r"erased-[0-9a-f]{8}", asked["placeholder"]) and asked["status"] == pe.PENDING
    seal = _seal(env, asked["request_seq"])
    d = seal.detail
    assert d["what"] == "erase" and d["placeholder"] == asked["placeholder"] and d["by"] == "admin"
    assert d["setting"] is None and d["new"] is None and d["user_id"] == str(actor.id)
    assert d["not_before"] == ai.fmt.time_text(seal.sealed_at + timedelta(days=7))
    with env.session() as db:
        row = db.get(EraseRequest, uuid.UUID(asked["id"]))
        r, opened = pe.open_name(env.settings, row.id, row.name_token)
        assert opened == name and pe.subject_of(row.id, r, name).hex() == d["subject"]
        assert row.placeholder == d["placeholder"] and row.request_seq == seal.seq
        assert row.requested_by_name == "ada" and row.status == pe.PENDING
        audit = db.query(AuditLog).filter(AuditLog.action == pe.REQUESTED_ACTION).one()
        assert d["audit_row"] == str(audit.id) and audit.username == "ada"
        assert audit.details["placeholder"] == asked["placeholder"] and audit.details["request_id"] == asked["id"]
        assert "dropped" not in (audit.recorded or {})
        dumped = json.dumps({"seals": [str(s.detail) for s in env.seals()], "audit": audit.details})
        assert name not in dumped
        assert name not in str(db.execute(text("SELECT * FROM erase_requests")).fetchall())
    assert failures(env.verify()) == []


def test_the_notices_name_the_placeholder_never_the_person(env):
    title, body = pe.notice_words("asked", {"placeholder": "erased-0a1b2c3d", "effective_at": "2026-10-27T09:00:00Z"},
                                 "ada")
    assert "erased-0a1b2c3d" in body and "27 October 2026" in body
    for event in ("cancelled", "completed"):
        title, body = pe.notice_words(event, {"placeholder": "erased-0a1b2c3d", "audit_rows": 3, "other_rows": 2})
        assert "erased-0a1b2c3d" in body


def test_a_placeholder_already_taken_is_drawn_again(env, monkeypatch):
    env.run_until_sealed()
    first = env.ask("eve")
    taken = first["placeholder"][len("erased-"):]
    env.admin("erased-77777777")
    with env.session() as db:            # a row the chain holds no request of still holds its placeholder
        db.add(EraseRequest(id=uuid.uuid4(), status=pe.PENDING, placeholder="erased-88888888",
                            requested_at=env.clock()))
        db.commit()
    draws = iter([taken, "77777777", "88888888", "0a0b0c0d"])
    monkeypatch.setattr(pe.secrets, "token_hex", lambda n: next(draws))
    second = env.ask("mallory")
    assert second["placeholder"] == "erased-0a0b0c0d"


def test_a_placeholder_the_chain_holds_is_drawn_again_when_its_row_is_gone(env, monkeypatch):
    env.run_until_sealed()
    first = env.ask("eve")
    with env.session() as db:
        db.query(EraseRequest).delete()
        db.commit()
    draws = iter([first["placeholder"][len("erased-"):], "0a0b0c0e"])
    monkeypatch.setattr(pe.secrets, "token_hex", lambda n: next(draws))
    assert env.ask("mallory")["placeholder"] == "erased-0a0b0c0e"


def test_a_second_erase_of_a_name_already_waiting_is_refused(env):
    env.run_until_sealed()
    env.ask("eve")
    with pytest.raises(pe.Refused, match="already waiting"):
        env.ask("eve")
    assert env.ask("Eve")["status"] == pe.PENDING          # another name: a near miss is asked for separately


def test_an_erase_cannot_be_asked_for_before_the_chain_starts_or_while_sealing_is_stopped(env):
    with pytest.raises(ai.ChainStopped):
        env.ask("eve")
    env.run_until_sealed()
    with env.session() as db:
        db.query(AuditSeal).filter(AuditSeal.seq == env.seals()[-1].seq).delete()
        db.commit()
    env.clock.advance(hours=2)
    env.seal()
    with pytest.raises(ai.ChainStopped):
        env.ask("eve")
    with env.session() as db:
        assert db.query(EraseRequest).count() == 0


# --------------------------------------------------------------------------- cancelling

def test_any_administrator_cancels_a_waiting_erase_and_its_name_is_deleted(env):
    env.run_until_sealed()
    ada = env.admin("ada")
    asked = env.ask("eve", ada)
    bob = env.admin("bob")
    out = env.cancel(asked["id"], bob)
    assert out["status"] == pe.CANCELLED and out["decided_by"] == "bob"
    assert (out["requested_by_id"], out["decided_by_id"]) == (str(ada.id), str(bob.id))
    cancel = [s for s in env.seals() if s.kind == "cancel"][-1]
    assert cancel.detail["cancels"] == asked["request_seq"] and cancel.detail["by"] == "admin"
    with env.session() as db:
        row = db.get(EraseRequest, uuid.UUID(asked["id"]))
        assert row.status == pe.CANCELLED and row.name_token is None and row.decided_by_name == "bob"
        audit = db.query(AuditLog).filter(AuditLog.action == pe.CANCELLED_ACTION).one()
        assert cancel.detail["audit_row"] == str(audit.id) and "eve" not in json.dumps(audit.details)
    assert asked["request_seq"] not in env.view().pending_requests()
    with pytest.raises(pe.Refused, match="no longer waiting: it was cancelled"):
        env.cancel(asked["id"], bob)
    env.passes(24 * 8)
    assert env.erase_seals() == []
    assert failures(env.verify()) == []


def test_an_erase_that_has_begun_or_completed_cannot_be_cancelled(env, monkeypatch):
    from app.core import audit_chain_erase as ae
    from app.core import retention
    env.row(T0 - timedelta(hours=30), username="eve")
    env.row(T0 - timedelta(hours=20), username="eve")
    env.run_until_sealed()
    asked = env.ask("eve")
    env.passes(24 * 7 - 6)
    real = ae.step

    def one_unit(p, w, seq, findings, tried, cache=None):
        out = real(p, w, seq, findings, tried, cache)
        if out[0] == ae.ERASED:
            p.deadline = 0
        return out
    monkeypatch.setattr(ae, "step", one_unit)
    env.clock.advance(hours=6)
    retention.run_pass(env.session, now=env.clock())
    assert env.request_row(asked["id"]).status == pe.RUNNING
    with pytest.raises(pe.Refused, match="has begun"):
        env.cancel(asked["id"], env.admin("bob"))
    monkeypatch.setattr(ae, "step", real)
    env.passes(6)
    with pytest.raises(pe.Refused, match="it was completed"):
        env.cancel(asked["id"], env.admin("carol"))


def test_a_cancel_while_sealing_is_stopped_is_refused_for_an_erase_that_has_begun(env, monkeypatch):
    from app.core import audit_chain_erase as ae
    from app.core import retention
    env.row(T0 - timedelta(hours=30), username="eve")
    env.row(T0 - timedelta(hours=20), username="eve")
    env.run_until_sealed()
    asked = env.ask("eve")
    env.passes(24 * 7 - 6)
    real = ae.step

    def one_unit(p, w, seq, findings, tried, cache=None):
        out = real(p, w, seq, findings, tried, cache)
        if out[0] == ae.ERASED:
            p.deadline = 0
        return out
    monkeypatch.setattr(ae, "step", one_unit)
    env.clock.advance(hours=6)
    retention.run_pass(env.session, now=env.clock())
    with env.session() as db:
        with pytest.raises(pe.Refused, match="has begun"):
            pe.cancel_while_stopped(db, asked["id"], env.admin("bob"))
    assert env.request_row(asked["id"]).name_token is not None


def test_a_cancel_of_an_erase_the_chain_does_not_hold_is_no_erase(env):
    env.run_until_sealed()
    with pytest.raises(LookupError):
        env.cancel(uuid.uuid4(), env.admin("bob"))


def test_a_cancel_while_sealing_is_stopped_ends_it_at_once_and_is_sealed_from_the_database(env):
    env.run_until_sealed()
    asked = env.ask("eve")
    with env.session() as db:
        out = pe.cancel_while_stopped(db, asked["id"], env.admin("bob"))
        db.commit()
    assert out["status"] == pe.CANCELLED and not out["cancellable"]
    row = env.request_row(asked["id"])
    assert row.status == pe.CANCELLED and row.name_token is None
    env.passes(6)
    cancels = [s for s in env.seals() if s.kind == "cancel"]
    assert len(cancels) == 1 and cancels[0].detail["by"] == "database"
    assert asked["request_seq"] not in env.view().pending_requests()


# --------------------------------------------------------------------------- the preview and the list

def test_the_preview_counts_every_store_and_lists_near_misses(env):
    owner = env.admin("owner")
    env.row(T0 - timedelta(hours=30), username="eve")
    env.row(T0 - timedelta(hours=29), username="eve")
    env.row(T0 - timedelta(hours=29), username="EVE")
    env.row(T0 - timedelta(hours=29), username="alice", details={"target_username": "eve"})
    env.run_until_sealed()
    with env.session() as db:
        db.add(SecurityRecord(id=uuid.uuid4(), at=T0, kind="password", name="eve", address="198.51.100.4"))
        db.add(SecurityAlert(id=uuid.uuid4(), event_type="x", severity="info", message="m", username="eve",
                             timestamp=T0))
        db.add(Notification(id=uuid.uuid4(), user_id=owner.id, type="x", title="about eve", created_at=T0))
        db.commit()
    with env.session() as db:
        p = pe.preview(db, "eve", env.clock(), env.st)
    assert p["audit_rows"] == 2 and p["near_misses"] == ["EVE"] and p["refused"] is None
    with env.session() as db:
        # Typed in another form, the name's compatible form finds the rows of the plain one as near misses.
        assert pe.preview(db, "ＥＶＥ", env.clock(), env.st)["near_misses"] == ["EVE", "eve"]
    counts = {s["key"]: s["count"] for s in p["stores"]}
    assert counts["security_records"] == 1 and counts["security_alerts"] == 1 and counts["notifications"] == 1
    assert set(counts) == {s.key for s in pe.STORES}
    assert p["mentioned_by_others"] == 1 and p["delay_days"] == 7
    assert any("other people's audit rows" in t for t in p["not_reached"])
    with env.session() as db:
        assert pe.preview(db, "owner", env.clock(), env.st)["refused"].startswith("an account has this name")
        with pytest.raises(pe.Refused):
            pe.preview(db, "erased-00000000", env.clock(), env.st)


def test_the_preview_counts_rows_recorded_as_a_fingerprint_and_says_rows_with_no_time_are_not_reached(env):
    fp = pe.signin_fingerprint("eve", env.settings)
    env.row(T0 - timedelta(hours=30), username=None, recorded={"signin_name": fp})
    env.row(T0 - timedelta(hours=30), username=None, recorded={"signin_name": "fp1:00000000:" + "b" * 32})
    env.row(T0 - timedelta(hours=29), username="eve")
    env.run_until_sealed()
    with env.engine.begin() as c:            # a row with no time, as early releases wrote some
        c.execute(text("INSERT INTO audit_logs (id, action, status, username) VALUES (:i, 'login_failed', "
                       "'failure', 'eve')"), {"i": uuid.uuid4().hex})
    with env.session() as db:
        p = pe.preview(db, "eve", env.clock(), env.st)
    assert p["audit_rows"] == 2 and p["undated_rows"] == 1
    assert "1 audit rows with no time" in p["not_reached"]


def test_a_waiting_erase_the_chain_holds_no_request_of_is_reported(env):
    from app.core import audit_chain_verify as v
    env.run_until_sealed()
    with env.session() as db:
        db.add(EraseRequest(id=uuid.uuid4(), status=pe.PENDING, placeholder="erased-feedfeed",
                            requested_at=env.clock()))
        db.commit()
    report = v.daily_check(env.session, env.st, env.clock(), force=True)
    assert any("no request seal" in f.message for f in report.findings if f.kind == "unjustified-input")


def test_the_list_says_each_erase_as_the_chain_holds_it(env):
    env.run_until_sealed()
    waiting = env.ask("eve")
    cancelled = env.ask("mallory")
    env.cancel(cancelled["id"], env.admin("bob"))
    with env.session() as db:
        db.add(EraseRequest(id=uuid.uuid4(), status=pe.PENDING, placeholder="erased-feedfeed",
                            requested_at=env.clock()))
        db.commit()
    with env.session() as db:
        listed = {e["placeholder"]: e for e in pe.listing(db, env.st)}
    assert listed[waiting["placeholder"]]["status"] == pe.PENDING and listed[waiting["placeholder"]]["cancellable"]
    assert listed[cancelled["placeholder"]]["status"] == pe.CANCELLED
    assert listed["erased-feedfeed"]["status"] == "not recorded" and not listed["erased-feedfeed"]["cancellable"]
    assert "eve" not in json.dumps(list(listed.values()))


# --------------------------------------------------------------------------- a provider's last test

# What a passed test sign-in keeps on the provider (app/services/sso_sign_in.py, test_summary): who ran it, and what
# a sign-in of that identity would do, which can name the account it would link or create.
PASSED_TEST = {"outcome": "ok", "at": "2026-11-20T10:00:00Z", "tester": "alice",
               "would": "link the account alice by its verified email address and sign it in", "restriction": "passes",
               "claim_names": ["email", "sub"], "config": "fp", "groups": ["g"]}
# What a test that did not pass keeps (failed_test_summary).
FAILED_TEST = {"outcome": "token_invalid", "at": "2026-11-20T10:00:00Z", "tester": "alice",
               "message": "The provider's token could not be verified.", "config": "fp"}


def _provider(db, last_test, created_by_name="root"):
    from app.core.models import SsoProvider
    pid = uuid.uuid4()
    db.add(SsoProvider(id=pid, name=f"p-{pid.hex[:6]}", kind="oidc", state="tested", created_by_name=created_by_name,
                       last_test=json.loads(json.dumps(last_test))))
    return pid


@pytest.mark.parametrize("summary", [PASSED_TEST, FAILED_TEST], ids=["passed", "failed"])
def test_an_erase_gives_the_placeholder_to_a_name_in_a_providers_last_test(env, summary):
    """The tester's name, and a whole-word name in what the sign-in would do, get the placeholder; who configured
    the provider stays, and so do the fingerprint that lets it be turned on and the groups the test saw."""
    from app.core.models import SsoProvider
    env.row(T0 - timedelta(hours=30), username="alice")
    env.run_until_sealed()
    with env.session() as db:
        pid = _provider(db, summary)
        db.commit()
    with env.session() as db:
        counts = {s["key"]: s["count"] for s in pe.preview(db, "alice", env.clock(), env.st)["stores"]}
    assert counts["sso_providers"] == 1
    asked = env.ask("alice")
    env.passes(24 * 7 + 6)
    assert env.request_row(asked["id"]).status == pe.COMPLETED
    ph = asked["placeholder"]
    with env.session() as db:
        row = db.get(SsoProvider, pid)
        last = row.last_test
        assert last["tester"] == ph and "alice" not in json.dumps(last)
        if "would" in summary:
            assert last["would"] == f"link the account {ph} by its verified email address and sign it in"
            assert last["groups"] == ["g"] and last["claim_names"] == ["email", "sub"]
        assert last["config"] == "fp" and last["outcome"] == summary["outcome"]
        assert set(last) == set(summary)
        assert row.created_by_name == "root"
        assert env.request_row(asked["id"]).counts["stores"]["sso_providers"] == 1


def test_a_name_that_is_only_a_field_of_the_last_test_is_left_alone(env):
    """The summary's own field names are not anybody's, and its "config" is the fingerprint the provider is turned
    on against: an erase of a name spelled like either changes nothing there, and is not counted."""
    env.run_until_sealed()
    with env.session() as db:
        _provider(db, PASSED_TEST)
        db.commit()
    for name in ("groups", "tester", "config", "fp"):
        with env.session() as db:
            counts = {s["key"]: s["count"] for s in pe.preview(db, name, env.clock(), env.st)["stores"]}
        assert counts["sso_providers"] == 0, name


# --------------------------------------------------------------------------- what it covers

def _inventory_tables():
    text_ = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    database = text_[text_.index("## Database"):text_.index("## Cache (Redis)")]
    found = set()
    for line in database.splitlines():
        if line.startswith("| `"):
            found.update(re.findall(r"`([a-z_]+)`", line.split("|")[1]))
        elif line.startswith("`") or " holds " in line:
            found.update(t for t in re.findall(r"`([a-z_]+)`", line) if "_" in t or t in ("vaults", "groups"))
    return found


def test_every_table_has_an_erase_handler_or_a_reason():
    assert set(Base.metadata.tables) - set(pe.COVERAGE) == set()
    for key, what in pe.COVERAGE.items():
        assert what and isinstance(what, str)
    for store in pe.STORES:
        assert pe.COVERAGE[store.key] == store.key and store.key in Base.metadata.tables


# Tables from before 0.41.0 that refer to the account that made a row and are declared as holding no person's name;
# no table may join them.
_ACCOUNT_ID_DECLARED_AS_NO_PERSON = frozenset({"email_resources", "email_templates", "note_link_tags",
                                               "receiver_tags", "share_tags"})


def test_a_table_that_refers_to_an_account_is_declared_as_holding_its_id():
    """A column that refers to an account holds a person's id, so its table's entry says so (account ids only, or
    words of its own), never "holds no person's name". The tables named above were declared so before; a new one
    fails here, as one of them would once its entry is corrected and the list not."""
    declared = {name for name, table in Base.metadata.tables.items()
                if any(fk.column.table.name == "users" for fk in table.foreign_keys)
                and pe.COVERAGE.get(name) == pe.NO_PERSON}
    assert declared == _ACCOUNT_ID_DECLARED_AS_NO_PERSON


# The tables of the post-quantum key wraps (app/core/models.py), each entry told by the keys it has to the account.
_PQ_TABLES = ("user_key_components", "user_key_generations", "zk_account_challenges", "zk_envelope_fetches",
              "zk_web_only_choices", "key_wrap_reports", "key_wraps", "vault_team_key_components")


def test_each_table_of_the_key_wraps_says_what_the_accounts_deletion_does_to_it():
    """What the database does to each table when an account is deleted is in its keys to the account
    (tests/test_pq_wraps_pg.py runs them on PostgreSQL): a key that deletes the row says "deleted with the account"
    (a person's key, or a report with its reporter); keys that only empty a column say the table holds account ids
    only (a wrap keeps who wrote and checked it as ids, emptied with that account; a team key who wrote it).
    Mutations: key_wraps' entry made "deleted with the account", or key_wrap_reports' "ids only": caught."""
    for name in _PQ_TABLES:
        actions = {(fk.ondelete or "").upper() for fk in Base.metadata.tables[name].foreign_keys
                   if fk.column.table.name == "users"}
        assert actions, name
        if "CASCADE" in actions:
            assert pe.COVERAGE[name] == pe.DELETED, name
        else:
            assert actions == {"SET NULL"} and pe.COVERAGE[name] == pe.IDS_ONLY, name
    assert pe.COVERAGE["key_wraps"] == pe.IDS_ONLY and pe.COVERAGE["key_wrap_reports"] == pe.DELETED


def test_what_a_case_keeps_of_chats_is_described_as_it_is_kept():
    """A case's records of the chats and calendar events it covers, and of the rooms someone it holds left, have no key
    to the account and are not cleared with it: they go with the case (the data inventory says nothing else deletes
    them). What a hold keeps of a chat is a chat's, not a vault's, and its sealed texts may name the person."""
    inventory = (Path(__file__).resolve().parent.parent / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    for table in ("compliance_case_chats", "compliance_case_events", "compliance_case_event_times",
                  "compliance_case_rooms"):
        assert "with the account" not in pe.COVERAGE[table] and "kept with its case" in pe.COVERAGE[table], table
        assert not any(fk.column.table.name == "users" for fk in Base.metadata.tables[table].foreign_keys), table
    assert "Nothing deletes them" in inventory
    for table in ("held_chat_messages", "held_chat_texts", "held_chat_attachments", "held_chat_conversations",
                  "held_chat_members"):
        assert "of a chat" in pe.COVERAGE[table] and "of a vault" not in pe.COVERAGE[table], table
        assert "may name the person" in pe.COVERAGE[table], table


def test_every_table_the_data_inventory_lists_has_an_erase_handler_or_a_reason():
    tables = _inventory_tables()
    assert {"audit_logs", "security_records", "credential_changes", "erase_requests"} <= tables
    assert tables - set(pe.COVERAGE) == set()


def test_detections_marked_expected_are_not_said_to_be_erased_beyond_what_goes_with_an_account():
    """An entry goes with its maker's account and with the account its match names; an address in its match, or a
    person's name in its reason (which an erase does not rewrite), waits for the pruner. Both the coverage and the
    inventory's row say so, with the bound the code has, and the row tells the administrator what to do first."""
    from app.core import tripwire_expected as te
    bound = te.MAX_DAYS + te.PRUNE_AFTER_DAYS
    what = pe.COVERAGE["tripwire_expected"]
    assert what != pe.DELETED and f"at most {bound} days after it was made" in what
    assert "and with the account its match names" in what and "an erase does not rewrite" in what
    row = next(line for line in (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| `tripwire_expected`"))
    erase = row.rstrip(" |").rsplit("|", 1)[1]
    assert "deleted with the account of the administrator who made it" in erase
    assert "and with the account its match names" in erase and "which an erase does not rewrite" in erase
    assert "does not change it" in erase and f"at most {bound} days after it was made" in erase
    assert "remove an entry whose reason names the person" in erase


def test_the_data_inventory_describes_the_built_in_erase():
    text_ = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    section = text_[text_.index("## Erasing a person"):text_.index("## Retention settings")]
    assert "There is no built-in per-person erasure" not in section
    assert "erased-" in section and "ERASE_BLOCKED_BY_PROTECTED_MINIMUM" in section


def test_deleting_an_account_leaves_its_audit_rows_to_the_database():
    assert User.audit_logs.property.passive_deletes is True


def test_the_host_tool_keeps_the_same_names_from_the_first_administrator():
    """dockvault.py cannot import the app: it keeps its own copy of the names and of their form, which must be the
    app's, or the setup could write an ADMIN_USERNAME the first start refuses."""
    import dockvault as dv
    assert set(dv.SERVER_WRITTEN_NAMES) == set(pe.system_names())
    for name in SERVER_NAME_FORMS + ["systems", "server", "Erased-1", "ada"]:
        assert dv.server_name_form(name) == pe.server_name_form(name), name
