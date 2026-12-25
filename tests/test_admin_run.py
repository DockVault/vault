"""A run of the administration on demand (app/core/admin_run.py, app/api/admin_server.py), offline.

Its record, its Activity rows and the end of its sessions in one transaction (on SQLite); the backstops that close a
record left open, and the process stopping once a beat finds its record closed; tokens that carry the run's id and end
no later than it, refused by another run; sign-in there for administrators, holders of a management grant, auditors
whose right is in force and the holder of a suspended right who may confirm it again only; the process's start, which does none of the start's work, starts no loop but its
heartbeat (by the lifespan's own code), opens nothing when stopped before it served, and never asks for a password;
/health's word; and the token ``gateway`` of ADMIN_ALLOWED_NETWORKS. A real process serving on a published port is the
real-Docker lane's.
"""
import ast
import inspect
import ipaddress
import json
import tempfile
import textwrap
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import jwt
import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import admin_on_demand as aod  # noqa: E402
from app.core import admin_run, security, surfaces  # noqa: E402
from app.core.config import settings  # noqa: E402
# Loaded here, as a combined deployment's web app: loaded first inside a test that sets the user surface, it would
# take the administration's routes off for every test after it in the process.
import app.api.api_server  # noqa: E402,F401

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def on_demand(monkeypatch):
    """An on-demand deployment; ``serve(surface, run)`` makes this process serve ``surface`` with ``run`` its run."""
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setattr(surfaces, "_declared", None)
    monkeypatch.setattr(admin_run, "_current", None)
    monkeypatch.setattr(admin_run, "_stop_reason", None)
    monkeypatch.setattr(admin_run, "_record_closed", False)

    def serve(surface, run=None):
        surfaces.serve_as(surface)
        admin_run.serve(run)
    return serve


def _run(minutes=30, *, boot="b" * 32, now=None):
    now = now or datetime.now(timezone.utc)
    return admin_run.Run(id=uuid.uuid4().hex, until=(now + timedelta(minutes=minutes)).replace(microsecond=0),
                         boot=boot, run_dir="/nowhere")


# --- the run the launcher hands the process --------------------------------------------------------------------

def test_the_run_is_read_from_what_the_launcher_hands_over_and_never_made_up():
    until = int(NOW.timestamp()) + 600
    env = {aod.RUN_ID_ENV: "a" * 32, aod.UNTIL_ENV: str(until), aod.RUN_DIR_ENV: "/tmp/x", aod.BOOT_ENV: "c" * 32}
    run, why = admin_run.from_environment(env, now=NOW)
    assert why is None and run == admin_run.Run("a" * 32, datetime.fromtimestamp(until, tz=timezone.utc), "c" * 32,
                                                "/tmp/x")
    for broken in ({aod.RUN_ID_ENV: ""}, {aod.RUN_ID_ENV: "A" * 32}, {aod.UNTIL_ENV: "soon"},
                   {aod.UNTIL_ENV: str(int(NOW.timestamp()) - 1)},
                   {aod.UNTIL_ENV: str(int(NOW.timestamp()) + 3 * 3600)}, {aod.RUN_DIR_ENV: ""}):
        assert admin_run.from_environment({**env, **broken}, now=NOW)[0] is None, broken
    assert "never by hand" in admin_run.from_environment({}, now=NOW)[1]


# --- tokens and sessions ------------------------------------------------------------------------------------------

def _claims(token):
    return jwt.decode(token, options={"verify_signature": False})


def test_a_token_minted_on_the_administration_carries_its_run_and_ends_with_it(on_demand):
    run = _run(minutes=10)
    on_demand(surfaces.ADMIN, run)
    token = security.create_access_token({"sub": "a1", "session_token": "s"}, expires_delta=timedelta(hours=8))
    claims = _claims(token)
    assert claims["run"] == run.id and claims["aud"] == "admin"
    assert claims["exp"] <= int(run.until.timestamp()), "no later than the run's end"
    assert security.verify_access_token(token) is not None


def test_another_runs_token_and_one_with_no_run_are_refused_on_the_administration(on_demand):
    first = _run()
    on_demand(surfaces.ADMIN, first)
    token = security.create_access_token({"sub": "a1", "session_token": "s"})
    on_demand(surfaces.ADMIN, _run())
    assert security.verify_access_token(token) is None, "an earlier run's token"
    on_demand(surfaces.ADMIN, None)             # the host command: it serves no run
    assert security.verify_access_token(token) is None
    unbound = jwt.encode({"sub": "a1", "aud": "admin", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
                         security._runtime_settings().jwt_secret_key, algorithm=security._runtime_settings().jwt_algorithm)
    on_demand(surfaces.ADMIN, first)
    assert security.verify_access_token(unbound) is None, "an admin-surface token with no run"


def test_the_user_surface_and_a_combined_one_mint_and_take_tokens_as_before(on_demand, monkeypatch):
    on_demand(surfaces.USER, _run())
    token = security.create_access_token({"sub": "a1"}, expires_delta=timedelta(hours=8))
    assert "run" not in _claims(token) and security.verify_access_token(token) is not None
    monkeypatch.setattr(settings, "admin_surface", "combined")
    token = security.create_access_token({"sub": "a1"}, expires_delta=timedelta(hours=8))
    claims = _claims(token)
    assert "run" not in claims and claims["exp"] - claims["iat"] == 8 * 3600
    assert security.verify_access_token(token) is not None


def test_a_session_row_ends_no_later_than_the_run(on_demand):
    run = _run(minutes=10)
    later = run.until + timedelta(days=31)
    assert admin_run.cap(later) == later, "nowhere but the administration on demand"
    on_demand(surfaces.ADMIN, run)
    assert admin_run.cap(later) == run.until and admin_run.cap(None) == run.until
    assert admin_run.cap(later.replace(tzinfo=None)) == run.until.replace(tzinfo=None)
    sooner = run.until - timedelta(minutes=1)
    assert admin_run.cap(sooner) == sooner


def test_the_session_a_sign_in_writes_there_ends_with_the_run(on_demand, db):
    from app.core.models import ActiveSession
    from app.services.auth_service import AuthService
    run = _run(minutes=10)
    on_demand(surfaces.ADMIN, run)
    account = SimpleNamespace(id=uuid.uuid4())
    AuthService(db)._create_session(account, None, "198.51.100.7",
                                    expires_at=datetime.now(timezone.utc) + timedelta(days=31))
    (row,) = db.query(ActiveSession).all()
    assert row.surface == "admin"
    assert row.expires_at.replace(tzinfo=timezone.utc) == run.until


def test_a_renewal_on_the_administration_ends_no_later_than_the_run(on_demand, monkeypatch):
    import app.api.api_server as api
    run = _run(minutes=3)
    on_demand(surfaces.ADMIN, run)
    monkeypatch.setattr(api, "_session_renewal_limit", lambda db: timedelta(hours=12))
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: False)
    monkeypatch.setattr(api, "_setting_int", lambda db, key, default: 60)
    now = datetime.now(timezone.utc)
    _auth_time, expires_at = api._renewal_terms(None, None, {"auth_time": int(now.timestamp())}, now)
    assert expires_at == run.until
    # And the page there is told the run's end, not the limit of a sign-in.
    assert api._stay_until(None, int(now.timestamp())) == int(run.until.timestamp())


# --- sign-in on the administration ----------------------------------------------------------------------------

@pytest.fixture
def grants(monkeypatch):
    """A database holding the management grants of the accounts a test names."""
    from app.core.models import AuditorGrant, UserEndpointPermission
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'grants.db'}")
        UserEndpointPermission.__table__.create(engine)
        AuditorGrant.__table__.create(engine)              # none held: no auditor right in force
        db = sessionmaker(bind=engine)()

        def account(role="USER", *groups):
            from app.core.models import RoleEnum
            user = SimpleNamespace(id=uuid.uuid4(), role=getattr(RoleEnum, role), is_active=True, is_locked=False,
                                   locked_until=None, username="someone")
            for group in groups:
                db.add(UserEndpointPermission(user_id=user.id, endpoint_group=group))
            db.commit()
            return user
        yield SimpleNamespace(db=db, account=account)
        db.close()
        engine.dispose()


def test_only_administrators_and_holders_of_a_management_grant_sign_in_on_the_administration(on_demand, grants):
    plain, viewer = grants.account(), grants.account("USER", "USER_VIEW")
    manager, admin = grants.account("USER", "USER_MANAGE", "USER_VIEW"), grants.account("ADMIN")
    auditor_like = grants.account("USER", "AUDIT_VIEW", "DASHBOARD_VIEW")
    on_demand(surfaces.USER, None)
    assert all(admin_run.may_sign_in(grants.db, a) for a in (plain, viewer, manager, admin, auditor_like))
    on_demand(surfaces.ADMIN, _run())
    assert [admin_run.may_sign_in(grants.db, a) for a in (plain, viewer, manager, admin, auditor_like)] == \
        [False, True, True, True, False], "AUDIT_VIEW without an auditor right in force is no way in"
    plain._is_temp_session = True
    admin._is_temp_session = True
    assert not admin_run.may_sign_in(grants.db, admin), "a temporary credential keeps its maker's role, not a grant"


def test_the_refusal_there_is_the_one_a_wrong_password_gets(on_demand, grants, monkeypatch):
    from app.core import sign_in_lockout
    from app.services import sign_in
    monkeypatch.setattr(sign_in_lockout, "lock_in_force", lambda db, user_id, address: None)
    on_demand(surfaces.ADMIN, _run())
    with pytest.raises(HTTPException) as refused:
        sign_in.refuse_unless_the_account_may_sign_in(grants.db, grants.account(), "198.51.100.7")
    assert (refused.value.status_code, refused.value.detail) == (401, "Invalid username or password")
    sign_in.refuse_unless_the_account_may_sign_in(grants.db, grants.account("ADMIN"), "198.51.100.7")
    sign_in.refuse_unless_the_account_may_sign_in(grants.db, grants.account("USER", "USER_VIEW"), "198.51.100.7")


@pytest.fixture
def accounts():
    """Accounts with passwords on SQLite, for the password door itself (AuthService.authenticate_user)."""
    from app.core.models import (ActiveSession, AuditLog, AuditorGrant, SignInLockout, SignInPhantom, User,
                                 UserEndpointPermission)
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'door.db'}", connect_args={"timeout": 60})
        for model in (User, AuditLog, SignInLockout, SignInPhantom, ActiveSession, UserEndpointPermission,
                      AuditorGrant):
            model.__table__.create(engine)
        yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
        engine.dispose()


def _account_with_a_session(Session, role, *groups):
    from app.core.models import ActiveSession, RoleEnum, User, UserEndpointPermission
    from app.core.security import hash_password
    from app.core.session_hash_utils import hash_session_token
    s = Session()
    user = User(username=f"u_{uuid.uuid4().hex[:8]}", password_hash=hash_password("right-password-123"),
                role=getattr(RoleEnum, role))
    s.add(user)
    s.flush()
    for group in groups:
        s.add(UserEndpointPermission(user_id=user.id, endpoint_group=group))
    s.add(ActiveSession(session_token=hash_session_token(uuid.uuid4().hex), user_id=user.id, ip_address="198.51.100.7",
                        is_active=True, revoked=False, surface="user", channel="web"))
    s.commit()
    found = (user.id, user.username)
    s.close()
    return found


def _password_door(Session, username):
    from app.services import auth_service
    s = Session()
    svc = auth_service.AuthService(s)
    svc._check_rate_limit = lambda *a, **k: None
    try:
        return svc.authenticate_user(username, "right-password-123", "198.51.100.7")
    finally:
        s.close()


def _sign_in_traces(Session, user_id):
    from app.core.models import ActiveSession, User
    s = Session()
    try:
        user = s.query(User).filter(User.id == user_id).first()
        rows = s.query(ActiveSession).filter(ActiveSession.user_id == user_id).all()
        return user.last_login, sorted((r.surface, bool(r.is_active)) for r in rows)
    finally:
        s.close()


def test_the_password_door_refuses_anyone_else_before_anything_of_a_sign_in_is_written(on_demand, accounts,
                                                                                       monkeypatch):
    """A plain user with the right password at the administration's door: the answer a wrong password gets, and
    the user's session at the web address untouched (a sign-in would have ended it), no last sign-in stamped, no
    session of its own."""
    from app.services import auth_service
    on_demand(surfaces.ADMIN, _run())
    plain_id, plain_name = _account_with_a_session(accounts, "USER")
    with pytest.raises(auth_service.InvalidCredentialsError) as refused:
        _password_door(accounts, plain_name)
    assert str(refused.value) == admin_run.NOT_A_MANAGER_REASON
    assert _sign_in_traces(accounts, plain_id) == (None, [("user", True)])
    manager_id, manager_name = _account_with_a_session(accounts, "USER", "USER_VIEW")
    _user, token = _password_door(accounts, manager_name)
    last_login, sessions = _sign_in_traces(accounts, manager_id)
    assert token and last_login is not None and sessions == [("admin", True), ("user", False)]


def test_every_door_and_the_renewal_ask_it(on_demand, grants):
    """Every finished sign-in goes through finish, which asks refuse_unless_the_account_may_sign_in (and again in
    the account's turn); a temporary credential is refused there and at its door before it is checked; a renewal
    asks too."""
    from app.services import sign_in
    on_demand(surfaces.ADMIN, _run())
    temporary = sign_in.SignInResult(grants.account("ADMIN"), [sign_in.PASSWORD], "198.51.100.7", is_temporary=True)
    with pytest.raises(HTTPException) as refused:
        sign_in.finish(grants.db, temporary)
    assert refused.value.detail == "Invalid username or password"
    with pytest.raises(HTTPException) as refused:
        sign_in.refuse_renewal_by_the_sign_in_rules(grants.db, grants.account(), {"amr": ["pwd"]})
    assert refused.value.status_code == 403
    for name in ("finish", "in_the_accounts_turn"):
        assert "refuse_unless_the_account_may_sign_in(db, user, result.client_ip)" in inspect.getsource(
            getattr(sign_in, name))
    from app.api import api_server
    door = inspect.getsource(api_server.login)
    temp = door[door.index('if login_request.username.startswith("temp_"):'):]
    assert temp.index("signs_in_managers_only()") < temp.index("authenticate_temporary_credential")


# --- the record --------------------------------------------------------------------------------------------------

@pytest.fixture
def db(monkeypatch):
    from app.core.models import ActiveSession, AuditLog, ChunkedUploadSession, SystemSetting
    import app.api.api_server as api
    monkeypatch.setattr(api, "_guarded_publish_force", lambda channel, message: True)
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'run.db'}")
        for model in (ActiveSession, AuditLog, ChunkedUploadSession, SystemSetting):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def _rows(db):
    from app.core.models import AuditLog
    out = []
    for row in db.query(AuditLog).order_by(AuditLog.timestamp).all():
        details = row.details if isinstance(row.details, dict) else json.loads(row.details or "{}")
        out.append((row.action, row.username, details))
    return out


def _session(db, surface, *, revoked=False):
    from app.core.models import ActiveSession
    from app.core.session_hash_utils import hash_session_token
    row = ActiveSession(session_token=hash_session_token(uuid.uuid4().hex), user_id=uuid.uuid4(),
                        ip_address="198.51.100.7", is_active=True, revoked=revoked, surface=surface)
    db.add(row)
    db.commit()
    return row.id


def _taken(db, surface):
    from app.core.models import ActiveSession
    return db.query(ActiveSession).filter(ActiveSession.surface == surface, ActiveSession.revoked.is_(False)).count()


def test_opening_a_run_writes_its_record_its_row_and_ends_the_earlier_sessions_together(db):
    for _ in range(2):
        _session(db, "admin")
    _session(db, "admin", revoked=True)
    _session(db, "user")
    run = _run(minutes=30, now=NOW)
    assert admin_run.open_run(db, run, port=8001, now=NOW) == 2
    assert _taken(db, "admin") == 0 and _taken(db, "user") == 1, "the user surface's sessions are left as they are"
    record = admin_run.recorded(db)
    assert record == {"run": run.id, "until": "2026-12-01T12:30:00Z", "port": 8001, "by": "operator@host",
                      "boot": "b" * 32, "opened_at": "2026-12-01T12:00:00Z", "beat": "2026-12-01T12:00:00Z",
                      "closed_at": None, "reason": None}
    assert _rows(db) == [("admin_surface_started", "operator@host",
                          {"run_id": run.id, "window_minutes": 30, "ends_at": "2026-12-01T12:30:00Z", "port": 8001,
                           "terminated_count": 2, "by": "host operator"})]


def test_a_run_whose_row_cannot_be_written_is_never_opened(db, monkeypatch):
    """One transaction: nothing of it is written, and the process must not serve."""
    from app.services.audit_logger import AuditLogger
    _session(db, "admin")

    def broken(self, **kw):
        raise RuntimeError("the row cannot be built")
    monkeypatch.setattr(AuditLogger, "build_row", broken)
    with pytest.raises(RuntimeError):
        admin_run.open_run(db, _run(now=NOW), port=8001, now=NOW)
    db.rollback()
    assert admin_run.recorded(db) is None and _taken(db, "admin") == 1 and _rows(db) == []


def test_closing_a_run_ends_its_sessions_and_says_who_stopped_it(db):
    run = _run(minutes=30, now=NOW)
    admin_run.open_run(db, run, port=8001, now=NOW)
    _session(db, "admin")
    _session(db, "user")
    later = NOW + timedelta(minutes=5)
    assert admin_run.close_run(db, _run(now=NOW), admin_run.STOPPED_REASON, now=later) is False, "another run's"
    assert admin_run.close_run(db, run, admin_run.STOPPED_REASON, now=later) is True
    assert _taken(db, "admin") == 0 and _taken(db, "user") == 1
    record = admin_run.recorded(db)
    assert (record["closed_at"], record["reason"]) == ("2026-12-01T12:05:00Z", "stopped")
    assert _rows(db)[-1] == ("admin_surface_stopped", "operator@host",
                             {"run_id": run.id, "reason": "stopped", "terminated_count": 1, "opening_accounts": 0,
                              "by": "host operator"})
    assert admin_run.close_run(db, run, admin_run.STOPPED_REASON, now=later) is False, "closed once"
    assert len(_rows(db)) == 2


@pytest.mark.parametrize("reason", [admin_run.TIME_UP, admin_run.EXITED])
def test_a_run_that_ends_on_its_own_is_the_systems(db, reason):
    run = _run(now=NOW)
    admin_run.open_run(db, run, port=8001, now=NOW)
    admin_run.close_run(db, run, reason, now=NOW + timedelta(minutes=30))
    assert _rows(db)[-1] == ("admin_surface_ended", None, {"run_id": run.id, "reason": reason,
                                                           "terminated_count": 0, "opening_accounts": 0})


def test_a_failed_close_leaves_the_record_open_for_a_backstop(db, monkeypatch):
    from app.services.audit_logger import AuditLogger
    run = _run(now=NOW)
    admin_run.open_run(db, run, port=8001, now=NOW)
    _session(db, "admin")
    monkeypatch.setattr(AuditLogger, "build_row", lambda self, **kw: (_ for _ in ()).throw(RuntimeError("no row")))
    with pytest.raises(RuntimeError):
        admin_run.close_run(db, run, admin_run.TIME_UP, now=NOW)
    db.rollback()
    assert admin_run.is_open(admin_run.recorded(db)) and _taken(db, "admin") == 1


def test_a_run_left_open_is_closed_by_the_next_opening(db):
    first = _run(minutes=10, now=NOW)
    admin_run.open_run(db, first, port=8001, now=NOW)
    second = _run(minutes=10, now=NOW + timedelta(minutes=20))
    admin_run.open_run(db, second, port=8001, now=NOW + timedelta(minutes=20))
    actions = [(a, d.get("run_id"), d.get("reason")) for a, _u, d in _rows(db)]
    assert actions == [("admin_surface_started", first.id, None), ("admin_surface_ended", first.id, "time_up"),
                       ("admin_surface_started", second.id, None)]
    assert admin_run.recorded(db)["run"] == second.id


def test_the_web_processs_start_closes_a_run_another_start_left_open(db):
    run = _run(minutes=30, boot="1" * 32, now=NOW)
    admin_run.open_run(db, run, port=8001, now=NOW)
    assert admin_run.close_left_open(db, boot="1" * 32, now=NOW) is None, "its own start's run stays"
    _session(db, "admin")
    assert admin_run.close_left_open(db, boot="2" * 32, now=NOW + timedelta(minutes=1)) == admin_run.EXITED
    assert not admin_run.is_open(admin_run.recorded(db)) and _taken(db, "admin") == 0
    assert _rows(db)[-1] == ("admin_surface_ended", None, {"run_id": run.id, "reason": "exited",
                                                           "terminated_count": 1, "opening_accounts": 0})
    assert admin_run.close_left_open(db, boot="2" * 32, now=NOW) is None, "nothing left to close"


def test_the_session_cleanup_closes_a_run_whose_heartbeat_stopped(db):
    run = _run(minutes=30, now=NOW)
    admin_run.open_run(db, run, port=8001, now=NOW)
    beat_at = NOW + timedelta(minutes=5)
    assert admin_run.beat(db, run, now=beat_at)
    fresh = beat_at + timedelta(seconds=admin_run.STALE_SECONDS)
    assert admin_run.close_if_stale(db, now=fresh) is None
    assert admin_run.close_if_stale(db, now=fresh + timedelta(seconds=1)) == admin_run.EXITED
    assert not admin_run.beat(db, run, now=fresh), "a closed record takes no beat"


def test_the_start_and_the_cleanup_call_the_backstops():
    from app.api import api_server
    assert "admin_run.close_left_open(db, boot=admin_run.current_boot())" in inspect.getsource(
        api_server._close_an_administration_left_open)
    cleanup = inspect.getsource(api_server.cleanup_expired_sessions)
    assert "admin_run.close_if_stale(db)" in cleanup and "admin_run.on_demand()" in cleanup


def test_the_rows_are_in_the_catalogue_and_every_detail_is_kept():
    from app.core import audit_catalog, audit_privacy
    from app.services import activity_events
    for action, automatic in (("admin_surface_started", False), ("admin_surface_stopped", False),
                              ("admin_surface_ended", True)):
        entry = audit_catalog.lookup(action)
        assert entry is not None and entry.category == "administration" and entry.automatic is automatic
    for key in ("run_id", "window_minutes", "ends_at", "port", "terminated_count", "reason", "by"):
        assert audit_privacy.DETAIL_KEYS.get(key) == audit_privacy.IDENTIFIER, key
    assert audit_privacy.DETAIL_KEYS.get("opening_accounts") == audit_privacy.COUNT
    # Started and stopped are the server's operator's, from the host; an end on its own is the system's, and names no one.
    from types import SimpleNamespace
    for action, by_operator in (("admin_surface_started", True), ("admin_surface_stopped", True),
                                ("admin_surface_ended", False)):
        row = SimpleNamespace(user_id=None, username="operator@host" if by_operator else None, action=action)
        assert activity_events.is_host_operator(row) is by_operator, action


# --- the process's start: no start's work, no loop --------------------------------------------------------------

_FORBIDDEN = {"init_db", "_run_lightweight_migrations", "mark_ready", "one_at_a_time.turn", "ensure_host_key",
              "cleanup_expired_sessions", "transfer_census.run_forever", "file_expiry.prepare_at_startup",
              "file_expiry.run_forever", "retention.run_forever", "expiry_reminders.run_forever", "owner_notices.start",
              "background_maintenance.start_background", "log_sink.init_sink", "_end_sessions_on_a_new_surface_mode",
              "_record_the_deployment_profile", "_close_an_administration_left_open", "_seed_admin_user",
              "report_server_named"}
_REQUIRED = {"check_at_startup", "one_at_a_time.wait_until_ready", "settings_registry.start", "audit_privacy.start",
             "admin_run.open_unless_stopped", "admin_run.close_now", "settings_registry.stop", "audit_privacy.stop",
             "admin_run.beat_forever", "owner_notices.serve_wakes",
             "owner_notices.stop_serving_wakes"}


def _called(function):
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            names.add(ast.unparse(node.func))
        if isinstance(node, (ast.Name, ast.Attribute)):
            names.add(ast.unparse(node))           # a function handed over (to_thread) counts as called
    return names


def test_the_administrations_start_does_none_of_the_starts_work_and_starts_no_loop():
    from test_one_at_a_time import ONCE
    from app.api import api_server
    called = _called(api_server._on_demand_administration_lifespan)
    bare = {name.rsplit(".", 1)[-1] for name in called}
    assert not (called & _FORBIDDEN) and not (bare & (ONCE - {"start"})), sorted((called & _FORBIDDEN) | (bare & ONCE))
    assert _REQUIRED <= called, sorted(_REQUIRED - called)


def test_the_lifespan_turns_to_it_before_any_of_the_starts_work():
    from app.api import api_server
    tree = ast.parse(textwrap.dedent(inspect.getsource(api_server.lifespan)))
    body = tree.body[0].body
    branch = next(node for node in body if isinstance(node, ast.If))
    assert "current_surface()" in ast.unparse(branch.test) and "ADMIN" in ast.unparse(branch.test)
    assert "_on_demand_administration_lifespan(app)" in ast.unparse(branch.body)
    assert isinstance(branch.body[-1], ast.Return), "nothing after the branch runs for the administration"
    boot = next(w for w in ast.walk(tree) if isinstance(w, ast.With)
                and "one_at_a_time.BOOT" in ast.unparse(w.items[0].context_expr))
    first_work = min(n.lineno for n in body if n is not branch and not isinstance(n, (ast.Expr, ast.ImportFrom)))
    assert branch.lineno < first_work <= boot.lineno


def test_the_administration_stops_on_its_launchers_word_its_time_or_its_input_ending(on_demand):
    from app.api import admin_server
    run = _run(minutes=1)
    admin_run.serve(run)
    assert admin_run.stop_reason(run, now=run.until - timedelta(seconds=1)) == admin_run.EXITED
    assert admin_run.stop_reason(run, now=run.until) == admin_run.TIME_UP
    admin_run.note_stop(admin_run.STOPPED_REASON)
    admin_run.note_stop(admin_run.TIME_UP)
    assert admin_run.stop_reason(run, now=run.until) == admin_run.STOPPED_REASON, "the first reason said stands"
    assert aod.stop_reason_of("stop stopped\n") == "stopped" and aod.stop_reason_of("stop now") is None
    source = inspect.getsource(admin_server)
    assert "admin_run.note_stop(admin_run.EXITED)" in source and "alarm(" in source
    assert 'LISTEN_HOST = "0.0.0.0"' in source


def test_the_administration_refuses_to_start_where_it_has_nothing_to_serve_or_no_networks(on_demand):
    candidate = SimpleNamespace(admin_surface="combined", admin_allowed_networks="gateway")
    assert "not on_demand" in admin_run.start_problem(candidate)
    candidate = SimpleNamespace(admin_surface="on_demand", admin_allowed_networks=" ")
    assert admin_run.start_problem(candidate) == admin_run.EMPTY_NETWORKS
    candidate = SimpleNamespace(admin_surface="on_demand", admin_allowed_networks="gateway")
    assert admin_run.start_problem(candidate) is None


def test_by_hand_the_administrations_process_refuses_before_it_loads_anything(monkeypatch, capsys):
    from app.api import admin_server
    for name in (aod.RUN_ID_ENV, aod.UNTIL_ENV, aod.RUN_DIR_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(surfaces, "_declared", None)
    assert admin_server.main([]) == 2
    assert "never by hand" in capsys.readouterr().err


# --- /health ----------------------------------------------------------------------------------------------------

def _health(monkeypatch):
    import app.api.api_server as api
    from app.core import health
    monkeypatch.setattr(api, "check_db_connection", lambda: True)
    monkeypatch.setattr(api, "redis_circuit_open", lambda: True)
    monkeypatch.setattr(health, "check_sftp_status", lambda: "disabled")
    monkeypatch.setattr(health, "check_storage_status", lambda: "writable")
    monkeypatch.setattr(health, "check_schema_state", lambda: "complete")
    return run_coroutine(api.health_check())


def test_health_says_whether_the_administration_runs_on_demand_and_never_until_when(on_demand, monkeypatch,
                                                                                    tmp_path):
    run_dir = str(tmp_path / "admin-run")
    assert aod.prepare_run_dir(run_dir) is None
    monkeypatch.setattr(aod, "RUN_DIR", run_dir)
    assert _health(monkeypatch)["admin_surface"] == "off"
    until = aod.iso(datetime.now(timezone.utc).timestamp() + 600)
    aod.write_whole(str(Path(run_dir, aod.STATE_FILE)),
                    {"boot": "x", "supervisor": 1, "admin": {"state": "running", "until": until}})
    body = _health(monkeypatch)
    assert body["admin_surface"] == "running" and until not in json.dumps(body)
    monkeypatch.setattr(settings, "admin_surface", "combined")
    assert "admin_surface" not in _health(monkeypatch), "a combined deployment's answer is as before"


def test_the_image_health_check_does_not_count_it():
    source = (ROOT / "app" / "core" / "healthcheck.py").read_text(encoding="utf-8")
    assert "admin_surface" not in source


# --- the token gateway ------------------------------------------------------------------------------------------

@pytest.fixture
def gateway(monkeypatch):
    from app.core import admin_access
    found = {"now": (ipaddress.ip_address("172.18.0.1"),)}
    monkeypatch.setattr(admin_access, "_gateways", lambda: found["now"])
    admin_access._parse.cache_clear()
    yield found
    admin_access._parse.cache_clear()


def test_the_token_names_exactly_the_containers_gateway(gateway):
    from app.core import admin_access
    for entry in ("gateway", " Gateway ", "GATEWAY"):
        assert admin_access.problems(SimpleNamespace(admin_allowed_networks=entry)) == []
    rule = admin_access._parse("gateway", "")
    assert rule.networks == (ipaddress.ip_network("172.18.0.1/32"),)
    assert admin_access.refusal(rule, "172.18.0.1", "") is None
    assert admin_access.refusal(rule, "172.18.0.2", "") == admin_access.NETWORK
    assert admin_access.refusal(rule, "127.0.0.1", "") == admin_access.NETWORK
    wide = admin_access._parse("172.16.0.0/12", "")
    assert admin_access.refusal(wide, "172.18.0.1", "") == admin_access.NETWORK, "a range never covers it"
    both = admin_access._parse("gateway,10.0.0.0/8", "")
    assert both.networks == (ipaddress.ip_network("172.18.0.1/32"), ipaddress.ip_network("10.0.0.0/8"))


def test_the_token_with_no_gateway_stops_the_start_and_allows_no_address(gateway):
    from app.core import admin_access
    gateway["now"] = ()
    said = admin_access.problems(SimpleNamespace(admin_allowed_networks="gateway"))
    assert said == ["ADMIN_ALLOWED_NETWORKS: 'gateway' names the container's gateway, but this process has no "
                    "default route to take it from"]
    rule = admin_access._parse("gateway", "")
    assert not rule.empty, "never the empty list, which allows any"
    for address in ("172.18.0.1", "127.0.0.1", "::1", "203.0.113.9"):
        assert admin_access.refusal(rule, address, "") == admin_access.NETWORK


def test_on_demand_the_gateways_caveat_names_the_administrations_port(gateway):
    from app.core import admin_access
    nets = admin_access._parse("gateway", "").networks
    combined = admin_access.address_caveats(nets, SimpleNamespace(admin_surface="combined"), "X", "X lists")
    on_demand = admin_access.address_caveats(nets, SimpleNamespace(admin_surface="on_demand"), "X", "X lists")
    assert "WEB_BIND=127.0.0.1" in combined[0] and "ADMIN_API_PORT" in on_demand[0]


# --- a run whose record is closed, or that is stopped before it served ------------------------------------------

def test_a_beat_that_finds_the_record_closed_stops_the_run_and_it_takes_no_token_after(on_demand):
    run = _run()
    on_demand(surfaces.ADMIN, run)
    said, answers = [], iter([True, False])
    token = security.create_access_token({"sub": "a1", "session_token": "s"})
    assert security.verify_access_token(token) is not None
    run_coroutine(admin_run.beat_forever(run, beat=lambda r: next(answers), seconds=0, say=said.append))
    assert admin_run.stop_asked() and admin_run.stop_reason(run) == admin_run.EXITED
    assert security.verify_access_token(token) is None, "a run never serves after its record is closed"
    assert any("closed while it served" in line for line in said)


def test_a_beat_that_fails_is_no_closed_record_and_the_run_goes_on(on_demand):
    run = _run()
    on_demand(surfaces.ADMIN, run)
    seen, said = [], []

    def beat(r):
        seen.append(admin_run.stop_asked())
        if len(seen) <= 2:
            raise ConnectionError("the database is out of reach")
        return len(seen) < 4                      # then open, then found closed
    run_coroutine(admin_run.beat_forever(run, beat=beat, seconds=0, say=said.append))
    assert seen == [False, False, False, False], "two failed beats stopped nothing"
    assert sum("was not written (ConnectionError)" in line for line in said) == 2
    assert admin_run.stop_asked()


def test_the_watcher_ends_the_server_as_soon_as_a_stop_is_said(on_demand, tmp_path):
    from app.api import admin_server
    run = admin_run.Run(id="a" * 32, until=datetime.now(timezone.utc) + timedelta(minutes=5), boot="b" * 32,
                        run_dir=str(tmp_path))
    admin_run.serve(run)
    server = SimpleNamespace(started=True, should_exit=False)

    async def watch_then_stop():
        import asyncio
        task = asyncio.ensure_future(admin_server._watch(server, run, every=0.01))
        await asyncio.sleep(0.05)
        assert not server.should_exit and not task.done()
        admin_run.record_closed()                  # what a beat that found the record closed says
        await asyncio.wait_for(task, 2)
    run_coroutine(watch_then_stop())
    assert server.should_exit and aod.serving_run(str(tmp_path)) == run.id


def test_a_stop_said_before_the_record_is_opened_opens_nothing(on_demand, monkeypatch):
    run = _run()
    admin_run.serve(run)
    opened = []
    monkeypatch.setattr(admin_run, "open_now", lambda r, port: opened.append(r) or 0)
    assert admin_run.open_unless_stopped(run, port=8001) == 0 and opened == [run]
    admin_run.note_stop(admin_run.STOPPED_REASON)
    with pytest.raises(admin_run.StoppedBeforeServing):
        admin_run.open_unless_stopped(run, port=8001)
    assert opened == [run], "no record, no row, no session ended"


def test_a_stop_that_came_while_it_loaded_ends_the_process_before_it_serves(on_demand, monkeypatch, tmp_path, capsys):
    import sys
    from app.api import admin_server
    from app.core import config
    run_dir = str(tmp_path / "admin-run")
    assert aod.prepare_run_dir(run_dir) is None
    until = str(int(datetime.now(timezone.utc).timestamp()) + 600)
    for name, value in ((aod.RUN_ID_ENV, "c" * 32), (aod.UNTIL_ENV, until), (aod.RUN_DIR_ENV, run_dir),
                        (aod.BOOT_ENV, "d" * 32)):
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(settings, "admin_allowed_networks", "gateway")
    monkeypatch.setattr(admin_server, "_arm_alarm", lambda run: None)
    monkeypatch.setattr(admin_server, "_read_stops", lambda stdin=None: admin_run.note_stop(admin_run.STOPPED_REASON))
    asked = []
    monkeypatch.setattr(config, "bootstrap_entrypoint", lambda component, **kw: asked.append((component, kw)))

    class _NeverServes:
        def __getattr__(self, name):
            raise AssertionError("the server was started")
    monkeypatch.setitem(sys.modules, "uvicorn", _NeverServes())
    assert admin_server.main([]) == 0
    assert admin_server.STOPPED_BEFORE_SERVING in capsys.readouterr().out
    assert asked == [("ADMIN", {"interactive": False})], "never asks for a password: its input is the launcher's"


def test_the_lifespan_opens_through_the_check_for_a_stop():
    from app.api import api_server
    called = _called(api_server._on_demand_administration_lifespan)
    assert "admin_run.open_unless_stopped" in called and "admin_run.open_now" not in called


# --- a start that cannot ask for a password ----------------------------------------------------------------------

def test_only_the_administrations_process_starts_without_asking_for_a_password(monkeypatch):
    from app.core import config, database
    seen = []
    monkeypatch.setattr(config, "initialize_runtime", lambda **kw: seen.append(kw["interactive"]) or settings)
    monkeypatch.setattr(database, "initialize_consumers", lambda **kw: None)
    config.bootstrap_entrypoint("SFTP")
    config.bootstrap_entrypoint("ADMIN", interactive=False)
    assert seen == [True, False]
    starts = {}
    for rel in ("app/api/api_server.py", "app/sftp/sftp_server.py", "app/api/admin_server.py"):
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        (call,) = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                   and getattr(n.func, "id", getattr(n.func, "attr", None)) == "bootstrap_entrypoint"]
        starts[rel] = {k.arg: ast.unparse(k.value) for k in call.keywords}
    assert starts == {"app/api/api_server.py": {}, "app/sftp/sftp_server.py": {},
                      "app/api/admin_server.py": {"interactive": "False"}}


# --- auditors ----------------------------------------------------------------------------------------------------

@pytest.fixture
def auditors(monkeypatch):
    """Accounts and an auditor right on SQLite, the right's own rules applied (app/core/auditor_rights.py)."""
    from app.api import api_server as api
    from app.core import admin_grants, auditor_rights as rights, compliance_settings as cs
    from app.core import credential_changes as cc
    from app.core.models import (AccountInvitation, AdminGrant, AuditLog, AuditorGrant, CredentialChange,
                                 PasswordResetToken, RoleEnum, SecondFactorEnrollment, SecondFactorRecoveryCode, User,
                                 UserEndpointPermission, UserSSHKey, WebAuthnCredential)
    values = {key: cs.current(key) for key in cs.KEYS}
    monkeypatch.setattr(cs, "current", lambda key: values[key])
    monkeypatch.setattr(rights, "deliver", lambda notices: None)
    monkeypatch.setattr(api, "_revoke_sessions", lambda db, **kw: 0)
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'auditors.db'}")
        copies = sa.MetaData()
        for model in (User, AdminGrant, CredentialChange, AuditLog, AuditorGrant, SecondFactorEnrollment,
                      SecondFactorRecoveryCode, UserSSHKey, AccountInvitation, PasswordResetToken,
                      WebAuthnCredential, UserEndpointPermission):
            table = model.__table__.to_metadata(copies)
            for column in table.columns:
                if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                    column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
        copies.create_all(engine)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()

        def user(name, role=RoleEnum.USER):
            u = User(username=name, email=f"{name}@example.test", password_hash="x", role=role, is_active=True,
                     is_locked=False)
            db.add(u)
            db.commit()
            if role == RoleEnum.ADMIN:
                admin_grants.record(db, u.id, granted_by_id=None, granted_by_name=cc.HOST_OPERATOR,
                                    now=rights.utcnow() - timedelta(days=400))
            db.add(SecondFactorEnrollment(user_id=u.id, method="totp", secret_enc="sealed", status="active"))
            db.commit()
            return u
        ada, bob = user("ada", RoleEnum.ADMIN), user("bob", RoleEnum.ADMIN)
        yield SimpleNamespace(db=db, rights=rights, user=user, ada=ada, bob=bob)
        db.close()
        engine.dispose()


def test_an_auditor_whose_right_is_in_force_signs_in_on_the_administration(on_demand, auditors):
    rights, db = auditors.rights, auditors.db
    uma = auditors.user("uma")
    grant = rights.propose(db, uma, proposer=auditors.ada, now=rights.utcnow() - timedelta(hours=2))
    db.commit()
    on_demand(surfaces.ADMIN, _run())
    assert rights.auditor_live(db, uma).live is False
    assert admin_run.may_sign_in(db, uma) is False, "a right proposed and not approved is no way in"
    rights.approve(db, grant, approver=auditors.bob, now=rights.utcnow() - timedelta(hours=1))
    db.commit()
    assert rights.auditor_live(db, uma).live is True
    assert admin_run.may_sign_in(db, uma) is True
    grant.expires_at = rights.utcnow() - timedelta(minutes=1)        # its time ran out
    db.commit()
    assert rights.auditor_live(db, uma).live is False
    assert admin_run.may_sign_in(db, uma) is False, "a right past its end is no way in"


def test_the_holder_of_a_suspended_right_signs_in_on_the_administration_to_confirm_it_again(on_demand, auditors,
                                                                                             monkeypatch):
    """Confirming a suspended right again is served only by the administration, and every stop of a run ends the
    sessions there: the holder who may confirm it again signs in to do it, also while they still owe a password of
    their own. A right they can never confirm again themselves (a role that may not hold it), one that has ended or
    whose time ran out while suspended, one taken back, a right not in force for any other reason, and a temporary
    credential are no way in."""
    from app.core import password_origin, sign_in_lockout
    from app.core.models import RoleEnum
    from app.services import sign_in
    monkeypatch.setattr(sign_in_lockout, "lock_in_force", lambda db, user_id, address: None)
    rights, db = auditors.rights, auditors.db

    def holder(name):
        account = auditors.user(name)
        grant = rights.propose(db, account, proposer=auditors.ada, now=rights.utcnow() - timedelta(hours=2))
        db.commit()
        rights.approve(db, grant, approver=auditors.bob, now=rights.utcnow() - timedelta(hours=1))
        db.commit()
        return account, grant

    def suspended(grant, reason):
        rights.suspend(db, grant, reason)
        db.commit()
        assert grant.status == "suspended"

    (uma, uma_grant), (pat, pat_grant), (eve, eve_grant) = holder("uma"), holder("pat"), holder("eve")
    (vic, vic_grant), (kim, kim_grant) = holder("vic"), holder("kim")
    on_demand(surfaces.ADMIN, _run())
    assert all(admin_run.may_sign_in(db, a) for a in (uma, pat, eve, vic, kim)), "in force: in"

    # Suspended, and the holder may confirm it again: in, with no power of the right.
    suspended(uma_grant, "deactivated")
    standing = rights.auditor_live(db, uma)
    assert (standing.live, standing.reason) == (False, rights.SUSPENDED)
    assert rights.reconfirm_problem(db, uma_grant, uma) is None
    assert admin_run.may_sign_in(db, uma) is True, "the holder signs in to confirm it again"
    sign_in.refuse_unless_the_account_may_sign_in(db, uma, "198.51.100.7")       # the gate every way in asks
    uma._is_temp_session = True
    assert admin_run.may_sign_in(db, uma) is False, "a temporary credential of the holder is no way in"
    del uma._is_temp_session
    on_demand(surfaces.USER, None)
    assert admin_run.may_sign_in(db, uma) is True
    on_demand(surfaces.ADMIN, _run())

    # An administrator set the holder's password: in, to be told to set one of their own first.
    password_origin.set_by_other(pat, auditors.ada.id)
    db.commit()
    suspended(pat_grant, "password_set_by_other")
    assert rights.reconfirm_problem(db, pat_grant, pat) == rights.PASSWORD_NOT_OWN
    assert admin_run.may_sign_in(db, pat) is True

    # A role that may not hold the right: an administrator's to decide, so not in.
    eve.role = RoleEnum.EXTERNAL
    db.commit()
    suspended(eve_grant, "role")
    assert rights.reconfirm_problem(db, eve_grant, eve) == rights.ROLE
    assert admin_run.may_sign_in(db, eve) is False, "a holder who can never confirm it again has nothing to do here"
    with pytest.raises(HTTPException) as refused:
        sign_in.refuse_unless_the_account_may_sign_in(db, eve, "198.51.100.7")
    assert (refused.value.status_code, refused.value.detail) == (401, admin_run.REFUSED_SIGN_IN)

    # Another authenticator than the one the right is bound to: confirming needs a code from that one, so not in.
    from app.core.models import SecondFactorEnrollment
    ned, ned_grant = holder("ned")
    suspended(ned_grant, "second_factor")
    bound = db.query(SecondFactorEnrollment).filter_by(user_id=ned.id, status="active", method="totp").one()
    db.delete(bound)                                      # one enrollment per account: a new one replaces it
    db.flush()
    db.add(SecondFactorEnrollment(user_id=ned.id, method="totp", secret_enc="sealed-again", status="active"))
    db.commit()
    assert rights.reconfirm_problem(db, ned_grant, ned) == rights.SECOND_FACTOR
    assert admin_run.may_sign_in(db, ned) is False, "a right bound to another authenticator is no way in"

    # Its time ran out while suspended: not in.
    uma_grant.expires_at = rights.utcnow() - timedelta(minutes=1)
    db.commit()
    assert uma_grant.status == "suspended"
    assert admin_run.may_sign_in(db, uma) is False, "a suspended right past its end is no way in"
    with pytest.raises(HTTPException) as refused:
        sign_in.refuse_unless_the_account_may_sign_in(db, uma, "198.51.100.7")
    assert (refused.value.status_code, refused.value.detail) == (401, admin_run.REFUSED_SIGN_IN)

    # Taken back while suspended: not in.
    suspended(vic_grant, "deactivated")
    assert admin_run.may_sign_in(db, vic) is True
    rights.revoke(db, vic_grant, actor=auditors.ada)
    db.commit()
    assert admin_run.may_sign_in(db, vic) is False, "a right taken back is no way in"

    # Approved, open and not suspended, but not in force (compliance access off): not in. Only a suspension lets a
    # right not in force through, never any open grant.
    assert kim_grant.status == "active"
    monkeypatch.setattr(rights, "access_enabled", lambda: False)
    assert rights.auditor_live(db, kim).reason == rights.DISABLED
    assert admin_run.may_sign_in(db, kim) is False, "a right not in force, and not suspended, is no way in"


# --- the administration's start runs no loop but these two --------------------------------------------------------

def test_the_only_tasks_the_administrations_start_runs_are_its_heartbeat_and_the_chains_reading():
    """The chain is read again because the process runs no pruner, which does it in the web process. An allowlist, not
    a list of the loops known today: whatever else the start would run alongside the server fails here."""
    from app.api import api_server
    tree = ast.parse(textwrap.dedent(inspect.getsource(api_server._on_demand_administration_lifespan)))
    tasks, forbidden = [], []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = ast.unparse(node.func)
        if name.endswith(("create_task", "ensure_future")):
            tasks.append(ast.unparse(node.args[0]) if node.args else "")
        if name.endswith(("Thread", "run_forever", "start_background", "call_soon", "call_later", "Timer")):
            forbidden.append(name)
    assert tasks == ["admin_run.beat_forever(run)", "audit_integrity.keep_view_current(engine)"], tasks
    assert forbidden == [], forbidden
    # Each is cancelled as the process stops, before it is waited for: one that is not would hold the stop for good.
    (served,) = [n for n in ast.walk(tree) if isinstance(n, ast.Try) and any(isinstance(m, ast.Yield) for b in n.body
                                                                             for m in ast.walk(b))]
    assert [ast.unparse(s) for s in served.finalbody[:2]] == ["beat_task.cancel()", "chain_task.cancel()"]
    assert ast.unparse(served.finalbody[2]) == (
        "await asyncio.gather(beat_task, chain_task, return_exceptions=True)")


def _served(**standing_in):
    """The administration's start from the engine its loops need to its last step at the stop, as written, with
    stand-ins for what it calls: (a context manager that serves, the steps taken)."""
    import asyncio
    from contextlib import asynccontextmanager

    from app.api import api_server
    tree = ast.parse(textwrap.dedent(inspect.getsource(api_server._on_demand_administration_lifespan)))
    whole = tree.body[0]
    first = next(i for i, stmt in enumerate(whole.body) if ast.unparse(stmt) == "engine = _require_engine()")
    whole.body, whole.decorator_list = whole.body[first:], []
    whole.args.args[0].annotation = None
    steps = []

    def step(name, answer=None):
        def run(*args, **kw):
            steps.append(name)
            return answer
        return run

    async def loop(*args):
        await asyncio.Event().wait()

    async def sockets():
        steps.append("sockets")
    run = SimpleNamespace(until=datetime(2026, 12, 22))
    names = {
        "asyncio": asyncio, "run": run, "settings": SimpleNamespace(admin_api_port=8001), "_require_engine": object,
        "admin_run": SimpleNamespace(open_unless_stopped=step("open", 0), beat_forever=loop, close_now=step("close", True),
                                     stop_reason=lambda run: "stopped"),
        "audit_integrity": SimpleNamespace(keep_view_current=loop), "hash_slots": SimpleNamespace(serving=lambda: None),
        "_switch_off_temporary_administrators_left": step("switch off"), "_stop_live_sockets": sockets,
        "owner_notices": SimpleNamespace(stop_serving_wakes=step("notices", True)),
        "settings_registry": SimpleNamespace(stop=step("settings")), "audit_privacy": SimpleNamespace(stop=step("privacy")),
    }
    for name, given in standing_in.items():
        where, _, attribute = name.partition("__")
        if attribute:
            setattr(names[where], attribute, given)
        else:
            names[where] = given
    exec(compile(tree, "the administration's start", "exec"), names)
    return asynccontextmanager(names[whole.name]), steps


_STOP = ["close", "switch off", "notices", "sockets", "settings", "privacy"]


@pytest.mark.parametrize("failing", [(), ("chain",), ("beat",), ("beat", "chain")], ids=lambda f: " ".join(f) or "none")
def test_a_loop_that_failed_keeps_nothing_of_the_stop_from_being_done(failing):
    """The record is closed, the temporary administrators are switched off and the rest is stopped, whichever of the
    two loops ended with an error meanwhile."""
    import asyncio

    async def broken(*args):
        raise RuntimeError("the database went away")
    given = {name: broken for name, loop in (("admin_run__beat_forever", "beat"),
                                             ("audit_integrity__keep_view_current", "chain")) if loop in failing}
    serve, steps = _served(**given)

    async def through():
        async with serve(None):
            await asyncio.sleep(0.01)
            steps.append("served")
        return len(asyncio.all_tasks())
    assert run_coroutine(through()) == 1, "no loop is left"
    assert steps == ["open", "switch off", "served"] + _STOP


def test_a_start_that_cannot_have_its_engine_opens_and_starts_nothing():
    import asyncio

    def none():
        raise RuntimeError("no database")
    serve, steps = _served(_require_engine=none)

    async def through():
        with pytest.raises(RuntimeError, match="no database"):
            async with serve(None):
                pass
        return len(asyncio.all_tasks())
    assert run_coroutine(through()) == 1 and steps == []
