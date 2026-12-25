"""A session that is used for longer than it may be idle (TEMP_CRED_SESSION_GRACE_MINUTES, 65 minutes) is not ended
for being idle: a temporary credential's download over the web, and a connection over SFTP.

Nothing wrote a session's use after its sign-in, so both counted as idle from then on however busy they were: the
download was cut at its next check, the cleanup that runs every five minutes switched the session off (which also ends
the credential), and an upload over SFTP that took longer stored nothing at its end. Each case asks the real checks,
the real cleanup and the real tables, in a throwaway SQLite database.
"""
import asyncio
import contextlib
import os
import secrets
import types
import uuid
from datetime import datetime, timedelta

import paramiko
import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _kept_db import kept_database

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import database, live_session as ls, one_at_a_time  # noqa: E402
from app.core.models import ActiveSession, RoleEnum, TemporaryCredential, User  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.core.session_hash_utils import hash_session_token  # noqa: E402
from app.sftp import sftp_server as F  # noqa: E402

pytestmark = pytest.mark.unit

GRACE = 65                 # minutes: what the shipped setup files set


class _World:
    """One account, signed in over the web or SFTP, with a clock of the database's own that a test moves by moving the
    session's record back."""

    def __init__(self, factory):
        self.factory = factory

    def sign_in(self, *, temporary=True, idle_minutes=0, **credential):
        now, token = datetime.utcnow(), secrets.token_urlsafe(32)
        with self.factory() as s:
            user = User(id=uuid.uuid4(), username=f"u{uuid.uuid4().hex[:8]}", password_hash="x", role=RoleEnum.USER,
                        is_active=True, is_locked=False)
            s.add(user)
            s.flush()
            cred_id = None
            if temporary:
                fields = {"is_active": True, "expires_at": now + timedelta(hours=9),
                          "deactivate_at": now + timedelta(hours=9), **credential}
                cred = TemporaryCredential(id=uuid.uuid4(), user_id=user.id, temp_username=f"t{uuid.uuid4().hex[:8]}",
                                           credential_hash="x", **fields)
                s.add(cred)
                s.flush()
                cred_id = cred.id
            s.add(ActiveSession(session_token=hash_session_token(token), user_id=user.id, temp_credential_id=cred_id,
                                ip_address="198.51.100.7", is_active=True, revoked=False,
                                started_at=now, last_activity=now - timedelta(minutes=idle_minutes)))
            s.commit()
            return {"sub": str(user.id), "username": user.username, "session_token": token, "is_temporary": temporary}

    def pass_minutes(self, minutes):
        """That much time goes by for every session's record."""
        with self.factory() as s:
            for row in s.query(ActiveSession).all():
                row.last_activity -= timedelta(minutes=minutes)
            s.commit()

    def row(self, claims):
        with self.factory() as s:
            return s.query(ActiveSession).filter(
                ActiveSession.session_token == hash_session_token(claims["session_token"])).one()

    def idle_minutes(self, claims):
        return (datetime.utcnow() - self.row(claims).last_activity).total_seconds() / 60


@pytest.fixture
def world(monkeypatch):
    monkeypatch.setenv("TEMP_CRED_SESSION_GRACE_MINUTES", str(GRACE))
    monkeypatch.setattr("app.services.auth_service.is_session_denylisted", lambda stored: False)
    with kept_database() as (factory, engine):
        monkeypatch.setattr(database, "SessionLocal", factory)
        monkeypatch.setattr(one_at_a_time, "_engine", lambda given: engine)
        yield _World(factory)


def _clean_up(monkeypatch):
    """One pass of the cleanup the vault runs every five minutes."""
    real_sleep, waits = asyncio.sleep, []

    async def one_pass(seconds, *args, **kwargs):
        if seconds != 300:                  # the loop's own wait; any other sleep is left alone
            return await real_sleep(seconds, *args, **kwargs)
        waits.append(1)
        if len(waits) == 2:
            raise asyncio.CancelledError()  # the second wait: one pass has run

    async def swept(db):
        return {"rows_pruned": 0, "dirs_removed": 0, "bytes_reclaimed": 0}

    with monkeypatch.context() as patched:
        patched.setattr(asyncio, "sleep", one_pass)
        patched.setattr(S, "_sweep_orphaned_upload_chunks", swept)
        with contextlib.suppress(asyncio.CancelledError):
            run_coroutine(S.cleanup_expired_sessions())
    assert len(waits) == 2


class _Clock:
    now = 100.0

    def __call__(self):
        return self.now


def _download(claims):
    clock = _Clock()
    running = ls.DownloadSession(create_access_token(claims), clock=clock)

    def ended():
        clock.now += ls.DOWNLOAD_RECHECK_SECONDS
        return running.ended()
    return running, ended


# --------------------------------------------------------------------------- a temporary credential's download

def test_a_temporary_credentials_download_runs_past_the_idle_time(world, monkeypatch):
    """Three hours of it, the cleanup running all the while. Mutations: the use not written; written only when the
    download starts: caught."""
    claims = world.sign_in()
    _running, ended = _download(claims)
    for _ in range(9):
        world.pass_minutes(20)
        assert ended() is False
        _clean_up(monkeypatch)
    row = world.row(claims)
    assert row.is_active is True and world.idle_minutes(claims) < 1
    # The download over, nothing writes its use any more: the session ends as an idle one again.
    world.pass_minutes(GRACE + 1)
    _clean_up(monkeypatch)
    assert world.row(claims).is_active is False


def test_a_download_begun_in_the_last_idle_minute_goes_on(world, monkeypatch):
    """Let in one minute before its session counts as idle, it writes its use at the first piece already. Mutation:
    asked fifteen seconds later as the others are, when the session may be past its time: caught."""
    claims = world.sign_in(idle_minutes=GRACE - 1)
    running, ended = _download(claims)
    assert running.ended() is False and world.idle_minutes(claims) < 1
    world.pass_minutes(GRACE - 1)
    _clean_up(monkeypatch)
    assert ended() is False


@pytest.mark.parametrize("change", ["ended", "switched off", "slot released", "past its validity", "past its end",
                                    "account off", "account locked"])
def test_every_other_end_still_ends_a_temporary_credentials_download(world, change):
    """Mutations: the use written before the checks, or for a session already switched off: caught."""
    claims = world.sign_in()
    _running, ended = _download(claims)
    assert ended() is False
    past = datetime.utcnow() - timedelta(seconds=5)
    with world.factory() as s:
        row, cred, user = s.query(ActiveSession).one(), s.query(TemporaryCredential).one(), s.query(User).one()
        owner, field, value = {
            "ended": (row, "is_active", False), "switched off": (cred, "is_active", False),
            "slot released": (cred, "slot_released_at", past), "past its validity": (cred, "deactivate_at", past),
            "past its end": (cred, "expires_at", past), "account off": (user, "is_active", False),
            "account locked": (user, "is_locked", True)}[change]
        setattr(owner, field, value)
        s.commit()
    world.pass_minutes(5)
    assert ended() is True
    assert 4.9 < world.idle_minutes(claims) < 6, "an ended session is not written as in use"


def test_a_session_idle_too_long_is_not_brought_back(world):
    """The download finds the session past its time (the vault stood still, a client that read nothing for over an
    hour): it ends, as every request of that session does."""
    claims = world.sign_in()
    _running, ended = _download(claims)
    world.pass_minutes(GRACE + 1)
    assert ended() is True and world.idle_minutes(claims) > GRACE


def test_an_accounts_own_session_is_not_written_by_a_download(world):
    """The idle time ends no web session of an account's own: its checks never ask it."""
    claims = world.sign_in(temporary=False)
    _running, ended = _download(claims)
    world.pass_minutes(30)
    assert ended() is False and world.idle_minutes(claims) > 29


def test_the_use_is_written_once_a_minute_and_never_revives(world):
    """Mutations: written at every question; an inactive session written: caught."""
    claims = world.sign_in()
    stored = hash_session_token(claims["session_token"])
    first = world.row(claims).last_activity
    with world.factory() as s:
        ls.note_use(s, stored)
    assert world.row(claims).last_activity == first
    world.pass_minutes(2)
    with world.factory() as s:
        ls.note_use(s, stored)
    assert world.idle_minutes(claims) < 1
    with world.factory() as s:
        s.query(ActiveSession).update({"is_active": False})
        s.commit()
    world.pass_minutes(2)
    with world.factory() as s:
        ls.note_use(s, stored)
    assert world.idle_minutes(claims) > 1.9 and world.row(claims).is_active is False


def test_a_use_is_written_for_its_own_session_only(world, monkeypatch):
    """One busy transfer kept no other session: not the same account's, not anybody's. Mutation: the session not named
    in the statement: every idle session of the vault was written as in use, and none ended any more."""
    busy, somebody = world.sign_in(), world.sign_in()
    _running, ended = _download(busy)
    connection, other = world.sign_in(temporary=False), world.sign_in(temporary=False)
    over_sftp = _connection(connection)
    world.pass_minutes(GRACE - 5)
    assert ended() is False and over_sftp._check_session_valid() is True
    assert world.idle_minutes(busy) < 1 and world.idle_minutes(connection) < 1
    assert world.idle_minutes(somebody) > GRACE - 6 and world.idle_minutes(other) > GRACE - 6
    world.pass_minutes(10)
    _clean_up(monkeypatch)
    assert [world.row(c).is_active for c in (busy, connection, somebody, other)] == [True, True, False, False]


def test_a_use_that_cannot_be_written_ends_nothing():
    """Mutation: the error let out: the download, or the connection, would end with it: caught."""
    told = []

    class _Away:
        def query(self, *_of):
            raise RuntimeError("the database restarts")

        def rollback(self):
            told.append("rolled back")
    ls.note_use(_Away(), "h")
    assert told == ["rolled back"]


# --------------------------------------------------------------------------- a connection over SFTP

def _connection(claims):
    """The interface of a signed-in connection, with the server's own check of its session."""
    session = object.__new__(F.SFTPServerInterface)
    session.server = types.SimpleNamespace(session_token=claims["session_token"])
    return session


def _a_minute_later(session):
    """The connection's own wait between two notes of its use has passed."""
    if getattr(session, "_use_noted_at", None) is not None:
        session._use_noted_at -= ls.USE_NOTED_SECONDS + 1


@pytest.mark.parametrize("temporary", [True, False], ids=["temporary credential", "password or key"])
def test_an_sftp_connection_in_use_outlives_the_idle_time(world, monkeypatch, temporary):
    """Listings, reads and every other operation ask the session first. Mutation: the use not written there: caught."""
    claims = world.sign_in(temporary=temporary)
    session = _connection(claims)
    for _ in range(9):
        world.pass_minutes(20)
        _a_minute_later(session)
        assert session._check_session_valid() is True
        _clean_up(monkeypatch)
    # Left alone, it ends as before.
    world.pass_minutes(GRACE + 1)
    _clean_up(monkeypatch)
    assert session._check_session_valid() is False and world.row(claims).is_active is False


def test_an_upload_over_sftp_that_takes_hours_stores_its_file(world, monkeypatch):
    """Its writes ask nothing of the session, so they write its use themselves: at its end the check that decides
    whether the file is stored finds the session standing. Mutation: the writes silent: the file is dropped, caught."""
    claims = world.sign_in(temporary=False)
    session = _connection(claims)
    handle = F.VaultSFTPHandle(flags=os.O_WRONLY)
    handle._interface = session
    handle.stream = types.SimpleNamespace(write=lambda offset, data: paramiko.SFTP_OK)
    for piece in range(9):
        world.pass_minutes(20)
        _a_minute_later(session)
        assert handle.write(piece * 4, b"data") == paramiko.SFTP_OK
        _clean_up(monkeypatch)
    assert session._check_session_valid() is True


def test_the_writes_of_an_upload_reach_the_database_once_a_minute(world, monkeypatch):
    """Mutation: noted at every write, thousands of times in one file: caught."""
    claims, noted = world.sign_in(temporary=False), []
    monkeypatch.setattr(ls, "note_use", lambda db, stored: noted.append(stored))
    session = _connection(claims)
    handle = F.VaultSFTPHandle(flags=os.O_WRONLY)
    handle._interface = session
    handle.stream = types.SimpleNamespace(write=lambda offset, data: paramiko.SFTP_OK)
    for piece in range(500):
        handle.write(piece, b"d")
    assert noted == [hash_session_token(claims["session_token"])]
    _a_minute_later(session)
    handle.write(500, b"d")
    assert len(noted) == 2


def test_an_ended_sftp_session_is_not_written_as_in_use(world):
    claims = world.sign_in(temporary=True, deactivate_at=datetime.utcnow() - timedelta(seconds=5))
    world.pass_minutes(5)
    assert _connection(claims)._check_session_valid() is False
    assert world.idle_minutes(claims) > 4.9


def test_a_database_away_while_an_upload_writes_fails_no_write(world, monkeypatch):
    claims = world.sign_in(temporary=False)

    @contextlib.contextmanager
    def away():
        raise RuntimeError("no connection")
        yield
    monkeypatch.setattr(F, "get_db_context", away)
    handle = F.VaultSFTPHandle(flags=os.O_WRONLY)
    handle._interface = _connection(claims)
    handle.stream = types.SimpleNamespace(write=lambda offset, data: paramiko.SFTP_OK)
    assert handle.write(0, b"data") == paramiko.SFTP_OK


def test_the_cleanup_ends_the_idle_ones_and_frees_what_they_held(world, monkeypatch):
    """However many were idle, their sessions are written by one statement. A credential with another session in use
    keeps its slot. Mutation: the sessions switched off one by one, or a slot freed for each that ended."""
    from sqlalchemy import event
    idle = [world.sign_in(temporary=False, idle_minutes=GRACE + 5) for _ in range(40)]
    alone, shared = world.sign_in(idle_minutes=GRACE + 5), world.sign_in(idle_minutes=GRACE + 5)
    in_use = world.sign_in(temporary=False, idle_minutes=GRACE - 5)
    with world.factory() as s:
        beside = ActiveSession(session_token="another", user_id=world.row(shared).user_id, ip_address="198.51.100.8",
                               temp_credential_id=world.row(shared).temp_credential_id, is_active=True, revoked=False,
                               started_at=datetime.utcnow(), last_activity=datetime.utcnow())
        s.add(beside)
        s.commit()
        engine = s.get_bind()
    written = []

    @event.listens_for(engine, "before_cursor_execute")
    def _seen(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("UPDATE ACTIVE_SESSIONS"):
            written.append(len(parameters) if executemany else 1)
    _clean_up(monkeypatch)
    event.remove(engine, "before_cursor_execute", _seen)
    assert written == [1]
    assert not any(world.row(claims).is_active for claims in (*idle, alone, shared))
    assert world.row(in_use).is_active
    with world.factory() as s:
        def freed(claims):
            return s.get(TemporaryCredential, world.row(claims).temp_credential_id).slot_released_at is not None
        assert (freed(alone), freed(shared)) == (True, False)
