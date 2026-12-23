"""The larger request bodies go only to a session that is signed in right now.

app.core.live_session decides it, before the route runs, for the request-body limit. A token's
signature and expiry were all that was checked, so a logged-out or revoked session, a deactivated or
administrator-locked account and a switched-off or expired temporary credential could all send a
48 MiB multipart body (spooled to /tmp, which is memory in the shipped compose files) or an 8 MiB JSON
one before the route refused them. These hold the check to get_current_user's, case by case, against
the real tables in a throwaway SQLite database, and cover the cache that keeps an upload burst to one
lookup. tests/test_body_limit.py covers how the limit uses the answer; tests/test_request_body_limit_live.py
the deployed stack.
"""
import secrets
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import live_session as ls  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.models import ActiveSession, RoleEnum, TemporaryCredential, User  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.core.session_hash_utils import hash_session_token  # noqa: E402

pytestmark = pytest.mark.unit


def _naive(dt):
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def _now():
    """The time a case builds its rows at. Read when the case runs, not once when the module is imported: a
    lane can reach a case long after collection, and a signed-in temporary credential's last activity older
    than its idle grace (65 minutes) is one get_current_user refuses."""
    return datetime.now(timezone.utc)


@pytest.fixture
def db(monkeypatch):
    denylisted = set()
    monkeypatch.setattr("app.services.auth_service.is_token_denylisted", lambda t: t in denylisted)
    monkeypatch.setattr("app.services.auth_service.is_session_denylisted",
                        lambda stored: stored in {hash_session_token(t) for t in denylisted})
    monkeypatch.setattr("app.services.auth_service.denylisted_tokens", lambda ts: [t in denylisted for t in ts])
    monkeypatch.setattr("app.core.temp_scope.attach_scope", lambda db, user, cred: None)
    with tempfile.TemporaryDirectory() as tmp:
        # The check runs in a worker thread when the application asks it (see the last test).
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'sessions.db'}",
                                  connect_args={"check_same_thread": False})
        for table in (User.__table__, TemporaryCredential.__table__, ActiveSession.__table__):
            table.create(engine)
        s = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        s.denylisted = denylisted
        s.monkeypatch = monkeypatch   # for a case that sets the deployment's profile
        yield s
        s.close()
        engine.dispose()


# --------------------------------------------------------------------------- building each case

def _account(db, **fields):
    fields = {"is_active": True, **fields}
    u = User(id=uuid.uuid4(), username=f"u_{uuid.uuid4().hex[:8]}", password_hash="x", role=RoleEnum.USER,
             **fields)
    db.add(u)
    db.commit()
    return u


def _regular(db, user, **session):
    token = secrets.token_urlsafe(32)
    db.add(ActiveSession(session_token=hash_session_token(token), user_id=user.id, ip_address="198.51.100.7",
                         is_active=True, revoked=session.pop("revoked", False), **session))
    db.commit()
    return {"sub": str(user.id), "username": user.username, "session_token": token, "is_temporary": False}


def _temporary(db, user, session=None, **cred):
    token = secrets.token_urlsafe(32)
    now = _now()
    fields = {"expires_at": _naive(now + timedelta(hours=1)), "deactivate_at": _naive(now + timedelta(hours=1)),
              "is_active": True}
    fields.update(cred)
    c = TemporaryCredential(id=uuid.uuid4(), user_id=user.id, temp_username=f"t_{uuid.uuid4().hex[:8]}",
                            credential_hash="x", **fields)
    db.add(c)
    db.commit()
    row = {"is_active": True, "last_activity": _naive(now)}
    row.update(session or {})
    db.add(ActiveSession(session_token=hash_session_token(token), user_id=user.id, temp_credential_id=c.id,
                         ip_address="198.51.100.7", revoked=False, **row))
    db.commit()
    return {"sub": str(user.id), "username": c.temp_username, "session_token": token, "is_temporary": True}, c


def _web_door_admits(db, claims):
    """What get_current_user says about the same token: True when it returns a user."""
    token = create_access_token(claims)
    try:
        run_coroutine(S.get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=token), db))
        return True
    except HTTPException as exc:
        assert exc.status_code in (401, 403), exc.status_code
        return False


CASES = {}


def case(name):
    def register(build):
        CASES[name] = build
        return build
    return register


@case("regular session, signed in")
def _(db):
    return _regular(db, _account(db)), True


@case("regular session, row revoked (logged out, locked or deactivated earlier)")
def _(db):
    return _regular(db, _account(db), revoked=True), False


@case("regular session, row gone")
def _(db):
    user = _account(db)
    return {"sub": str(user.id), "username": user.username, "session_token": secrets.token_urlsafe(32),
            "is_temporary": False}, False


@case("regular session, token denylisted at logout")
def _(db):
    claims = _regular(db, _account(db))
    db.denylisted.add(claims["session_token"])
    return claims, False


@case("regular session, idle but not revoked")
def _(db):
    claims = _regular(db, _account(db))
    db.query(ActiveSession).update({ActiveSession.is_active: False})
    db.commit()
    return claims, True


@case("account deactivated")
def _(db):
    return _regular(db, _account(db, is_active=False)), False


@case("account locked by an administrator")
def _(db):
    return _regular(db, _account(db, is_locked=True, locked_until=None)), False


@case("account locked automatically after wrong passwords")
def _(db):
    return _regular(db, _account(db, is_locked=True, locked_until=_naive(_now() + timedelta(minutes=15)))), True


@case("account deleted")
def _(db):
    user = _account(db)
    claims = _regular(db, user)
    db.query(User).filter(User.id == user.id).delete()
    db.commit()
    return claims, False


@case("temporary credential, signed in")
def _(db):
    return _temporary(db, _account(db))[0], True


@case("temporary credential, session row inactive")
def _(db):
    return _temporary(db, _account(db), session={"is_active": False})[0], False


@case("temporary credential, idle past the grace")
def _(db):
    return _temporary(db, _account(db), session={"last_activity": _naive(_now() - timedelta(minutes=66))})[0], False


@case("temporary credential, switched off")
def _(db):
    return _temporary(db, _account(db), is_active=False)[0], False


@case("temporary credential, finished (its connection closed)")
def _(db):
    return _temporary(db, _account(db), slot_released_at=_naive(_now() - timedelta(minutes=1)))[0], False


@case("temporary credential, past deactivate_at")
def _(db):
    return _temporary(db, _account(db), deactivate_at=_naive(_now() - timedelta(minutes=1)))[0], False


@case("temporary credential, past expires_at")
def _(db):
    return _temporary(db, _account(db), expires_at=_naive(_now() - timedelta(minutes=1)))[0], False


@case("temporary credential, row gone")
def _(db):
    claims, cred = _temporary(db, _account(db))
    db.execute(sa.text("DELETE FROM temporary_credentials"))   # SQLite does not cascade here
    db.commit()
    return claims, False


@case("temporary credential, token denylisted")
def _(db):
    claims = _temporary(db, _account(db))[0]
    db.denylisted.add(claims["session_token"])
    return claims, False


@case("temporary credential of a deactivated account")
def _(db):
    return _temporary(db, _account(db, is_active=False))[0], False


@case("temporary credential, on a deployment now personal")
def _(db):
    # A personal deployment offers no temporary credential (app/core/deployment_profile.py): a session one opened
    # before the switch ends at its next request, as a revoked one does.
    claims = _temporary(db, _account(db))[0]
    db.monkeypatch.setattr(settings, "deployment_profile", "personal")
    return claims, False


@case("regular session, on a deployment now personal")
def _(db):
    db.monkeypatch.setattr(settings, "deployment_profile", "personal")
    return _regular(db, _account(db)), True


@case("temporary credential, on a standard deployment whose decision offers none")
def _(db):
    # Every check of a temporary credential's session asks the one decision, temporary_credentials_offered
    # (app/core/deployment_profile.py), not whether SFTP is closed: a standard deployment whose decision says no ends
    # the session too.
    from app.core import deployment_profile
    claims = _temporary(db, _account(db))[0]
    db.monkeypatch.setattr(settings, "deployment_profile", "standard")
    db.monkeypatch.setattr(deployment_profile, "temporary_credentials_offered", lambda settings=None: False)
    assert not deployment_profile.sftp_closed()
    return claims, False


@case("regular session, on a standard deployment whose decision offers none")
def _(db):
    from app.core import deployment_profile
    db.monkeypatch.setattr(settings, "deployment_profile", "standard")
    db.monkeypatch.setattr(deployment_profile, "temporary_credentials_offered", lambda settings=None: False)
    return _regular(db, _account(db)), True


# The cases that switch the deployment's profile, or its decision: one setting for every socket of the deployment, so
# they are asked together on their own
# (test_on_a_deployment_now_personal_the_one_check_ends_every_temporary_session_together).
SET_THE_PROFILE = {name for name in CASES
                   if name.endswith(("on a deployment now personal", "whose decision offers none"))}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_check_agrees_with_get_current_user(db, name):
    claims, expected = CASES[name](db)
    assert ls.session_is_live(db, claims) is expected, name
    assert _web_door_admits(db, claims) is expected, f"the case no longer says what get_current_user does: {name}"


class _Borrowed:
    """The test's database session, lent to code that closes the sessions it opens."""

    def __init__(self, db):
        self._db = db

    def __getattr__(self, name):
        return getattr(self._db, name)

    def close(self):
        pass


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_live_sockets_check_every_five_seconds_ends_what_get_current_user_refuses(db, monkeypatch, name):
    """The open live sockets ask every five seconds, all together, whether their sessions still stand
    (_ws_sessions_ended), and each closes when its own does not: for every session get_current_user refuses, and for
    none it admits. A temporary credential's session that ran out (its validity window or its hard expiry),
    finished, went idle past its grace, or whose credential was switched off or deleted, ended its requests but not
    its open socket."""
    from app.core import database
    claims, expected = CASES[name](db)
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    assert S._ws_sessions_ended([claims]) == [not expected], name


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_live_sockets_handshake_admits_what_get_current_user_admits(db, monkeypatch, name):
    """The handshake of /ws/monitor makes get_current_user's checks itself (_ws_handshake_check, in a thread) before
    a socket takes its place: it admits a session in every case get_current_user admits, and in no other. A temporary
    credential switched off while its session row still stood passed it, was told it was connected and held a place
    until the five-second check closed it."""
    from app.core import database
    claims, expected = CASES[name](db)
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    try:
        S._ws_handshake_check(claims["session_token"], claims["is_temporary"], claims["sub"])
        admitted = True
    except ValueError:
        admitted = False
    assert admitted is expected, name


def _statements(db):
    seen = []

    def count(conn, cursor, statement, parameters, context, executemany):
        seen.append(statement)
    sa.event.listen(db.get_bind(), "before_cursor_execute", count)
    return seen, lambda: sa.event.remove(db.get_bind(), "before_cursor_execute", count)


def test_every_case_at_once_has_each_its_own_answer_in_one_statement(db, monkeypatch):
    """Asked together, in one statement, every case gets the answer it gets alone, and the answer get_current_user
    gives: one socket's session never decides another's."""
    from app.core import database
    built = [(name, *CASES[name](db)) for name in sorted(set(CASES) - SET_THE_PROFILE)]
    # Every case twice over, interleaved: two tabs of each session.
    claims_list = [claims for _name, claims, _expected in built] * 2
    expected = [want for _name, _claims, want in built] * 2
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    seen, stop = _statements(db)
    try:
        ended = S._ws_sessions_ended(claims_list)
    finally:
        stop()
    assert ended == [not want for want in expected], [n for (n, _c, w), e in zip(built * 2, ended) if e is w]
    assert len(seen) == 1, seen


def test_on_a_deployment_now_personal_the_one_check_ends_every_temporary_session_together(db, monkeypatch):
    """Switched to the personal profile, the check of all the sockets at once ends every temporary credential's
    socket, each live one included, and every other socket keeps the answer it has alone; switched back, each
    temporary one stands again as before. The same answers session_is_live gives each alone."""
    from app.core import database
    built = [(name, *CASES[name](db)) for name in sorted(set(CASES) - SET_THE_PROFILE)]
    claims_list = [claims for _name, claims, _expected in built]
    assert any(want and claims["is_temporary"] for _name, claims, want in built if "is_temporary" in claims)
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    for profile in ("personal", "standard"):
        monkeypatch.setattr(settings, "deployment_profile", profile)
        expected = [want and not (profile == "personal" and claims.get("is_temporary", False))
                    for _name, claims, want in built]
        ended = S._ws_sessions_ended(claims_list)
        assert ended == [not want for want in expected], (profile, [n for (n, _c, w), e in zip(built, ended)
                                                                      if e is w])
        assert [ls.session_is_live(db, claims) for claims in claims_list] == expected, profile


@pytest.mark.parametrize("sockets", [1, 40, 600])
def test_one_statement_asks_after_every_socket_whatever_their_number(db, monkeypatch, sockets):
    from app.core import database
    user = _account(db)
    claims_list = [_regular(db, user) for _ in range(sockets)]
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    seen, stop = _statements(db)
    try:
        ended = S._ws_sessions_ended(claims_list)
    finally:
        stop()
    assert ended == [False] * sockets
    assert len(seen) == 1, len(seen)


def test_a_very_large_check_is_split_into_statements_of_a_bounded_size(db, monkeypatch):
    from app.core import database
    monkeypatch.setattr(ls, "SESSIONS_PER_STATEMENT", 7)
    user = _account(db)
    claims_list = [_regular(db, user) for _ in range(20)]
    db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(
        claims_list[13]["session_token"])).update({"revoked": True})
    db.commit()
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    seen, stop = _statements(db)
    try:
        ended = S._ws_sessions_ended(claims_list)
    finally:
        stop()
    assert ended == [i == 13 for i in range(20)]
    assert len(seen) == 3, len(seen)


def test_a_denylisted_or_unreadable_session_is_ended_without_being_asked(db, monkeypatch):
    from app.core import database
    signed_in = _regular(db, _account(db))
    denied = _regular(db, _account(db))
    db.denylisted.add(denied["session_token"])
    bad = dict(signed_in, sub="not-an-id")
    empty = dict(signed_in, session_token="")
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    assert S._ws_sessions_ended([signed_in, denied, bad, empty]) == [False, True, True, True]
    assert S._ws_sessions_ended([]) == []
    # Asked of the database: only the session that may stand.
    asked = []
    real = ls.sessions_live

    def spy(db_, claims_list, denylisted):
        asked.append([c["session_token"] for c, d in zip(claims_list, denylisted) if not d])
        return real(db_, claims_list, denylisted)
    monkeypatch.setattr(ls, "sessions_live", spy)
    S._ws_sessions_ended([signed_in, denied])
    assert asked == [[signed_in["session_token"]]]


def test_a_session_row_of_another_account_than_the_token_names_is_asked_alone(db, monkeypatch):
    """No sign-in writes such a row; if one were read, the answer is session_is_live's for it, asked on its own."""
    from app.core import database
    owner, other = _account(db), _account(db, is_active=False)
    claims = _regular(db, owner)
    crossed = dict(claims, sub=str(other.id))
    alone = [ls.session_is_live(db, claims), ls.session_is_live(db, crossed)]
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    assert S._ws_sessions_ended([claims, crossed]) == [not live for live in alone] == [False, True]


def test_the_batched_check_reads_the_columns_the_single_check_reads():
    """session_is_live and sessions_live make the same checks, so they read the same columns (a check added to one
    reads a column the other would not)."""
    import inspect
    single = "".join(map(inspect.getsource, (ls.session_is_live, ls._temporary_session_stands, ls._account_stands)))
    batched = inspect.getsource(ls.sessions_live)
    for column in ("ActiveSession.revoked", "ActiveSession.last_activity", "ActiveSession.is_active",
                   "TemporaryCredential.is_active", "TemporaryCredential.slot_released_at",
                   "TemporaryCredential.deactivate_at", "TemporaryCredential.expires_at",
                   "User.is_active", "User.is_locked", "User.locked_until"):
        assert column in single and column in batched, column
    assert 'os.getenv("TEMP_CRED_SESSION_GRACE_MINUTES", "65")' in single
    assert 'os.getenv("TEMP_CRED_SESSION_GRACE_MINUTES", "65")' in batched


def test_a_temporary_credentials_session_on_a_deployment_now_personal_is_refused_as_an_ended_one(db, monkeypatch):
    """Opened before the switch to the personal profile, it meets the refusal a revoked session meets: 401, the same
    words, and no Clear-Site-Data (which would clear every tab of the origin). A regular session stands."""
    claims = _temporary(db, _account(db))[0]
    regular = _regular(db, _account(db))
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    with pytest.raises(HTTPException) as refused:
        S._user_for_token(create_access_token(claims), db)
    assert refused.value.status_code == 401
    assert refused.value.detail == "Session has been terminated. Please login again."
    assert "Clear-Site-Data" not in (refused.value.headers or {})
    assert S._user_for_token(create_access_token(regular), db).username == regular["username"]
    monkeypatch.setattr(settings, "deployment_profile", "standard")
    assert S._user_for_token(create_access_token(claims), db) is not None, "standard admits it, as before"


class _Socket:
    """A /ws/monitor socket that sends its sign-in message and records what the server answers."""

    def __init__(self, token):
        self._first = {"type": "auth", "token": token}
        self.sent, self.closed = [], []

    async def accept(self):
        pass

    async def receive_json(self):
        first, self._first = self._first, None
        assert first is not None, "the server read past the sign-in message"
        return first

    async def send_json(self, message):
        self.sent.append(message)

    async def close(self, code=1000):
        self.closed.append(code)


@pytest.mark.parametrize("profile", ["personal", "standard"])
def test_the_live_sockets_handshake_refuses_a_temporary_credential_on_a_personal_deployment(db, monkeypatch, profile):
    """The handshake of /ws/monitor makes get_current_user's checks itself: a temporary credential's session opened
    before the switch to personal opens no socket. Under standard the same session passes the handshake and asks for
    its place, refused here so that the socket ends before any feed."""
    from app.core import database, monitor_feed
    claims = _temporary(db, _account(db))[0]
    monkeypatch.setattr(settings, "deployment_profile", profile)
    monkeypatch.setattr(database, "SessionLocal", lambda: _Borrowed(db))
    monkeypatch.setattr(monitor_feed.SOCKET_SLOTS, "take", lambda key: False)
    sock = _Socket(create_access_token(claims))
    run_coroutine(S.websocket_monitor_endpoint(sock))
    if profile == "personal":
        assert (sock.sent, sock.closed[0]) == ([{"type": "error", "message": "Session terminated"}], 1008)
    else:
        assert sock.sent == [{"type": "error", "message": monitor_feed.TOO_MANY_SOCKETS}]
        assert sock.closed[0] == monitor_feed.SOCKET_REFUSED_CLOSE


def test_every_case_takes_its_times_when_it_runs(db, monkeypatch):
    """A lane can reach these cases more than an hour after this module is imported, on a slow or busy runner.
    A time read once, at import, then put a signed-in temporary credential's last activity past its idle grace,
    and that case failed with nothing wrong. With the clock three hours on, every time a case sets is within its own
    offsets of that clock (66 minutes back to an hour on), checked as each case is built."""
    later = datetime.now(timezone.utc) + timedelta(hours=3)

    class _Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return later.astimezone(tz) if tz is not None else _naive(later)

    monkeypatch.setitem(globals(), "datetime", _Later)
    set_by_the_cases = [
        sa.select(TemporaryCredential.expires_at), sa.select(TemporaryCredential.deactivate_at),
        sa.select(TemporaryCredential.slot_released_at), sa.select(User.locked_until),
        # A regular session's row takes the model's own default; a temporary one's is set by the case.
        sa.select(ActiveSession.last_activity).where(ActiveSession.temp_credential_id.isnot(None)),
    ]
    low, high = _naive(later - timedelta(minutes=66)), _naive(later + timedelta(hours=1))
    seen = 0
    for name in sorted(CASES):
        CASES[name](db)
        for query in set_by_the_cases:
            for (value,) in db.execute(query).all():
                if value is not None:
                    assert low <= value <= high, (name, str(query), value)
                    seen += 1
    assert seen >= len(CASES)


def test_the_cases_cover_every_refusal_get_current_user_makes():
    """Each 401 and 403 get_current_user raises has a case above (a new refusal there needs one here). Its decision
    is _user_for_token, which a transfer that waited for its slot asks again."""
    import inspect
    assert "return _user_for_token(credentials.credentials, db)" in inspect.getsource(S.get_current_user)
    source = inspect.getsource(S._user_for_token)
    raised = source.count("raise HTTPException(") + source.count("raise _not_signed_in()")
    # Refusals: invalid token, no sub, no session_token (session_claims), denylisted, regular row
    # revoked or gone, temp on a personal deployment, temp row gone, temp idle, temp cred gone, temp cred off,
    # temp cred finished, temp cred past a limit, user gone, user inactive, admin lock.
    assert raised == 15, f"get_current_user now raises {raised} times; add the new case here and in live_session"


# --------------------------------------------------------------------------- the token itself

def test_only_a_signed_unexpired_session_token_has_claims():
    ok = create_access_token({"sub": "u1", "session_token": "s"})
    assert ls.session_claims(b"Bearer " + ok.encode())["session_token"] == "s"
    assert ls.session_claims(b"bearer  " + ok.encode() + b" ")
    pending = create_access_token({"sub": "u1", "stage": "second_factor", "pre_auth": "p"})
    assert ls.session_claims(b"Bearer " + pending.encode()) is None, "a second-factor token is no session"
    assert ls.session_claims(b"Bearer " + create_access_token({"sub": "u1"}).encode()) is None
    expired = create_access_token({"sub": "u1", "session_token": "s"}, expires_delta=timedelta(minutes=-5))
    assert ls.session_claims(b"Bearer " + expired.encode()) is None
    head, payload, sig = ok.split(".")
    assert ls.session_claims(f"Bearer {head}.{payload}.{sig[::-1]}".encode()) is None
    for bad in (None, b"", b"Bearer", b"Basic " + ok.encode(), b"\xff\xfe"):
        assert ls.session_claims(bad) is None


# --------------------------------------------------------------------------- caller_state and its cache

class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def fresh_answers(monkeypatch):
    clock = _Clock()
    answers = ls._Answers(seconds=5.0, max_entries=8, clock=clock)
    monkeypatch.setattr(ls, "answers", answers)
    return clock, answers


def _bearer(claims):
    return b"Bearer " + create_access_token(claims).encode()


def _state(header, ask):
    return run_coroutine(ls.caller_state(header, ask=ask))


def test_no_bearer_token_is_no_credential_and_asks_nothing(fresh_answers):
    ask = lambda claims: pytest.fail("asked the database")   # noqa: E731
    for header in (None, b"", b"Basic dXNlcjpwYXNz", b"Bearer "):
        assert _state(header, ask) == ls.NO_CREDENTIAL


def test_a_token_this_server_did_not_sign_has_ended_without_asking(fresh_answers):
    ask = lambda claims: pytest.fail("asked the database")   # noqa: E731
    assert _state(b"Bearer not-a-token", ask) == ls.ENDED
    assert _state(_bearer({"sub": "u1"}), ask) == ls.ENDED, "a token without a session"


def test_an_answer_is_cached_for_a_few_seconds_then_asked_again(fresh_answers):
    # The shipped cache: a few seconds, so an ended session keeps a larger limit no longer than that.
    assert 0 < ls.CACHE_SECONDS <= 5 and ls._Answers().seconds == ls.CACHE_SECONDS
    clock, answers = fresh_answers
    asked = []
    live = {"value": True}

    def ask(claims):
        asked.append(claims["session_token"])
        return live["value"]

    header = _bearer({"sub": "u1", "session_token": "s1"})
    assert [_state(header, ask) for _ in range(20)] == [ls.LIVE] * 20
    assert asked == ["s1"], "an upload burst asked the database more than once"
    live["value"] = False
    clock.now += 4.9
    assert _state(header, ask) == ls.LIVE and len(asked) == 1
    clock.now += 0.2
    assert _state(header, ask) == ls.ENDED and len(asked) == 2, "an ended session kept the larger limit"
    assert _state(header, ask) == ls.ENDED and len(asked) == 2, "an ended session was asked again at once"


def test_each_session_has_its_own_answer(fresh_answers):
    asked = []

    def ask(claims):
        asked.append(claims["session_token"])
        return claims["session_token"] == "live" and not claims.get("is_temporary")

    assert _state(_bearer({"sub": "u1", "session_token": "live"}), ask) == ls.LIVE
    assert _state(_bearer({"sub": "u1", "session_token": "gone"}), ask) == ls.ENDED
    assert _state(_bearer({"sub": "u1", "session_token": "live", "is_temporary": True}), ask) == ls.ENDED
    assert asked == ["live", "gone", "live"]


def test_a_database_error_is_unknown_and_never_cached(fresh_answers):
    calls = []

    def ask(claims):
        calls.append(1)
        raise RuntimeError("database unavailable")

    header = _bearer({"sub": "u1", "session_token": "s1"})
    assert _state(header, ask) == ls.UNKNOWN
    assert _state(header, ask) == ls.UNKNOWN
    assert len(calls) == 2


def test_the_cache_is_bounded_and_drops_the_oldest(fresh_answers):
    clock, answers = fresh_answers
    for i in range(20):
        answers.put(("u", str(i), False), ls.LIVE)
        clock.now += 0.01
    assert len(answers) == 8
    assert answers.get(("u", "0", False)) is None and answers.get(("u", "19", False)) == ls.LIVE
    clock.now += 10
    answers.put(("u", "new", False), ls.LIVE)
    assert len(answers) == 1, "expired answers were kept once the cache was full"


def test_the_default_asks_the_database_in_a_worker_thread(monkeypatch, fresh_answers):
    import threading
    seen = []
    loop_thread = []

    def ask_database(claims):
        seen.append(threading.current_thread().name)
        return True

    async def run(header):
        loop_thread.append(threading.current_thread().name)
        return await ls.caller_state(header)

    monkeypatch.setattr(ls, "_ask_database", ask_database)
    assert run_coroutine(run(_bearer({"sub": "u1", "session_token": "s1"}))) == ls.LIVE
    assert seen and seen[0] != loop_thread[0], "the database was asked on the event loop"


# --------------------------------------------------------------------------- through the real application

def _post_through_app(path, pieces, headers):
    """Drive the real application with a chunked POST; return (status, detail, bytes it read)."""
    queue = list(pieces)
    read = {"bytes": 0}
    out = []

    async def run():
        import asyncio

        async def receive():
            if queue:
                piece = queue.pop(0)
                read["bytes"] += len(piece)
                return {"type": "http.request", "body": piece, "more_body": bool(queue)}
            await asyncio.sleep(3600)

        async def send(message):
            out.append(message)

        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                 "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
                 "scheme": "http", "server": ("localhost", 80), "client": ("198.51.100.78", 1234),
                 "headers": [(b"host", b"localhost"), (b"transfer-encoding", b"chunked")] + headers}
        await S.app(scope, receive, send)

    run_coroutine(run())
    status = next(m["status"] for m in out if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in out if m["type"] == "http.response.body")
    import json
    return status, json.loads(body)["detail"], read["bytes"]


def test_the_application_refuses_an_ended_sessions_upload_before_reading_any_of_it(db, monkeypatch):
    """The measured case: 48 MiB of multipart with a token signed for a session that does not exist
    was read whole, spooled to /tmp, before the route said 401. Now nothing of it is read."""
    monkeypatch.setattr(ls, "_ask_database", lambda claims: ls.session_is_live(db, claims))
    monkeypatch.setattr(ls, "answers", ls._Answers())
    user = _account(db)
    ghost = create_access_token({"sub": str(user.id), "username": user.username,
                                 "session_token": "no-such-session", "is_temporary": False})
    head = (b'--b\r\nContent-Disposition: form-data; name="files"; filename="a.bin"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n")
    pieces = [head] + [b"A" * (1024 * 1024)] * 48 + [b"\r\n--b--\r\n"]
    status, detail, read = _post_through_app(
        f"/vaults/{uuid.uuid4()}/files", pieces,
        [(b"content-type", b"multipart/form-data; boundary=b"), (b"authorization", b"Bearer " + ghost.encode())])
    assert (status, read) == (401, 0), (status, detail, read)
    assert "sign in" in detail


# --------------------------------------------------------------------------- a download under way

class _Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def _download(answers, token=None):
    """A download's session, its clock, and how often the database was asked: ``answers`` in turn, the last again."""
    clock, asked = _Clock(), []

    def ask(claims, stored):
        asked.append(stored)
        answer = answers[min(len(asked), len(answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return stored if answer is True else answer or None
    token = token or create_access_token({"sub": str(uuid.uuid4()), "session_token": "s"})
    return ls.DownloadSession(token, ask=ask, clock=clock), clock, asked


def test_a_download_asks_once_in_fifteen_seconds_and_ends_with_its_session():
    """Mutations: asked at every piece; asked once and never again; its answer not taken: caught."""
    session, clock, asked = _download([True, False])
    for _ in range(1000):
        assert session.ended() is False
    assert asked == [], "the route that serves it has just asked"
    clock.now += ls.DOWNLOAD_RECHECK_SECONDS
    assert [session.ended() for _ in range(1000)] == [False] * 1000 and len(asked) == 1
    clock.now += ls.DOWNLOAD_RECHECK_SECONDS
    assert session.ended() is True and len(asked) == 2


def test_a_download_goes_on_while_the_database_cannot_say():
    """Mutation: an error taken for an ended session: a database that restarts ends every download, caught."""
    session, clock, asked = _download([RuntimeError("the database restarts"), False])
    clock.now += ls.DOWNLOAD_RECHECK_SECONDS
    assert session.ended() is False and session.ended() is False and len(asked) == 1
    clock.now += ls.DOWNLOAD_RECHECK_SECONDS
    assert session.ended() is True


def test_a_download_of_a_token_that_says_nothing_ends_at_the_first_question():
    session, clock, asked = _download([True], token="not a token")
    clock.now += ls.DOWNLOAD_RECHECK_SECONDS
    assert session.ended() is True and asked == []


def test_from_the_event_loop_the_database_is_asked_in_a_thread():
    """Mutation: asked on the loop, which then answers nobody else while the database takes its time: caught."""
    import threading
    session, clock, asked = _download([False])
    where = []
    ask = session._ask
    session._ask = lambda *of: (where.append(threading.current_thread()), ask(*of))[1]

    async def go():
        first = await session.ended_off_loop()
        clock.now += ls.DOWNLOAD_RECHECK_SECONDS
        return first, await session.ended_off_loop(), threading.current_thread()
    first, second, loops = run_coroutine(go())
    assert (first, second) == (False, True) and len(where) == 1 and where[0] is not loops


@pytest.mark.parametrize("change,ended", [("nothing", False), ("switched off", True), ("deleted", True),
                                          ("signed out", True)])
def test_a_download_ends_with_the_account_or_its_session(db, monkeypatch, change, ended):
    """Against the real tables, asked as a request's session is."""
    user = _account(db)
    claims = _regular(db, user)
    monkeypatch.setattr("app.core.database.SessionLocal", lambda: _Borrowed(db))
    clock = _Clock()
    download = ls.DownloadSession(create_access_token(claims), clock=clock)
    if change == "switched off":
        user.is_active = False
    elif change == "deleted":
        db.query(ActiveSession).delete()
        db.query(User).filter(User.id == user.id).delete()
    elif change == "signed out":
        db.query(ActiveSession).update({"is_active": False, "revoked": True})
    db.commit()
    clock.now += ls.DOWNLOAD_RECHECK_SECONDS
    assert download.ended() is ended


# --------------------------------------------------------------------------- a session renewed meanwhile

def _renew(db, claims):
    """What app/services/sign_in.py renew leaves of a session (tests/test_sign_in_renewal.py holds it to that): the
    old row ended, naming the one that took its place, and its token on the denylist. Returns the new one's claims."""
    old = db.query(ActiveSession).filter(
        ActiveSession.session_token == hash_session_token(claims["session_token"])).one()
    new = _regular(db, db.get(User, old.user_id))
    old.is_active, old.revoked, old.renewed_as = False, True, hash_session_token(new["session_token"])
    db.commit()
    db.denylisted.add(claims["session_token"])
    return new


def _sign_out(db, claims):
    db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(claims["session_token"])).update(
        {"is_active": False, "revoked": True})
    db.commit()
    db.denylisted.add(claims["session_token"])


def _change_password(db, claims):
    """Every session of the account, as _revoke_sessions ends them."""
    db.query(ActiveSession).filter(ActiveSession.user_id == uuid.UUID(claims["sub"])).update(
        {"is_active": False, "revoked": True})
    db.commit()


def _switch_off(db, claims):
    db.query(User).filter(User.id == uuid.UUID(claims["sub"])).update({"is_active": False})
    db.commit()


def _lock(db, claims):
    db.query(User).filter(User.id == uuid.UUID(claims["sub"])).update({"is_locked": True, "locked_until": None})
    db.commit()


def _delete(db, claims):
    db.query(ActiveSession).filter(ActiveSession.user_id == uuid.UUID(claims["sub"])).delete()
    db.query(User).filter(User.id == uuid.UUID(claims["sub"])).delete()
    db.commit()


ENDS = {"signed out": _sign_out, "password changed": _change_password, "switched off": _switch_off, "locked": _lock,
        "deleted": _delete}


def _running(db, monkeypatch, claims):
    """A download under way, and what asks it as time passes."""
    monkeypatch.setattr("app.core.database.SessionLocal", lambda: _Borrowed(db))
    clock = _Clock()
    download = ls.DownloadSession(create_access_token(claims), clock=clock)

    def ended():
        clock.now += ls.DOWNLOAD_RECHECK_SECONDS
        return download.ended()
    return ended, download


@pytest.mark.parametrize("asked_between", [True, False], ids=["asked between", "all since the last question"])
@pytest.mark.parametrize("renewals", [1, 2, 5])
@pytest.mark.parametrize("end", sorted(ENDS))
def test_a_download_goes_on_with_the_renewed_session_and_ends_with_it(db, monkeypatch, renewals, asked_between, end):
    """"Stay signed in" ends the old session and puts another in its place: the person has not signed out. Mutations:
    the renewal not followed; followed once only; the last one's end not looked at: caught."""
    claims = _regular(db, _account(db))
    ended, _download_ = _running(db, monkeypatch, claims)
    for _ in range(renewals):
        claims = _renew(db, claims)
        if asked_between:
            assert ended() is False
    assert ended() is False
    ENDS[end](db, claims)
    assert ended() is True


def test_a_long_download_goes_on_from_the_session_it_was_told_last(db, monkeypatch):
    """Each question starts at the session the last answer named, not at the first one of all: a download of many hours,
    in calls that renew by themselves, is never followed through all its renewals again. Mutation: the first token asked
    about every time: caught."""
    monkeypatch.setattr(ls, "RENEWALS_FOLLOWED", 3)
    claims = _regular(db, _account(db))
    ended, _download_ = _running(db, monkeypatch, claims)
    for _ in range(8):
        claims = _renew(db, claims)
        assert ended() is False
    _sign_out(db, claims)
    assert ended() is True


def test_a_renewal_brings_no_ended_session_back(db, monkeypatch):
    """Signed out first: a later sign-in of the same person is not the session the download began with, and the old
    token stays refused at the door, before and after a renewal. Mutation: any live session of the account taken for
    the one renewed: caught."""
    user = _account(db)
    claims = _regular(db, user)
    ended, _download_ = _running(db, monkeypatch, claims)
    _sign_out(db, claims)
    _regular(db, user)
    assert ended() is True
    renewed = _renew(db, other := _regular(db, user))
    assert not ls.session_is_live(db, other) and not _web_door_admits(db, other)
    assert ls.session_is_live(db, renewed) and _web_door_admits(db, renewed)


def test_the_session_followed_is_the_accounts_own(db):
    """A row that named another account's session would lend it nothing. Mutation: the account left out of the
    question: caught."""
    mine, theirs = _regular(db, _account(db)), _regular(db, _account(db))
    db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(mine["session_token"])).update(
        {"revoked": True, "renewed_as": hash_session_token(theirs["session_token"])})
    db.commit()
    assert ls.stands_as(db, hash_session_token(mine["session_token"]), uuid.UUID(mine["sub"])) is None


def test_a_renewal_between_the_two_questions_is_not_taken_for_a_sign_out(db, monkeypatch):
    """The renewal commits its rows and then lists the old token. Asked in between, the denylist first and the row
    after it, the download finds the session renewed. Mutation: the row read first and the denylist after it: a
    download cut in the moment of the renewal, caught."""
    from app.services import auth_service
    claims = _regular(db, _account(db))
    listed, renewed = auth_service.is_session_denylisted, []

    def renewed_as_it_is_asked(stored):
        """The first of the two questions, and the renewal the moment after it."""
        answer = listed(stored)
        if not renewed:
            renewed.append(_renew(db, claims))
        return answer
    monkeypatch.setattr(auth_service, "is_session_denylisted", renewed_as_it_is_asked)
    stands = ls.stands_as(db, hash_session_token(claims["session_token"]), uuid.UUID(claims["sub"]))
    assert stands == hash_session_token(renewed[0]["session_token"])


def test_a_chain_of_renewals_without_end_is_an_ended_session(db):
    """Two rows that named each other (nothing writes them so) end the question, and not the server."""
    user = _account(db)
    a, b = _regular(db, user), _regular(db, user)
    for one, other in ((a, b), (b, a)):
        db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(one["session_token"])).update(
            {"revoked": True, "renewed_as": hash_session_token(other["session_token"])})
    db.commit()
    assert ls.stands_as(db, hash_session_token(a["session_token"]), user.id) is None


@pytest.mark.parametrize("renewals", [0, 1, 2])
@pytest.mark.parametrize("end", [None] + sorted(ENDS), ids=str)
def test_a_second_ask_of_a_request_let_in_follows_the_renewal(db, renewals, end):
    """An upload whose body has just arrived, a transfer that waited for its turn: asked again with the token it came
    with. Mutations: the second ask as strict as the door: refused after a renewal; the renewed session's end not
    looked at: caught."""
    first = claims = _regular(db, _account(db))
    for _ in range(renewals):
        claims = _renew(db, claims)
    if end:
        ENDS[end](db, claims)
    token = create_access_token(first)
    if end is None:
        user = S._user_for_token(token, db, let_in_before=True)
        assert str(user.id) == first["sub"] and user._session_token == first["session_token"]
    else:
        with pytest.raises(HTTPException) as refused:
            S._user_for_token(token, db, let_in_before=True)
        assert refused.value.status_code in (401, 403)
    # At the door the renewed session's old token stays refused.
    assert _web_door_admits(db, first) is (renewals == 0 and end is None)


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_second_ask_agrees_with_the_door_where_nothing_was_renewed(db, name):
    claims, expected = CASES[name](db)
    try:
        S._user_for_token(create_access_token(claims), db, let_in_before=True)
        admitted = True
    except HTTPException:
        admitted = False
    assert admitted is expected, name


@pytest.mark.parametrize("renewals", [0, 1])
@pytest.mark.parametrize("end,theirs", [("signed out", False), ("password changed", False), ("switched off", True),
                                        ("locked", True), ("deleted", False)])
def test_who_ended_the_session_of_a_download(db, monkeypatch, renewals, end, theirs):
    """What a share's download is given back for: an administrator's act alone. Mutation: every end taken for an
    administrator's: a sign-out before the last byte uncaps a share, caught."""
    claims = _regular(db, _account(db))
    ended, download = _running(db, monkeypatch, claims)
    for _ in range(renewals):
        claims = _renew(db, claims)
    ENDS[end](db, claims)
    monkeypatch.setattr("app.core.session_end._marked", lambda *of: "password" if end == "password changed" else None)
    assert ended() is True and download.ended_by_an_administrator(db) is theirs


def test_all_sessions_ended_by_an_administrator_is_an_administrators_act(db, monkeypatch):
    claims = _regular(db, _account(db))
    ended, download = _running(db, monkeypatch, claims)
    _change_password(db, claims)
    monkeypatch.setattr("app.core.session_end._marked", lambda *of: "everywhere")
    assert ended() is True and download.ended_by_an_administrator(db) is True
