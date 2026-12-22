"""Many live sockets in one process, offline: the real /ws/monitor route, driven over ASGI on one event loop, against
sessions kept in a throwaway SQLite database.

A test makes people (each an account with a signed-in session, or a temporary credential's), opens as many sockets as
it needs through the application itself (its middleware, its handshake, the route), and reads what each socket was
sent and how it was closed. The statements the database is sent are counted, so a test can say how many a check of
every socket's session costs. Where the frames come from (a Redis of the test's own, or a stand-in for it) is the
test's choice: this module touches neither.
"""
import asyncio
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker


def _naive(dt):
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


class Person:
    """One signed-in session: its account, its token and what the token claims."""

    def __init__(self, user_id, username, token, session_token, is_temporary=False, credential_id=None):
        self.user_id, self.username, self.token = str(user_id), username, token
        self.session_token, self.is_temporary, self.credential_id = session_token, is_temporary, credential_id


class Sessions:
    """The sessions' tables in a SQLite file: users, temporary credentials, active sessions and the auditor grants a
    socket's Activity right is asked from. ``statements`` counts every statement sent to it."""

    def __init__(self, directory):
        from app.core.models import ActiveSession, AuditorGrant, TemporaryCredential, User
        self.engine = sa.create_engine(f"sqlite:///{Path(directory) / 'live-sockets.db'}",
                                       connect_args={"check_same_thread": False, "timeout": 30})
        for table in (User.__table__, TemporaryCredential.__table__, ActiveSession.__table__,
                      AuditorGrant.__table__):
            table.create(self.engine)
        self.factory = sessionmaker(bind=self.engine, autocommit=False, autoflush=False)
        self.statements = []

        @sa.event.listens_for(self.engine, "before_cursor_execute")
        def _count(conn, cursor, statement, parameters, context, executemany):
            self.statements.append(statement)

    def session(self):
        return self.factory()

    def close(self):
        self.engine.dispose()

    def _token(self, user_id, username, session_token, is_temporary):
        from app.core.security import create_access_token
        return create_access_token({"sub": str(user_id), "username": username, "session_token": session_token,
                                    "is_temporary": is_temporary})

    def people(self, count, role="USER"):
        """``count`` accounts, each signed in once, written in one transaction."""
        from app.core.models import ActiveSession, RoleEnum, User
        from app.core.session_hash_utils import hash_session_token
        made = []
        db = self.session()
        try:
            for _ in range(count):
                user = User(id=uuid.uuid4(), username=f"u_{uuid.uuid4().hex[:10]}", password_hash="x",
                            role=getattr(RoleEnum, role), is_active=True)
                token = secrets.token_urlsafe(32)
                db.add(user)
                db.add(ActiveSession(session_token=hash_session_token(token), user_id=user.id,
                                     ip_address="198.51.100.7", is_active=True, revoked=False))
                made.append(Person(user.id, user.username, self._token(user.id, user.username, token, False), token))
            db.commit()
        finally:
            db.close()
        return made

    def person(self, role="USER"):
        return self.people(1, role)[0]

    def temporary(self, owner: Person):
        """A temporary credential of ``owner``'s account, signed in."""
        from app.core.models import ActiveSession, TemporaryCredential
        from app.core.session_hash_utils import hash_session_token
        now = datetime.now(timezone.utc)
        db = self.session()
        try:
            cred = TemporaryCredential(id=uuid.uuid4(), user_id=uuid.UUID(owner.user_id),
                                       temp_username=f"t_{uuid.uuid4().hex[:10]}", credential_hash="x",
                                       is_active=True, expires_at=_naive(now + timedelta(hours=1)),
                                       deactivate_at=_naive(now + timedelta(hours=1)))
            db.add(cred)
            db.commit()
            token = secrets.token_urlsafe(32)
            db.add(ActiveSession(session_token=hash_session_token(token), user_id=cred.user_id,
                                 temp_credential_id=cred.id, ip_address="198.51.100.7", is_active=True,
                                 revoked=False, last_activity=_naive(now)))
            db.commit()
            return Person(owner.user_id, cred.temp_username,
                          self._token(owner.user_id, cred.temp_username, token, True), token, True, str(cred.id))
        finally:
            db.close()

    def revoke(self, person: Person):
        """What signing the session out everywhere, or ending it, writes: its row revoked."""
        from app.core.models import ActiveSession
        from app.core.session_hash_utils import hash_session_token
        self._update(ActiveSession, ActiveSession.session_token == hash_session_token(person.session_token),
                     revoked=True, is_active=False)

    def suspend(self, person: Person):
        """An administrator switches the account off."""
        from app.core.models import User
        self._update(User, User.id == uuid.UUID(person.user_id), is_active=False)

    def lock(self, person: Person):
        """An administrator locks the account (a lock with no end)."""
        from app.core.models import User
        self._update(User, User.id == uuid.UUID(person.user_id), is_locked=True, locked_until=None)

    def switch_off(self, person: Person):
        """The temporary credential behind ``person`` is switched off."""
        from app.core.models import TemporaryCredential
        self._update(TemporaryCredential, TemporaryCredential.id == uuid.UUID(person.credential_id), is_active=False)

    def _update(self, model, where, **values):
        db = self.session()
        try:
            db.query(model).filter(where).update(values, synchronize_session=False)
            db.commit()
        finally:
            db.close()


class Socket:
    """One connection to the application's /ws/monitor, over ASGI. ``sent`` holds the frames the server sent (parsed),
    ``closed`` the close code once the server closed it."""

    def __init__(self, app, person: Person, client=("198.51.100.77", 1234), late=0.0, **names):
        self.app, self.person, self.client = app, person, client
        # How long after its accept the first message comes, and what the page adds to it: line, replaces.
        self.late, self.names = late, names
        self.sent = []
        self.closed = None
        self.accepted = False
        self.connected = asyncio.Event()
        self.ended = asyncio.Event()
        self._inbox = asyncio.Queue()
        self.task = None
        # A stand-in for a client that does not read: while set, each send the server makes waits.
        self.reading = asyncio.Event()
        self.reading.set()

    async def open(self):
        await self._inbox.put({"type": "websocket.connect"})
        first = {"type": "websocket.receive",
                 "text": json.dumps({"type": "auth", "token": self.person.token, **self.names})}
        if self.late:
            asyncio.get_running_loop().call_later(self.late, self._inbox.put_nowait, first)
        else:
            await self._inbox.put(first)
        scope = {"type": "websocket", "asgi": {"version": "3.0"}, "http_version": "1.1",
                 "path": "/ws/monitor", "raw_path": b"/ws/monitor", "query_string": b"", "root_path": "",
                 "scheme": "ws", "server": ("localhost", 80), "client": self.client,
                 "headers": [(b"host", b"localhost")], "subprotocols": []}
        self.task = asyncio.ensure_future(self.app(scope, self._receive, self._send))
        return self

    async def _receive(self):
        return await self._inbox.get()

    async def _send(self, message):
        kind = message["type"]
        if kind == "websocket.accept":
            self.accepted = True
        elif kind == "websocket.send":
            await self.reading.wait()
            frame = json.loads(message["text"]) if message.get("text") is not None else message.get("bytes")
            self.sent.append(frame)
            if isinstance(frame, dict) and frame.get("type") == "connected":
                self.connected.set()
            if isinstance(frame, dict) and frame.get("type") == "error":
                self.connected.set()
        elif kind == "websocket.close":
            if self.closed is None:
                self.closed = message.get("code", 1000)
            self.connected.set()
            self.ended.set()

    def frames(self, kind=None):
        """What the server forwarded (the frames that are neither control, nor errors, nor a catch-up)."""
        out = [f for f in self.sent if isinstance(f, dict)
               and f.get("type") not in ("connected", "pong", "error", "catch_up")]
        if kind == "activity":
            return [f for f in out if f.get("type") == "activity"]
        if kind == "event":
            return [f for f in out if "event" in f]
        return out

    def catch_ups(self) -> int:
        """How many catch-up frames the server sent (app/core/socket_frames.py CATCH_UP)."""
        return sum(1 for f in self.sent if isinstance(f, dict) and f.get("type") == "catch_up")

    def errors(self):
        return [f.get("message") for f in self.sent if isinstance(f, dict) and f.get("type") == "error"]

    async def ping(self):
        await self._inbox.put({"type": "websocket.receive", "text": json.dumps({"type": "ping"})})

    async def leave(self):
        """The client goes away."""
        await self._inbox.put({"type": "websocket.disconnect", "code": 1000})
        if self.task is not None:
            try:
                await asyncio.wait_for(self.task, 10)
            except Exception:  # noqa: BLE001 -- a test reads what happened from the socket itself
                pass


async def open_all(app, people, client=("198.51.100.77", 1234), timeout=60.0):
    """Open one socket for each person (concurrently), and wait until each was answered."""
    sockets = [Socket(app, p, client) for p in people]
    for s in sockets:
        await s.open()
    await asyncio.wait_for(asyncio.gather(*(s.connected.wait() for s in sockets)), timeout)
    return sockets


async def leave_all(sockets):
    await asyncio.gather(*(s.leave() for s in sockets))


class LoopLag:
    """A task that sleeps ``every`` seconds and records how late it wakes: the event loop's own lag."""

    def __init__(self, every=0.02):
        self.every = every
        self.lags = []
        self._task = None

    def start(self):
        self._task = asyncio.ensure_future(self._run())
        return self

    async def _run(self):
        loop = asyncio.get_running_loop()
        while True:
            started = loop.time()
            await asyncio.sleep(self.every)
            self.lags.append(loop.time() - started - self.every)

    async def stop(self):
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        return self

    def worst(self):
        return max(self.lags) if self.lags else 0.0

    def p99(self):
        if not self.lags:
            return 0.0
        ordered = sorted(self.lags)
        return ordered[min(len(ordered) - 1, int(len(ordered) * 0.99))]
