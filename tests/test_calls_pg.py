"""Two call requests at once, on a real PostgreSQL in a throwaway container (docker; app/core/calls.py).

  * two pages catch up at once on a call whose ringing time has passed: it is ended once. Each reads the call as
    over, then takes the conversation's lock and reads the call again under it; the first ends it (its line written)
    and holds the lock until the second is seen waiting for it; the second then reads the call as ended and ends
    nothing. Reading under the lock without reading again (the session's earlier copy) wrote the line twice;
  * one person presses call in two tabs at once, in two conversations: one call rings, the other is refused. The
    first holds the caller's turn (an advisory lock) with its call written, until the second is seen waiting for
    it; the second then finds the first call. Without the turn both read nothing and both rang.

Run as processes of their own, as two web workers would. tests/test_calls_core.py covers the rest offline.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import calls  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-calls-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def pg_url():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=callsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/callsdb"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(url)
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(engine)
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _person(c, name):
    uid = uuid.uuid4()
    c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                   "sftp_enabled, sftp_password_auth) VALUES (:id, :name, 'x', 'USER', true, false, 0, true, true)"),
              {"id": uid, "name": name})
    return uid


# One step, as a route makes it: open a direct conversation, start a call (held, given a file, with the call written
# and not yet committed), or a page's catch-up (held, given a file, once it has ended a call and before it commits).
_RUN = textwrap.dedent('''
    import json, os, sys, time, uuid
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    set_bare_api_env()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import calls, chat
    from app.core import chat_settings as cs
    from app.core import models as m
    # Calls are off until an administrator turns them on: on here, as an administrator would have.
    _value = cs.value
    cs.value = lambda key: True if key == cs.CALLS else _value(key)
    action, me, arg, go = sys.argv[1], uuid.UUID(sys.argv[2]), sys.argv[3], sys.argv[4]
    def hold():
        if go == "-":
            return
        open(go + ".held", "w").close()
        deadline = time.monotonic() + 90
        while not os.path.exists(go) and time.monotonic() < deadline:
            time.sleep(0.05)
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    user = db.get(m.User, me)
    if action == "open":
        conv, _ = chat.open_direct(db, user, uuid.UUID(arg))
        db.commit()
        out = str(conv.id)
    elif action == "live":
        real = calls._finish
        def held(db_, call, outcome, **kw):
            real(db_, call, outcome, **kw)
            hold()
        calls._finish = held
        live, ended = calls.live_for(db, user)
        db.commit()
        out = [str(c.id) for c in ended]
    else:
        try:
            rung = calls.start(db, user, uuid.UUID(arg), "audio", "tab-" + me.hex[:8])
            hold()
            db.commit()
            out = rung.call.state
        except chat.ChatError as exc:
            db.rollback()
            out = exc.status
    print(json.dumps({{"out": out}}))
''')


def _spawn(url, tmp_path, action, me, arg, go="-"):
    storage = tmp_path / "storage"
    storage.mkdir(exist_ok=True)
    code = _RUN.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage))
    return subprocess.Popen([sys.executable, "-c", code, action, str(me), str(arg), go], cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={**os.environ, "PYTHONUTF8": "1"})


def _out(proc):
    out, err = proc.communicate(timeout=120)
    assert proc.returncode == 0, err[-2000:]
    return json.loads(out.strip().splitlines()[-1])["out"]


def _run(url, tmp_path, action, me, arg):
    return _out(_spawn(url, tmp_path, action, me, arg))


def _until(fn, what, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if fn():
            return
        time.sleep(0.05)
    raise AssertionError("never: " + what)


def _waiting(url, sql, **params):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return bool(c.execute(text(sql), params).scalar())
    finally:
        engine.dispose()


@pytest.mark.docker
def test_two_pages_catching_up_at_once_end_a_missed_call_once(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ann, ben = _person(c, "ann-" + secrets.token_hex(2)), _person(c, "ben-" + secrets.token_hex(2))
    conv = _run(pg_url, tmp_path, "open", ann, ben)
    assert _run(pg_url, tmp_path, "start", ann, conv) == calls.RINGING
    with engine.begin() as c:
        c.execute(text("UPDATE chat_calls SET created_at = created_at - make_interval(secs => :s) "
                       "WHERE conversation_id = :c"), {"s": calls.RING_SECONDS + 10, "c": conv})
        lines_before = c.execute(text("SELECT count(*) FROM chat_messages WHERE conversation_id = :c "
                                      "AND kind = 'system'"), {"c": conv}).scalar()
    go = tmp_path / ("go-" + secrets.token_hex(3))
    first = _spawn(pg_url, tmp_path, "live", ben, "-", str(go))
    _until(lambda: Path(str(go) + ".held").exists(), "the first catch-up ended the call")
    second = _spawn(pg_url, tmp_path, "live", ann, "-")
    _until(lambda: _waiting(pg_url, "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                                    "AND datname = current_database()"),
           "the second catch-up waits for the conversation's lock")
    go.write_text("go")
    ended_first, ended_second = _out(first), _out(second)
    assert len(ended_first) == 1 and ended_second == []
    with engine.begin() as c:
        state, outcome = c.execute(text("SELECT state, outcome FROM chat_calls WHERE conversation_id = :c"),
                                   {"c": conv}).one()
        lines = c.execute(text("SELECT count(*) FROM chat_messages WHERE conversation_id = :c AND kind = 'system'"),
                          {"c": conv}).scalar()
    assert (state, outcome) == (calls.ENDED, calls.MISSED)
    assert lines == lines_before + 1                                     # one line, not two
    engine.dispose()


@pytest.mark.docker
def test_calling_from_two_tabs_at_once_rings_once(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ann, ben, cy = (_person(c, n + "-" + secrets.token_hex(2)) for n in ("ann", "ben", "cy"))
    to_ben = _run(pg_url, tmp_path, "open", ann, ben)
    to_cy = _run(pg_url, tmp_path, "open", ann, cy)
    go = tmp_path / ("go-" + secrets.token_hex(3))
    first = _spawn(pg_url, tmp_path, "start", ann, to_ben, str(go))
    _until(lambda: Path(str(go) + ".held").exists(), "the first call is written")
    second = _spawn(pg_url, tmp_path, "start", ann, to_cy)
    _until(lambda: _waiting(pg_url, "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c "
                                    "AND NOT granted", c=calls.CALLER_LOCK),
           "the second call waits for the caller's turn")
    go.write_text("go")
    assert _out(first) == calls.RINGING
    assert _out(second) == 409
    with engine.begin() as c:
        ringing = c.execute(text("SELECT count(*) FROM chat_calls WHERE caller_id = :a AND state = 'ringing'"),
                            {"a": ann}).scalar()
    assert ringing == 1
    engine.dispose()
