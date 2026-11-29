"""Two contact requests at once between the same two people, on a real PostgreSQL in a throwaway container (docker;
app/core/contacts.py).

  * one person asks the other while the other asks them: one contact is made, and no request is left. Each request
    takes the pair's turn (an advisory lock held until it commits) before it reads what the pair has, so the second
    reads the first's request and answers it. Run as two processes, as two web workers would: the first holds the
    turn, its reading done, until the second is seen waiting for it. Without the turn both read nothing and each wrote
    a request of its own;
  * one person asks the same person twice at once: one request, the second asked already.

tests/test_contacts.py covers the rest offline.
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
from app.core import contacts  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-contacts-" + secrets.token_hex(4)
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
                         "-e", "POSTGRES_DB=contactsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/contactsdb"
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
        subprocess.run(["docker", "rm", "-f", _PG_NAME], capture_output=True, text=True)


def _person(c, name):
    uid = uuid.uuid4()
    c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                   "sftp_enabled, sftp_password_auth) VALUES (:id, :name, 'x', 'USER', true, false, 0, true, true)"),
              {"id": uid, "name": name})
    return uid


# One person's request to another, as POST /contacts/requests delivers it once the target is found. Given a file, the
# first holds the pair's turn once it has read whether the two are contacts, until that file exists.
_ASK = textwrap.dedent('''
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
    from app.core import contacts
    me, target, go = uuid.UUID(sys.argv[1]), uuid.UUID(sys.argv[2]), sys.argv[3]
    real = contacts.are_contacts
    def held(db, a, b):
        found = real(db, a, b)
        deadline = time.monotonic() + 90
        while go != "-" and not os.path.exists(go) and time.monotonic() < deadline:
            time.sleep(0.05)
        return found
    contacts.are_contacts = held
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    print(json.dumps({{"outcome": contacts.deliver(db, me, target).outcome}}))
''')


def _spawn(url, storage, me, target, go):
    code = _ASK.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage))
    return subprocess.Popen([sys.executable, "-c", code, str(me), str(target), go], cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={**os.environ, "PYTHONUTF8": "1"})


def _the_turn(url, granted, timeout=90):
    """Wait until a process holds a pair's turn (``granted``), or waits for it (not ``granted``)."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with engine.begin() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c "
                                  "AND granted = :g"), {"c": contacts.PAIR_LOCK, "g": granted}).scalar():
                    return
            time.sleep(0.05)
        raise AssertionError("nobody " + ("took" if granted else "waited for") + " the turn")
    finally:
        engine.dispose()


def _outcome(proc):
    out, err = proc.communicate(timeout=120)
    assert proc.returncode == 0, err[-2000:]
    return json.loads(out.strip().splitlines()[-1])["outcome"]


def _two_at_once(url, tmp_path, first_pair, second_pair):
    storage = tmp_path / "storage"
    storage.mkdir(exist_ok=True)
    go = tmp_path / ("go-" + secrets.token_hex(3))
    first = _spawn(url, storage, *first_pair, str(go))
    _the_turn(url, granted=True)               # it has read that the two are not contacts, and holds the turn
    second = _spawn(url, storage, *second_pair, "-")
    _the_turn(url, granted=False)              # the second waits for the turn
    go.write_text("go")
    return _outcome(first), _outcome(second)


@pytest.mark.docker
def test_two_people_asking_each_other_at_once_become_one_contact(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ann, ben = _person(c, "ann"), _person(c, "ben")
    outcomes = _two_at_once(pg_url, tmp_path, (ann, ben), (ben, ann))
    assert outcomes == (contacts.DELIVERED, contacts.BECAME_CONTACTS)
    with engine.begin() as c:
        pairs = c.execute(text("SELECT user_a_id, user_b_id FROM contacts")).fetchall()
        waiting = c.execute(text("SELECT count(*) FROM contact_requests")).scalar()
    assert [tuple(p) for p in pairs] == [contacts.ordered(ann, ben)] and waiting == 0
    engine.dispose()


@pytest.mark.docker
def test_one_person_asking_the_same_person_twice_at_once_makes_one_request(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        cy, dee = _person(c, "cy"), _person(c, "dee")
    outcomes = _two_at_once(pg_url, tmp_path, (cy, dee), (cy, dee))
    assert outcomes == (contacts.DELIVERED, contacts.ALREADY_ASKED)
    with engine.begin() as c:
        rows = c.execute(text("SELECT from_user_id, to_user_id, state FROM contact_requests WHERE from_user_id = :a"),
                         {"a": cy}).fetchall()
    assert [tuple(r) for r in rows] == [(cy, dee, "pending")]
    engine.dispose()


@pytest.mark.docker
def test_the_database_keeps_a_pair_once_in_order(pg_url):
    """The backstops: the pair's order (the smaller id first) and its primary key, and one request per direction."""
    from sqlalchemy.exc import IntegrityError
    engine = create_engine(pg_url)
    with engine.begin() as c:
        eve, fay = _person(c, "eve"), _person(c, "fay")
    small, big = contacts.ordered(eve, fay)
    for a, b in ((big, small), (small, small)):
        with pytest.raises(IntegrityError):
            with engine.begin() as c:
                c.execute(text("INSERT INTO contacts (user_a_id, user_b_id, created_at) VALUES (:a, :b, now())"),
                          {"a": a, "b": b})
    with engine.begin() as c:
        c.execute(text("INSERT INTO contacts (user_a_id, user_b_id, created_at) VALUES (:a, :b, now())"),
                  {"a": small, "b": big})
    with pytest.raises(IntegrityError):
        with engine.begin() as c:
            c.execute(text("INSERT INTO contacts (user_a_id, user_b_id, created_at) VALUES (:a, :b, now())"),
                      {"a": small, "b": big})
    for _ in range(2):
        try:
            with engine.begin() as c:
                c.execute(text("INSERT INTO contact_requests (id, from_user_id, to_user_id, state, created_at) "
                               "VALUES (:i, :a, :b, 'pending', now())"), {"i": uuid.uuid4(), "a": eve, "b": fay})
        except IntegrityError:
            pass
    theirs = {"a": eve, "b": fay}
    pair = "SELECT count(*) FROM contacts WHERE user_a_id = :s AND user_b_id = :g"
    asked = "SELECT count(*) FROM contact_requests WHERE from_user_id = :a AND to_user_id = :b"
    with engine.begin() as c:
        assert c.execute(text(asked), theirs).scalar() == 1
        assert c.execute(text(pair), {"s": small, "g": big}).scalar() == 1
        # Deleted with either account.
        c.execute(text("DELETE FROM users WHERE id = :a"), {"a": eve})
        assert c.execute(text(pair), {"s": small, "g": big}).scalar() == 0
        assert c.execute(text(asked), theirs).scalar() == 0
    engine.dispose()
