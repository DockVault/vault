"""Two invitations made from the host at once cannot take one last place (app/core/host_accounts.py), on a real
PostgreSQL in a throwaway container (docker): each invitation counts the places and is written under one turn, an
advisory lock held until its transaction ends.

The first process holds the turn, the places counted, until the second is seen waiting for it; then the second counts
again, and is refused as full. Without the turn both counted the same free place, and the deployment held one
invitation more than PLAN_MAX_USERS allows. tests/test_host_accounts.py covers the rest offline.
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
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-hostplaces-" + secrets.token_hex(4)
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
                         "-e", "POSTGRES_DB=placesdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/placesdb"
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
        m.Base.metadata.create_all(engine, tables=[m.User.__table__, m.AccountInvitation.__table__,
                                                   m.AuditLog.__table__])
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


# One invitation, made as the host command makes it. Given a file, it keeps the turn after counting the places and
# before it writes the invitation, until that file exists.
_INVITE = textwrap.dedent('''
    import json, os, sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import host_accounts, invitations
    go, real = sys.argv[2], invitations.mint_invite
    def held():
        deadline = time.monotonic() + 90
        while go != "-" and not os.path.exists(go) and time.monotonic() < deadline:
            time.sleep(0.05)
        return real()
    invitations.mint_invite = held
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    try:
        made = host_accounts.make_invitation(db, email=sys.argv[1], username=sys.argv[1].split("@")[0], drawn=False,
                                             ttl_hours=1, pepper="p" * 48, cap=2)
        print(json.dumps({{"ok": True, "username": made["username"]}}))
    except host_accounts.Refused as refused:
        print(json.dumps(refused.answer))
''')


def _spawn(url, *args):
    code = _INVITE.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url)
    return subprocess.Popen([sys.executable, "-c", code, *args], cwd=str(ROOT), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env={**os.environ, "PYTHONUTF8": "1"})


def _the_turn(url, granted, timeout=60):
    """Wait until a process holds the places' turn (``granted``), or waits for it (not ``granted``)."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with engine.begin() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c "
                                  "AND objid = :k AND granted = :g"),
                             {"c": host_accounts.PLACES_LOCK[0], "k": host_accounts.PLACES_LOCK[1],
                              "g": granted}).scalar():
                    return
            time.sleep(0.05)
        raise AssertionError("nobody " + ("took" if granted else "waited for") + " the turn")
    finally:
        engine.dispose()


@pytest.mark.docker
def test_two_invitations_at_once_for_the_last_place_make_one(pg_url, tmp_path):
    """The first counts the one free place and holds the turn until the second is seen waiting for it: the second
    asked for the turn before it counted, while the first held it. Only then does the first write its invitation.
    A turn taken after the count would let the second count the same free place."""
    engine = create_engine(pg_url)
    with engine.begin() as c:
        c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                       "sftp_enabled, sftp_password_auth) VALUES (gen_random_uuid(), 'root', 'x', 'ADMIN', true, "
                       "false, 0, true, true)"))
    go = tmp_path / "go"
    first = _spawn(pg_url, "first@example.com", str(go))
    _the_turn(pg_url, granted=True)              # it has counted the one free place, and holds the turn
    second = _spawn(pg_url, "second@example.com", "-")
    _the_turn(pg_url, granted=False)             # the second waits for the turn while the first holds it
    go.write_text("go", encoding="utf-8")
    answers = []
    for p in (first, second):
        out, err = p.communicate(timeout=120)
        assert p.returncode == 0, err[-3000:]
        answers.append(json.loads(out.strip().splitlines()[-1]))
    assert answers[0] == {"ok": True, "username": "first"}
    assert answers[1]["ok"] is False and answers[1]["full"] is True, answers[1]
    with engine.begin() as c:
        assert c.execute(text("SELECT username FROM account_invitations")).scalars().all() == ["first"]
        assert c.execute(text("SELECT count(*) FROM audit_logs WHERE action = 'account_invitation_created' "
                              "AND username = 'operator@host'")).scalar() == 1
    engine.dispose()
