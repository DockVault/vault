"""Each person's limits on a real PostgreSQL in a throwaway container (docker; app/core/account_limits.py).

  * two vaults made at once for a person at their vault count make one: each create counts the vaults the person
    owns again in its insert's transaction, under the person's turn (an advisory lock held until it commits), so the
    second counts the first. Run as two processes, as two web workers would: the first holds the turn, the count made,
    until the second is seen waiting for it. Without the turn both counted the same free place;
  * two creates, two resizes or two fundings at once by one person allocate no more than their storage limit: each
    takes the person's turn at what they allocate, asks the budget under it and writes the grant before it lets the
    turn go (a create in its insert's transaction), so the second asks after the first's grant. Run as two processes
    through the real routes, the first held in the turn, its budget asked, until the second is seen waiting;
  * a zero-knowledge vault's create already past its first check when the person's zero-knowledge is turned off makes
    nothing: set-entitlements takes the person's turn before it writes, and the create reads the extra again under it.
    Run as two processes, the operator held in the turn until the create is seen waiting;
  * what the stored-bytes check costs with 1,000 people, each owning vaults some of which others gave storage to: the
    two indexed sums over the owner's vaults (owned_room), and the whole of what a finish adds (the owner's limits read
    and their turn taken, then the sums), each timed per person and reported.

tests/test_account_limits.py and tests/test_account_limits_enforcement.py cover the rest offline.
"""
import json
import os
import random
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
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import account_limits  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-limits-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
PEOPLE = 1000
# The most one person's check may take on average, in seconds: a finish holds its vault's row while it runs.
BUDGET_SECONDS = 0.02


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
                         "-e", "POSTGRES_DB=limitsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/limitsdb"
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


def _person(c, name, **own):
    uid = uuid.uuid4()
    c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                   "sftp_enabled, sftp_password_auth, vault_limit, storage_quota_bytes) VALUES (:id, :name, 'x', "
                   "'USER', true, false, 0, true, true, :vaults, :storage)"),
              {"id": uid, "name": name, "vaults": own.get("vaults"), "storage": own.get("storage")})
    return uid


# One vault made for the person named, as POST /vaults makes it: the vault service's create, with the vault count
# asked again in its insert's transaction. Given a file, the first holds the person's turn once it has counted, until
# that file exists.
_CREATE = textwrap.dedent('''
    import json, os, sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    set_bare_api_env()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import account_limits
    from app.core.authorization import PermissionService
    from app.core.models import User
    from app.services.vault_service import VaultService
    go, real = sys.argv[2], account_limits.owned_vaults
    def held(db, owner_id):
        counted = real(db, owner_id)
        deadline = time.monotonic() + 90
        while go != "-" and not os.path.exists(go) and time.monotonic() < deadline:
            time.sleep(0.05)
        return counted
    account_limits.owned_vaults = held
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    owner = db.query(User).filter(User.username == "owner").one()
    limits = account_limits.effective_limits(db, owner, exempt=False)
    class Refused(Exception):
        pass
    def recheck():
        refusal = account_limits.recheck_vault_count(db, owner, limits)
        if refusal:
            raise Refused(refusal)
    try:
        vault = VaultService(db, PermissionService(db)).create_vault(name=sys.argv[1], owner=owner, size_limit=1024,
                                                                     recheck=recheck)
        print(json.dumps({{"ok": True, "name": vault.name}}))
    except Refused as refused:
        print(json.dumps({{"ok": False, "error": str(refused)}}))
''')


def _spawn(url, storage, *args):
    code = _CREATE.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage))
    return subprocess.Popen([sys.executable, "-c", code, *args], cwd=str(ROOT), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env={**os.environ, "PYTHONUTF8": "1"})


def _the_turn(url, granted, timeout=90):
    """Wait until a process holds a person's turn at their vaults (``granted``), or waits for it (not ``granted``)."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with engine.begin() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c "
                                  "AND granted = :g"), {"c": account_limits.VAULTS_LOCK, "g": granted}).scalar():
                    return
            time.sleep(0.05)
        raise AssertionError("nobody " + ("took" if granted else "waited for") + " the turn")
    finally:
        engine.dispose()


@pytest.mark.docker
def test_two_vaults_made_at_once_at_the_vault_count_make_one(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        owner = _person(c, "owner", vaults=1)
    storage = tmp_path / "storage"
    storage.mkdir()
    go = tmp_path / "go"
    first = _spawn(pg_url, storage, "First", str(go))
    _the_turn(pg_url, granted=True)               # it has counted none, and holds the turn
    second = _spawn(pg_url, storage, "Second", "-")
    _the_turn(pg_url, granted=False)              # the second waits for the turn while the first holds it
    go.write_text("go", encoding="utf-8")
    answers = []
    for p in (first, second):
        out, err = p.communicate(timeout=180)
        assert p.returncode == 0, err[-3000:]
        answers.append(json.loads(out.strip().splitlines()[-1]))
    assert answers[0] == {"ok": True, "name": "First"}
    assert answers[1] == {"ok": False, "error": "You have reached your limit of 1 vault(s): you own 1. Delete a vault "
                                                "to make another."}
    with engine.begin() as c:                     # (a vault's name is sealed at rest: counted, not read)
        assert c.execute(text("SELECT count(*) FROM vaults WHERE owner_id = :o"), {"o": owner}).scalar() == 1
    engine.dispose()


# One allocation by the person named, through the real code: "create" (POST /vaults with no size), "resize" (a vault's
# size, as PATCH /vaults/{id}/settings sets it) or "fund" (PUT /vaults/{id}/storage). Given a file, it is held in the
# person's turn, once the budget asked there has answered, until that file exists.
_SPEND = textwrap.dedent('''
    import asyncio, json, os, sys, time, uuid
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    set_bare_api_env()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from types import SimpleNamespace
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.api import api_server as api
    from app.core.models import User, Vault
    kind, who, target, amount, go = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]

    def endpoint(f):
        while hasattr(f, "__wrapped__"):
            f = f.__wrapped__
        return f

    def held(real, at):
        calls = []

        def answered(*a, **k):
            answer = real(*a, **k)
            calls.append(1)
            if len(calls) == at and go != "-":
                open(go + ".held", "w").close()
                deadline = time.monotonic() + 90
                while not os.path.exists(go) and time.monotonic() < deadline:
                    time.sleep(0.05)
            return answer
        return answered
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    person = db.query(User).filter(User.username == who).one()
    request = SimpleNamespace(headers={{}}, client=SimpleNamespace(host="192.0.2.9"), url=SimpleNamespace(path="/"),
                              method="POST")
    try:
        if kind == "create":
            api._enforce_vault_size = held(api._enforce_vault_size, 2)      # early, then in the turn
            asyncio.run(endpoint(api.create_vault)(vault_create=api.VaultCreate(name=target), request=request,
                                                   current_user=person, db=db))
        else:
            vault = db.get(Vault, uuid.UUID(target))
            api._enforce_grant = held(api._enforce_grant, 1)
            if kind == "resize":
                api._apply_vault_total(db, vault, person, amount)
                db.commit()
            else:
                asyncio.run(endpoint(api.set_vault_storage)(
                    vault_id=vault.id, payload=api.VaultStorageUpdate(granted_bytes=amount), request=request,
                    current_user=person, db=db))
        print(json.dumps({{"ok": True}}))
    except api.HTTPException as refused:
        print(json.dumps({{"ok": False, "status": refused.status_code, "detail": refused.detail}}))
''')
GIB = 1024 ** 3


def _spend(url, storage, *args):
    code = _SPEND.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage))
    return subprocess.Popen([sys.executable, "-c", code, *map(str, args)], cwd=str(ROOT), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env={**os.environ, "PYTHONUTF8": "1"})


def _spender(url, name, storage):
    """A person with ``storage`` bytes to allocate and no vault count of their own (-1): the turn is taken all the
    same."""
    from app.core import endpoint_permissions
    engine = create_engine(url)
    with engine.begin() as c:
        uid = _person(c, name, vaults=-1, storage=storage)
    db = sessionmaker(bind=engine)()
    try:
        endpoint_permissions.grant_default_permissions_for_role(str(uid), m.RoleEnum.USER, db)
        db.commit()
    finally:
        db.close()
        engine.dispose()
    return uid


def _allocated(url, uid):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return c.execute(text("SELECT coalesce(sum(g.granted_bytes), 0) FROM vault_storage_grants g JOIN vaults v "
                                  "ON v.id = g.vault_id WHERE g.user_id = :u AND v.is_active"), {"u": uid}).scalar()
    finally:
        engine.dispose()


def _waits_for_the_turn(url) -> bool:
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return bool(c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c "
                                       "AND NOT granted"), {"c": account_limits.VAULTS_LOCK}).scalar())
    finally:
        engine.dispose()


def _until(done, what, timeout=90):
    deadline = time.monotonic() + timeout
    while not done():
        assert time.monotonic() < deadline, "waited too long for " + what
        time.sleep(0.05)


def _at_once(url, tmp_path, first_args, second_args):
    """The first held, once the budget it asks in the person's turn has answered, until the second is seen waiting
    for that turn (or, with no turn to wait for, has finished); then both answers, and whether the second waited."""
    storage = tmp_path / "storage"
    storage.mkdir(exist_ok=True)
    go = tmp_path / ("go-" + uuid.uuid4().hex[:6])
    first = _spend(url, storage, *first_args, go)
    _until(lambda: Path(str(go) + ".held").exists() or first.poll() is not None, "the first to be held")
    second = _spend(url, storage, *second_args, "-")
    waited = []

    def seen():
        if _waits_for_the_turn(url):
            waited.append(True)
            return True
        return second.poll() is not None
    _until(seen, "the second to wait for the turn or finish")
    go.write_text("go", encoding="utf-8")
    answers = []
    for p in (first, second):
        out, err = p.communicate(timeout=180)
        assert p.returncode == 0, err[-3000:]
        answers.append(json.loads(out.strip().splitlines()[-1]))
    return answers, bool(waited)


@pytest.mark.docker
def test_two_vaults_made_at_once_with_no_size_allocate_no_more_than_the_storage_limit(pg_url, tmp_path):
    spender = _spender(pg_url, "creates", 2 * GIB)
    answers, waited = _at_once(pg_url, tmp_path, ("create", "creates", "First", 0),
                               ("create", "creates", "Second", 0))
    assert answers[0] == {"ok": True}
    assert _allocated(pg_url, spender) == 2 * GIB, answers
    assert answers[1]["ok"] is False and answers[1]["status"] == 400, answers[1]
    assert "exceeds the maximum size available to your account" in answers[1]["detail"]
    assert waited, "the second waited for the first's turn"


@pytest.mark.docker
@pytest.mark.parametrize("kind", ["resize", "fund"])
def test_two_vaults_grown_at_once_allocate_no_more_than_the_storage_limit(pg_url, tmp_path, kind):
    name = "grows-" + kind
    spender = _spender(pg_url, name, 2 * GIB)
    engine = create_engine(pg_url)
    vaults = []
    with engine.begin() as c:
        for _ in range(2):
            vid = uuid.uuid4()
            c.execute(text("INSERT INTO vaults (id, name, owner_id, type, is_active, size_limit, total_size_bytes, "
                           "file_count, team_key_version, dek_version) VALUES (:id, 'v', :o, 'standard', true, :s, 0, "
                           "0, 1, 1)"), {"id": vid, "o": spender, "s": 1024 ** 2})
            c.execute(text("INSERT INTO vault_storage_grants (id, vault_id, user_id, granted_bytes) VALUES (:id, :v, "
                           ":u, :b)"), {"id": uuid.uuid4(), "v": vid, "u": spender, "b": 1024 ** 2})
            vaults.append(vid)
    engine.dispose()
    each = 3 * GIB // 2                                     # one fits beside the other's 1 MB; both do not
    answers, waited = _at_once(pg_url, tmp_path, (kind, name, vaults[0], each), (kind, name, vaults[1], each))
    assert answers[0] == {"ok": True}
    assert _allocated(pg_url, spender) == each + 1024 ** 2 <= 2 * GIB, answers
    assert answers[1]["ok"] is False and answers[1]["status"] == 400, answers[1]
    assert waited, "the second waited for the first's turn"


# The two sides of turning a person's zero-knowledge off while they make a zero-knowledge vault, through the real code:
# "operator" is the host's set-entitlements --zero-knowledge off, held (given a file) once it has taken the person's
# turn, before it writes, until that file exists; "create" is a zero-knowledge vault's create already past its first
# check, the vault service's insert with POST /vaults' hooks, the row it holds read before the change.
_ZK_RACE = textwrap.dedent('''
    import json, os, sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    set_bare_api_env()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.api import api_server as api
    from app.core import host_accounts
    from app.core.authorization import PermissionService
    from app.core.models import User
    from app.services.vault_service import VaultService
    side, who, go = sys.argv[1], sys.argv[2], sys.argv[3]
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    person = db.query(User).filter(User.username == who).one()
    if side == "operator":
        real = host_accounts._write_own

        def held(db_, user, wanted, **asked):
            open(go + ".held", "w").close()
            deadline = time.monotonic() + 90
            while not os.path.exists(go) and time.monotonic() < deadline:
                time.sleep(0.05)
            return real(db_, user, wanted, **asked)
        host_accounts._write_own = held
        answer = host_accounts.set_entitlements(db, person, zero_knowledge="off")
        print(json.dumps({{"ok": True, "changed": answer["changed"]}}))
    else:
        try:
            VaultService(db, PermissionService(db)).create_vault(
                name="Sealed", owner=person, vault_type="zero_knowledge", size_limit=1024,
                **api._create_in_turn(db, person, 1024, "zero_knowledge"))
            print(json.dumps({{"ok": True}}))
        except api.HTTPException as refused:
            print(json.dumps({{"ok": False, "status": refused.status_code, "detail": refused.detail}}))
''')


def _zk_race(url, storage, *args):
    code = _ZK_RACE.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage))
    return subprocess.Popen([sys.executable, "-c", code, *map(str, args)], cwd=str(ROOT), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env={**os.environ, "PYTHONUTF8": "1"})


@pytest.mark.docker
def test_a_zero_knowledge_create_under_way_makes_nothing_once_the_extra_is_turned_off(pg_url, tmp_path):
    """set-entitlements takes the person's turn before it writes and holds it until it commits; a zero-knowledge
    create already past its first check reads the extra again under the same turn. Run as two processes, the operator
    held in the turn until the create is seen waiting for it: the create then reads the answer the operator was given,
    and makes nothing. Without the turn the create went on while the operator waited, and made the vault."""
    engine = create_engine(pg_url)
    name = "zk-" + uuid.uuid4().hex[:8]
    with engine.begin() as c:
        person = _person(c, name)
    storage = tmp_path / "storage"
    storage.mkdir()
    go = tmp_path / "go"
    operator = _zk_race(pg_url, storage, "operator", name, go)
    _until(lambda: Path(str(go) + ".held").exists() or operator.poll() is not None, "the operator to be held")
    create = _zk_race(pg_url, storage, "create", name, "-")
    waited = []

    def seen():
        if _waits_for_the_turn(pg_url):
            waited.append(True)
            return True
        return create.poll() is not None
    _until(seen, "the create to wait for the turn or finish")
    go.write_text("go", encoding="utf-8")
    answers = []
    for p in (operator, create):
        out, err = p.communicate(timeout=180)
        assert p.returncode == 0, err[-3000:]
        answers.append(json.loads(out.strip().splitlines()[-1]))
    assert answers[0] == {"ok": True, "changed": ["zero_knowledge"]}
    assert answers[1] == {"ok": False, "status": 400, "detail": account_limits.ZERO_KNOWLEDGE_NOT_INCLUDED}, answers
    assert waited, "the create waited for the operator's turn"
    with engine.begin() as c:
        assert c.execute(text("SELECT count(*) FROM vaults WHERE owner_id = :o"), {"o": person}).scalar() == 0
        assert c.execute(text("SELECT zero_knowledge_entitled FROM users WHERE id = :o"), {"o": person}).scalar() \
            is False
    engine.dispose()


@pytest.mark.docker
def test_the_stored_bytes_check_with_1000_people(pg_url, monkeypatch, capsys):
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    engine = create_engine(pg_url)
    rng = random.Random(7)
    people, vaults = [], []
    with engine.begin() as c:
        c.execute(text("TRUNCATE vault_storage_grants, vaults, users, system_settings CASCADE"))
        # The stored bytes counted (storage_counts_stored_bytes on): the check runs, and the owner's turn is taken.
        c.execute(m.SystemSetting.__table__.insert().values(key="global",
                                                            value={"storage_counts_stored_bytes": True}))
        for i in range(PEOPLE):
            people.append(_person(c, f"p{i:04d}", storage=2 * 1024 ** 3))
        rows, grants = [], []
        for owner in people:
            for _ in range(3):
                vid = uuid.uuid4()
                vaults.append((vid, owner))
                rows.append({"id": vid, "owner": owner, "stored": rng.randrange(0, 600 * 1024 ** 2)})
                grants.append({"id": uuid.uuid4(), "vault": vid, "user": owner, "bytes": 700 * 1024 ** 2})
                if rng.random() < 0.3:                       # someone else gave this vault some storage
                    grants.append({"id": uuid.uuid4(), "vault": vid, "user": rng.choice(people),
                                   "bytes": 100 * 1024 ** 2})
        c.execute(text("INSERT INTO vaults (id, name, owner_id, type, is_active, size_limit, total_size_bytes, "
                       "file_count, team_key_version, dek_version) VALUES (:id, 'v', :owner, 'standard', true, "
                       "2147483648, :stored, 0, 1, 1)"), rows)
        seen = set()
        unique = [g for g in grants if (g["vault"], g["user"]) not in seen and not seen.add((g["vault"], g["user"]))]
        c.execute(text("INSERT INTO vault_storage_grants (id, vault_id, user_id, granted_bytes) VALUES (:id, :vault, "
                       ":user, :bytes)"), unique)
        c.execute(text("ANALYZE"))
    factory = sessionmaker(bind=engine)
    db = factory()
    try:
        started = time.perf_counter()
        for owner in people:
            stored, given = account_limits.owned_room(db, owner)
            assert stored >= 0 and given >= 0
        sums = (time.perf_counter() - started) / PEOPLE
        db.rollback()
        # What a finish adds, per file: the owner read, their limits worked out, their turn taken, then the sums.
        by_id = {}
        for vid, owner in vaults[::3]:
            by_id[vid] = owner
        started = time.perf_counter()
        for vid in by_id:
            svc = VaultService.__new__(VaultService)
            svc.db = db
            svc.permission_service = PermissionService(db)
            vault = db.get(m.Vault, vid)
            owner, limits = svc.owner_limits(vault)
            assert limits.stored_limit == 2 * 1024 ** 3      # counted: the turn was taken
            account_limits.owned_room(db, owner.id)
            db.rollback()                                    # lets the turn go, as the finish's commit does
        finish = (time.perf_counter() - started) / len(by_id)
        plan = "\n".join(r[0] for r in db.execute(text(
            "EXPLAIN SELECT coalesce(sum(total_size_bytes), 0) FROM vaults WHERE owner_id = :o AND is_active"),
            {"o": people[0]}))
    finally:
        db.close()
        engine.dispose()
    with capsys.disabled():
        print(f"\n[stored-bytes check, {PEOPLE} people, {len(vaults)} vaults] the two sums: {sums * 1000:.3f} ms a "
              f"person; with the owner's limits and turn: {finish * 1000:.3f} ms a file\n{plan}")
    assert sums < BUDGET_SECONDS and finish < BUDGET_SECONDS, (sums, finish)
