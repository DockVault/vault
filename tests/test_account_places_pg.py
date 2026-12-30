"""The places under PLAN_MAX_USERS on a real PostgreSQL in a throwaway container (docker; app/core/host_accounts.py
check_a_place, app/api/api_server.py _enforce_user_cap).

A place is an active account or an invitation not yet used. Each path that takes one does its own work first, then
takes the places' turn (an advisory lock held until its transaction ends) and counts under it, last. Here two paths
run at once, as two processes, as two web workers or a web worker and the host command would: the first is held, the
places counted under the turn, until the second is seen waiting for the turn; then the second counts again and is
refused. Without the turn both counted the same free place, and the deployment held more than PLAN_MAX_USERS allows.

  * an invitation's acceptance and an administrator's create: the create judged before the invitation was made, and
    written while the acceptance holds the turn; the acceptance uses its invitation's place and the create is refused;
  * an invitation from the host and an administrator's create, for the last place: one is made;
  * two sign-ups for the last place: one is made;
  * a reactivation by PATCH and one by the host, of one account: both finish. Each takes the account's sessions turn
    before the places' turn, so the second waits at the first turn and never holds a lock the first waits for;
  * two zero-knowledge vaults made at once by two people where the plan allows one more: one is made, the
    deployment's zero-knowledge vaults counted again under a turn of their own;
  * a sign-up that finds the turn held longer than a web route waits is answered busy (503, with Retry-After);
  * the host's reactivation waits for the turn as long as its connection's lock timeout lets it, not a web route's
    500 ms, and is answered busy past that timeout;
  * a zero-knowledge vault's create that finds the deployment's turn at them held longer than a web route waits is
    answered busy (503, with Retry-After), before its connection's lock timeout;
  * two acceptances of invitations whose usernames the host drew, both choosing one name: one account is made, the
    other is told sign-up's words for the race; and the second, waiting for the first's name past its connection's
    lock timeout, is answered busy (503, with Retry-After), not 500; so is a sign-up that waits for that name;
  * two paths that make one name in two cases at once, where the plan sets no limit: two sign-ups ("Bob", "bob"),
    two acceptances that choose "Dora" and "dora", a sign-up and an administrator's create ("carol", "Carol"), a
    sign-up and the account a secure room's invitation makes ("gwen", "Gwen"). The
    first is held under the places' turn once it has judged its name; the second, whose write goes through (another
    name, byte for byte), waits for the turn, finds the first's name under it, and is refused in the words of a name
    taken at the same moment; two other names are both made, one after the other;
  * what judging a username in any case costs with 10,000 accounts (reported, with its plan);
  * what counting the places costs with 500 and with 10,000 accounts and invitations, before and after the indexes
    the start makes for it (reported, with each plan).

Every path runs with the lock-order recorder (tests/_lock_order_recorder.py): no transaction takes a lock of the
order (app/services/sign_in.py) out of it, and none takes one after the places' turn or the zero-knowledge vaults'
turn.

tests/test_account_places.py covers the rest offline.
"""
import json
import os
import re
import secrets
import shutil
import socket
import statistics
import subprocess
import sys
import textwrap
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import account_limits, host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-places-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
SESSIONS_CLASS = 0x5354          # an account's turn at its sessions (app/core/sign_in_lockout.py)
FULL = "Your plan allows up to 2 user account(s) and you already have 2. Upgrade your plan or deactivate a user."
INDEXES = ("idx_user_active", "idx_account_invitation_unused", "idx_account_invitation_unused_email")
# The most counting the places may take, in milliseconds, with the indexes (the median of many counts): every path
# that takes a place counts them under the places' turn, which the next one waits for.
BUDGET_MS = 25


@pytest.fixture(scope="module")
def pg():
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
    base = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(base + "placesdb")
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                engine.dispose()
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        yield base
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _database(base, *, tables=None) -> str:
    """A database of its own on the throwaway server, with the vault's tables (``tables``: only those)."""
    name = "t_" + secrets.token_hex(6)
    admin = create_engine(base + "placesdb", isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    engine = create_engine(base + name)
    m.Base.metadata.create_all(engine, tables=tables)
    engine.dispose()
    return base + name


@pytest.fixture
def url(pg):
    return _database(pg)


def _people(url, *people):
    """Accounts, each (name, role, active, has zero-knowledge vaults); their ids by name."""
    engine = create_engine(url)
    ids = {}
    with engine.begin() as c:
        for name, role, active, zk in people:
            ids[name] = uuid.uuid4()
            c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, "
                           "sessions_ended, sftp_enabled, sftp_password_auth, zero_knowledge_entitled, created_at, "
                           "updated_at) VALUES (:id, :name, 'x', :role, :active, false, 0, true, true, :zk, "
                           "now() AT TIME ZONE 'utc', now() AT TIME ZONE 'utc')"),
                      {"id": ids[name], "name": name, "role": role, "active": active, "zk": zk})
    engine.dispose()
    return ids


def _places(url):
    """(active accounts, invitations not yet used)."""
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return tuple(c.execute(text(
                "SELECT (SELECT count(*) FROM users WHERE is_active), (SELECT count(*) FROM account_invitations "
                "WHERE accepted_at IS NULL AND revoked_at IS NULL AND expires_at > (now() AT TIME ZONE 'utc'))")).one())
    finally:
        engine.dispose()


# One path, through the real code, as a web worker or the host command runs it. Given a file and a hold, it is held
# there until that file exists: "count:N" once the places are counted the N-th time, "turn:N" just before the places'
# turn is asked for the N-th time, "zk:N" once the zero-knowledge vaults are counted the N-th time, "name:N" once the
# username of the account it makes is judged under the places' turn the N-th time. It writes the file named with
# ".held" added when it is held.
_PATH = textwrap.dedent('''
    import asyncio, json, os, sys, time, uuid
    sys.path[:0] = [@ROOT@, @TESTS@]
    from _bare_api_env import start_a_test_process
    os.environ["DATABASE_URL"] = @URL@
    os.environ["FILE_STORAGE_PATH"] = @STORAGE@
    start_a_test_process()
    from app.core.config import settings
    from types import SimpleNamespace
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.api import api_server as api
    from app.core import host_accounts
    from app.core.authorization import PermissionService
    from app.core.models import User
    from app.core.rate_limiter import rate_limiter
    from app.services import sign_in
    from app.services.vault_service import VaultService
    if os.environ.get("LOCK_ORDER_OUT"):
        import _lock_order_recorder  # noqa: F401 -- listens to every engine of this process
    ask = json.loads(sys.argv[1])
    go, hold = ask.get("go", "-"), ask.get("hold", "-")
    settings.plan_max_users = ask.get("cap", 2)
    settings.plan_max_zk_vaults = ask.get("zk_cap", -1)
    sign_in.WRITE_WAIT_MS = ask.get("wait_ms", 60000)
    rate_limiter.check_rate_limit = lambda *a, **k: (True, 0, 0)
    api._account_policy = lambda db: {"invite_enabled": True, "signup_enabled": True, "email_requirement": "optional",
                                      "login_identifier": "username", "invite_ttl_hours": 24}
    api._invite_pepper = lambda: "p" * 48
    api._fire_action_email = lambda *a, **k: None
    api._notify_account_change = lambda *a, **k: None
    api._notify_account_status_changes = lambda *a, **k: None
    api._guarded_publish_force = lambda *a, **k: True

    def held():
        open(go + ".held", "w").close()
        deadline = time.monotonic() + 120
        while not os.path.exists(go) and time.monotonic() < deadline:
            time.sleep(0.05)

    def at(n, real, before=False):
        calls = []

        def wrapped(*a, **k):
            calls.append(1)
            if before and len(calls) == n:
                held()
            answer = real(*a, **k)
            if not before and len(calls) == n:
                held()
            return answer
        return wrapped
    if go != "-" and hold != "-":
        point, n = hold.split(":")
        if point == "count":
            host_accounts.places_taken = at(int(n), host_accounts.places_taken)
        elif point == "turn":
            host_accounts.take_the_places_turn = at(int(n), host_accounts.take_the_places_turn, before=True)
        elif point == "zk":
            api._zk_vault_count = at(int(n), api._zk_vault_count)
        elif point == "name":
            host_accounts._name_kept = at(int(n), host_accounts._name_kept)

    def endpoint(f):
        while hasattr(f, "__wrapped__"):
            f = f.__wrapped__
        return f
    # lock_timeout_ms: the connection's own lock timeout, as app/core/database.py sets it (none when not asked).
    timeout = ask.get("lock_timeout_ms")
    engine = create_engine(@URL@, connect_args={"options": "-c lock_timeout=%d" % timeout} if timeout else {})
    db = sessionmaker(bind=engine)()

    def person(name):
        return db.query(User).filter(User.username == name).one()
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9"), url=SimpleNamespace(path="/"),
                              method="POST", state=SimpleNamespace())
    password = "Accept-Passw0rd!123"
    kind = ask["kind"]
    started = time.monotonic()

    def say(answer):
        # timed: how long the path took, in milliseconds, from its start to its answer.
        if ask.get("timed"):
            answer = {**answer, "took_ms": round((time.monotonic() - started) * 1000)}
        print(json.dumps(answer))
    try:
        if kind == "accept":
            chosen = {"username": ask["username"]} if ask.get("username") else {}
            answer = asyncio.run(api.accept_invite(token=ask["token"], payload=api.InviteAccept(password=password,
                                                                                                **chosen),
                                                   request=request, db=db))
        elif kind == "create":
            made = asyncio.run(endpoint(api.create_user)(
                user_create=api.UserCreate(username=ask["name"], password=password), current_user=person("root"),
                db=db, request=request))
            answer = {"username": made.username}
        elif kind == "room-guest":
            from app.core import rooms
            try:
                made, _room = rooms.accept_as_new(db, ask["token"], code=ask["code"], username=ask["name"],
                                                  password_hash="h" * 60)
            except rooms.RoomError as refused:
                raise api.HTTPException(status_code=refused.status, detail=refused.detail)
            answer = {"username": made.username}
        elif kind == "room-invitation":
            from app.core import rooms
            room = rooms.create(db, person("root"), "Deal room")
            rooms.add_allow(db, person("root"), room.id, "domain", "acme.example")
            _invitation, token = rooms.invite(db, person("root"), room.id, "guest@acme.example")
            answer = {"token": token, "code": rooms.send_code(db, token)[1]}
        elif kind == "signup":
            answer = asyncio.run(api.self_signup(payload=api.SignupRequest(username=ask["name"], password=password),
                                                 request=request, db=db))
        elif kind == "invite":
            made = host_accounts.make_invitation(db, email=ask["email"], username=ask["email"].split("@")[0],
                                                 drawn=bool(ask.get("drawn")), ttl_hours=1, pepper="p" * 48,
                                                 cap=settings.plan_max_users)
            answer = {"token": made["token"]}
        elif kind == "patch":
            asyncio.run(endpoint(api.update_user)(user_id=person(ask["name"]).id,
                                                  user_update=api.UserUpdate(is_active=True),
                                                  current_user=person("root"), db=db, request=request))
            answer = {}
        elif kind == "reactivate":
            answer = {"changed": host_accounts.set_active(db, api, person(ask["name"]), True)}
        elif kind == "zk":
            owner = person(ask["name"])
            VaultService(db, PermissionService(db)).create_vault(
                name=ask["vault"], owner=owner, vault_type="zero_knowledge", size_limit=1024,
                **api._create_in_turn(db, owner, 1024, "zero_knowledge"))
            answer = {}
        else:
            raise SystemExit("no such path: " + kind)
        say({"ok": True, **answer})
    except api.HTTPException as refused:
        say({"ok": False, "status": refused.status_code, "detail": refused.detail,
             "retry_after": (refused.headers or {}).get("Retry-After")})
    except host_accounts.Refused as refused:
        say(refused.answer)
    except Exception as failed:  # noqa: BLE001 -- the answer says what failed (a deadlock, say)
        say({"ok": False, "failed": type(failed).__name__, "text": str(failed)[:400]})
''')


def _spawn(url, storage, **ask):
    """One path in a process of its own, with the lock-order recorder (tests/_lock_order_recorder.py) writing beside
    ``storage``, in lock-order (_order_kept reads it)."""
    code = (_PATH.replace("@ROOT@", repr(str(ROOT))).replace("@TESTS@", repr(str(ROOT / "tests")))
            .replace("@URL@", repr(url)).replace("@STORAGE@", repr(str(storage))))
    order = Path(storage).parent / "lock-order"
    order.mkdir(exist_ok=True)
    return subprocess.Popen([sys.executable, "-c", code, json.dumps(ask)], cwd=str(ROOT), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8",
                            env={**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1",
                                 "LOCK_ORDER_OUT": str(order)})


def _order_kept(tmp_path) -> set:
    """What the paths' transactions took of the locks the order names (app/services/sign_in.py), each shape once, as
    the recorder wrote it; none of them out of order."""
    shapes, wrong = set(), []
    for path in sorted((tmp_path / "lock-order").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if record["t"] == "transaction":
                shapes.add(" > ".join(record["kinds"]))
            else:
                wrong.append(record)
    assert not wrong, wrong
    return shapes


# The last locks a transaction takes (tests/_lock_order_recorder.py, PLACES_TURN and ROW_TURN; app/services/sign_in.py,
# the order of the locks): the places turn, then only the turns the rows' listener takes at the commit.
PLACES_LAST, ROW_TURN = "places turn", "a stopping row's turn"


def _without_the_row_turns(shape: str) -> str:
    """A recorded shape without the run of stopping rows' turns that ends it: what the path itself took, in order. Any
    change that moves a stopping row adds them, at the commit, after every other lock."""
    kinds = shape.split(" > ")
    while kinds and kinds[-1] == ROW_TURN:
        kinds.pop()
    return " > ".join(kinds)


def _ends_at_the_places_turn(shape: str) -> bool:
    """Whether a recorded shape ends with the places turn, a run of stopping rows' turns after it allowed, and nothing
    else."""
    return _without_the_row_turns(shape).split(" > ")[-1] == PLACES_LAST


def test_a_shape_may_end_with_stopping_rows_turns_after_the_places_turn_and_nothing_else():
    """Mutations: any kind let through after the places turn, or the places turn no longer asked for: caught."""
    recorder = (Path(__file__).resolve().parent / "_lock_order_recorder.py").read_text(encoding="utf-8")
    assert f'ROW_TURN = "{ROW_TURN}"' in recorder and f'"{PLACES_LAST}"' in recorder
    assert _ends_at_the_places_turn("account row > places turn")
    assert _ends_at_the_places_turn("places turn > a stopping row's turn > a stopping row's turn")
    assert not _ends_at_the_places_turn("places turn > a stopping row's turn > account row")
    assert not _ends_at_the_places_turn("places turn > account row")
    assert not _ends_at_the_places_turn("account row > a stopping row's turn")
    assert not _ends_at_the_places_turn("a stopping row's turn")
    # A shape is compared with the stopping rows' turns that end it taken off, and only those.
    assert _without_the_row_turns("sessions turn > account row > places turn > a stopping row's turn > "
                                  "a stopping row's turn") == "sessions turn > account row > places turn"
    assert _without_the_row_turns("sessions turn > account row > places turn") == (
        "sessions turn > account row > places turn")
    assert _without_the_row_turns("a stopping row's turn > account row > places turn") == (
        "a stopping row's turn > account row > places turn")


def _answer(p):
    out, err = p.communicate(timeout=240)
    assert p.returncode == 0, err[-3000:]
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert lines, err[-3000:]
    return json.loads(lines[-1])


def _locks(url, lock, granted) -> int:
    """How many hold (``granted``) or wait for the advisory lock ``lock``: (class, key), or (class, None) for any key
    of the class."""
    cls, key = lock
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c AND "
                                  "granted = :g" + ("" if key is None else " AND objid = :k")),
                             {"c": cls, "g": granted, "k": key}).scalar()
    finally:
        engine.dispose()


def _until(done, what, timeout=120):
    deadline = time.monotonic() + timeout
    while not done():
        assert time.monotonic() < deadline, "waited too long for " + what
        time.sleep(0.05)


def _held(p, go):
    _until(lambda: Path(str(go) + ".held").exists() or p.poll() is not None, "the first to be held")
    assert p.poll() is None, "it finished without being held: " + p.communicate()[1][-3000:]


def _seen_waiting(url, p, lock) -> bool:
    """Whether ``p`` is seen waiting for ``lock`` before it finishes."""
    waited = []

    def seen():
        if _locks(url, lock, False):
            waited.append(True)
            return True
        return p.poll() is not None
    _until(seen, "the second to wait for the turn or finish")
    return bool(waited)


def _at_once(url, tmp_path, first, second, lock):
    """``first`` held at its hold until ``second`` is seen waiting for ``lock`` (or has finished); then both answers,
    whether the first held ``lock`` while it was held, and whether the second was seen waiting for it."""
    storage = tmp_path / "storage"
    storage.mkdir(exist_ok=True)
    go = tmp_path / ("go-" + uuid.uuid4().hex[:6])
    one = _spawn(url, storage, go=str(go), **first)
    _held(one, go)
    took = _locks(url, lock, True) > 0
    two = _spawn(url, storage, **second)
    waited = _seen_waiting(url, two, lock)
    go.write_text("go", encoding="utf-8")
    return [_answer(one), _answer(two)], took, waited


PLACES = host_accounts.PLACES_LOCK


@pytest.mark.docker
def test_an_acceptance_and_a_create_judged_before_the_invitation_was_made(url, tmp_path):
    """Two places: root holds one. The create is judged with one free; then an invitation from the host takes it;
    then its acceptance holds the turn, counted, as the create (its password hashed, its account written) asks for
    the turn. The acceptance uses its invitation's place; the create counts it, and is refused."""
    _people(url, ("root", "ADMIN", True, False))
    storage = tmp_path / "storage"
    storage.mkdir()
    go_create, go_accept = tmp_path / "go-create", tmp_path / "go-accept"
    create = _spawn(url, storage, kind="create", name="carol", hold="count:1", go=str(go_create))
    _held(create, go_create)                                   # judged: one place free
    invited = _answer(_spawn(url, storage, kind="invite", email="invited@example.com"))
    assert invited["ok"] is True and _places(url) == (1, 1)
    accept = _spawn(url, storage, kind="accept", token=invited["token"], hold="count:2", go=str(go_accept))
    _held(accept, go_accept)                                   # counted under the turn
    took = _locks(url, PLACES, True) > 0
    go_create.write_text("go", encoding="utf-8")
    waited = _seen_waiting(url, create, PLACES)
    go_accept.write_text("go", encoding="utf-8")
    answers = [_answer(accept), _answer(create)]
    counted = _places(url)
    assert took and waited, ("the acceptance held the turn, and the create waited for it", took, waited, answers,
                             counted)
    assert answers[0] == {"ok": True, "username": "invited"}
    assert answers[1] == {"ok": False, "status": 400, "detail": FULL, "retry_after": None}
    assert counted == (2, 0) and sum(counted) <= 2
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_an_invitation_from_the_host_and_a_create_for_the_last_place_make_one(url, tmp_path):
    _people(url, ("root", "ADMIN", True, False))
    answers, took, waited = _at_once(url, tmp_path, dict(kind="invite", email="first@example.com", hold="count:1"),
                                     dict(kind="create", name="carol"), PLACES)
    counted = _places(url)
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers, counted)
    assert answers[0]["ok"] is True and "token" in answers[0]
    assert answers[1] == {"ok": False, "status": 400, "detail": FULL, "retry_after": None}
    assert counted == (1, 1) and sum(counted) <= 2
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_two_sign_ups_for_the_last_place_make_one(url, tmp_path):
    _people(url, ("root", "ADMIN", True, False))
    answers, took, waited = _at_once(url, tmp_path, dict(kind="signup", name="first", hold="count:2"),
                                     dict(kind="signup", name="second"), PLACES)
    counted = _places(url)
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers, counted)
    assert answers[0] == {"ok": True, "username": "first"}
    assert answers[1] == {"ok": False, "status": 503, "detail": "Sign-ups are not available right now.",
                          "retry_after": None}
    assert counted == (2, 0) and sum(counted) <= 2
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_a_reactivation_by_patch_and_one_by_the_host_both_finish(url, tmp_path):
    """The PATCH holds bob's sessions turn and is held before it asks for the places' turn; the host's reactivation
    of bob waits for the sessions turn, holding nothing the PATCH waits for. Both finish: a reactivation that took
    the places' turn before the sessions turn would hold the one the PATCH asks for next, while waiting for the one
    the PATCH holds."""
    ids = _people(url, ("root", "ADMIN", True, False), ("bob", "USER", False, False))
    answers, took, waited = _at_once(url, tmp_path, dict(kind="patch", name="bob", hold="turn:1"),
                                     dict(kind="reactivate", name="bob"), (SESSIONS_CLASS, None))
    counted = _places(url)
    assert took and waited, ("the PATCH held bob's sessions turn, and the host waited for it", took, waited, answers,
                             counted)
    assert answers[0] == {"ok": True}
    assert answers[1]["ok"] is True, answers[1]
    engine = create_engine(url)
    with engine.begin() as c:
        assert c.execute(text("SELECT is_active FROM users WHERE id = :i"), {"i": ids["bob"]}).scalar() is True
    engine.dispose()
    assert counted == (2, 0) and sum(counted) <= 2
    shapes = _order_kept(tmp_path)
    assert "sessions turn > account row > places turn" in {_without_the_row_turns(shape) for shape in shapes}, shapes
    assert all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_two_zero_knowledge_vaults_made_at_once_by_two_people_where_one_more_is_allowed(url, tmp_path):
    _people(url, ("ada", "USER", True, True), ("cy", "USER", True, True))
    lock = account_limits.ZERO_KNOWLEDGE_LOCK
    answers, took, waited = _at_once(url, tmp_path,
                                     dict(kind="zk", name="ada", vault="Ada's", zk_cap=1, cap=-1, hold="zk:1"),
                                     dict(kind="zk", name="cy", vault="Cy's", zk_cap=1, cap=-1), lock)
    engine = create_engine(url)
    with engine.begin() as c:
        made = c.execute(text("SELECT count(*) FROM vaults WHERE type = 'zero_knowledge' AND is_active")).scalar()
    engine.dispose()
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers, made)
    assert answers[0] == {"ok": True}
    assert answers[1] == {"ok": False, "status": 400, "retry_after": None, "detail": (
        "Your plan allows up to 1 zero-knowledge vault(s) and you already have 1. Upgrade your plan or delete an "
        "existing one.")}
    assert made == 1
    assert _order_kept(tmp_path) == {"zero-knowledge vaults turn"}


@pytest.mark.docker
def test_a_sign_up_that_finds_the_turn_held_longer_than_it_waits_is_answered_busy(url, tmp_path, the_short_wait):
    """The second waits as a web route waits for the places' turn (500 ms), not longer: then it is answered busy,
    with the wait in Retry-After, and nothing of it is written. The first is held until the second has answered."""
    from app.services import sign_in
    _people(url, ("root", "ADMIN", True, False))
    storage = tmp_path / "storage"
    storage.mkdir()
    go = tmp_path / "go"
    first = _spawn(url, storage, kind="signup", name="first", hold="count:2", go=str(go))
    _held(first, go)
    assert _locks(url, PLACES, True) > 0
    second = _answer(_spawn(url, storage, kind="signup", name="second", wait_ms=the_short_wait))
    assert first.poll() is None, "the first was still held when the second answered"
    go.write_text("go", encoding="utf-8")
    answers = [_answer(first), second]
    assert answers[0] == {"ok": True, "username": "first"}
    assert answers[1] == {"ok": False, "status": 503, "detail": sign_in.BUSY, "retry_after": "5"}
    engine = create_engine(url)
    with engine.begin() as c:
        assert c.execute(text("SELECT username FROM users ORDER BY username")).scalars().all() == ["first", "root"]
        assert c.execute(text("SELECT details->>'reason' FROM audit_logs WHERE action = 'account_self_signup_failed'")
                         ).scalars().all() == ["busy"]
    engine.dispose()
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_the_hosts_reactivation_waits_for_the_places_turn_as_long_as_its_connection_lets_it(url, tmp_path,
                                                                                            the_short_wait):
    """The host's command runs off the server's loop: its reactivation waits for the places' turn as long as its
    connection's lock timeout lets it, not a web route's 500 ms. Held past that timeout (1.5 s here), it is answered
    busy, after the timeout, and nothing changes; held for less than the timeout (30 s here) and more than 500 ms, it
    waits, and the account is back."""
    from app.api.api_server import BUSY_TRY_AGAIN
    ids = _people(url, ("root", "ADMIN", True, False), ("bob", "USER", False, False))
    storage = tmp_path / "storage"
    storage.mkdir()
    go = tmp_path / "go"
    first = _spawn(url, storage, kind="signup", name="first", cap=3, hold="count:2", go=str(go))
    _held(first, go)
    assert _locks(url, PLACES, True) > 0
    busy = _answer(_spawn(url, storage, kind="reactivate", name="bob", cap=3, wait_ms=the_short_wait,
                          lock_timeout_ms=1500, timed=True))
    assert first.poll() is None, "the first was still held when the host answered"
    took = busy.pop("took_ms")
    assert busy == {"ok": False, "error": BUSY_TRY_AGAIN, "busy": True}, busy
    assert took >= 1400, ("busy after its connection's lock timeout, not after a web route's short wait", took)
    host = _spawn(url, storage, kind="reactivate", name="bob", cap=3, wait_ms=the_short_wait,
                  lock_timeout_ms=30000, timed=True)
    assert _seen_waiting(url, host, PLACES), "the host waits for the places' turn"
    time.sleep(1.5)
    assert host.poll() is None, "still waiting, past a web route's short wait"
    go.write_text("go", encoding="utf-8")
    answers = [_answer(first), _answer(host)]
    assert answers[0] == {"ok": True, "username": "first"}
    took = answers[1].pop("took_ms")
    assert answers[1] == {"ok": True, "changed": True}, answers[1]
    assert took >= 1500, took
    engine = create_engine(url)
    with engine.begin() as c:
        assert c.execute(text("SELECT is_active FROM users WHERE id = :i"), {"i": ids["bob"]}).scalar() is True
    engine.dispose()
    assert _places(url) == (3, 0)
    shapes = _order_kept(tmp_path)
    assert "sessions turn > account row > places turn" in {_without_the_row_turns(shape) for shape in shapes}, shapes
    assert all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_a_zero_knowledge_create_that_finds_the_turn_held_longer_than_it_waits_is_answered_busy(url, tmp_path,
                                                                                                the_short_wait):
    """The create route waits for the deployment's turn at its zero-knowledge vaults as a web route waits (500 ms),
    not its connection's lock timeout (30 s here): held longer, the second create is answered busy in the vault's words,
    with the wait in Retry-After, and makes no vault. The first is held until the second has answered."""
    from app.api.api_server import BUSY_TRY_AGAIN
    ids = _people(url, ("ada", "USER", True, True), ("cy", "USER", True, True))
    storage = tmp_path / "storage"
    storage.mkdir()
    go = tmp_path / "go"
    first = _spawn(url, storage, kind="zk", name="ada", vault="Ada's", zk_cap=5, cap=-1, hold="zk:1", go=str(go))
    _held(first, go)
    assert _locks(url, account_limits.ZERO_KNOWLEDGE_LOCK, True) > 0
    second = _answer(_spawn(url, storage, kind="zk", name="cy", vault="Cy's", zk_cap=5, cap=-1,
                            wait_ms=the_short_wait, lock_timeout_ms=30000, timed=True))
    assert first.poll() is None, "the first was still held when the second answered"
    go.write_text("go", encoding="utf-8")
    answers = [_answer(first), second]
    took = answers[1].pop("took_ms")
    assert answers[0] == {"ok": True}
    assert answers[1] == {"ok": False, "status": 503, "detail": BUSY_TRY_AGAIN, "retry_after": "5"}, answers[1]
    assert took < 15000, ("answered after the short wait, not the connection's lock timeout", took)
    engine = create_engine(url)
    with engine.begin() as c:
        assert c.execute(text("SELECT owner_id FROM vaults WHERE type = 'zero_knowledge' AND is_active")
                         ).scalars().all() == [ids["ada"]]
    engine.dispose()
    assert _order_kept(tmp_path) == {"zero-knowledge vaults turn"}


# --------------------------------------------------------------------------- two acceptances choose one username

def _waiting_for_a_transaction(url) -> int:
    """How many wait for another transaction to end: an insert that waits on a unique index for the row another
    transaction wrote and has not committed."""
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'transactionid' AND NOT granted")
                             ).scalar()
    finally:
        engine.dispose()


def _two_invitations_with_drawn_names(url, storage):
    """root, and two invitations from the host, each with a username the host drew: their tokens."""
    _people(url, ("root", "ADMIN", True, False))
    tokens = []
    for email in ("one@example.com", "two@example.com"):
        made = _answer(_spawn(url, storage, kind="invite", email=email, drawn=True, cap=5))
        assert made["ok"] is True, made
        tokens.append(made["token"])
    assert _places(url) == (1, 2)
    return tokens


def _accept_failures(url):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return c.execute(text("SELECT details->>'reason' FROM audit_logs "
                                  "WHERE action = 'account_invitation_accept_failed'")).scalars().all()
    finally:
        engine.dispose()


def _usernames(url):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return c.execute(text("SELECT username FROM users ORDER BY username")).scalars().all()
    finally:
        engine.dispose()


@pytest.mark.docker
def test_two_acceptances_that_choose_one_username_at_once_make_one_account(url, tmp_path):
    """Both people choose "dora". The first is held once its account is written, before its commit (under the places'
    turn); the second writes its own account and waits on the username's unique index for the first's transaction.
    Then the first commits: it is made, and the second is told sign-up's words for the same race. Nothing of the
    second is written, and its invitation can still be used."""
    from app.api.api_server import CHOSEN_USERNAME_RACE_WORDS
    storage = tmp_path / "storage"
    storage.mkdir()
    one, two = _two_invitations_with_drawn_names(url, storage)
    go = tmp_path / "go"
    first = _spawn(url, storage, kind="accept", token=one, username="dora", cap=5, hold="count:2", go=str(go))
    _held(first, go)
    second = _spawn(url, storage, kind="accept", token=two, username="dora", cap=5)
    waited = []

    def seen():
        if _waiting_for_a_transaction(url):
            waited.append(True)
            return True
        return second.poll() is not None
    _until(seen, "the second to wait for the first's username or finish")
    go.write_text("go", encoding="utf-8")
    answers = [_answer(first), _answer(second)]
    assert waited, ("the second waited for the first's transaction", answers)
    assert answers[0] == {"ok": True, "username": "dora"}
    assert answers[1] == {"ok": False, "status": 400, "detail": CHOSEN_USERNAME_RACE_WORDS, "retry_after": None}
    assert _usernames(url) == ["dora", "root"]
    assert _accept_failures(url) == ["race_conflict"]
    assert _places(url) == (2, 1), "the second's invitation is still waiting to be used"
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_an_acceptance_that_waits_for_a_chosen_username_past_its_lock_timeout_is_answered_busy(url, tmp_path):
    """As above, but the first is held for longer than the second's connection waits (its lock timeout, 1.5 s here):
    the second is answered busy as the places' turn answers an acceptance (503, the sign-in's words, the wait), not
    a 500, and nothing of it is written. The first is held until the second has answered, then made."""
    from app.services import sign_in
    storage = tmp_path / "storage"
    storage.mkdir()
    one, two = _two_invitations_with_drawn_names(url, storage)
    go = tmp_path / "go"
    first = _spawn(url, storage, kind="accept", token=one, username="dora", cap=5, hold="count:2", go=str(go))
    _held(first, go)
    second = _answer(_spawn(url, storage, kind="accept", token=two, username="dora", cap=5, lock_timeout_ms=1500,
                            timed=True))
    assert first.poll() is None, "the first was still held when the second answered"
    go.write_text("go", encoding="utf-8")
    answers = [_answer(first), second]
    took = answers[1].pop("took_ms")
    assert answers[0] == {"ok": True, "username": "dora"}
    assert answers[1] == {"ok": False, "status": 503, "detail": sign_in.BUSY, "retry_after": "5"}, answers[1]
    assert took >= 1400, ("busy after its connection's lock timeout", took)
    assert _usernames(url) == ["dora", "root"]
    assert _accept_failures(url) == ["busy"]
    assert _places(url) == (2, 1), "the second's invitation is still waiting to be used"


@pytest.mark.docker
def test_a_sign_up_that_waits_for_an_acceptances_username_past_its_lock_timeout_is_answered_busy(url, tmp_path):
    """An acceptance that chose "dora" is held once its account is written, before its commit; a sign-up for "dora"
    waits on the username's unique index for longer than its connection waits (1.5 s here): answered busy as the
    places' turn answers a sign-up (503, the sign-in's words, the wait), never by the server's general answer,
    nothing of it written, the failure recorded. The acceptance is then made."""
    from app.services import sign_in
    storage = tmp_path / "storage"
    storage.mkdir()
    one, _two = _two_invitations_with_drawn_names(url, storage)
    go = tmp_path / "go"
    first = _spawn(url, storage, kind="accept", token=one, username="dora", cap=5, hold="count:2", go=str(go))
    _held(first, go)
    second = _answer(_spawn(url, storage, kind="signup", name="dora", cap=5, lock_timeout_ms=1500, timed=True))
    assert first.poll() is None, "the acceptance was still held when the sign-up answered"
    go.write_text("go", encoding="utf-8")
    answers = [_answer(first), second]
    took = answers[1].pop("took_ms")
    assert answers[0] == {"ok": True, "username": "dora"}
    assert answers[1] == {"ok": False, "status": 503, "detail": sign_in.BUSY, "retry_after": "5"}, answers[1]
    assert took >= 1400, ("busy after its connection's lock timeout", took)
    assert _usernames(url) == ["dora", "root"]
    engine = create_engine(url)
    with engine.begin() as c:
        assert c.execute(text("SELECT details->>'reason' FROM audit_logs WHERE action = 'account_self_signup_failed'")
                         ).scalars().all() == ["busy"]
    engine.dispose()


# --------------------------------------------------------------------------- one name in two cases at once

def _signup_failures(url):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return c.execute(text("SELECT details->>'reason' FROM audit_logs "
                                  "WHERE action = 'account_self_signup_failed'")).scalars().all()
    finally:
        engine.dispose()


@pytest.mark.docker
def test_two_sign_ups_for_one_name_in_two_cases_at_once_make_one_account(url, tmp_path):
    """No limit on the accounts. "Bob" is held under the places' turn once its name is judged; "bob" writes its
    account (another name, byte for byte: the unique index lets it through) and waits for the turn. Then "Bob"
    commits; "bob" finds it under the turn and is told the words of a name taken at the same moment, nothing of it
    written. Mutations: the judgment under the turn left out: both made; the turn not taken where the plan sets no
    limit: "Bob" held no turn and both were made; each caught."""
    _people(url, ("root", "ADMIN", True, False))
    answers, took, waited = _at_once(url, tmp_path, dict(kind="signup", name="Bob", cap=-1, hold="name:1"),
                                     dict(kind="signup", name="bob", cap=-1), PLACES)
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers)
    assert answers[0] == {"ok": True, "username": "Bob"}
    assert answers[1] == {"ok": False, "status": 400, "detail": "That username or email is already in use.",
                          "retry_after": None}
    assert _usernames(url) == ["Bob", "root"]
    assert _signup_failures(url) == ["race_conflict"]
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_two_acceptances_that_choose_one_name_in_two_cases_at_once_make_one_account(url, tmp_path):
    from app.api.api_server import CHOSEN_USERNAME_RACE_WORDS
    storage = tmp_path / "storage"
    storage.mkdir()
    one, two = _two_invitations_with_drawn_names(url, storage)
    answers, took, waited = _at_once(url, tmp_path,
                                     dict(kind="accept", token=one, username="Dora", cap=-1, hold="name:1"),
                                     dict(kind="accept", token=two, username="dora", cap=-1), PLACES)
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers)
    assert answers[0] == {"ok": True, "username": "Dora"}
    assert answers[1] == {"ok": False, "status": 400, "detail": CHOSEN_USERNAME_RACE_WORDS, "retry_after": None}
    assert _usernames(url) == ["Dora", "root"]
    assert _accept_failures(url) == ["race_conflict"]
    assert _places(url) == (2, 1), "the second's invitation is still waiting to be used"
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_an_administrators_create_for_a_name_a_sign_up_holds_in_another_case_is_refused(url, tmp_path):
    _people(url, ("root", "ADMIN", True, False))
    answers, took, waited = _at_once(url, tmp_path, dict(kind="signup", name="carol", cap=-1, hold="name:1"),
                                     dict(kind="create", name="Carol", cap=-1), PLACES)
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers)
    assert answers[0] == {"ok": True, "username": "carol"}
    assert answers[1] == {"ok": False, "status": 400, "retry_after": None, "detail": (
        "Username 'Carol' already exists as 'carol': two usernames may not differ only in upper and lower case")}
    assert _usernames(url) == ["carol", "root"]
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes


@pytest.mark.docker
def test_a_room_guests_name_a_sign_up_holds_in_another_case_is_refused(url, tmp_path):
    """The account a secure room's invitation makes is judged with the others, under the same turn, taken last."""
    _people(url, ("root", "ADMIN", True, False))
    storage = tmp_path / "invitation" / "storage"
    storage.mkdir(parents=True)
    invited = _answer(_spawn(url, storage, kind="room-invitation", cap=-1))
    assert invited["ok"] is True, invited
    guest = dict(kind="room-guest", cap=-1, token=invited["token"], code=invited["code"])
    answers, took, waited = _at_once(url, tmp_path, dict(kind="signup", name="gwen", cap=-1, hold="name:1"),
                                     dict(guest, name="Gwen"), PLACES)
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers)
    assert answers[0] == {"ok": True, "username": "gwen"}
    assert answers[1] == {"ok": False, "status": 409, "detail": "That username is taken.", "retry_after": None}
    assert _usernames(url) == ["gwen", "root"]
    shapes = _order_kept(tmp_path)
    assert shapes and all(_ends_at_the_places_turn(shape) for shape in shapes), shapes
    # Nothing of the refused attempt stayed: the same code makes the account under another name.
    made = _answer(_spawn(url, storage, **guest, name="hana"))
    assert made == {"ok": True, "username": "hana"} and _usernames(url) == ["gwen", "hana", "root"]


@pytest.mark.docker
def test_the_control_two_sign_ups_for_two_names_at_once_are_both_made_one_after_the_other(url, tmp_path):
    _people(url, ("root", "ADMIN", True, False))
    answers, took, waited = _at_once(url, tmp_path, dict(kind="signup", name="erin", cap=-1, hold="name:1"),
                                     dict(kind="signup", name="finn", cap=-1), PLACES)
    assert took and waited, ("the first held the turn, and the second waited for it", took, waited, answers)
    assert answers == [{"ok": True, "username": "erin"}, {"ok": True, "username": "finn"}]
    assert _usernames(url) == ["erin", "finn", "root"]


@pytest.mark.docker
def test_what_judging_a_username_in_any_case_costs_with_ten_thousand_accounts(pg, capsys):
    """Every account made judges its name under the places' turn, which the next one waits for. There is no index on
    lower(username): the accounts are read whole. Reported, and held under the places' own budget."""
    from app.core.username_identity import username_holder
    url = _database(pg, tables=[m.User.__table__, m.AccountInvitation.__table__])
    engine = create_engine(url)
    vacuum = create_engine(url, isolation_level="AUTOCOMMIT")
    statements = []

    def seen(_conn, _cursor, statement, parameters, _context, _many):
        statements.append((statement, parameters))
    try:
        _fill(engine, 10_000)
        with vacuum.connect() as c:
            c.execute(text("VACUUM ANALYZE users"))
        db = sessionmaker(bind=engine)()
        try:
            for _ in range(5):
                username_holder(db, "U5000")
            times = []
            for _ in range(60):
                started = time.perf_counter()
                held = username_holder(db, "U5000")
                times.append((time.perf_counter() - started) * 1000)
            event.listen(engine, "before_cursor_execute", seen)
            username_holder(db, "U5000")
            event.remove(engine, "before_cursor_execute", seen)
            statement, parameters = statements[-1]
            plan = [r[0] for r in db.connection().exec_driver_sql("EXPLAIN ANALYZE " + statement, parameters)]
        finally:
            db.close()
    finally:
        engine.dispose()
        vacuum.dispose()
    median = statistics.median(times)
    scans = [line.strip().lstrip("-> ").split("  (")[0] for line in plan if "Scan" in line]
    with capsys.disabled():
        print()
        print(f"username_holder, 10000 accounts, no index on lower(username): median {median:.3f} ms, slowest "
              f"{max(times):.3f} ms; scans: {'; '.join(scans)}")
    assert held == "u5000"
    assert median < BUDGET_MS, median


# --------------------------------------------------------------------------- what counting costs

def _fill(engine, n):
    """``n`` accounts (nine in ten active) and ``n`` invitations: one in twenty waiting to be used, the rest used,
    revoked or expired."""
    with engine.begin() as c:
        c.execute(text("TRUNCATE account_invitations, users CASCADE"))
        c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                       "sftp_enabled, sftp_password_auth) SELECT gen_random_uuid(), 'u' || g, 'x', 'USER', "
                       "g % 10 <> 0, false, 0, true, true FROM generate_series(1, :n) g"), {"n": n})
        c.execute(text(
            "INSERT INTO account_invitations (id, username, email, role, token_prefix, token_hash, created_at, "
            "expires_at, accepted_at, revoked_at) SELECT gen_random_uuid(), 'i' || g, 'i' || g || '@example.com', "
            "'user', substr(md5(g::text), 1, 12), md5(g::text) || md5((g + 1)::text), now() AT TIME ZONE 'utc', "
            "(now() AT TIME ZONE 'utc') + CASE WHEN g % 20 IN (18, 19) THEN interval '-1 day' ELSE interval '1 day' "
            "END, CASE WHEN g % 20 BETWEEN 1 AND 15 THEN now() AT TIME ZONE 'utc' END, "
            "CASE WHEN g % 20 IN (16, 17) THEN now() AT TIME ZONE 'utc' END FROM generate_series(1, :n) g"), {"n": n})


def _measure(engine, factory, rounds=60, *, no_seq_scan=False):
    """The median and the slowest of ``rounds`` counts, in milliseconds, as the app sees them (the round trip to the
    database included), what they counted, and the plan of the statement (EXPLAIN ANALYZE: its scans and the time the
    database itself took). ``no_seq_scan``: with the planner told to avoid a table's scan, for what
    the indexes cost where it does not choose them."""
    statements = []

    def seen(_conn, _cursor, statement, parameters, _context, _many):
        statements.append((statement, parameters))
    db = factory()
    try:
        if no_seq_scan:
            db.execute(text("SET LOCAL enable_seqscan = off"))
        for _ in range(5):
            counted = host_accounts.places_taken(db)
        times = []
        for _ in range(rounds):
            started = time.perf_counter()
            counted = host_accounts.places_taken(db)
            times.append((time.perf_counter() - started) * 1000)
        event.listen(engine, "before_cursor_execute", seen)
        host_accounts.places_taken(db)
        event.remove(engine, "before_cursor_execute", seen)
        statement, parameters = statements[-1]
        plan = [r[0] for r in db.connection().exec_driver_sql("EXPLAIN ANALYZE " + statement, parameters)]
    finally:
        db.close()
    scans = [line.strip().lstrip("-> ").split("  (")[0] for line in plan if "Scan" in line]
    server = next(line.split(":")[1].strip() for line in plan if line.startswith("Execution Time"))
    return statistics.median(times), max(times), counted, scans + ["the database's own time " + server]


@pytest.mark.docker
def test_what_counting_the_places_costs_before_and_after_the_indexes(pg, capsys):
    url = _database(pg, tables=[m.User.__table__, m.AccountInvitation.__table__])
    engine = create_engine(url)
    vacuum = create_engine(url, isolation_level="AUTOCOMMIT")
    factory = sessionmaker(bind=engine)
    report = []
    try:
        for n in (500, 10_000):
            _fill(engine, n)
            for indexed in (False, True):
                with engine.begin() as c:
                    for name in INDEXES:
                        c.execute(text(f"DROP INDEX IF EXISTS {name}"))
                    if indexed:
                        for statement in host_accounts.PLACES_INDEXES:
                            c.execute(text(statement))
                with vacuum.connect() as c:
                    c.execute(text("VACUUM ANALYZE users"))
                    c.execute(text("VACUUM ANALYZE account_invitations"))
                for forced in ((False, True) if indexed else (False,)):
                    median, slowest, counted, scans = _measure(engine, factory, no_seq_scan=forced)
                    assert counted == (n - n // 10, n // 20), counted
                    report.append((n, indexed, forced, median, slowest, scans))
    finally:
        engine.dispose()
        vacuum.dispose()
    with capsys.disabled():
        print()
        for n, indexed, forced, median, slowest, scans in report:
            how = ("with the indexes, table scans off" if forced else "with the indexes" if indexed
                   else "without the indexes")
            print(f"places_taken, {n} accounts and {n} invitations, {how}: median {median:.3f} ms, slowest "
                  f"{slowest:.3f} ms; scans: {'; '.join(scans)}")
    def reads(scans, index):
        # The index by its whole name: idx_account_invitation_unused is not idx_account_invitation_unused_email.
        return any(re.search(r"\b" + re.escape(index) + r"\b", s) for s in scans)
    for n, indexed, forced, median, _slowest, scans in report:
        if indexed:
            assert median < BUDGET_MS, (n, median)
        if indexed and n == 10_000:
            # The unused invitations are one in twenty: their own index (of the unused rows, by expiry) is chosen
            # once there are enough of them.
            assert reads(scans, "idx_account_invitation_unused"), scans
        if forced:
            assert (reads(scans, "idx_account_invitation_unused")
                    or reads(scans, "idx_account_invitation_unused_email")), scans
            assert reads(scans, "idx_user_active"), scans
