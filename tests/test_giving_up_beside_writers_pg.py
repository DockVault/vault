"""Giving up a key through the whole application while 40 other people rename the vaults it locks: on a real
PostgreSQL limited to 512 MiB, in a throwaway container (docker).

The person gives up the key in use whose rows reach 200 zero-knowledge vaults of 10 epochs each. The write holds its
locks (every one of those vault rows, then the account row, then the person's keys) until its commit, and here a
little longer: until a rename waits on one of those rows, so that the test always has one waiting. Meanwhile the 40
owners of those vaults each rename one of them, which takes the same vault row.

What is true in this release, and what this test holds it to:

- No request is answered 500. Each is served, or told that the vault is busy: 503, with the time to wait. A rename is
  told so when the lock was held too long, and any of them when every connection is out, 38 for the 40 and the rest:
  the loop waits for none (app/core/database.py LoopSafeQueuePool). Whoever was told so asks again after that time and
  is served.
- The rename takes the vault's row on the event loop, so while it waits for the row every request of that worker
  waits with it: someone renaming a vault of their own elsewhere, a sign-in and /health are answered within the time
  the giving up held its locks and a margin, not as fast as without the giving up. The stall is bounded by the hold
  (and by the lock wait of a request, 5 seconds), and no longer.
- Nothing is left behind: every connection is back in the pool, and no session is left waiting or in a transaction.

All the requests run on one event loop, as the web server runs them, against the vault's own engine and pool
(app/core/database.py initialize_consumers); the giving up runs in a thread, as its route runs it.
"""
import asyncio
import hashlib
import json
import secrets
import threading
import time
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _app_on_postgres as app_pg  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.core import database, deadlock_retry, hash_slots  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.services import hybrid_keys, key_loss, kept_rows, sign_in, signed_bodies  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

VAULTS, EPOCHS, WRITERS = 200, 10, 40
NOW = app_pg.NOW
SEEDS = '{"v":2,"envelope":"the bytes that hold the seeds"}'
PASSWORD = "a password long enough " + secrets.token_hex(4)
# The longest a request waits for a lock (app/core/database.py), and the slack of a loaded test host.
LOCK_WAIT_S = 5.0
SLACK_S = 2.0
# How much later than the end of the hold a request beside it may be answered: at most 1.7 seconds on a loaded test
# host, at this size and at 2,000 vaults of 50 epochs.
MARGIN_S = 3.0
# How long the giving up waits, holding its locks, for a rename to wait on one of them.
WAITER_WITHIN_S = 20.0
# How often somebody told busy asks again at most.
ASKED_AGAIN = 2
# The connections out when the giving up has its locks and none of the others has come: its own, and room for a thread
# that an earlier request began (the times of last opening, a notice to an owner, /health).
HELD_BY_ONE = 3
# How many of the forty are served in the rush itself at least, in both parts: 28 to 40 were, on two busy CPUs too, and
# none beside a giving up that held its locks for longer than a rename waits. It does not see connections that are
# taken: with 35 of the 38 gone, 26 to 34 were still served, one after another over the rest.
SERVED_IN_THE_RUSH = WRITERS // 2


@pytest.fixture(scope="module")
def pg_url():
    with app_pg.postgres("beside", memory="512m") as url:
        yield url


@pytest.fixture
def vault_engine(pg_url, monkeypatch):
    engine = app_pg.serve(monkeypatch, pg_url)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def watcher(pg_url):
    """A connection of its own, outside the vault's pool, to see what the database's sessions are doing."""
    engine = create_engine(pg_url, poolclass=NullPool)
    try:
        yield engine
    finally:
        engine.dispose()


def _seed(engine):
    """The person and their key in use, with a direct row at every epoch of VAULTS vaults of EPOCHS epochs and a key
    row at each (the odd epochs in version 2, the even ones with none); WRITERS owners, each of VAULTS / WRITERS of
    those vaults; someone with a vault elsewhere; someone who signs in."""
    from sqlalchemy.orm import Session
    with Session(bind=engine) as db:
        def person(name, password_hash="x"):
            user = m.User(id=uuid.uuid4(), username=name + uuid.uuid4().hex[:8], password_hash=password_hash,
                          role=m.RoleEnum.USER, is_active=True)
            db.add(user)
            return user.id
        giver = person("giver")
        writers = [person(f"writer{i}-") for i in range(WRITERS)]
        elsewhere = person("elsewhere")
        signer_name = "signer" + uuid.uuid4().hex[:8]
        db.add(m.User(id=uuid.uuid4(), username=signer_name, password_hash=hash_password(PASSWORD),
                      role=m.RoleEnum.USER, is_active=True))
        db.flush()
        db.add(m.UserKeyPair(user_id=giver, public_key="classical", encrypted_private_key=SEEDS, fingerprint="f" * 64))
        component = uuid.uuid4()
        db.add(m.UserKeyComponent(id=component, user_id=giver, key_suite_id=hybrid_keys.SUITE_ID, generation=1,
                                  public_key=uuid.uuid4().hex, fingerprint=uuid.uuid4().hex * 3, status="active",
                                  created_at=NOW, pop_verified_at=NOW))
        db.add(m.UserKeyGeneration(user_id=giver, key_suite_id=hybrid_keys.SUITE_ID, last_generation=1))
        db.commit()
    with engine.begin() as c:
        vaults = [uuid.uuid4() for _ in range(VAULTS)]
        share = VAULTS // WRITERS
        c.execute(text("INSERT INTO vaults (id, name, owner_id, type) VALUES (:id, 'v', :o, 'zero_knowledge')"),
                  [{"id": v, "o": writers[i // share]} for i, v in enumerate(vaults)])
        own = uuid.uuid4()
        c.execute(text("INSERT INTO vaults (id, name, owner_id, type) VALUES (:id, 'v', :o, 'zero_knowledge')"),
                  {"id": own, "o": elsewhere})
        c.execute(text("INSERT INTO vault_members (vault_id, user_id) VALUES (:v, :u)"),
                  [{"v": v, "u": giver} for v in vaults])
        members = [{"id": uuid.uuid4(), "v": v, "u": giver, "e": e, "d": "d" if e % 2 else None,
                    "k": "e" if e % 2 else None,
                    "a": "ECDH-P384-AES-GCM-DIRECT-V2" if e % 2 else "NO-V2-WRAP-DIRECT"}
                   for v in vaults for e in range(1, EPOCHS + 1)]
        for i in range(0, len(members), 20000):
            c.execute(text("INSERT INTO vault_member_keys (id, vault_id, user_id, key_version, is_active, "
                           "encrypted_dek, ephemeral_public_key, wrapping_algorithm, activation_count) "
                           "VALUES (:id, :v, :u, :e, true, :d, :k, :a, 1)"), members[i:i + 20000])
        wraps = [{"id": uuid.uuid4(), "v": v, "u": giver, "c": component, "e": e}
                 for v in vaults for e in range(1, EPOCHS + 1)]
        for i in range(0, len(wraps), 20000):
            c.execute(text("INSERT INTO key_wraps (id, kind, subject_type, subject_id, vault_id, recipient_type, "
                           "recipient_id, recipient_user_component_id, epoch, wrap_suite_id, blob, created_at) "
                           "VALUES (:id, 'direct', 'vault', :v, :v, 'user', :u, :c, :e, 516, 'eA==', now())"),
                      wraps[i:i + 20000])
        c.execute(text("ANALYZE"))
    return {"giver": giver, "component": component, "vaults": vaults, "writers": writers, "share": share,
            "elsewhere": elsewhere, "own": own, "signer": signer_name}


def _sealed(n):
    return "zk2:" + secrets.token_urlsafe(24) + str(n)


def _the_others(w, n):
    """The requests that run beside the giving up: each owner renames the first of their vaults (round ``n``),
    someone renames their own vault elsewhere, someone signs in, and /health."""
    writes = [("writer", "PATCH", f"/vaults/{w['vaults'][i * w['share']]}", {"enc_name": _sealed(n)}, who)
              for i, who in enumerate(w["writers"])]
    return writes + [("elsewhere", "PATCH", f"/vaults/{w['own']}", {"enc_name": _sealed(n)}, w["elsewhere"]),
                     ("sign-in", "POST", "/auth/login", {"username": w["signer"], "password": PASSWORD}, None),
                     ("health", "GET", "/health", None, None)]


async def _all_at_once(requests, within=60):
    """The writers at once on the running loop, and half a second later the rest, while the writers are being
    answered: (status, headers, answer, seconds from when it was sent to its answer, when it was answered). A request
    is sent when it is due, whether or not the loop is free to start it then; one not answered ``within`` seconds is
    (None, {}, "not answered", within, None)."""
    hash_slots.serving()
    began = time.monotonic()

    async def one(method, path, body, who, after):
        await asyncio.sleep(after)
        try:
            status, headers, answer, _took = await asyncio.wait_for(app_pg.request(method, path, body, who), within)
        except asyncio.TimeoutError:
            return None, {}, "not answered", within, None
        answered = time.monotonic()
        return status, headers, answer, answered - began - after, answered
    return await asyncio.gather(*(one(method, path, body, who, 0 if kind == "writer" else 0.5)
                                  for kind, method, path, body, who in requests))


def _told_busy(kind, status, headers, answer):
    """Whether the vault answered busy, and served otherwise. /health asks the database off the loop: never busy."""
    if status == 200:
        return False
    busy = {"detail": sign_in.BUSY if kind == "sign-in" else api.BUSY_TRY_AGAIN, "reason": "busy"}
    assert (status, answer, headers.get("retry-after")) == (503, busy, "5") and kind != "health", (kind, status, answer)
    return True


def _served_in_the_end(asked, answers):
    """Whoever was told busy asks again after the time the answer names, and is served."""
    for again in range(ASKED_AGAIN + 1):
        asked = [one for one, (status, headers, answer, *_) in zip(asked, answers)
                 if _told_busy(one[0], status, headers, answer)]
        if not asked:
            return
        if again < ASKED_AGAIN:
            time.sleep(5)
            answers = run_coroutine(_all_at_once(asked), timeout=120)
    raise AssertionError(f"still told busy after asking again {ASKED_AGAIN} times: {[one[0] for one in asked]}")


class _PoolWatch:
    """The most connections the pool had checked out at once, read from a thread of its own every 10 ms (the event
    loop may be the thing that is stopped)."""

    def __init__(self, engine):
        self.engine, self.most, self.stop = engine, 0, threading.Event()
        self.thread = threading.Thread(target=self._watch, daemon=True)

    def _watch(self):
        while not self.stop.is_set():
            self.most = max(self.most, self.engine.pool.checkedout())
            time.sleep(0.01)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()


def _sessions(watcher, where):
    with watcher.connect() as c:
        return c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                              "AND pid <> pg_backend_pid() AND " + where)).scalar()


def test_forty_writers_beside_a_giving_up_are_served_or_busy_and_the_rest_waits_no_longer_than_the_hold(
        vault_engine, watcher, monkeypatch):
    w = _seed(vault_engine)
    monkeypatch.setattr(hybrid_keys, "check_identity", lambda *a: None)
    capacity = vault_engine.pool.size() + vault_engine.pool._max_overflow
    factory = database._require_session_factory()

    # Without the giving up: how each of the others is answered, and how fast.
    with _PoolWatch(vault_engine) as pool_before:
        before = run_coroutine(_all_at_once(_the_others(w, 0)), timeout=120)
    kinds = [kind for kind, *_ in _the_others(w, 0)]
    _served_in_the_end(_the_others(w, 0), before)

    db = factory()
    try:
        lost = key_loss.lost_vaults(db, w["giver"])
    finally:
        db.rollback()
        db.close()
    raw = signed_bodies.compact({"encrypted_private_key": '{"v":2,"envelope":"next"}',
                                 "replaces": hashlib.sha256(SEEDS.encode()).hexdigest(), "keeps": [],
                                 "retires": [str(w["component"])], "lost_vaults": lost,
                                 "gives_up": str(w["component"])})
    value = signed_bodies.value_of(raw)
    times, taken = {}, []
    locked = threading.Event()
    real_lock = kept_rows.lock_for_giving_up

    def lock_for_giving_up(*a, **k):
        got = real_lock(*a, **k)
        times["locked"] = time.monotonic()
        taken.append(vault_engine.pool.checkedout())            # at the first of them none of the others has come
        locked.set()
        # Held until a rename waits on one of the rows: the case this test is about, on any host.
        deadline = time.monotonic() + WAITER_WITHIN_S
        while time.monotonic() < deadline:
            if _sessions(watcher, "wait_event_type = 'Lock'"):
                times["waiter"] = time.monotonic()
                break
            time.sleep(0.02)
        return got
    monkeypatch.setattr(kept_rows, "lock_for_giving_up", lock_for_giving_up)

    def give_up_the_key():
        db = factory()
        try:
            answer = deadlock_retry.run(db, lambda: hybrid_keys.retire_envelope(
                db, w["giver"], "giver", value, raw, {}, b"m", NOW))
            times["committed"] = time.monotonic()
            return answer
        finally:
            db.close()

    async def scene():
        giving_up = asyncio.create_task(asyncio.to_thread(give_up_the_key))
        assert await asyncio.to_thread(locked.wait, 60), "the giving up never took its locks"
        others = await _all_at_once(_the_others(w, 1))
        return await giving_up, others

    with _PoolWatch(vault_engine) as pool:
        answer, during = run_coroutine(scene(), timeout=180)
    assert answer["retired"] == [str(w["component"])]
    assert "waiter" in times, "no rename waited on a row the giving up held"
    assert taken[0] <= HELD_BY_ONE, f"{taken[0]} connections are out before any of the others came"
    held = times["committed"] - times["locked"]

    def summed(answers):
        out = {}
        for kind, (status, _h, _a, took, answered) in zip(kinds, answers):
            seen = out.setdefault(kind, {"statuses": {}, "slowest_s": 0.0, "after_hold_s": None})
            seen["statuses"][str(status)] = seen["statuses"].get(str(status), 0) + 1
            seen["slowest_s"] = round(max(seen["slowest_s"], took), 2)
            if answered is not None and "committed" in times:
                late = round(answered - times["committed"], 2)
                seen["after_hold_s"] = late if seen["after_hold_s"] is None else max(seen["after_hold_s"], late)
        return out
    report = {"vaults": VAULTS, "epochs": EPOCHS, "locks_held_s": round(held, 2),
              "waiter_after_s": round(times["waiter"] - times["locked"], 2), "capacity": capacity, "taken": taken,
              "pool_most_before": pool_before.most, "pool_most": pool.most, "before": summed(before),
              "during": summed(during)}
    print("BESIDE " + json.dumps(report))
    assert report["before"]["writer"]["statuses"].get("200", 0) >= SERVED_IN_THE_RUSH, report
    assert report["during"]["writer"]["statuses"].get("200", 0) >= SERVED_IN_THE_RUSH, report
    for kind, (status, _h, _answer, took, answered) in zip(kinds, during):
        assert status is not None and status != 500, (kind, status, report)
        if kind == "writer":
            assert took <= held + LOCK_WAIT_S + SLACK_S, (took, report)
        else:
            # Within the hold and the margin: the stall this release accepts, and no more.
            assert took <= held + MARGIN_S, (kind, round(took, 2), report)
            assert answered - times["committed"] <= MARGIN_S, (kind, report)
    _served_in_the_end(_the_others(w, 1), during)
    # Nothing left behind: every connection back in the pool, no session waiting or in a transaction.
    assert vault_engine.pool.checkedout() == 0
    assert _sessions(watcher, "(wait_event_type = 'Lock' OR state LIKE 'idle in transaction%')") == 0
