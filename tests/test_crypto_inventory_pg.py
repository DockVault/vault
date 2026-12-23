"""The crypto inventory's read of the database on a real PostgreSQL, in a throwaway container (docker;
app/core/crypto_inventory.py).

  * every statement of the read runs under STATEMENT_MS, in a read-only transaction, and once the read returns the
    same session, on the same connection, is back at the server's own statement timeout and read-write: the timeout
    is set for the read's transaction only, so nothing is kept even when that transaction ends in a commit;
  * each store read in batches, seeded with more rows than a batch under real random UUID ids written in random
    order, has every row with a value read exactly once and counted under its suite, over at least three batches,
    on its own and through the whole read;
  * a batch after the first is read in the order of the primary key's index and from it, with no sort and no scan
    of the whole table, for each store read in batches (vault_key_history, both of vaults', user_keypairs), each
    table of 100,000 rows with its statistics gathered.

tests/test_crypto_inventory.py covers the rest offline, on SQLite.
"""
import base64
import json
import os
import random
import re
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from collections import Counter
from datetime import datetime

import pytest
import sqlalchemy as sa
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import crypto_inventory as inv  # noqa: E402
from app.core import crypto_stores as st  # noqa: E402
from app.core import crypto_suites as cs  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-inventory-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
REG = cs.REGISTRY
CREATED = datetime(2026, 1, 2, 3, 4, 5)
# The stores read in batches: neither a plain label column, a suite id, nor a header read by its first characters.
BATCHED = [s for s in st.STORES
           if not (s.told_by == st.LABEL and s.label_member is None) and s.told_by != st.SUITE_ID
           and not (s.told_by == st.HEADER and s.purpose is not None and s.entry_member is None)]
VAULTS = 1300
HISTORY = 1100
KEYPAIRS = 1400
LARGE = 100_000


def _wait(url):
    last = None
    for _ in range(45):
        try:
            engine = create_engine(url)
            with engine.begin() as c:
                c.execute(text("SELECT 1"))
            return engine
        except Exception as error:  # noqa: BLE001
            last = error
            time.sleep(1)
    pytest.skip("throwaway postgres never accepted a connection: %r" % last)


@pytest.fixture(scope="module")
def pg():
    """The server's address; two databases on it, one for the seeded stores and one for the large table."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=inventorydb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    try:
        base = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/"
        first = _wait(base + "inventorydb")
        with first.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
            c.execute(text("CREATE DATABASE largedb"))
        first.dispose()
        yield base
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _suite(kind, **params):
    found = [x for x in REG.of_kind(kind) if x.usable and all(x.params.get(k) == v for k, v in params.items())]
    assert len(found) == 1, (kind, params, found)
    return found[0].name


def _b64(raw):
    return base64.b64encode(raw).decode()


class Seeded:
    """What was written: per batched store, the ids of its rows with a value and the count of each suite."""

    def __init__(self):
        self.ids = {(s.table, s.column): set() for s in BATCHED}
        self.expected = {(s.table, s.column): Counter() for s in BATCHED}

    def add(self, table, column, row_id, *names):
        if names:
            self.ids[(table, column)].add(str(row_id))
        self.expected[(table, column)].update(names)


def _seed(engine):
    rng = random.Random(1211)
    seeded = Seeded()
    password, master = REG.by_label("password").name, REG.by_label("master_key").name
    team_v1 = _suite("wrap-team", length=40, hkdf_info="vault-key-wrapping")
    team_v2 = _suite("wrap-team", version=2, purpose=2)
    legacy = [x.name for x in REG.of_kind("envelope") if x.usable and "version" not in x.params]
    assert len(legacy) == 1
    envelope_v1 = _suite("envelope", version=1)

    owner = uuid.uuid4()
    users = [{"id": owner, "username": "owner", "password_hash": "x", "role": m.RoleEnum.ADMIN}]
    vaults, history, keypairs = [], [], []
    for i in range(VAULTS):
        vid = uuid.uuid4()
        row = {"id": vid, "owner_id": owner, "password_hash": None, "encrypted_vault_key": None,
               "key_encryption_metadata": None, "team_key": None}
        if i % 13:
            choice = i % 5
            row["encrypted_vault_key"] = "sealed-%d" % i
            if choice == 0:
                row["key_encryption_metadata"], name = {"method": "password", "salt": "s"}, password
            elif choice == 1:
                row["key_encryption_metadata"], name = {"method": "master_key"}, master
            elif choice == 2:
                row["password_hash"], name = "x", password            # no method recorded, has a password
            elif choice == 3:
                name = master                                        # no method recorded, no password
            else:
                row["key_encryption_metadata"], name = {"method": "no-such-seal"}, inv.UNKNOWN
            seeded.add("vaults", "encrypted_vault_key", vid, name)
        if i % 6:
            entries, names = {}, []
            for j in range(1 + i % 2):
                pick = (i + j) % 3
                if pick == 0:
                    entries[str(j)] = {"wrapped_dek": _b64(os.urandom(40))}
                    names.append(team_v1)
                elif pick == 1:
                    entries[str(j)] = {"wrapped_dek": _b64(inv.V2_MAGIC + bytes([2, 2, 0, 0]) + os.urandom(62))}
                    names.append(team_v2)
                else:
                    entries[str(j)] = {"wrapped_dek": "not base64!"}
                    names.append(inv.UNKNOWN)
            row["team_key"] = json.dumps(entries)
            seeded.add("vaults", "team_key", vid, *names)
        vaults.append(row)
    versions = Counter()
    for i in range(HISTORY):
        hid, vid = uuid.uuid4(), rng.choice(vaults)["id"]
        versions[vid] += 1
        meta, name = [({"method": "password"}, password), ({"method": "master_key"}, master),
                      ({"method": "no-such-seal"}, inv.UNKNOWN), (None, inv.UNKNOWN)][i % 4]
        history.append({"id": hid, "vault_id": vid, "key_version": versions[vid], "encrypted_key": "old-%d" % i,
                        "key_encryption_metadata": meta, "created_at": CREATED})
        seeded.add("vault_key_history", "encrypted_key", hid, name)
    for i in range(KEYPAIRS):
        uid, kid = uuid.uuid4(), uuid.uuid4()
        users.append({"id": uid, "username": "person-%d" % i, "password_hash": "x", "role": m.RoleEnum.USER})
        value, name = [(json.dumps({"ct": "c"}), legacy[0]), (json.dumps({"v": 1, "ct": "c"}), envelope_v1),
                       (json.dumps({"v": 9999}), inv.UNKNOWN), ("not json", inv.UNKNOWN), (None, None)][i % 5]
        keypairs.append({"id": kid, "user_id": uid, "public_key": "pk", "fingerprint": "%064x" % i,
                         "encrypted_private_key": value})
        if name is not None:
            seeded.add("user_keypairs", "encrypted_private_key", kid, name)
    for rows in (users, vaults, history, keypairs):
        rng.shuffle(rows)
    with engine.begin() as c:
        for model, rows in ((m.User, users), (m.Vault, vaults), (m.VaultKeyHistory, history),
                            (m.UserKeyPair, keypairs)):
            c.execute(sa.insert(model.__table__), rows)
    for key, ids in seeded.ids.items():
        assert len(ids) > 2 * inv.BATCH, key                     # at least three batches of each store
    return seeded


@pytest.fixture(scope="module")
def seeded(pg):
    engine = create_engine(pg + "inventorydb")
    try:
        m.Base.metadata.create_all(engine)
        yield engine, _seed(engine)
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def large(pg):
    """Each table read in batches (vault_key_history, vaults, user_keypairs) with LARGE rows under random UUID ids,
    each batched column holding a value, their statistics gathered. The key pairs' owners are not made: the
    foreign key to users is dropped in this throwaway database, since the plan of a batch reads the key pairs'
    own primary key and nothing of users."""
    engine = create_engine(pg + "largedb")
    try:
        m.Base.metadata.create_all(engine)
        owner, vault = uuid.uuid4(), uuid.uuid4()
        with engine.begin() as c:
            c.execute(sa.insert(m.User.__table__), [{"id": owner, "username": "owner", "password_hash": "x"}])
            c.execute(sa.insert(m.Vault.__table__), [{"id": vault, "owner_id": owner}])
            c.execute(text("INSERT INTO vault_key_history (id, vault_id, key_version, encrypted_key, "
                           "key_encryption_metadata, created_at, retired_at) SELECT gen_random_uuid(), :v, g, "
                           "'old', CAST('{\"method\": \"password\"}' AS JSON), now(), now() "
                           "FROM generate_series(1, :n) AS g"), {"v": str(vault), "n": LARGE})
            c.execute(text("ALTER TABLE user_keypairs DROP CONSTRAINT user_keypairs_user_id_fkey"))
            for start in range(0, LARGE, 10_000):
                count = min(10_000, LARGE - start)
                c.execute(sa.insert(m.Vault.__table__), [
                    {"id": uuid.uuid4(), "owner_id": owner, "team_key": '{"1": {"wrapped_dek": "x"}}',
                     "encrypted_vault_key": "x"}
                    for _ in range(count)])
                c.execute(sa.insert(m.UserKeyPair.__table__), [
                    {"id": uuid.uuid4(), "user_id": uuid.uuid4(), "public_key": "p", "fingerprint": "f",
                     "encrypted_private_key": "x"} for _ in range(count)])
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
            for table in ("vault_key_history", "vaults", "user_keypairs"):
                c.execute(text(f"ANALYZE {table}"))
        yield engine
    finally:
        engine.dispose()


class _Rows(list):
    def all(self):
        return list(self)


class _Spy:
    """The session the read is given: each statement goes to the real session and what it answered is kept; when
    ``watch``, the statement timeout, the transaction's access mode and the server process in force after each
    statement are kept too."""

    def __init__(self, db, watch=False):
        self.db, self.watch, self.sent, self.seen = db, watch, [], []

    def __getattr__(self, name):
        return getattr(self.db, name)

    def execute(self, statement, params=None):
        rows = _Rows(self.db.execute(statement, params).all())
        self.sent.append((statement, rows))
        if self.watch:
            self.seen.append(_state(self.db))
        return rows


class _Committing(_Spy):
    """As _Spy, and the read's transaction ends in a commit where the read asks for a rollback."""

    def rollback(self):
        self.db.commit()


def _state(db):
    return tuple(db.execute(text(q)).scalar()
                 for q in ("SHOW statement_timeout", "SHOW transaction_read_only", "SELECT pg_backend_pid()"))


UNITS = {None: 1, "ms": 1, "s": 1000, "min": 60_000, "h": 3_600_000, "d": 86_400_000}


def _ms(shown):
    found = re.fullmatch(r"(\d+)(ms|s|min|h|d)?", shown)
    assert found, shown
    return int(found.group(1)) * UNITS[found.group(2)]


def _per_store(rows):
    got = {(s.table, s.column): Counter() for s in BATCHED}
    for store, name, n in rows:
        if (store.table, store.column) in got:
            got[(store.table, store.column)][name] += n
    return got


def _key(value):
    return str(uuid.UUID(str(value)))


# --------------------------------------------------------------------------- the statement timeout

@pytest.mark.parametrize("ending", [_Spy, _Committing], ids=["rolled-back", "committed"])
def test_every_statement_runs_under_the_timeout_read_only_and_nothing_is_kept_after_the_read(seeded, ending):
    engine, _ = seeded
    with engine.connect() as conn:
        before = _state(conn)
        conn.commit()
        assert _ms(before[0]) == 0 and before[1] == "off"           # the server's own: no timeout, read-write
        db = Session(bind=conn)
        spy = ending(db, watch=True)
        rows = inv.read(spy)
        assert rows and len(spy.seen) == len(spy.sent) > 1 + len(st.STORES)
        for timeout, read_only, pid in spy.seen:
            assert _ms(timeout) == inv.STATEMENT_MS and read_only == "on" and pid == before[2]
        after = _state(db)
        assert after == before                                      # same connection, back at the server's own
        db.close()


# --------------------------------------------------------------------------- the batches

def test_each_batched_store_reads_every_row_once_under_its_suite_over_at_least_three_batches(seeded):
    engine, written = seeded
    assert {(s.table, s.column) for s in BATCHED} == {("vaults", "team_key"), ("user_keypairs",
            "encrypted_private_key"), ("vaults", "encrypted_vault_key"), ("vault_key_history", "encrypted_key")}
    for store in BATCHED:
        where = (store.table, store.column)
        with Session(engine) as db:
            spy = _Spy(db)
            got = Counter()
            for _, name, n in inv._observe_in_batches(spy, store, REG):
                got[name] += n
            db.rollback()
        batches = [rows for _, rows in spy.sent if rows]
        assert len(batches) >= 3 and all(len(rows) <= inv.BATCH for rows in batches), where
        keys = [_key(row[0]) for rows in batches for row in rows]
        assert len(keys) == len(set(keys)) and set(keys) == written.ids[where], where
        assert got == written.expected[where], where
        assert len(set(got)) > 1 and got[inv.UNKNOWN], where       # more than one suite, and the unknown
    with Session(engine) as db:
        assert _per_store(inv.read(db)) == written.expected


# --------------------------------------------------------------------------- the index

def _nodes(node):
    yield node
    for child in node.get("Plans", ()):
        yield from _nodes(child)


@pytest.mark.parametrize("store", BATCHED, ids=lambda s: f"{s.table}.{s.column}")
def test_a_batch_after_the_first_is_read_from_the_primary_key_index_with_no_sort(large, store):
    with Session(large) as db:
        spy = _Spy(db)
        read = inv._observe_in_batches(spy, store, REG)
        for _ in range(inv.BATCH + 1):
            next(read)
        read.close()
        assert len(spy.sent) == 2 and len(spy.sent[0][1]) == inv.BATCH
        compiled = spy.sent[1][0].compile(dialect=large.dialect)
        assert ">" in str(compiled)                                 # the second batch starts after a key
        plan = db.connection().exec_driver_sql("EXPLAIN (FORMAT JSON) " + str(compiled), compiled.params).scalar()
        db.rollback()
    plan = json.loads(plan) if isinstance(plan, str) else plan
    nodes = list(_nodes(plan[0]["Plan"]))
    kinds = [n["Node Type"] for n in nodes]
    assert "Sort" not in kinds and "Seq Scan" not in kinds, kinds
    assert any(n.get("Index Name") == f"{store.table}_pkey" for n in nodes), kinds
