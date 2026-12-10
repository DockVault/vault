"""The crypto inventory, offline (app/core/crypto_inventory.py, the host action crypto-inventory and dockvault.py
crypto inventory).

Every store of the store list is seeded in a SQLite database with a value of each suite of its kinds the registry
can tell apart, values no suite names, and values that are absent; the counts are each suite's, the unknown are
counted as unknown and never left out, and a store left out of the scan is missed. A suite added to the registry is
counted under its own name with no change to the code. The answer's shape is pinned, holds no stored value, label,
key or identifier, shows a dropped provider, and the text the host tool prints is cleaned for the terminal. An image
without the action is told apart from a deployment that does not answer.
"""
import base64
import json
import os
import time
import types
import uuid

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import dockvault as dv  # noqa: E402
from app.core import crypto_inventory as inv  # noqa: E402
from app.core import crypto_stores as st  # noqa: E402
from app.core import crypto_suites as cs  # noqa: E402
from app.core import host_operator  # noqa: E402
from app.core.crypto_providers import PycaKdf, ProviderSet  # noqa: E402

pytestmark = pytest.mark.unit

REG = cs.REGISTRY
# Markers the seeds carry where a value, a label or an identifier would be: none may reach the answer.
MARK = "zz-seeded-marker"
UNKNOWN_LABEL = MARK + "-label"


# --------------------------------------------------------------------------- the seeded database

def _columns():
    """Each store table and the columns the inventory reads of it."""
    tables = {}
    for s in st.STORES:
        cols = tables.setdefault(s.table, ["id"])
        for c in (s.column, s.label_column, "password_hash" if s.table in inv.UNLABELLED_SEAL else None):
            if c and c not in cols:
                cols.append(c)
    return tables


def _random_tail(n=60):
    return os.urandom(n)


def _header(version, purpose, tail=60):
    return base64.b64encode(inv.V2_MAGIC + bytes([version, purpose, 0, 0]) + _random_tail(tail)).decode()


class Seeds:
    """The rows of each store and the count each suite, and unknown, should have."""

    def __init__(self, registry=REG):
        self.reg = registry
        self.rows = {t: [] for t in _columns()}
        self.expected = {(s.table, s.column): {} for s in st.STORES}
        self.values = []

    def add(self, store, row, name):
        row = dict(row)
        row.setdefault("id", str(uuid.uuid4()))
        self.rows[store.table].append(row)
        for v in row.values():
            if isinstance(v, str):
                self.values.append(v)
        if name is not None:
            got = self.expected[(store.table, store.column)]
            got[name] = got.get(name, 0) + 1

    def usable(self, store):
        return [x for k in store.kinds for x in self.reg.of_kind(k) if x.usable]


def seed(seeds: Seeds):
    for store in st.STORES:
        if store.told_by == st.LABEL and store.label_member is None:
            for x in seeds.usable(store):
                if x.label is not None:
                    seeds.add(store, {store.column: MARK + "-wrap", store.label_column: x.label}, x.name)
            seeds.add(store, {store.column: MARK + "-wrap", store.label_column: UNKNOWN_LABEL}, inv.UNKNOWN)
            seeds.add(store, {store.column: MARK + "-wrap", store.label_column: None}, inv.UNKNOWN)
            other = next(x for x in seeds.reg.suites if x.label and x.kind not in store.kinds)
            seeds.add(store, {store.column: MARK + "-wrap", store.label_column: other.label}, inv.UNKNOWN)
        elif store.label_member is not None:
            for x in seeds.usable(store):
                if x.label is not None:
                    meta = json.dumps({store.label_member: x.label, "salt": MARK + "-salt"})
                    seeds.add(store, {store.column: MARK + "-seal", store.label_column: meta}, x.name)
            seeds.add(store, {store.column: MARK + "-seal", store.label_column: json.dumps(
                {store.label_member: UNKNOWN_LABEL})}, inv.UNKNOWN)
            if store.table in inv.UNLABELLED_SEAL:
                with_password, without = inv.UNLABELLED_SEAL[store.table]
                seeds.add(store, {store.column: MARK + "-seal", store.label_column: "{}",
                                  "password_hash": MARK + "-hash"}, seeds.reg.by_label(with_password).name)
                seeds.add(store, {store.column: MARK + "-seal", store.label_column: None},
                          seeds.reg.by_label(without).name)
            else:
                seeds.add(store, {store.column: MARK + "-seal", store.label_column: "{}"}, inv.UNKNOWN)
        elif store.entry_member is not None:
            entries, names = {}, []
            for i, x in enumerate(seeds.usable(store)):
                if "version" in x.params:
                    entries[str(i)] = {store.entry_member: _header(x.params["version"], x.params["purpose"])}
                else:
                    entries[str(i)] = {store.entry_member: base64.b64encode(_random_tail(x.params["length"])).decode()}
                names.append(x.name)
            entries["junk"] = {store.entry_member: MARK + "-not-base64!"}
            entries["no-wrap"] = {"eph": MARK}
            seeds.add(store, {store.column: json.dumps(entries)}, None)
            for name in names + [inv.UNKNOWN, inv.UNKNOWN]:
                got = seeds.expected[(store.table, store.column)]
                got[name] = got.get(name, 0) + 1
            seeds.add(store, {store.column: MARK + " not json"}, inv.UNKNOWN)
        elif store.version_member is not None:
            for x in seeds.usable(store):
                body = {"ct": MARK + "-envelope"}
                if "version" in x.params:
                    body[store.version_member] = x.params["version"]
                seeds.add(store, {store.column: json.dumps(body)}, x.name)
            seeds.add(store, {store.column: json.dumps({store.version_member: 9999, "ct": MARK})}, inv.UNKNOWN)
            seeds.add(store, {store.column: MARK + " not json"}, inv.UNKNOWN)
        else:
            for x in seeds.usable(store):
                seeds.add(store, {store.column: _header(x.params["version"], x.params["purpose"])}, x.name)
            seeds.add(store, {store.column: _header(2, 0x7E)}, inv.UNKNOWN)
            seeds.add(store, {store.column: MARK + "-not-base64!"}, inv.UNKNOWN)
            seeds.add(store, {store.column: "QQ"}, inv.UNKNOWN)                       # shorter than a header
        # An absent value is no stored key: not counted.
        absent = {store.column: None}
        if store.table == "vault_member_keys" or store.table == "vault_member_index_keys":
            continue                                                    # the column is NOT NULL there
        seeds.add(store, absent, None)
    return seeds


@pytest.fixture
def database(tmp_path):
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'inventory.db'}")
    with engine.begin() as c:
        for t, cols in _columns().items():
            c.execute(sa.text(f"CREATE TABLE {t} (" + ", ".join(
                f"{col} TEXT PRIMARY KEY" if col == "id" else f"{col} TEXT" for col in cols) + ")"))
    factory = sessionmaker(bind=engine)

    def fill(seeds):
        with engine.begin() as c:
            for t, rows in seeds.rows.items():
                for row in rows:
                    names = sorted(row)
                    c.execute(sa.text(f"INSERT INTO {t} ({', '.join(names)}) VALUES "
                                      f"({', '.join(':' + n for n in names)})"), row)
        return factory

    yield fill
    engine.dispose()


def _by_store(answer):
    out = {}
    for s in answer["stores"]:
        got = {x["suite"]: x["count"] for x in s["suites"] if x["count"]}
        if s["unknown"]:
            got[inv.UNKNOWN] = s["unknown"]
        out[(s["table"], s["column"])] = got
    return out


def _answer(factory, registry=None, report=None):
    with factory() as db:
        rows = inv.read(db, registry)
    return inv.answer(rows, report or {"self_test": "passed"}, registry)


# --------------------------------------------------------------------------- counts

def test_every_store_of_the_list_is_counted_by_suite_and_the_unknown_are_counted_not_dropped(database):
    seeds = seed(Seeds())
    answer = _answer(database(seeds))
    assert [(s["table"], s["column"]) for s in answer["stores"]] == [(s.table, s.column) for s in st.STORES]
    assert _by_store(answer) == seeds.expected
    # Every store holds something of a suite and something unknown: none of them is counted vacuously.
    assert all(any(n != inv.UNKNOWN for n in got) and got.get(inv.UNKNOWN) for got in seeds.expected.values())
    assert answer["unknown"] == sum(got.get(inv.UNKNOWN, 0) for got in seeds.expected.values())
    for s in answer["stores"]:
        assert s["total"] == sum(seeds.expected[(s["table"], s["column"])].values())


def test_per_kind_every_suite_is_listed_and_counted_over_its_stores(database):
    seeds = seed(Seeds())
    answer = _answer(database(seeds))
    kinds = {k["kind"]: k for k in answer["kinds"]}
    assert list(kinds) == [k.name for k in REG.kinds if any(k.name in s.kinds for s in st.STORES)]
    for kind, entry in kinds.items():
        assert [x["suite"] for x in entry["suites"]] == [x.name for x in REG.of_kind(kind)]
        for x in entry["suites"]:
            want = sum(got.get(x["suite"], 0) for got in seeds.expected.values())
            assert x["count"] == want and x["status"] == REG.by_name(x["suite"]).status, x
        single = [s for s in st.STORES if s.kinds == (kind,)]
        assert entry["unknown"] == sum(seeds.expected[(s.table, s.column)].get(inv.UNKNOWN, 0) for s in single)


def test_an_empty_database_answers_every_store_with_nothing(database):
    answer = _answer(database(Seeds()))
    assert [s["total"] for s in answer["stores"]] == [0] * len(st.STORES)
    assert answer["unknown"] == 0 and all(k["total"] == 0 for k in answer["kinds"])


def test_the_whole_read_is_in_batches_that_cross_their_bound(database, monkeypatch):
    monkeypatch.setattr(inv, "BATCH", 2)
    seeds = seed(Seeds())
    assert _by_store(_answer(database(seeds))) == seeds.expected


DUMMY_LABEL = "DUMMY-P384-AES-GCM-DIRECT-V9"
DUMMY = {"id": "0x0205", "name": "dv-wrap-direct-dummy-v9", "kind": "wrap-direct", "status": "allowed",
         "summary": "A direct wrap no build has, added only by a test.", "label": DUMMY_LABEL,
         "label_field": "vault_member_keys.wrapping_algorithm", "key_suite": "dv-key-p384",
         "components": [{"role": "kem", "alg": "ECDH P-384"}, {"role": "kdf", "alg": "HKDF-SHA256"},
                        {"role": "aead", "alg": "AES-256-GCM"}], "params": {"hkdf_info": "dummy-direct-v9"},
         "source": ["app/core/crypto_suites.py"]}


def test_a_suite_added_to_the_registry_is_counted_under_its_own_name_with_no_change_to_the_code(database):
    data = json.loads(cs.DEFAULT_PATH.read_text("utf-8"))
    data["suites"].append(DUMMY)
    data["suites"].sort(key=lambda s: int(s["id"], 16))
    registry = cs.parse_registry(data)
    seeds = seed(Seeds(registry))
    answer = _answer(database(seeds), registry)
    assert seeds.expected[("vault_member_keys", "encrypted_dek")][DUMMY["name"]] == 1
    assert _by_store(answer) == seeds.expected
    [direct] = [k for k in answer["kinds"] if k["kind"] == "wrap-direct"]
    assert {"suite": DUMMY["name"], "status": "allowed", "count": 1} in direct["suites"]
    # Read with the shipped registry, the same row is unknown: counted, not dropped.
    shipped = _by_store(_answer(database(Seeds())))
    assert shipped[("vault_member_keys", "encrypted_dek")][inv.UNKNOWN] == (
        seeds.expected[("vault_member_keys", "encrypted_dek")][inv.UNKNOWN] + 1)


# --------------------------------------------------------------------------- the answer

def test_the_answers_shape_is_pinned():
    answer = inv.answer([], inv.providers())
    assert set(answer) == {"ok", "schema_version", "registry_schema_version", "kinds", "stores", "unknown",
                           "counts_unavailable", "providers"}
    assert (answer["ok"], answer["schema_version"], answer["counts_unavailable"]) == (True, 1, None)
    assert answer["registry_schema_version"] == REG.schema_version
    assert all(set(k) == {"kind", "suites", "unknown", "total"} for k in answer["kinds"])
    assert all(set(x) == {"suite", "status", "count"} for k in answer["kinds"] for x in k["suites"])
    assert all(set(s) == {"table", "column", "kinds", "made_by", "told_by", "suites", "unknown", "total"}
               for s in answer["stores"])
    assert all(set(x) == {"suite", "kind", "count"} for s in answer["stores"] for x in s["suites"])
    p = answer["providers"]
    assert set(p) == {"self_test", "cross_check", "in_use", "dropped", "libraries"}
    assert p["self_test"] == "passed" and p["dropped"] == [] and p["in_use"]
    assert all(set(x) == {"family", "name", "library", "version"} for x in p["in_use"])
    assert [lib["name"] for lib in p["libraries"]] == ["cryptography", "OpenSSL"]
    assert all(lib["version"] for lib in p["libraries"])
    late = inv.answer([], p, unavailable=inv.READ_LATE.format(seconds=1))
    assert (late["kinds"], late["stores"], late["unknown"]) == (None, None, None) and late["counts_unavailable"]
    assert set(late) == set(answer)


class _Failing(PycaKdf):
    name = "failing-kdf"

    def self_test(self):
        raise RuntimeError(MARK)


def test_a_provider_dropped_for_a_failed_self_test_is_shown():
    report = inv.providers(ProviderSet(REG, kdf=[_Failing(), PycaKdf()]))
    assert report["self_test"] == "failed"
    assert report["dropped"] == [{"family": "kdf", "name": "failing-kdf", "error": "RuntimeError"}]
    assert [p["family"] for p in report["in_use"]] == ["kdf"] and MARK not in json.dumps(report)
    lines = [text for text, _ in dv.crypto_inventory_lines(inv.answer([], report))]
    assert "    dropped, not used: kdf failing-kdf (RuntimeError)" in lines
    assert "  Crypto providers: a provider failed its self-test" in lines


def test_nothing_stored_reaches_the_answer(database):
    seeds = seed(Seeds())
    text = json.dumps(_answer(database(seeds), report=inv.providers()))
    assert MARK not in text
    for value in seeds.values:
        if len(value) >= 8:
            assert value not in text
    for rows in seeds.rows.values():
        for row in rows:
            assert row["id"] not in text


# --------------------------------------------------------------------------- the bounds

class _Recorder:
    """A stand-in session on PostgreSQL that records what it is sent and holds no rows."""

    def __init__(self):
        self.sent = []

    def get_bind(self):
        return types.SimpleNamespace(dialect=types.SimpleNamespace(name="postgresql"))

    def execute(self, statement, params=None):
        self.sent.append((str(statement), params))
        return _Empty()

    def rollback(self):
        self.sent.append(("ROLLBACK", None))


class _Empty(list):
    def all(self):
        return []


def test_on_postgresql_every_statement_runs_under_the_statement_timeout_and_nothing_is_kept():
    db = _Recorder()
    assert inv.read(db) == []
    first, *rest = db.sent
    assert "statement_timeout" in first[0] and first[1] == {"ms": str(inv.STATEMENT_MS)}
    assert rest and rest[-1] == ("ROLLBACK", None)
    assert all(text.lstrip().upper().startswith("SELECT") for text, _ in rest[:-1])


def test_a_database_that_does_not_answer_in_time_leaves_the_counts_out_and_the_providers_stand(monkeypatch):
    from app.core import database

    monkeypatch.setattr(database, "initialize_consumers", lambda: None)

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False
    monkeypatch.setattr(database, "SessionLocal", Session)
    monkeypatch.setattr(inv, "read", lambda db, registry=None: time.sleep(3))
    began = time.monotonic()
    answer = inv.from_the_database(seconds=0.3)
    assert time.monotonic() - began < 2.5
    assert answer["counts_unavailable"] == inv.READ_LATE.format(seconds=0.3) and answer["stores"] is None
    assert answer["providers"]["in_use"]
    monkeypatch.setattr(inv, "read", lambda db, registry=None: 1 / 0)
    assert inv.from_the_database(seconds=2)["counts_unavailable"] == inv.READ_FAILED


# --------------------------------------------------------------------------- the host action and the host tool

def test_the_host_action_answers_before_the_app_and_only_reads(monkeypatch):
    assert "crypto-inventory" in host_operator.ACTIONS and "crypto-inventory" in host_operator.BEFORE_THE_APP
    assert "crypto-inventory" not in host_operator.WRITING_ACTIONS
    assert host_operator.ACTIONS[-1] == "crypto-inventory" and host_operator.BEFORE_THE_APP[-1] == "crypto-inventory"
    monkeypatch.setattr(host_operator, "_container_settings", lambda: types.SimpleNamespace(admin_surface="combined"))
    args, refused = host_operator._parse(["crypto-inventory"])
    assert refused is None
    answer, code = host_operator.before_the_app(args, counts=lambda: {"ok": True, "here": 1})
    assert (answer, code) == ({"ok": True, "here": 1}, 0)


class _Ran:
    def __init__(self, stdout="", stderr=""):
        self.stdout, self.stderr, self.returncode = stdout, stderr, 0


def _tool(monkeypatch, capsys, ran, *argv):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    calls = []

    def run_dc(self, *args, **kw):
        calls.append(args)
        return ran
    monkeypatch.setattr(dv.DockVault, "_run_dc", run_dc)
    code = None
    try:
        dv.main(["crypto", *argv])
    except SystemExit as done:
        code = done.code
    return calls, code, capsys.readouterr().out


# Escape sequences in their 7-bit forms and a C1 control (a CSI some terminals act on, which JSON does not escape).
HOSTILE = "\x1b]0;owned\x07\x1b[2J\x9b2J"


def _hostile_answer():
    answer = inv.answer([], inv.providers())
    answer["stores"][0]["table"] = "vaults" + HOSTILE
    answer["kinds"][0]["suites"][0]["suite"] = "dv" + HOSTILE
    answer["kinds"][0]["suites"][0]["count"] = 2
    answer["providers"]["in_use"][0]["name"] = "p" + HOSTILE
    return answer


@pytest.mark.parametrize("argv", [(), ("inventory",), ("inventory", "--json")])
def test_the_host_tool_asks_the_container_and_prints_it_cleaned_for_the_terminal(monkeypatch, capsys, argv):
    calls, code, out = _tool(monkeypatch, capsys, _Ran(stdout="noise\n" + json.dumps(_hostile_answer())), *argv)
    assert code is None and calls[0][:3] == ("exec", "-T", "vault")
    assert calls[0][3:] == ("python", "-m", "app.core.host_operator", "crypto-inventory")
    assert "\x1b" not in out and "\x07" not in out and "\x9b" not in out
    if "--json" in argv:
        printed = json.loads(out)                                   # written as escapes, read back whole
        assert printed["schema_version"] == inv.SCHEMA_VERSION and printed["stores"][0]["table"] == "vaults" + HOSTILE
    else:
        # The sequences are taken out with what they carry; the visible names stay.
        assert "Crypto inventory" in out and "Where they are stored:" in out and "owned" not in out
        assert "    vaults.encrypted_dek: 0" in out and "      dv (" in out and "    kem: p (" in out


def test_an_image_without_the_action_is_told_to_update(monkeypatch, capsys):
    stderr = "usage: ...\npython -m app.core.host_operator: error: argument action: invalid choice: 'crypto-inventory'"
    calls, code, out = _tool(monkeypatch, capsys, _Ran(stderr=stderr))
    assert code == 1 and dv.NO_CRYPTO_INVENTORY in out and len(calls) == 1
    calls, code, out = _tool(monkeypatch, capsys, _Ran(stderr="/usr/bin/python: No module named app.core.host_operator"))
    assert code == 1 and dv.NO_CRYPTO_INVENTORY in out


def test_a_deployment_that_does_not_answer_is_not_called_old(monkeypatch, capsys):
    calls, code, out = _tool(monkeypatch, capsys, _Ran(stderr="service is not running"))
    assert code == 1 and dv.NO_CRYPTO_INVENTORY not in out and "did not answer" in out and len(calls) == 2


def test_counts_unavailable_are_said_and_no_count_is_made_up():
    report = inv.providers()
    lines = dv.crypto_inventory_lines(inv.answer([], report, unavailable=inv.READ_LATE.format(seconds=60)))
    texts = [t for t, _ in lines]
    assert "  " + inv.READ_LATE.format(seconds=60) in texts and "Where they are stored:" not in "".join(texts)
