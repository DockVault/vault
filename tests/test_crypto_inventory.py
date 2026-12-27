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
import re
import threading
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
        for c in (s.column, s.label_column, s.id_column,
                  "password_hash" if s.table in inv.UNLABELLED_SEAL else None):
            if c and c not in cols:
                cols.append(c)
    return tables


def _random_tail(n=60):
    return os.urandom(n)


def _header(version, purpose, tail=60, suite=0):
    return base64.b64encode(inv.V2_MAGIC + bytes([version, purpose]) + suite.to_bytes(2, "big")
                            + _random_tail(tail)).decode()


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
        elif store.told_by == st.SUITE_ID:
            for x in [x for x in seeds.usable(store) if st.id_store_holds(store, x)]:
                seeds.add(store, {store.column: MARK + "-wrap", store.id_column: int(x.id, 16)}, x.name)
            other = next(x for x in seeds.reg.suites if x.kind not in store.kinds)
            earlier = next(x for x in seeds.usable(store) if not st.id_store_holds(store, x))
            # another kind's, one of its kinds told elsewhere, no suite's, none at all
            for got in (int(other.id, 16), int(earlier.id, 16), 0xFFFF, None):
                seeds.add(store, {store.column: MARK + "-wrap", store.id_column: got}, inv.UNKNOWN)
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
                named = int(x.id, 16) if x.params["version"] >= 4 else 0      # from version 4 on the header names it
                seeds.add(store, {store.column: _header(x.params["version"], x.params["purpose"], suite=named)}, x.name)
            seeds.add(store, {store.column: _header(2, 0x7E)}, inv.UNKNOWN)
            seeds.add(store, {store.column: _header(4, store.purpose, suite=0xFFFF)}, inv.UNKNOWN)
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


def _registry_without_post_quantum():
    """The shipped registry as it was before a build read the hybrid key type: its suites reserved, with nothing in
    them to act on."""
    data = json.loads((ROOT / "docs" / "crypto-suites.json").read_text(encoding="utf-8"))
    level = next(one for one in data["wrap_order"] if one["name"] == "mlkem1024-p384-v3")
    for suite in data["suites"]:
        if suite["name"] in level["suites"]:
            suite["status"] = "reserved"
            for field in ("body", "params", "source"):
                suite.pop(field, None)
    return cs.parse_registry(data)


def test_every_version_3_wrap_is_listed_and_none_is_counted_where_only_version_2_wraps_are_stored(database):
    """A wrap counted here would be a version-2 row read as a hybrid one. The rows are what a build wrote that did not
    have the version-3 wraps yet."""
    answer = _answer(database(seed(Seeds(_registry_without_post_quantum()))))
    kinds = {k["kind"]: {x["suite"]: x["count"] for x in k["suites"]} for k in answer["kinds"]}
    version_3 = [s for s in REG.suites if s.kind.startswith("wrap-") and s.params.get("version") == 3]
    assert len(version_3) == 5
    assert {s.name: kinds[s.kind].get(s.name) for s in version_3} == {s.name: 0 for s in version_3}
    assert all(sum(kinds[s.kind].values()) > 0 for s in version_3)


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
         "body": "kem-dem", "source": ["app/core/crypto_suites.py"]}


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
    assert [(lib["name"], lib.get("linked_by")) for lib in p["libraries"]] == [
        ("cryptography", None), ("OpenSSL", "cryptography"), ("OpenSSL", "python-ssl"), ("OpenSSL", "libpq")]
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


def test_each_openssl_is_said_and_told_apart():
    """The cryptography package carries its own OpenSSL, Python's ssl module (the web server's TLS) links the
    system's, and psycopg2-binary bundles a third with its libpq (the database connection's TLS): the inventory says
    each, with what links it, and the host tool labels each. The third is read from the bundled library, with no
    database connection. An older image's answer, with one OpenSSL and no linked_by, is printed without a label.
    OpenSSL's version text, which starts with its name, is not preceded by the name a second time."""
    import ssl
    from cryptography.hazmat.backends.openssl.backend import backend
    libs = inv.libraries()
    assert {"name": "OpenSSL", "version": backend.openssl_version_text(), "linked_by": "cryptography"} in libs
    assert {"name": "OpenSSL", "version": ssl.OPENSSL_VERSION, "linked_by": "python-ssl"} in libs
    (libpq,) = [lib for lib in libs if lib.get("linked_by") == "libpq"]
    assert re.fullmatch(r"OpenSSL \d+\.\d+\.\d+\S* .+", libpq["version"]), libpq
    report = dict(inv.providers(), libraries=[{"name": "cryptography", "version": "51.0.1"},
                                              {"name": "OpenSSL", "version": "OpenSSL 3.6.1", "linked_by": "cryptography"},
                                              {"name": "OpenSSL", "version": "OpenSSL 3.5.4", "linked_by": "python-ssl"},
                                              {"name": "OpenSSL", "version": "OpenSSL 3.5.5", "linked_by": "libpq"}])
    lines = [text for text, _ in dv.crypto_inventory_lines(inv.answer([], report))]
    assert ("  Libraries: cryptography 51.0.1, OpenSSL 3.6.1 (in the cryptography package), "
            "OpenSSL 3.5.4 (the system's, used by Python's ssl), "
            "OpenSSL 3.5.5 (bundled with the database driver's libpq)") in lines, lines
    older = dict(report, libraries=[{"name": "cryptography", "version": "51.0.1"},
                                    {"name": "OpenSSL", "version": "OpenSSL 3.6.1"}])
    lines = [text for text, _ in dv.crypto_inventory_lines(inv.answer([], older))]
    assert "  Libraries: cryptography 51.0.1, OpenSSL 3.6.1" in lines, lines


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
    # Set for the read's own transaction only (is_local true), so a pooled connection keeps no timeout after it,
    # and read-only for that transaction alone too: both in the one statement sent before anything is read.
    assert "set_config('statement_timeout', :ms, true)" in first[0] and first[1] == {"ms": str(inv.STATEMENT_MS)}
    assert "set_config('transaction_read_only', 'on', true)" in first[0], first[0]
    assert re.findall(r"set_config\(([^)]*)\)", first[0]) == ["'statement_timeout', :ms, true",
                                                               "'transaction_read_only', 'on', true"], first[0]
    assert not any("set_config" in text for text, _ in rest), rest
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
    # A read held until the answer is in (a minute at most): an answer that waited for it would wait that long, and
    # one held to its 0.3 s answers within seconds on a host as loaded as a full test run.
    release = threading.Event()
    monkeypatch.setattr(inv, "read", lambda db, registry=None: release.wait(60))
    # The wait the answer gives the read, as it gives it; the clock only catches an answer held some other way.
    waits = []
    real_join = threading.Thread.join

    def join(thread, timeout=None):
        if thread.name == "crypto-inventory":
            waits.append(timeout)
        return real_join(thread, timeout)

    monkeypatch.setattr(threading.Thread, "join", join)
    try:
        began = time.monotonic()
        answer = inv.from_the_database(seconds=0.3)
        took = time.monotonic() - began
    finally:
        release.set()
    assert waits == [0.3], waits
    assert took < 20, took
    assert answer["counts_unavailable"] == inv.READ_LATE.format(seconds=0.3) and answer["stores"] is None
    assert answer["providers"]["in_use"]
    monkeypatch.setattr(inv, "read", lambda db, registry=None: 1 / 0)
    assert inv.from_the_database(seconds=30)["counts_unavailable"] == inv.READ_FAILED     # answered as it fails


# --------------------------------------------------------------------------- the host action and the host tool

def test_the_host_action_answers_before_the_app_and_only_reads(monkeypatch):
    assert "crypto-inventory" in host_operator.ACTIONS and "crypto-inventory" in host_operator.BEFORE_THE_APP
    assert "crypto-inventory" not in host_operator.WRITING_ACTIONS
    assert host_operator.ACTIONS[-1] == "crypto-inventory" and host_operator.BEFORE_THE_APP[-1] == "crypto-inventory"
    monkeypatch.setattr(host_operator, "_container_settings", lambda: types.SimpleNamespace(admin_surface="combined"))
    args, refused = host_operator._parse(["crypto-inventory"])
    assert refused is None
    asked = []
    answer, code = host_operator.before_the_app(args, counts=lambda seconds: asked.append(seconds) or {"ok": True})
    assert (answer, code) == ({"ok": True}, 0)
    # Under the caller's alarm the read's bound ends before it; with none, the inventory's own bound.
    monkeypatch.setattr(host_operator, "_alarm_left", lambda: 10)
    host_operator.before_the_app(args, counts=lambda seconds: asked.append(seconds) or {"ok": True})
    monkeypatch.setattr(host_operator, "_alarm_left", lambda: 1)
    host_operator.before_the_app(args, counts=lambda seconds: asked.append(seconds) or {"ok": True})
    monkeypatch.setattr(host_operator, "_alarm_left", lambda: 600)
    host_operator.before_the_app(args, counts=lambda seconds: asked.append(seconds) or {"ok": True})
    assert asked == [inv.SECONDS, 10 - host_operator.ALARM_MARGIN_SECONDS, 0.0, inv.SECONDS]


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


# Escape sequences in their 7-bit forms and a control character from U+0080..U+009F (a CSI some terminals act
# on, which JSON does not escape).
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
    calls, code, out = _tool(monkeypatch, capsys,
                             _Ran(stderr="/usr/bin/python: No module named app.core.host_operator"))
    assert code == 1 and dv.NO_CRYPTO_INVENTORY in out


def test_a_deployment_that_does_not_answer_is_not_called_old(monkeypatch, capsys):
    calls, code, out = _tool(monkeypatch, capsys, _Ran(stderr="service is not running"))
    assert code == 1 and dv.NO_CRYPTO_INVENTORY not in out and "did not answer" in out and len(calls) == 2


def test_counts_unavailable_are_said_and_no_count_is_made_up():
    report = inv.providers()
    lines = dv.crypto_inventory_lines(inv.answer([], report, unavailable=inv.READ_LATE.format(seconds=60)))
    texts = [t for t, _ in lines]
    assert "  " + inv.READ_LATE.format(seconds=60) in texts and "Where they are stored:" not in "".join(texts)


# --------------------------------------------------------------------------- the profile

ROOT = cs.DEFAULT_PATH.parents[1]
# Where each family's algorithms stand, written out here and not read from the module: one CNSA 2.0 algorithm and
# one that is not, per family.
FAMILIES = {
    "kem": ("ML-KEM-1024", "ECDH P-384"),
    "kdf": ("HKDF-SHA384", "HKDF-SHA256"),
    "aead": ("AES-256-GCM", "Fernet (AES-128-CBC with HMAC-SHA256)"),
    "hash": ("SHA-384", "SHA-256"),
    "mac": ("HMAC-SHA384", "HMAC-SHA256"),
    "signature": ("ML-DSA-87", "ECDSA P-256 with SHA-256"),
    "password-hash": ("PBKDF2-HMAC-SHA512", "Argon2id"),
    "key-wrap": ("AES-256 key wrap", None),
}
CNSA2_ALGS = {good for good, _bad in FAMILIES.values()} | {"SHA-512", "HMAC-SHA512", "MLKEM1024-P384"}
# The one component that names no algorithm of its own: a version-2 envelope's KDF is another suite's.
NAMED_KDF = "named by an envelope-kdf suite"
DUMMY_CNSA = dict(DUMMY, id="0x0206", name="dv-wrap-direct-dummy-v10", label="DUMMY-MLKEM1024-P384-GCM-DIRECT-V10",
                  components=[{"role": "kem", "alg": "MLKEM1024-P384"}, {"role": "kdf", "alg": "HKDF-SHA384"},
                              {"role": "aead", "alg": "AES-256-GCM"}], params={"hkdf_info": "dummy-direct-v10"})


def _with(*suites):
    data = json.loads(cs.DEFAULT_PATH.read_text("utf-8"))
    data["suites"].extend(suites)
    data["suites"].sort(key=lambda s: int(s["id"], 16))
    return cs.parse_registry(data)


def _in_use(registry=REG, names=None, n=3):
    """n values of each named suite (every usable one when none are named) in each store of its kind that may hold
    it (a suite-id store holds only the suites crypto_stores.id_store_holds says)."""
    return [(s, x.name, n) for s in st.STORES for k in s.kinds for x in registry.of_kind(k)
            if x.usable and (names is None or x.name in names)
            and (s.told_by != st.SUITE_ID or st.id_store_holds(s, x))]


def _suite(*algs, status="allowed"):
    return types.SimpleNamespace(status=status, components=tuple(types.SimpleNamespace(role="r", alg=a) for a in algs))


def _judged(verdict):
    return {(u["kind"], s["suite"]): s["count"] for u in verdict["uses"] for s in u["suites"]}


def _counted(answer):
    return {(k["kind"], x["suite"]): x["count"] for k in answer["kinds"] for x in k["suites"] if x["count"]}


def test_the_default_profile_is_met_by_every_suite_the_registry_lets_be_read():
    answer = inv.answer(_in_use(), {"self_test": "passed"}, profile="default")
    verdict = answer["profile"]
    assert (verdict["name"], verdict["verdict"], verdict["short_of"], verdict["not_judged"]) == (
        "default", inv.MEETS, [], [])
    assert verdict["uses"] and all(u["verdict"] == inv.MEETS for u in verdict["uses"])
    assert _judged(verdict) == _counted(answer)                      # every suite in use is judged, with its count
    assert inv.suite_meets(_suite(status="deprecated"), "default") is False
    assert inv.suite_meets(_suite(status="disabled"), "default") is False


def test_cnsa2_is_not_met_by_the_classical_suites_in_use_and_names_each_with_its_count(database):
    seeds = seed(Seeds())
    with database(seeds)() as db:
        rows = inv.read(db)
    answer = inv.answer(rows, {"self_test": "passed"}, profile="cnsa2")
    verdict = answer["profile"]
    # A version-2 envelope's KDF is another suite's, named in each envelope: no rule covers that component, so
    # its suite is counted and not judged. Every other suite in use is judged.
    unjudged = {key: n for key, n in _counted(answer).items()
                if any(c.alg == NAMED_KDF for c in REG.by_name(key[1]).components)}
    expected = {key: n for key, n in _counted(answer).items()
                if key not in unjudged and not {c.alg for c in REG.by_name(key[1]).components} <= CNSA2_ALGS}
    assert verdict["verdict"] == inv.SHORT and verdict["unknown"] == answer["unknown"] > 0
    assert {(r["kind"], r["suite"]): r["count"] for r in verdict["short_of"]} == expected
    assert any(c.alg == "ECDH P-384" for kind, name in expected for c in REG.by_name(name).components)
    assert _judged(verdict) == _counted(answer)
    assert {(r["kind"], r["suite"]): r["count"] for r in verdict["not_judged"]} == unjudged
    for kind, name in expected:
        assert any(line.startswith("%s, %s (%d): " % (kind, name, expected[(kind, name)]))
                   for line in verdict["statement"]), name
    texts = [t for t, _ in dv.crypto_inventory_lines(answer)]
    assert "  Crypto profile cnsa2, for the stored keys counted above: does not meet" in texts
    for kind, name in expected:
        assert "    not accepted: %s (%s): %d" % (name, kind, expected[(kind, name)]) in texts
    assert "  " + inv.LIMITS in texts


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_each_family_is_judged_by_where_its_algorithm_stands_in_cnsa(family):
    good, bad = FAMILIES[family]
    assert inv.standing(good) == "2.0" and inv.suite_meets(_suite(good), "cnsa2") is True
    if bad is not None:
        assert inv.standing(bad) in ("1.0", "outside") and inv.suite_meets(_suite(bad), "cnsa2") is False
        assert inv.suite_meets(_suite(good, bad), "cnsa2") is False


def test_sha256_falls_short_sha384_with_aes256gcm_meets_and_p384_is_told_from_p256():
    assert inv.suite_meets(_suite("SHA-256"), "cnsa2") is False
    assert inv.suite_meets(_suite("SHA-384", "AES-256-GCM"), "cnsa2") is True
    # Neither curve is CNSA 2.0; P-384 is CNSA 1.0, P-256 is in neither, and the statement says which.
    assert (inv.standing("ECDH P-384"), inv.standing("ECDSA P-384 with SHA-384")) == ("1.0", "1.0")
    assert inv.standing("ECDSA P-256 with SHA-256") == "outside"
    assert inv.suite_meets(_suite("ECDH P-384", "AES-256-GCM"), "cnsa2") is False
    assert inv.STANDING["1.0"] != inv.STANDING["outside"]


def test_a_suite_added_to_the_registry_is_judged_with_no_change_to_the_code(database):
    registry = _with(DUMMY, DUMMY_CNSA)
    alone = inv.answer(_in_use(registry, {DUMMY_CNSA["name"]}), {}, registry, profile="cnsa2")["profile"]
    assert alone["verdict"] == inv.MEETS and _judged(alone) == {("wrap-direct", DUMMY_CNSA["name"]): 3}
    both = inv.answer(_in_use(registry, {DUMMY["name"], DUMMY_CNSA["name"]}), {}, registry, profile="cnsa2")["profile"]
    assert both["verdict"] == inv.SHORT
    assert [(r["suite"], r["count"]) for r in both["short_of"]] == [(DUMMY["name"], 3)]
    seeded = _answer(database(seed(Seeds(registry))), registry)
    judged = inv.profile_verdict(seeded, "cnsa2", registry)
    [direct] = [u for u in judged["uses"] if u["kind"] == "wrap-direct"]
    assert {"suite": DUMMY_CNSA["name"], "count": 1, "meets": True} == {
        k: v for k, v in next(s for s in direct["suites"] if s["suite"] == DUMMY_CNSA["name"]).items()
        if k != "components"}


def test_a_value_counted_as_unknown_makes_the_verdict_cannot_tell_never_meets():
    registry = _with(DUMMY_CNSA)
    [index_store] = [s for s in st.STORES if s.table == "vault_member_index_keys"]
    # Each store of more than one kind: the member keys', a note's own key or a copy's, and the version-3 wraps'.
    shared_stores = [s for s in st.STORES if len(s.kinds) > 1]
    assert {(s.table, s.column) for s in shared_stores} == {("vault_member_keys", "encrypted_dek"),
                                                            ("notes", "sealed_key"), ("key_wraps", "blob")}
    cases = [(index_store, "default", _in_use())]
    cases += [(shared, "default", _in_use()) for shared in shared_stores]
    cases += [(shared, "cnsa2", _in_use(registry, {DUMMY_CNSA["name"]})) for shared in shared_stores]
    for store, profile, observed in cases:
        clean = inv.answer(observed, {}, registry, profile=profile)["profile"]
        assert clean["verdict"] == inv.MEETS, profile
        verdict = inv.answer(observed + [(store, inv.UNKNOWN, 1)], {}, registry, profile=profile)["profile"]
        assert (verdict["verdict"], verdict["unknown"]) == (inv.CANNOT_TELL, 1), (store.table, profile)
        lines = dv.crypto_inventory_lines({"profile": verdict})
        assert ("    unknown (no suite of this registry), so it cannot tell: 1", "yellow") in lines
    # A suite with an algorithm no rule covers, a profile not read, and counts not read cannot tell either.
    assert inv.suite_meets(_suite("A-KEM-NOBODY-RULED-ON", "AES-256-GCM"), "cnsa2") is None
    assert inv.answer(_in_use(), {}, profile=inv.PROFILE_NOT_READ)["profile"]["verdict"] == inv.CANNOT_TELL
    assert inv.answer([], {}, profile=inv.PROFILE_NOT_READ)["profile"]["verdict"] == inv.CANNOT_TELL
    gone = inv.answer([], {}, unavailable=inv.READ_FAILED, profile="default")["profile"]
    assert (gone["verdict"], gone["uses"]) == (inv.CANNOT_TELL, [])


def test_the_profile_adds_to_the_answer_and_its_text_and_changes_nothing_already_there(database):
    with database(seed(Seeds()))() as db:
        rows = inv.read(db)
    report = inv.providers()
    plain = inv.answer(rows, report)
    for profile in ("default", "cnsa2"):
        judged = inv.answer(rows, report, profile=profile)
        assert set(judged) - set(plain) == {"profile"} and {k: judged[k] for k in plain} == plain
        before, after = dv.crypto_inventory_lines(plain), dv.crypto_inventory_lines(judged)
        assert after[:len(before)] == before and len(after) > len(before)
    assert "profile" not in inv.answer(rows, report)


def test_the_profile_in_force_is_read_from_the_settings_registry(monkeypatch):
    from app.core import settings_registry

    assert inv.read_profile() == "default"
    monkeypatch.setattr(settings_registry, "resolve", lambda key: {"crypto_profile": "cnsa2"}[key])
    assert inv.read_profile() == "cnsa2"
    monkeypatch.setattr(settings_registry, "resolve", lambda key: 1 / 0)
    assert inv.read_profile() == inv.PROFILE_NOT_READ


# Product files: the server's code, the web app and the host tool.
PRODUCT_SUFFIXES = (".py", ".js", ".html", ".css", ".json", ".txt", ".md", ".svg")
CLAIMS = ("cnsa 2.0 compliant", "cnsa compliant", "cnsa-compliant", "cnsa certified", "meets cnsa", "military-grade",
          "military grade", "approved for classified", "already uses every")
# Where CNSA may be named: the inventory, the profile setting (its label and help only), the design document, and
# the security policy, where it says what the vault does not claim.
NAMED_IN = {"app/core/crypto_inventory.py", "app/core/crypto_policy.py", "docs/design/vault-crypto-suite-registry.md",
            ".github/SECURITY.md"}


def _product_files():
    """The server's code, the web app, the host tool, and what operators read: .env.example, the README, the
    security policy and the documents."""
    for name in ("dockvault.py", ".env.example", "README.md", ".github/SECURITY.md"):
        if (ROOT / name).is_file():
            yield ROOT / name
    for top in ("app", "static", "docs"):
        for path in sorted((ROOT / top).rglob("*")):
            if path.is_file() and path.suffix in PRODUCT_SUFFIXES and "__pycache__" not in path.parts:
                yield path


def test_cnsa_is_named_only_by_the_inventory_and_the_profile_setting_and_nothing_claims_the_product_meets_it():
    from app.core import settings_registry

    named, claims = {}, []
    for path in _product_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(ROOT).as_posix()
        if "CNSA" in text:
            named[rel] = text.count("CNSA")
        claims += ["%s: %s" % (rel, c) for c in CLAIMS if c in text.lower()]
    spec = settings_registry.spec_for("crypto_profile")
    assert set(named) <= NAMED_IN, named
    # In the policy module, only the profile setting's own label and help name it.
    assert named.get("app/core/crypto_policy.py", 0) == (spec.label + spec.help).count("CNSA")
    assert not claims, claims
    for profile in ("default", "cnsa2"):
        verdict = inv.answer(_in_use(), {}, profile=profile)["profile"]
        said = " ".join(verdict["statement"] + [verdict["limits"]]).lower()
        assert not [c for c in CLAIMS if c in said]
        assert "has not been validated or approved for national-security systems" in said


def test_the_scan_for_cnsa_sees_a_product_file():
    files = {p.relative_to(ROOT).as_posix() for p in _product_files()}
    assert {"dockvault.py", "static/index.html", "app/core/crypto_inventory.py", ".env.example", "README.md",
            ".github/SECURITY.md", "docs/crypto-suites.json", "docs/design/vault-crypto-suite-registry.md"} <= files


# Where each component algorithm stands, row by row: a change to any row is a change to this test.
CNSA_PINNED = {
    "AES-256-GCM": "2.0", "AES-256 key wrap": "2.0", "SHA-384": "2.0", "SHA-512": "2.0", "HKDF-SHA384": "2.0",
    "HKDF-SHA512": "2.0", "HMAC-SHA384": "2.0", "HMAC-SHA512": "2.0", "PBKDF2-HMAC-SHA384": "2.0",
    "PBKDF2-HMAC-SHA512": "2.0", "ML-KEM-1024": "2.0", "MLKEM1024-P384": "2.0", "ML-DSA-87": "2.0",
    "ECDH P-384": "1.0", "ECDSA P-384 with SHA-384": "1.0",
    "SHA-256": "outside", "HKDF-SHA256": "outside", "HMAC-SHA256": "outside", "HMAC-SHA1": "outside",
    "PBKDF2-HMAC-SHA256": "outside", "Argon2id": "outside", "Fernet (AES-128-CBC with HMAC-SHA256)": "outside",
    "ECDSA P-256 with SHA-256": "outside", "Ed25519": "outside", "RSASSA-PKCS1-v1_5 with SHA-256": "outside",
    "RSASSA-PSS with SHA-256": "outside", "ML-KEM-768": "outside", "ML-KEM-768 with X25519": "outside",
    "ML-DSA-65": "outside", "ML-DSA-65 with ECDSA P-384": "outside", "HQC": "outside", "FN-DSA": "outside",
    "SLH-DSA": "outside", "ECDH P-256": "outside", "AES-128-GCM": "outside",
}


def test_where_each_algorithm_stands_is_pinned_row_by_row_and_every_registry_algorithm_has_a_row():
    assert inv.CNSA == CNSA_PINNED
    algs = {c.alg for s in REG.suites for c in s.components}
    assert algs - set(inv.CNSA) == {NAMED_KDF}


def test_a_use_whose_store_holds_other_kinds_cannot_tell_while_that_store_holds_unknown_values():
    shared_stores = [s for s in st.STORES if len(s.kinds) > 1]
    assert len(shared_stores) == 3
    for shared in shared_stores:
        suite = next(x for x in REG.of_kind(shared.kinds[0]) if x.usable)
        observed = [(shared, suite.name, 5), (shared, inv.UNKNOWN, 3)]
        verdict = inv.answer(observed, {}, profile="default")["profile"]
        uses = {u["kind"]: u for u in verdict["uses"]}
        assert set(shared.kinds) <= set(uses)
        for kind in shared.kinds:
            assert (uses[kind]["verdict"], uses[kind]["unknown"], uses[kind]["possibly_unknown"]) == (
                inv.CANNOT_TELL, 0, 3), kind
        assert verdict["verdict"] == inv.CANNOT_TELL
        clean = inv.answer(observed[:1], {}, profile="default")["profile"]
        assert {u["kind"]: u["verdict"] for u in clean["uses"]} == {shared.kinds[0]: inv.MEETS}


def test_with_nothing_stored_the_verdict_says_so_never_meets_and_names_what_new_keys_are_written_with():
    for profile in ("default", "cnsa2"):
        verdict = inv.answer([], {}, profile=profile)["profile"]
        assert (verdict["verdict"], verdict["uses"]) == (inv.NOTHING, []), profile
        lines = dv.crypto_inventory_lines(inv.answer([], {}, profile=profile))
        assert ("  Crypto profile %s, for the stored keys counted above: %s" % (profile, inv.NOTHING), "yellow") \
            in lines
    cnsa = inv.answer([], {}, profile="cnsa2")["profile"]
    short = [r for r in cnsa["new_keys"] if r["meets"] is False]
    assert short and {(r["kind"], r["suite"]) for r in short} == {
        (k, x.name) for k in {r["kind"] for r in cnsa["new_keys"]} for x in REG.preferred(k)
        if not {c.alg for c in x.components} <= CNSA2_ALGS}
    lines = dv.crypto_inventory_lines(inv.answer([], {}, profile="cnsa2"))
    for r in short:
        assert ("    new keys are written with %s (%s), which it does not accept" % (r["suite"], r["kind"]),
                "yellow") in lines
    default = inv.answer([], {}, profile="default")["profile"]
    assert default["new_keys"] and all(r["meets"] is True for r in default["new_keys"])
