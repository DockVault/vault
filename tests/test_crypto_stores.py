"""The list of stored wraps (app/core/crypto_stores.py) is whole, and each entry agrees with the registry and the code.

Code that must reach every stored wrap, a count by suite or a change of suite, will read that list instead of
knowing the tables. A list that misses a column would leave that column's wraps out of the count and out of the
change, and nothing would say so. So:

- a written rule marks every model column that may hold wrapped material, by its name; each one it marks is a
  store, a store's label column, or named in ``NOT_STORES`` with what it holds instead;
- every kind named is a registry kind, and every wrap kind and the envelope kind has a store;
- every label the code writes into a store is a registry label of one of the store's kinds, as
  ``key_wrap_algorithms`` classifies it; and every purpose byte is the one the registry gives the store's kind,
  the one the server checks where it checks one.
"""

from __future__ import annotations

import ast
import base64
import os
import re
from pathlib import Path

import pytest
from sqlalchemy import JSON, Column, DateTime, Integer, LargeBinary, MetaData, String, Table, Text

from app.core import crypto_stores, key_wrap_algorithms, models
from app.core.crypto_stores import CLIENT, HEADER, LABEL, NOT_STORES, SERVER, STORES, SUITE_ID
from app.core.crypto_suites import REGISTRY

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"

# ---------------------------------------------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------------------------------------------

# A column can hold wrapped material when it holds text, bytes or JSON (Text is a String; JSONB is a JSON).
_HOLDS_A_VALUE = (String, LargeBinary, JSON)
# The names the models give such columns: a value sealed or encrypted (``*_enc``, ``enc_*``, ``encrypted_*``), wrapped,
# an envelope, sealed, a private key, or a blob (a name ending in ``blob``; ``blob_id`` is an id).
_NAME_RULE = re.compile(r"_enc|^enc_|encrypted_|wrap|envelope|seal|private_key|blob$")
# Key blobs whose names say none of that: the per-epoch team wraps and the unused placeholder beside them (JSON).
_KEY_BLOBS = {("vaults", "team_key"), ("vaults", "member_keys")}
# Columns that hold a sealed value under a name that does not say so.
_SEALED_UNDER_A_PLAIN_NAME = {
    ("notes", "title"), ("notes", "body"), ("note_public_links", "title_snapshot"),
    ("note_public_links", "body_snapshot"), ("email_profiles", "smtp_password"),
    ("calendar_events", "list_text"), ("calendar_events", "list_key"),
    ("held_calendar_events", "list_text"), ("held_calendar_events", "list_key"),
}

# The kinds whose suites protect a key: every wrap kind, the envelope, and a Standard vault's sealed key.
_KEY_KINDS = frozenset(k.name for k in REGISTRY.kinds if k.name.startswith("wrap-")) | {"envelope", "vault-key-seal"}


def _model_tables():
    tables = list(models.Base.metadata.tables.values()) + list(models.KeptBase.metadata.tables.values())
    assert len(tables) > 50  # the whole model, not a partial import
    return tables


def _marked(tables):
    """(table, column) of every column the rule marks as one that may hold wrapped material."""
    out = set()
    for table in tables:
        for column in table.columns:
            where = (table.name, column.name)
            if where in _KEY_BLOBS | _SEALED_UNDER_A_PLAIN_NAME or (
                    isinstance(column.type, _HOLDS_A_VALUE) and _NAME_RULE.search(column.name)):
                out.add(where)
    return out


def _accounted():
    named = {(s.table, s.column) for s in STORES}
    named |= {(s.table, s.label_column) for s in STORES if s.label_column}
    named |= {(n.table, n.column) for n in NOT_STORES}
    return named


def _unaccounted(tables):
    return sorted(_marked(tables) - _accounted())


def _labels_of(store):
    return frozenset().union(*(REGISTRY.labels(kind) for kind in store.kinds))


def _store(table, column):
    found = [s for s in STORES if (s.table, s.column) == (table, column)]
    assert len(found) == 1, (table, column)
    return found[0]


# ---------------------------------------------------------------------------------------------------------------
# The list is whole
# ---------------------------------------------------------------------------------------------------------------

def test_every_column_the_rule_marks_is_a_store_or_is_named_as_not_one():
    tables = _model_tables()
    assert len(_marked(tables)) >= 35  # the rule reaches the models, not an empty set
    missing = _unaccounted(tables)
    assert not missing, (
        "a column that may hold wrapped material is not in app/core/crypto_stores.py: add it to STORES with the "
        f"registry kind it holds and how its suite is told, or to NOT_STORES with what it holds: {missing}")


# A column whose name starts with blob but ends in _id, which the rule leaves out. Spelled in two parts: the scan of
# tests/test_zk_fixture_bodies.py reads every literal of that name as an upload's attempt token.
ID_NAMED_AFTER_A_BLOB = "blob" + "_id"


def test_the_rule_marks_a_new_column_named_like_wrapped_material():
    """The check above is only as good as the rule: a new column with such a name, on a new table or on one the
    list already knows, is reported; a column that cannot hold a value, or is named otherwise, is not."""
    metadata = MetaData()
    tables = [
        Table("example_rows", metadata, Column("foo_enc", Text), Column("enc_foo", Text),
              Column("wrapped_secret", Text),
              Column("sealed_blob", LargeBinary), Column("recovery_envelope", JSON), Column("blob", Text),
              Column("key_blob", Text), Column(ID_NAMED_AFTER_A_BLOB, String(32)),
              Column("note", Text), Column("encrypted_at", DateTime), Column("wrap_count", Integer)),
        Table("vault_member_keys", metadata, Column("encrypted_dek", Text), Column("wrapping_algorithm", String(50)),
              Column("foo_enc", Text)),
    ]
    assert _unaccounted(tables) == [
        ("example_rows", "blob"), ("example_rows", "enc_foo"), ("example_rows", "foo_enc"),
        ("example_rows", "key_blob"), ("example_rows", "recovery_envelope"), ("example_rows", "sealed_blob"),
        ("example_rows", "wrapped_secret"), ("vault_member_keys", "foo_enc"),
    ]


def test_every_column_the_list_names_is_in_the_models_and_nothing_in_it_is_stale():
    tables = _model_tables()
    columns = {(t.name, c.name): c for t in tables for c in t.columns}
    marked = _marked(tables)
    for s in STORES:
        assert (s.table, s.column) in columns, f"no column {s.table}.{s.column}"
        assert isinstance(columns[(s.table, s.column)].type, _HOLDS_A_VALUE), (s.table, s.column)
        if s.label_column:
            assert (s.table, s.label_column) in columns, f"no label column {s.table}.{s.label_column}"
    for n in NOT_STORES:
        assert (n.table, n.column) in columns, f"no column {n.table}.{n.column}"
        assert (n.table, n.column) in marked, f"{n.table}.{n.column} is in NOT_STORES and the rule does not mark it"
    entries = [(s.table, s.column) for s in STORES] + [(n.table, n.column) for n in NOT_STORES]
    assert len(entries) == len(set(entries)), "a column is named twice"


def _callees(node):
    return {ast.unparse(call.func).split(".")[-1] for call in ast.walk(node) if isinstance(call, ast.Call)}


def _sealing_functions(sources):
    """The names of the functions that seal text or a secret (app/core/security.py encrypt_*), and of those that
    return what one of them gave."""
    seals = {"encrypt_secret", "encrypt_object_field", "encrypt_note_field", "encrypt_case_field", "encrypt_chat_field"}
    functions = [node for _path, tree in sources for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    assert len(seals & {f.name for f in functions}) >= 4
    for _ in range(3):
        for function in functions:
            if any(isinstance(node, ast.Return) and isinstance(node.value, (ast.Call, ast.IfExp))
                   and _callees(node.value) & seals for node in ast.walk(function)):
                seals.add(function.name)
    return seals


def test_every_column_the_code_seals_a_value_into_is_one_the_rule_marks():
    """The rule goes by names, and the columns of the chats had one it did not know. Read here from the code: the
    column a sealing function's answer is put into, on a row or as the row is made."""
    sources = [(path, ast.parse(source)) for path, source in _app_sources()]
    seals = _sealing_functions(sources)
    tables = _model_tables()
    marked = {column for _table, column in _marked(tables)}
    columns = {c.name for t in tables for c in t.columns}
    sealed = set()
    for _path, tree in sources:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and _callees(node.value) & seals:
                sealed |= {target.attr for target in node.targets if isinstance(target, ast.Attribute)}
            if isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] in _model_classes():
                sealed |= {k.arg for k in node.keywords if k.arg and _callees(k.value) & seals}
    assert {"enc_title", "enc_body", "enc_meta", "enc_name", "client_secret_enc"} <= sealed, "the reading finds them"
    assert not (sealed & columns) - marked, (
        "a sealed value goes into a column the rule does not mark: add it to _SEALED_UNDER_A_PLAIN_NAME, and to "
        f"NOT_STORES in app/core/crypto_stores.py: {sorted((sealed & columns) - marked)}")


def test_the_rule_marks_every_store():
    """The rule reaches every store the list knows, so it is the rule that finds the next one."""
    marked = _marked(_model_tables())
    unmarked = [(s.table, s.column) for s in STORES if (s.table, s.column) not in marked]
    assert not unmarked, f"the rule does not mark these stores: {unmarked}"


def test_every_kind_named_is_a_registry_kind():
    kinds = {k.name for k in REGISTRY.kinds}
    for s in STORES:
        assert s.kinds and len(set(s.kinds)) == len(s.kinds), (s.table, s.column)
        for kind in s.kinds:
            assert kind in kinds, f"{s.table}.{s.column} names {kind!r}, which is not a registry kind"
        assert s.told_by in (LABEL, HEADER, SUITE_ID) and s.made_by in (CLIENT, SERVER), (s.table, s.column)
    for n in NOT_STORES:
        assert n.kind is None or n.kind in kinds, f"{n.table}.{n.column} names {n.kind!r}, not a registry kind"
        assert n.about, (n.table, n.column)


def test_every_wrap_kind_has_a_store_and_every_store_holds_a_wrap():
    usable = {k for k in _KEY_KINDS if any(s.usable for s in REGISTRY.of_kind(k))}
    assert {"wrap-direct", "wrap-team", "wrap-teampriv", "wrap-index", "wrap-linktoken", "envelope"} <= usable
    without = sorted(k for k in usable if not crypto_stores.stores_of_kind(k))
    assert without == [], \
        f"registry kinds that protect a key with no store in app/core/crypto_stores.py: {without}"
    for s in STORES:
        assert set(s.kinds) <= _KEY_KINDS, f"{s.table}.{s.column} holds {s.kinds}, which protect no key"
    for n in NOT_STORES:
        assert n.kind not in _KEY_KINDS, f"{n.table}.{n.column} holds a {n.kind} and so is a store"


# ---------------------------------------------------------------------------------------------------------------
# How each store tells its suite
# ---------------------------------------------------------------------------------------------------------------

def test_a_label_store_reads_the_labels_its_kinds_write_into_its_label_column():
    label_stores = [s for s in STORES if s.told_by == LABEL]
    assert len(label_stores) >= 4
    for s in label_stores:
        assert s.label_column and s.purpose is None and s.version_member is None, (s.table, s.column)
        for kind in s.kinds:
            labelled = [x for x in REGISTRY.of_kind(kind) if x.label is not None]
            assert labelled, f"{s.table}.{s.column} is told by a label, and {kind} has none"
            for suite in labelled:
                assert s.label_column in suite.label_field, (suite.name, suite.label_field, s.label_column)
                assert s.label_member is None or s.label_member in suite.label_field, (suite.name, s.label_member)
    # One label column, one label per suite: a label never names two of a store's kinds.
    for s in label_stores:
        assert sum(len(REGISTRY.labels(kind)) for kind in s.kinds) == len(_labels_of(s)), (s.table, s.column)


def test_the_member_key_stores_accept_what_key_wrap_algorithms_accepts():
    kwa = key_wrap_algorithms
    assert _labels_of(_store("vault_member_keys", "encrypted_dek")) == kwa.DIRECT_DEK_ALGOS | kwa.TEAMPRIV_ALGOS
    assert _labels_of(_store("vault_member_index_keys", "encrypted_index_key")) == kwa.NAME_INDEX_ALGOS
    as_kind = {"direct": "wrap-direct", "teampriv": "wrap-teampriv", "name_index": "wrap-index"}
    for label in kwa.ALL_KNOWN_ALGOS:
        assert as_kind[kwa.classify(label)] == REGISTRY.by_label(label).kind, label


def test_a_header_store_names_the_purpose_or_version_member_its_kind_has_in_the_registry():
    header_stores = [s for s in STORES if s.told_by == HEADER]
    assert len(header_stores) >= 6
    for s in header_stores:
        assert s.label_column is None and s.label_member is None, (s.table, s.column)
        assert (s.purpose is None) != (s.version_member is None), (s.table, s.column)
        given = (s.purpose, *s.more_purposes) if len(s.kinds) > 1 and s.purpose is not None else [s.purpose] * len(s.kinds)
        assert len(set(given)) == len(given) == len(s.kinds), "a column of two kinds has nothing else that tells them"
        for kind, purpose in zip(s.kinds, given):
            suites = REGISTRY.of_kind(kind)
            assert all(x.label is None for x in suites), f"{kind} has labels; {s.table}.{s.column} should read one"
            usable = [x for x in suites if x.usable]
            if s.purpose is not None:
                purposes = {x.params["purpose"] for x in usable if "purpose" in x.params}
                assert purposes == {purpose}, (s.table, s.column, kind, purposes)
            else:
                assert any(isinstance(x.params.get("version"), int) for x in usable), (s.table, s.column, kind)


def test_a_suite_id_store_names_its_suite_by_an_integer_column_of_its_row():
    """The version-3 wraps name their suite by its registry id (design of the hybrid wraps, section 3.3): the store
    is key_wraps.blob, its id column an integer of the same row, and its kinds the five kinds the table's own check
    takes. Mutation: the store gone, its id column or one of its kinds changed: caught."""
    id_stores = [s for s in STORES if s.told_by == SUITE_ID]
    assert [(s.table, s.column, s.id_column) for s in id_stores] == [("key_wraps", "blob", "wrap_suite_id")]
    (s,) = id_stores
    table = models.Base.metadata.tables[s.table]
    assert isinstance(table.c[s.id_column].type, Integer) and not table.c[s.id_column].nullable
    assert s.label_column is None and s.label_member is None and s.purpose is None and s.version_member is None
    assert s.made_by == CLIENT and s.min_version == 3
    # The suites its rows may name are the version-3 wraps: label-less, header version 3.
    held = {x.name for kind in s.kinds for x in REGISTRY.of_kind(kind) if crypto_stores.id_store_holds(s, x)}
    assert held == {name for name in REGISTRY.wrap_level("mlkem1024-p384-v3").suites
                    if REGISTRY.by_name(name).params["version"] == 3}
    (kinds,) = [str(c.sqltext) for c in table.constraints if getattr(c, "name", None) == "ck_key_wrap_kind"]
    in_table = set(re.findall(r"'([a-z]+)'", kinds))
    assert {"wrap-" + k for k in in_table} == set(s.kinds)
    for kind in s.kinds:
        assert any(x.usable and x.label is None for x in REGISTRY.of_kind(kind)), kind
    assert all(x.id_column is None for x in STORES if x.told_by != SUITE_ID)


def _container(purpose):
    body = b"DVZ2" + bytes([0x02, purpose, 0x00, 0x00]) + os.urandom(97) + os.urandom(12) + os.urandom(17)
    return base64.b64encode(body).decode()


def test_the_server_checks_the_purpose_the_list_names():
    from app.services import zk_key_proof

    proof = _store("vault_key_proofs", "sealed_private_key")
    assert zk_key_proof.SEALED_KEY_HEADER == b"DVZ2" + bytes([0x02, proof.purpose, 0x00, 0x00])

    import _bare_api_env
    _bare_api_env.set_bare_api_env()
    import app.api.api_server as api

    links = [s for s in STORES if s.column == "token_enc"]
    assert len(links) == 3
    every_purpose = {x.params["purpose"] for x in REGISTRY.suites if x.usable and "purpose" in x.params}
    for s in links:
        assert api._valid_link_token_copy(_container(s.purpose)), (s.table, s.purpose)
        for other in sorted(every_purpose - {s.purpose}):
            assert not api._valid_link_token_copy(_container(other)), (s.table, other)


# ---------------------------------------------------------------------------------------------------------------
# The labels the code writes
# ---------------------------------------------------------------------------------------------------------------

_KWA_MODULE = "app.core.key_wrap_algorithms"


def _imports(tree):
    """Each name a source imports from an application module, and where from: (module, name)."""
    return {a.asname or a.name: (n.module, a.name) for n in ast.walk(tree)
            if isinstance(n, ast.ImportFrom) and n.level == 0 and (n.module or "").startswith("app.")
            for a in n.names}


def _imported_label(module, name, depth=0):
    """The label constant ``name`` of ``module`` is, followed through the modules that pass it on, when it is one
    of key_wrap_algorithms; None otherwise."""
    if module == _KWA_MODULE:
        value = getattr(key_wrap_algorithms, name, None)
        return value if isinstance(value, str) else None
    path = ROOT.joinpath(*module.split(".")).with_suffix(".py")
    if depth > 4 or not path.is_file():
        return None
    source = _imports(ast.parse(path.read_text(encoding="utf-8")))
    return _imported_label(*source[name], depth + 1) if name in source else None


def _model_classes():
    """Each model class name and its table."""
    return {name: obj.__tablename__ for name, obj in vars(models).items()
            if isinstance(obj, type) and isinstance(getattr(obj, "__tablename__", None), str)}


def _assigned(scope, name):
    """The values ``name`` is given in ``scope``; None for one this reading cannot follow."""
    out = []
    for node in ast.walk(scope):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == name:
                out.append(node.value)
            elif isinstance(target, ast.Tuple) and any(isinstance(t, ast.Name) and t.id == name for t in target.elts):
                if isinstance(node.value, ast.Tuple) and len(node.value.elts) == len(target.elts):
                    out.extend(v for t, v in zip(target.elts, node.value.elts)
                               if isinstance(t, ast.Name) and t.id == name)
                else:
                    out.append(None)
    return out


class _LabelWrites(ast.NodeVisitor):
    """Every write of the column ``column`` of the model classes ``classes`` in one source file: a keyword at a
    construction, an attribute assignment, or a key of the dict an ``update()`` is given; each with the labels it
    can write, followed through the constants of key_wrap_algorithms and local names."""

    def __init__(self, tree, classes, column):
        self.tree, self.classes, self.column = tree, classes, column
        self.imports = _imports(tree)
        self.scopes = [tree]
        self.writes = []       # (table, label, line)
        self.unresolved = []   # line

    def visit_FunctionDef(self, node):
        self.scopes.append(node)
        self.generic_visit(node)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        if name in self.classes:
            for keyword in node.keywords:
                if keyword.arg == self.column:
                    self._record(self.classes[name], keyword.value, keyword.value.lineno)
        if name == "update" and node.args and isinstance(node.args[0], ast.Dict):
            for key, value in zip(node.args[0].keys, node.args[0].values):
                table = self._column_table(key)
                if table is not None:
                    self._record(table, value, key.lineno)
        self.generic_visit(node)

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Attribute) and target.attr == self.column:
                self._record(self._model_table(target.value), node.value, target.lineno)
        self.generic_visit(node)

    def _record(self, table, value, line):
        labels = self._labels(value, set())
        if table is None or labels is None:
            self.unresolved.append(line)
            return
        self.writes.extend((table, label, line) for label in labels)

    def _column_table(self, node):
        if isinstance(node, ast.Attribute) and node.attr == self.column and isinstance(node.value, ast.Name):
            return self.classes.get(node.value.id)
        if isinstance(node, ast.Name):
            tables = {self._column_table(v) for v in _assigned(self.scopes[-1], node.id) if v is not None}
            tables.discard(None)
            return tables.pop() if len(tables) == 1 else None
        return None

    def _model_table(self, node):
        """The table of the row ``node`` names: the one model class in what it was assigned from, or, where that
        names none itself (a row taken out of a dict that was read before), in what those names were assigned from."""
        values, seen = [node], set()
        while values:
            names = {n.id for v in values if v is not None for n in ast.walk(v) if isinstance(n, ast.Name)}
            tables = {self.classes[n] for n in names if n in self.classes}
            if tables:
                return tables.pop() if len(tables) == 1 else None
            values = [v for n in sorted(names - seen) for v in _assigned(self.scopes[-1], n)]
            seen |= names
        return None

    def _labels(self, node, seen):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {node.value}
        if isinstance(node, ast.IfExp):
            a, b = self._labels(node.body, seen), self._labels(node.orelse, seen)
            return None if a is None or b is None else a | b
        if isinstance(node, ast.Name):
            if node.id in self.imports:
                label = _imported_label(*self.imports[node.id])
                return None if label is None else {label}
            if node.id in seen:
                return None
            values = _assigned(self.scopes[-1], node.id)
            if not values or None in values:
                return None
            out = set()
            for value in values:
                labels = self._labels(value, seen | {node.id})
                if labels is None:
                    return None
                out |= labels
            return out
        return None


def _app_sources():
    for path in sorted(APP.rglob("*.py")):
        yield path, path.read_text(encoding="utf-8")


def _label_writes(column, tables):
    classes = {name: table for name, table in _model_classes().items() if table in tables}
    assert set(classes.values()) == set(tables), tables
    writes, unresolved = [], []
    for path, source in _app_sources():
        if column not in source:
            continue
        reader = _LabelWrites(ast.parse(source), classes, column)
        reader.visit(reader.tree)
        where = path.relative_to(ROOT).as_posix()
        writes.extend((table, label, f"{where}:{line}") for table, label, line in reader.writes)
        unresolved.extend(f"{where}:{line}" for line in reader.unresolved)
    return writes, unresolved


# The name-index table's column default is the one it was copied from, a direct-wrap label. No row takes it now:
# every construction names its label (tests/test_key_wrap_algorithm_generations.py), and rows from before the
# label existed are relabelled at start (app/core/name_index_label_migration.py), which rewrites every label that
# is not a name-index one.
_STALE_DEFAULTS = {("vault_member_index_keys", "wrapping_algorithm"): key_wrap_algorithms.DIRECT_DEK_ALGO_LEGACY}


def test_every_label_the_code_writes_into_a_store_is_a_label_of_one_of_its_kinds():
    kwa = key_wrap_algorithms
    as_kind = {"direct": "wrap-direct", "teampriv": "wrap-teampriv", "name_index": "wrap-index"}
    stores = {s.table: s for s in STORES if s.told_by == LABEL and s.label_column == "wrapping_algorithm"}
    assert set(stores) == {"vault_member_keys", "vault_member_index_keys"}

    writes, unresolved = _label_writes("wrapping_algorithm", set(stores))
    assert not unresolved, f"a write of wrapping_algorithm whose table or label this test cannot tell: {unresolved}"
    found = {table: {label for t, label, _ in writes if t == table} for table in stores}
    assert {kwa.DIRECT_DEK_ALGO, kwa.TEAMPRIV_ALGO} <= found["vault_member_keys"], found
    assert kwa.NAME_INDEX_ALGO in found["vault_member_index_keys"], found
    assert len(writes) >= 8, writes

    wrong = []
    for table, label, where in writes:
        suite, kinds = REGISTRY.by_label(label), stores[table].kinds
        if suite is None or suite.kind not in kinds or as_kind.get(kwa.classify(label)) != suite.kind:
            wrong.append(f"{where}: {label!r} into {table}, which holds {kinds}")
    assert not wrong, "labels written into a store that are not labels of its kinds:\n  " + "\n  ".join(wrong)

    for table, s in stores.items():
        default = models.Base.metadata.tables[table].c[s.label_column].default.arg
        if (table, s.label_column) in _STALE_DEFAULTS:
            assert default == _STALE_DEFAULTS[(table, s.label_column)] and default not in _labels_of(s)
        else:
            assert REGISTRY.by_label(default).kind in s.kinds, (table, default)


@pytest.mark.parametrize("taken, table", [
    ("row = db.query(Index).first()", "index_rows"),
    ("stored = {r.id: r for r in db.query(Index).all()}\n    row = stored.get(uid)", "index_rows"),
    ("stored = db.query(Index).all() + db.query(Member).all()\n    row = stored[0]", None),
    ("stored = read(db)\n    row = stored.get(uid)", None),
    ("row = row", None),
])
def test_the_reading_tells_the_table_of_a_row_from_where_it_was_taken(taken, table):
    source = f"def f(db, uid):\n    {taken}\n    row.label = 'x'\n"
    reader = _LabelWrites(ast.parse(source), {"Index": "index_rows", "Member": "member_rows"}, "label")
    reader.visit(reader.tree)
    line = source.count("\n")
    assert (reader.writes, reader.unresolved) == (([(table, "x", line)], []) if table else ([], [line]))


def test_the_reading_sees_every_write_of_the_label_column_in_the_text():
    """Each line that assigns wrapping_algorithm, as plain text finds it, is a write the reading above followed,
    so a write through some other call shape cannot pass unread."""
    writes, unresolved = _label_writes("wrapping_algorithm", {"vault_member_keys", "vault_member_index_keys"})
    seen = {where for _, _, where in writes} | set(unresolved)
    textual = []
    for path, source in _app_sources():
        if path.name == "models.py":
            continue
        for number, line in enumerate(source.splitlines(), 1):
            if not line.strip().startswith("#") and re.search(r"\bwrapping_algorithm\s*=(?!=)", line):
                textual.append(f"{path.relative_to(ROOT).as_posix()}:{number}")
    assert len(textual) >= 7, textual
    unread = sorted(set(textual) - seen)
    assert not unread, f"writes of wrapping_algorithm the reading did not follow: {unread}"


def test_no_sql_text_writes_a_wrap_label():
    """The writes above are found in Python; a label written through SQL text would not be."""
    sql = re.compile(r"\bset\b[^;]*\bwrapping_algorithm\b|\binsert\s+into\s+vault_member", re.IGNORECASE)
    offenders = []
    for path, source in _app_sources():
        tree = ast.parse(source)
        docstrings = {id(n.value) for n in ast.walk(tree)
                      if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
        for node in ast.walk(tree):
            if (isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
                    and sql.search(node.value)):
                offenders.append(f"{path.relative_to(ROOT).as_posix()}:{node.lineno}")
    assert not offenders, offenders


def _texts(node):
    """The text constants ``node`` can be: itself, either branch of a conditional, or the default of a ``get``.
    A value read from elsewhere (``result['method']``) names none."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.IfExp):
        return _texts(node.body) | _texts(node.orelse)
    if isinstance(node, ast.BoolOp):
        return set().union(*(_texts(v) for v in node.values))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
        return _texts(node.args[1]) if len(node.args) == 2 else set()
    return set()


def _is_method(node):
    return isinstance(node, ast.Constant) and node.value == "method"


def _method_literals(source):
    """The text constants a source gives the ``method`` of a vault key's seal: as a dict member, as an item
    assignment, and as the default of a ``get('method', ...)``."""
    out = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Dict):
            out |= set().union(*(_texts(v) for k, v in zip(node.keys, node.values) if _is_method(k)))
        elif isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Subscript) and _is_method(t.slice) for t in node.targets):
                out |= _texts(node.value)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
              and len(node.args) == 2 and _is_method(node.args[0])):
            out |= _texts(node.args[1])
    return out


def test_every_vault_key_seal_label_the_code_writes_is_a_label_of_the_kind():
    from cryptography.fernet import Fernet

    from app.core import vault_key_utils

    seals = [s for s in STORES if s.kinds == ("vault-key-seal",)]
    assert {(s.table, s.label_column, s.label_member) for s in seals} == {
        ("vaults", "key_encryption_metadata", "method"), ("vault_key_history", "key_encryption_metadata", "method")}
    labels = REGISTRY.labels("vault-key-seal")

    key = Fernet.generate_key()
    by_password = vault_key_utils.encrypt_vault_key(key, password="a vault password")["method"]
    by_master = vault_key_utils.encrypt_vault_key(key, master_key=Fernet.generate_key())["method"]
    assert by_password in labels and by_master in labels and by_password != by_master

    # Every source that writes the column, and the module that seals and reads the key, name only labels.
    written = {}
    for path, source in _app_sources():
        writes = path.name == "vault_key_utils.py" or re.search(r"key_encryption_metadata\s*=(?!=)", source)
        if writes and path.name != "models.py":
            written[path.relative_to(ROOT).as_posix()] = _method_literals(source)
    assert "app/core/vault_key_utils.py" in written and "app/services/vault_service.py" in written, sorted(written)
    every = set().union(*written.values())
    assert {by_password, by_master} <= every, written
    stray = {where: sorted(found - labels) for where, found in written.items() if found - labels}
    assert not stray, f"a vault key's seal method that is not a registry label of vault-key-seal: {stray}"
