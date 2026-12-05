"""The settings store (app/core/settings_store.py), offline on a real database.

  * one writer: nothing in app/ writes a row of system_settings but the store (a construction, a value, version or
    updated_at assigned, a delete, raw SQL, the table itself), and nothing reads the general settings (the row
    'global') but the store; each rule finds a planted case;
  * one read of the row's value per request, and none on the next identical request when nothing was saved meanwhile
    (only its stamp), for the routes that read the settings most: an upload's start and its finish, GET
    /account/storage, GET /zk-enabled, POST /vaults, an upload link's start and its chunk;
  * a save is seen by the next request: one written by another process (a second engine, as its writer writes: the
    version moved on), one by an earlier release (the value and updated_at, the version untouched), and a restore
    that moves the version back;
  * nothing else is kept: a session ended, an account suspended or its limit lowered, a grant or a membership
    revoked, a kill switch turned off and a password policy raised elsewhere are each refused at the next request;
  * a write is seen by a read later in its transaction, and not after the transaction rolls back.

Each test runs the real code against a throwaway SQLite database with every table (tests/test_host_accounts.py's
world). tests/test_settings_store_pg.py runs two processes on PostgreSQL, and the reads under a turn.
"""
import ast
import re
import secrets
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi.security import HTTPAuthorizationCredentials

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, _vault, world  # noqa: E402,F401
from test_account_limits_enforcement import (MIB, _create, _member, _own, _raw, _request,  # noqa: E402,F401
                                             _resumable_start, _sized, people)

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_store as store  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.core.session_hash_utils import hash_session_token  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"


# --------------------------------------------------------------------------- the contract over app/

_ALIASES = {"SystemSetting"}
_GLOBAL_NAMES = {"GLOBAL", "_SETTINGS_KEY", "_LEGACY_SETTINGS_KEY"}
# In any case, with or without a schema and quotes: UPDATE public."system_settings" is a write too.
_RAW_WRITE = re.compile(r'\b(INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(\s+TABLE)?|COPY|MERGE\s+INTO)\s+'
                        r'("?\w+"?\.)?"?system_settings\b', re.I)
_RAW_SQL = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|FROM|TABLE|INTO|JOIN)\b[\s\S]*\bsystem_settings\b")
# A read in lower case: the shape of a query, so the docstrings that say what a module reads "from system_settings"
# are not taken for one.
_RAW_SELECT = re.compile(r'\bselect\b[^;"]*?\b(from|join)\s+("?\w+"?\.)?"?system_settings\b', re.I)
_COLUMNS = {"value", "version", "updated_at"}
_MODEL_WRITERS = {"insert", "update", "delete", "upsert", "merge", "bulk_insert_mappings", "bulk_update_mappings",
                  "bulk_save_objects"}
_READS = {"all", "first", "one", "one_or_none", "scalar", "scalars"}
# Raw SQL that names system_settings outside the store, each with what it does. Each must still be found.
RAW_ALLOWED = {
    ("core/legal_holds.py", "turn_wanted"): "reads hold_turn_wanted, another key",
    ("core/one_at_a_time.py", "read_mark"): "reads schema_ready, another key, on a connection of its own",
    ("api/api_server.py", "_run_lightweight_migrations"): "the start's DDL: adds the version column",
}


def _aliases(tree) -> set:
    names = set(_ALIASES)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names |= {a.asname or a.name for a in node.names if a.name == "SystemSetting"}
    return names


def _is_model(node, aliases) -> bool:
    return ((isinstance(node, ast.Name) and node.id in aliases)
            or (isinstance(node, ast.Attribute) and node.attr == "SystemSetting"))


def _strings(trees) -> dict:
    """Every module-level name bound to a string, across ``trees``: {name: {value, ...}}."""
    found = {}
    for tree in trees:
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(
                    node.value.value, str):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        found.setdefault(t.id, set()).add(node.value.value)
    return found


def _key(node, strings) -> str:
    """What a key in the source is: "global", "other" (a string, or a name bound to strings, none 'global') or
    "unknown" (a variable)."""
    if isinstance(node, ast.Constant):
        return "global" if node.value == "global" else "other"
    name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
    if name in _GLOBAL_NAMES:
        return "global"
    values = strings.get(name)
    if not values:
        return "unknown"
    return "global" if "global" in values else "other"


def _functions(tree):
    """(function name, node) for each function, and ("<module>", tree) for the module's own statements."""
    out = [("<module>", tree)]
    out += [(f.name, f) for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return out


def _own_nodes(scope):
    """The nodes of ``scope`` that are not inside a function nested in it."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(node))


def _name(call):
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _chain(node):
    """The calls of a method chain, outermost first: db.query(M).filter(...).first() -> first, filter, query."""
    out = []
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        out.append(node)
        node = node.func.value
    return out


def _contract(sources) -> dict:
    """Every write of system_settings and every read of a row of it that may be 'global', outside the store, as
    {(path, function, kind): [line, ...]}. Raw SQL listed in RAW_ALLOWED is kind "raw allowed"."""
    found = {}
    trees = {rel: ast.parse(src) for rel, src in sources.items()}
    strings = _strings(trees.values())

    def add(rel, fn, kind, node):
        found.setdefault((rel, fn, kind), []).append(node.lineno)
    for rel, tree in trees.items():
        if rel == "core/settings_store.py":
            continue
        aliases = _aliases(tree)
        module_touches = any(_is_model(n, aliases) for n in ast.walk(tree))
        for fn, scope in _functions(tree):
            nodes = list(_own_nodes(scope))
            touches = any(_is_model(n, aliases) for n in nodes)
            for node in nodes:
                if isinstance(node, ast.Call):
                    f, name = node.func, _name(node)
                    if _is_model(f, aliases):
                        add(rel, fn, "construct", node)
                    if (name in _MODEL_WRITERS or (name or "").endswith("insert")) and any(
                            _is_model(a, aliases) for a in node.args):
                        add(rel, fn, "core write", node)
                    if name in ("update", "delete") and isinstance(f, ast.Attribute) and any(
                            _is_model(n, aliases) for n in ast.walk(f.value)):
                        add(rel, fn, "query write", node)
                    if name == "delete" and touches and node.args and isinstance(f, ast.Attribute):
                        add(rel, fn, "delete", node)
                    if module_touches and name == "setattr" and len(node.args) >= 2 and isinstance(
                            node.args[1], ast.Constant) and node.args[1].value in _COLUMNS:
                        add(rel, fn, "assign", node)
                    if module_touches and name == "flag_modified":
                        add(rel, fn, "changed in place", node)
                    if name == "get" and len(node.args) >= 2 and _is_model(node.args[0], aliases):
                        kind = _key(node.args[1], strings)
                        if kind != "other":
                            add(rel, fn, "read" if kind == "global" else "variable read", node)
                    if name == "filter_by" and any(_is_model(n, aliases) for n in ast.walk(f)):
                        for k in node.keywords:
                            kind = _key(k.value, strings) if k.arg == "key" else "other"
                            if kind != "other":
                                add(rel, fn, "read" if kind == "global" else "variable read", node)
                    if name == "in_" and isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute) and (
                            f.value.attr == "key" and _is_model(f.value.value, aliases)):
                        add(rel, fn, "variable read", node)
                    if name in _READS:
                        chain = _chain(node)
                        queried = any(_name(c) == "query" and any(_is_model(a, aliases) for a in c.args)
                                      for c in chain)
                        if queried and not any(_name(c) in ("filter", "filter_by", "where", "get") for c in chain):
                            add(rel, fn, "read all", node)
                if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for t in [e for t in targets for e in (t.elts if isinstance(t, ast.Tuple) else [t])]:
                        if isinstance(t, ast.Attribute) and (
                                (t.attr == "value" and module_touches)
                                or (t.attr in ("version", "updated_at") and touches)):
                            add(rel, fn, "assign", node)
                        if (module_touches and isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute)
                                and t.value.attr == "value"):
                            add(rel, fn, "changed in place", node)
                if isinstance(node, ast.Attribute) and node.attr == "__table__" and _is_model(node.value, aliases):
                    add(rel, fn, "table", node)
                if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq,
                                                                                                    ast.NotEq)):
                    left, right = node.left, node.comparators[0]
                    for key, other in ((left, right), (right, left)):
                        if isinstance(key, ast.Attribute) and key.attr == "key" and _is_model(key.value, aliases):
                            kind = _key(other, strings)
                            if kind != "other":
                                add(rel, fn, "read" if kind == "global" else "variable read", node)
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if _RAW_WRITE.search(node.value):
                        add(rel, fn, "raw write", node)
                    elif _RAW_SQL.search(node.value) or _RAW_SELECT.search(node.value):
                        add(rel, fn, "raw allowed" if (rel, fn) in RAW_ALLOWED else "raw sql", node)
    return found


def _app_sources():
    return {p.relative_to(APP).as_posix(): p.read_text(encoding="utf-8") for p in sorted(APP.rglob("*.py"))}


def test_nothing_in_app_writes_system_settings_or_reads_the_general_settings_but_the_store():
    found = _contract(_app_sources())
    allowed = {(rel, fn) for rel, fn, kind in found if kind == "raw allowed"}
    assert {k: v for k, v in found.items() if k[2] != "raw allowed"} == {}
    assert allowed == set(RAW_ALLOWED), "listed, and no longer there"


def _host_sources():
    """The Python that runs outside app/: the management tool, the container's start, the scripts and the
    workflows' scripts. They reach the database with psql, so only their SQL can write the table."""
    paths = [ROOT / "dockvault.py", ROOT / "run_combined.py", ROOT / "docker-entrypoint.py"]
    paths += sorted((ROOT / "scripts").rglob("*.py")) + sorted((ROOT / ".github" / "scripts").rglob("*.py"))
    return {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in paths}


def test_nothing_outside_app_writes_system_settings():
    """A raw write from the host moves no stamp, so a running deployment would never see it (each process keeps one
    copy of the general settings until the stamp moves); the host changes settings through the app's own commands."""
    sources = _host_sources()
    assert "dockvault.py" in sources and len(sources) > 3
    found = []
    for rel, src in sources.items():
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and _RAW_WRITE.search(node.value):
                found.append((rel, node.lineno))
            elif isinstance(node, ast.JoinedStr):
                text = "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
                if _RAW_WRITE.search(text):
                    found.append((rel, node.lineno))
    assert found == []


PLANTED = {
    "core/constructs.py": '''
from app.core.models import SystemSetting
def mark(db):
    db.add(SystemSetting(key="m", value={}))
''',
    "core/aliased.py": '''
def mark(db):
    from app.core.models import SystemSetting as _SS
    db.merge(_SS(key="m", value={}))
''',
    "core/assigns.py": '''
from app.core.models import SystemSetting
from sqlalchemy.orm.attributes import flag_modified
def keep(db):
    row = db.get(SystemSetting, "m")
    row.value = {"a": 1}
def stamp(db):
    row = db.get(SystemSetting, "m")
    row.version, row.updated_at = 3, None
def handed(row):
    row.value = {}
def by_name(row):
    setattr(row, "value", {})
def in_place(row):
    row.value["a"] = 1
    flag_modified(row, "value")
''',
    "core/deletes.py": '''
from app.core.models import SystemSetting
def drop(db):
    db.delete(db.get(SystemSetting, "m"))
def bulk(db):
    db.query(SystemSetting).filter(SystemSetting.key == "m").delete()
def core(db):
    from sqlalchemy import delete
    db.execute(delete(SystemSetting).where(SystemSetting.key == "m"))
def table(db):
    db.execute(SystemSetting.__table__.update().values(value={}))
''',
    "core/dialects.py": '''
from app.core.models import SystemSetting
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
def upsert_pg(db):
    db.execute(postgresql.insert(SystemSetting).values(key="m", value={}))
def upsert_lite(db):
    db.execute(sqlite_insert(SystemSetting).values(key="m", value={}))
def mappings(db):
    db.bulk_insert_mappings(SystemSetting, [{"key": "m", "value": {}}])
''',
    "core/raw.py": '''
from sqlalchemy import text
def wipe(db):
    db.execute(text("DELETE FROM system_settings WHERE key = :k"), {"k": "m"})
def put(db):
    db.execute(text("insert into system_settings (key, value) values ('m', '{}')"))
def peek(db):
    return db.execute(text("SELECT value FROM system_settings WHERE key = 'global'")).scalar()
def other(db):
    return db.execute(text("SELECT value FROM system_settings WHERE key = :k"), {"k": "m"}).scalar()
''',
    "core/raw_forms.py": '''
from sqlalchemy import text
def lower_read(db):
    return db.execute(text("select value from system_settings where key = 'global'")).scalar()
def schema_write(db):
    db.execute(text("update public.system_settings set value = '{}' where key = 'global'"))
def quoted_write(db):
    db.execute(text('UPDATE "system_settings" SET value = \\'{}\\''))
def emptied(db):
    db.execute(text("TRUNCATE TABLE system_settings"))
def copied_in(cursor, stream):
    cursor.copy_expert("COPY system_settings FROM STDIN", stream)
def merged(db):
    db.execute(text("MERGE INTO system_settings s USING src ON s.key = src.key WHEN MATCHED THEN DELETE"))
''',
    "core/reads.py": '''
from app.core.models import SystemSetting
_SETTINGS_KEY = "global"
HERE = "global"
def literal(db):
    return db.query(SystemSetting).filter(SystemSetting.key == "global").first()
def named(db):
    return db.query(SystemSetting.value).filter(SystemSetting.key == _SETTINGS_KEY).first()
def bound(db):
    return db.query(SystemSetting).filter(HERE == SystemSetting.key).first()
def by_key(db):
    return db.get(SystemSetting, "global")
def by_keyword(db):
    return db.query(SystemSetting).filter_by(key="global").first()
def module_attr(db):
    from app.core import models
    return db.query(models.SystemSetting).filter(models.SystemSetting.key == "global").first()
''',
    "core/variable_reads.py": '''
from app.core.models import SystemSetting
def got(db, key):
    return db.get(SystemSetting, key)
def compared(db, key):
    return db.query(SystemSetting).filter(SystemSetting.key == key).first()
def among(db, keys):
    return db.query(SystemSetting).filter(SystemSetting.key.in_(keys)).all()
def everything(db):
    return db.query(SystemSetting).all()
''',
    "core/fine.py": '''
from app.core import settings_store
from app.core.models import SystemSetting
BRAND = "brand"
def other_key(db):
    return db.query(SystemSetting).filter(SystemSetting.key == "brand").first()
def other_named(db):
    return db.get(SystemSetting, BRAND)
def through(db):
    settings_store.write(db, "m", {})
    return settings_store.global_settings(db)
def unrelated(case):
    case.version = 2
    case.updated_at = None
''',
}


def test_the_contract_finds_each_planted_write_and_read_and_nothing_fine():
    found = _contract(PLANTED)
    assert set(found) == {
        ("core/constructs.py", "mark", "construct"),
        ("core/aliased.py", "mark", "construct"),
        ("core/assigns.py", "keep", "assign"),
        ("core/assigns.py", "stamp", "assign"),
        ("core/assigns.py", "handed", "assign"),
        ("core/assigns.py", "by_name", "assign"),
        ("core/assigns.py", "in_place", "changed in place"),
        ("core/deletes.py", "drop", "delete"),
        ("core/deletes.py", "bulk", "query write"),
        ("core/deletes.py", "core", "core write"),
        ("core/deletes.py", "table", "table"),
        ("core/deletes.py", "table", "query write"),
        ("core/dialects.py", "upsert_pg", "core write"),
        ("core/dialects.py", "upsert_lite", "core write"),
        ("core/dialects.py", "mappings", "core write"),
        ("core/raw.py", "wipe", "raw write"),
        ("core/raw.py", "put", "raw write"),
        ("core/raw.py", "peek", "raw sql"),
        ("core/raw.py", "other", "raw sql"),
        ("core/raw_forms.py", "lower_read", "raw sql"),
        ("core/raw_forms.py", "schema_write", "raw write"),
        ("core/raw_forms.py", "quoted_write", "raw write"),
        ("core/raw_forms.py", "emptied", "raw write"),
        ("core/raw_forms.py", "copied_in", "raw write"),
        ("core/raw_forms.py", "merged", "raw write"),
        ("core/reads.py", "literal", "read"),
        ("core/reads.py", "named", "read"),
        ("core/reads.py", "bound", "read"),
        ("core/reads.py", "by_key", "read"),
        ("core/reads.py", "by_keyword", "read"),
        ("core/reads.py", "module_attr", "read"),
        ("core/variable_reads.py", "got", "variable read"),
        ("core/variable_reads.py", "compared", "variable read"),
        ("core/variable_reads.py", "among", "variable read"),
        ("core/variable_reads.py", "everything", "read all"),
    }, found


# --------------------------------------------------------------------------- every turn ends the memo

_LOCK = re.compile(r"pg_(try_)?advisory_xact_lock")


def _forgets(stmt, session) -> bool:
    """Whether ``stmt`` is a call of settings_store.forget(``session``) (or an expression statement of one)."""
    call = stmt.value if isinstance(stmt, ast.Expr) else None
    return (isinstance(call, ast.Call) and _name(call) == "forget" and "settings_store" in ast.unparse(call.func)
            and bool(call.args) and ast.unparse(call.args[0]) == session)


def _forgot_on_its_path(stmt, parents, session) -> bool:
    """Whether a forget of ``session`` follows ``stmt`` on the path the lock took: a later statement of its own block
    before any return or raise, or of a block around it, climbing out of ``with`` and ``try`` bodies only (a forget in
    another branch, or after the branch returned, is not on its path)."""
    while True:
        owner = parents.get(stmt)
        if owner is None:
            return False
        body = next((b for b in (getattr(owner, f, None) for f in ("body", "orelse", "finalbody"))
                     if isinstance(b, list) and stmt in b), None)
        if body is None:
            return False
        for later in body[body.index(stmt) + 1:]:
            if _forgets(later, session):
                return True
            if isinstance(later, (ast.Return, ast.Raise)):
                return False
        if not (isinstance(owner, (ast.With, ast.Try)) and stmt in owner.body):
            return False
        stmt = owner


def _turns_without_forget(sources) -> dict:
    """Every statement in app/ that takes a transaction's advisory lock on a session (or on a connection the session
    gave) with no settings_store.forget of that session after it on its path (_forgot_on_its_path):
    {(path, function): [line]}."""
    found = {}
    for rel, src in sources.items():
        tree = ast.parse(src)
        parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
        for fn, scope in _functions(tree):
            nodes = list(_own_nodes(scope))
            gave = {}           # a name bound to X.connection(): X
            for node in nodes:
                if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and _name(node.value) ==
                        "connection" and isinstance(node.value.func, ast.Attribute)):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            gave[t.id] = ast.unparse(node.value.func.value)
            for node in nodes:
                if not (isinstance(node, ast.Call) and _name(node) == "execute" and isinstance(node.func,
                                                                                               ast.Attribute)):
                    continue
                if not any(isinstance(c, ast.Constant) and isinstance(c.value, str) and _LOCK.search(c.value)
                           for c in ast.walk(node)):
                    continue
                receiver = ast.unparse(node.func.value)
                stmt = node
                while not isinstance(stmt, ast.stmt):
                    stmt = parents[stmt]
                if not _forgot_on_its_path(stmt, parents, gave.get(receiver, receiver)):
                    found.setdefault((rel, fn), []).append(node.lineno)
    return found


def test_every_turn_taken_on_a_session_ends_what_its_transaction_read_of_the_settings():
    assert _turns_without_forget(_app_sources()) == {}


LOCKS_PLANTED = {
    "core/turns.py": '''
from sqlalchemy import text
from app.core import settings_store
def kept(db):
    db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
    return db.query(1).all()
def before(db):
    settings_store.forget(db)
    db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
def other_session(self, db):
    self.db.execute(text("SELECT pg_advisory_xact_lock_shared(:c, :k)"), {"c": 1, "k": 2})
    settings_store.forget(db)
def tried(db):
    return db.execute(text("SELECT pg_try_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2}).scalar()
def given(db):
    connection = db.connection()
    connection.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
def fine(self):
    self.db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
    settings_store.forget(self.db)
def fine_given(db):
    connection = db.connection()
    connection.execute(text("SELECT pg_advisory_xact_lock_shared(:c, :k)"), {"c": 1, "k": 2})
    settings_store.forget(db)
def session_lock(conn):
    conn.execute(text("SELECT pg_try_advisory_lock(:c, :k)"), {"c": 1, "k": 2})
def other_branch(db, shared):
    if shared:
        db.execute(text("SELECT pg_advisory_xact_lock_shared(:c, :k)"), {"c": 1, "k": 2})
        return
    db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
    settings_store.forget(db)
def after_return(db):
    if db:
        db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
        return 1
        settings_store.forget(db)
def fine_after_with(self):
    with self.waiting():
        self.db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
    settings_store.forget(self.db)
def fine_after_try(db, point):
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": 1, "k": 2})
    except ValueError:
        point.rollback()
        raise
    point.commit()
    settings_store.forget(db)
''',
}


def test_the_turn_contract_finds_each_planted_turn_that_keeps_the_memo():
    assert set(_turns_without_forget(LOCKS_PLANTED)) == {
        ("core/turns.py", "kept"), ("core/turns.py", "before"), ("core/turns.py", "other_session"),
        ("core/turns.py", "tried"), ("core/turns.py", "given"), ("core/turns.py", "other_branch"),
        ("core/turns.py", "after_return")}


# --------------------------------------------------------------------------- what a request reads

def _seen(w):
    seen = []

    def record(_conn, _cursor, statement, parameters, _context, _many):
        seen.append((" ".join(statement.split()), repr(parameters)))
    return seen, record


def _value_reads(seen):
    """The statements that read the value of the row 'global'."""
    return [s for s, p in seen if "system_settings.value" in s and "FROM system_settings" in s and "'global'" in p]


def _stamp_reads(seen):
    return [s for s, p in seen if "system_settings.version" in s and "system_settings.value" not in s
            and "'global'" in p]


def _asked(w, call):
    """(what ``call`` returned or raised, the statements it sent)."""
    seen, record = _seen(w)
    sa.event.listen(w.engine, "before_cursor_execute", record)
    try:
        try:
            out = call()
        except Exception as exc:  # noqa: BLE001 -- a refusal is an answer too
            out = exc
    finally:
        sa.event.remove(w.engine, "before_cursor_execute", record)
    return out, seen


def _settings(w, **values):
    """The settings as an administrator's save leaves them (the store's own writer, committed)."""
    with w.factory() as db:
        store.write(db, store.GLOBAL, values)
        db.commit()


def _storage_request(w, user_id):
    with w.factory() as db:
        return run_coroutine(_raw(api.account_storage)(exclude_vault_id=None, current_user=db.get(m.User, user_id),
                                                        db=db))


def _zk_request(w, user_id):
    with w.factory() as db:
        return run_coroutine(_raw(api.get_zk_enabled)(request=_starlette(b"", "GET"),
                                                       current_user=db.get(m.User, user_id), db=db))


def _starlette(body: bytes, method="PUT"):
    from starlette.requests import Request
    sent = []

    async def receive():
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent.append(1)
        return {"type": "http.request", "body": body, "more_body": False}
    scope = {"type": "http", "method": method, "path": "/", "raw_path": b"/", "query_string": b"",
             "headers": [(b"host", b"testserver"), (b"content-length", str(len(body)).encode()),
                         (b"authorization", b"Bearer t")],
             "client": ("192.0.2.8", 1234), "server": ("testserver", 443), "scheme": "https", "root_path": ""}
    return Request(scope, receive)


def _upload_in_pieces(w, monkeypatch, user_id, vault_id, body=b"hello settings"):
    """An upload's start, its one chunk and its finish, each as a request of its own; returns the finish's call."""
    from app.services import activity_monitor
    monkeypatch.setattr(api, "broadcast_event", lambda *a, **k: None)
    monkeypatch.setattr(api, "_admitted_again",
                        lambda db, token, vid, *a, **k: (db.get(m.User, user_id), db.get(m.Vault, vid)))

    async def signed_in(credentials, db):     # the chunk's second look at its bearer token
        return db.get(m.User, user_id)
    monkeypatch.setattr(api, "get_current_user", signed_in)

    class _Tracker:
        def start_operation(self, **k):
            pass

        def is_cancelled(self, operation_id):
            return False

        def complete_operation(self, *a, **k):
            pass
    monkeypatch.setattr(activity_monitor, "ProgressTracker", _Tracker)
    started = _resumable_start(w, user_id, vault_id, len(body), name=f"s-{uuid.uuid4().hex[:6]}.txt")
    session_id = uuid.UUID(str(started["session_id"] if isinstance(started, dict) else started.session_id))
    with w.factory() as db:
        run_coroutine(_raw(api.upload_chunk)(vault_id=vault_id, session_id=session_id, chunk_index=0,
                                             request=_starlette(body), current_user=db.get(m.User, user_id),
                                             db=db, x_vault_password=None))

    def finish():
        with w.factory() as db:
            return run_coroutine(_raw(api.complete_chunked_upload)(vault_id=vault_id, session_id=session_id,
                                                                    request=_starlette(b"", "POST"),
                                                                    current_user=db.get(m.User, user_id), db=db,
                                                                    x_vault_password=None))
    return finish


def _link(people, monkeypatch):
    """An upload link of owen's (public upload links on); returns its token."""
    from app.core import rate_limiter as R
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.10")
    tag = _insert(people.w, "receiver_tags", name="Open", is_active=True, auto_enroll_new_users=True,
                  allowed_user_ids=[], allowed_department_ids=[], blocked_user_ids=[], min_token_len=10,
                  require_secret="none", min_pin_len=4, password_min_len=8, password_require_alnum=False,
                  kind_floor="standard", max_total_bytes_cap=16 * MIB, max_file_bytes_cap=None)
    with people.w.factory() as db:
        return run_coroutine(_raw(api.create_receiver)(
            payload=api.ReceiverCreate(tag_id=tag, max_total_bytes=16 * MIB),
            request=_request(), current_user=db.get(m.User, people.owen), db=db))["token"]


def _link_open(w, token, size=5):
    with w.factory() as db:
        return run_coroutine(api.open_receiver_upload_session(
            token, api.ReceiverUploadOpen(filename="a.txt", total_size=size, total_chunks=1), None, db))


def _link_chunk(w, token, session_id, body=b"hello"):
    with w.factory() as db:
        return run_coroutine(api.receiver_upload_chunk(token, session_id, 0, _starlette(body), db))


def _twice(w, call):
    """The statements of ``call`` made twice, nothing saved between."""
    first, seen1 = _asked(w, call)
    second, seen2 = _asked(w, call)
    for out in (first, second):
        assert not isinstance(out, Exception) or isinstance(out, api.HTTPException), repr(out)
    return seen1, seen2


def _one_then_none(w, call, what):
    seen1, seen2 = _twice(w, call)
    assert len(_value_reads(seen1)) <= 1, (what, _value_reads(seen1))
    assert _value_reads(seen2) == [], (what, "the second request read the value again", _value_reads(seen2))
    assert _stamp_reads(seen2), (what, "the second request did not ask for the stamp")


def test_each_busy_route_reads_the_value_once_and_the_next_identical_request_only_the_stamp(people, monkeypatch):
    w = people.w
    _settings(w, max_file_size=50, allowed_file_types="", storage_counts_stored_bytes=True,
              public_receivers_enabled=True)
    _one_then_none(w, lambda: _resumable_start(w, people.owen, people.vault, 10,
                                               name=f"r-{uuid.uuid4().hex[:6]}.bin"), "upload start")
    _one_then_none(w, lambda: _storage_request(w, people.owen), "GET /account/storage")
    _one_then_none(w, lambda: _zk_request(w, people.owen), "GET /zk-enabled")
    names = iter(f"V{i}" for i in range(10))
    _one_then_none(w, lambda: _create(w, people.mia, next(names)), "POST /vaults")
    token = _link(people, monkeypatch)
    _one_then_none(w, lambda: _link_open(w, token), "upload link start")


def test_an_uploads_finish_and_an_upload_links_chunk_read_the_value_once_then_only_the_stamp(people, monkeypatch):
    w = people.w
    _settings(w, max_file_size=50, storage_counts_stored_bytes=True, public_receivers_enabled=True)
    finishes = [_upload_in_pieces(w, monkeypatch, people.owen, people.vault) for _ in range(2)]
    first, seen1 = _asked(w, finishes[0])
    second, seen2 = _asked(w, finishes[1])
    assert not isinstance(first, Exception) and not isinstance(second, Exception), (first, second)
    assert len(_value_reads(seen1)) <= 1, _value_reads(seen1)
    assert _value_reads(seen2) == [] and _stamp_reads(seen2), _value_reads(seen2)
    token = _link(people, monkeypatch)
    sessions = [uuid.UUID(str(_link_open(w, token)["session_id"])) for _ in range(2)]
    first, seen1 = _asked(w, lambda: _link_chunk(w, token, sessions[0]))
    second, seen2 = _asked(w, lambda: _link_chunk(w, token, sessions[1]))
    assert not isinstance(first, Exception) and not isinstance(second, Exception), (first, second)
    assert len(_value_reads(seen1)) <= 1, _value_reads(seen1)
    assert _value_reads(seen2) == [] and _stamp_reads(seen2), _value_reads(seen2)


# --------------------------------------------------------------------------- a save is seen by the next request

def _read_now(w):
    with w.factory() as db:
        return store.global_settings(db)


def _other_process(w):
    """Another process's engine on the same database: its writes are Core SQL, as its writer sends them."""
    return sa.create_engine(w.engine.url, connect_args={"check_same_thread": False})


def test_a_save_by_another_process_is_seen_by_the_next_request(world):
    t = world.md.tables["system_settings"]
    _settings(world, sharing_enabled=True)
    assert _read_now(world) == {"sharing_enabled": True}
    other = _other_process(world)
    try:
        with other.begin() as c:
            c.execute(t.update().where(t.c.key == "global").values(
                value={"sharing_enabled": False}, version=sa.func.coalesce(t.c.version, 0) + 1,
                updated_at=datetime.utcnow()))
    finally:
        other.dispose()
    assert _read_now(world) == {"sharing_enabled": False}
    with world.factory() as db:
        assert api._sharing_enabled(db) is False
        assert PermissionService(db)._sharing_enabled() is False


def test_a_save_by_an_earlier_release_is_seen_by_the_next_request(world):
    """An earlier release writes the value and updated_at (its ORM's onupdate) and never names the version."""
    t = world.md.tables["system_settings"]
    _settings(world, sharing_enabled=True)
    assert _read_now(world)["sharing_enabled"] is True
    version = _rows(world, "system_settings", key="global")[0]["version"]
    other = _other_process(world)
    try:
        with other.begin() as c:
            c.execute(t.update().where(t.c.key == "global").values(
                value={"sharing_enabled": False}, updated_at=datetime.utcnow() + timedelta(seconds=1)))
    finally:
        other.dispose()
    assert _rows(world, "system_settings", key="global")[0]["version"] == version
    assert _read_now(world) == {"sharing_enabled": False}


def test_a_restore_that_moves_the_stamp_back_is_read_again(world):
    t = world.md.tables["system_settings"]
    _settings(world, note="first")
    first = _rows(world, "system_settings", key="global")[0]
    _settings(world, note="second")
    assert _read_now(world) == {"note": "second"}
    assert _rows(world, "system_settings", key="global")[0]["version"] == first["version"] + 1
    with world.engine.begin() as c:     # a backup restored: the row as it was, its stamp with it
        c.execute(t.update().where(t.c.key == "global").values(value={"note": "restored"}, version=first["version"],
                                                               updated_at=first["updated_at"]))
    assert _read_now(world) == {"note": "restored"}


def test_a_row_with_no_stamp_is_read_every_time(world):
    t = world.md.tables["system_settings"]
    with world.engine.begin() as c:
        c.execute(t.insert().values(key="global", value={"n": 1}, version=None, updated_at=None))
    assert _read_now(world) == {"n": 1}
    with world.engine.begin() as c:
        c.execute(t.update().where(t.c.key == "global").values(value={"n": 2}, version=None, updated_at=None))
    assert _read_now(world) == {"n": 2}


def test_each_write_moves_the_version_on_and_sets_updated_at(world):
    with world.factory() as db:
        store.write(db, "a_marker", {"x": 1})
        db.commit()
    row = _rows(world, "system_settings", key="a_marker")[0]
    assert row["version"] == 1 and row["updated_at"] is not None
    for n in (2, 3):
        with world.factory() as db:
            store.write(db, "a_marker", {"x": n})
            db.commit()
        again = _rows(world, "system_settings", key="a_marker")[0]
        assert (again["version"], again["value"]) == (n, {"x": n})
        assert again["updated_at"] >= row["updated_at"]
    with world.factory() as db:
        store.remove(db, "a_marker")
        db.commit()
    assert _rows(world, "system_settings", key="a_marker") == []


def test_a_write_over_a_row_without_a_version_starts_it_at_one(world):
    t = world.md.tables["system_settings"]
    with world.engine.begin() as c:
        c.execute(t.insert().values(key="global", value={"old": True}, updated_at=datetime.utcnow()))
    with world.factory() as db:
        store.write(db, store.GLOBAL, {"new": True})
        db.commit()
    assert _rows(world, "system_settings", key="global")[0]["version"] == 1


def test_each_call_gives_a_copy_of_its_own(world):
    _settings(world, allowed=["a"])
    with world.factory() as db:
        got = store.global_settings(db)
        got["allowed"].append("b")
        got["more"] = 1
        assert store.global_settings(db) == {"allowed": ["a"]}
    assert _read_now(world) == {"allowed": ["a"]}


def test_a_stand_in_is_asked_the_old_way_every_time():
    asked = []

    class _Row:
        value = {"x": 1}

    class _StandIn:
        def query(self, *a):
            asked.append("query")
            return self

        def filter(self, *a):
            return self

        def first(self):
            return _Row()
    s = _StandIn()
    assert store.global_settings(s) == {"x": 1} and store.global_settings(s) == {"x": 1}
    assert asked == ["query", "query"]


# --------------------------------------------------------------------------- one transaction

def test_a_write_is_read_later_in_its_transaction_and_not_after_a_rollback(world):
    _settings(world, a=1)
    with world.factory() as db:
        assert store.global_settings(db) == {"a": 1}
        store.write(db, store.GLOBAL, {"a": 2})
        assert store.global_settings(db) == {"a": 2}
        db.rollback()
        assert store.global_settings(db) == {"a": 1}
    assert _read_now(world) == {"a": 1}


def test_a_savepoints_rollback_takes_its_write_back_from_the_transactions_read(world):
    _settings(world, a=1)
    with world.factory() as db:
        assert store.global_settings(db) == {"a": 1}
        point = db.begin_nested()
        store.write(db, store.GLOBAL, {"a": 2})
        assert store.global_settings(db) == {"a": 2}
        point.rollback()
        assert store.global_settings(db) == {"a": 1}


def test_a_transaction_reads_the_value_once_and_the_next_one_asks_again(world):
    _settings(world, a=1)
    with world.factory() as db:
        out, seen = _asked(world, lambda: store.global_settings(db))
        assert out == {"a": 1} and len(_stamp_reads(seen)) == 1 and len(_value_reads(seen)) <= 1, seen
        out, seen = _asked(world, lambda: [store.global_settings(db) for _ in range(4)])
        assert out == [{"a": 1}] * 4 and seen == [], seen
        db.commit()
        out, seen = _asked(world, lambda: store.global_settings(db))
        assert _stamp_reads(seen), "after the commit the transaction's read is gone"


def test_what_a_transaction_that_wrote_reads_never_goes_into_the_processs_copy(world):
    _settings(world, a=1)
    assert _read_now(world) == {"a": 1}
    with world.factory() as db:
        store.write(db, store.GLOBAL, {"a": 2})
        store.forget(db)
        assert store.global_settings(db) == {"a": 2}
        db.rollback()
    held_stamp, held = store._copy
    assert held == {"a": 1}, "the uncommitted value was kept for the process"


# --------------------------------------------------------------------------- nothing else is kept

@pytest.fixture
def signed(world, monkeypatch):
    """ada signed in on a session of her own; the denylist is the test's."""
    denylisted = set()
    monkeypatch.setattr("app.services.auth_service.is_token_denylisted", lambda t: t in denylisted)
    monkeypatch.setattr("app.services.auth_service.denylisted_tokens", lambda ts: [t in denylisted for t in ts])
    ada = _person(world, "ada")
    token = secrets.token_urlsafe(32)
    session = _insert(world, "active_sessions", session_token=hash_session_token(token), user_id=ada,
                      ip_address="198.51.100.7", is_active=True, revoked=False, last_activity=datetime.utcnow())
    bearer = create_access_token({"sub": str(ada), "username": "ada", "session_token": token,
                                  "is_temporary": False})
    return SimpleNamespace(w=world, ada=ada, session=session, bearer=bearer, denylisted=denylisted, token=token)


def _door(s):
    with s.w.factory() as db:
        try:
            run_coroutine(api.get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=s.bearer),
                                               db))
            return 200
        except api.HTTPException as exc:
            return exc.status_code


def _change(w, table, where, **values):
    """A change made by another session (another process's), committed."""
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(*[t.c[k] == v for k, v in where.items()]).values(**values))


def test_a_session_ended_elsewhere_is_refused_at_the_next_request(signed):
    _settings(signed.w, session_timeout_minutes=60)
    assert _door(signed) == 200 and _door(signed) == 200
    _change(signed.w, "active_sessions", {"id": signed.session}, revoked=True)
    assert _door(signed) == 401


def test_a_token_denylisted_elsewhere_is_refused_at_the_next_request(signed):
    assert _door(signed) == 200
    signed.denylisted.add(signed.bearer)
    signed.denylisted.add(signed.token)
    assert _door(signed) == 401


def test_an_account_suspended_elsewhere_is_refused_at_the_next_request(signed):
    assert _door(signed) == 200
    _change(signed.w, "users", {"id": signed.ada}, is_active=False)
    assert _door(signed) in (401, 403)


def test_a_vault_count_lowered_by_the_host_is_held_at_the_next_create(people):
    _create(people.w, people.mia, "First")
    _own(people.w, people.mia, vault_limit=1)
    with pytest.raises(api.HTTPException) as refused:
        _create(people.w, people.mia, "Second")
    assert refused.value.status_code == 409


def test_a_grant_revoked_elsewhere_is_refused_at_the_next_request(people):
    from app.core import endpoint_permissions as ep
    with people.w.factory() as db:
        assert ep.holds_groups(db, db.get(m.User, people.mia), "FILE_UPLOAD")
    t = people.w.md.tables["user_endpoint_permissions"]
    with people.w.engine.begin() as c:
        c.execute(t.delete().where(t.c.user_id == people.mia))
    with people.w.factory() as db:
        assert not ep.holds_groups(db, db.get(m.User, people.mia), "FILE_UPLOAD")


def test_a_membership_revoked_elsewhere_is_refused_at_the_next_request(people):
    def opens():
        with people.w.factory() as db:
            try:
                vs.VaultService(db, PermissionService(db)).get_vault(people.vault, db.get(m.User, people.mia))
                return True
            except (vs.PermissionDeniedError, vs.VaultNotFoundError):
                return False
    assert opens()
    t = people.w.md.tables["vault_members"]
    with people.w.engine.begin() as c:
        c.execute(t.delete().where(t.c.user_id == people.mia))
    assert not opens()


def test_upload_links_turned_off_by_a_save_elsewhere_refuse_the_next_link(people, monkeypatch):
    _settings(people.w, public_receivers_enabled=True)
    token = _link(people, monkeypatch)
    assert "session_id" in _link_open(people.w, token)
    _settings(people.w, public_receivers_enabled=False)
    with pytest.raises(api.HTTPException) as refused:
        _link_open(people.w, token)
    assert refused.value.status_code in (403, 404)


def test_a_password_policy_raised_elsewhere_holds_at_the_next_password_set(world):
    with world.factory() as db:
        api._validate_password_policy(db, "short-pass1")
    _settings(world, password_min_length=20)
    with world.factory() as db:
        with pytest.raises(api.HTTPException) as refused:
            api._validate_password_policy(db, "short-pass1")
    assert refused.value.status_code == 400


def test_a_row_removed_and_written_again_in_one_session_is_the_new_row(world):
    _settings(world, a=1)
    with world.factory() as db:
        row = db.get(m.SystemSetting, store.GLOBAL)       # the row, loaded and held in this session
        assert row is not None
        store.remove(db, store.GLOBAL)
        assert row not in db, "the deleted row is gone from the session"
        assert store.global_settings(db) == {}
        store.write(db, store.GLOBAL, {"a": 2})
        db.commit()
    row = _rows(world, "system_settings", key="global")[0]
    assert (row["value"], row["version"]) == ({"a": 2}, 1)
    assert _read_now(world) == {"a": 2}


def test_two_databases_with_the_same_stamp_never_share_the_copy():
    """Two in-memory SQLite databases both name ``sqlite://``; with the same version and updated_at in each, each is
    still read for itself."""
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    at = datetime(2026, 1, 2, 3, 4, 5)
    engines = [sa.create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
               for _ in range(2)]
    try:
        for n, engine in enumerate(engines):
            m.SystemSetting.__table__.create(engine)
            with engine.begin() as c:
                c.execute(m.SystemSetting.__table__.insert().values(key="global", value={"db": n}, version=7,
                                                                    updated_at=at))
        for _ in range(2):
            for n, engine in enumerate(engines):
                with sessionmaker(bind=engine)() as db:
                    assert store.global_settings(db) == {"db": n}
    finally:
        for engine in engines:
            engine.dispose()


def _share(people, recipient):
    """A share of owen's whole vault, claimed by ``recipient``."""
    tag = _insert(people.w, "share_tags", name=f"Tag {uuid.uuid4().hex[:6]}", is_active=True,
                  max_lifetime_minutes=10080, default_lifetime_minutes=1440)
    share = _insert(people.w, "shares", creator_id=people.owen, vault_id=people.vault, tag_id=tag,
                    target_type="vault", claim_audience="users", audience_user_ids=[str(recipient)],
                    audience_department_ids=[], expires_at=datetime.utcnow() + timedelta(days=1), view_only=False,
                    view_only_preview=False, status="active")
    _insert(people.w, "share_claims", share_id=share, user_id=recipient, download_count=0, preview_count=0,
            revoked=False)


def test_sharing_turned_off_by_a_save_elsewhere_refuses_the_next_share_access(people):
    sam = _person(people.w, "sam")
    _share(people, sam)
    _settings(people.w, sharing_enabled=True)

    def opens():
        with people.w.factory() as db:
            try:
                vs.VaultService(db, PermissionService(db)).get_vault(people.vault, db.get(m.User, sam),
                                                                    allow_share=True)
                return True
            except (vs.PermissionDeniedError, vs.VaultNotFoundError):
                return False
    assert opens() and opens()
    _settings(people.w, sharing_enabled=False)
    assert not opens()


def test_sign_up_switched_off_by_a_save_elsewhere_refuses_the_next_sign_up(world, monkeypatch):
    from app.core import rate_limiter as R
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))

    def sign_up(name):
        with world.factory() as db:
            try:
                run_coroutine(api.self_signup(payload=api.SignupRequest(username=name, password="Sign-up-Passw0rd!",
                                                                        email=f"{name}@example.com"),
                                              request=_starlette(b"", "POST"), db=db))
                return 200
            except api.HTTPException as exc:
                return exc.status_code, exc.detail
    _settings(world, signup_enabled=True)
    assert sign_up("first") == 200
    _settings(world, signup_enabled=False)
    assert sign_up("second") == (404, "Not found.")
    assert [r["username"] for r in _rows(world, "users")] == ["first"]


def test_a_second_factor_required_by_a_save_elsewhere_holds_at_the_next_request(world):
    sam = _person(world, "sam")

    def in_effect():
        with world.factory() as db:
            return api._second_factor_effective(db, db.get(m.User, sam))["in_effect"]
    _settings(world, mfa_mode="optional")
    assert in_effect() is False
    _settings(world, mfa_mode="required")
    assert in_effect() is True
