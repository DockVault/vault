"""The rows that stop an earlier release while this one holds state it would open again, offline
(app/core/rollback_markers.py).

Each row is there exactly while its state holds, both ways, whichever path moves it: the start's records, a save of
the settings, a credential made, revoked or ended, a role given or taken, a person deleted, the pruner's pass. A
transaction rolled back leaves no row. An earlier release's start (app/core/data_requirements.py, run here as 0.36.1)
refuses on each row and names it, and starts with the escape; dockvault.py lists each as a blocker. A commit that moved
nothing runs no statement of its own. tests/test_rollback_markers_pg.py runs two transactions at once on PostgreSQL.
"""
import ast
import importlib.util
import re
import subprocess
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import event, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import data_requirements as dr  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402
from app.core import settings_store  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 5, 12, 0, 0)


@pytest.fixture
def make(monkeypatch):
    """Sessions on a throwaway SQLite database with every table; the build is 0.37.0, so the rows ask for it."""
    from _kept_db import kept_database
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.37.0")
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW)
    with kept_database() as (factory, _engine):
        made = []

        def session():
            made.append(factory())
            return made[-1]
        yield session
        for s in made:
            s.close()


def _rows(make) -> dict:
    db = make()
    try:
        if db.execute(text("SELECT name FROM sqlite_master WHERE name = 'data_requirements'")).first() is None:
            return {}
        return {r[0]: (r[1], r[2], r[3]) for r in
                db.execute(text("SELECT key, requires_at_least, reason, undo FROM data_requirements")).fetchall()}
    finally:
        db.close()


def _person(db, name, role=m.RoleEnum.USER):
    user = m.User(id=uuid.uuid4(), username=name, password_hash="x", role=role, is_active=True)
    db.add(user)
    db.flush()
    return user


def _credential(db, owner, *, admin_power=False, minutes=30, active=True):
    cred = m.TemporaryCredential(id=uuid.uuid4(), user_id=owner.id, temp_username="t-" + uuid.uuid4().hex[:10],
                                 credential_hash="x", minted_with_admin_power=admin_power, is_active=active,
                                 deactivate_at=NOW + timedelta(minutes=minutes),
                                 expires_at=NOW + timedelta(minutes=minutes))
    db.add(cred)
    return cred


# --------------------------------------------------------------------------- the records of the last start

@pytest.mark.parametrize("key,record,on,off", [
    (rbm.ADMIN_ON_DEMAND, "admin_surface_mode", {"mode": "on_demand"}, {"mode": "combined"}),
    (rbm.PERSONAL_PROFILE, "deployment_profile", {"profile": "personal"}, {"profile": "standard"}),
])
def test_a_start_record_keeps_its_row_while_it_says_so(make, key, record, on, off):
    """Written in the transaction that writes the record (as each start does, app/core/surface_mode.py and
    app/core/deployment_profile.py), removed by the one that writes the other value; a record rolled back leaves no
    row. Mutation: dropping the record's key from _SETTINGS leaves no row: caught."""
    db = make()
    settings_store.write(db, record, on)
    db.rollback()
    assert key not in _rows(make)
    settings_store.write(db, record, on)
    db.commit()
    rows = _rows(make)
    assert rows[key][0] == "0.37.0"
    assert rows[key][1:] == rbm.texts(key)
    settings_store.write(db, record, off)
    db.commit()
    assert key not in _rows(make)


def test_the_surface_and_the_profile_are_read_from_their_records(make):
    db = make()
    from app.core import deployment_profile, surface_mode
    assert (surface_mode.MODE_KEY, deployment_profile.RECORD_KEY) == ("admin_surface_mode", "deployment_profile")
    assert rbm.holding(db) == []


# --------------------------------------------------------------------------- credentials without administrator power

def test_a_credential_without_administrator_power_keeps_the_row_only_while_its_owner_is_an_administrator(make):
    """Both ways: the mint for an administrator writes it; a demotion removes it and a promotion writes it again (the
    role's change, as _set_role makes it); a revoke removes it. Mutations: dropping `u.role = 'ADMIN'` from the
    question keeps the row for a user's credential; dropping "role" from the changes users move leaves the promotion
    without a row: both caught."""
    db = make()
    ada, bob = _person(db, "ada", m.RoleEnum.ADMIN), _person(db, "bob")
    db.commit()
    _credential(db, bob)
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)           # a user's own credential: nothing to withhold
    cred = _credential(db, ada)
    db.commit()
    assert rbm.CREDENTIALS in _rows(make)
    ada.role = m.RoleEnum.USER
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)
    ada.role = m.RoleEnum.ADMIN
    db.commit()
    assert rbm.CREDENTIALS in _rows(make)
    cred.is_active = False
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)


def test_a_credential_made_with_administrator_power_or_of_an_earlier_release_keeps_no_row(make):
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    _credential(db, ada, admin_power=True)
    cred = _credential(db, ada)
    cred.minted_with_admin_power = None
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)


@pytest.mark.parametrize("ends", ["validity", "lifetime", "slot", "deleted", "owner deleted"])
def test_the_row_ends_with_the_credentials_force(make, ends):
    """What an earlier release accepts no more (its validity or lifetime over, its connection finished) ends the row
    at the pruner's next pass; a credential deleted, or its owner, at the commit. Mutations: dropping the
    deactivate_at or the slot_released_at term from the question keeps the row: caught."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    cred = _credential(db, ada)
    db.commit()
    assert rbm.CREDENTIALS in _rows(make)
    if ends == "validity":
        cred.deactivate_at = NOW - timedelta(seconds=1)
        cred.expires_at = NOW + timedelta(hours=1)
    elif ends == "lifetime":
        cred.expires_at = NOW - timedelta(seconds=1)
    elif ends == "slot":
        cred.slot_released_at = NOW
    elif ends == "deleted":
        db.delete(cred)
    else:
        db.delete(cred)
        db.flush()
        db.delete(ada)
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)


def test_an_expiry_ends_the_row_at_the_pruners_pass_not_before(make, monkeypatch):
    """Nothing is written when a credential's time runs out: the row stays until the pruner's pass (or a start, or
    downgrade-blockers) asks again."""
    from app.core import retention
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    _credential(db, ada, minutes=5)
    db.commit()
    later = NOW + timedelta(minutes=10)
    monkeypatch.setattr(rbm, "_utcnow", lambda: later)
    assert rbm.CREDENTIALS in _rows(make)
    monkeypatch.setattr(retention, "JOBS", [j for j in retention.JOBS if j.name == "rollback_markers"])
    result = dict(retention.run_pass(make, now=later))
    assert "rollback_markers" in result and result["rollback_markers"] is not None
    assert rbm.CREDENTIALS not in _rows(make)


def test_a_transaction_rolled_back_leaves_no_row(make):
    """The row is written in the transaction of the change: rolled back, both are gone. Mutation: writing the row in
    a transaction of its own (a commit in sync) leaves it: caught."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    db.commit()
    _credential(db, ada)
    db.flush()
    rbm.sync(db, rbm.CREDENTIALS)
    db.rollback()
    assert rbm.CREDENTIALS not in _rows(make)


# --------------------------------------------------------------------------- the deployment's discovery

@pytest.mark.parametrize("setting,value", [("directory_discovery", "exact_username"), ("directory_discovery", "off"),
                                           ("share_with_contacts_only", True), ("default_reachable_by", "contacts"),
                                           ("default_findable_by", "contacts"), ("default_findable_by", "nobody")])
def test_a_narrower_discovery_in_env_or_saved_keeps_the_row(make, monkeypatch, setting, value):
    """From .env at the start (sync_all, as check_at_start runs it), and from a save of the settings at its commit;
    the same value back removes it. Mutation: deleting the `!= contacts.ANYONE` term misses findable: caught."""
    from app.core.config import settings
    db = make()
    rbm.sync_all(db)
    db.commit()
    assert rbm.DISCOVERY not in _rows(make)
    monkeypatch.setattr(settings, setting, value)
    rbm.sync_all(db)
    db.commit()
    assert rbm.DISCOVERY in _rows(make)
    monkeypatch.undo()
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.37.0")
    rbm.sync_all(db)
    db.commit()
    assert rbm.DISCOVERY not in _rows(make)
    settings_store.write(db, "global", {setting: value})
    db.commit()
    assert rbm.DISCOVERY in _rows(make)
    settings_store.write(db, "global", {})
    db.commit()
    assert rbm.DISCOVERY not in _rows(make)


def test_the_personal_profiles_own_values_are_its_row_not_discoverys(make, monkeypatch):
    """Under DEPLOYMENT_PROFILE=personal the policy in force is narrowed by the profile, which its own row stands for;
    the deployment's own values decide this row. Mutation: reading the policy in force (own=False): caught."""
    from app.core.config import settings
    from app.core import contacts
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    db = make()
    assert contacts.policy(db).discovery == contacts.EXACT
    assert rbm.holds(db, rbm.DISCOVERY) is False


# --------------------------------------------------------------------------- the reader and the host tool

def _all_rows_written(make, monkeypatch):
    from app.core.config import settings
    db = make()
    settings_store.write(db, "admin_surface_mode", {"mode": "on_demand"})
    settings_store.write(db, "deployment_profile", {"profile": "personal"})
    _credential(db, _person(db, "ada", m.RoleEnum.ADMIN))
    db.commit()
    monkeypatch.setattr(settings, "share_with_contacts_only", True)
    rbm.sync_all(db)
    db.commit()
    return db


def test_an_earlier_release_refuses_on_each_row_and_starts_with_the_escape(make, monkeypatch):
    """As 0.36.1 reads the table at its start: refused, each row named with its reason and undo; with
    ALLOW_START_ON_NEWER_DATA it starts and warns of each."""
    db = _all_rows_written(make, monkeypatch)
    assert set(rbm.KEYS) <= set(_rows(make))
    with pytest.raises(dr.NewerDataRefusal) as refused:
        dr.check(db.connection(), "0.36.1", allow=False)
    for key in rbm.KEYS:
        reason, undo = rbm.texts(key)
        assert f"({key}): {reason}" in str(refused.value) and undo in str(refused.value), key
    assert {r.key for r in dr.check(db.connection(), "0.36.1", allow=True)} >= set(rbm.KEYS)
    assert {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.37.0")} & set(rbm.KEYS) == set()


def _dockvault():
    spec = importlib.util.spec_from_file_location("dockvault_for_rollback_rows", ROOT / "dockvault.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_downgrade_blockers_names_each_row_and_dockvault_lists_it(make, monkeypatch):
    """The host's downgrade-blockers answer, as dockvault.py update reads it: every row a blocker. A row whose state
    ended by time is gone first (in_line), and one that could not be written is named from its state."""
    from app.core import compliance_marker, host_compliance
    monkeypatch.setattr(compliance_marker, "sync", lambda db, **kw: False)
    db = _all_rows_written(make, monkeypatch)
    answer = {"ok": True, "target": "0.36.1", "blockers": host_compliance.downgrade_blockers(db, "0.36.1")}
    listed = _dockvault().parse_downgrade_blockers(answer)
    assert {b["key"] for b in listed} >= set(rbm.KEYS)
    for blocker in listed:
        if blocker["key"] in rbm.KEYS:
            assert (blocker["reason"], blocker["undo"]) == rbm.texts(blocker["key"])
            assert blocker["requires_at_least"] == "0.37.0"
    # The credential ended meanwhile: gone before the answer, without a pass.
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW + timedelta(hours=2))
    keys = {b["key"] for b in host_compliance.downgrade_blockers(make(), "0.36.1")}
    assert rbm.CREDENTIALS not in keys and rbm.ADMIN_ON_DEMAND in keys


def test_downgrade_blockers_names_a_row_it_could_not_write_from_its_state(make, monkeypatch):
    """Mutation: dropping the names from the state in downgrade_blockers answers nothing: caught."""
    from app.core import compliance_marker, host_compliance
    monkeypatch.setattr(compliance_marker, "sync", lambda db, **kw: False)
    db = make()
    _credential(db, _person(db, "eve", m.RoleEnum.ADMIN))
    db.commit()
    db.execute(text("DELETE FROM data_requirements"))     # as a commit that could not write the row leaves it
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)

    def broken(db, **kw):
        raise RuntimeError("cannot write")
    monkeypatch.setattr(rbm, "sync_all", broken)
    keys = {b["key"] for b in host_compliance.downgrade_blockers(make(), "0.36.1")}
    assert rbm.CREDENTIALS in keys


# --------------------------------------------------------------------------- the listeners

def test_a_commit_that_moved_nothing_runs_no_statement_of_its_own(make):
    """An ordinary commit (a row of another table changed) sends exactly its own UPDATE: no lock, no question, no
    write of the table. Mutation: syncing every row at every commit: caught."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    db.commit()
    assert ada.username == "ada"        # loaded again after the commit, before the statements are counted
    sent = []
    engine = db.get_bind()

    def seen(conn, cursor, statement, parameters, context, executemany):
        sent.append(statement)
    event.listen(engine, "before_cursor_execute", seen)
    try:
        ada.email = "ada@example.org"
        db.commit()
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert len(sent) == 1 and sent[0].lstrip().upper().startswith("UPDATE USERS"), sent


@pytest.mark.parametrize("module", ["app.api.api_server", "app.api.admin_server", "app.sftp.sftp_server",
                                    "app.core.host_operator"])
def test_every_process_listens(module):
    """The web app, the administration on demand, the SFTP server and the host command (which loads the models
    before it changes anything) each have the listeners once their module is loaded."""
    code = ("import sys; sys.path[:0] = [%r, %r]\n"
            "from _bare_api_env import set_bare_api_env; set_bare_api_env()\n"
            "import importlib; importlib.import_module(%r)\n"
            "import app.core.models\n"
            "from sqlalchemy.orm import Session; print(getattr(Session, '_rollback_markers_installed', False))\n"
            % (str(ROOT), str(ROOT / "tests"), module))
    done = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), capture_output=True, text=True, timeout=240)
    assert done.stdout.strip().splitlines()[-1:] == ["True"], done.stderr[-2000:]


def test_the_models_install_the_listeners():
    source = (ROOT / "app" / "core" / "models.py").read_text(encoding="utf-8")
    assert source.count("_rollback_markers.install()") == 1


# --------------------------------------------------------------------------- the contract

_STATE_COLUMNS = {"temporary_credentials": set(rbm._CHANGES["temporary_credentials"][2]), "users": {"role"}}


def _functions(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _touches(function) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "touch"
               for n in ast.walk(function))


def test_every_write_that_bypasses_the_orm_brings_the_rows_in_line():
    """A bulk update or delete of temporary credentials or accounts that writes a column a row reads, and every SQL
    statement that updates or deletes those tables, is in a function that touches the rows; every assignment of an
    account's role is _set_role's (an ORM write the listener sees). Mutation: removing the touch from
    release_expired_slots: caught."""
    found, roles = [], []
    for path in sorted((ROOT / "app").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        where = path.relative_to(ROOT).as_posix()
        for function in _functions(tree):
            for node in ast.walk(function):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if (isinstance(target, ast.Attribute) and target.attr == "role"
                                and ast.get_source_segment(source, target.value) in ("user", "account", "owner")):
                            roles.append((where, function.name))
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in ("update", "delete") and node.args[:1]
                        and isinstance(node.args[0], ast.Dict) or (isinstance(node, ast.Call)
                                                                   and isinstance(node.func, ast.Attribute)
                                                                   and node.func.attr == "delete" and not node.args)):
                    chain = ast.get_source_segment(source, node.func.value) or ""
                    if not re.search(r"TemporaryCredential|cred_model|query\(User\)", chain):
                        continue
                    if node.func.attr == "update":
                        keys = {getattr(k, "attr", getattr(k, "value", None)) for k in node.args[0].keys}
                        table = "users" if "query(User)" in chain else "temporary_credentials"
                        if not keys & _STATE_COLUMNS[table]:
                            continue
                    found.append((where, function.name, _touches(function)))
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    sql = node.value
                    hit = re.search(r"\b(UPDATE\s+temporary_credentials\b[^;]*?\bSET\b(?P<set>.*)"
                                    r"|DELETE\s+FROM\s+(temporary_credentials|users)\b"
                                    r"|UPDATE\s+users\b[^;]*?\bSET\b(?P<uset>.*))", sql, re.I | re.S)
                    if not hit:
                        continue
                    columns = _STATE_COLUMNS["temporary_credentials"]
                    if hit.group("set") is not None and not any(
                            re.search(rf"\b{c}\s*=", hit.group("set")) for c in columns):
                        continue
                    if hit.group("uset") is not None and not re.search(r"\brole\s*=", hit.group("uset")):
                        continue
                    found.append((where, function.name, _touches(function)))
    assert sorted(set(roles)) == [("app/api/api_server.py", "_set_role")]
    assert found, "the bulk writes of temporary credentials were not found"
    assert [f for f in found if not f[2]] == []


def test_the_listener_sees_each_change_that_moves_a_row(make):
    """New, changed and deleted objects, by the table and the column."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    db.commit()
    cred = _credential(db, ada)
    assert rbm.changed_rows(db) == {rbm.CREDENTIALS}
    db.commit()
    for column, value in (("is_active", False), ("slot_released_at", NOW), ("deactivate_at", NOW),
                          ("expires_at", NOW), ("minted_with_admin_power", True)):
        setattr(cred, column, value)
        assert rbm.changed_rows(db) == {rbm.CREDENTIALS}, column
        db.rollback()
    ada.email = "a@example.org"
    assert rbm.changed_rows(db) == set()
    ada.role = m.RoleEnum.USER
    assert rbm.changed_rows(db) == {rbm.CREDENTIALS}
    db.rollback()
    db.delete(ada)
    assert rbm.changed_rows(db) == {rbm.CREDENTIALS}
    db.rollback()
    settings_store.write(db, "global", {"directory_discovery": "off"})
    db.add(m.SystemSetting(key="something_else", value={}))
    assert rbm.DISCOVERY in db.info.get(rbm._TOUCHED, set())
    assert rbm.changed_rows(db) == set()
    db.rollback()
    assert rbm._TOUCHED not in db.info


def test_each_start_brings_every_row_in_line(make, monkeypatch):
    """check_at_start, in a transaction of its own: the rows read from .env written or removed. Never raises."""
    from contextlib import contextmanager
    from app.core import database
    from app.core.config import settings

    @contextmanager
    def context():
        db = make()
        try:
            yield db
        finally:
            db.close()
    monkeypatch.setattr(database, "get_db_context", context)
    monkeypatch.setattr(settings, "directory_discovery", "off")
    assert rbm.check_at_start()[rbm.DISCOVERY] is True
    assert rbm.DISCOVERY in _rows(make)
    monkeypatch.setattr(settings, "directory_discovery", "prefix")
    assert rbm.check_at_start()[rbm.DISCOVERY] is False
    assert rbm.DISCOVERY not in _rows(make)

    @contextmanager
    def broken():
        raise RuntimeError("no database")
        yield
    monkeypatch.setattr(database, "get_db_context", broken)
    assert rbm.check_at_start() is None


def test_the_start_brings_the_rows_in_line_after_its_records_and_before_anything_is_served():
    """In the start's work, under its turn: after the surface and the profile are recorded, before the schema is
    marked ready and before the background loops (and the requests) start. Mutation: removing the call: caught."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    (lifespan,) = [n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "lifespan"]
    body = ast.get_source_segment(source, lifespan)
    at = body.index("rollback_markers.check_at_start()")
    assert body.count("rollback_markers.check_at_start()") == 1
    assert body.index("_end_sessions_on_a_new_surface_mode()") < at
    assert body.index("_record_the_deployment_profile(") < at
    assert at < body.index("one_at_a_time.mark_ready(") < body.index("asyncio.create_task(")
