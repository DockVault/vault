"""Client tasks (app/core/client_tasks.py): the catalog, its contract with the browser's handlers, and the progress
table, offline.

  * the catalog holds the one task there is, and the start's contract holds;
  * the contract: a task with no browser handler of the same key and version fails it, at the start too; a
    definition with a field out of its set fails it;
  * the browser's handler list (static/js/client_tasks.js): what the server reads and what the script itself holds
    are the same, and a line between the markers in any other form is refused;
  * client_task_progress: the plan's columns, one row per unit of each scope, built at the start on an install that
    lacks it without changing any other table, and deleted with the person and with the vault;
  * the audit actions a task may write are in the audit catalog.
"""
import dataclasses
import json
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _insert, _metadata, _person, _rows, _vault, world  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import audit_catalog, client_tasks as ct, database, person_erase  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
NOTES = [("notes.encrypt", 1)]     # listed in the shipped script
HARNESS = Path(__file__).parent / "js" / "client_tasks.js"
SHIPPED = ROOT / "static" / "js" / "client_tasks.js"


def _done(db, user_id=None, vault_id=None):
    return False


def _kept(db, unit):
    return True


def _task(**changes):
    """A test-only task, well defined."""
    task = ct.ClientTask(key="test.only", version=1, trigger=ct.PRODUCT, mode=ct.BACKGROUND, scope=ct.SCOPE_USER,
                         needs=(ct.UNLOCKED_KEY, "capability:wrap-v3", "client-version:0.38.0"),
                         access_before_done=ct.OLD_WAY,
                         steps=(ct.TaskStep("add", ("POST /client-tasks/{key}/steps",)),),
                         audit=("client_task_completed",), derive_done=_done, keeps_old_until_done=_kept)
    return dataclasses.replace(task, **changes)


def _entry(key, version, run="runForTest", routes=("POST /client-tasks/{key}/steps",)):
    listed = ", ".join(f"'{r}'" for r in routes)
    return f"    {{ key: '{key}', version: {version}, routes: [{listed}], run: {run} }},"


def _js(*entries):
    """The shipped script with ``entries``, and no others, between its markers."""
    head, rest = SHIPPED.read_text(encoding="utf-8").split(ct.BEGIN_MARKER + "\n")
    tail = rest[rest.index(ct.END_MARKER):]
    return head + ct.BEGIN_MARKER + "\n" + "".join(e + "\n" for e in entries) + tail


# --------------------------------------------------------------------------------------------------- the catalog

def test_the_catalog_holds_the_one_task_there_is_and_the_start_contract_holds():
    assert [(t.key, t.version, t.mode) for t in ct.CATALOG] == [NOTES[0] + (ct.BACKGROUND,)]
    assert ct.contract_problems() == []
    api._assert_client_task_boot_contract()
    assert ct.browser_handlers() == frozenset(NOTES)
    assert ct.BROWSER_HANDLERS_FILE == SHIPPED


def test_a_test_only_task_without_a_handler_fails_the_contract():
    task = _task()
    assert ct.contract_problems([task], handlers=frozenset({("test.only", 1)})) == []
    for handlers in (frozenset(), frozenset({("test.only", 2)}), frozenset({("test.other", 1)})):
        problems = ct.contract_problems([task], handlers=handlers)
        assert problems == ["tasks with no browser handler of the same key and version: test.only version 1"], handlers


def test_the_start_refuses_a_task_without_a_handler_in_the_shipped_list(monkeypatch, tmp_path):
    # Read from the script as the start reads it: the task listed there passes; the list without it stops the start.
    script = tmp_path / "client_tasks.js"
    monkeypatch.setattr(ct, "BROWSER_HANDLERS_FILE", script)
    monkeypatch.setattr(ct, "CATALOG", (_task(),))
    script.write_text(_js(_entry("test.only", 1)), encoding="utf-8")
    api._assert_client_task_boot_contract()
    script.write_text(_js(), encoding="utf-8")
    with pytest.raises(RuntimeError, match="no browser handler of the same key and version: test.only version 1"):
        api._assert_client_task_boot_contract()
    script.write_text(_js("    // " + _entry("test.only", 1).strip()), encoding="utf-8")
    with pytest.raises(RuntimeError, match="handler list cannot be read: line .* is not one handler entry"):
        api._assert_client_task_boot_contract()
    script.unlink()
    with pytest.raises(RuntimeError, match="handler list cannot be read"):
        api._assert_client_task_boot_contract()


def test_a_task_listed_twice_fails_the_contract():
    problems = ct.contract_problems([_task(), _task()], handlers=frozenset({("test.only", 1)}))
    assert problems == ["'test.only' version 1 is in the catalog twice"]
    assert ct.contract_problems([_task(), _task(version=2)], handlers=frozenset({("test.only", 1), ("test.only", 2)})) \
        == []


@pytest.mark.parametrize("changes,said", [
    ({"key": "Test.Only"}, "the key is not"),
    ({"key": "t" * 65}, "the key is not"),
    ({"version": 0}, "the version is not"),
    ({"version": True}, "the version is not"),
    ({"trigger": "someone"}, "unknown trigger"),
    ({"mode": "now"}, "unknown mode"),
    ({"modes": ("now",)}, "unknown modes"),
    ({"scope": "everyone"}, "unknown scope"),
    ({"needs": ("a-key",)}, "unknown needs"),
    ({"needs": ("client-version:1.2",)}, "unknown needs"),
    ({"access_before_done": "open"}, "unknown access before done"),
    ({"steps": ()}, "no steps"),
    ({"steps": ("add",)}, "a step is not a named TaskStep"),
    ({"steps": (ct.TaskStep("add", ()),)}, "names no routes"),
    ({"steps": (ct.TaskStep("add", ("/client-tasks",)),)}, "names no routes, or one not as"),
    ({"steps": (ct.TaskStep("add", ("POST /a",)), ct.TaskStep("add", ("POST /b",)))}, "two steps have the same name"),
    ({"deadline": ct.Deadline(days=0)}, "the deadline is not"),
    ({"deadline": ct.Deadline(days=7, then_blocking=True)}, "which its modes do not allow"),
    ({"audit": ("client_task_never_heard_of",)}, "audit actions not in the audit catalog"),
    ({"step_up": "admin.nothing.write"}, "unknown step-up"),
    ({"trigger": ct.ADMIN}, "an administrator starts it, so it needs a step-up"),
    ({"derive_done": None}, "derive_done is not callable"),
    ({"says": "Two\nlines."}, "says is not one line"),
    ({"why": "x" * 201}, "why is not one line"),
    ({"meanwhile": None}, "meanwhile is not one line"),
    ({"says": " Spaced around. "}, "says is not one line"),
    ({"tells_admins": "Two\nlines."}, "tells_admins is not one line"),
])
def test_a_definition_out_of_its_set_fails_the_contract(changes, said):
    assert ct.definition_problems(_task()) == []
    problems = ct.contract_problems([_task(**changes)], handlers=frozenset({("test.only", 1)}))
    assert any(said in p for p in problems), problems


@pytest.mark.parametrize("access", [ct.OLD_WAY, ct.READ_ONLY])
def test_a_task_whose_items_open_before_it_is_done_names_the_servers_check_that_the_old_form_stays(access):
    """Data stays readable if a task fails half way: where an item not yet changed opens the old way or read only,
    the definition names the server's own check that an item's old form is kept until its new one is stored, which
    the task's routes ask before they drop one (refuse_unless_old_form_kept). Without one the start refuses the
    catalog; a task whose items wait (locked meanwhile) needs none."""
    assert ct.definition_problems(_task(access_before_done=access)) == []
    for missing in (None, "not callable"):
        problems = ct.definition_problems(_task(access_before_done=access, keeps_old_until_done=missing))
        assert problems == [f"'test.only' version 1: its items open {access.replace('-', ' ')} before it is done, "
                            "so it names keeps_old_until_done, the server's check that an item's old form is kept "
                            "until its new one is stored"], problems
    assert ct.definition_problems(_task(access_before_done=ct.WAIT, keeps_old_until_done=None)) == []


def test_what_a_definition_may_be():
    # A deadline that turns a consent task blocking, when blocking is among its modes; an administrator's task with a
    # step-up the vault knows; each scope and each way an item opens meanwhile.
    good = [_task(trigger=ct.CONSENT, modes=(ct.BLOCKING,), deadline=ct.Deadline(days=30, then_blocking=True)),
            _task(trigger=ct.ADMIN, step_up="admin.settings.write", mode=ct.BLOCKING),
            _task(deadline=ct.Deadline(days=1)),
            _task(says="DockVault adds a newer kind of key to your account.", why="x" * 200,
                  meanwhile="Everything keeps working.")]
    good += [_task(scope=s) for s in ct.SCOPES] + [_task(access_before_done=a) for a in ct.ACCESS_BEFORE_DONE]
    for task in good:
        assert ct.definition_problems(task) == [], task
    assert _task(modes=(ct.BLOCKING, ct.BACKGROUND)).allowed_modes() == (ct.BACKGROUND, ct.BLOCKING)


# --------------------------------------------------------------------------------------- the browser's handler list

def test_the_handler_list_is_read_in_its_one_form():
    assert ct.parse_browser_handlers(_js(_entry("key.create", 1), "", _entry("wrap.add-pq", 3))) == \
        frozenset({("key.create", 1), ("wrap.add-pq", 3)})
    begin, end = ct.BEGIN_MARKER, ct.END_MARKER
    refused = {
        "no markers": "const HANDLERS = [];\n",
        "begin twice": _js().replace(begin, begin + "\n" + begin, 1),
        "end before begin": f"{end}\n{_entry('a.b', 1)}\n{begin}\n",
        "a commented entry": _js("    // " + _entry("a.b", 1).strip()),
        "a block comment": _js("    /* " + _entry("a.b", 1).strip() + " */"),
        "an entry split over lines": _js("    { key: 'a.b',", "      version: 1, run: runForTest },"),
        "another quote": _js('    { key: "a.b", version: 1, run: runForTest },'),
        "a version from 0": _js(_entry("a.b", 0)),
        "a computed run": _js(_entry("a.b", 1, run="() => null")),
        "the same twice": _js(_entry("a.b", 1), _entry("a.b", 1)),
    }
    for case, text in refused.items():
        with pytest.raises(ct.ClientTaskContractError):
            ct.parse_browser_handlers(text)
            pytest.fail(case)


def _node(*args):
    node = shutil.which("node")
    assert node, "Node is required: the browser's handler list cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS), *args], capture_output=True, text=True, timeout=120, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_the_script_lists_what_the_server_reads(tmp_path):
    got = _node("listed")
    assert got["ok"] and got["found"] and [(h["key"], h["version"]) for h in got["listed"]] == NOTES
    entries = tmp_path / "entries.txt"
    lines = [_entry("key.create", 1), _entry("wrap.add-pq", 3)]
    entries.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    got = _node("load", str(entries))
    assert got["ok"] and got["found"], got
    assert {(h["key"], h["version"]) for h in got["listed"]} == ct.parse_browser_handlers(_js(*lines))
    # The script refuses a handler listed twice, as the server does.
    entries.write_text(_entry("key.create", 1) + "\n" + _entry("key.create", 1) + "\n", encoding="utf-8")
    got = _node("load", str(entries))
    assert got == {"ok": False, "error": "the handler for key.create version 1 is listed twice"}


# ------------------------------------------------------------------------------------------------- the table

PLAN_COLUMNS = {"id", "task_key", "task_version", "user_id", "vault_id", "state", "cursor", "items_done",
                "items_total", "attempts", "last_error_code", "lease_until", "lease_holder", "trigger_actor_id",
                "consented_at", "created_at", "updated_at", "completed_at", "client_version",
                # Beyond the plan's list: the mode in force for the unit, when it is not the task's own.
                "mode"}


def _fk(column):
    (fk,) = column.foreign_keys
    return fk.target_fullname, fk.ondelete


def test_the_table_has_the_columns_of_the_plan_and_nothing_else():
    t = m.ClientTaskProgress.__table__
    assert t.name == "client_task_progress"
    assert {c.name for c in t.columns} == PLAN_COLUMNS
    assert _fk(t.c.user_id) == ("users.id", "CASCADE") and _fk(t.c.vault_id) == ("vaults.id", "CASCADE")
    assert _fk(t.c.trigger_actor_id) == ("users.id", "SET NULL")
    for name in ("task_key", "task_version", "state", "items_done", "attempts", "created_at", "updated_at"):
        assert not t.c[name].nullable, name
    for name in PLAN_COLUMNS - {"id", "task_key", "task_version", "state", "items_done", "attempts", "created_at",
                                "updated_at"}:
        assert t.c[name].nullable, name
    assert t.c.state.default.arg == "pending" and t.c.task_key.type.length == ct.MAX_KEY_LENGTH
    check = next(c for c in t.constraints if getattr(c, "name", None) == "ck_client_task_progress_state")
    assert sorted(v.strip("'") for v in str(check.sqltext).split("(", 1)[1].rstrip(")").split(", ")) \
        == sorted(ct.STATES)


@pytest.fixture
def engine(tmp_path):
    md = _metadata()
    eng = sa.create_engine(f"sqlite:///{tmp_path / 'tasks.db'}")
    sa.event.listen(eng, "connect", lambda connection, _record: connection.execute("PRAGMA foreign_keys=ON"))
    yield md, eng
    eng.dispose()


def _shape(eng, skip=()):
    inspector = sa.inspect(eng)
    return {t: (sorted((c["name"], str(c["type"]), c["nullable"]) for c in inspector.get_columns(t)),
                sorted((i["name"], tuple(i["column_names"]), bool(i["unique"])) for i in inspector.get_indexes(t)),
                sorted((tuple(f["constrained_columns"]), f["referred_table"]) for f in inspector.get_foreign_keys(t)))
            for t in inspector.get_table_names() if t not in skip}


def test_the_start_builds_the_table_on_an_install_without_it_and_changes_no_other(engine, monkeypatch):
    md, eng = engine
    md.create_all(eng, tables=[t for t in md.sorted_tables if t.name != "client_task_progress"])
    before = _shape(eng)
    assert "client_task_progress" not in before and len(before) > 50
    monkeypatch.setattr(database, "Base", type("B", (), {"metadata": md}))
    monkeypatch.setattr(database, "_require_engine", lambda: eng)
    database.init_db()
    after = _shape(eng)
    assert {t: s for t, s in after.items() if t != "client_task_progress"} == before
    columns, indexes, fks = after["client_task_progress"]
    assert {c[0] for c in columns} == PLAN_COLUMNS
    assert {(i[0], i[2]) for i in indexes} >= {("uq_client_task_progress_user", True),
                                               ("uq_client_task_progress_vault", True),
                                               ("uq_client_task_progress_user_in_vault", True)}
    assert sorted(fks) == [(("trigger_actor_id",), "users"), (("user_id",), "users"), (("vault_id",), "vaults")]
    database.init_db()
    assert _shape(eng) == after
    # Nothing at the start changes the table's columns: it is new, so the lightweight migrations leave it alone.
    assert "client_task_progress" not in (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")


def test_one_row_per_unit_of_each_scope(world):
    w = world
    t = w.md.tables["client_task_progress"]
    ada, bob = _person(w, "ada"), _person(w, "bob")
    vault = _vault(w, bob, "Bob's")

    def add(task_key="test.only", task_version=1, **values):
        with w.engine.begin() as c:
            c.execute(t.insert().values(id=uuid.uuid4(), task_key=task_key, task_version=task_version, **values))

    add(user_id=ada)                                    # ada's own unit
    add(user_id=ada, vault_id=vault)                    # ada in the vault
    add(vault_id=vault)                                 # the vault
    add(user_id=bob)
    add(user_id=ada, task_version=2)                    # another version is another task
    for values in ({"user_id": ada}, {"user_id": ada, "vault_id": vault}, {"vault_id": vault}):
        with pytest.raises(sa.exc.IntegrityError):
            add(**values)
    for values in ({}, {"user_id": bob, "state": "finished"}, {"user_id": bob, "items_done": -1},
                   {"user_id": bob, "attempts": -1}):
        with pytest.raises(sa.exc.IntegrityError):
            add(task_key="test.other", **values)
    assert len(_rows(w, "client_task_progress")) == 5


def test_the_rows_go_with_the_person_and_the_vault(world, capsys):
    w = world
    _person(w, "root", role=m.RoleEnum.ADMIN)
    starter = _person(w, "starter", role=m.RoleEnum.ADMIN)
    ada, bob = _person(w, "ada"), _person(w, "bob")
    vault = _vault(w, bob, "Bob's")
    mine = _insert(w, "client_task_progress", task_key="test.only", task_version=1, user_id=ada, state="running",
                   trigger_actor_id=starter)
    _insert(w, "client_task_progress", task_key="test.only", task_version=1, user_id=ada, vault_id=vault)
    bobs = _insert(w, "client_task_progress", task_key="test.only", task_version=1, user_id=bob)
    whole = _insert(w, "client_task_progress", task_key="test.vault", task_version=1, vault_id=vault,
                    lease_holder="app-1", trigger_actor_id=starter)

    answer, code, _err = _host(capsys, "delete-person", "--with-data", "--username", "ada", "--confirm-username", "ada")
    assert code == 0, answer
    assert {r["id"] for r in _rows(w, "client_task_progress")} == {bobs, whole}
    assert mine not in {r["id"] for r in _rows(w, "client_task_progress")}

    answer, code, _err = _host(capsys, "delete-person", "--with-data", "--username", "starter",
                               "--confirm-username", "starter")
    assert code == 0, answer
    (kept,) = _rows(w, "client_task_progress", id=whole)
    assert kept["trigger_actor_id"] is None and kept["lease_holder"] == "app-1"

    answer, code, _err = _host(capsys, "delete-person", "--with-data", "--username", "bob", "--confirm-username", "bob")
    assert code == 0, answer
    assert _rows(w, "client_task_progress") == []


def test_the_erase_says_what_it_does_with_the_table():
    assert person_erase.COVERAGE["client_task_progress"] == person_erase.DELETED


# ------------------------------------------------------------------------------------------------- the audit log

def test_the_audit_actions_a_task_may_write_are_catalogued():
    want = {"client_task_started": "administration", "client_task_mode_changed": "administration",
            "client_task_deadline_set": "administration", "client_task_cancelled": "administration",
            "client_task_progress_mismatch": "security", "client_task_dropped_to_background": "zero_knowledge",
            "client_task_completed": "zero_knowledge"}
    for name, category in want.items():
        entry = audit_catalog.lookup(name)
        assert entry is not None and entry.category == category, name
    assert audit_catalog.lookup("client_task_progress_mismatch").severity == "warning"
