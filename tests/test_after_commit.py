"""The one after-commit dispatcher (app/core/after_commit.py).

A step queues what it wants done after its transaction commits; the handler of its kind receives it once the
outermost transaction commits, and nothing does when it ends any other way. A savepoint released before that hands
nothing over (SQLAlchemy calls the listener for a release too), and work queued inside a savepoint that rolls back
goes with it. Its listeners are added once, with the models, before any session exists: a listener added to the
Session class while a commit runs its listeners made that commit raise ("deque mutated during iteration") after the
rows were already in the database, which is what happened when a module that listened on its own was first imported
inside another module's notice delivery.
"""
import ast
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import Column, Integer, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import after_commit  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def db():
    session = sessionmaker(bind=create_engine("sqlite://"))()
    session.execute(text("SELECT 1"))
    yield session
    session.close()


@pytest.fixture
def got(monkeypatch):
    out = []
    monkeypatch.setitem(after_commit._HANDLERS, "test-kind", out.extend)
    return out


def test_queued_work_is_handed_over_after_the_commit_in_order(db, got):
    after_commit.later(db, "test-kind", 1)
    after_commit.later(db, "test-kind", 2)
    assert got == []
    db.commit()
    assert got == [1, 2]
    assert after_commit.pending(db, "test-kind") == []


def test_a_rollback_drops_the_work_and_a_later_commit_does_not_hand_it_over(db, got):
    after_commit.later(db, "test-kind", 1)
    db.rollback()
    db.execute(text("SELECT 1"))
    db.commit()
    assert got == []


def test_only_the_end_of_the_outermost_transaction_drops_the_work(db, got):
    after_commit.later(db, "test-kind", 1)
    after_commit._after_transaction_end(db, SimpleNamespace(parent=object()))
    assert after_commit.pending(db, "test-kind") == [1]
    after_commit._after_transaction_end(db, SimpleNamespace(parent=None))
    assert after_commit.pending(db, "test-kind") == []


@pytest.fixture
def steps(tmp_path):
    """A session on a database file with a table for the step's rows, and the engine, so another connection can
    read what is committed."""
    engine = create_engine(f"sqlite:///{tmp_path / 'steps.db'}")
    with engine.begin() as c:
        c.execute(text("CREATE TABLE steps (id INTEGER PRIMARY KEY)"))
    session = sessionmaker(bind=engine)()
    yield session, engine
    session.close()
    engine.dispose()


def _release_a_savepoint(session):
    """What the rollback markers do inside every commit that moves one (app/core/rollback_markers.py): a savepoint,
    released."""
    if session.in_nested_transaction():
        return
    point = session.begin_nested()
    session.execute(text("SELECT 1"))
    point.commit()


def test_a_savepoint_released_inside_the_commit_hands_nothing_over_before_the_rows_can_be_read(steps, monkeypatch):
    db, engine = steps
    seen = []

    def handle(items):
        with engine.connect() as other:
            seen.append((list(items), other.execute(text("SELECT count(*) FROM steps")).scalar()))
    monkeypatch.setitem(after_commit._HANDLERS, "test-kind", handle)
    event.listen(db, "before_commit", _release_a_savepoint)
    db.execute(text("INSERT INTO steps (id) VALUES (1)"))
    after_commit.later(db, "test-kind", "told")
    db.commit()
    assert seen == [(["told"], 1)]


def test_a_commit_that_fails_after_a_savepoint_was_released_hands_nothing_over(steps, got):
    db, _engine = steps

    def release_then_fail(session):
        if session.in_nested_transaction():
            return
        _release_a_savepoint(session)
        raise RuntimeError("the commit failed")
    event.listen(db, "before_commit", release_then_fail)
    db.execute(text("INSERT INTO steps (id) VALUES (1)"))
    after_commit.later(db, "test-kind", "told")
    with pytest.raises(RuntimeError, match="the commit failed"):
        db.commit()
    assert got == []
    db.rollback()
    assert after_commit.pending(db, "test-kind") == []
    event.remove(db, "before_commit", release_then_fail)
    db.execute(text("SELECT 1"))
    db.commit()
    assert got == []


def test_a_released_savepoint_hands_nothing_over_and_its_work_waits_for_the_commit(db, got):
    point = db.begin_nested()
    after_commit.later(db, "test-kind", "inside")
    point.commit()
    assert got == [] and after_commit.pending(db, "test-kind") == ["inside"]
    db.commit()
    assert got == ["inside"]


def test_work_queued_inside_a_savepoint_that_rolls_back_is_dropped_with_it(db, got):
    after_commit.later(db, "test-kind", "before")
    point = db.begin_nested()
    after_commit.later(db, "test-kind", "inside")
    point.rollback()
    after_commit.later(db, "test-kind", "after")
    assert after_commit.pending(db, "test-kind") == ["before", "after"]
    db.commit()
    assert got == ["before", "after"]


def test_work_released_into_a_savepoint_goes_with_that_savepoint_when_it_rolls_back(db, got):
    kept = db.begin_nested()
    inner = db.begin_nested()
    after_commit.later(db, "test-kind", "kept")
    inner.commit()
    kept.commit()
    dropped = db.begin_nested()
    inner = db.begin_nested()
    after_commit.later(db, "test-kind", "dropped")
    inner.commit()
    assert after_commit.pending(db, "test-kind") == ["kept", "dropped"]
    dropped.rollback()
    assert got == [] and after_commit.pending(db, "test-kind") == ["kept"]
    db.commit()
    assert got == ["kept"]


@pytest.mark.parametrize("around_ends, handed_over", [("rollback", []), ("commit", ["in the flush"])])
def test_a_savepoint_opened_during_a_flush_hands_its_work_to_the_savepoint_around_the_flush(got, around_ends,
                                                                                             handed_over):
    """A savepoint opened while a flush runs (from a flush listener) has the flush's own subtransaction as its
    parent, which is not a savepoint: its work still belongs to the savepoint around the flush, and goes with it when
    that one rolls back. Mutation: the release giving the work to its immediate parent's level (the transaction): the
    rollback case caught."""
    class Base(DeclarativeBase):
        pass

    class Row(Base):
        __tablename__ = "rows"
        id = Column(Integer, primary_key=True)

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    opened = []

    def during_the_flush(session, _context):
        if opened:
            return
        point = session.begin_nested()
        opened.append(point.parent.nested)
        after_commit.later(session, "test-kind", "in the flush")
        point.commit()
    try:
        db.execute(text("SELECT 1"))
        around = db.begin_nested()
        event.listen(db, "after_flush", during_the_flush)
        db.add(Row(id=1))
        db.flush()
        assert opened == [False]
        assert got == [] and after_commit.pending(db, "test-kind") == ["in the flush"]
        getattr(around, around_ends)()
        db.commit()
        assert got == handed_over
    finally:
        db.close()
        engine.dispose()


def test_each_kind_gets_its_items_in_the_order_queued_whatever_savepoint_they_were_queued_in(db, monkeypatch):
    calls = []
    monkeypatch.setitem(after_commit._HANDLERS, "test-kind", lambda items: calls.append(("test-kind", list(items))))
    monkeypatch.setitem(after_commit._HANDLERS, "test-other", lambda items: calls.append(("test-other", list(items))))
    after_commit.later(db, "test-kind", 1)
    point = db.begin_nested()
    after_commit.later(db, "test-other", "a")
    after_commit.later(db, "test-kind", 2)
    point.commit()
    after_commit.later(db, "test-kind", 3)
    db.commit()
    assert calls == [("test-kind", [1, 2, 3]), ("test-other", ["a"])]


def test_a_failing_handler_is_reported_and_neither_undoes_the_commit_nor_stops_the_others(db, got, monkeypatch,
                                                                                           capsys):
    def fail(items):
        raise ValueError("no")
    monkeypatch.setitem(after_commit._HANDLERS, "test-fails", fail)
    after_commit.later(db, "test-fails", 1)
    after_commit.later(db, "test-kind", 2)
    db.commit()
    assert got == [2]
    assert "test-fails: ValueError" in capsys.readouterr().out


def test_the_listeners_are_on_the_session_class_once_the_models_are_imported():
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    import app.core.models  # noqa: F401
    assert event.contains(Session, "after_commit", after_commit._after_commit)
    assert event.contains(Session, "after_transaction_end", after_commit._after_transaction_end)


def test_a_module_first_imported_while_a_commit_hands_over_its_work_does_not_break_that_commit():
    """In a fresh process: an auditor right notice is committed while nothing has imported the legal holds
    module, and its delivery imports the web app (as the real delivery does), which imports it. The commit
    returns and the notice is delivered."""
    script = textwrap.dedent("""
        import sys
        from sqlalchemy import create_engine, text
        from sqlalchemy.orm import sessionmaker
        from app.core import auditor_rights
        assert "app.core.legal_holds" not in sys.modules
        assert "app.api.api_server" not in sys.modules
        delivered = []

        def deliver(notices):
            from app.api import api_server  # noqa: F401 -- as the real delivery does, first here
            delivered.extend(notices)

        auditor_rights.deliver = deliver
        db = sessionmaker(bind=create_engine("sqlite://"))()
        db.execute(text("SELECT 1"))
        auditor_rights.queue(db, {"event": "lapsed"})
        db.commit()
        assert "app.core.legal_holds" in sys.modules, "the delivery imported it"
        assert delivered == [{"event": "lapsed"}], delivered
        print("COMMITTED-AND-DELIVERED")
    """)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(ROOT / "tests")])
    run = subprocess.run([sys.executable, "-c", script], cwd=str(ROOT), env=env, capture_output=True, text=True,
                         timeout=300)
    assert run.returncode == 0 and "COMMITTED-AND-DELIVERED" in run.stdout, run.stdout[-2000:] + run.stderr[-4000:]
    assert "deque mutated" not in run.stderr


def test_importing_the_models_alone_installs_the_dispatcher():
    """Every session of the app uses the models, so a process that has imported them has the listeners before its
    first session: in a fresh process, nothing but the models imported."""
    script = textwrap.dedent("""
        import sys
        from sqlalchemy import event
        from sqlalchemy.orm import Session
        import app.core.models  # noqa: F401
        dispatcher = sys.modules.get("app.core.after_commit")
        assert dispatcher is not None, "the models did not import the dispatcher"
        assert event.contains(Session, "after_commit", dispatcher._after_commit)
        assert event.contains(Session, "after_transaction_end", dispatcher._after_transaction_end)
        print("INSTALLED")
    """)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(ROOT / "tests")])
    run = subprocess.run([sys.executable, "-c", script], cwd=str(ROOT), env=env, capture_output=True, text=True,
                         timeout=300)
    assert run.returncode == 0 and "INSTALLED" in run.stdout, run.stdout[-1000:] + run.stderr[-3000:]


def _listens(path: Path):
    """Each (event name, line) of a call to SQLAlchemy's event.listen in ``path`` whose event is a session's
    transaction end."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == "listen":
            names = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            yield from ((n, node.lineno) for n in names if n in ("after_commit", "after_transaction_end",
                                                                 "after_rollback", "after_soft_rollback"))
        if isinstance(node, ast.Tuple):
            # audit_signal adds its listeners from a tuple of (name, fn) pairs.
            names = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            yield from ((n, node.lineno) for n in names if n in ("after_commit", "after_transaction_end"))


def test_no_module_adds_a_transaction_end_listener_but_the_dispatcher_and_the_per_factory_audit_signal():
    """A module that needs work after a commit registers a handler; only the dispatcher (installed with the
    models) and the audit signal (installed on a session factory when the factory is made, app/core/database.py)
    add listeners for a transaction's end."""
    found = {}
    for path in sorted((ROOT / "app").rglob("*.py")):
        hits = list(_listens(path))
        if hits:
            found[path.relative_to(ROOT).as_posix()] = sorted({n for n, _ in hits})
    assert found == {"app/core/after_commit.py": ["after_commit", "after_transaction_end"],
                     "app/core/audit_signal.py": ["after_commit", "after_transaction_end"]}
