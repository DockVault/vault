"""A route that ends has let its locks go before the event loop goes on to another request (app/core/request_end.py),
however it ended, and every route of the app is of the class that sees to it (app/api/route.py)."""
import asyncio
import functools
import gc
import inspect
import json
from types import SimpleNamespace

import greenlet
import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from fastapi.routing import APIRoute, _IncludedRouter
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from _async_run import run_coroutine
from app.api.route import Route, _in_pieces, api_router
from app.core import database, lock_wait, request_end

pytestmark = pytest.mark.unit


@pytest.fixture
def served(monkeypatch, tmp_path):
    """An app of one router, on a database of one table, and what its routes saw: whether the request's session still
    may hold a lock at the first moment another request could run."""
    engine = create_engine(f"sqlite:///{tmp_path}/vault.db", connect_args={"check_same_thread": False})
    with engine.begin() as on:
        on.execute(text("CREATE TABLE things (name TEXT)"))
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    app, router, seen = FastAPI(), api_router(), []

    def write(db):
        db.execute(text("INSERT INTO things VALUES ('one')"))
        assert request_end.holds_a_lock(db)

    def look_next(db):
        asyncio.get_running_loop().call_soon(lambda: seen.append(request_end.holds_a_lock(db)))

    @router.get("/refuses")
    async def refuses(db: Session = Depends(database.get_db)):
        write(db)
        look_next(db)
        raise HTTPException(status_code=409, detail="no")

    @router.get("/breaks")
    async def breaks(db: Session = Depends(database.get_db)):
        write(db)
        look_next(db)
        raise ValueError("broken")

    @router.get("/waits")
    async def waits(db: Session = Depends(database.get_db)):
        write(db)
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            look_next(db)
            raise

    @router.get("/forgets")
    async def forgets(db: Session = Depends(database.get_db)):
        write(db)
        look_next(db)
        return {"names": db.execute(text("SELECT name FROM things")).scalars().all()}

    @router.get("/streams")
    async def streams(db: Session = Depends(database.get_db)):
        write(db)

        def rows():
            yield str(db.execute(text("SELECT count(*) FROM things")).scalar())
        return StreamingResponse(rows())

    @router.get("/reads")
    async def reads(db: Session = Depends(database.get_db)):
        db.execute(select(1))
        asyncio.get_running_loop().call_soon(lambda: seen.append(db.in_transaction()))
        return {}

    def refuses_first(db: Session = Depends(database.get_db)):
        write(db)
        seen.append(db)
        raise HTTPException(status_code=403, detail="no")

    @router.get("/guarded")
    async def guarded(allowed=Depends(refuses_first)):
        return {}

    @router.get("/in-a-thread")
    def in_a_thread(refuse: bool, db: Session = Depends(database.get_db)):
        write(db)
        seen.append(db)
        if refuse:
            raise HTTPException(status_code=409, detail="no")
        return {}

    app.include_router(router)
    app.state.seen, app.state.engine = seen, engine
    return app


async def _get(app, path):
    """The status and the body of a GET, asked of ``app`` with no server between."""
    path, _, query = path.partition("?")
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": query.encode(), "root_path": "",
             "headers": [(b"host", b"vault")], "client": ("127.0.0.1", 1), "server": ("vault", 80)}
    sent, asked = [], []

    async def receive():
        if asked:
            await asyncio.sleep(3600)       # the client stays
        asked.append(1)
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)
    try:
        await app(scope, receive, send)
    except ValueError:
        pass                                # answered with a 500 first
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])


def _ask(app, path):
    return run_coroutine(_get(app, path))


@pytest.mark.parametrize("left_out", [True, False])
def test_one_route_can_be_left_out_of_the_pause(left_out):
    """The mark holds under what stands around the route. Mutations: the mark not asked; every route left out."""
    kinds = []

    async def plain():
        kinds.append(type(greenlet.getcurrent()) is greenlet.greenlet)
        return "done"

    if left_out:
        plain = lock_wait.holds_the_loop(plain)

    @functools.wraps(plain)
    async def route():
        return await plain()
    app = FastAPI()
    app.router.route_class = Route
    app.get("/")(route)
    assert _ask(app, "/") == (200, b'"done"')
    assert kinds == [left_out]


def test_no_route_is_left_out_of_the_pause():
    """Each would be a route that holds everybody up while it waits: it is named here, with the reason."""
    from app.api import api_server
    assert [r.path for r in api_server.app.routes if getattr(getattr(r, "endpoint", None), "holds_the_loop", 0)] == []


@pytest.mark.parametrize("path, status", [("/refuses", 409), ("/breaks", 500), ("/forgets", 200)])
def test_a_route_that_ends_holds_no_lock_when_the_loop_goes_on(served, path, status):
    """Mutations: let_go only for an HTTPException, only for an error, or after an await; each caught."""
    answered, body = _ask(served, path)
    assert answered == status and served.state.seen == [False]
    if path == "/forgets":
        assert json.loads(body) == {"names": ["one"]}, "the answer was made before the transaction ended"
    with served.state.engine.connect() as on:
        assert on.execute(text("SELECT count(*) FROM things")).scalar() == 0, "what a route did not commit is not kept"


def test_a_request_that_is_cancelled_holds_no_lock(served):
    async def go():
        asked = asyncio.create_task(_get(served, "/waits"))
        await asyncio.sleep(0.2)
        asked.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asked
    run_coroutine(go())
    assert served.state.seen == [False]


def test_an_answer_that_is_sent_in_pieces_may_go_on_with_the_session(served):
    assert _ask(served, "/streams") == (200, b"0")


def _serve(served, path, body):
    router = api_router()
    router.get(path)(body)
    served.include_router(router)


def test_an_answer_in_pieces_waits_alone_and_lets_its_locks_go_at_its_end(served):
    """A download writes to the audit log after its last piece. Mutations: the body handed on as it is; its locks kept
    at its end."""
    import greenlet
    from app.core import lock_wait
    kinds, seen = [], served.state.seen

    async def pieces(db: Session = Depends(database.get_db)):
        async def rows():
            yield "one"
            await asyncio.sleep(0)
            kinds.append(type(greenlet.getcurrent()))
            db.execute(text("INSERT INTO things VALUES ('late')"))
            yield "two"
            asyncio.get_running_loop().call_soon(lambda: seen.append(request_end.holds_a_lock(db)))
        return StreamingResponse(rows())
    _serve(served, "/pieces", pieces)
    assert _ask(served, "/pieces") == (200, b"onetwo") and kinds == [lock_wait._Route] and seen == [False]


def test_an_answer_in_pieces_that_is_given_up_is_closed(served):
    """The client left, while the next piece was made or before it was asked for. What a download writes at its end
    waits for a lock alone too. Mutations: only the outer body closed; its end run on the loop."""
    import greenlet
    from app.core import lock_wait
    ended = []

    async def endless():
        async def rows():
            try:
                yield "one"
                await asyncio.sleep(60)
            finally:
                ended.append(type(greenlet.getcurrent()))
        return StreamingResponse(rows())
    _serve(served, "/endless", endless)

    async def go():
        asked = asyncio.create_task(_get(served, "/endless"))
        await asyncio.sleep(0.2)
        asked.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asked
        assert ended == [lock_wait._Route]
        answer = _in_pieces((await endless()).body_iterator, [])
        assert await anext(answer) == "one"
        await answer.aclose()
        assert ended == [lock_wait._Route] * 2
    run_coroutine(go())


def _a_session(monkeypatch, broken=False):
    """Stands in for a session whose transaction holds a lock."""
    def rollback():
        if broken:
            raise OSError("the connection was lost")
        db.held = False
    db = SimpleNamespace(held=True, rollback=rollback)
    monkeypatch.setattr(request_end, "holds_a_lock", lambda asked: asked.held)
    return db


def test_every_session_of_the_request_lets_go_and_a_lost_connection_changes_nothing(monkeypatch):
    """Mutations: only the last one noted; only the first let go; an error of the rollback raised."""
    request_end.begin()
    lost, first, last = _a_session(monkeypatch, broken=True), _a_session(monkeypatch), _a_session(monkeypatch)
    for db in (lost, first, last):
        request_end.of_the_request(db)
    request_end.let_go()
    assert [db.held for db in (lost, first, last)] == [True, False, False]


def test_a_statement_with_many_rows_may_hold_a_lock(served):
    """Mutation: executemany not noted."""
    with Session(served.state.engine) as db:
        db.execute(text("INSERT INTO things VALUES (:n)"), [{"n": "two"}, {"n": "three"}])
        assert request_end.holds_a_lock(db)


def test_an_answer_in_pieces_that_ends_in_another_request_lets_its_own_locks_go(monkeypatch):
    """A body whose client went away may stand until Python clears it away, and that happens in whatever request runs
    then. That request has written and not yet committed: its transaction stays, or it would answer 200 for something
    that is not kept. Mutation: what is let go read from the request that runs."""
    given_up, other = _a_session(monkeypatch), _a_session(monkeypatch)

    async def download():
        async def rows():
            yield "one"
            yield "two"
        request_end.begin()
        request_end.of_the_request(given_up)
        body = _in_pieces(rows(), request_end.noted())
        assert await anext(body) == "one"
        ring = [body]
        ring.append(ring)                   # as an error that names its own frame makes one

    async def write():
        request_end.begin()
        request_end.of_the_request(other)
        gc.collect()                        # Python does this by itself after some thousand new objects
        await asyncio.sleep(0.05)
        return given_up.held, other.held

    async def go():
        gc.disable()
        try:
            await asyncio.create_task(download())
            assert given_up.held
            return await asyncio.create_task(write())
        finally:
            gc.enable()
    assert run_coroutine(go()) == (False, True)


def test_a_transaction_that_only_read_ends_before_the_answer_goes_out(served):
    """It holds no lock, but a connection of the pool, and the answer waits for its reader. All answers of the app:
    tests/test_answers_hold_no_connection.py."""
    assert _ask(served, "/reads")[0] == 200 and served.state.seen == [False]


def test_giving_the_connections_back_never_fails_an_answer(monkeypatch):
    class Lost:
        def close(self):
            closed.append(self)
            raise RuntimeError("the connection is gone")
    closed, request = [], [Lost(), Lost()]
    request_end.begin()
    for db in request:
        request_end.of_the_request(db)
    request_end.give_back()
    assert closed == request


def test_what_a_refusal_before_the_route_locked_is_let_go_too(served, monkeypatch):
    held = []
    ended = request_end.let_go
    monkeypatch.setattr(request_end, "let_go", lambda *a: (ended(*a), held.append(
        [request_end.holds_a_lock(db) for db in served.state.seen])))
    assert _ask(served, "/guarded")[0] == 403 and held == [[False]]


@pytest.mark.parametrize("refuse", [True, False])
def test_a_route_in_a_worker_thread_lets_its_locks_go_there(served, refuse):
    """The loop may answer another request between the thread's end and this request's next step."""
    ended = []
    (route,) = [r for r in _routes(served) if r.path == "/in-a-thread"]
    request_end.begin()
    db = next(opened := database.get_db())
    try:
        route.endpoint(refuse=refuse, db=db)
    except HTTPException:
        pass
    ended.append(request_end.holds_a_lock(db))
    opened.close()
    assert ended == [False]


def test_the_end_of_one_request_leaves_anothers_transaction_alone(served, monkeypatch):
    noted, note = [], request_end.of_the_request
    monkeypatch.setattr(request_end, "of_the_request", lambda db: (note(db), noted.append(db)))

    async def go():
        waits = asyncio.create_task(_get(served, "/waits"))
        await asyncio.sleep(0.2)
        await _get(served, "/reads")
        still = request_end.holds_a_lock(noted[0])
        waits.cancel()
        await asyncio.gather(waits, return_exceptions=True)
        return still
    assert run_coroutine(go())


@pytest.mark.parametrize("statement, may", [
    ("SELECT users.id FROM users WHERE users.id = 1", False),
    ("SELECT users.id FROM users WHERE users.id = 1 FOR UPDATE", True),
    ("SELECT 1 FROM users FOR NO KEY UPDATE OF users NOWAIT", True),
    ("SELECT 1 FROM users FOR  SHARE", True),
    ("SELECT 1 FROM users FOR KEY SHARE", True),
    ("SELECT pg_advisory_xact_lock(1, 2)", True),
    ("SELECT pg_try_advisory_xact_lock(1)", True),
    ("SELECT files.forwarded FROM files", False),
    ("SET LOCAL lock_timeout = '2s'", False),
    ("SAVEPOINT sa_savepoint_1", False),
    ("INSERT INTO audit_logs (id) VALUES (1)", True),
    ("\n  update users set name = 'x'", True),
    ("WITH gone AS (DELETE FROM notes RETURNING id) SELECT count(*) FROM gone", True),
    ("LOCK TABLE audit_logs", True),
])
def test_which_statements_may_lock(statement, may):
    assert request_end.may_lock(statement) is may


def test_a_commit_and_a_rollback_let_go(served):
    with database.SessionLocal() as db:
        for ends in (db.commit, db.rollback):
            db.execute(text("INSERT INTO things VALUES ('two')"))
            assert request_end.holds_a_lock(db)
            ends()
            assert not request_end.holds_a_lock(db)
            db.execute(select(1))
            assert not request_end.holds_a_lock(db), "the next transaction only read"


def test_a_transaction_whose_connection_was_lost_can_still_be_rolled_back(served):
    """Mutation: the notes of a lost connection asked for: the rollback itself raised."""
    with database.SessionLocal() as db:
        db.execute(text("INSERT INTO things VALUES ('two')"))
        db.connection().invalidate()
        assert not request_end.holds_a_lock(db)
        db.rollback()
        assert db.execute(text("SELECT count(*) FROM things")).scalar() == 0


def _routes(app):
    def walk(routes):
        for r in routes:
            if isinstance(r, _IncludedRouter):
                yield from walk(r.original_router.routes)
            elif isinstance(r, APIRoute):
                yield r
    return list(walk(app.router.routes))


def test_every_route_of_the_app_is_of_the_class_that_lets_go():
    from app.api import api_server
    routes = _routes(api_server.app)
    assert len(routes) > 500
    others = [r.path for r in routes if not isinstance(r, Route)]
    assert others == [], "make its router with app/api/route.py's api_router"
    in_threads = [r for r in routes if not inspect.iscoroutinefunction(inspect.unwrap(r.endpoint))]
    assert len(in_threads) > 150
    assert [r.path for r in in_threads if r.endpoint.__code__.co_filename != inspect.getfile(Route)] == []


def test_a_route_that_waits_for_a_lock_waits_alone(served):
    """app/core/lock_wait.py. Mutation: the route class awaits the route itself."""
    import greenlet
    from app.core import lock_wait
    kinds, router = [], api_router()

    @router.get("/kind")
    async def kind():
        kinds.append(type(greenlet.getcurrent()))
        return {}
    served.include_router(router)
    assert _ask(served, "/kind")[0] == 200 and kinds == [lock_wait._Route]
