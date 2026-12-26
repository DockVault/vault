"""A request that finds the database away is answered 503, never 500: app/core/database_away.py and its use in
app/api/api_server.py (_database_away_answer, _database_away_handler, _away_outside_a_route, the 500 a route made).

While the database is stopped or started again (an update recreates it before the vault, which still answers), a
request was answered "An internal error occurred" (500), which reads as a fault and asks for no second try. Now:
503 with the busy reason and the wait where nothing was written, so the pages send it again by themselves; and 503
that says the vault cannot tell, with neither, where a write had been committed or a COMMIT was lost on its way.
Offline: the driver's words one by one, the answers, the log, and requests through the application.
"""
import json
import types

import pytest
from fastapi import HTTPException
from sqlalchemy.exc import DisconnectionError, IntegrityError, InterfaceError, OperationalError

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

pytestmark = pytest.mark.unit

STATEMENT = "SELECT * FROM users WHERE username = %(name)s"
SECRET = "a-name-that-must-not-be-shown"


def _api():
    set_bare_api_env()
    import app.api.api_server as S
    from app.core import database_away
    database_away._away = database_away._back_at = None     # another test's outage may still be counted
    return S


def _away():
    from app.core import database_away
    database_away._away = database_away._back_at = None
    return database_away


class _Said(Exception):
    """What psycopg2 raises: its words, and the SQLSTATE where the server sent one."""

    def __init__(self, said, pgcode):
        super().__init__(said)
        self.pgcode = pgcode


def _error(said="", pgcode=None, *, statement=STATEMENT, invalidated=False, kind=OperationalError):
    return kind(statement, {"name": SECRET}, _Said(said, pgcode), connection_invalidated=invalidated)


# What the driver said while a database was stopped and started under a running vault: a query in flight, a COMMIT
# in flight, new connections while it was gone; and what PostgreSQL says as it shuts down or starts.
SEEN = [
    ("server closed the connection unexpectedly\n\tThis probably means the server terminated abnormally",
     "the database closed the connection"),
    ('connection to server at "vault-db" (192.168.160.2), port 5432 failed: Connection refused\n\tIs the server '
     'running on that host and accepting TCP/IP connections?', "the database refused the connection"),
    ('could not translate host name "vault-db" to address: Try again', "the database's host name is not known"),
    ('could not translate host name "vault-db" to address: Name or service not known',
     "the database's host name is not known"),
    ("FATAL:  terminating connection due to administrator command", "the database is shutting down"),
    ("FATAL:  the database system is shutting down", "the database is shutting down"),
    ("FATAL:  the database system is starting up", "the database is starting up"),
    ("FATAL:  the database system is not yet accepting connections", "the database is starting up"),
    ('connection to server at "vault-db" (192.168.160.2), port 5432 failed: timeout expired',
     "the connection to the database timed out"),
    ("connection already closed", "the database closed the connection"),
    ("SSL connection has been closed unexpectedly", "the database closed the connection"),
    ("FATAL:  sorry, too many clients already", "the database refused the connection"),
]


@pytest.mark.parametrize("said, reason", SEEN)
def test_each_way_the_driver_says_the_database_is_away(said, reason):
    """Mutation: a phrase taken out of the list is the 500 again."""
    d = _away()
    assert d.what_it_means(_error(said, statement=None)) == (d.AWAY, reason)
    # The same said by the driver's other class (a connection used after it was closed).
    assert d.what_it_means(_error(said, statement=None, kind=InterfaceError)) == (d.AWAY, reason)


@pytest.mark.parametrize("pgcode", ["57P01", "57P02", "57P03", "08000", "08001", "08003", "08004", "08006", "08007"])
def test_each_sqlstate_of_a_connection_ended_or_refused(pgcode):
    d = _away()
    found = d.what_it_means(_error("anything", pgcode))
    assert found is not None and found[0] == d.AWAY


@pytest.mark.parametrize("pgcode", ["55P03", "40P01", "57014", "23505", "42P01", "22001", "53200"])
def test_an_answer_of_the_database_itself_is_not_this(pgcode):
    """A lock wait (its own busy answer), a deadlock, a cancelled statement, a duplicate, a missing table, a value too
    long, out of memory: the database answered, and none of it says it is away, whatever the words. Mutation: any
    pgcode taken as away."""
    d = _away()
    assert d.what_it_means(_error("server closed the connection unexpectedly", pgcode)) is None


def test_other_errors_are_not_this():
    d = _away()
    assert d.what_it_means(ValueError("connection refused")) is None
    assert d.what_it_means(IntegrityError(STATEMENT, {}, _Said("duplicate key", "23505"))) is None
    assert d.what_it_means(_error("syntax error at or near")) is None
    assert d.what_it_means(OperationalError("SELECT 1", {}, None)) is None
    assert d.what_it_means(HTTPException(status_code=500, detail="x")) is None


def test_a_connection_the_library_marked_lost_is_away_whatever_its_words():
    d = _away()
    assert d.what_it_means(_error("some new words", invalidated=True)) == (d.AWAY, "the database closed the connection")
    assert d.what_it_means(DisconnectionError("pool")) == (d.AWAY, "the database closed the connection")


def test_an_error_under_another_is_found():
    """A route that caught the error and raised its own 500 from it: the database error is under that one."""
    d = _away()
    try:
        try:
            raise _error("server closed the connection unexpectedly")
        except OperationalError as lost:
            raise HTTPException(status_code=500, detail="Could not start the upload; please try again.") from lost
    except HTTPException as made:
        assert d.what_it_means(made) == (d.AWAY, "the database closed the connection")


def test_a_commit_lost_on_its_way_is_unsure():
    """The one case where nobody knows: the connection went while the COMMIT was sent. As the library raises it (no
    statement, the connection marked lost), and as raised from inside the commit. Mutation: both said away."""
    d = _away()
    assert d.what_it_means(_error("server closed the connection unexpectedly", statement=None, invalidated=True)) \
        == (d.UNSURE, "the database closed the connection")

    def do_commit():
        raise _error("server closed the connection unexpectedly", statement=None)
    try:
        do_commit()
    except OperationalError as lost:
        assert d.what_it_means(lost)[0] == d.UNSURE
    # A connection refused has no statement either, and is not a lost commit.
    assert d.what_it_means(_error("Connection refused", statement=None))[0] == d.AWAY


def test_a_request_that_had_written_something_is_unsure():
    d = _away()
    assert d.what_it_means(_error("Connection refused"), kept_something=True)[0] == d.UNSURE


def _request(method="POST", pattern="/notes"):
    return types.SimpleNamespace(method=method, url=types.SimpleNamespace(path=pattern),
                                 scope={"route": types.SimpleNamespace(path=pattern)})


def _body(answer):
    return json.loads(answer.body)


def test_the_away_answer_asks_for_a_second_try_and_the_unsure_one_does_not(capsys):
    """Away: 503, the busy reason and the wait, which the pages read as "nothing was done, ask again" (saysBusy,
    _fetchWhenFree, the link pages). Unsure: 503 with neither, so nothing sends it again, and words that do not say
    nothing was changed. Mutation: Retry-After on the unsure answer, or the busy reason."""
    S = _api()
    from app.core import database_away as d, request_end
    away = S._database_away_answer(_request(), _error("Connection refused"))
    assert away.status_code == 503 and away.headers["retry-after"] == str(d.WAIT_SECONDS) == "5"
    assert _body(away) == {"detail": d.AWAY_SAID, "reason": "busy"}
    request_end.begin()
    try:
        request_end._writes.get().append(True)          # the request committed a write before
        unsure = S._database_away_answer(_request(), _error("Connection refused"))
        assert unsure.status_code == 503 and "retry-after" not in unsure.headers
        assert _body(unsure) == {"detail": d.UNSURE_SAID, "reason": "database-unsure"}
        assert "nothing" not in d.UNSURE_SAID.lower() and "nothing was done" in d.AWAY_SAID
        # A read is sent again whatever its bookkeeping wrote.
        read = S._database_away_answer(_request("GET", "/vaults"), _error("Connection refused"))
        assert read.headers["retry-after"] == "5" and _body(read)["reason"] == "busy"
    finally:
        request_end._writes.set(None)
        request_end._sessions.set(None)
    capsys.readouterr()


def test_any_other_error_is_given_back_without_reading_the_request():
    """An error that is not the database away is the other handlers' as it was: nothing of the request is read for it
    (some are answered for a request that carries no method). Mutation: the request read before the error is looked
    at."""
    S = _api()
    bare = types.SimpleNamespace()
    assert S._database_away_answer(bare, ValueError("x")) is None
    assert S._database_away_answer(bare, _error("syntax error at or near")) is None
    assert S._database_away_answer(bare, HTTPException(status_code=500, detail="x")) is None


def test_a_write_committed_by_a_session_the_route_opened_itself_counts(capsys):
    """Not only get_db's session: any session of the request, through the statement and commit events. A lock taken
    and let go is no write: an upload's part that only held its turn is still sent again. Mutations: the commit event
    that appends to the request's writes taken out; a locking read counted as a write."""
    S = _api()
    from app.core import request_end
    request_end.begin()
    try:
        conn = types.SimpleNamespace(invalidated=False, info={})
        for read in ("SELECT pg_advisory_xact_lock(1, 2)", "SELECT id FROM vaults WHERE id = 1 FOR UPDATE",
                     "SELECT 1"):
            request_end._note_a_lock(conn, None, read, {}, None, False)
        request_end._note_what_is_kept(conn)
        assert not request_end.wrote_something()
        assert _body(S._database_away_answer(_request(), _error("Connection refused")))["reason"] == "busy"
        request_end._note_a_lock(conn, None, "UPDATE vaults SET size = 1 WHERE id = 1", {}, None, False)
        request_end._forget_the_locks(conn)          # rolled back: nothing kept
        request_end._note_what_is_kept(conn)
        assert not request_end.wrote_something()
        request_end._note_a_lock(conn, None, "INSERT INTO notes (id) VALUES (1)", {}, None, False)
        request_end._note_what_is_kept(conn)
        assert request_end.wrote_something()
        assert _body(S._database_away_answer(_request(), _error("Connection refused")))["reason"] == "database-unsure"
    finally:
        request_end._writes.set(None)
        request_end._sessions.set(None)
    capsys.readouterr()


def test_a_route_that_said_what_it_had_done_is_answered_unsure_in_its_own_words(capsys):
    """DoneInPart: a second try would do it again. With the database away beneath it, 503 with the route's words and
    no wait, never the 500 and never the busy answer."""
    S = _api()
    try:
        try:
            raise _error("server closed the connection unexpectedly")
        except OperationalError as lost:
            raise S.DoneInPart("The file was stored; its record could not be written.") from lost
    except S.DoneInPart as done:
        answer = run_coroutine(S._http_exception_handler(_request(), done), timeout=30)
    assert answer.status_code == 503 and "retry-after" not in answer.headers
    assert _body(answer) == {"detail": "The file was stored; its record could not be written.",
                             "reason": "database-unsure"}
    capsys.readouterr()


def test_a_500_a_route_made_of_a_database_that_is_away_is_the_away_answer(capsys):
    S = _api()
    try:
        try:
            raise _error("Connection refused", statement=None)
        except OperationalError as lost:
            raise HTTPException(status_code=500, detail="Could not start the upload; please try again.") from lost
    except HTTPException as made:
        answer = run_coroutine(S._http_exception_handler(_request(), made), timeout=30)
    assert answer.status_code == 503 and answer.headers["retry-after"] == "5"
    capsys.readouterr()


def test_the_handlers_answer_away_and_give_back_anything_else(capsys):
    S = _api()
    got = run_coroutine(S._lock_wait_ran_out_handler(_request(), _error("x", "57P01")), timeout=30)
    assert got.status_code == 503 and _body(got)["reason"] == "busy"
    got = run_coroutine(S._database_away_handler(_request(), _error("connection already closed",
                                                                     kind=InterfaceError)), timeout=30)
    assert got.status_code == 503
    other = _error("cursor is not open", kind=InterfaceError)
    with pytest.raises(InterfaceError) as raised:
        run_coroutine(S._database_away_handler(_request(), other), timeout=30)
    assert raised.value is other
    assert S.app.exception_handlers[InterfaceError] is S._database_away_handler
    assert S.app.exception_handlers[DisconnectionError] is S._database_away_handler
    # Outside a route (a middleware's own read): no route wrote, the away answer.
    outside = S._away_outside_a_route(_request("GET", "/vaults"), _error("Connection refused"))
    assert outside.status_code == 503 and outside.headers["retry-after"] == "5"
    assert S._away_outside_a_route(_request(), ValueError("x")) is None
    capsys.readouterr()


def test_one_line_for_an_outage_and_one_when_it_answers_again(capsys):
    """Not a line a request: the first is named with its reason and route, the rest counted, and the line when it
    answers again says how many. Never the statement, its values, or the driver's words (an address). Mutation:
    a line for each request."""
    S = _api()
    from app.core import database_away as d
    for _ in range(25):
        S._database_away_answer(_request(), _error('connection to server at "vault-db" (192.168.160.2), port '
                                                   '5432 failed: Connection refused'))
    logged = capsys.readouterr().out
    assert logged.count("\n") == 1, logged
    assert "the database cannot be reached: the database refused the connection (first POST /notes)" in logged
    assert d.is_away()
    d.answers_again()
    again = capsys.readouterr().out
    assert again.startswith("✓ the database answers again after ") and "; 24 more requests were answered" in again
    assert not d.is_away()
    d.answers_again()                   # a checkout with nothing to end: no line
    assert capsys.readouterr().out == ""
    for line in (logged, again):
        assert SECRET not in line and "users" not in line and "192.168" not in line and "vault-db" not in line


def test_a_request_that_fails_after_it_answers_again_is_the_outage_that_ended(capsys, monkeypatch):
    """A request that began while the database was away, still waiting on a connection or a name lookup, fails a few
    seconds after it answers again: that is not another outage, and writes no line, nor one more "answers again". A
    failure after LATE_SECONDS is another outage, with its line. Mutation: the late window taken out."""
    S = _api()
    from app.core import database_away as d
    now = [1000.0]
    monkeypatch.setattr(d, "_clock", lambda: now[0])
    S._database_away_answer(_request(), _error("Connection refused"))
    now[0] += 12
    d.answers_again()
    capsys.readouterr()
    for late in (0.1, 5, 15, d.LATE_SECONDS - 0.5):
        now[0] = 1012 + late
        S._database_away_answer(_request("GET", "/vaults"), _error("could not translate host name x"))
        d.answers_again()
    assert capsys.readouterr().out == "" and not d.is_away()
    now[0] = 1012 + d.LATE_SECONDS + 1
    S._database_away_answer(_request("GET", "/vaults"), _error("Connection refused"))
    assert "the database cannot be reached" in capsys.readouterr().out and d.is_away()
    assert d.LATE_SECONDS >= 15


def _post(S, path):
    out = {}

    async def _drive():
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": [(b"content-type", b"application/json"),
                                                   (b"authorization", b"Bearer not-a-token")],
                 "client": ("127.0.0.1", 1234), "server": ("testserver", 80), "scheme": "http"}
        chunks = []

        async def receive():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out["status"] = msg["status"]
                out["headers"] = {k.decode().lower(): v.decode() for k, v in msg["headers"]}
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await S.app(scope, receive, send)
        out["body"] = json.loads(b"".join(chunks) or b"null")

    run_coroutine(_drive(), timeout=60)
    return out["status"], out["headers"], out["body"]


@pytest.mark.parametrize("wrote_first", [False, True])
def test_through_the_application(monkeypatch, capsys, wrote_first):
    """A request whose route meets the database gone: 503 with the hardening headers of every answer, the busy wait
    where it had written nothing, the unsure words and no wait where it had."""
    S = _api()
    from app.core import request_end
    from app.services import sign_in
    user = types.SimpleNamespace(id="u1", username="alice")
    monkeypatch.setitem(S.app.dependency_overrides, S.get_current_user, lambda: user)
    monkeypatch.setitem(S.app.dependency_overrides, S.get_db, lambda: object())

    def the_database_went(db, current_user, payload, *, client_ip):
        if wrote_first:
            request_end._writes.get().append(True)
        raise _error("server closed the connection unexpectedly")
    monkeypatch.setattr(sign_in, "renew", the_database_went)
    got, headers, body = _post(S, "/auth/session/extend")
    assert got == 503, body
    assert headers.get("x-content-type-options") == "nosniff"
    assert SECRET not in json.dumps(body) and "users" not in json.dumps(body)
    if wrote_first:
        assert body["reason"] == "database-unsure" and "retry-after" not in headers
    else:
        assert body["reason"] == "busy" and headers["retry-after"] == "5"
    capsys.readouterr()


def test_the_pool_tells_when_the_database_answers_again():
    """The line when it answers again comes from the pool's checkout, which runs after the connection answered its
    ping (pool_pre_ping): listened to on every pool, from as soon as the database module is loaded."""
    import inspect
    from sqlalchemy import event
    from sqlalchemy.pool import Pool
    from app.core import database, database_away
    assert event.contains(Pool, "checkout", database_away.answers_again)
    assert "pool_pre_ping=True" in inspect.getsource(database.initialize_consumers)
    assert "from app.core import database_away" in inspect.getsource(database)
