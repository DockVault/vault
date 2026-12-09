"""The rule the lock-order recorder applies (tests/_lock_order_recorder.py), offline: which statements take which
of the locks of signing in and of a credential change, and which acquisitions are out of order. The recorder itself
listens to a test stack's engines; what it reports is only as good as this."""
import uuid

import pytest

import _lock_order_recorder as rec
from _lock_order_recorder import (ACCOUNT_ROW, ANY, CHANGE_ROW, PLACES_TURN, PROVIDER_ROW, SESSIONS_TURN,
                                  SIGN_IN_TURN, ZERO_KNOWLEDGE_TURN, Held, locks_of)

pytestmark = pytest.mark.unit

ALICE, BOB = str(uuid.uuid4()), str(uuid.uuid4())
A, B = ALICE.replace("-", ""), BOB.replace("-", "")
TURN = "SELECT pg_advisory_xact_lock(%(cls)s, hashtext(%(account)s))"


def test_the_statements_that_take_a_lock_are_read_as_what_they_take():
    assert locks_of(TURN, {"cls": 0x5354, "account": ALICE}) == [(SESSIONS_TURN, A)]
    assert locks_of("SELECT pg_advisory_xact_lock(%(cls)s, hashtext(%(key)s))",
                    {"cls": 0x5349, "key": ALICE}) == [(SIGN_IN_TURN, A)]
    assert locks_of(TURN, {"cls": 0x1234, "account": ALICE}) == []          # another lock altogether
    read = "SELECT users.id AS users_id \nFROM users \nWHERE users.id = %(id_1)s FOR NO KEY UPDATE"
    assert locks_of(read, {"id_1": uuid.UUID(ALICE)}) == [(ACCOUNT_ROW, A)]
    assert locks_of(read.replace("FOR NO KEY UPDATE", "FOR SHARE"), {"id_1": ALICE}) == [(ACCOUNT_ROW, A)]
    assert locks_of(read.replace(" FOR NO KEY UPDATE", ""), {"id_1": ALICE}) == []      # a plain read locks nothing
    assert locks_of("SELECT users.id FROM users WHERE users.role = %(role_1)s ORDER BY users.id FOR UPDATE",
                    {"role_1": "admin"}) == [(ACCOUNT_ROW, ANY)]
    assert locks_of("UPDATE users SET sessions_ended=%(sessions_ended)s WHERE users.id = %(id_1)s",
                    {"sessions_ended": 3, "id_1": ALICE}) == [(ACCOUNT_ROW, A)]
    assert locks_of("SELECT users.id FROM users WHERE users.id IN (%(id_1_1)s, %(id_1_2)s) FOR SHARE",
                    {"id_1_1": ALICE, "id_1_2": BOB}) == [(ACCOUNT_ROW, A), (ACCOUNT_ROW, B)]
    assert locks_of("SELECT sso_providers.id FROM sso_providers WHERE sso_providers.id = %(id_1)s FOR SHARE",
                    {"id_1": "p1"}) == [(PROVIDER_ROW, "p1")]
    assert locks_of("UPDATE sso_providers SET state=%(state)s WHERE sso_providers.id = %(id_1)s",
                    {"state": "disabled", "id_1": "p1"}) == [(PROVIDER_ROW, "p1")]
    assert locks_of("SELECT credential_changes.id FROM credential_changes WHERE credential_changes.id = %(id_1)s "
                    "FOR UPDATE", {"id_1": "c1"}) == [(CHANGE_ROW, "c1")]
    # A row that names an account is written without a lock on the account's row that anything here waits for.
    assert locks_of("INSERT INTO active_sessions (id, user_id) VALUES (%(id)s, %(user_id)s)",
                    {"id": "s", "user_id": ALICE}) == []
    assert locks_of("SELECT active_sessions.id FROM active_sessions JOIN users ON users.id = "
                    "active_sessions.user_id WHERE users.id = %(id_1)s", {"id_1": ALICE}) == []


class _OnPostgres:
    """A session on PostgreSQL that keeps each statement as the driver is given it (psycopg2's form, the
    parameters apart) and runs nothing."""

    def __init__(self):
        from sqlalchemy.dialects.postgresql import psycopg2
        self.dialect = psycopg2.dialect()
        self.sent = []

    def get_bind(self):
        return self

    def execute(self, clause, parameters=None):
        self.sent.append((str(clause.compile(dialect=self.dialect)), dict(parameters or {})))


def _application():
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from app.core import account_limits, contacts, host_accounts, sign_in_lockout
    return account_limits, contacts, host_accounts, sign_in_lockout


def test_the_deployments_turns_are_read_from_the_statements_the_application_sends():
    """The places' turn and the zero-knowledge vaults' turn, as app/core/host_accounts.py and
    app/core/account_limits.py take them, are read as what they are, beside an account's turn at its sessions; a
    turn of another class under the same names (a pair's turn at their contact) is none of the order's."""
    account_limits, contacts, host_accounts, sign_in_lockout = _application()
    db = _OnPostgres()
    host_accounts.take_the_places_turn(db)
    account_limits.take_zero_knowledge_turn(db)
    sign_in_lockout.take_sessions_turn(db, ALICE)
    contacts.take_pair_turn(db, uuid.UUID(ALICE), uuid.UUID(BOB))
    assert [locks_of(statement, parameters) for statement, parameters in db.sent] == [
        [(PLACES_TURN, "1")], [(ZERO_KNOWLEDGE_TURN, "1")], [(SESSIONS_TURN, A)], []]
    assert "%(c)s" in db.sent[0][0] and "%(cls)s" in db.sent[2][0], db.sent


def _taken(*acquisitions):
    """What is out of order as the acquisitions are made one after another: a list, one entry for each."""
    held = Held()
    return [held.take(kind, key) for kind, key in acquisitions]


def test_the_order_is_kept_by_the_shapes_the_application_uses():
    in_order = [
        [(SIGN_IN_TURN, A), (SESSIONS_TURN, A), (ACCOUNT_ROW, A)],                      # the password door
        [(SESSIONS_TURN, A), (ACCOUNT_ROW, A), (CHANGE_ROW, "c")],                      # a change made at once
        [(SESSIONS_TURN, A), (ACCOUNT_ROW, A), (CHANGE_ROW, "c"), (ACCOUNT_ROW, A)],    # an approval, then its write
        [(PROVIDER_ROW, "p"), (SESSIONS_TURN, A), (ACCOUNT_ROW, A)],                    # the provider door
        [(SESSIONS_TURN, A), (ACCOUNT_ROW, ANY)],                                       # the last-administrator guard
        [(SESSIONS_TURN, A), (ACCOUNT_ROW, A), (SESSIONS_TURN, A)],                     # a turn taken again
        [(SESSIONS_TURN, A), (ACCOUNT_ROW, A), (SESSIONS_TURN, B), (ACCOUNT_ROW, B)],   # two accounts, one by one
        [(ACCOUNT_ROW, A)],                                                             # a row alone
        [(SESSIONS_TURN, A), (ACCOUNT_ROW, A), (PLACES_TURN, "1")],                     # a reactivation
        [(PLACES_TURN, "1")],                                                           # a create, a sign-up
        [(PROVIDER_ROW, "p"), (PLACES_TURN, "1"), (PLACES_TURN, "1")],                  # a first provider sign-in
        [(ZERO_KNOWLEDGE_TURN, "1")],                                                   # a zero-knowledge create
    ]
    for shape in in_order:
        assert _taken(*shape) == [[] for _ in shape], shape


@pytest.mark.parametrize("shape,last", [
    ([(ACCOUNT_ROW, A), (SESSIONS_TURN, A)], [(ACCOUNT_ROW, A)]),                 # the row, then the turn
    ([(ACCOUNT_ROW, ANY), (SESSIONS_TURN, A)], [(ACCOUNT_ROW, ANY)]),             # every administrator's row first
    ([(CHANGE_ROW, "c"), (SESSIONS_TURN, A)], [(CHANGE_ROW, "c")]),               # the request, then the turn
    ([(CHANGE_ROW, "c"), (ACCOUNT_ROW, A)], [(CHANGE_ROW, "c")]),                 # the request, then a row not held
    ([(SESSIONS_TURN, A), (PROVIDER_ROW, "p")], [(SESSIONS_TURN, A)]),            # a turn, then a provider's row
    ([(ACCOUNT_ROW, B), (PROVIDER_ROW, "p")], [(ACCOUNT_ROW, B)]),                # any row, then a provider's row
    ([(SESSIONS_TURN, A), (SIGN_IN_TURN, A)], [(SESSIONS_TURN, A)]),              # the turns the wrong way round
    ([(PROVIDER_ROW, "p"), (SIGN_IN_TURN, A)], [(PROVIDER_ROW, "p")]),
    # Nothing after the deployment's turns: the places' turn before an account's turn at its sessions (any
    # account's), a row, or the other deployment's turn; and the same after the zero-knowledge vaults' turn.
    ([(PLACES_TURN, "1"), (SESSIONS_TURN, A)], [(PLACES_TURN, "1")]),
    ([(SESSIONS_TURN, B), (PLACES_TURN, "1"), (SESSIONS_TURN, A)], [(PLACES_TURN, "1")]),
    ([(PLACES_TURN, "1"), (SIGN_IN_TURN, A)], [(PLACES_TURN, "1")]),
    ([(PLACES_TURN, "1"), (ACCOUNT_ROW, A)], [(PLACES_TURN, "1")]),
    ([(PLACES_TURN, "1"), (CHANGE_ROW, "c")], [(PLACES_TURN, "1")]),
    ([(PLACES_TURN, "1"), (ZERO_KNOWLEDGE_TURN, "1")], [(PLACES_TURN, "1")]),
    ([(ZERO_KNOWLEDGE_TURN, "1"), (PLACES_TURN, "1")], [(ZERO_KNOWLEDGE_TURN, "1")]),
    ([(ZERO_KNOWLEDGE_TURN, "1"), (ACCOUNT_ROW, A)], [(ZERO_KNOWLEDGE_TURN, "1")]),
    ([(ZERO_KNOWLEDGE_TURN, "1"), (SESSIONS_TURN, A)], [(ZERO_KNOWLEDGE_TURN, "1")]),
])
def test_an_acquisition_out_of_order_names_what_should_have_come_after(shape, last):
    assert _taken(*shape)[-1] == last
    assert all(found == [] for found in _taken(*shape)[:-1])


def test_a_turn_is_one_accounts_and_a_lock_already_held_is_free():
    # Bob's row held, Alice's turn taken: no ring can form over the two.
    assert _taken((ACCOUNT_ROW, B), (SESSIONS_TURN, A)) == [[], []]
    # Taken once out of order, the same lock again adds nothing.
    assert _taken((ACCOUNT_ROW, A), (SESSIONS_TURN, A), (SESSIONS_TURN, A))[-1] == []
    # A statement that names no row stands for every row of its table.
    held = Held()
    held.take(ACCOUNT_ROW, ANY)
    assert held.holds(ACCOUNT_ROW, A) and held.out_of_order(SESSIONS_TURN, B) == [(ACCOUNT_ROW, ANY)]


def test_the_report_adds_up_what_the_processes_wrote(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("LOCK_ORDER_OUT", str(tmp_path))
    monkeypatch.setattr(rec, "_frames", lambda: ["app/api/api_server.py:1 route"])

    class Connection:
        info = {}
    conn = Connection()
    for statement, parameters in ((TURN, {"cls": 0x5354, "account": ALICE}),
                                  ("UPDATE users SET x=%(x)s WHERE users.id = %(id_1)s", {"x": 1, "id_1": ALICE})):
        rec._on_statement(conn, None, statement, parameters, None, False)
    rec._on_end(conn)
    assert rec.report(str(tmp_path)) == 0
    assert "sessions turn > account row" in capsys.readouterr().out
    for statement, parameters in (("SELECT users.id FROM users WHERE users.id = %(id_1)s FOR UPDATE", {"id_1": ALICE}),
                                  (TURN, {"cls": 0x5354, "account": ALICE})):
        rec._on_statement(conn, None, statement, parameters, None, False)
    rec._on_end(conn)
    assert rec.report(str(tmp_path)) == 1
    said = capsys.readouterr().out
    assert "out of order: 1" in said and "took sessions turn while holding account row" in said
    assert "app/api/api_server.py:1 route" in said


def test_the_report_names_a_reactivation_that_takes_the_places_turn_before_the_accounts_sessions_turn(
        tmp_path, capsys, monkeypatch):
    """The statements a reactivation sends, through the recorder as an engine gives them: the account's turn at its
    sessions, its row, then the places' turn, kept; the places' turn first, named, with what it held."""
    _account_limits, _contacts, host_accounts, sign_in_lockout = _application()
    monkeypatch.setenv("LOCK_ORDER_OUT", str(tmp_path))
    monkeypatch.setattr(rec, "_frames", lambda: ["app/api/user_management_api.py:1 set_account_active"])

    class Connection:
        info = {}
    conn = Connection()
    row = ("UPDATE users SET is_active=%(is_active)s WHERE users.id = %(users_id)s",
           {"is_active": True, "users_id": ALICE})

    def run(*steps):
        db = _OnPostgres()
        for step in steps:
            if step == "sessions":
                sign_in_lockout.take_sessions_turn(db, ALICE)
            elif step == "places":
                host_accounts.take_the_places_turn(db)
            else:
                db.sent.append(row)
        for statement, parameters in db.sent:
            rec._on_statement(conn, None, statement, parameters, None, False)
        rec._on_end(conn)

    run("sessions", "row", "places")
    assert rec.report(str(tmp_path)) == 0
    assert "sessions turn > account row > places turn" in capsys.readouterr().out
    run("places", "sessions", "row")
    assert rec.report(str(tmp_path)) == 1
    said = capsys.readouterr().out
    assert "out of order: 2" in said, said
    assert "took sessions turn while holding places turn" in said and "took account row while holding places turn" \
        in said, said


def test_a_row_of_an_auditor_right_stands_where_a_row_of_a_change_does():
    """An account that loses its standing has its auditor right locked. That row is taken after the account's
    turn at its sessions, as a row of a change to its sign-in details is: the turn asked for after it is out of
    order, whichever account the turn is."""
    from _lock_order_recorder import CHANGE_ROW, SESSIONS_TURN, Held, locks_of
    read = ("SELECT auditor_grants.id FROM auditor_grants WHERE auditor_grants.user_id = %(user_id_1)s "
            "AND auditor_grants.status IN (%(status_1_1)s) FOR UPDATE")
    assert [kind for kind, _key in locks_of(read, {"user_id_1": "u1", "status_1_1": "active"})] == [CHANGE_ROW]
    assert [kind for kind, _key in locks_of("UPDATE auditor_grants SET status=%(status)s WHERE auditor_grants.id = "
                                            "%(auditor_grants_id)s", {"status": "suspended",
                                                                      "auditor_grants_id": "g1"})] == [CHANGE_ROW]
    assert locks_of("SELECT auditor_grants.id FROM auditor_grants WHERE auditor_grants.user_id = %(u)s", {"u": "u1"}) == []
    assert locks_of("INSERT INTO auditor_grants (id) VALUES (%(id)s)", {"id": "g1"}) == []
    held = Held()
    for kind, key in locks_of(read, {"user_id_1": "u1", "status_1_1": "active"}):
        assert held.take(kind, key) == []
    assert held.take(SESSIONS_TURN, "u1") != [], "the turn after the row of the auditor right is out of order"
    in_order = Held()
    assert in_order.take(SESSIONS_TURN, "u1") == []
    for kind, key in locks_of(read, {"user_id_1": "u1", "status_1_1": "active"}):
        assert in_order.take(kind, key) == []


def test_a_stopping_rows_turn_is_read_and_is_the_last_of_all():
    """The turn app/core/rollback_markers.py takes before a commit is read as a row's turn, keyed by the row's place;
    it may come after every other lock, the deployment's turns included, and nothing may come after it but the turn of
    a row of a higher key (the order the rows are synced in)."""
    from _lock_order_recorder import ROW_TURN
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from app.core import rollback_markers, settings_store
    db = _OnPostgres()
    db.info = {}
    original = settings_store.forget
    settings_store.forget = lambda _db: None
    try:
        rollback_markers._take_turn(db, rollback_markers.KEYS[2])
    finally:
        settings_store.forget = original
    assert [locks_of(statement, parameters) for statement, parameters in db.sent] == [[(ROW_TURN, "3")]]
    in_order = [[(SESSIONS_TURN, A), (ACCOUNT_ROW, A), (PLACES_TURN, "1"), (ROW_TURN, "1"), (ROW_TURN, "3")],
                [(ZERO_KNOWLEDGE_TURN, "1"), (ROW_TURN, "2")], [(ROW_TURN, "4"), (ROW_TURN, "4")]]
    for shape in in_order:
        assert _taken(*shape) == [[] for _ in shape], shape
    assert _taken((ROW_TURN, "3"), (ROW_TURN, "1"))[-1] == [(ROW_TURN, "3")]
    for after in ((ACCOUNT_ROW, A), (SESSIONS_TURN, A), (PLACES_TURN, "1"), (ZERO_KNOWLEDGE_TURN, "1"),
                  (CHANGE_ROW, "c"), (PROVIDER_ROW, "p"), (SIGN_IN_TURN, A)):
        assert _taken((ROW_TURN, "1"), after)[-1] == [(ROW_TURN, "1")], after
