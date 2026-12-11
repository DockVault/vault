"""A compliance step whose caller's account is deleted while it runs, offline on a real (SQLite) database whose
foreign keys are enforced, as PostgreSQL enforces them (app/api/compliance_router.py, _caller_kept).

The steps that take no turn of holds and deletions are not ordered with an account's deletion: another administrator
may delete the caller's account between the step's checks and its commit. Here another session deletes the account,
and commits, the moment the step first writes; the rows the step writes that name the caller (approved_by,
confirmed_by, its audit row) then meet the users key. Each step answers as the steps that take the turn answer for
an actor who is gone ("not_able", 403), and writes nothing: every row of every table is as the deletion left it.
Before, the key's refusal came out as an error (a 500).

Two controls on every step: another account deleted at that moment leaves the step as it was (it is made), and an
integrity error while the caller's account is still there is raised unchanged, never taken for a refusal.
tests/test_deleting_an_account_in_a_case_pg.py runs three of the steps on PostgreSQL, with the real deletion route.
"""
# ruff: noqa: F811 -- the fixtures of _case_access_helpers are imported by name and used as parameters
import uuid
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _case_access_helpers import (  # noqa: E402,F401 -- the fixtures are used by name
    db, people, quiet, settings)
from _case_access_helpers import TEXT  # noqa: E402
from _case_access_helpers import user as _user  # noqa: E402
from _case_access_helpers import vaults as _vaults  # noqa: E402
from app.api import compliance_router as cr  # noqa: E402
from app.core import auditor_rights as rights  # noqa: E402
from app.core import cases  # noqa: E402
from app.core import legal_holds as holds  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.audit_privacy import seal_name  # noqa: E402
from app.services.audit_logger import AuditLogger  # noqa: E402

pytestmark = pytest.mark.unit

REQUEST = SimpleNamespace(headers={}, client=None)
GONE = {"reason": "not_able",
        "text": "your account can no longer do this: it was deleted, deactivated or locked, or its role changed"}


@pytest.fixture
def keyed(db):
    """The test's database with its foreign keys enforced from here on: SQLite leaves them off unless each
    connection asks (the pool is emptied, so every connection after this one asks)."""
    engine = db.get_bind()
    db.commit()

    def _on(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
    sa.event.listen(engine, "connect", _on)
    engine.dispose()
    yield db
    sa.event.remove(engine, "connect", _on)


@pytest.fixture(autouse=True)
def no_codes(monkeypatch):
    """The compliance step-ups pass: what they ask for is not what these tests are about."""
    for name in ("STEP_UP_GRANT_PROPOSE", "STEP_UP_GRANT_APPROVE", "STEP_UP_GRANT_RECONFIRM", "STEP_UP_CASE_APPROVE",
                 "STEP_UP_HOLD_DECIDE"):
        monkeypatch.setattr(cr, name, lambda db_, user, request: None)


def _everything(session) -> dict:
    """Every row of every table, as the database holds it."""
    out = {}
    for table in list(m.Base.metadata.sorted_tables) + list(m.KeptBase.metadata.sorted_tables):
        rows = session.execute(sa.select(table)).all()
        out[table.name] = sorted(repr(tuple(r)) for r in rows)
    return out


def _as_the_step_writes(db, what):
    """``what(other_session)`` run, and committed, by a session of its own just before ``db`` first writes: the
    step's checks have passed, nothing of it is written yet (SQLite lets one connection write at a time, so the
    other session goes before the step's first statement that writes). Returns a record of what happened:
    ``after`` holds every row as that session left them; ``now()`` runs ``what`` at once, unless it has run."""
    record = {}
    engine = db.get_bind()

    def now():
        if "after" in record or record.get("busy"):
            return
        record["busy"] = True
        other = sessionmaker(bind=engine)()
        try:
            what(other)
            other.commit()
            record["after"] = _everything(other)
        finally:
            other.close()
            record["busy"] = False

    def first_write(_conn, _cursor, statement, _parameters, _context, _executemany):
        if not statement.lstrip().upper().startswith(("SELECT", "PRAGMA")):
            now()
    sa.event.listen(engine, "before_cursor_execute", first_write)
    record["now"] = now
    record["stop"] = lambda: sa.event.remove(engine, "before_cursor_execute", first_write)
    return record


def _ended_by_the_database(db, what, error):
    """``what`` run as _as_the_step_writes runs it, and then the step's first flush (the writes of its own, its checks
    passed) ended by the database with ``error``, the driver's error with its pgcode: as PostgreSQL ends the side of a
    deadlock whose check finds it. Nothing of the step is written. Returns _as_the_step_writes's record."""
    record = _as_the_step_writes(db, what)
    stop = record["stop"]

    def flushing(_session, _context, _instances):
        if "ended" not in record:
            record["ended"] = True
            record["now"]()
            raise OperationalError("UPDATE", {}, error())
    sa.event.listen(db, "before_flush", flushing)

    def both():
        stop()
        sa.event.remove(db, "before_flush", flushing)
    record["stop"] = both
    return record


def _as_the_step_commits(db, what):
    """``what()`` run when ``db`` first flushes (at the step's commit, its checks passed)."""
    record = {}

    def flushing(_session, _context, _instances):
        if "done" not in record:
            record["done"] = True
            what()
    sa.event.listen(db, "before_flush", flushing)
    record["stop"] = lambda: sa.event.remove(db, "before_flush", flushing)
    return record


def _delete_account(person):
    pid = person.id
    return lambda other: other.execute(sa.delete(m.User).where(m.User.id == pid))


def _another_key_refuses():
    raise IntegrityError("INSERT INTO compliance_case_people", {}, Exception("another key refused the row"))


class _Deadlock(Exception):
    """The driver's error when PostgreSQL ends a transaction in a deadlock (deadlock_detected)."""
    pgcode = "40P01"


class _Canceled(Exception):
    """The driver's error for a statement that ran out of time (query_canceled): not a deadlock."""
    pgcode = "57014"


def _nothing(_other):
    return None


# --------------------------------------------------------------------------- the steps

@pytest.fixture
def world(keyed, people):
    """carl, another administrator independent of uma's right; zed, whom carl proposes as an auditor; yan, an
    account nothing names; a case uma asked for on olga's vault (pending), and one bob approved with a hold on
    otto's and olga's vaults (active)."""
    db = keyed
    carl, zed, yan = _user(db, "carl", m.RoleEnum.ADMIN), _user(db, "zed"), _user(db, "yan")
    pending = cases.request_case(db, people.uma, scope=_vaults(people.v1), **TEXT)
    db.commit()
    active = cases.request_case(db, people.uma, scope=_vaults(people.v1, people.v2), hold=True, **TEXT)
    db.commit()
    cases.approve(db, active, approver=people.bob)
    db.commit()
    proposal = rights.propose(db, zed, proposer=carl)
    db.commit()
    return SimpleNamespace(db=db, p=people, carl=carl, zed=zed, yan=yan, pending=pending.id, active=active.id,
                           proposal=proposal.id)


def _case(w, case_id):
    return w.db.get(m.ComplianceCase, case_id)


def _suspended(w):
    """mallory's right, suspended after a change she may confirm again (her email address, changed by someone
    else)."""
    grant = rights.open_grant(w.db, w.p.mallory.id)
    grant.status, grant.suspended_at, grant.suspend_reason = "suspended", rights.utcnow(), "email"
    w.db.commit()
    return grant.id


def _event(w):
    """An event on olga's vault whose recording kept the file's name in full."""
    row = AuditLogger(w.db).build_row(action="file_download", status="success", user=w.p.olga, resource_type="file",
                                      resource_id=str(uuid.uuid4()), details={"vault_id": str(w.p.v1.id)})
    row.id = row.id or uuid.uuid4()
    row.recorded = {"names": {"vault": str(w.p.v1.id), "values": {
        "file_name": {"fp": "fp-file_name", "sealed": seal_name(w.p.v1.id, row.id, "file_name", "payroll.xlsx")}}}}
    w.db.add(row)
    w.db.commit()
    return row.id


def _unseen(w, person) -> int:
    return (w.db.query(m.ComplianceNoticeOutbox)
            .filter(m.ComplianceNoticeOutbox.user_id == person.id, m.ComplianceNoticeOutbox.seen_at.is_(None)).count())


# Each step: (who takes it, what it is called with). ``who`` names the account in ``world`` or its people.
STEPS = {
    "case_approve": ("bob", lambda w, by: cr.approve_case(
        w.pending, REQUEST, if_match=f'"{_case(w, w.pending).version}"', current_user=by, db=w.db)),
    "case_reject": ("bob", lambda w, by: cr.reject_case(
        w.pending, cr.Reason(reason="Not enough grounds."), REQUEST, current_user=by, db=w.db)),
    "case_extend": ("carl", lambda w, by: cr.extend_case(
        w.active, cr.Extension(days=1), REQUEST, if_match=f'"{_case(w, w.active).version}"', current_user=by,
        db=w.db)),
    "case_close": ("carl", lambda w, by: cr.close_case(
        w.active, cr.Reason(reason="The investigation is over."), REQUEST, current_user=by, db=w.db)),
    "case_narrow": ("carl", lambda w, by: cr.narrow_case(
        w.active, cr.Narrowing(scope=[cr.ScopeItemIn(kind="vault", target_id=w.p.v1.id)]), current_user=by,
        db=w.db)),
    "case_objection": ("carl", lambda w, by: cr.record_case_objection(
        w.active, cr.ObjectionIn(text="The owner objects to the scope."), current_user=by, db=w.db)),
    "hold_still_needed": ("carl", lambda w, by: cr.review_hold(w.active, by, w.db)),
    "hold_release": ("carl", lambda w, by: cr.release_hold(
        w.active, cr.Reason(reason="The claim was withdrawn."), REQUEST, by, w.db)),
    "grant_propose": ("carl", lambda w, by: cr.propose_auditor_grant(
        cr.Proposal(user_id=w.p.otto.id), REQUEST, current_user=by, db=w.db)),
    "grant_approve": ("bob", lambda w, by: cr.approve_auditor_grant(w.proposal, REQUEST, current_user=by, db=w.db)),
    "grant_reject": ("bob", lambda w, by: cr.reject_auditor_grant(
        w.proposal, cr.Reason(reason="Not needed this year."), REQUEST, current_user=by, db=w.db)),
    "grant_reconfirm": ("mallory", lambda w, by: cr.reconfirm_auditor_grant(
        w.mallorys, REQUEST, current_user=by, db=w.db)),
    "grant_revoke": ("bob", lambda w, by: cr.revoke_auditor_right(w.p.mallory.id, None, current_user=by, db=w.db)),
    "vault_picker": ("carl", lambda w, by: cr.vault_picker(owner=w.p.olga.username, current_user=by, db=w.db)),
    "vault_picker_nobody": ("carl", lambda w, by: cr.vault_picker(owner="nobody-here", current_user=by, db=w.db)),
    "reveal": ("mallory", lambda w, by: cr.reveal_event_names(
        w.event, cr.RevealIn(reason_category="security_incident", reason_text="Ticket SEC-2041: the payroll copy."),
        current_user=by, db=w.db)),
    "owner_seen": ("olga", lambda w, by: cr.my_compliance_notices_seen(None, current_user=by, db=w.db)),
}


def _ready(w, name):
    """The step's own arrangements, and who takes it."""
    if name == "grant_reconfirm":
        w.mallorys = _suspended(w)
    if name == "reveal":
        w.event = _event(w)
    if name == "owner_seen":
        assert _unseen(w, w.p.olga), "olga has notices of the active case to mark read"
    who = STEPS[name][0]
    return getattr(w, who, None) or getattr(w.p, who)


def _take(w, name, by):
    try:
        return STEPS[name][1](w, by), None
    except HTTPException as refused:
        return None, refused


@pytest.mark.parametrize("name", sorted(STEPS))
def test_a_step_whose_caller_is_deleted_as_it_writes_is_refused_and_writes_nothing(world, name):
    """Mutations: the catch taken out of _caller_kept (the key's IntegrityError came out, a 500), or _caller_kept
    left out of one step (that step's IntegrityError came out): caught."""
    by = _ready(world, name)
    by_id = by.id
    record = _as_the_step_writes(world.db, _delete_account(by))
    _, refused = _take(world, name, by)
    record["stop"]()
    assert "after" in record, "the step wrote nothing, so its caller was never deleted"
    assert refused is not None and (refused.status_code, refused.detail) == (403, GONE), refused
    world.db.rollback()
    assert world.db.get(m.User, by_id) is None
    assert _everything(world.db) == record["after"], "the step wrote something, or recorded its refusal"


@pytest.mark.parametrize("name", sorted(STEPS))
def test_another_account_deleted_as_the_step_writes_leaves_the_step_as_it_was(world, name):
    by = _ready(world, name)
    by_id = by.id
    record = _as_the_step_writes(world.db, _delete_account(world.yan))
    out, refused = _take(world, name, by)
    record["stop"]()
    assert "after" in record
    if name == "vault_picker_nobody":
        assert refused is not None and refused.status_code == 404, refused
    else:
        assert refused is None and out is not None, refused and refused.detail
    world.db.rollback()
    assert world.db.get(m.User, by_id) is not None and _everything(world.db) != record["after"]


@pytest.mark.parametrize("name", sorted(STEPS))
def test_an_integrity_error_with_the_caller_still_there_is_raised_unchanged(world, name):
    """Mutation: _caller_kept swallowing the error when the caller's account is there (the step answered as made,
    with nothing written): caught. The proposal's own answer to an error of its key (another open grant: 409) is as
    it was."""
    by = _ready(world, name)
    by_id = by.id
    record = _as_the_step_commits(world.db, _another_key_refuses)
    if name == "grant_propose":
        _, refused = _take(world, name, by)
        assert refused is not None and refused.status_code == 409, refused
        assert refused.detail["reason"] == rights.OPEN_GRANT
    else:
        with pytest.raises(IntegrityError, match="another key refused the row"):
            STEPS[name][1](world, by)
    record["stop"]()
    world.db.rollback()
    assert world.db.get(m.User, by_id) is not None


@pytest.mark.parametrize("name", sorted(STEPS))
def test_a_step_ended_in_a_deadlock_with_its_callers_deletion_is_refused_and_writes_nothing(world, name):
    """On PostgreSQL a step that holds a row naming its caller and the caller's deletion can wait for each other, and
    the database ends one of them (tests/test_deleting_an_account_in_a_case_pg.py runs it). Here the deletion has
    committed and the step is the one ended. Mutation: the deadlock not taken in _caller_kept (the database's error
    came out, a 500): caught."""
    by = _ready(world, name)
    by_id = by.id
    record = _ended_by_the_database(world.db, _delete_account(by), _Deadlock)
    _, refused = _take(world, name, by)
    record["stop"]()
    assert "after" in record, "the step wrote nothing, so its caller was never deleted"
    assert refused is not None and (refused.status_code, refused.detail) == (403, GONE), refused
    world.db.rollback()
    assert world.db.get(m.User, by_id) is None
    assert _everything(world.db) == record["after"], "the step wrote something, or recorded its refusal"


@pytest.mark.parametrize("name", sorted(STEPS))
def test_a_deadlock_with_the_caller_still_there_is_raised_unchanged(world, name):
    """Mutation: _caller_kept swallowing a deadlock while the caller's account is there: caught."""
    by = _ready(world, name)
    by_id = by.id
    record = _ended_by_the_database(world.db, _nothing, _Deadlock)
    with pytest.raises(OperationalError) as failed:
        STEPS[name][1](world, by)
    record["stop"]()
    assert isinstance(failed.value.orig, _Deadlock)
    world.db.rollback()
    assert world.db.get(m.User, by_id) is not None


def test_another_error_of_the_database_is_raised_unchanged_whoever_is_gone(world):
    """A statement ended for another reason (it ran out of time) is not taken for the caller's deletion, even with
    the caller's account gone. Mutation: _caller_kept taking every OperationalError: caught."""
    by = _ready(world, "case_extend")
    record = _ended_by_the_database(world.db, _delete_account(by), _Canceled)
    with pytest.raises(OperationalError) as failed:
        STEPS["case_extend"][1](world, by)
    record["stop"]()
    assert isinstance(failed.value.orig, _Canceled)
    world.db.rollback()


def test_every_step_that_takes_no_turn_and_names_its_caller_is_taken_here():
    """The steps of the compliance routes that write a row naming their caller and do not take the turn of holds and
    deletions (an owner marking their notices read among them), each under _caller_kept (pinned above by a test of
    its own). Placing a hold and asking for a case take the turn and read their people again once they have it
    (legal_holds.accounts_gone)."""
    import inspect
    for route in (cr.propose_auditor_grant, cr.approve_auditor_grant, cr.reject_auditor_grant,
                  cr.reconfirm_auditor_grant, cr.revoke_auditor_right, cr._take_decision, cr._take_case_step,
                  cr.record_case_objection, cr.vault_picker, cr.reveal_event_names, cr.my_compliance_notices_seen):
        source = inspect.getsource(route)
        commits = source.count("db.commit()")
        assert commits and source.count("with _caller_kept(db, current_user):") == commits, route.__name__


def test_the_refusal_says_what_the_turn_taking_steps_say_for_an_actor_who_is_gone():
    assert cr.CALLER_GONE == "not_able" and holds.text(cr.CALLER_GONE) == GONE["text"]
    assert cases.text(cr.CALLER_GONE) == GONE["text"]


def test_the_refusal_names_no_role_so_it_fits_whoever_takes_the_step():
    """These steps are taken by an owner (an objection, notices marked read), an auditor (a reveal, the vault picker,
    a reconfirmation) and an administrator: the refusal speaks of the caller's own account, never of a role the
    caller may not have. Mutation: the sentence that named an administrator put back: caught."""
    said = holds.text(cr.CALLER_GONE)
    assert said == GONE["text"] and said.startswith("your account ")
    for role in ("administrator", "auditor", "owner", "custodian"):
        assert role not in said, role

