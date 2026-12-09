"""An administrator's deletion of an account a compliance case keeps is refused with 409 and the reason, never a 500,
in the sentences of the host's delete-person.

An auditor's account is kept with the records of its cases, closed or not: compliance_cases.auditor_id is ON DELETE
RESTRICT, so the database refuses the delete. Written after the web route reached that refusal and answered "An
internal error occurred"; the host's delete-person already refused it cleanly, and both now give the same sentence.
SQLite enforces no foreign keys here, so without the route's own check the account would simply go: the tests below
fail either way.

An open case (waiting, active or suspended) about the person keeps the account too, as delete-person keeps it:
nothing in the database refuses that one (compliance_case_people.user_id has no key), so before the route asked, the
account went and the case went on naming an account that was gone. tests/test_deleting_an_account_in_a_case_pg.py
runs a case opened at the same moment on a real PostgreSQL.
"""
import inspect
import uuid
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as S  # noqa: E402
from app.core import host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402
from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

NOW = datetime(2026, 11, 2, 10, 0)
DELETE_USER = inspect.unwrap(S.delete_user)


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def _user(db, name, role=m.RoleEnum.USER):
    u = m.User(username=name, email=f"{name}@example.test", password_hash="x", role=role, is_active=True,
               is_locked=False)
    db.add(u)
    db.commit()
    return u


def _case(db, auditor, number, status):
    case = m.ComplianceCase(id=uuid.uuid4(), number=number, status=status, purpose="litigation_hold",
                            legal_basis="legal_obligation", justification_enc="sealed", owner_note_enc="sealed",
                            auditor_id=auditor.id, auditor_username=auditor.username, requested_at=NOW,
                            created_at=NOW, updated_at=NOW)
    db.add(case)
    db.commit()
    return case


@pytest.fixture
def world(db, monkeypatch):
    monkeypatch.setattr(S, "get_client_ip", lambda request: "10.0.0.9")
    return SimpleNamespace(db=db, root=_user(db, "root", m.RoleEnum.ADMIN), ada=_user(db, "ada", m.RoleEnum.ADMIN),
                           bea=_user(db, "bea", m.RoleEnum.ADMIN))


def _delete_user(world, target):
    return run_coroutine(DELETE_USER(user_id=target.id, current_user=world.root, db=world.db, request=None))


@pytest.mark.parametrize("status", ["hold_only", "closed"])
def test_deleting_a_cases_auditor_is_refused_with_409_naming_the_case(world, status):
    _case(world.db, world.ada, "C-2026-0031", status)
    with pytest.raises(HTTPException) as refused:
        _delete_user(world, world.ada)
    assert refused.value.status_code == 409
    assert refused.value.detail == ("ada is the auditor of compliance case C-2026-0031: an auditor's account is kept "
                                    "with the records of its cases. Nothing was deleted.")
    assert world.db.get(m.User, world.ada.id) is not None


def test_an_administrator_who_audits_no_case_is_deleted_as_before(world):
    """The control: another administrator's case does not keep this one."""
    _case(world.db, world.bea, "C-2026-0032", "hold_only")
    aid = world.ada.id
    out = _delete_user(world, world.ada)
    assert "deleted" in out["message"] and world.db.get(m.User, aid) is None


def test_the_host_command_and_the_route_give_the_same_sentence(world):
    case = _case(world.db, world.ada, "C-2026-0033", "active")
    kind, found = host_accounts.case_in_the_way(world.db, world.ada.id, [])
    assert (kind, found.id) == (host_accounts.AN_AUDITOR, case.id)
    assert host_accounts.case_refusal(world.db, world.ada, []) == host_accounts.AN_AUDITOR.format(
        name="ada", case="compliance case C-2026-0033")
    assert host_accounts.case_refusal(world.db, world.bea, []) is None


def _naming(db, case, person, how):
    """``case`` about ``person``: named among the people it concerns, or asked for as a custodian (no hold)."""
    if how == "named":
        db.add(m.ComplianceCasePerson(case_id=case.id, user_id=person.id, why="named"))
    else:
        db.add(m.ComplianceCaseScope(case_id=case.id, kind="custodian", target_id=person.id))
    db.commit()


@pytest.mark.parametrize("how", ["named", "custodian"])
@pytest.mark.parametrize("status", ["pending", "active", "suspended"])
def test_deleting_a_person_an_open_case_is_about_is_refused_with_409_as_the_host_refuses_it(world, status, how):
    """Mutation: the route's question back to the auditor's alone (auditor_refusal): the account went, caught."""
    cy = _user(world.db, "cy")
    case = _case(world.db, world.bea, None if status == "pending" else "C-2026-0034", status)
    _naming(world.db, case, cy, how)
    with pytest.raises(HTTPException) as refused:
        _delete_user(world, cy)
    assert refused.value.status_code == 409
    expected = host_accounts.IN_A_CASE.format(
        name="cy", status=status,
        case="a compliance case waiting for approval" if status == "pending" else "compliance case C-2026-0034")
    assert refused.value.detail == expected
    # The host's delete-person refuses it in the same sentence.
    assert host_accounts.case_refusal(world.db, cy, []) == expected
    world.db.expire_all()
    assert world.db.get(m.User, cy.id) is not None


def test_a_closed_case_about_a_person_does_not_keep_their_account(world):
    """The control: only an open case keeps a person who is not its auditor."""
    cy = _user(world.db, "cy")
    case = _case(world.db, world.bea, "C-2026-0035", "closed")
    _naming(world.db, case, cy, "named")
    cid = cy.id
    out = _delete_user(world, cy)
    assert "deleted" in out["message"] and world.db.get(m.User, cid) is None


def test_the_route_asks_before_it_locks_any_row():
    source = inspect.getsource(S.delete_user)
    asked = source.index("host_accounts.case_in_the_way(db, user.id, owned_ids)")
    assert source.index("hold_refusals.custodian_keeping(db, user.id)") < asked
    assert asked < source.index("record_rotations_owed_by(db, user.id)") < source.index("db.delete(user)")
