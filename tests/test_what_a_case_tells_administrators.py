"""What an administrator is told outside Activity of a compliance case that concerns them, offline on a real (SQLite)
database.

They may not know which case it is (app/core/cases.py: may_see, hidden_from). So the security alert about an email to a
vault's owner that could not be sent names no case, and one written before 0.41.0 is given out without it; the
analysis of a person's actions leaves the case's rows out, as the person's list in Activity does; both lists of the
Compliance page leave out every case that may_see refuses them; and a refused deletion of a secure room's vault says
that a legal hold keeps it, never of which case, unless they were told of it as one who runs the room. An administrator
the case does not concern is told what they always were. test_hold_refusals.py has the same for a vault's deletion and
its older key versions, test_owner_notices.py the alert as it is written.
"""
# ruff: noqa: F811 -- the fixtures of _case_access_helpers are imported by name and used as parameters
import json
import uuid
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _case_access_helpers import db, people, quiet, settings  # noqa: E402,F401
from _case_access_helpers import case as _case  # noqa: E402
from _case_access_helpers import user as _user  # noqa: E402
from _case_access_helpers import vault as _vault  # noqa: E402
from _case_access_helpers import vaults as _vaults  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.api import compliance_router as cr  # noqa: E402
from app.core import cases, hold_refusals  # noqa: E402
from app.core import legal_holds as holds  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import owner_notices  # noqa: E402
from app.core import rooms as R  # noqa: E402
from app.services.audit_logger import AuditLogger  # noqa: E402
from app.services.security_monitor import SecurityMonitor  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def text_ids(monkeypatch):
    """The analysis asks for a person's rows by their id as text, which Postgres reads as an id; SQLite's id type is
    taught the same, before the database is made (its bind processors are kept per database)."""
    from sqlalchemy.sql import sqltypes
    original = sqltypes.Uuid.bind_processor

    def bind_processor(self, dialect):
        inner = original(self, dialect)
        if inner is None:
            return None
        return lambda value: inner(uuid.UUID(value) if isinstance(value, str) else value)
    monkeypatch.setattr(sqltypes.Uuid, "bind_processor", bind_processor)


def _alert(db, details, event_type="owner_notice_email_failed"):
    row = m.SecurityAlert(event_type=event_type, severity="warning", message="An email could not be sent.",
                          details=details, timestamp=cases.utcnow(), resolved=False)
    db.add(row)
    db.commit()
    return row


# --------------------------------------------------------------------------- the alerts

OLD = {"case_id": "0b9f6f0e-6a55-4d0c-9d5e-0c7f1f1f0a11", "case_number": "C-2026-0042", "kind": "hold_placed",
       "error": "transport"}
SHOWN = {"kind": "hold_placed", "error": "transport"}


def test_an_alert_that_was_stored_with_its_case_is_listed_without_it(db, people):
    old, other = _alert(db, OLD), _alert(db, {"device_id": "d1"}, "device_secret_reuse")
    out = run_coroutine(api.get_security_alerts(limit=50, severity=None, current_user=people.bob, db=db))
    shown = {a["id"]: a["details"] for a in out["alerts"]}
    assert shown == {str(old.id): SHOWN, str(other.id): {"device_id": "d1"}}
    assert "C-2026-0042" not in json.dumps(out) and OLD["case_id"] not in json.dumps(out)


def test_an_alert_without_details_is_listed_as_it_is(db, people):
    row = _alert(db, None)
    out = run_coroutine(api.get_security_alerts(limit=50, severity=None, current_user=people.bob, db=db))
    assert [(a["id"], a["details"]) for a in out["alerts"]] == [(str(row.id), None)]


def test_an_alert_is_sent_live_without_its_case(db, monkeypatch):
    from app.services import auth_service
    monkeypatch.setattr(auth_service, "_cache_guard_is_open", lambda now: False)
    sent = []
    monitor = SecurityMonitor(db)
    monitor.redis = SimpleNamespace(publish=lambda channel, text: sent.append(json.loads(text)))
    monitor._broadcast_alert(_alert(db, OLD))
    assert [s["details"] for s in sent] == [SHOWN]


# --------------------------------------------------------------------------- what somebody did

def test_the_analysis_of_a_persons_actions_leaves_out_a_case_about_who_asks(db, people):
    """olga2 owns a vault of the case. The auditor's analysis told her that her vault was opened under a case, how
    often, and from which address."""
    olga2 = _user(db, "olga2", m.RoleEnum.ADMIN)
    vault = _vault(db, olga2)
    case = _case(db, people, _vaults(vault))
    db.query(m.AuditLog).delete()
    for action, of, ip in (("case_file_viewed", case.id, "203.0.113.7"), ("login_success", None, "198.51.100.4")):
        row = AuditLogger(db).build_row(action=action, status="success", user=people.uma, ip_address=ip,
                                        resource_type="vault" if of else None,
                                        resource_id=str(vault.id) if of else None)
        row.case_id = of
        db.add(row)
    db.commit()

    def analysis(who):
        return run_coroutine(api.get_user_security_activity(user_id=str(people.uma.id), hours=24, current_user=who,
                                                            db=db))
    seen = analysis(olga2)
    assert (seen["total_actions"], seen["actions_by_type"]) == (1, {"login_success": 1})
    assert (seen["vaults_accessed"], seen["ip_addresses"]) == ([], ["198.51.100.4"])
    whole = analysis(people.bob)
    assert whole["actions_by_type"] == {"case_file_viewed": 1, "login_success": 1}
    assert whole["vaults_accessed"] == [str(vault.id)] and whole["total_actions"] == 2


# --------------------------------------------------------------------------- the Compliance page's lists

def _room(db, *admins):
    room = m.Room(id=uuid.uuid4(), enc_name="sealed", state="active")
    db.add(room)
    db.flush()
    for who in admins:
        db.add(m.RoomMember(room_id=room.id, user_id=who.id, room_role="admin"))
    vault = m.Vault(id=uuid.uuid4(), name="Deal", owner_id=None, room_id=room.id, type="standard", file_count=1,
                    total_size_bytes=10)
    db.add(vault)
    db.commit()
    return SimpleNamespace(id=room.id, vault=vault)


def _listed(db, who):
    return ({c["id"] for c in cr.list_cases(current_user=who, db=db)["cases"]},
            {c["id"] for c in cr.list_holds(current_user=who, db=db)["cases"]})


@pytest.fixture
def tied(db, people):
    """A case about olga whose hold keeps a secure room because she is in it. rita, an administrator, is an admin of
    the room: nothing tells her of the case, and nothing in its own list of people names her."""
    rita = _user(db, "rita", m.RoleEnum.ADMIN)
    room = _room(db, rita)
    case = _case(db, people, _vaults(people.v1), hold=True)
    db.add(m.ComplianceCaseRoom(case_id=case.id, room_id=room.id, user_id=people.olga.id, tied_at=cases.utcnow()))
    db.commit()
    assert rita.id not in {p.user_id for p in db.query(m.ComplianceCasePerson).filter_by(case_id=case.id)}
    return SimpleNamespace(rita=rita, room=room, case=case, named={str(case.id)})


def test_the_lists_leave_out_a_case_whose_hold_keeps_a_room_its_reader_runs(db, people, tied):
    assert not cases.may_see(db, tied.case, tied.rita)
    assert _listed(db, tied.rita) == (set(), set())
    assert _listed(db, people.bob) == (tied.named, tied.named)
    assert _listed(db, people.uma) == (tied.named, tied.named), "its auditor"


def test_the_lists_leave_out_a_case_from_the_day_its_reader_runs_the_room_it_covers(db, people):
    room = _room(db, people.otto)
    case = _case(db, people, _vaults(room.vault), hold=True)
    rita = _user(db, "rita", m.RoleEnum.ADMIN)
    assert _listed(db, rita) == ({str(case.id)}, {str(case.id)})
    db.add(m.RoomMember(room_id=room.id, user_id=rita.id, room_role="admin"))
    db.commit()
    assert _listed(db, rita) == (set(), set())


def test_the_auditor_of_a_case_that_came_to_concern_them_still_lists_it(db, people):
    """An auditor who is an administrator as well, of a case that names them later: may_see shows it to them."""
    case = _case(db, people, _vaults(people.v1), hold=True)
    people.uma.role = m.RoleEnum.ADMIN
    db.add(m.ComplianceCasePerson(case_id=case.id, user_id=people.uma.id, why="named"))
    db.commit()
    assert cases.may_see(db, case, people.uma) and _listed(db, people.uma) == ({str(case.id)}, {str(case.id)})


# --------------------------------------------------------------------------- a room's vault that a hold keeps

def test_a_refused_deletion_of_a_rooms_vault_names_the_case_only_to_who_may_read_it(db, people, tied):
    keeping = hold_refusals.Keeping(standing=[(tied.case.id, tied.case.number)])
    vault = tied.room.vault.id
    told = R._vault_answer(db, tied.rita, vault, keeping)
    assert told.startswith("This vault is under a legal hold until a case ends:") and "C-20" not in told
    assert f"until case {tied.case.number} ends" in R._vault_answer(db, people.bob, vault, keeping)
    assert R._vault_answer(db, people.olga, vault, keeping) == R.ROOM_KEPT, "anybody else reads that it is kept"
    pointed = hold_refusals.Keeping(by_messages=[(tied.case.id, tied.case.number)], messages_point=True)
    assert R._vault_answer(db, tied.rita, vault, pointed) == hold_refusals.MESSAGES_POINT, "names no case to anybody"
    assert R._vault_answer(db, people.olga, vault, pointed) == R.ROOM_KEPT


def test_a_rooms_admin_told_of_a_hold_on_the_vault_by_name_reads_its_case_as_before(db, people):
    """The case names the room's vault: its admins stand where the owner does and were told, an administrator among
    them too."""
    rita = _user(db, "rita", m.RoleEnum.ADMIN)
    room = _room(db, rita)
    case = _case(db, people, _vaults(room.vault), hold=True)
    assert not cases.may_see(db, case, rita)
    keeping = hold_refusals.vault_keeping(db, room.vault.id, holds.utcnow())
    assert keeping.standing == [(case.id, case.number)]
    assert f"until case {case.number} ends" in R._vault_answer(db, rita, room.vault.id, keeping)


def test_who_came_to_run_the_room_after_the_notice_reads_no_case(db, people):
    """The case names the room's vault, and its admin otto was told. rita, an administrator, and petra came to run the
    room afterwards: nobody told them, and rita may not read the case, so neither is given its number. Once a step of
    the case tells them too, they read what otto does."""
    room = _room(db, people.otto)
    case = _case(db, people, _vaults(room.vault), hold=True)
    rita, petra = _user(db, "rita", m.RoleEnum.ADMIN), _user(db, "petra", m.RoleEnum.USER)
    for who in (rita, petra):
        db.add(m.RoomMember(room_id=room.id, user_id=who.id, room_role="admin"))
    db.commit()
    keeping = hold_refusals.vault_keeping(db, room.vault.id, holds.utcnow())
    assert not cases.may_see(db, case, rita)

    def answer(who):
        return R._vault_answer(db, who, room.vault.id, keeping)
    assert f"until case {case.number} ends" in answer(people.otto)
    assert answer(rita).startswith("This vault is under a legal hold until a case ends:") and "C-20" not in answer(rita)
    assert answer(petra) == R.ROOM_KEPT
    owner_notices.tell_owners(db, case, owner_notices.HOLD_CONFIRMED, {str(w.id): {"vaults": 1} for w in (rita, petra)})
    db.commit()
    assert answer(rita) == answer(petra) == answer(people.otto)


def test_who_was_told_of_one_of_two_cases_reads_neither(db, people):
    """Two cases name the vault. petra came to run the room between them: the second told her, the first never did, and
    a sentence that names both would tell her of it."""
    room = _room(db, people.otto)
    first = _case(db, people, _vaults(room.vault), hold=True)
    petra = _user(db, "petra", m.RoleEnum.USER)
    db.add(m.RoomMember(room_id=room.id, user_id=petra.id, room_role="admin"))
    db.commit()
    second = _case(db, people, _vaults(room.vault), hold=True)
    keeping = hold_refusals.vault_keeping(db, room.vault.id, holds.utcnow())
    assert {number for _id, number in keeping.standing} == {first.number, second.number}
    assert hold_refusals.told_of(db, petra, [second.id]) and not hold_refusals.told_of(db, petra, [first.id])
    assert not hold_refusals.told_of(db, petra, []), "a kept row that names no case told nobody"
    assert R._vault_answer(db, petra, room.vault.id, keeping) == R.ROOM_KEPT
    assert f"cases {first.number} and {second.number}" in R._vault_answer(db, people.otto, room.vault.id, keeping)


def test_an_administrator_whom_one_of_two_cases_concerns_is_told_of_neither(db, people):
    """Both cases hold olga2's vault. The one she may read is asked about first in one order and last in the other: a
    refusal that looked only at the first case would name both."""
    vault = _vault(db, people.olga)
    one, two = (_case(db, people, _vaults(vault), hold=True) for _ in range(2))
    keeping = hold_refusals.vault_keeping(db, vault.id, holds.utcnow())
    assert [case_id for case_id, _number in keeping.standing] == [one.id, two.id]
    for mine in (one, two):
        carla = _user(db, f"carla{mine.number[-1]}", m.RoleEnum.ADMIN)
        db.add(m.ComplianceCasePerson(case_id=mine.id, user_id=carla.id, why="named"))
        db.commit()
        assert not hold_refusals.named_to(db, carla, keeping), mine.number
        said = hold_refusals.vault_text(keeping, named=hold_refusals.named_to(db, carla, keeping))
        assert "until a case ends" in said and "C-20" not in said
    assert hold_refusals.named_to(db, people.bob, keeping)
