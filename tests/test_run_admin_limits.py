"""What a temporary administrator of the administration on demand may not do: approve anything that needs a second,
independent person. Offline, on a real database holding every table (tests/test_host_accounts.py's world).

Every two-person approval reads one rule (app/core/independence.py), and an administrator for less than 14 days is
refused by it. A temporary administrator is made an administrator by the server's operator the moment it is made, so
its grant row is always fresh: it can approve no held credential change, no auditor grant, no case, no legal hold and
no provider's administrator request."""
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, world  # noqa: E402,F401

from app.core import admin_grants, auditor_rights, case_eligibility, credential_changes, legal_holds  # noqa: E402
from app.core import independence  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import sso_groups  # noqa: E402

pytestmark = pytest.mark.unit

HOST = "operator@host"


def _admin(w, name, *, made_at=None):
    """An administrator; with ``made_at``, one the server's operator made then (a grant row), without it one of long
    standing (no row, as the first administrator and those from before the record)."""
    uid = _person(w, name, role=m.RoleEnum.ADMIN)
    if made_at is not None:
        with w.factory() as db:
            admin_grants.record(db, uid, granted_by_id=None, granted_by_name=HOST, now=made_at)
            db.commit()
    return uid


def _temporary_administrator(w, made_at, name="run-admin-0123456789abcdef0123"):
    """A temporary administrator as the host makes one, by hand: an administrator the server's operator made at the
    start of the run."""
    return _admin(w, name, made_at=made_at)


@pytest.fixture
def people(world):
    now = admin_grants.utcnow()
    ids = SimpleNamespace(
        asker=_admin(world, "asker"),                       # asked for each thing approved below
        temporary=_temporary_administrator(world, now - timedelta(minutes=1)),
        established=_admin(world, "established", made_at=now - timedelta(days=30)),   # the control
        person=_person(world, "person"),
        auditor=_person(world, "auditor"),                  # a person proposed for an auditor right
        now=now)
    ids.grant = _insert(world, "auditor_grants", user_id=ids.auditor, username_at_grant="auditor", status="proposed",
                        proposed_by=ids.asker, proposed_by_username="asker", proposed_at=now,
                        approved_by_operator=False)
    return ids


def _refusals(w, p, approver_id, asked_at):
    """What each approval asked for at ``asked_at`` answers ``approver_id``: a held change to a person's sign-in
    details, the approvers of such a change, an auditor grant, a case of that grant, a hold-only case's hold, a
    provider's request to make a person an administrator."""
    with w.factory() as db:
        approver = db.get(m.User, approver_id)
        change = SimpleNamespace(id=uuid.uuid4(), requested_by_id=p.asker, target_user_id=p.person,
                                 requested_at=asked_at, approval_snapshot={})
        grant = db.get(m.AuditorGrant, p.grant)
        grant.proposed_at = asked_at                        # never committed: the session is closed unsaved
        case = SimpleNamespace(id=uuid.uuid4(), grant_id=p.grant, auditor_id=p.auditor, requested_at=asked_at,
                               asked_as=None)
        hold_only = SimpleNamespace(id=uuid.uuid4(), grant_id=None, auditor_id=p.asker, requested_at=asked_at,
                                    asked_as=None)
        request = SimpleNamespace(id=uuid.uuid4(), user_id=p.person, requested_at=asked_at)
        return {
            "held credential change": {a.id: r for a, r in credential_changes.held_refusals(db, change).items()}
            .get(approver_id),
            "credential change": {a.id: r for a, r in credential_changes.refusals(
                db, p.asker, target_id=p.person, requested_at=asked_at).items()}.get(approver_id),
            "auditor grant": auditor_rights.approver_refusal(db, grant, approver),
            "case": case_eligibility.approver_refusal(db, case, approver),
            "legal hold": legal_holds.decider_refusal(db, hold_only, approver),
            "provider's administrator request": sso_groups.approver_refusal(db, approver, request),
        }


def test_every_approval_refuses_a_temporary_administrator(world, people):
    # Asked during its run: it has been an administrator for less than 14 days.
    refused = _refusals(world, people, people.temporary, people.now)
    assert len(refused) == 6 and refused == dict.fromkeys(refused, independence.NEW_ADMIN), refused
    # Asked before its run: it became an administrator after the request was made.
    earlier = _refusals(world, people, people.temporary, people.now - timedelta(hours=1))
    assert earlier == dict.fromkeys(earlier, independence.BECAME_ADMIN_AFTER), earlier
    # The control: an administrator of thirty days, whom nothing else excludes, may approve each of them.
    assert set(_refusals(world, people, people.established, people.now).values()) == {None}
