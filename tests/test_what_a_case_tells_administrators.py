"""What an administrator is told outside Activity of a compliance case that concerns them, offline on a real (SQLite)
database.

They may not know which case it is (app/core/cases.py: may_see, hidden_from). So the security alert about an email to a
vault's owner that could not be sent names no case, and one written before 0.41.0 is given out without it; the
analysis of a person's actions leaves the case's rows out, as the person's list in Activity does; both lists of the
Compliance page leave out every case that may_see refuses them; and a refused deletion of a secure room's vault says
that a legal hold keeps it, never of which case. An administrator the case does not concern is told what they always
were. test_hold_refusals.py has the same for a vault's deletion and its older key versions, test_owner_notices.py the
alert as it is written.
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
