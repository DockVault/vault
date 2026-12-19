"""The reminders before what an ended upload link received is deleted (app/core/expiry_reminders.py, kind
receiver_files), where the deployment keeps it a number of days after the link ends (receiver_keep_days_after_close;
under the personal profile 10): 3 days and 1 day before the first of its files goes, once each, to the link's owner,
by an in-app notice and the email upload_link_files_deletion. Offline on a real (SQLite) database, as
tests/test_expiry_reminders_unit.py; the telling through api._tell_about_expiry with the notice and the mail caught.
"""
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import expiry_reminders  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

NOW = datetime(2026, 3, 10, 12, 0, 0)
DAY = timedelta(days=1)


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def _keep(db, days):
    db.query(m.SystemSetting).filter(m.SystemSetting.key == "global").delete()
    db.add(m.SystemSetting(key="global", value={"receiver_keep_days_after_close": days}, version=uuid.uuid4().int % 10**9,
                           updated_at=datetime.utcnow()))
    db.commit()


def _owner(db, name="olga"):
    u = m.User(username=name, email=f"{name}@example.test", password_hash="x", role=m.RoleEnum.USER, is_active=True,
               is_locked=False)
    db.add(u)
    db.commit()
    return u


def _link(db, owner, *, deadlines, label="Signed pages", **kw):
    v = m.Vault(id=uuid.uuid4(), name="drop", owner_id=owner.id, type="standard", file_count=0, total_size_bytes=0)
    db.add(v)
    db.commit()
    r = m.Receiver(owner_id=owner.id, vault_id=v.id, label=label, token_hash=uuid.uuid4().hex + uuid.uuid4().hex,
                   token_len=20, created_at=NOW - 10 * DAY, **kw)
    db.add(r)
    for when in deadlines:
        db.add(m.File(id=uuid.uuid4(), vault_id=v.id, name="scan.pdf", size_bytes=5, storage_path=uuid.uuid4().hex,
                      expires_at=when))
    db.commit()
    return r


def _due(db, now=NOW):
    return {i["id"]: i for i in expiry_reminders.due(db, now=now) if i["kind"] == "receiver_files"}


def test_an_ended_link_is_reminded_three_days_and_one_day_before_its_files_go(db):
    _keep(db, 10)
    olga = _owner(db)
    revoked = _link(db, olga, revoked=True, deadlines=[NOW + 2 * DAY + timedelta(hours=1), NOW + 5 * DAY])
    used_up = _link(db, olga, max_uploads=1, upload_count=1, deadlines=[NOW + timedelta(hours=20)])
    expired = _link(db, olga, expires_at=NOW - DAY, deadlines=[NOW + 9 * DAY])          # not yet within 3 days
    open_link = _link(db, olga, expires_at=NOW + DAY, deadlines=[NOW + 11 * DAY])       # its expiry and the 10 days
    gone = _link(db, olga, revoked=True, deadlines=[NOW - timedelta(minutes=1)])       # already past
    # An open link with a file that kept the deadline before an extension (an upload that finished as the link was
    # extended): told too, rather than the file going while the link still receives.
    raced = _link(db, olga, expires_at=NOW + 5 * DAY, deadlines=[NOW + 11 * DAY, NOW + 2 * DAY])

    due = _due(db)
    assert set(due) == {str(revoked.id), str(used_up.id), str(raced.id)}, due
    assert (due[str(revoked.id)]["step"], due[str(used_up.id)]["step"]) == (3, 1)
    assert due[str(revoked.id)]["expires_at"] == NOW + 2 * DAY + timedelta(hours=1)    # the first of its files
    assert due[str(revoked.id)]["title"] == "What your upload link Signed pages received"
    assert due[str(revoked.id)]["target"] == "#uploadlinks/drops"
    assert not {str(x.id) for x in (expired, open_link, gone)} & set(due)


def test_each_step_is_told_once_and_the_next_step_again(db):
    _keep(db, 10)
    olga = _owner(db)
    link = _link(db, olga, revoked=True, deadlines=[NOW + 2 * DAY])
    first = _due(db)[str(link.id)]
    later = _due(db, now=NOW + DAY + timedelta(hours=2))[str(link.id)]
    assert (first["step"], later["step"]) == (3, 1)
    assert expiry_reminders.dedup_key(first) != expiry_reminders.dedup_key(later)
    assert expiry_reminders.dedup_key(first) == expiry_reminders.dedup_key(_due(db, now=NOW + timedelta(hours=3))[
        str(link.id)])


def test_nothing_is_reminded_where_the_deployment_does_not_keep_from_the_end(db):
    olga = _owner(db)
    link = _link(db, olga, revoked=True, deadlines=[NOW + DAY])
    assert _due(db) == {}
    _keep(db, 10)
    assert set(_due(db)) == {str(link.id)}


def test_a_link_of_a_deactivated_person_is_not_reminded(db):
    _keep(db, 10)
    olga = _owner(db)
    _link(db, olga, revoked=True, deadlines=[NOW + DAY])
    olga.is_active = False
    db.commit()
    assert _due(db) == {}


def test_the_telling_is_a_notice_and_the_email_that_cannot_be_switched_off(monkeypatch):
    from app.api import api_server as api
    from app.core import email_actions

    told, mailed = [], []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, **kw: told.append(
        (ids, ntype, title, body, kw)) or ["n"])
    monkeypatch.setattr(email_actions, "send_action_email", lambda db, key, **kw: mailed.append((key, kw)) or True)

    class _Owner:
        email, username = "olga@example.test", "olga"

    class _Q:
        def filter(self, *a):
            return self

        def first(self):
            return _Owner()

    class _Db:
        def query(self, *a):
            return _Q()

    from contextlib import contextmanager

    @contextmanager
    def _ctx():
        yield _Db()

    from app.core import database
    monkeypatch.setattr(database, "get_db_context", _ctx)
    item = {"kind": "receiver_files", "id": str(uuid.uuid4()), "owner_id": str(uuid.uuid4()),
            "title": "What your upload link Signed pages received", "expires_at": datetime.utcnow() + 2 * DAY,
            "target": "#uploadlinks/drops", "step": 3}
    assert api._tell_about_expiry(item) is True
    ((ids, ntype, title, body, kw),) = told
    assert ntype == "expiry_reminder" and "is deleted in" in title and "Move to my vault" in body
    assert kw["dedup_prefix"].endswith(":3d") and kw["once"] is True
    ((key, sent),) = mailed
    assert key == "upload_link_files_deletion" and sent["recipient"]["email"] == "olga@example.test"
    assert sent["action_context"]["change"] == title
    assert email_actions.SPEC_BY_KEY["upload_link_files_deletion"]["category"] == email_actions.SYSTEM


def test_the_deletion_reminder_reads_no_name_that_is_sealed_at_rest():
    import inspect
    src = inspect.getsource(expiry_reminders._deletions_due)
    assert "original_name" not in src and "Vault" not in src and "File.name" not in src
    assert ".name" not in src
