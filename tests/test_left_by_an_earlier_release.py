"""What 0.40.0 leaves in columns it does not know, put right at every start (app/core/earlier_release.py), offline on a
real database.

  * the full name and phone number of an invitation that was accepted or revoked are cleared, and those of one that waits
    are kept;
  * the mark that an administrator turned an SFTP switch off is cleared where the switch is on, and kept where it is off;
  * a second start finds nothing and says nothing; a start that cannot do it goes on.

The invitations to a group chat are in tests/test_group_invites.py; that the start calls it, once, in
tests/test_one_at_a_time.py.
"""
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _kept_db import kept_database  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import earlier_release  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def db():
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def _invitation(db, name, **more):
    db.add(m.AccountInvitation(username=name, role="user", token_prefix=uuid.uuid4().hex[:12],
                               token_hash=uuid.uuid4().hex * 2, expires_at=datetime.utcnow() + timedelta(days=1),
                               full_name=f"{name} Lovelace", phone="+30 210 000", **more))


def _person(db, name, **switches):
    db.add(m.User(username=name, password_hash="x", role=m.RoleEnum.USER, is_active=True, **switches))


def test_what_was_left_is_put_right_once_and_said(db):
    """Mutations: a waiting invitation cleared, a revoked one left; a mark cleared where the switch is off, either
    switch forgotten: caught."""
    now = datetime.utcnow()
    _invitation(db, "accepted", accepted_at=now)
    _invitation(db, "revoked", revoked_at=now)
    _invitation(db, "waiting")
    _person(db, "on", sftp_enabled=True, sftp_off_by_admin=True, sftp_password_auth=True,
            sftp_password_off_by_admin=True)
    _person(db, "off", sftp_enabled=False, sftp_off_by_admin=True, sftp_password_auth=False,
            sftp_password_off_by_admin=True)
    db.commit()
    assert earlier_release.settle(db) == [
        "Cleared the name and phone number kept in 2 ended invitation(s)",
        "Cleared the mark of an administrator on 2 SFTP switch(es) that are on"]
    db.expire_all()
    kept = {i.username: (i.full_name, i.phone) for i in db.query(m.AccountInvitation).all()}
    assert kept == {"accepted": (None, None), "revoked": (None, None), "waiting": ("waiting Lovelace", "+30 210 000")}
    marks = {u.username: (u.sftp_off_by_admin, u.sftp_password_off_by_admin) for u in db.query(m.User).all()}
    assert marks == {"on": (False, False), "off": (True, True)}
    assert earlier_release.settle(db) == [], "nothing left, nothing said"


def test_a_start_that_cannot_do_it_goes_on(monkeypatch, capsys):
    from contextlib import contextmanager

    from app.core import database

    @contextmanager
    def away():
        raise RuntimeError("ann@example.com")
        yield

    monkeypatch.setattr(database, "get_db_context", away)
    api._settle_what_an_earlier_release_left()
    said = capsys.readouterr().out
    assert "skipped: RuntimeError" in said and "ann@" not in said
