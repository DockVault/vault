"""Pins the exact day an administrator's grace ends: on that day (email_waits_from == now) no link is mailed.

Without it a one-character change in unproven_address.no_link_by_mail (<= to <) passes the whole offline suite, yet
lets a link reach the waiting address on the very day the wait was set to begin. Mirrors app/core/unproven_address.py.
"""
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from app.core import unproven_address as ua
from app.core import models as m

pytestmark = pytest.mark.unit
ADMIN = m.RoleEnum.ADMIN


def _admin_waiting_from(when):
    return SimpleNamespace(role=ADMIN, email="x@example.net", email_waits_from=when,
                           email_waits_told_at=None, email_unproven_at=None, email_unproven_before=None)


def test_on_the_day_the_wait_begins_no_link_is_mailed():
    now = datetime(2027, 1, 12, 9, 0, 0)
    # The day the wait is set to begin: links stop now, not the day after.
    assert ua.no_link_by_mail(_admin_waiting_from(now), now) is True
    # A moment before, links still go.
    assert ua.no_link_by_mail(_admin_waiting_from(now + timedelta(minutes=1)), now) is False
    # A moment after, they have stopped.
    assert ua.no_link_by_mail(_admin_waiting_from(now - timedelta(minutes=1)), now) is True


def _marked(email, given_for, chosen):
    from app.core.email_confirmation import mark_for
    return SimpleNamespace(email=email, email_given_for=mark_for(given_for) if given_for else None,
                           email_by_account_at=datetime(2027, 1, 1) if chosen else None, email_unproven_at=None)


def test_an_address_the_account_chose_is_never_counted_as_one_somebody_gave():
    # The mark names an address nobody gave here when the account itself chose the one it holds.
    assert ua.given_by_somebody_else(_marked("g@example.net", "g@example.net", chosen=False)) is True
    assert ua.given_by_somebody_else(_marked("g@example.net", "g@example.net", chosen=True)) is False
    assert ua.given_by_somebody_else(_marked("g@example.net", "other@example.net", chosen=False)) is False
