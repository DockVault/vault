"""What a person asked of others leaves the others' bells with their account, offline on a real database (SQLite;
app/api/api_server.py _notices_of_what_they_asked and _announce_lost_standing).

Deleting an account takes its open group invitations and contact requests with it (the database does). The notices of
them stayed: "ada invited you to a group chat, open Chats to accept or decline", with nothing there to accept.
Withdrawn or answered, each always took its notice along.
"""
import uuid
from datetime import datetime

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_core import _db, _group, _me, room  # noqa: E402,F401
from test_chat_privacy import _set, told  # noqa: E402,F401
from test_contacts import _ask  # noqa: E402
from test_deleting_an_account_with_its_main_vault import _delete_user  # noqa: E402
from test_group_invites import _start  # noqa: E402
from test_hold_refusals import text_ids  # noqa: E402,F401  (an autouse fixture: ids given as text, as Postgres takes)
from test_host_accounts import _insert, _person, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import contacts, host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def bells(told, monkeypatch):
    """Notices written to the bells, by the keys the vault gives them."""
    w = told

    def notify(user_ids, ntype, title, body=None, target=None, dedup_prefix=None, once=False):
        for uid in user_ids:
            _insert(w, "notifications", user_id=uuid.UUID(str(uid)), type=ntype, title=title, body=body, target=target,
                    is_read=False, created_at=datetime.utcnow(),
                    dedup_key=f"{dedup_prefix}:{uid}" if dedup_prefix else None)
        return [str(u) for u in user_ids]
    monkeypatch.setattr(api, "_notify_users", notify)
    monkeypatch.setattr(api, "_fire_offloop", lambda fn, *a, **k: None)
    monkeypatch.setattr(api, "_fire_action_email_bulk", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
    monkeypatch.setattr(contacts, "MIN_ANSWER_SECONDS", 0.001)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _set(w, w.bob, group_addable_by="nobody")
    _set(w, w.dee, group_addable_by="nobody")
    return w


def _bell(w, who):
    with _db(w) as db:
        return sorted((n.type, n.title) for n in db.query(m.Notification).filter(m.Notification.user_id == who))


def _asked_by_ada_and_cy(w):
    """ada asks bob to a group and to be her contact, and dee to the group; cy asks bob to a group of his."""
    _start(w, w.ada, "Plans", w.bob, w.dee)
    _ask(w, w.ada, "bob")
    _start(w, w.cy, "Trip", w.bob)
    assert [t for t, _ in _bell(w, w.bob)] == ["chat_invitation", "chat_invitation", contacts.NOTICE_REQUEST]
    assert [t for t, _ in _bell(w, w.dee)] == ["chat_invitation"]


@pytest.mark.parametrize("by", ["an administrator", "the host"])
def test_a_deleted_accounts_invitations_and_requests_leave_every_bell(bells, by):
    """Mutations: the notices not read before the account goes; the contact request's left out; everybody's
    invitations taken instead of the deleted account's: caught."""
    w = bells
    _asked_by_ada_and_cy(w)
    if by == "an administrator":
        _delete_user(w, w.root, w.ada)
    else:
        with _db(w) as db:
            host_accounts.delete_person(db, api, _me(db, w.ada))
    with _db(w) as db:
        assert _me(db, w.ada) is None
    assert _bell(w, w.bob) == [("chat_invitation", "cy invited you to a group chat")]
    assert _bell(w, w.dee) == []


def test_an_account_that_is_only_switched_off_keeps_what_it_asked(bells):
    """Both are open again when it is switched on. Mutation: the reason not looked at: caught."""
    w = bells
    _asked_by_ada_and_cy(w)
    before = _bell(w, w.bob)
    with _db(w) as db:
        lost = api._account_lost_standing(db, _me(db, w.ada), actor=_me(db, w.root), because="deactivated")
        db.commit()
        api._announce_lost_standing(db, lost)
    assert _bell(w, w.bob) == before and len(before) == 3


def test_a_deletion_that_does_not_happen_takes_no_notice_back(bells, monkeypatch):
    """The notices go after the commit. Mutation: taken back as they are read: caught."""
    w = bells
    _asked_by_ada_and_cy(w)
    with _db(w) as db:
        api._account_lost_standing(db, _me(db, w.ada), actor=_me(db, w.root), because="deleted")
        db.rollback()
    assert len(_bell(w, w.bob)) == 3 and len(_bell(w, w.dee)) == 1


def test_every_notice_taken_back_leaves_and_its_bell_is_told_once(bells, monkeypatch):
    """However many there are, and an open page reads the bell's number again: it kept the old one, and the entry, for
    up to a minute. Mutations: only the first 500 taken back; nobody told: caught."""
    w = bells
    keys = [f"contact_request:{i}:{w.bob}" for i in range(501)]
    for key in [*keys, "another"]:
        _insert(w, "notifications", user_id=w.bob, type="note", title=key, is_read=False, created_at=datetime.utcnow(),
                dedup_key=key)
    told_ = []
    monkeypatch.setattr(api, "_bell_changed", told_.append)
    api._forget_notices([(w.bob, key) for key in keys] + [(w.dee, f"contact_request:0:{w.dee}")])
    assert _bell(w, w.bob) == [("note", "another")]
    assert told_ == [str(w.bob), str(w.dee)]


def test_an_invitation_goes_with_its_group(bells):
    """The group deleted by the last person leaving it takes its invitations, and their notices, along."""
    w = bells
    out = _start(w, w.ada, "Plans", w.bob)
    from app.api import chat_router as routes
    with _db(w) as db:
        routes.leave_conversation(uuid.UUID(out["conversation"]["id"]), None, current_user=_me(db, w.ada), db=db)
    with _db(w) as db:
        assert db.query(m.ChatGroupInvite).count() == 0
    assert _bell(w, w.bob) == []
