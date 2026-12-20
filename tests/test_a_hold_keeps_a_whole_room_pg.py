"""A secure room a legal hold keeps, on a real PostgreSQL in a throwaway container (docker): while it is kept, its
room-wide vaults and its channels are not deleted either, and a hold's placement and such a deletion at the same moment
are taken in turn (the turn of holds and deletions), each order forced:

  * a hold placed first and not yet committed: the deletion of a room-wide vault, or of a channel, waits for the turn
    (before the channel's own lock), then reads the hold and is refused, the refusal recorded;
  * a deletion that asked first and has not committed: the placement waits, and once the deletion commits the hold
    stands and the vault is gone;
  * someone held while in the room who leaves it keeps it kept for that case: a hold placed first and not yet
    committed is waited for by the leaving, which then records the stay; a leaving that went first is waited for by
    the placement, and the room, which the person had left before the hold, is not kept.

Run: `pytest tests/test_a_hold_keeps_a_whole_room_pg.py`.
"""
import threading

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_a_hold_keeps_the_files_its_messages_point_at_pg import (  # noqa: E402,F401
    _Run, _approve, _held_commit, _place, _waits, held, server, world)
from test_chat_references import channel  # noqa: E402,F401
from test_chat_references_pg import _one  # noqa: E402
from test_rooms_core import _me, deal, place  # noqa: E402,F401

from app.core import rooms as R  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


def _eves_chats(w):
    """A hold on the chats of eve, who is in the room: a case about someone in it keeps the room."""
    return [{"kind": "person_chats", "target_id": str(w.eve)}]


def _deleting(w, step, *, reached=None, go=None):
    """``step`` (the room-wide vault's deletion, or the channel's) by the room's admin in a thread; with ``reached``
    and ``go`` its commit waits for ``go``."""
    def run():
        with w.factory() as db:
            if go is not None:
                _held_commit(db, reached, go)
            if step == "vault":
                R.delete_vault(db, _me(db, w.ada), w.rid, w.rvault)
            else:
                R.delete_channel(db, _me(db, w.ada), w.rid, w.cid)
    return _Run(run)


def _refused(run):
    with pytest.raises(R.RoomError) as refused:
        run.done()
    return refused.value.status, refused.value.detail


def _blocked(w):
    return _one(w, "SELECT count(*) FROM audit_logs WHERE action = 'hold_blocked_delete'")


@pytest.mark.parametrize("step", ["vault", "channel"])
def test_a_hold_placed_first_is_waited_for_and_the_rooms_vault_or_channel_kept(held, step):
    w = held
    with w.factory() as db:
        _place(db, w, _eves_chats(w))
        deleting = _deleting(w, step)
        _waits(deleting)
        db.commit()
    assert _refused(deleting) == (409, R.ROOM_HELD)
    assert _one(w, "SELECT count(*) FROM vaults WHERE id IN (:r, :c)", r=w.rvault, c=w.cvault) == 2
    assert _one(w, "SELECT count(*) FROM chat_conversations WHERE id = :c", c=w.cid) == 1
    assert _blocked(w) == 1


def test_a_deletion_that_asked_first_is_waited_for_and_the_hold_then_stands(held):
    w = held
    reached, go = threading.Event(), threading.Event()
    deleting = _deleting(w, "vault", reached=reached, go=go)
    assert reached.wait(30)
    approving = _Run(lambda: _approve(w, _eves_chats(w)))
    _waits(approving)
    go.set()
    deleting.done()
    approving.done()
    assert _one(w, "SELECT count(*) FROM vaults WHERE id = :r", r=w.rvault) == 0
    assert _one(w, "SELECT count(*) FROM legal_hold_vaults WHERE released_at IS NULL") == 1
    assert _blocked(w) == 0


def _leaving(w, *, reached=None, go=None):
    """eve leaving the room in a thread; with ``reached`` and ``go`` its commit waits for ``go``."""
    def run():
        with w.factory() as db:
            if go is not None:
                _held_commit(db, reached, go)
            R.remove_member(db, _me(db, w.eve), w.rid, w.eve)
    return _Run(run)


def _stays(w):
    return _one(w, "SELECT count(*) FROM compliance_case_rooms WHERE room_id = :r AND user_id = :u", r=w.rid, u=w.eve)


def test_a_hold_placed_first_is_waited_for_by_the_leaving_which_keeps_the_room_for_the_case(held):
    w = held
    with w.factory() as db:
        _place(db, w, _eves_chats(w))
        leaving = _leaving(w)
        _waits(leaving)
        db.commit()
    leaving.done()
    assert _stays(w) == 1
    assert _refused(_deleting(w, "vault")) == (409, R.ROOM_HELD)
    assert _one(w, "SELECT count(*) FROM vaults WHERE id = :r", r=w.rvault) == 1


def test_a_leaving_that_went_first_is_waited_for_and_the_room_is_not_kept_for_a_later_hold(held):
    w = held
    reached, go = threading.Event(), threading.Event()
    leaving = _leaving(w, reached=reached, go=go)
    assert reached.wait(30)
    approving = _Run(lambda: _approve(w, _eves_chats(w)))
    _waits(approving)
    go.set()
    leaving.done()
    approving.done()
    assert _stays(w) == 0
    assert _one(w, "SELECT count(*) FROM legal_hold_vaults WHERE released_at IS NULL") == 1
    _deleting(w, "vault").done()
    assert _one(w, "SELECT count(*) FROM vaults WHERE id = :r", r=w.rvault) == 0
