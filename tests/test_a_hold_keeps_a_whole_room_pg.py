"""A secure room a legal hold keeps, on a real PostgreSQL in a throwaway container (docker): while it is kept, its
room-wide vaults and its channels are not deleted either, and a hold's placement and such a deletion at the same moment
are taken in turn (the turn of holds and deletions), each order forced:

  * a hold placed first and not yet committed: the deletion of a room-wide vault, or of a channel, waits for the turn
    (before the channel's own lock), then reads the hold and is refused, the refusal recorded;
  * a deletion that asked first and has not committed: the placement waits, and once the deletion commits the hold
    stands and the vault is gone;
  * someone held while in the room who leaves it keeps it kept for that case: a hold placed first and not yet
    committed is waited for by the leaving, which then records the stay; a leaving that went first is waited for by
    the placement, and the room, which the person had left before the hold, is not kept;
  * someone held who joins a room or makes one while the hold is being placed waits for the turn of holds before they
    take the turn of who is in which conversation, which the placement takes second: neither ends the other.

Run: `pytest tests/test_a_hold_keeps_a_whole_room_pg.py`.
"""
import threading
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_a_hold_keeps_the_files_its_messages_point_at_pg import (  # noqa: E402,F401
    _Run, _approve, _delete, _held_commit, _kept, _live, _place, _store, _waits, held, server, world)
from test_chat_references import channel  # noqa: E402,F401
from test_chat_references_pg import _one  # noqa: E402
from test_rooms_core import _me, _vault_of, deal, place  # noqa: E402,F401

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
    assert _refused(deleting) == (409, R.ROOM_KEPT)
    assert _one(w, "SELECT count(*) FROM vaults WHERE id IN (:r, :c)", r=w.rvault, c=w.cvault) == 2
    assert _one(w, "SELECT count(*) FROM chat_conversations WHERE id = :c", c=w.cid) == 1
    assert _blocked(w) == 1


@pytest.mark.parametrize("step", ["vault", "channel"])
def test_a_deletion_that_asked_first_is_waited_for_and_the_hold_then_stands(held, step):
    """The room-wide vault's deletion, or the channel's (with its vault), asked first and not committed: the
    placement waits for it, and once it commits the hold stands on the vault the case named and, eve being in the
    room, on the room's vault that is left."""
    w = held
    reached, go = threading.Event(), threading.Event()
    deleting = _deleting(w, step, reached=reached, go=go)
    assert reached.wait(30)
    approving = _Run(lambda: _approve(w, _eves_chats(w)))
    _waits(approving)
    go.set()
    deleting.done()
    approving.done()
    gone, left = (w.rvault, w.cvault) if step == "vault" else (w.cvault, w.rvault)
    assert _one(w, "SELECT count(*) FROM vaults WHERE id = :r", r=gone) == 0
    assert _one(w, "SELECT count(*) FROM chat_conversations WHERE id = :c", c=w.cid) == (step == "vault")
    assert {r for (r,) in _rows(w, "SELECT vault_id FROM legal_hold_vaults WHERE released_at IS NULL")} == {
        w.outside, left}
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
    assert _refused(_deleting(w, "vault")) == (409, R.ROOM_KEPT)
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


@pytest.mark.parametrize("step", ["added", "makes a room", "takes an invitation"])
def test_joining_a_room_while_a_hold_on_the_person_is_placed_waits_and_neither_ends_the_other(held, monkeypatch, step):
    """The placement has the turn of holds and not yet the turn of who is in which conversation. Otto, whose chats it
    holds, is added to the room, makes one, or takes an invitation to it at that moment: the step waits with nothing
    the placement still needs, both are done, and the room is tied to the case."""
    from app.core import legal_holds
    w = held
    reached, go = threading.Event(), threading.Event()
    real = legal_holds.tie_rooms_of

    def tie(db, case, **kw):
        reached.set()
        assert go.wait(60)
        return real(db, case, **kw)
    monkeypatch.setattr(legal_holds, "tie_rooms_of", tie)
    monkeypatch.setattr(R, "creation_refusal", lambda db, me: None)
    if step == "takes an invitation":                                # which only someone from outside takes
        monkeypatch.setattr(R, "is_external", lambda user: user.id == w.otto)
        monkeypatch.setattr(R, "qualifies", lambda db, room_id, user: True)
        monkeypatch.setattr(R, "_seats_left", lambda db, room, **kw: None)

    def joins():
        with w.factory() as db:
            if step == "added":
                R.add_member(db, _me(db, w.ada), w.rid, w.otto)
                return w.rid
            if step == "takes an invitation":
                R._join(db, SimpleNamespace(room_id=w.rid, created_by=w.ada, room_role=R.MEMBER), _me(db, w.otto))
                db.commit()
                return w.rid
            return R.create(db, _me(db, w.otto), "Project Juno").id
    placing = _Run(lambda: _approve(w, [{"kind": "person_chats", "target_id": str(w.otto)}]))
    assert reached.wait(30)
    joining = _Run(joins)
    _waits(joining)
    go.set()
    case = placing.done()
    room = joining.done()
    assert _rows(w, "SELECT case_id, user_id FROM compliance_case_rooms WHERE room_id = :r", r=room) == [(case, w.otto)]
    assert _one(w, "SELECT count(*) FROM compliance_case_chats WHERE case_id = :c AND through_id = :u", c=case,
                u=w.otto) >= 1


def test_files_someone_held_deletes_one_by_one_from_the_rooms_vaults_are_kept_with_their_bytes(held):
    """While a room is kept for a case (here eve's chats are held, and eve is in the room), the room's vaults are held
    with the case's, those made later too: the files eve deletes one by one, from the channel's vault and from a
    room-wide vault made after the hold, are kept with their bytes as a held vault's are, not only the whole vaults.
    A vault made in a room no hold keeps is not held."""
    w = held
    case = _approve(w, _eves_chats(w))
    later = _vault_of(w, w.rid, w.ada)
    held_vaults = {r for (r,) in _rows(w, "SELECT vault_id FROM legal_hold_vaults WHERE case_id = :c", c=case)}
    assert {w.rvault, w.cvault, later} <= held_vaults
    for who, vault, name in [(w.eve, w.cvault, "notes-1.pdf"), (w.eve, w.cvault, "notes-2.pdf"),
                             (w.ada, later, "late.pdf")]:
        fid, stored = _store(w, vault, who, name)
        _delete(w, who, fid)
        assert _live(w, fid) == 0 and _kept(w, fid) is not None, name
        assert stored.exists(), name                                 # the bytes too


def _rows(w, sql, **params):
    from sqlalchemy import text
    with w.engine.connect() as c:
        return list(c.execute(text(sql), params))
