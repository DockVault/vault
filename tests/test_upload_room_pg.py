"""An upload in pieces is started only when there is room to finish it (app/core/upload_room.py), on a real PostgreSQL
in a throwaway container (docker; init_chunked_upload and _receiver_open_session in app/api/api_server.py).

The storage volume is a stand-in of 100 MiB above its floor; the uploads under way and the routes are real.
"""
import asyncio
import inspect
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import text

import test_chunked_finish_cancelled_pg as mine
import test_upload_link_finish_pg as links
from _async_run import run_coroutine
from test_chunked_finish_cancelled_pg import REQUEST, pg_url, signed_in, world  # noqa: F401
from test_upload_link_finish_pg import _session

from app.api import api_server as api
from app.core import free_space, models as m

pytestmark = [pytest.mark.unit, pytest.mark.docker]
MIB = 1024 ** 2
ABOVE = 100 * MIB


@pytest.fixture
def volume(monkeypatch):
    kept = {"above": ABOVE}
    monkeypatch.setattr(free_space, "room", lambda path=None: None if kept["above"] is None else free_space.Room(
        free=kept["above"] + 7 * MIB, floor=7 * MIB, total=10 ** 12))
    return kept


@pytest.fixture
def nothing_under_way(world):  # noqa: F811
    """The database is the module's: what other tests left open is not at work."""
    with world.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET status = 'cancelled' WHERE status = 'active'"))
    return world


@pytest.fixture
def person(nothing_under_way, signed_in, volume):  # noqa: F811
    with signed_in.engine.begin() as c:
        c.execute(text("UPDATE vaults SET size_limit = NULL WHERE id = :i"), {"i": signed_in.vault})
    return signed_in


def _under_way(w, size, received=0, minutes=0):
    """An upload of ``size`` bytes, ``received`` of them here, whose last piece came ``minutes`` ago."""
    sid = mine._open(w, 10)
    with w.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET total_size = :s, bytes_received = :r, last_chunk_at = :t "
                       "WHERE id = :i"),
                  {"s": size, "r": received, "t": datetime.utcnow() - timedelta(minutes=minutes), "i": sid})
    return sid


async def _starting(w, size, name="new.bin", **how):
    db = _session(w)
    try:
        return await inspect.unwrap(api.init_chunked_upload)(
            w.vault, api.ChunkedUploadInit(file_name=name, total_size=size, total_chunks=-(-size // (5 * MIB)), **how),
            REQUEST, current_user=db.get(m.User, w.owner), db=db, x_vault_password=None)
    finally:
        db.close()


def _start(w, size, **how):
    return run_coroutine(_starting(w, size, **how))


def _refused(w, size, **how):
    with pytest.raises(api.HTTPException) as refused:
        _start(w, size, **how)
    assert refused.value.status_code == 507, refused.value.detail
    return refused.value.detail


def test_an_upload_needs_twice_its_size(person):
    """Asked for once its size, all of it was taken, and refused at its end. Mutation: once the size: caught."""
    said = _refused(person, 51 * MIB)
    assert said == ("The vault's storage is nearly full. This upload needs 102 MB until it is stored, and 100 MB can "
                    "be used. An administrator has to make room."), said
    assert _start(person, 50 * MIB)["received_chunks"] == []


@pytest.mark.parametrize("received, minutes, fits", [
    (0, 0, 50 * MIB), (MIB, 0, 99 * MIB // 2), (30 * MIB, 0, 35 * MIB), (30 * MIB, 16, 50 * MIB)],
    ids=["nothing sent", "a little sent", "all here, not finished", "nothing came for a while"])
def test_what_is_under_way_counts_with_what_it_has_sent(person, received, minutes, fits):
    """Mutations: what it declared, or what it still needs, is counted; an idle one is: caught."""
    _under_way(person, 30 * MIB, received, minutes)
    _refused(person, fits + 1)
    assert _start(person, fits)["session_id"]


def test_files_only_declared_keep_nobody_out(person):
    """A start costs nothing: many large ones with nothing behind them would stop every other person's uploads."""
    for _ in range(20):
        _under_way(person, 900 * MIB)
    assert _start(person, 50 * MIB)["session_id"]


def test_of_three_large_ones_begun_at_once_the_one_without_room_keeps_what_it_sent(person, volume, monkeypatch):
    """None has sent anything yet, so all three may begin. The one that finds no room at its end is asked again.

    The three share one event loop, as in the vault: the places in app/core/upload_pieces.py are given out on one, and
    with a loop in a thread for each, one of them could miss its turn."""
    async def at_once():
        return await asyncio.gather(*(_starting(person, 40 * MIB, name=f"{n}.bin") for n in range(3)))
    said = [answer["session_id"] for answer in run_coroutine(at_once())]
    assert len(set(said)) == 3, said
    sids = [mine._open(person, 1000) for _ in range(3)]
    assert mine._finish(person, sids[0])["size"] == 1000
    volume["above"] = -1                                    # the first one's file took what was left
    for sid in sids[1:]:
        with pytest.raises(api.HTTPException) as refused:
            mine._finish(person, sid)
        assert refused.value.status_code == 507
        assert (mine._staging(person, sid) / "chunk_000000").exists()
    volume["above"] = ABOVE
    assert [mine._finish(person, sid)["size"] for sid in sids[1:]] == [1000, 1000]


def test_one_that_goes_on_is_asked_for_what_is_still_to_come(person, volume):
    """Its own promise is not held against it. Mutation: counted beside itself: caught."""
    sid = _start(person, 40 * MIB)["session_id"]
    with person.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET bytes_received = :r WHERE id = :i"),
                  {"r": 30 * MIB, "i": sid})
    volume["above"] = 50 * MIB
    assert _start(person, 40 * MIB, resume_session_id=sid)["session_id"] == sid
    volume["above"] = 50 * MIB - 1
    _refused(person, 40 * MIB, resume_session_id=sid)


def test_a_floor_that_is_off_or_cannot_be_judged_refuses_nothing(person, volume):
    volume["above"] = None
    _under_way(person, 900 * MIB, 900 * MIB)
    assert _start(person, 90 * MIB)["session_id"]


# --------------------------------------------------------------------------- an upload link

@pytest.fixture
def link(nothing_under_way, volume, monkeypatch):
    told, audited = [], []
    monkeypatch.setattr(api, "_notify_users", lambda who, ntype, title, body=None, **how: told.append(
        (who, ntype, title, body, how["dedup_prefix"], how["once"])))
    made = links._link(nothing_under_way)
    with nothing_under_way.engine.begin() as c:
        c.execute(text("UPDATE vaults SET size_limit = NULL WHERE id = :i"), {"i": made.vault})
        c.execute(text("UPDATE receivers SET max_total_bytes = :b WHERE id = :i"), {"b": 10 ** 12, "i": made.id})

    def start(size):
        db = _session(nothing_under_way)
        try:
            receiver = db.get(m.Receiver, made.id)
            admitted = api._AdmittedReceiver(
                receiver, db.get(m.Vault, made.vault), db.get(m.User, made.owner), None, "192.0.2.9",
                lambda status, reason=None, link_id=None: audited.append((status, reason, link_id)))
            return api._receiver_open_session(admitted, db, "photo.bin", size, -(-size // (5 * MIB))).id
        finally:
            db.close()
    return SimpleNamespace(start=start, told=told, audited=audited, w=nothing_under_way, **vars(made))


def _held(link):
    return links._state(link.w, link).reserved


def test_a_link_says_nothing_of_the_disk_and_its_owner_is_told_why(link):
    with pytest.raises(api.HTTPException) as refused:
        link.start(51 * MIB)
    assert (refused.value.status_code, refused.value.detail) == (507, api._LINK_HAS_NO_ROOM)
    assert not any(word in refused.value.detail.lower() for word in ("storage", "disk", "mb", "administrator"))
    assert link.audited == [("failure", "storage_nearly_full", link.id)] and _held(link) == 0
    (who, ntype, title, body, prefix, once), = link.told
    assert (who, ntype, title) == ([link.owner], "receiver_no_room", "Signed pages could not take a file")
    assert "nearly full" in body and str(link.id) in prefix and once is True
    link.start(50 * MIB)
    assert _held(link) == 50 * MIB and link.audited[-1][:2] == ("success", None)


def test_files_only_declared_on_a_link_keep_nobody_out(link, person):
    """Whoever has the link needs no account for it."""
    for _ in range(5):
        link.start(50 * MIB)
    assert _start(person, 50 * MIB)["session_id"] and _held(link) == 250 * MIB


def test_what_was_sent_on_a_link_counts(link):
    sid = link.start(40 * MIB)
    with link.w.engine.begin() as c:
        c.execute(text("UPDATE chunked_upload_sessions SET bytes_received = :r WHERE id = :i"),
                  {"r": 40 * MIB, "i": sid})
    with pytest.raises(api.HTTPException) as refused:
        link.start(30 * MIB + 1)
    assert refused.value.status_code == 507
    link.start(30 * MIB)
