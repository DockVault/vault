"""What one piece of an upload holds in memory while it comes, and that it reads the same in every release.

A piece is sealed as it streams (app/core/upload_chunk_crypto.py). What is gathered for its next record is held for as
long as the sender takes, and a place for a connection counts it (request_guard.PER_CONNECTION). So it is measured here,
whatever way the bytes come, and held against what a place counts: neither can be changed without the other.

The records became shorter in 0.41.0. An upload that is under way during an update, or a return to 0.40.0, has pieces of
both kinds, so the reader and the writer of 0.40.0 stand here as they were.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
import struct
import tracemalloc
import uuid

import pytest

from _async_run import run_coroutine
from uvicorn.protocols.http.flow_control import HIGH_WATER_LIMIT

from app.core import request_guard, response_tripwire, upload_chunk_crypto
from app.core.upload_chunk_crypto import HELD_BY_A_PIECE, open_staged_chunk, seal_stream_to_file, sealed_plaintext_size

pytestmark = pytest.mark.unit

KiB, MiB = 1024, 1024 * 1024
SMALL_THINGS = 8 * KiB              # the key, the digest, the frames and what else is not the piece


@pytest.fixture(scope="module", autouse=True)
def _a_key():
    """A throwaway ENCRYPTION_KEY, taken back afterwards."""
    names = {"ENCRYPTION_KEY": base64.urlsafe_b64encode(os.urandom(32)).decode(),
             "DATABASE_URL": "postgresql://u:p@localhost/db", "JWT_SECRET_KEY": secrets.token_hex(32)}
    before = {name: os.environ.get(name) for name in names}
    for name, value in names.items():
        os.environ.setdefault(name, value)
    yield
    for name, value in before.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    from app.core import config
    config._runtime_initialized = False


def _cut(body, *lengths):
    """``body`` in parts of these lengths, over and over."""
    at, turn = 0, 0
    while at < len(body):
        length = lengths[turn % len(lengths)]
        yield body[at:at + length]
        at, turn = at + length, turn + 1


async def _parts(body, lengths):
    for part in _cut(body, *lengths):
        yield part


# ---- what it holds -----------------------------------------------------------------------------------------------

WAYS = {
    "many small ones": (1460,),
    "a byte at a time after most of a record": (64 * KiB - 1,) + (1,) * 40,
    "as TLS gives them": (16 * KiB,),
    "just below a record": (64 * KiB - 1,),
    "just over a record": (64 * KiB + 1,),
    "large ones": (256 * KiB,),
    "one that is the whole piece": (3 * MiB,),
}


@pytest.mark.parametrize("lengths", WAYS.values(), ids=WAYS.keys())
def test_a_piece_on_its_way_holds_no_more_than_it_says(tmp_path, lengths):
    """Looked at each time more of the piece is waited for. The part that came last is not counted: it is the web
    server's, and a place counts it there."""
    body = os.urandom(3 * MiB)
    session, at_first, held = uuid.uuid4(), 0, 0

    async def sealed():
        nonlocal at_first
        at_first = tracemalloc.get_traced_memory()[0]
        return await seal_stream_to_file(coming(), tmp_path / "piece", len(body), session, 1)

    async def coming():
        nonlocal held
        for part in _cut(body, *lengths):
            yield part
            held = max(held, tracemalloc.get_traced_memory()[0] - at_first - len(part))

    run_coroutine(seal_stream_to_file(_parts(body[:200 * KiB], (16 * KiB,)), tmp_path / "warm", MiB, session, 0))
    tracemalloc.start()
    try:
        count, digest = run_coroutine(sealed())
    finally:
        tracemalloc.stop()
    assert (count, digest) == (len(body), hashlib.sha256(body).hexdigest())
    assert b"".join(open_staged_chunk(tmp_path / "piece", session, 1)) == body
    assert held <= HELD_BY_A_PIECE + SMALL_THINGS, f"{held / KiB:.1f} KiB were held while it waited"


def test_a_place_for_a_connection_counts_a_piece_on_its_way():
    """Whoever gathers more for a record, reads more of a connection at once, or counts less for one, has to look at
    the others."""
    sip, unread = request_guard.SIP, request_guard.UNREAD + request_guard.SIP
    for_the_application = HIGH_WATER_LIMIT + unread         # uvicorn reads on up to its mark, and all that stands there
    beside = (sip + unread                                  # what is read next, and what is not deciphered yet
              + 2 * for_the_application                     # the part that is being sealed, and the next one
              + response_tripwire.REQUEST_BODY_READ)
    assert beside + HELD_BY_A_PIECE <= request_guard.PER_CONNECTION, (
        "a piece on its way holds more than its connection's place counts")
    # The first few are read in larger pieces, each of which stands in the same places. What is kept free holds that.
    assert request_guard.SIPS_FROM * 2 * MiB <= request_guard.SHORT_BEFORE


# ---- how it is written ---------------------------------------------------------------------------------------------

def _records(path):
    """The length of what each record of a staged piece holds."""
    data, at = path.read_bytes(), 16
    while at < len(data):
        length = struct.unpack(">I", data[at:at + 4])[0]
        yield length - 28
        at += 4 + length


@pytest.mark.parametrize("lengths", WAYS.values(), ids=WAYS.keys())
def test_every_record_but_the_last_is_full(tmp_path, lengths):
    """However the bytes come: a sender of small parts makes no more records, and so no more work, than any other."""
    body, session = os.urandom(300 * KiB + 7), uuid.uuid4()
    run_coroutine(seal_stream_to_file(_parts(body, lengths), tmp_path / "piece", len(body), session, 0))
    assert list(_records(tmp_path / "piece")) == [64 * KiB] * 4 + [44 * KiB + 7]
    assert sealed_plaintext_size(tmp_path / "piece") == len(body)


def test_a_stored_file_keeps_its_long_records(tmp_path):
    """What assembly hands on becomes the records of the file, so it is as long as before, whatever was staged."""
    body, session = os.urandom(2 * MiB + 100 * KiB), uuid.uuid4()
    run_coroutine(seal_stream_to_file(_parts(body, (16 * KiB,)), tmp_path / "piece", len(body), session, 0))
    assert [len(block) for block in open_staged_chunk(tmp_path / "piece", session, 0)] == [MiB, MiB, 100 * KiB]


# ---- beside 0.40.0 -------------------------------------------------------------------------------------------------

def _sealed_by_0_40_0(body, session_id, chunk_index):
    aesgcm = upload_chunk_crypto.AESGCM(upload_chunk_crypto._stage_key(session_id))
    made = [b"DVUPLD1\x00" + struct.pack(">Q", len(body))]
    for number, block in enumerate(_cut(body, MiB)):
        nonce = secrets.token_bytes(12)
        ct = aesgcm.encrypt(nonce, block, upload_chunk_crypto._rec_aad(session_id, chunk_index, number))
        made.append(struct.pack(">I", 12 + len(ct)) + nonce + ct)
    return b"".join(made)


def _read_by_0_40_0(path, session_id, chunk_index):
    with open(path, "rb") as f:
        assert f.read(8) == b"DVUPLD1\x00"
        size, read, number = struct.unpack(">Q", f.read(8))[0], [], 0
        aesgcm = upload_chunk_crypto.AESGCM(upload_chunk_crypto._stage_key(session_id))
        while prefix := f.read(4):
            rec_len = struct.unpack(">I", prefix)[0]
            assert 12 + 16 <= rec_len <= 12 + MiB + 16 + 1024, "0.40.0 refuses such a record"
            rec = f.read(rec_len)
            assert len(rec) == rec_len
            aad = upload_chunk_crypto._rec_aad(session_id, chunk_index, number)
            read.append(aesgcm.decrypt(rec[:12], rec[12:], aad))
            number += 1
    whole = b"".join(read)
    assert len(whole) == size, "0.40.0 counts the piece by its head"
    return whole


@pytest.mark.parametrize("size", [1, 64 * KiB, MiB, MiB + 1, 5 * MiB])
def test_a_piece_of_0_40_0_is_read_here_and_the_other_way_round(tmp_path, size):
    body, session = os.urandom(size), uuid.uuid4()
    (tmp_path / "old").write_bytes(_sealed_by_0_40_0(body, session, 3))
    assert sealed_plaintext_size(tmp_path / "old") == size
    assert b"".join(open_staged_chunk(tmp_path / "old", session, 3)) == body
    run_coroutine(seal_stream_to_file(_parts(body, (16 * KiB,)), tmp_path / "new", size, session, 3))
    assert _read_by_0_40_0(tmp_path / "new", session, 3) == body
