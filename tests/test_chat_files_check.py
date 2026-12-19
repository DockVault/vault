"""The check a secure room's channel asks at Send, before any file from the computer is uploaded
(app/core/chat.py check_files, app/api/chat_router.py check_files).

The web app sends a channel's message with files in steps: it asks this check, then gets or makes the channel's
vault, uploads the files from the computer into it, and posts the message pointing at every file. The check answers
the first refusal any of those steps would meet, in the words that step would use, and writes nothing: no message,
no row, no channel vault. Of the files from the computer it is told only how many there are and their size.
"""
import importlib
import uuid

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_rooms_core import _add, _channel, _close, _me, _room, deal, place  # noqa: E402,F401
from test_chat_references import NO_SUCH_FILE, _file, channel  # noqa: E402,F401

from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rooms as R  # noqa: E402
from app.core import room_settings as rs  # noqa: E402

pytestmark = pytest.mark.unit

GIB = 1024 ** 3


def _check(w, who, cid, files=(), uploads=0, upload_bytes=0):
    with w.factory() as db:
        chat.check_files(db, _me(db, who), cid, [(str(v), str(f)) for v, f in files], uploads=uploads,
                         upload_bytes=upload_bytes)


def _refused(w, who, cid, files=(), uploads=0, upload_bytes=0):
    with pytest.raises(chat.ChatError) as e:
        _check(w, who, cid, files, uploads, upload_bytes)
    return e.value.status, e.value.detail


def _written(w):
    """What a send would have written: messages, attachment rows, and the room's vaults."""
    with w.factory() as db:
        return (db.query(m.ChatMessage).filter(m.ChatMessage.kind == "text").count(),
                db.query(m.ChatAttachment).count(),
                db.query(m.Vault).filter(m.Vault.room_id == w.rid).count())


@pytest.fixture
def fresh(channel, monkeypatch):  # noqa: F811
    """The channel world, with a second channel that has no vault yet, and room storage counted (1 GiB)."""
    from app.core.config import settings
    w = channel
    w.fresh = _channel(w, w.rid, w.ada, name="Fresh", people=[w.bob, w.eve])
    monkeypatch.setattr(settings, "plan_room_storage_gb", -1)
    w.values[rs.STORAGE] = 1
    return w


def test_the_check_says_yes_and_writes_nothing(fresh):
    w = fresh
    before = _written(w)
    _check(w, w.bob, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)], uploads=2, upload_bytes=1000)
    _check(w, w.bob, w.cid, uploads=1, upload_bytes=10)            # files from the computer alone
    _check(w, w.bob, w.fresh, [(w.rvault, w.terms)], uploads=3, upload_bytes=10)   # a channel with no vault yet
    _check(w, w.eve, w.cid, [(w.cvault, w.deck)])                 # someone from outside, pointing at a file
    assert _written(w) == before                                    # the fresh channel's vault was not made
    with w.factory() as db:
        assert db.query(m.Vault).filter(m.Vault.channel_id == w.fresh).count() == 0


def test_the_check_refuses_in_the_words_of_the_step_that_would_fail_and_writes_nothing(fresh, monkeypatch):
    api = importlib.import_module("app.api.api_server")
    w = fresh
    before = _written(w)
    # The room's limit: what its vaults hold and the files from the computer, together.
    with w.factory() as db:
        db.query(m.Vault).filter(m.Vault.id == w.rvault).update({"total_size_bytes": 100})
        db.commit()
    assert _refused(w, w.bob, w.cid, uploads=1, upload_bytes=GIB - 99) == (413, R.storage_text(GIB))
    _check(w, w.bob, w.cid, uploads=1, upload_bytes=GIB - 100)
    # Too many files, counting both kinds (a file named twice is one).
    w.chat[cs.MAX_FILES] = 2
    assert _refused(w, w.bob, w.cid, [(w.cvault, w.deck), (w.cvault, w.deck)], uploads=2) == (
        400, "A message carries at most 2 files.")
    _check(w, w.bob, w.cid, [(w.cvault, w.deck), (w.cvault, w.deck)], uploads=1)
    # A file outside the channel's reach.
    other = _room(w, name="Other deal")
    with w.factory() as db:
        theirs = R.create_vault(db, _me(db, w.ada), other, "Theirs").id
    assert _refused(w, w.bob, w.cid, [(theirs, _file(w, theirs))]) == NO_SUCH_FILE
    # Someone from outside where the channel's vault is read-only to them: they may point at its files, not add any.
    with w.factory() as db:
        R.change_vault(db, _me(db, w.ada), w.rid, w.cvault, read_only=True)
    assert _refused(w, w.eve, w.cid, uploads=1, upload_bytes=10) == (403, chat.NO_CHANNEL_UPLOAD)
    _check(w, w.eve, w.cid, [(w.cvault, w.deck)])
    # One required to make zero-knowledge vaults cannot make the channel's vault, so cannot upload into a channel
    # that has none yet; pointing at the room's files stays open to them.
    monkeypatch.setattr(api, "_allowed_vault_types", lambda: {"standard", "zero_knowledge"})
    monkeypatch.setattr(api, "_user_must_use_zk", lambda db, user: user.id == w.bob)
    monkeypatch.setattr(api, "_zk_entitled", lambda db, user: True)
    assert _refused(w, w.bob, w.fresh, uploads=1, upload_bytes=10) == (403, R.CHANNEL_REQUIRES_ZERO_KNOWLEDGE)
    _check(w, w.bob, w.fresh, [(w.rvault, w.terms)])
    _check(w, w.bob, w.cid, uploads=1, upload_bytes=10)            # the channel's vault exists: they add to it
    # Files turned off.
    w.chat[cs.ATTACHMENTS] = False
    assert _refused(w, w.bob, w.cid, [(w.cvault, w.deck)]) == (403, "Sending files in messages is turned off on this vault.")
    w.chat.clear()
    # A closed room takes nothing.
    _close(w)
    assert _refused(w, w.bob, w.cid, [(w.cvault, w.deck)]) == (409, R.READ_ONLY)
    assert _refused(w, w.bob, w.cid, uploads=1, upload_bytes=10) == (409, R.READ_ONLY)
    assert _written(w) == before
    with w.factory() as db:
        assert db.query(m.Vault).filter(m.Vault.channel_id == w.fresh).count() == 0


def test_the_check_is_for_a_channel_its_reader_is_in(fresh):
    w = fresh
    _add(w, w.rid, w.ada, w.erin)
    for stranger in (w.erin, w.olga):                               # in the room but not the channel; not in the room
        assert _refused(w, stranger, w.cid, [(w.cvault, w.deck)]) == (404, chat.NOT_FOUND)
    assert _refused(w, w.bob, uuid.uuid4(), uploads=1)[0] == 404
    with w.factory() as db:
        cid = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
    assert _refused(w, w.ada, cid, uploads=1, upload_bytes=10) == (
        400, "Only a room's channel checks its files before a message is sent.")


def test_the_route_is_charged_as_a_message_and_hears_no_file_name(fresh, monkeypatch):
    from app.api import chat_router
    w = fresh
    charged = []
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits: charged.append(limits))
    body = chat_router.FilesCheck(files=[chat_router.FileRef(vault_id=str(w.cvault), file_id=str(w.deck))],
                                  uploads=1, upload_bytes=10)
    with w.factory() as db:
        assert chat_router.check_files(w.cid, body, current_user=_me(db, w.bob), db=db) == {"ok": True}
    assert charged == [chat.SEND_LIMIT]
    with w.factory() as db:
        with pytest.raises(HTTPException) as refused:
            chat_router.check_files(w.cid, body, current_user=_me(db, w.olga), db=db)
    assert (refused.value.status_code, refused.value.detail) == (404, chat.NOT_FOUND)
    # Only counts and a size for the files from the computer: the request has no place for a name.
    assert set(chat_router.FilesCheck.model_fields) == {"files", "uploads", "upload_bytes"}
    assert set(chat_router.FileRef.model_fields) == {"vault_id", "file_id"}
