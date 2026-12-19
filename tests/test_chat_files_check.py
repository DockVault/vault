"""The check a secure room's channel asks at Send, before any file from the computer is uploaded
(app/core/chat.py check_files, app/api/chat_router.py check_files).

The web app sends a channel's message with files in steps: it asks this check, then gets or makes the channel's
vault, uploads the files from the computer into it, and posts the message pointing at every file. The check answers
the first refusal any of those steps would meet, in the words that step would use, and writes nothing: no message,
no row, no channel vault. Of a file from the computer it is told only its size and its extension, and it asks what
the upload asks of them.
"""
import importlib
import uuid

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_rooms_core import _REAL_DENIAL, _add, _channel, _close, _me, _room, deal, place  # noqa: E402,F401
from test_chat_references import NO_SUCH_FILE, _file, channel  # noqa: E402,F401

from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rooms as R  # noqa: E402
from app.core import room_settings as rs  # noqa: E402

pytestmark = pytest.mark.unit

GIB = 1024 ** 3


def _ups(n, size=1, extension="pdf"):
    """``n`` files from the computer of ``size`` bytes in all (the first takes what does not divide)."""
    each, rest = divmod(size, n) if n else (0, 0)
    return [(each + (rest if i == 0 else 0), extension) for i in range(n)]


def _check(w, who, cid, files=(), uploads=()):
    with w.factory() as db:
        chat.check_files(db, _me(db, who), cid, [(str(v), str(f)) for v, f in files], uploads=uploads)


def _refused(w, who, cid, files=(), uploads=()):
    with pytest.raises(chat.ChatError) as e:
        _check(w, who, cid, files, uploads)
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
    _check(w, w.bob, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)], uploads=_ups(2, 1000))
    _check(w, w.bob, w.cid, uploads=_ups(1, 10))                           # files from the computer alone
    _check(w, w.bob, w.fresh, [(w.rvault, w.terms)], uploads=_ups(3, 10))  # a channel with no vault yet
    _check(w, w.eve, w.fresh, uploads=_ups(1, 10))                         # someone from outside: the room stands in
    _check(w, w.eve, w.cid, [(w.cvault, w.deck)])                 # someone from outside, pointing at a file
    assert _written(w) == before                                    # the fresh channel's vault was not made
    with w.factory() as db:
        assert db.query(m.Vault).filter(m.Vault.channel_id == w.fresh).count() == 0


def test_the_check_refuses_in_the_words_of_the_step_that_would_fail_and_writes_nothing(fresh, monkeypatch):
    api = importlib.import_module("app.api.api_server")
    w = fresh
    before = _written(w)
    # The room's limit: what its vaults hold and the files from the computer, together (files of up to 2 GiB here,
    # on a volume with room, so the room's limit is what refuses).
    monkeypatch.setattr(api, "_upload_policy", lambda db: (None, 2 * GIB))
    monkeypatch.setattr(api, "_enforce_free_space", lambda n: None)
    with w.factory() as db:
        db.query(m.Vault).filter(m.Vault.id == w.rvault).update({"total_size_bytes": 100})
        db.commit()
    assert _refused(w, w.bob, w.cid, uploads=_ups(2, GIB - 99)) == (413, R.storage_text(GIB))
    _check(w, w.bob, w.cid, uploads=_ups(2, GIB - 100))
    # Too many files, counting both kinds as the send counts them: a file named twice is written twice.
    w.chat[cs.MAX_FILES] = 2
    assert _refused(w, w.bob, w.cid, [(w.cvault, w.deck), (w.cvault, w.deck)], uploads=_ups(1)) == (
        400, "A message carries at most 2 files.")
    _check(w, w.bob, w.cid, [(w.cvault, w.deck)], uploads=_ups(1))
    # A file outside the channel's reach.
    other = _room(w, name="Other deal")
    with w.factory() as db:
        theirs = R.create_vault(db, _me(db, w.ada), other, "Theirs").id
    assert _refused(w, w.bob, w.cid, [(theirs, _file(w, theirs))]) == NO_SUCH_FILE
    # Someone from outside where the channel's vault is read-only to them: they may point at its files, not add any.
    with w.factory() as db:
        R.change_vault(db, _me(db, w.ada), w.rid, w.cvault, read_only=True)
    assert _refused(w, w.eve, w.cid, uploads=_ups(1, 10)) == (403, chat.NO_CHANNEL_UPLOAD)
    _check(w, w.eve, w.cid, [(w.cvault, w.deck)])
    # One required to make zero-knowledge vaults cannot make the channel's vault, so cannot upload into a channel
    # that has none yet; pointing at the room's files stays open to them.
    monkeypatch.setattr(api, "_allowed_vault_types", lambda: {"standard", "zero_knowledge"})
    monkeypatch.setattr(api, "_user_must_use_zk", lambda db, user: user.id == w.bob)
    monkeypatch.setattr(api, "_zk_entitled", lambda db, user: True)
    assert _refused(w, w.bob, w.fresh, uploads=_ups(1, 10)) == (403, R.CHANNEL_REQUIRES_ZERO_KNOWLEDGE)
    _check(w, w.bob, w.fresh, [(w.rvault, w.terms)])
    _check(w, w.bob, w.cid, uploads=_ups(1, 10))                           # the channel's vault exists: they add to it
    # Files turned off.
    w.chat[cs.ATTACHMENTS] = False
    assert _refused(w, w.bob, w.cid, [(w.cvault, w.deck)]) == (403, "Sending files in messages is turned off on this vault.")
    w.chat.clear()
    # A closed room takes nothing.
    _close(w)
    assert _refused(w, w.bob, w.cid, [(w.cvault, w.deck)]) == (409, R.READ_ONLY)
    assert _refused(w, w.bob, w.cid, uploads=_ups(1, 10)) == (409, R.READ_ONLY)
    assert _written(w) == before
    with w.factory() as db:
        assert db.query(m.Vault).filter(m.Vault.channel_id == w.fresh).count() == 0


def test_the_check_is_for_a_channel_its_reader_is_in(fresh):
    w = fresh
    _add(w, w.rid, w.ada, w.erin)
    for stranger in (w.erin, w.olga):                               # in the room but not the channel; not in the room
        assert _refused(w, stranger, w.cid, [(w.cvault, w.deck)]) == (404, chat.NOT_FOUND)
    assert _refused(w, w.bob, uuid.uuid4(), uploads=_ups(1))[0] == 404
    with w.factory() as db:
        cid = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
    assert _refused(w, w.ada, cid, uploads=_ups(1, 10)) == (
        400, "Only a room's channel checks its files before a message is sent.")


def test_the_route_is_charged_as_a_message_and_hears_no_file_name(fresh, monkeypatch):
    from app.api import chat_router
    w = fresh
    charged = []
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits: charged.append(limits))
    body = chat_router.FilesCheck(files=[chat_router.FileRef(vault_id=str(w.cvault), file_id=str(w.deck))],
                                  uploads=[chat_router.UploadInfo(size=10, extension="pdf")])
    with w.factory() as db:
        assert chat_router.check_files(w.cid, body, current_user=_me(db, w.bob), db=db) == {"ok": True}
    assert charged == [chat.SEND_LIMIT]
    with w.factory() as db:
        with pytest.raises(HTTPException) as refused:
            chat_router.check_files(w.cid, body, current_user=_me(db, w.olga), db=db)
    assert (refused.value.status_code, refused.value.detail) == (404, chat.NOT_FOUND)
    # Only a size and an extension for each file from the computer: the request has no place for a name.
    assert set(chat_router.FilesCheck.model_fields) == {"files", "uploads"}
    assert set(chat_router.UploadInfo.model_fields) == {"size", "extension"}
    assert set(chat_router.FileRef.model_fields) == {"vault_id", "file_id"}


# --------------------------------------------------------------------------- what the upload asks

def test_the_check_and_the_send_count_the_files_alike(fresh):
    """A file named twice: the check refuses what the send would refuse, counting every reference written."""
    w = fresh
    w.chat[cs.MAX_FILES] = 2
    twice = [(w.cvault, w.deck), (w.cvault, w.deck)]
    assert _refused(w, w.bob, w.cid, twice, uploads=_ups(1)) == (400, "A message carries at most 2 files.")
    with w.factory() as db:
        with pytest.raises(chat.ChatError) as sent:
            chat.post(db, _me(db, w.bob), w.cid, "x",
                      files=[(str(v), str(f)) for v, f in twice + [(w.rvault, w.terms)]])
    assert (sent.value.status, sent.value.detail) == (400, "A message carries at most 2 files.")


def test_the_check_asks_the_permission_to_upload_files(fresh, monkeypatch):
    """Someone of the vault without the permission to upload files is refused as the upload refuses them, in a
    channel with a vault and in one without, and passes once they hold it; someone from outside holds no such
    permission and the room decides. The real decision is asked (the rooms world puts a simpler one in its place)."""
    from app.core import endpoint_permissions as ep
    w = fresh
    monkeypatch.setattr(ep, "endpoint_permission_denial", _REAL_DENIAL)
    held = {"bob": False}
    monkeypatch.setattr(ep, "holds_groups", lambda db, user, group: group != "FILE_UPLOAD" or (
        user.id == w.bob and held["bob"]))
    before = _written(w)
    for cid in (w.cid, w.fresh):
        assert _refused(w, w.bob, cid, uploads=_ups(1, 10)) == (
            403, "You do not have permission to access this resource. Required permission: FILE_UPLOAD")
        _check(w, w.bob, cid, [(w.rvault, w.terms)])               # pointing at the room's files needs no upload
        _check(w, w.eve, cid, uploads=_ups(1, 10))                  # from outside: the room decides
    held["bob"] = True
    for cid in (w.cid, w.fresh):
        _check(w, w.bob, cid, uploads=_ups(1, 10))
    assert _written(w) == before


def test_in_a_channel_with_a_vault_the_permission_to_upload_is_asked_before_the_vaults_write_power(fresh, monkeypatch):
    """In the upload's order: its route asks the permission to upload files before it reads the vault and whether
    the vault takes files from someone. So someone who lacks both is told of the permission, and once they hold it,
    of the vault."""
    from app.core import endpoint_permissions as ep
    w = fresh
    monkeypatch.setattr(ep, "endpoint_permission_denial", _REAL_DENIAL)
    held = {"bob": False}
    monkeypatch.setattr(ep, "holds_groups", lambda db, user, group: group != "FILE_UPLOAD" or held["bob"])
    monkeypatch.setattr(R, "vault_powers", lambda db, me, vault: {"read": True, "write": False})
    assert _refused(w, w.bob, w.cid, uploads=_ups(1, 10)) == (
        403, "You do not have permission to access this resource. Required permission: FILE_UPLOAD")
    held["bob"] = True
    assert _refused(w, w.bob, w.cid, uploads=_ups(1, 10)) == (403, chat.NO_CHANNEL_UPLOAD)


def test_the_check_asks_the_file_types_and_the_largest_file_of_each(fresh, monkeypatch):
    """Each file from the computer: its type in the vault's allowed types, its size within the largest file, in the
    upload's words, whatever the other files are."""
    api = importlib.import_module("app.api.api_server")
    w = fresh
    monkeypatch.setattr(api, "_upload_policy", lambda db: ({"pdf", "txt"}, 5 * 1024 ** 2))
    before = _written(w)
    for cid in (w.cid, w.fresh):
        assert _refused(w, w.bob, cid, uploads=[(10, "pdf"), (10, "exe")]) == (
            400, "File type '.exe' is not permitted here. Allowed: .pdf, .txt.")
        assert _refused(w, w.bob, cid, uploads=[(10, "")]) == (
            400, "Files without an extension are not permitted here. Allowed: .pdf, .txt.")
        assert _refused(w, w.bob, cid, uploads=[(10, "txt"), (5 * 1024 ** 2 + 1, "pdf")]) == (
            413, "File exceeds maximum size of 5MB")
        _check(w, w.bob, cid, uploads=[(10, "txt"), (5 * 1024 ** 2, "PDF")])
        # Read as the upload reads the name: a space is part of the type, a control character is taken out.
        assert _refused(w, w.bob, cid, uploads=[(10, "pdf ")]) == (
            400, "File type '.pdf ' is not permitted here. Allowed: .pdf, .txt.")
        _check(w, w.bob, cid, uploads=[(10, "pd\tf"), (10, "txt\x7f")])
    assert _written(w) == before


def test_a_long_extension_is_judged_as_the_upload_judges_it(fresh, monkeypatch):
    """With no list of file types, the upload takes a file whatever its extension: so does the check, up to the
    longest name a file system gives a file."""
    from pydantic import ValidationError
    from app.api import chat_router
    api = importlib.import_module("app.api.api_server")
    w = fresh
    monkeypatch.setattr(api, "_upload_policy", lambda db: (None, 5 * 1024 ** 2))
    long = "x" * 254
    assert chat_router.UploadInfo(size=10, extension=long).extension == long
    with pytest.raises(ValidationError):
        chat_router.UploadInfo(size=10, extension=long + "xx")
    for cid in (w.cid, w.fresh):
        _check(w, w.bob, cid, uploads=[(10, long)])


def test_the_check_asks_the_vaults_limit_the_deployments_storage_and_the_free_space(fresh, monkeypatch):
    """The files from the computer together: within the channel vault's own size limit, the deployment's storage
    limit and the free space the storage keeps, in the upload's words."""
    from app.core import free_space
    from app.services import vault_service
    w = fresh
    with w.factory() as db:
        db.query(m.Vault).filter(m.Vault.id == w.cvault).update({"size_limit": 1000, "total_size_bytes": 100})
        db.commit()
    assert _refused(w, w.bob, w.cid, uploads=_ups(2, 901)) == (413, "File would exceed the vault size limit")
    _check(w, w.bob, w.cid, uploads=_ups(2, 900))
    monkeypatch.setattr(vault_service, "would_exceed_deployment_storage", lambda db, n: (n > 500, 4000, 4500))
    status, detail = _refused(w, w.bob, w.fresh, uploads=_ups(2, 501))
    assert status == 413 and "storage limit would be exceeded" in detail
    _check(w, w.bob, w.fresh, uploads=_ups(2, 500))
    room = free_space.Room(free=10 * GIB, floor=10 * GIB - 300, total=100 * GIB)
    monkeypatch.setattr(free_space, "room", lambda path=None: room)
    assert _refused(w, w.bob, w.fresh, uploads=_ups(2, 301)) == (507, free_space.refusal_text(room))
    _check(w, w.bob, w.fresh, uploads=_ups(2, 300))


def test_a_file_over_the_largest_is_refused_before_the_rooms_space_is_asked(fresh, monkeypatch):
    """The answer tells nobody more of the room's total than the upload does: a size over the largest file is
    refused as too large, whatever the room holds."""
    api = importlib.import_module("app.api.api_server")
    w = fresh
    monkeypatch.setattr(api, "_upload_policy", lambda db: (None, 5 * 1024 ** 2))
    with w.factory() as db:
        db.query(m.Vault).filter(m.Vault.id == w.rvault).update({"total_size_bytes": GIB})
        db.commit()
    assert _refused(w, w.bob, w.cid, uploads=[(GIB, "pdf")]) == (413, "File exceeds maximum size of 5MB")
    assert _refused(w, w.bob, w.cid, uploads=_ups(1, 10)) == (413, R.storage_text(GIB))
