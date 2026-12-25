"""Files in a secure room's channel, offline on a real database (app/core/chat.py, app/api/chat_router.py).

In a channel a message carries no copy: it points at a file of the room's vaults where the file is (a ``ref`` row,
held by the sender, with the file's id kept in ``sent_file_id``), and everyone who reads the channel sees it.

  * what may be pointed at: a file of the channel's own vault or of a room-wide vault of the same room, which the
    sender may read, live and without a password of its own; anything else is "No such file.", in the same words
    whatever the reason; the switch, the limit and a closed room as for any message;
  * the list: every reader of the channel sees the card, may download only what the room lets them download, and the
    room is asked once per vault, however many cards;
  * opening one asks what reading the channel asks, and says where the file is now;
  * the route asks no second factor for a channel's files, and whether the caller is in the conversation first;
  * a file sent in a chat keeps the id it pointed at on the sender's row and on each copy.

What a legal hold keeps of them, the lock that keeps a file until its message is written, and the start's statements
are tests/test_chat_references_pg.py's, on a real PostgreSQL.
"""
import ast
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_rooms_core import (_add, _channel, _channel_vault, _chat_status, _close, _me, _own_vault, _room,  # noqa: E402
                             _signed, _vault_of, deal, place)  # noqa: F401

from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import room_settings as rs  # noqa: E402
from app.core import rooms as R  # noqa: E402

pytestmark = pytest.mark.unit

NO_SUCH_FILE = (404, "No such file.")


@pytest.fixture
def channel(deal, monkeypatch):  # noqa: F811
    """A channel of ada's room with bob and eve (from outside), its vault, and a room-wide vault, a file in each;
    the chat's settings as ``channel.chat`` gives them."""
    w = deal
    w.chat = {}
    real = cs.value
    monkeypatch.setattr(cs, "value", lambda key: w.chat[key] if key in w.chat else real(key))
    w.cid = _channel(w, w.rid, w.ada, people=[w.bob, w.eve])
    w.cvault, _made = _channel_vault(w, w.rid, w.ada, w.cid)
    w.rvault = _vault_of(w, w.rid, w.ada)
    w.deck = _file(w, w.cvault, "deck.pdf")
    w.terms = _file(w, w.rvault, "terms.pdf")
    return w


def _file(w, vault_id, name="file.pdf", *, size=5, mime="application/pdf", folder=None, **columns):
    fid = uuid.uuid4()
    with w.factory() as db:
        db.add(m.File(id=fid, vault_id=vault_id, folder_id=folder, name=name, original_name=name, size_bytes=size,
                      storage_path=f"{vault_id}/{fid}", mime_type=mime, **columns))
        db.commit()
    return fid


def _post(w, who, cid, files, text="see this"):
    with w.factory() as db:
        return chat.post(db, _me(db, who), cid, text, files=[(str(v), str(f)) for v, f in files]).message.id


def _cards(w, who, cid, message_id):
    with w.factory() as db:
        page = chat.page(db, _me(db, who), cid)["messages"]
    (msg,) = [x for x in page if x["id"] == str(message_id)]
    return msg["files"]


def _rows(w, **where):
    with w.factory() as db:
        return db.query(m.ChatAttachment).filter_by(**where).order_by(m.ChatAttachment.position).all()


def _messages(w, cid):
    with w.factory() as db:
        return db.query(m.ChatMessage).filter(m.ChatMessage.conversation_id == cid,
                                              m.ChatMessage.kind == "text").count()


def _open(w, who, attachment_id, **marks):
    with w.factory() as db:
        user = _me(db, who)
        for key, value in marks.items():
            setattr(user, key, value)
        return chat.open_attachment(db, user, attachment_id)


# --------------------------------------------------------------------------- what a message may point at

def test_a_channels_message_points_at_the_rooms_files_where_they_are_for_everyone_in_the_channel(channel):
    w = channel
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)])
    rows = _rows(w, message_id=mid)
    assert [(r.state, r.holder_id, r.vault_id, r.file_id, r.sent_file_id, r.position) for r in rows] == [
        ("ref", w.ada, w.cvault, w.deck, w.deck, 0), ("ref", w.ada, w.rvault, w.terms, w.terms, 1)]
    assert all(r.reason is None and r.source_file_id is None for r in rows)
    with w.factory() as db:
        assert db.query(m.SharedItem).count() == 0                  # nobody is given anything
    for who in (w.ada, w.bob, w.eve):
        cards = _cards(w, who, w.cid, mid)
        assert [(c["name"], c["state"], c["available"], c["can_download"], c["file_id"], c["vault_label"])
                for c in cards] == [("deck.pdf", "ref", True, True, str(w.deck), "Channel files"),
                                    ("terms.pdf", "ref", True, True, str(w.terms), "Deal papers")]
        assert [c["sent"] for c in cards] == [who == w.ada] * 2
    _add(w, w.rid, w.ada, w.erin)
    with w.factory() as db:                                         # the room's other people do not read the channel
        assert _chat_status(chat.page, db, _me(db, w.erin), w.cid)[0] == 404
        for row in rows:
            assert _chat_status(chat.open_attachment, db, _me(db, w.erin), row.id) == NO_SUCH_FILE


def test_any_file_outside_the_channels_reach_is_no_such_file_in_the_same_words(channel, monkeypatch):
    """Another channel's vault (one the sender is in), an internal-only channel's vault from a channel people from
    outside read, another room's vault (one the sender administers), the sender's own vault, a file named with a vault
    it is not in, and an expired file: each "No such file.", and nothing is written."""
    from app.core.config import settings
    w = channel
    other = _channel(w, w.rid, w.ada, name="Board", people=[w.bob])
    other_vault, _ = _channel_vault(w, w.rid, w.ada, other)
    inner = _channel(w, w.rid, w.ada, name="Our side", people=[w.bob], internal_only=True)
    inner_vault, _ = _channel_vault(w, w.rid, w.ada, inner)
    elsewhere = _room(w, name="Other deal")
    elsewhere_vault = _vault_of(w, elsewhere, w.ada)
    own_vault = _own_vault(w, w.ada)
    monkeypatch.setattr(settings, "enforce_file_expiry", True)
    expired = _file(w, w.cvault, "old.pdf", expires_at=datetime.utcnow() - timedelta(minutes=1))
    picks = [(other_vault, _file(w, other_vault)), (inner_vault, _file(w, inner_vault)),
             (elsewhere_vault, _file(w, elsewhere_vault)), (own_vault, _file(w, own_vault)),
             (w.cvault, w.terms), (w.cvault, expired)]
    for pick in picks:
        with w.factory() as db:
            assert _chat_status(chat.post, db, _me(db, w.ada), w.cid, "x",
                                files=[(str(w.cvault), str(w.deck)), (str(pick[0]), str(pick[1]))]) == NO_SUCH_FILE
    assert _messages(w, w.cid) == 0 and _rows(w, state="ref") == []
    # The internal-only channel's own files are its people's to point at, there.
    mid = _post(w, w.bob, inner, [picks[1]])
    assert [r.state for r in _rows(w, message_id=mid)] == ["ref"]


def test_someone_from_outside_points_at_the_rooms_files_a_read_only_vaults_too(channel):
    """A guest of the room sends references as anyone in the channel does: to a room-wide vault and to the channel's
    vault, also once it is marked read-only (they view its files, so they may point at them)."""
    w = channel
    with w.factory() as db:
        R.change_vault(db, _me(db, w.ada), w.rid, w.cvault, read_only=True)
    mid = _post(w, w.eve, w.cid, [(w.rvault, w.terms), (w.cvault, w.deck)])
    assert [(r.state, r.holder_id, r.vault_id, r.file_id) for r in _rows(w, message_id=mid)] == [
        ("ref", w.eve, w.rvault, w.terms), ("ref", w.eve, w.cvault, w.deck)]
    assert [(c["available"], c["can_download"], c["sent"]) for c in _cards(w, w.eve, w.cid, mid)] == [
        (True, True, True), (True, False, True)]
    assert [(c["available"], c["can_download"], c["sent"]) for c in _cards(w, w.bob, w.cid, mid)] == [
        (True, True, False), (True, True, False)]


def test_a_send_with_files_is_refused_for_a_temporary_credential_a_missing_second_factor_and_after_removal(channel):
    """Asked before any file is looked at: a temporary credential, a sign-in without the second factor the room asks,
    and someone taken out of the channel send nothing, whatever they point at."""
    w = channel
    picks = [(str(w.cvault), str(w.deck)), (str(w.rvault), str(w.terms))]
    with w.factory() as db:
        assert _chat_status(chat.post, db, _me(db, w.bob, temp=True), w.cid, "x", files=picks) == (
            403, "A temporary credential cannot use secure rooms.")
    with w.factory() as db:
        db.get(m.Room, w.rid).require_second_factor = True
        db.commit()
    with w.factory() as db:
        assert _chat_status(chat.post, db, _signed(db, w.bob, mfa=False), w.cid, "x", files=picks) == (
            403, R.SECOND_FACTOR)
        assert chat.post(db, _signed(db, w.bob), w.cid, "x", files=picks[:1]).made
        db.get(m.Room, w.rid).require_second_factor = False
        db.commit()
    with w.factory() as db:
        R.remove_from_channel(db, _me(db, w.ada), w.rid, w.cid, w.bob)
    with w.factory() as db:
        assert _chat_status(chat.post, db, _me(db, w.bob), w.cid, "x", files=picks) == (404, chat.NOT_FOUND)
    assert [r.holder_id for r in _rows(w, state="ref")] == [w.bob]          # only the one sent with the second factor


def test_a_file_with_its_own_password_a_closed_room_files_turned_off_and_too_many_files_are_refused(channel):
    w = channel
    locked = _file(w, w.cvault, "locked.pdf", password_hash="x")
    with w.factory() as db:
        ada = _me(db, w.ada)
        assert _chat_status(chat.post, db, ada, w.cid, "x", files=[(w.cvault, locked)]) == (
            400, "A file with a password of its own cannot be sent in a chat.")
        w.chat[cs.MAX_FILES] = 1
        assert _chat_status(chat.post, db, ada, w.cid, "x", files=[(w.cvault, w.deck), (w.rvault, w.terms)]) == (
            400, "A message carries at most 1 files.")
        w.chat[cs.ATTACHMENTS] = False
        assert _chat_status(chat.post, db, ada, w.cid, "x", files=[(w.cvault, w.deck)]) == (
            403, "Sending files in messages is turned off on this vault.")
    w.chat.clear()
    _close(w)
    with w.factory() as db:
        assert _chat_status(chat.post, db, _me(db, w.ada), w.cid, "x", files=[(w.cvault, w.deck)])[0] == 409
    assert _messages(w, w.cid) == 0


# --------------------------------------------------------------------------- the list

def test_someone_from_outside_sees_a_read_only_vaults_file_and_may_not_download_it(channel):
    from app.core.authorization import PermissionDeniedError, PermissionService
    from app.services.vault_service import VaultService
    w = channel
    with w.factory() as db:
        R.change_vault(db, _me(db, w.ada), w.rid, w.cvault, read_only=True)
    mid = _post(w, w.bob, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)])
    assert [(c["available"], c["can_download"]) for c in _cards(w, w.eve, w.cid, mid)] == [(True, False),
                                                                                          (True, True)]
    assert [c["can_download"] for c in _cards(w, w.bob, w.cid, mid)] == [True, True]
    (first, _second) = _rows(w, message_id=mid)
    opened = _open(w, w.eve, first.id)
    assert opened["available"] and opened["can_download"] is False and opened["file_id"] == str(w.deck)
    with w.factory() as db:                                         # and the download itself still refuses
        with pytest.raises(PermissionDeniedError) as refused:
            VaultService(db, PermissionService(db))._resolve_download(w.deck, _me(db, w.eve), None, False)
    assert str(refused.value) == R.PREVIEW_ONLY


def test_someone_not_allowed_to_download_files_is_offered_no_download(channel, monkeypatch):
    """The download asks the account's own permission to download files: someone of the vault without it sees the
    cards and opens them, but is offered no download, and the permission is asked once for the page however many
    cards. Someone from outside holds no permission group: in the room's vaults the room decides."""
    from app.core import endpoint_permissions as ep
    w = channel
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)])
    w.denied.add("FILE_DOWNLOAD")
    asked = []
    real = ep.endpoint_permission_denial
    monkeypatch.setattr(ep, "endpoint_permission_denial",
                        lambda db, user, group, kwargs=None: asked.append(group) or real(db, user, group, kwargs))
    assert [(c["available"], c["can_download"]) for c in _cards(w, w.bob, w.cid, mid)] == [(True, False)] * 2
    assert asked == ["FILE_DOWNLOAD"]
    (first, _second) = _rows(w, message_id=mid)
    opened = _open(w, w.bob, first.id)
    assert opened["available"] and opened["can_download"] is False
    assert [c["can_download"] for c in _cards(w, w.eve, w.cid, mid)] == [True, True]
    assert _open(w, w.eve, first.id)["can_download"] is True
    w.denied.discard("FILE_DOWNLOAD")
    assert [c["can_download"] for c in _cards(w, w.bob, w.cid, mid)] == [True, True]


def test_the_list_asks_the_room_once_per_vault_however_many_cards(channel, monkeypatch):
    """Two channels of six messages each, every message of one with a file of its vault, one message of the other:
    the pages read with as many statements, and the room is asked once for each."""
    import sqlalchemy as sa
    w = channel
    w.chat[cs.MAX_FILES] = 10
    quiet = _channel(w, w.rid, w.ada, name="Quiet", people=[w.bob])
    quiet_vault, _ = _channel_vault(w, w.rid, w.ada, quiet)
    one = _file(w, quiet_vault)
    for n in range(6):
        _post(w, w.ada, w.cid, [(w.cvault, _file(w, w.cvault, f"{n}.pdf"))])
        _post(w, w.ada, quiet, [(quiet_vault, one)] if n == 0 else [], text=f"note {n}")
    for cid in (w.cid, quiet):                                      # what the first reads cache, cached
        with w.factory() as db:
            chat.page(db, _me(db, w.bob), cid)
    asked = []
    real = R.vault_powers
    monkeypatch.setattr(R, "vault_powers", lambda db, user, vault: asked.append(vault.id) or real(db, user, vault))
    counted = []

    def count(*_a, **_k):
        counted[-1] += 1
    sa.event.listen(w.engine, "before_cursor_execute", count)
    try:
        sizes = []
        for cid in (w.cid, quiet):
            counted.append(0)
            with w.factory() as db:
                page = chat.page(db, _me(db, w.bob), cid)["messages"]
            sizes.append(sum(len(x["files"]) for x in page))
    finally:
        sa.event.remove(w.engine, "before_cursor_execute", count)
    assert sizes == [6, 1]
    assert counted[0] == counted[1], counted
    assert asked == [w.cvault, quiet_vault]


def test_a_channels_list_counts_the_references_every_reader_sees(channel):
    """The channel's last message carries two references: the room's list of channels counts both for whoever reads
    it, not only for the sender."""
    w = channel
    _post(w, w.ada, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)])
    for who in (w.ada, w.bob, w.eve):
        with w.factory() as db:
            (preview,) = [c["last_message"] for c in chat.list_for(db, _me(db, who), room_id=w.rid)
                          if c["id"] == str(w.cid)]
        assert preview["files"] == 2, who


def test_a_reference_shows_only_in_a_channel_and_a_copy_only_to_its_holder(channel):
    """A row of the ``ref`` state in a conversation of the Chats page is shown to no one, and opens for no one; any
    other row is shown to its holder alone."""
    w = channel
    with w.factory() as db:
        cid = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
    with w.factory() as db:
        mid = chat.post(db, _me(db, w.ada), cid, "hello").message.id
        aid = uuid.uuid4()
        db.add(m.ChatAttachment(id=aid, message_id=mid, holder_id=w.ada, vault_id=w.cvault, file_id=w.deck,
                                sent_file_id=w.deck, size_bytes=5, state="ref", position=0))
        db.commit()
    for who in (w.ada, w.bob):
        assert _cards(w, who, cid, mid) == []
        with w.factory() as db:
            assert _chat_status(chat.open_attachment, db, _me(db, who), aid) == NO_SUCH_FILE
            preview = [c for c in chat.list_for(db, _me(db, who)) if c["id"] == str(cid)][0]["last_message"]
        assert preview["files"] == 0
    # A group chat: the sender's row and each recipient's copy are seen by their holder alone, on the page and in the
    # list's count.
    from test_host_accounts import _person
    cy = _person(w, "cy", email="cy@vault.example")
    w.chat[cs.GROUPS] = True
    with w.factory() as db:
        gid = chat.create_group(db, _me(db, w.ada), "Team", [w.bob, cy]).id
    with w.factory() as db:
        said = chat.post(db, _me(db, w.ada), gid, "the plan").message.id
        held = {}
        for who, state in ((w.ada, "source"), (w.bob, "delivered"), (cy, "delivered")):
            held[who] = uuid.uuid4()
            db.add(m.ChatAttachment(id=held[who], message_id=said, holder_id=who, size_bytes=5, state=state,
                                    position=0))
        db.commit()
    for who in (w.ada, w.bob, cy):
        assert [c["id"] for c in _cards(w, who, gid, said)] == [str(held[who])], who
        with w.factory() as db:
            preview = [c for c in chat.list_for(db, _me(db, who)) if c["id"] == str(gid)][0]["last_message"]
        assert preview["files"] == 1, who


# --------------------------------------------------------------------------- opening one

def test_a_reference_opens_only_for_someone_who_reads_its_channel_now(channel):
    w = channel
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck)])
    (row,) = _rows(w, message_id=mid)
    opened = _open(w, w.bob, row.id)
    assert (opened["available"], opened["vault_id"], opened["file_id"], opened["vault_name"], opened["name"]) == (
        True, str(w.cvault), str(w.deck), "Channel files", "deck.pdf")
    assert opened["can_download"] is True and opened["sent"] is False and _open(w, w.ada, row.id)["sent"] is True
    # A temporary credential, a temporary administrator, secure rooms turned off: no such file, as for any id.
    with w.factory() as db:
        assert _chat_status(chat.open_attachment, db, _me(db, w.bob, temp=True), row.id) == NO_SUCH_FILE
    with w.factory() as db:
        bob = _me(db, w.bob)
        bob.admin_run_id = uuid.uuid4().hex
        assert _chat_status(chat.open_attachment, db, bob, row.id) == NO_SUCH_FILE
    w.values[rs.ENABLED] = False
    with w.factory() as db:
        assert _chat_status(chat.open_attachment, db, _me(db, w.bob), row.id) == NO_SUCH_FILE
    del w.values[rs.ENABLED]
    with w.factory() as db:                                         # the room asks for a second factor
        db.get(m.Room, w.rid).require_second_factor = True
        db.commit()
    with w.factory() as db:
        assert _chat_status(chat.open_attachment, db, _signed(db, w.bob, mfa=False), row.id) == (403, R.SECOND_FACTOR)
        assert chat.open_attachment(db, _signed(db, w.bob), row.id)["available"] is True
        db.get(m.Room, w.rid).require_second_factor = False
        db.commit()
    with w.factory() as db:                                         # taken out of the channel
        R.remove_from_channel(db, _me(db, w.ada), w.rid, w.cid, w.bob)
    with w.factory() as db:
        assert _chat_status(chat.open_attachment, db, _me(db, w.bob), row.id) == NO_SUCH_FILE
        assert _chat_status(chat.open_attachment, db, _me(db, w.bob), uuid.uuid4()) == NO_SUCH_FILE


def test_a_reference_opens_only_from_a_message_its_reader_still_sees(channel):
    """A message hidden "for me", and one from before someone joined the channel: its reference is no such file for
    them, as the message is; one written after they joined opens."""
    w = channel
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck)])
    (row,) = _rows(w, message_id=mid)
    with w.factory() as db:
        chat.delete(db, _me(db, w.bob), mid, "me")
    with w.factory() as db:
        assert _chat_status(chat.open_attachment, db, _me(db, w.bob), row.id) == NO_SUCH_FILE
    assert _open(w, w.eve, row.id)["available"] is True               # hidden for bob only
    _add(w, w.rid, w.ada, w.erin)
    with w.factory() as db:
        R.add_to_channel(db, _me(db, w.ada), w.rid, w.cid, [w.erin])
    later = _post(w, w.ada, w.cid, [(w.rvault, w.terms)])
    (later_row,) = _rows(w, message_id=later)
    with w.factory() as db:
        assert _chat_status(chat.open_attachment, db, _me(db, w.erin), row.id) == NO_SUCH_FILE
    opened = _open(w, w.erin, later_row.id)
    assert (opened["available"], opened["file_id"]) == (True, str(w.terms))


def test_a_reference_outside_its_channels_reach_is_out_of_reach_on_the_list_and_when_opened(channel):
    """Rows no message could have written (a sent message points only into its own channel's vault or a room-wide
    vault of its room), written by hand: one into another channel's vault of the same room, one into another room's
    vault. Their reader reaches both vaults, yet each is out of reach, saying nothing of where it is; a row into the
    channel's own vault, beside them, opens."""
    w = channel
    board = _channel(w, w.rid, w.ada, name="Board", people=[w.bob])
    board_vault, _ = _channel_vault(w, w.rid, w.ada, board)
    elsewhere = _room(w, name="Other deal")
    elsewhere_vault = _vault_of(w, elsewhere, w.ada)
    picks = [(board_vault, _file(w, board_vault, "minutes.pdf")),
             (elsewhere_vault, _file(w, elsewhere_vault, "other.pdf")), (w.cvault, w.deck)]
    with w.factory() as db:
        mid = chat.post(db, _me(db, w.ada), w.cid, "three").message.id
        ids = []
        for pos, (vault, fid) in enumerate(picks):
            aid = uuid.uuid4()
            row = m.ChatAttachment(id=aid, message_id=mid, holder_id=w.ada, vault_id=vault, file_id=fid,
                                   sent_file_id=fid, size_bytes=5, state="ref", position=pos)
            row.enc_meta = chat._meta(aid, chat.Source(vault, fid, f"{pos}.pdf", "application/pdf", 5))
            db.add(row)
            ids.append(aid)
        db.commit()
    for vault, fid in picks[:2]:                                    # ada reaches both vaults herself
        with w.factory() as db:
            assert R.vault_powers(db, _me(db, w.ada), db.get(m.Vault, vault))["read"]
    cards = _cards(w, w.ada, w.cid, mid)
    assert [(c["available"], c["gone"], c["vault_id"], c["file_id"]) for c in cards] == [
        (False, False, None, None), (False, False, None, None), (True, False, str(w.cvault), str(w.deck))]
    opened = [_open(w, w.ada, aid) for aid in ids]
    assert [(o["available"], o["gone"], o["vault_id"], o["file_id"]) for o in opened] == [
        (False, False, None, None), (False, False, None, None), (True, False, str(w.cvault), str(w.deck))]


def _stored(w, vault_id, who, name):
    """A file stored by ``who`` through the real streaming upload and finish, with bytes a move reads."""
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    with w.factory() as db:
        svc = VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(vault_id, name, _me(db, who), folder_id=None,
                                              mime_type="application/pdf")
        with ctx:
            ctx.write_chunk(b"x" * 64)
        return svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum()).id


def _move(w, who, fid, vault_id, folder=None):
    """The move the files page asks for (POST /vaults/{v}/files/{f}/move), as its route calls it: VaultService's."""
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    with w.factory() as db:
        return VaultService(db, PermissionService(db)).move_file(fid, _me(db, who), vault_id, folder).id


def test_a_reference_says_where_its_file_is_now(channel, monkeypatch):
    """Moved to a folder of its vault by the vault's own move: still there, by the same id, in that folder. Deleted or
    expired: gone, saying nothing of where it is. (A move to another vault: tests/test_chat_references_pg.py, as the
    move's accounting is PostgreSQL's.)"""
    from app.core.config import settings
    w = channel
    monkeypatch.setattr(settings, "enforce_file_expiry", True)
    moved = _stored(w, w.cvault, w.ada, "moved.pdf")
    deleted, ending = (_file(w, w.cvault, f"{n}.pdf") for n in ("deleted", "ending"))
    mid = _post(w, w.ada, w.cid, [(w.cvault, f) for f in (moved, deleted, ending)])
    rows = {r.file_id: r.id for r in _rows(w, message_id=mid)}
    folder = uuid.uuid4()
    with w.factory() as db:
        db.add(m.Folder(id=folder, vault_id=w.cvault, name="Signed"))
        db.commit()
    assert _move(w, w.ada, moved, w.cvault, folder) == moved
    with w.factory() as db:
        db.delete(db.get(m.File, deleted))
        db.get(m.File, ending).expires_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    there = _open(w, w.bob, rows[moved])
    assert (there["available"], there["file_id"], there["folder_id"], there["folder_name"]) == (
        True, str(moved), str(folder), "Signed")
    for fid in (deleted, ending):
        out = _open(w, w.bob, rows[fid])
        assert (out["available"], out["gone"], out["vault_id"], out["file_id"]) == (False, True, None, None), fid
    cards = {c["id"]: c for c in _cards(w, w.bob, w.cid, mid)}
    assert [cards[str(rows[f])]["gone"] for f in (moved, deleted, ending)] == [False, True, True]
    with w.factory() as db:                                         # the id it pointed at is kept on the row
        assert {r.sent_file_id for r in db.query(m.ChatAttachment).filter_by(message_id=mid)} == {
            moved, deleted, ending}


# --------------------------------------------------------------------------- the route

@pytest.fixture
def route(channel, monkeypatch):
    """chat_router.send_message called as the app calls it, with the second factor and the audit rows recorded."""
    from app.api import api_server, chat_router
    w = channel
    w.asked, w.audited = [], []

    def step_up(db, user, request, action):
        w.asked.append((user.username, action))
        raise HTTPException(status_code=401, detail="A second factor is needed.")
    monkeypatch.setattr(api_server, "_enforce_step_up", step_up)
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits: None)
    monkeypatch.setattr(chat_router, "_audit", lambda db, request, user, action, **kw: w.audited.append((action, kw)))
    monkeypatch.setattr(chat, "nudge", lambda *a, **k: None)
    monkeypatch.setattr(chat, "deliver_later", lambda *a, **k: None)

    def send(who, cid, files):
        body = chat_router.NewMessage(text="see this", files=[chat_router.FileRef(vault_id=str(v), file_id=str(f))
                                                              for v, f in files])
        with w.factory() as db:
            return chat_router.send_message(cid, body, SimpleNamespace(headers={}, client=None),
                                            current_user=_me(db, who), db=db)
    w.send = send
    return w


def test_a_channels_files_ask_no_second_factor_and_a_stranger_is_answered_before_any(route):
    w = route
    out = w.send(w.bob, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms), (w.cvault, w.deck)])
    assert out["made"] and [f["state"] for f in out["message"]["files"]] == ["ref", "ref"]
    assert w.asked == []
    ((action, kw),) = w.audited
    assert action == "chat_files_referenced" and kw["resource_id"] == w.cid
    assert kw["details"] == {"message_id": out["message"]["id"], "count": 2,
                             "vault_ids": sorted([str(w.cvault), str(w.rvault)]),
                             "file_ids": [str(w.deck), str(w.terms)]}
    _add(w, w.rid, w.ada, w.erin)
    for stranger in (w.erin, w.olga):                               # in the room but not the channel; not in the room
        with pytest.raises(HTTPException) as refused:
            w.send(stranger, w.cid, [(w.cvault, w.deck)])
        assert (refused.value.status_code, refused.value.detail) == (404, chat.NOT_FOUND)
    with pytest.raises(HTTPException) as refused:                   # a conversation that is not there at all
        w.send(w.bob, uuid.uuid4(), [(w.cvault, w.deck)])
    assert refused.value.status_code == 404
    assert w.asked == []


def test_the_audit_names_the_files_written_in_their_one_spelling(route):
    """A file picked twice, spelled two ways (upper case, braces): one row is written, and the audit counts one and
    names it as the row holds it."""
    w = route
    out = w.send(w.bob, w.cid, [(w.cvault, w.deck), (str(w.cvault).upper(), "{%s}" % str(w.deck).upper())])
    assert [f["state"] for f in out["message"]["files"]] == ["ref"]
    ((action, kw),) = w.audited
    assert action == "chat_files_referenced"
    assert kw["details"] == {"message_id": out["message"]["id"], "count": 1, "vault_ids": [str(w.cvault)],
                             "file_ids": [str(w.deck)]}


def test_files_sent_in_a_person_chat_still_ask_the_second_factor_of_a_member_alone(route):
    w = route
    with w.factory() as db:
        cid = chat.open_direct(db, _me(db, w.ada), w.bob)[0].id
    with pytest.raises(HTTPException) as refused:
        w.send(w.ada, cid, [(w.cvault, w.deck)])
    assert refused.value.status_code == 401 and w.asked == [("ada", "share.create")]
    with pytest.raises(HTTPException) as refused:                   # not in it: not found, before any second factor
        w.send(w.erin, cid, [(w.cvault, w.deck)])
    assert refused.value.status_code == 404 and w.asked == [("ada", "share.create")]
    assert w.audited == []


# --------------------------------------------------------------------------- the id a row pointed at, in the Chats

def test_a_file_sent_in_a_chat_keeps_the_id_it_pointed_at_on_every_row(place, monkeypatch):  # noqa: F811
    """The sender's row keeps the file sent; a copy, once made, keeps the copy; a copy still on its way points at
    nothing yet."""
    from app.core import default_vault
    from app.services.vault_service import VaultService
    w = place
    vault = _own_vault(w, w.ada)
    shared = uuid.uuid4()                                           # bob's main vault and its Shared folder
    target = SimpleNamespace(vault_id=_own_vault(w, w.bob), shared_folder_id=shared)
    with w.factory() as db:
        db.add(m.Folder(id=shared, vault_id=target.vault_id, name="Shared"))
        db.commit()
    with w.factory() as db:
        cid = chat.create_group(db, _me(db, w.ada), "Team", [w.bob]).id
    sent = _file(w, vault, "terms.pdf")
    monkeypatch.setattr(chat, "_check_files", lambda db, me, conv, files, passwords, receipts=None: [
        chat.Source(vault, sent, "terms.pdf", "application/pdf", 5)])
    monkeypatch.setattr(chat, "_refuse_strangers_for_files", lambda db, me, others: None)
    with w.factory() as db:
        posted = chat.post(db, _me(db, w.ada), cid, "terms", files=[(vault, sent)])
        mid, (waiting,) = posted.message.id, posted.pending
    (source,) = _rows(w, message_id=mid, state="source")
    assert (source.file_id, source.sent_file_id) == (sent, sent)
    (pending,) = _rows(w, message_id=mid, state="pending")
    assert (pending.file_id, pending.sent_file_id, pending.source_file_id) == (None, None, sent)
    copy = uuid.uuid4()

    class Reader:
        def chunks(self):
            yield b"terms"

        def close(self):
            pass

    class Upload:
        total_bytes = 5

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def write_chunk(self, chunk):
            pass

    def finalize(self, info, total, digest, *, rename_on_clash, under_lock, with_row):
        assert rename_on_clash, "a copy takes a free name, so files of one name sent at once all arrive"
        under_lock()
        made = m.File(id=copy, vault_id=target.vault_id, folder_id=target.shared_folder_id, name="terms.pdf",
                      original_name="terms.pdf", size_bytes=total, storage_path="z")
        self.db.add(made)
        with_row(made)
        self.db.commit()
        return made
    monkeypatch.setattr(default_vault, "ensure", lambda db, user, **kw: target)
    monkeypatch.setattr(chat, "_still_sending", lambda *a, **k: True)       # what the copy asks is asked elsewhere
    monkeypatch.setattr(VaultService, "_refuse_a_copy_without_room", lambda self, *a, **k: None)
    monkeypatch.setattr(VaultService, "open_download_stream", lambda self, *a, **k: Reader())
    written, removed = {"storage_path": "z"}, []
    monkeypatch.setattr(VaultService, "upload_file_streaming", lambda self, *a, **k: (written, Upload()))
    monkeypatch.setattr(VaultService, "remove_unrecorded", lambda self, info: removed.append(info))

    def broke(self, *a, **k):
        raise RuntimeError("the connection broke")
    monkeypatch.setattr(VaultService, "finalize_streaming_upload", broke)
    with w.factory() as db, pytest.raises(RuntimeError):
        chat._deliver_one(db, waiting)
    assert removed == [written], "a copy whose row could not be written stays on the disk, and nobody sees it"
    removed.clear()
    monkeypatch.setattr(VaultService, "finalize_streaming_upload", finalize)
    with w.factory() as db:
        assert chat._deliver_one(db, waiting) == cid
    (delivered,) = _rows(w, message_id=mid, state="delivered")
    assert (delivered.holder_id, delivered.file_id, delivered.sent_file_id) == (w.bob, copy, copy)
    assert removed == []


# --------------------------------------------------------------------------- the start

def test_the_start_adds_the_state_and_the_column_before_it_builds_the_kept_tables():
    """The kept tables copy the live tables' columns when they are installed: the statements that add ``ref`` and
    ``sent_file_id`` run before, or a kept attachment would have no ``sent_file_id`` until the next start."""
    from app.api import api_server as api
    source = (Path(__file__).resolve().parent.parent / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    (func,) = [n for n in ast.parse(source).body
               if isinstance(n, ast.FunctionDef) and n.name == "_run_lightweight_migrations"]
    body = ast.get_source_segment(source, func)
    assert body.index("*CHAT_ATTACHMENT_REFERENCES_DDL") < body.index("kept_chats.install(db)")
    assert body.index("*CHAT_ATTACHMENT_REFERENCES_DDL") < body.index("kept_tables.install(db)")
    joined = "\n".join(api.CHAT_ATTACHMENT_REFERENCES_DDL)
    assert "ADD COLUMN IF NOT EXISTS sent_file_id UUID" in joined and "'ref'" in joined
    assert "idx_chat_attachment_sent_file" in joined


def test_the_administrators_setting_says_what_a_file_sent_in_each_kind_of_chat_becomes():
    from app.core import settings_registry
    words = settings_registry.spec_for(cs.ATTACHMENTS).help
    assert "In a person chat each recipient gets a copy in their main vault's Shared folder" in words
    assert "In a room's channel a file stays in the room's vault and the message points at it." in words
