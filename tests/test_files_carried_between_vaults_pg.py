"""A file the browser copies or moves between vaults of which one is zero-knowledge, on a real PostgreSQL in a throwaway
container (docker): the two routes the browser asks, POST /vaults/{id}/files/{id}/carry before it reads the file and
.../carried once its copy is stored (app/core/carried_files.py).

The server cannot compare what is in the two files. What it holds to instead: the original is removed only while the
copy stands and only when both are equally long, decided by the server's own look at both, in the transaction that
removes it. So whatever stops in between, the file is in one of the two vaults or in both, never in neither.
"""
import threading
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Query

from _async_run import run_coroutine
from test_a_hold_keeps_the_files_its_messages_point_at_pg import (  # noqa: F401
    _approve, _held_commit, _kept, _live, _Run, _store, _waits, held, server, world)
from test_chat_references import channel  # noqa: F401
from test_host_accounts import _person
from test_rooms_core import _me, _own_vault, _vault_of, deal, place  # noqa: F401
from app.api import api_server as api
from app.core import audit_privacy, carried_files, endpoint_permissions, zero_knowledge_leaving_settings as leaving
from app.core import models as m
from app.core.authorization import PermissionDeniedError, PermissionService
from app.core.security import GcmChunkStreamCodec, GcmChunkStreamCodecV2
from app.services import vault_service as vs

pytestmark = [pytest.mark.unit, pytest.mark.docker]

CHUNK = 4096


def _bare(route):
    while hasattr(route, "__wrapped__"):
        route = route.__wrapped__
    return route


def _request():
    return SimpleNamespace(headers={}, client=None, state=SimpleNamespace(), scope={}, cookies={})


def _sealed_vault(w, who, name="Sealed"):
    vault = _own_vault(w, who, name)
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET type = 'zero_knowledge' WHERE id = :v"), {"v": vault})
    return vault


def _sealed_bytes(plain, chunk=CHUNK):
    """The bytes of a version-2 zero-knowledge file of ``plain`` bytes, as long as a browser makes them."""
    pieces = max(1, -(-plain // chunk))
    return b"DVZ2\x02\x04\0\0" + chunk.to_bytes(4, "big") + b"t" * 16 + b"s" * (plain + 28 * pieces)


def _stored(vault, fid, content, codec=GcmChunkStreamCodecV2):
    """What the disk holds of a file of an ordinary vault: ``content`` in two records."""
    seal = codec(vault, fid)
    half = (len(content) + 1) // 2
    parts = [part for part in (content[:half], content[half:]) if part]
    return (seal.header() + b"".join(seal.encrypt(part, i) for i, part in enumerate(parts))
            + (seal.terminal() if codec is GcmChunkStreamCodecV2 else b""))


def _put(w, vault, who, content):
    """A file of ``content``, as its vault stores it: its id and where its bytes are."""
    fid = uuid.uuid4()
    where = w.storage / str(vault) / str(fid)
    where.parent.mkdir(exist_ok=True)
    with w.factory() as db:
        ordinary = db.query(m.Vault.type).filter(m.Vault.id == vault).scalar() != "zero_knowledge"
    where.write_bytes(_stored(vault, fid, content) if ordinary else content)
    with w.factory() as db:
        db.add(m.File(id=fid, vault_id=vault, size_bytes=len(content), storage_path=f"{vault}/{fid}", uploaded_by=who,
                      name_bi=uuid.uuid4().hex, encryption_metadata={"key_version": 3}))
        db.commit()
    return fid, where


@pytest.fixture(autouse=True)
def asked_of_the_role(monkeypatch):
    """What a role may do is not seeded in this database: every one asked for is given, and noted."""
    asked = []
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission",
                        lambda db, user, group, context=None: asked.append(group) or True)
    return asked


@pytest.fixture
def w(world):  # noqa: F811
    """otto's ordinary vault with a file of 64 bytes, and his zero-knowledge vault with one of 10000."""
    world.otto, world.uma = _person(world, "otto"), _person(world, "uma")
    world.plain, world.sealed = _own_vault(world, world.otto), _sealed_vault(world, world.otto)
    world.file, world.blob = _store(world, world.plain, world.otto, "contract.pdf")
    world.secret, world.secret_blob = _put(world, world.sealed, world.otto, _sealed_bytes(10000))
    return world


def _ask(w, route, vault, fid, body, who=None, session=None, limited=None, passwords=(None, None),
         receipts=(None, None)):
    """What the route answers, or (status, reason or sentence) of its refusal. ``limited``: asked with a temporary
    credential of these capabilities, and of these files and folders, on each vault: {vault: (caps, scope or None)}."""
    def run(db):
        user = _me(db, who or w.otto)
        user._sign_in_id = "this sign-in"
        if limited is not None:
            user._is_temp_session, user._temp_vault_mode, user._temp_scope = True, "selected", {"caps": []}
            user._temp_vault_caps = {str(v): caps for v, (caps, _scope) in limited.items()}
            user._temp_vault_scope = {str(v): scope for v, (_caps, scope) in limited.items()}
        try:
            return run_coroutine(_bare(route)(vault_id=vault, file_id=fid, body=body, request=_request(),
                                              current_user=user, db=db, x_vault_password=passwords[0],
                                              x_dest_vault_password=passwords[1], x_vault_receipt=receipts[0],
                                              x_dest_vault_receipt=receipts[1]))
        except HTTPException as refused:
            more = getattr(refused, "more", {})
            return refused.status_code, more.get("reason") or refused.detail
        except PermissionDeniedError as refused:
            return 403, str(refused)
        except (vs.PasswordRequiredError, vs.InvalidPasswordError) as refused:
            return type(refused).__name__, refused.vault_id
    if session is not None:
        return run(session)
    with w.factory() as db:
        return run(db)


def _carry(w, vault, fid, dest, action="copy", who=None, **asked):
    answer = _ask(w, api.carry_file, vault, fid, api.CarriedFile(dest_vault_id=dest, action=action), who, **asked)
    if isinstance(answer, dict):
        MARKS[fid] = answer["name_mark"]
    return answer


MARKS = {}                  # what the last _carry of a file answered for its name, as a page keeps it


def _mark(w, fid):
    """The mark a page would send: of the last answer, or without one of the name as it stands."""
    if fid in MARKS:
        return MARKS[fid]
    with w.engine.connect() as c:
        row = c.execute(text("SELECT enc_name, original_name FROM files WHERE id = :f"), {"f": fid}).first()
    return carried_files.name_mark(*(row or (None, None)))


def _carried(w, vault, fid, dest, new, size, action="move", who=None, session=None, mark=None, **asked):
    return _ask(w, api.file_was_carried, vault, fid,
                api.CarriedOver(dest_vault_id=dest, new_file_id=new, size=size, action=action,
                                name_mark=mark or _mark(w, fid)), who, session, **asked)


def _named(w, fid, session=None, **values):
    """The file's row with these ``values``."""
    if session is not None:
        session.query(m.File).filter(m.File.id == fid).update(values)
        return
    with w.factory() as db:
        db.query(m.File).filter(m.File.id == fid).update(values)
        db.commit()


def _renamed(w, vault, fid, name):
    """Renamed as a person renames it in an ordinary vault."""
    with w.factory() as db:
        vs.VaultService(db, PermissionService(db)).rename_file(fid, name, _me(db, w.otto))


def _actions(w, *names):
    with w.engine.connect() as c:
        rows = c.execute(text("SELECT action, status, details FROM audit_logs WHERE action = ANY(:n) "
                              "ORDER BY timestamp"), {"n": list(names)}).all()
    return [(row.action, row.status, row.details) for row in rows]


ROWS = ("file_copy", "file_move", "file_leaving_zero_knowledge", "file_copied_to_ordinary", "file_moved_to_ordinary")


# --------------------------------------------------------------------------- before the copy

def test_what_the_browser_is_told_to_read_a_file(w):
    """Mutation: the sealed name's plain stand-in answered as the name of the file: caught."""
    _named(w, w.secret, enc_name="zk1:sealed", original_name=None)
    assert _carry(w, w.sealed, w.secret, w.plain) == {
        "size": 10000, "stored_size": 28 + 10000 + 3 * 28, "key_version": 3, "mime_type": None,
        "name": None, "enc_name": "zk1:sealed", "name_mark": carried_files.name_mark("zk1:sealed", None)}
    assert _carry(w, w.plain, w.file, w.sealed) == {
        "size": 64, "stored_size": 64, "key_version": None, "mime_type": "application/pdf",
        "name": "contract.pdf", "enc_name": None, "name_mark": MARKS[w.file]}


def test_leaving_for_an_ordinary_vault_is_in_the_activity_before_a_byte_is_read_and_the_rest_is_not(w):
    """Mutation: the row written only once the copy is stored: a copy that never says it is done was seen by nobody."""
    _carry(w, w.plain, w.file, w.sealed, "move")
    other = _sealed_vault(w, w.otto, "Another")
    _carry(w, w.sealed, w.secret, other, "move")
    assert _actions(w, *ROWS) == []
    _carry(w, w.sealed, w.secret, w.plain, "move")
    ((action, status, details),) = _actions(w, *ROWS)
    assert (action, status) == ("file_leaving_zero_knowledge", "authorized")
    assert details["vault_id"] == str(w.sealed) and details["dest_vault_id"] == str(w.plain)


@pytest.mark.parametrize("kept, covered", [
    ("full", [True, False, False]), ("shortened", [True, True, False]), ("none", [True, True, True])])
def test_one_row_for_the_reading_covers_the_address_it_was_written_for(w, monkeypatch, kept, covered):
    """From there, from the same network, and from elsewhere: compared as the activity keeps addresses. Mutations: the
    address not looked at; a shortened one compared as if it were whole; one that is not kept covering nothing:
    caught."""
    monkeypatch.setattr(audit_privacy._cache, "policy", audit_privacy.Policy(
        7, {**audit_privacy.POLICY_ONE, audit_privacy.IP: kept}))
    theirs, near, elsewhere = "198.51.100.7", "198.51.100.77", "203.0.113.9"
    monkeypatch.setitem(globals(), "_request", lambda: SimpleNamespace(
        headers={}, client=SimpleNamespace(host=theirs), state=SimpleNamespace(), scope={}, cookies={}))
    assert _carry(w, w.plain, w.file, w.sealed)["size"] == 64
    with w.factory() as db:
        me = _me(db, w.otto)
        assert [carried_files.reading_is_said(db, me, w.file, at) for at in (theirs, near, elsewhere)] == covered
        assert not carried_files.reading_is_said(db, me, w.secret, theirs)


def test_a_move_asks_for_the_right_to_delete_as_a_deletion_does(w, asked_of_the_role):
    """The route's own mark asks for the right to download. Mutation: the other not asked for a move: caught."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    _carry(w, w.plain, w.file, w.sealed)
    _carried(w, w.plain, w.file, w.sealed, copy, 64, "copy")
    assert asked_of_the_role == []
    _carry(w, w.plain, w.file, w.sealed, "move")
    _carried(w, w.plain, w.file, w.sealed, copy, 64)
    assert asked_of_the_role == ["FILE_DELETE", "FILE_DELETE"]


def test_a_file_that_is_gone_or_has_a_password_of_its_own_or_is_damaged_is_not_carried(w):
    assert _carry(w, w.sealed, uuid.uuid4(), w.plain)[0] == 404
    with w.engine.begin() as c:
        c.execute(text("UPDATE files SET password_hash = 'x' WHERE id = :f"), {"f": w.file})
    assert _carry(w, w.plain, w.file, w.sealed) == (409, "file_password")
    broken, _where = _put(w, w.sealed, w.otto, _sealed_bytes(10000)[:28 + CHUNK + 28 + 5])
    assert _carry(w, w.sealed, broken, w.plain) == (409, "unreadable")
    w.secret_blob.unlink()
    assert _carry(w, w.sealed, w.secret, w.plain) == (409, "unreadable")


def test_what_the_server_copies_itself_is_not_carried(w):
    second = _own_vault(w, w.otto, "Second")
    assert _carry(w, w.plain, w.file, second) == (403, carried_files.BOTH_ORDINARY)
    assert _carry(w, w.sealed, w.secret, w.sealed, "move") == (403, carried_files.SAME_VAULT_MOVE)
    assert _carry(w, w.sealed, w.secret, w.sealed, "copy")["size"] == 10000


def test_nobody_takes_a_file_out_of_a_vault_they_cannot_read_or_into_one_they_cannot_write_to(w):
    hers = _sealed_vault(w, w.uma, "Hers")
    assert _carry(w, w.sealed, w.secret, hers, who=w.uma)[0] in (403, 404)
    assert _carry(w, w.sealed, w.secret, hers)[0] in (403, 404)
    # A reader of the vault may copy a file, not move it.
    with w.factory() as db:
        db.execute(m.vault_members.insert().values(vault_id=w.sealed, user_id=w.uma, read_permission=True))
        db.commit()
    assert _carry(w, w.sealed, w.secret, hers, who=w.uma)["size"] == 10000
    assert _carry(w, w.sealed, w.secret, hers, "move", who=w.uma)[0] == 403
    # And a reader of the destination puts nothing there.
    with w.factory() as db:
        db.execute(m.vault_members.insert().values(vault_id=hers, user_id=w.otto, read_permission=True))
        db.commit()
    assert _carry(w, w.sealed, w.secret, hers)[0] == 403


@pytest.mark.parametrize("step", ["before", "after"])
def test_files_leave_a_zero_knowledge_vault_only_where_the_deployment_allows_it(w, monkeypatch, step):
    """Asked at both steps, by the server. Mutations: the setting not asked; the rule that zero-knowledge is required
    not asked; either asked of a copy that stays among zero-knowledge vaults: caught."""
    copy, _blob = _put(w, w.plain, w.otto, b"x" * 10000)
    other = _sealed_vault(w, w.otto, "Another")
    kept, _blob = _put(w, other, w.otto, _sealed_bytes(10000))

    def out(dest=w.plain, new=copy):
        return (_carry(w, w.sealed, w.secret, dest) if step == "before"
                else _carried(w, w.sealed, w.secret, dest, new, 10000, "copy"))
    assert isinstance(out(), dict)
    monkeypatch.setattr(leaving, "may_leave", lambda: False)
    assert out() == (403, carried_files.NOT_ALLOWED)
    assert isinstance(out(other, kept), dict), "a copy that stays among zero-knowledge vaults is refused"
    monkeypatch.setattr(leaving, "may_leave", lambda: True)
    monkeypatch.setattr(api, "_user_must_use_zk", lambda db, user: True)
    assert out() == (403, carried_files.MUST_STAY)
    assert isinstance(out(other, kept), dict)


FULL = ["vault.see_files", "file.download", "file.upload", "file.delete"]


@pytest.mark.parametrize("step", ["before", "after"])
@pytest.mark.parametrize("name, from_it, into_it, move, copy", [
    ("everything", (FULL, None), (FULL, None), True, True),
    ("may not delete", ([c for c in FULL if c != "file.delete"], None), (FULL, None), False, True),
    ("may not upload there", (FULL, None), ([c for c in FULL if c != "file.upload"], None), False, False),
    ("another file only", (FULL, {"files": [str(uuid.uuid4())], "folders": []}), (FULL, None), False, False),
    ("another folder there", (FULL, None), (FULL, {"files": [], "folders": [str(uuid.uuid4())]}), False, False),
])
def test_a_limited_credential_carries_only_what_it_may(w, step, name, from_it, into_it, move, copy):
    """Mutations: any one of these not asked, at either step: caught."""
    stored, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    limited = {w.plain: from_it, w.sealed: into_it}
    for action, may in (("copy", copy), ("move", move)):        # the copy first: a move takes the file away
        said = (_carry(w, w.plain, w.file, w.sealed, action, limited=limited) if step == "before"
                else _carried(w, w.plain, w.file, w.sealed, stored, 64, action, limited=limited))
        if may:
            assert isinstance(said, dict), (name, action, said)
        elif step == "after" and name == "another folder there":
            assert said == (409, "copy_gone"), "a copy out of reach is told apart from one that is not there"
        else:
            assert said[0] == 403, (name, action, said)
    assert _live(w, w.file) == (0 if step == "after" and move else 1)


@pytest.mark.parametrize("step", ["before", "after"])
def test_each_vault_asks_for_its_own_password(w, step):
    from app.core.security import hash_password
    stored, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    with w.engine.begin() as c:
        for vault, word in ((w.plain, "first word"), (w.sealed, "second word")):
            c.execute(text("UPDATE vaults SET password_hash = :h WHERE id = :v"),
                      {"h": hash_password(word), "v": vault})

    def said(*passwords):
        return (_carry(w, w.plain, w.file, w.sealed, passwords=passwords) if step == "before"
                else _carried(w, w.plain, w.file, w.sealed, stored, 64, "copy", passwords=passwords))
    assert said(None, "second word") == ("PasswordRequiredError", w.plain)
    assert said("first word", None) == ("PasswordRequiredError", w.sealed)
    assert said("second word", "second word") == ("InvalidPasswordError", w.plain)
    assert said("first word", "first word") == ("InvalidPasswordError", w.sealed)
    assert isinstance(said("first word", "second word"), dict)


@pytest.mark.parametrize("step", ["before", "after"])
def test_a_receipt_opens_the_vault_it_was_given_for_and_no_other(w, step):
    """What a page sends in the password's place. Mutations: either vault's receipt not handed on, at either step; one
    taken for the other vault: caught."""
    from app.core import vault_receipts
    from app.core.security import hash_password
    stored, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    given = {}
    for vault, word in ((w.plain, "first word"), (w.sealed, "second word")):
        kept = hash_password(word)
        with w.engine.begin() as c:
            c.execute(text("UPDATE vaults SET password_hash = :h WHERE id = :v"), {"h": kept, "v": vault})
        given[vault] = vault_receipts.give(sign_in="this sign-in", vault_id=vault, user_id=w.otto, password_hash=kept,
                                           remember_minutes=15).open

    def said(*receipts):
        return (_carry(w, w.plain, w.file, w.sealed, receipts=receipts) if step == "before"
                else _carried(w, w.plain, w.file, w.sealed, stored, 64, "copy", receipts=receipts))
    first, second = given[w.plain], given[w.sealed]
    assert said(None, second) == ("PasswordRequiredError", w.plain)
    assert said(first, None) == ("PasswordRequiredError", w.sealed)
    assert said(second, second) == ("PasswordRequiredError", w.plain)
    assert said(first, first) == ("PasswordRequiredError", w.sealed)
    assert isinstance(said(first, second), dict)


@pytest.mark.parametrize("step", ["before", "after"])
def test_a_file_of_a_room_stays_in_its_room(deal, asked_of_the_role, monkeypatch, step):  # noqa: F811
    from app.core import rooms
    w = deal
    from_room, own = _vault_of(w, w.rid, w.ada), _sealed_vault(w, w.ada)
    fid, _blob = _put(w, from_room, w.ada, b"x" * 64)
    stored, _blob = _put(w, own, w.ada, _sealed_bytes(64))

    def said(who):
        return (_carry(w, from_room, fid, own, who=who) if step == "before"
                else _carried(w, from_room, fid, own, stored, 64, "copy", who=who))
    assert said(w.ada) == (403, rooms.STAYS_IN_ROOM)
    # Whoever may look at a vault's files and not take them carries none away either.
    monkeypatch.setattr(rooms, "download_refused", lambda db, user, vault: str(vault) == str(w.plain_of_ada))
    w.plain_of_ada = _own_vault(w, w.ada, "Ordinary")
    from_room, (fid, _blob) = w.plain_of_ada, _put(w, w.plain_of_ada, w.ada, b"x" * 64)
    assert said(w.ada) == (403, rooms.PREVIEW_ONLY)


# --------------------------------------------------------------------------- after the copy

def test_a_move_removes_the_original_and_says_where_it_went(w):
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64) == {"message": "File moved", "id": str(copy)}
    assert (_live(w, w.file), _live(w, copy), w.blob.exists()) == (0, 1, False)
    ((action, status, details),) = _actions(w, *ROWS)
    assert (action, status, details["new_file_id"], details["via"]) == ("file_move", "success", str(copy), "browser")


@pytest.mark.parametrize("action, row, stands", [("move", "file_moved_to_ordinary", 0),
                                                 ("copy", "file_copied_to_ordinary", 1)])
def test_out_to_an_ordinary_vault_the_activity_says_who_can_open_it(w, action, row, stands):
    from app.core import audit_catalog
    copy, _blob = _put(w, w.plain, w.otto, b"x" * 10000)
    assert _carried(w, w.sealed, w.secret, w.plain, copy, 10000, action)["id"] == str(copy)
    assert _live(w, w.secret) == stands
    ((said, _status, details),) = _actions(w, *ROWS)
    assert said == row and details["vault_id"] == str(w.sealed)
    assert "where administrators can open it" in audit_catalog.label_for(row)


@pytest.mark.parametrize("copied, read, reason", [
    (63, 64, "sizes_differ"),                 # the copy ended early
    (65, 64, "sizes_differ"),
    (63, 63, "original_changed"),             # the page began with another length: not the file that stands there
    (0, 64, "sizes_differ"),
])
def test_an_original_not_as_long_as_its_copy_stays(w, copied, read, reason):
    """Mutations: only the page's word taken for the length; the stored lengths compared, which never agree: caught."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(copied))
    assert _carried(w, w.plain, w.file, w.sealed, copy, read) == (409, reason)
    assert (_live(w, w.file), _live(w, copy)) == (1, 1) and w.blob.exists()
    assert _actions(w, *ROWS) == []


def test_only_this_persons_own_copy_in_that_vault_counts(w):
    """Mutation: any file in the vault taken for the copy: an original is removed for a file somebody else stored."""
    with w.factory() as db:
        db.execute(m.vault_members.insert().values(vault_id=w.sealed, user_id=w.uma, read_permission=True,
                                                   write_permission=True))
        db.commit()
    hers, _blob = _put(w, w.sealed, w.uma, _sealed_bytes(64))
    elsewhere, _blob = _put(w, _sealed_vault(w, w.otto, "Another"), w.otto, _sealed_bytes(64))
    for not_it in (hers, elsewhere, uuid.uuid4(), w.file):
        assert _carried(w, w.plain, w.file, w.sealed, not_it, 64) == (409, "copy_gone")
    # Nor is a file a copy of itself.
    assert _carried(w, w.sealed, w.secret, w.sealed, w.secret, 10000, "copy") == (409, "copy_gone")
    assert _live(w, w.file) == 1


def test_a_copy_or_an_original_past_its_end_date_is_not_there(w):
    """The next sweep takes such a copy away. Mutations: either looked for without its date: the original goes for a
    copy that is about to go too, caught."""
    past = datetime.utcnow() - timedelta(hours=1)
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    _named(w, copy, expires_at=past)
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64) == (409, "copy_gone")
    assert _live(w, w.file) == 1
    _named(w, copy, expires_at=None)
    _named(w, w.file, expires_at=past)
    assert _carry(w, w.plain, w.file, w.sealed)[0] == 404
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64)["already_gone"] is True
    assert _live(w, w.file) == 1, "removed by the move, though it was not there for it"


def test_what_ends_with_a_file_is_said_before_it_is_moved(w):
    """Mutations: a link that was revoked, or has ended, counted; the file's own end date not looked at: caught."""
    def ends():
        return _carry(w, w.plain, w.file, w.sealed, "move")["ends_with_it"]
    assert ends() == [] and "ends_with_it" not in _carry(w, w.plain, w.file, w.sealed)
    with w.factory() as db:
        for n, over in enumerate(({"revoked": True}, {"expires_at": datetime.utcnow() - timedelta(hours=1)})):
            db.add(m.PublicLink(owner_id=w.otto, token_hash=f"{n}" * 64, token_len=22, vault_id=w.plain,
                                target_type="file", target_file_id=w.file, **over))
        db.commit()
    assert ends() == []
    with w.factory() as db:
        db.add(m.PublicLink(owner_id=w.otto, token_hash="f" * 64, token_len=22, vault_id=w.plain, target_type="file",
                            target_file_id=w.file))
        db.commit()
    assert ends() == ["shared"]
    _named(w, w.file, expires_at=datetime.utcnow() + timedelta(days=1))
    assert ends() == ["shared", "end_date"]


def test_nothing_is_recorded_as_read_before_the_person_agreed_to_what_ends(w):
    """Whoever is asked and says no read nothing. Mutations: the row written with the question; the second request
    writing none either: caught."""
    rows = ("file_download", "file_leaving_zero_knowledge")
    _named(w, w.secret, expires_at=datetime.utcnow() + timedelta(days=1))
    assert _carry(w, w.sealed, w.secret, w.plain, "move")["ends_with_it"] == ["end_date"]
    assert _actions(w, *rows) == []
    body = api.CarriedFile(dest_vault_id=w.plain, action="move", agreed=True)
    assert _ask(w, api.carry_file, w.sealed, w.secret, body)["ends_with_it"] == ["end_date"]
    assert [action for action, _status, _details in _actions(w, *rows)] == list(rows)[::-1]
    # A copy ends nothing, so nobody is asked.
    _carry(w, w.sealed, w.secret, w.plain)
    assert len(_actions(w, *rows)) == 4


@pytest.mark.parametrize("damage", ["original cut", "copy cut", "original missing", "copy missing"])
@pytest.mark.parametrize("out", [True, False])
def test_an_original_stays_where_the_bytes_of_either_are_not_what_its_row_says(w, damage, out):
    """Mutations: only the rows' lengths looked at; an ordinary file's bytes looked for and not counted: caught."""
    vault, fid, blob, dest = (w.sealed, w.secret, w.secret_blob, w.plain) if out else (
        w.plain, w.file, w.blob, w.sealed)
    size = 10000 if out else 64
    copy, copy_blob = _put(w, dest, w.otto, b"x" * size if out else _sealed_bytes(size))
    which, what = damage.split()
    hurt = blob if which == "original" else copy_blob
    if what == "missing":
        hurt.unlink()
    else:
        hurt.write_bytes(hurt.read_bytes()[:-1])
    assert _carried(w, vault, fid, dest, copy, size) == (
        409, "original_changed" if which == "original" else "sizes_differ")
    assert _live(w, fid) == 1


@pytest.mark.parametrize("kind", ["now", "older", "oldest"])
def test_an_ordinary_copy_that_the_disk_lost_the_end_of_is_not_whole(w, kind):
    """However its vault keeps its files. Mutation: the older kinds taken for whole: caught."""
    copy, blob = _put(w, w.plain, w.otto, b"x" * 10000)
    if kind == "older":
        blob.write_bytes(_stored(w.plain, copy, b"x" * 10000, GcmChunkStreamCodec))
    elif kind == "oldest":
        blob.write_bytes(b"o" * 13500)
    whole = blob.read_bytes()
    for left in (b"", whole[:1], whole[:len(whole) // 2 + 20]):
        blob.write_bytes(left)
        assert _carried(w, w.sealed, w.secret, w.plain, copy, 10000) == (409, "sizes_differ")
        assert _carry(w, w.plain, copy, w.sealed) == (409, "unreadable")
        assert _live(w, w.secret) == 1
    blob.write_bytes(whole)
    assert _carried(w, w.sealed, w.secret, w.plain, copy, 10000)["message"] == "File moved"


def test_a_copy_left_in_an_ordinary_vault_is_in_the_activity_once_whoever_took_the_original(w):
    """Two people move one file out, each to a vault of their own: the second finds the original gone, and their copy
    stands. Mutations: that copy not recorded; recorded at every try; recorded for a file nobody began to take."""
    first, _blob = _put(w, w.plain, w.otto, b"x" * 10000)
    second, _blob = _put(w, w.plain, w.otto, b"x" * 10000)
    assert isinstance(_carry(w, w.sealed, w.secret, w.plain, "move"), dict)
    assert _carried(w, w.sealed, w.secret, w.plain, first, 10000)["message"] == "File moved"
    for _try in range(2):
        assert _carried(w, w.sealed, w.secret, w.plain, first, 10000)["already_gone"] is True
        assert _carried(w, w.sealed, w.secret, w.plain, second, 10000)["already_gone"] is True
    done = [(a, d["new_file_id"]) for a, _s, d in _actions(w, "file_moved_to_ordinary", "file_copied_to_ordinary")]
    assert done == [("file_moved_to_ordinary", str(first)), ("file_copied_to_ordinary", str(second))]
    # A file id that this account never asked for writes nothing.
    never = uuid.uuid4()
    assert _carried(w, w.sealed, never, w.plain, second, 10000)["already_gone"] is True
    assert isinstance(_carried(w, w.sealed, never, w.plain, second, 10000, "copy"), dict)
    assert len(_actions(w, *ROWS)) == 3


def test_when_both_are_gone_nobody_is_told_that_the_file_is_where_it_was(w):
    """The first try removed the original and its answer was lost; the copy was moved on before the second."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64)["message"] == "File moved"
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM files WHERE id = :f"), {"f": copy})
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64) == (409, "both_gone")


def _vault_deleted(w, vault):
    with w.engine.begin() as c:
        for table in ("files", "vault_members"):
            c.execute(text(f"DELETE FROM {table} WHERE vault_id = :v"), {"v": vault})
        c.execute(text("DELETE FROM vaults WHERE id = :v"), {"v": vault})


def test_the_answer_tells_which_of_the_two_vaults_was_deleted(w):
    """The one the copy went to: nothing is removed, and the original is not called a leftover. The one it came from:
    a vault that is not there. Mutation: both answered as a vault that was not found: a person tidies the only file
    away, caught."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    _carry(w, w.plain, w.file, w.sealed, "move")
    _vault_deleted(w, w.sealed)
    for action in ("move", "copy"):
        assert _carried(w, w.plain, w.file, w.sealed, copy, 64, action) == (409, "copy_gone")
    assert _live(w, w.file) == 1
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM files WHERE id = :f"), {"f": w.file})
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64) == (409, "both_gone")
    # Before anything is copied it is said as everywhere: a vault that is not there.
    with pytest.raises(vs.VaultNotFoundError):
        _carry(w, w.plain, w.file, w.sealed)

    other = _sealed_vault(w, w.otto, "Another")
    copy, _blob = _put(w, other, w.otto, _sealed_bytes(64))
    _vault_deleted(w, w.plain)
    with pytest.raises(vs.VaultNotFoundError) as gone:
        _carried(w, w.plain, w.file, other, copy, 64, mark="any")
    assert api._what_is_gone(gone.value) == {"reason": "vault_gone"} and _live(w, copy) == 1


@pytest.mark.parametrize("what", ["its vault", "the copy"])
def test_a_copy_that_went_with_the_original_is_not_called_copied(w, what):
    """The vault the file came from was deleted, and the copy went as well, alone or with its own. Mutation: only the
    first looked at: "Copied.", and there is no copy: caught."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    _vault_deleted(w, w.plain)
    if what == "its vault":
        _vault_deleted(w, w.sealed)
    else:
        with w.engine.begin() as c:
            c.execute(text("DELETE FROM files WHERE id = :f"), {"f": copy})
    for action in ("move", "copy"):
        assert _carried(w, w.plain, w.file, w.sealed, copy, 64, action, mark="any") == (409, "both_gone")


def test_somebody_who_may_not_look_there_is_told_nothing_of_the_other_vault(w):
    """A vault that is not there, and one that is not theirs. Mutation: the second answered as one that went: caught."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    with pytest.raises(vs.VaultNotFoundError):
        _carried(w, uuid.uuid4(), w.file, w.sealed, copy, 64, who=w.uma, mark="any")


@pytest.mark.parametrize("over", [False, True])
def test_where_the_first_vault_is_gone_the_seconds_password_counts_as_anywhere(w, monkeypatch, over):
    """A wrong one says nothing of the copy; past the limit of tries that is the answer. Mutation: the limit taken for
    any other refusal, so that nobody learns to wait: caught."""
    from app.core import vault_attempt_throttle
    from app.core.security import hash_password
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET password_hash = :h WHERE id = :v"),
                  {"h": hash_password("right"), "v": w.sealed})
    if over:
        monkeypatch.setattr(vault_attempt_throttle, "over_limit", lambda *args, **kwargs: True)
    with pytest.raises(vs.RateLimitExceededError if over else vs.VaultNotFoundError):
        _carried(w, uuid.uuid4(), w.file, w.sealed, copy, 64, mark="any", passwords=(None, "wrong"))


def test_an_original_put_out_of_a_credentials_reach_meanwhile_is_not_called_gone(w, monkeypatch):
    """The deletion says of such a file that it is not there. Mutation: that taken for gone."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))

    def not_there(*args, **kwargs):
        raise vs.FileNotFoundError("File not found")
    monkeypatch.setattr(api, "_deleted_off_the_loop", not_there)
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64)[0] == 404
    assert _live(w, w.file) == 1


def test_a_second_try_and_somebody_elses_move_find_the_original_gone(w):
    first, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    second, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    assert "already_gone" not in _carried(w, w.plain, w.file, w.sealed, first, 64)
    assert _carried(w, w.plain, w.file, w.sealed, first, 64)["already_gone"] is True
    assert _carried(w, w.plain, w.file, w.sealed, second, 64)["already_gone"] is True
    assert (_live(w, first), _live(w, second)) == (1, 1)
    assert [row[0] for row in _actions(w, *ROWS)] == ["file_move"]


# --------------------------------------------------------------------------- at once, and stopped in the middle

def test_two_moves_of_one_file_at_once_leave_both_copies_and_remove_it_once(w):
    """Mutation: the original looked for outside the lock only: the second deletes what is gone, an internal error."""
    first, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    second, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    reached, go = threading.Event(), threading.Event()

    def one():
        with w.factory() as db:
            adjust = vs.VaultService._adjust_vault_totals_by_id

            def deletes(self, *args, **kwargs):
                _held_commit(db, reached, go)
                return adjust(self, *args, **kwargs)
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(vs.VaultService, "_adjust_vault_totals_by_id",
                              lambda self, *a, **k: (deletes if self.db is db else adjust)(self, *a, **k))
                answer = _carried(w, w.plain, w.file, w.sealed, first, 64, session=db)
            return answer
    a = _Run(one)
    assert reached.wait(60)
    b = _Run(lambda: _carried(w, w.plain, w.file, w.sealed, second, 64))
    _waits(b)
    go.set()
    said = [a.done(), b.done()]
    assert [("already_gone" in answer) for answer in said] == [False, True], said
    assert (_live(w, w.file), _live(w, first), _live(w, second)) == (0, 1, 1)
    assert len(_actions(w, "file_move")) == 1


def test_two_moves_that_each_name_the_others_file_leave_one_and_ask_to_try_again(w):
    """Each holds its own original and waits for the other's: the database ends one of them. Mutation: that passed on as
    an error of the server: caught."""
    one, _blob = _put(w, w.plain, w.otto, b"x" * 64)
    other, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    both = threading.Barrier(2, timeout=20)
    lock = Query.with_for_update

    def waits(self, *args, **kwargs):
        if kwargs.get("read") and kwargs.get("key_share"):           # its own original is locked, the copy is next
            both.wait()
        return lock(self, *args, **kwargs)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Query, "with_for_update", waits)
        moves = [_Run(lambda: _carried(w, w.plain, one, w.sealed, other, 64)),
                 _Run(lambda: _carried(w, w.sealed, other, w.plain, one, 64))]
        said = [move.done() for move in moves]
    assert (503, api.BUSY_REASON) in said, said
    assert any(isinstance(answer, dict) for answer in said) and _live(w, one) + _live(w, other) == 1


def test_a_copy_deleted_as_the_original_goes_keeps_the_original(w, monkeypatch):
    """Between the server's look at the copy and the removal. Mutation: the removal not bound to the copy: in neither
    vault, caught."""
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    real = vs.VaultService.deletion_of_file

    def meanwhile(self, *args, **kwargs):
        with w.engine.begin() as c:
            c.execute(text("DELETE FROM files WHERE id = :f"), {"f": copy})
        return real(self, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, "deletion_of_file", meanwhile)
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64) == (409, "copy_gone")
    assert _live(w, w.file) == 1 and w.blob.exists()


class _Killed(BaseException):
    """The process ended here."""


@pytest.mark.parametrize("moment", ["at the door", "before the removal", "with the row removed, not saved",
                                    "saved, before the bytes go"])
def test_a_server_killed_at_any_step_of_the_removal_leaves_the_file_somewhere(w, monkeypatch, moment):
    copy, blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))

    def dies(*_args, **_kwargs):
        raise _Killed(moment)
    owner, step = {"at the door": (carried_files, "lengths"),
                   "before the removal": (vs.VaultService, "deletion_of_file"),
                   "with the row removed, not saved": (vs.VaultService, "_adjust_vault_totals_by_id"),
                   "saved, before the bytes go": (vs.VaultService, "_what_no_hold_keeps")}[moment]
    with monkeypatch.context() as until_then:
        until_then.setattr(owner, step, dies)
        with pytest.raises(_Killed):
            _carried(w, w.plain, w.file, w.sealed, copy, 64)
    assert _live(w, copy) == 1 and blob.exists(), "the copy is there whatever happened"
    saved = moment == "saved, before the bytes go"
    assert _live(w, w.file) == (0 if saved else 1)
    # Asked again, as the page does when no answer came: the move ends.
    answer = _carried(w, w.plain, w.file, w.sealed, copy, 64)
    assert answer.get("already_gone", False) is saved and _live(w, w.file) == 0


def test_a_name_given_since_the_copy_began_keeps_the_original_and_the_copy(w):
    """The new name is nowhere but on the original. Asked again, the file is moved with it. Mutations: the name not
    compared; a move that names none let through: caught."""
    before = _carry(w, w.plain, w.file, w.sealed, "move")
    copy, _blob = _put(w, w.sealed, w.otto, _sealed_bytes(64))
    _renamed(w, w.plain, w.file, "Contract signed.pdf")
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64) == (409, "renamed")
    assert (_live(w, w.file), _live(w, copy)) == (1, 1) and w.blob.exists()
    assert _actions(w, *ROWS) == []
    # A copy is as good with the old name: nothing is removed for it.
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64, "copy")["message"] == "File copied"
    now = _carry(w, w.plain, w.file, w.sealed, "move")
    assert (before["name"], now["name"]) == ("contract.pdf", "Contract signed.pdf")
    assert _carried(w, w.plain, w.file, w.sealed, copy, 64)["message"] == "File moved"
    with pytest.raises(ValueError, match="name_mark"):
        api.CarriedOver(dest_vault_id=w.sealed, new_file_id=copy, size=64, action="move")


def test_a_rename_that_is_being_saved_is_waited_for(w):
    """Mutation: the name looked at before the row is locked: the move removes a file that has its new name, caught."""
    _named(w, w.secret, enc_name="zk1:old")
    other = _sealed_vault(w, w.otto, "Another")
    _carry(w, w.sealed, w.secret, other, "move")
    copy, _blob = _put(w, other, w.otto, _sealed_bytes(10000))
    with w.factory() as renaming:
        _named(w, w.secret, renaming, enc_name="zk1:new")
        move = _Run(lambda: _carried(w, w.sealed, w.secret, other, copy, 10000))
        _waits(move)
        renaming.commit()
    assert move.done() == (409, "renamed")
    assert (_live(w, w.secret), _live(w, copy)) == (1, 1)


def test_a_held_vault_keeps_the_original_of_a_move_and_says_that_it_was_moved(held):  # noqa: F811
    """Mutation: the removal said to be an ordinary deletion: the case reads that somebody deleted it, caught."""
    w = held
    file, blob = _store(w, w.outside, w.otto, "contract.pdf")
    sealed = _sealed_vault(w, w.otto)
    copy, _blob = _put(w, sealed, w.otto, _sealed_bytes(64))
    _approve(w, [], vaults=[w.outside])
    assert _carried(w, w.outside, file, sealed, copy, 64)["message"] == "File moved"
    assert (_live(w, file), _kept(w, file)) == (0, "moved") and blob.exists()


# --------------------------------------------------------------------------- how long a sealed file is

@pytest.mark.parametrize("plain", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17])
def test_the_length_of_a_sealed_file_is_told_from_its_outside(plain):
    stored = _sealed_bytes(plain)
    assert carried_files.plain_length(len(stored), stored[:28]) == plain
    assert carried_files.plain_length(plain + 28, b"\x07" * 28) == plain                 # the older kind


def test_a_length_no_sealed_file_has_is_not_guessed_at():
    head = _sealed_bytes(10)[:28]
    for stored in (28, 55, 28 + CHUNK + 28 + 1, 28 + CHUNK + 28 + 28):
        assert carried_files.plain_length(stored, head) is None, stored
    assert carried_files.plain_length(1000, head[:20]) is None
    assert carried_files.plain_length(1000, head[:8] + (12).to_bytes(4, "big") + head[12:]) is None
    assert carried_files.plain_length(27, b"\x07" * 27) is None
