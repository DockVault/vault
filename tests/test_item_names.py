"""One rule for every way a name comes in (app/core/item_names.py), offline on a real database (SQLite).

A name an upload took and a rename refused lost files: rclone and other SFTP programs replace a file by writing a
temporary one, removing the old one and renaming the new one onto its name. So:

  * what the web, a pieced upload, an upload link, an SFTP write and a new folder take, a rename takes too;
  * a rename over SFTP that is meant to replace (posix-rename@openssh.com, offered when the session opens) puts the
    new file in the old one's place in one transaction, for whoever may delete the old one, and nobody else;
  * the old one counts as deleted for the bulk-deletion warning, whichever of the two ways a program goes;
  * a file and a folder do not come to one name by a rename;
  * an upload takes no name longer than a rename does, and a file that has expired holds none
    (test_an_expired_file_holds_no_name_pg.py has the rest of that);
  * a refusal says why.

tests/test_api_item_names_live.py does the same through a running vault.
"""
import os
import struct
import uuid
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import paramiko
import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from paramiko.message import Message
from paramiko.sftp import CMD_VERSION

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _person, world  # noqa: E402,F401

from app.core import database, file_expiry, item_names, upload_marker  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services import security_monitor  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.sftp import sftp_server as sftp  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
# Names a file may have on Linux and macOS, and the web always took.
ODD = ["Meeting 10:30.txt", "what?.txt", "a*b.txt", "x<y>z.txt", "one|two.txt", 'the "plan".txt', "back\\slash.txt",
       ".profile", "trailing.", " spaces ", "Ωμέγα.txt"]


# ------------------------------------------------------------------------------------------------ the rule itself

@pytest.mark.parametrize("name", ODD + ["x" * 255])
def test_a_name_is_kept_as_it_was_given(name):
    assert item_names.as_given(name) == name
    assert item_names.refusal(name) is None
    assert item_names.for_a_folder(name) == name


@pytest.mark.parametrize("given", [5, ["a"], {"a": 1}, "half a pair \ud83d"])
def test_what_is_no_text_is_no_name(given):
    """Mutation: only a name's class looked at: half of a pair, which no database stores, passes: caught."""
    assert item_names.not_text(given) == "A name must be text."
    assert item_names.not_text("a whole one \U0001f600") is None


def test_control_characters_are_taken_out():
    assert item_names.as_given("a\r\nb\x00c\x7f.txt") == "abc.txt"
    assert item_names.as_given(None) == item_names.as_given("\n") == ""


@pytest.mark.parametrize("name,words", [("", "empty"), ("   ", "empty"), (".", '".."'), ("..", '".."'),
                                        ("a/b", '"/"'), ("x" * 256, "255")])
def test_a_name_that_names_nothing_is_refused_in_words(name, words):
    said = item_names.refusal(name)
    assert said and words in said and said.endswith(".")
    assert item_names.refusal(item_names.for_a_folder(name)) is None, "a new folder gets one that works, as before"


# --------------------------------------------------------------------------------------------- a vault of one's own

@pytest.fixture
def place(world, monkeypatch):  # noqa: F811
    w = world

    @sa.event.listens_for(w.engine, "connect")
    def _greatest(connection, _record):         # PostgreSQL's; SQLite has none
        connection.create_function("greatest", -1, lambda *values: max(values))
    w.engine.dispose()
    monkeypatch.setattr(sftp, "get_db_context", database.get_db_context)
    monkeypatch.setattr(upload_marker, "holder", lambda *a, **k: None)
    w.ada, w.bob = _person(w, "ada"), _person(w, "bob")
    with w.factory() as db:
        vault = vs.VaultService(db, PermissionService(db)).create_vault(name="Papers", owner=db.get(m.User, w.ada))
        w.vault = vault.id
    return w


def _put(w, name, data=b"old", folder=None, **more):
    """A file of the vault as an upload leaves it: its row with the name sealed, its bytes on the disk."""
    with w.factory() as db:
        vault, fid = db.get(m.Vault, w.vault), uuid.uuid4()
        row = m.File(id=fid, vault_id=vault.id, folder_id=folder, original_name=name, size_bytes=len(data),
                     mime_type="text/plain", storage_path=f"{vault.id}/{fid}", uploaded_by=w.ada, **more)
        blob = w.storage / row.storage_path
        blob.parent.mkdir(parents=True, exist_ok=True)
        blob.write_bytes(data)
        vs._seal_named_object(vault, row, is_file=True)
        vault.total_size_bytes = (vault.total_size_bytes or 0) + len(data)
        vault.file_count = (vault.file_count or 0) + 1
        db.add(row)
        db.commit()
        return fid


def _files(w) -> dict:
    """{name: (id, the bytes on the disk)} of the vault's files."""
    with w.factory() as db:
        return {f.original_name: (f.id, (w.storage / f.storage_path).read_bytes())
                for f in db.query(m.File).filter(m.File.vault_id == w.vault)}


def _counted(w):
    with w.factory() as db:
        vault = db.get(m.Vault, w.vault)
        return vault.total_size_bytes, vault.file_count


def _rename(w, fid, name, who=None, **how):
    with w.factory() as db:
        service = vs.VaultService(db, PermissionService(db))
        return service.rename_file(fid, name, db.get(m.User, who or w.ada), vault_id=w.vault, **how)


@pytest.mark.parametrize("name", ODD)
def test_a_file_is_renamed_to_any_name_an_upload_takes_and_back(place, name):
    """Mutation: the list of characters a rename refused back: caught."""
    w = place
    fid = _put(w, "plain.txt")
    _rename(w, fid, name)
    assert set(_files(w)) == {name}
    _rename(w, fid, name)                       # its own name again is not a clash
    _rename(w, fid, "plain.txt")
    assert set(_files(w)) == {"plain.txt"}


@pytest.mark.parametrize("name", ["", "  ", "..", "a/b", "x" * 256])
def test_a_rename_to_nothing_leaves_the_file_as_it_was(place, name):
    fid = _put(place, "plain.txt")
    with pytest.raises(ValueError) as refused:
        _rename(place, fid, name)
    assert str(refused.value) == item_names.refusal(name)
    assert set(_files(place)) == {"plain.txt"}


@pytest.mark.parametrize("name", ODD)
def test_a_new_folder_keeps_its_name(place, name):
    """Mutation: the names of new folders cleaned as before (.conf became conf): caught. A program that made
    ``.conf`` over SFTP did not find it again and could put nothing into it."""
    w = place
    with w.factory() as db:
        folder = vs.VaultService(db, PermissionService(db)).create_folder(w.vault, name, db.get(m.User, w.ada))
        fid = folder.id
    with w.factory() as db:
        assert db.get(m.Folder, fid).name == name


def test_a_folder_added_with_somebody_elses_change_keeps_its_name_too(place):
    """add_root_folder, the other place that makes one. Mutation: its name cleaned as before: caught."""
    w = place
    with w.factory() as db:
        service = vs.VaultService(db, PermissionService(db))
        fid = service.add_root_folder(db.get(m.Vault, w.vault), ".conf", db.get(m.User, w.ada)).id
        db.commit()
    with w.factory() as db:
        assert db.get(m.Folder, fid).name == ".conf"


def _folder(w, name, inside=None):
    with w.factory() as db:
        return vs.VaultService(db, PermissionService(db)).create_folder(
            w.vault, name, db.get(m.User, w.ada), parent_folder_id=inside).id


def _folders(w) -> dict:
    with w.factory() as db:
        return {f.name: f.id for f in db.query(m.Folder).filter(m.Folder.vault_id == w.vault)}


def test_a_file_is_not_renamed_to_a_folders_name_nor_a_folder_to_a_files(place):
    """Both were there then, under one path over SFTP: a program was shown the folder, and read and removed the file.
    Mutations: a file's new name looked for among files alone; a folder's among folders alone: caught."""
    w = place
    folder, fid = _folder(w, "Plans"), _put(w, "notes")
    with pytest.raises(ValueError, match="'Plans' already exists in this location"):
        _rename(w, fid, "Plans")
    with pytest.raises(ValueError, match="'notes' already exists in this location"):
        _rename(w, folder, "notes")
    assert set(_files(w)) == {"notes"} and set(_folders(w)) == {"Plans"}
    # In another folder the name is free.
    inside = _put(w, "draft", folder=folder)
    _rename(w, inside, "Plans")
    assert _files(w)["Plans"][0] == inside


def test_a_pair_that_is_there_already_can_be_taken_apart(place, monkeypatch):
    """A file and a folder of one name, made before a rename looked for both or by an upload: either is renamed, and the
    file replaced. Mutation: the other kind looked for when the name stays, or at a replacement: caught."""
    w = place
    folder, fid = _folder(w, "Plans"), _put(w, "Plans")
    _rename(w, fid, "Plans")                    # its own name again
    _rename(w, folder, "Plans")
    new = _put(w, "Plans.partial", b"new")
    s = _session(w, w.ada, monkeypatch)
    assert s.posix_rename("/Papers/Plans.partial", "/Papers/Plans") == paramiko.SFTP_OK
    assert _files(w) == {"Plans": (new, b"new")} and set(_folders(w)) == {"Plans"}
    _rename(w, folder, "Older plans")
    assert set(_files(w)) == {"Plans"} and set(_folders(w)) == {"Older plans"}


# ------------------------------------------------------------------------------------- one file in another's place

def test_a_replacement_is_one_change_and_the_old_bytes_go_after_it(place, monkeypatch):
    """Mutations: the counters left alone; the old bytes removed before the commit: caught."""
    w = place
    old, new = _put(w, "Meeting 10:30.txt", b"the old text"), _put(w, "Meeting 10:30.txt.partial", b"new")
    blob = w.storage / f"{w.vault}/{old}"
    at_removal = []
    remove = vs.VaultService._remove_blobs

    def watched(self, paths):
        at_removal.append((sorted(_files(w)), [str(p) for p in paths], blob.exists()))
        remove(self, paths)
    monkeypatch.setattr(vs.VaultService, "_remove_blobs", watched)
    _rename(w, new, "Meeting 10:30.txt", replace_same_name=True)
    assert _files(w) == {"Meeting 10:30.txt": (new, b"new")}
    assert _counted(w) == (3, 1)
    assert at_removal == [(["Meeting 10:30.txt"], [f"{w.vault}/{old}"], True)], "the new row stands before a byte goes"
    assert not blob.exists()


def test_a_replacement_that_fails_leaves_both_files(place, monkeypatch):
    """Mutation: the old file's deletion committed by itself: caught."""
    w = place
    old, new = _put(w, "a:b.txt", b"the old text"), _put(w, "a:b.txt.partial", b"new")
    seal = vs._seal_named_object

    def fails(vault, obj, is_file):
        seal(vault, obj, is_file)
        raise RuntimeError("the database went away")
    monkeypatch.setattr(vs, "_seal_named_object", fails)
    with pytest.raises(RuntimeError):
        _rename(w, new, "a:b.txt", replace_same_name=True)
    assert _files(w) == {"a:b.txt": (old, b"the old text"), "a:b.txt.partial": (new, b"new")}
    assert _counted(w) == (15, 2)


def test_a_file_that_has_the_name_already_by_then_stays(place):
    """Renamed so by somebody else between the look and the locks. Mutation: the file itself among the ones that make
    way: refused as gone, caught."""
    w = place
    fid = _put(w, "a:b.txt", b"kept")
    _rename(w, fid, "a:b.txt", replace_same_name=True)
    assert _files(w) == {"a:b.txt": (fid, b"kept")} and _counted(w) == (4, 1)


def test_without_asking_to_replace_a_taken_name_is_refused(place):
    """Mutation: the refusal of a taken name gone: caught."""
    w = place
    old, new = _put(w, "a:b.txt", b"the old text"), _put(w, "other.txt", b"new")
    with pytest.raises(ValueError, match="already exists in this location"):
        _rename(w, new, "a:b.txt")
    assert set(_files(w)) == {"a:b.txt", "other.txt"}


def test_a_file_that_went_meanwhile_replaces_nothing(place, monkeypatch):
    """The temporary file deleted (by its own upload's clean-up, or on the web) between the look and the locks.
    Mutation: its row not looked for again: the old file is deleted for nothing, caught."""
    w = place
    old, new = _put(w, "a:b.txt", b"the old text"), _put(w, "a:b.txt.partial", b"new")
    staged = vs.VaultService._stage_same_name_replacement

    def then_gone(self, *a, **k):
        paths = staged(self, *a, **k)
        self.db.query(m.File).filter(m.File.id == new).delete(synchronize_session=False)
        return paths
    monkeypatch.setattr(vs.VaultService, "_stage_same_name_replacement", then_gone)
    with pytest.raises(vs.FileNotFoundError):
        _rename(w, new, "a:b.txt", replace_same_name=True)
    monkeypatch.undo()
    assert _files(w)["a:b.txt"] == (old, b"the old text")


# ----------------------------------------------------------------------------------------------------- over SFTP

class _Answered:
    """What stands for the channel's side of the session: the words given with a refusal."""
    _pending_status_desc = None


def _session(w, who, monkeypatch):
    s = sftp.SFTPServerInterface(server=SimpleNamespace(user_id=who, user=None, session_token="t",
                                                        client_address="192.0.2.7"))
    s._sftp_server = _Answered()
    monkeypatch.setattr(s, "_check_session_valid", lambda: True)
    s.audited = []
    monkeypatch.setattr(s, "_audit", lambda user, action, rid, details, status="success", began_as=None:
                        s.audited.append((action, rid, details)))
    return s


def _member(w, who, **rights):
    with w.factory() as db:
        db.execute(m.vault_members.insert().values(vault_id=w.vault, user_id=who, read_permission=True, **rights))
        db.commit()


def test_a_program_replaces_a_file_in_one_step(place, monkeypatch):
    """Mutation: posix_rename not asking to replace: refused, caught."""
    w = place
    old, new = _put(w, "Meeting 10:30.txt", b"the old text"), _put(w, "Meeting 10:30.txt.partial", b"new")
    s = _session(w, w.ada, monkeypatch)
    assert s.posix_rename("/Papers/Meeting 10:30.txt.partial", "/Papers/Meeting 10:30.txt") == paramiko.SFTP_OK
    assert _files(w) == {"Meeting 10:30.txt": (new, b"new")}
    assert s.audited == [("file_rename", str(new), {"vault_id": str(w.vault), "via": "sftp", "replaced": str(old)})]


def test_onto_its_own_name_nothing_happens(place, monkeypatch):
    """Mutation: a file that is its own target treated as another one: it would delete itself, caught."""
    fid = _put(place, "a:b.txt", b"kept")
    s = _session(place, place.ada, monkeypatch)
    assert s.posix_rename("/Papers/a:b.txt", "/Papers/a:b.txt") == paramiko.SFTP_OK
    assert _files(place) == {"a:b.txt": (fid, b"kept")} and s.audited == []


def test_a_plain_rename_onto_a_taken_name_is_refused_and_says_why(place, monkeypatch):
    """The protocol's own rename never replaces. Mutation: the words not given: caught."""
    w = place
    _put(w, "a:b.txt", b"the old text")
    _put(w, "a:b.txt.partial", b"new")
    s = _session(w, w.ada, monkeypatch)
    assert s.rename("/Papers/a:b.txt.partial", "/Papers/a:b.txt") == paramiko.SFTP_FAILURE
    assert "already exists in this location" in s._sftp_server._pending_status_desc
    assert set(_files(w)) == {"a:b.txt", "a:b.txt.partial"}


@pytest.mark.parametrize("name", ODD[:7])
def test_the_older_way_of_removing_first_ends_with_a_file_too(place, monkeypatch, name):
    """Remove, then rename: what a program does that was not offered the one step. Mutation: the list of characters
    a rename refused back: neither file is under the name afterwards, caught."""
    w = place
    _put(w, name, b"the old text")
    new = _put(w, "tmp.partial", b"new")
    s = _session(w, w.ada, monkeypatch)
    assert s.remove(f"/Papers/{name}") == paramiko.SFTP_OK
    assert s.rename("/Papers/tmp.partial", f"/Papers/{name}") == paramiko.SFTP_OK
    assert _files(w) == {name: (new, b"new")}


def test_over_sftp_a_file_and_a_folder_do_not_come_to_one_name(place, monkeypatch):
    """By either rename: the one step replaces a file, never a folder."""
    w = place
    _folder(w, "Plans")
    _put(w, "notes")
    s = _session(w, w.ada, monkeypatch)
    for rename in (s.rename, s.posix_rename):
        for old, new in (("notes", "Plans"), ("Plans", "notes")):
            s._sftp_server._pending_status_desc = None
            assert rename(f"/Papers/{old}", f"/Papers/{new}") == paramiko.SFTP_FAILURE
            assert "already exists in this location" in s._sftp_server._pending_status_desc
    assert set(_files(w)) == {"notes"} and set(_folders(w)) == {"Plans"}


def test_a_file_that_makes_way_counts_as_deleted(place, monkeypatch):
    """A program that encrypts files in place removes each and renames another onto its name, or does both in one step;
    only the first was counted towards the warning of many deletions, and a program is offered the second now.
    Mutations: the one step not counted; every rename counted: caught."""
    w = place
    counted = []
    monkeypatch.setattr(security_monitor, "get_security_monitor", lambda db: SimpleNamespace(
        record_file_deletion=lambda who, vault, file_count: counted.append((who, vault, file_count))))
    one = [(str(w.ada), str(w.vault), 1)]
    s = _session(w, w.ada, monkeypatch)
    _put(w, "a.txt")
    _put(w, "a.txt.locked", b"new")
    assert s.posix_rename("/Papers/a.txt.locked", "/Papers/a.txt") == paramiko.SFTP_OK and counted == one
    assert s.posix_rename("/Papers/a.txt", "/Papers/free.txt") == paramiko.SFTP_OK
    assert s.rename("/Papers/free.txt", "/Papers/free too.txt") == paramiko.SFTP_OK and counted == one
    assert s.remove("/Papers/free too.txt") == paramiko.SFTP_OK and counted == one * 2


@pytest.mark.parametrize("name, words", [
    ("\x01\r", "empty"), (" ", "empty"), (".\x01.", 'cannot be "." or ".."'), ("\x01.", 'cannot be "." or ".."'),
    ("x" * 256, "at most 255 characters")])
def test_a_write_under_no_name_or_too_long_a_one_is_refused_at_its_opening(place, monkeypatch, name, words):
    """The long one was stored, and could then not be renamed: a program that puts a file under a name of its own and
    renames it at the end was left with that. So was one that is ".." without its control character, which no program
    can ask for by that name again. Mutations: any of them not asked: caught."""
    s = _session(place, place.ada, monkeypatch)
    opened = s.open(f"/Papers/{name}", os.O_WRONLY | os.O_CREAT, paramiko.SFTPAttributes())
    assert opened == paramiko.SFTP_FAILURE and words in s._sftp_server._pending_status_desc
    assert _files(place) == {}


def test_a_file_is_found_by_the_name_it_was_put_under(place, monkeypatch):
    """Kept without its control characters, it was not found by the name a program had just used, which is how a
    program looks whether its upload arrived. Mutation: the name looked for as it was asked: caught."""
    fid = _put(place, "Icon")
    s = _session(place, place.ada, monkeypatch)
    assert s.stat("/Papers/Icon\r").st_size == 3
    assert s.rename("/Papers/Icon\r", "/Papers/Icon.old") == paramiko.SFTP_OK
    assert _files(place)["Icon.old"][0] == fid


def _expires(w, days):
    with w.factory() as db:
        db.get(m.Vault, w.vault).expire_files_after_days = days
        db.commit()
    return file_expiry.utc_now() - timedelta(minutes=1)


def test_a_file_that_has_expired_gives_its_name_away_at_once(place, monkeypatch):
    """It is in no listing and cannot be deleted, yet until the sweep came round a rename to its name was told that the
    name exists. It goes as the sweep takes it: counted off, recorded, its bytes after the commit. Mutations: the
    expired one still in the way; its row left; the counters left alone: caught."""
    w = place
    past = _expires(w, 1)
    gone, new = _put(w, "report.txt", b"last year's", expires_at=past), _put(w, "report.new", b"new")
    other = _put(w, "another.txt", b"also over", expires_at=past)
    assert _counted(w) == (23, 3)
    s = _session(w, w.ada, monkeypatch)
    assert s.remove("/Papers/report.txt") == paramiko.SFTP_NO_SUCH_FILE
    assert s.rename("/Papers/report.new", "/Papers/report.txt") == paramiko.SFTP_OK
    assert _files(w) == {"report.txt": (new, b"new"), "another.txt": (other, b"also over")}, "and no other one"
    assert _counted(w) == (12, 2) and not (w.storage / f"{w.vault}/{gone}").exists()
    with w.factory() as db:
        (row,) = db.query(m.AuditLog).filter(m.AuditLog.action == "file_expired").all()
        assert (row.resource_id, row.details["vault_id"]) == (str(gone), str(w.vault))


def test_who_may_only_write_is_given_the_name_of_an_expired_file(place, monkeypatch):
    """Over SFTP they were let in. The web told them that a file of the name exists and that they may not replace it: a
    file they could see nowhere. Mutation: the look before the bytes without the time: refused, caught."""
    from test_account_limits_enforcement import _multipart
    w = place
    _member(w, w.bob, write_permission=True)
    past = _expires(w, 1)
    over = _put(w, "report.txt", b"over", expires_at=past)
    there = _put(w, "there.txt", expires_at=file_expiry.utc_now() + timedelta(hours=1))
    _multipart(w, monkeypatch, w.bob, w.vault, 5, "report.txt")
    now = _files(w)
    assert set(now) == {"report.txt", "there.txt"} and now["report.txt"][0] != over
    assert not (w.storage / f"{w.vault}/{over}").exists() and _counted(w) == (8, 2)
    with pytest.raises(HTTPException) as refused:
        _multipart(w, monkeypatch, w.bob, w.vault, 5, "there.txt")
    assert refused.value.status_code == 409 and "lack permission to replace" in refused.value.detail
    assert _files(w)["there.txt"][0] == there


def _dropped(w, name) -> tuple:
    """An upload that may neither replace nor be refused, as through an upload link: (its id, the name it is given)."""
    with w.factory() as db:
        service = vs.VaultService(db, PermissionService(db))
        info, writing = service.upload_file_streaming(w.vault, name, db.get(m.User, w.ada), folder_id=None,
                                                      mime_type="text/plain")
        with writing:
            writing.write_chunk(b"12345")
        new = service.finalize_streaming_upload(info, writing.get_total_size(), writing.get_checksum(),
                                                rename_on_clash=True)
        return new.id, new.original_name


def test_an_upload_that_steps_aside_takes_the_name_of_an_expired_file(place):
    """It was stored as "report (2).txt" beside a file nobody could see. Mutations: the expired one left in its way; its
    bytes left on the disk; one that has not expired deleted for its name: caught."""
    w = place
    over = _put(w, "report.txt", b"over", expires_at=_expires(w, 1))
    first, given = _dropped(w, "report.txt")
    assert given == "report.txt" and set(_files(w)) == {"report.txt"} and _files(w)["report.txt"][0] == first
    assert not (w.storage / f"{w.vault}/{over}").exists() and _counted(w) == (5, 1)
    second, given = _dropped(w, "report.txt")
    assert given == "report (2).txt" and {i for i, _data in _files(w).values()} == {first, second}


def test_where_nothing_expires_it_steps_aside_for_a_file_with_a_deadline_left(place):
    """No file is deleted in a vault whose files do not expire. Mutation: the vault's setting not asked: caught."""
    w = place
    kept = _put(w, "report.txt", b"kept", expires_at=file_expiry.utc_now() - timedelta(minutes=1))
    assert _dropped(w, "report.txt")[1] == "report (2).txt"
    assert _files(w)["report.txt"] == (kept, b"kept")


def test_a_file_whose_time_has_not_come_keeps_its_name(place):
    """Mutation: every file with a deadline taken for an expired one: caught."""
    w = place
    _expires(w, 1)
    kept = _put(w, "report.txt", expires_at=file_expiry.utc_now() + timedelta(hours=1))
    with pytest.raises(ValueError, match="already exists in this location"):
        _rename(w, _put(w, "report.new"), "report.txt")
    assert _files(w)["report.txt"][0] == kept


def test_where_expiry_is_not_enforced_the_name_stays_taken(place, monkeypatch):
    w = place
    kept, new = _put(w, "report.txt", expires_at=_expires(w, 1)), _put(w, "report.new")
    monkeypatch.setattr(vs.settings, "enforce_file_expiry", False)
    with pytest.raises(ValueError, match="already exists in this location"):
        _rename(w, new, "report.txt")
    assert _files(w)["report.txt"][0] == kept


def test_who_may_not_delete_replaces_nothing(place, monkeypatch):
    """Mutation: the right to delete not asked: a member who may only write destroys a file, caught."""
    w = place
    old, new = _put(w, "a:b.txt", b"the old text"), _put(w, "a:b.txt.partial", b"new")
    _member(w, w.bob, write_permission=True, delete_permission=False)
    s = _session(w, w.bob, monkeypatch)
    assert s.posix_rename("/Papers/a:b.txt.partial", "/Papers/a:b.txt") == paramiko.SFTP_PERMISSION_DENIED
    assert _files(w) == {"a:b.txt": (old, b"the old text"), "a:b.txt.partial": (new, b"new")}
    assert s.posix_rename("/Papers/a:b.txt.partial", "/Papers/free:name.txt") == paramiko.SFTP_OK, "a free name is"


def test_a_file_outside_a_credentials_scope_is_not_replaced(place, monkeypatch):
    """Mutation: the scope of the file that has the name not asked: caught."""
    w = place
    old, new = _put(w, "a:b.txt", b"the old text"), _put(w, "a:b.txt.partial", b"new")
    s = _session(w, w.ada, monkeypatch)
    monkeypatch.setattr(s, "_scope_ok_file", lambda db, user, vault_id, file_id: file_id != old)
    assert s.posix_rename("/Papers/a:b.txt.partial", "/Papers/a:b.txt") == paramiko.SFTP_PERMISSION_DENIED
    assert _files(w)["a:b.txt"] == (old, b"the old text") and _files(w)["a:b.txt.partial"][0] == new


def test_a_name_whose_upload_is_under_way_is_not_taken(place, monkeypatch):
    w = place
    old = _put(w, "a:b.txt", b"the old text")
    _put(w, "a:b.txt.partial", b"new")
    monkeypatch.setattr(upload_marker, "holder", lambda *a, **k: "somebody")
    s = _session(w, w.ada, monkeypatch)
    assert s.posix_rename("/Papers/a:b.txt.partial", "/Papers/a:b.txt") == paramiko.SFTP_FAILURE
    assert "currently being uploaded" in s._sftp_server._pending_status_desc
    assert _files(w)["a:b.txt"] == (old, b"the old text")


def test_the_session_says_at_its_opening_that_it_replaces_in_one_step(monkeypatch):
    """Paramiko answers the request but does not offer it, and a program that is not offered it removes the old file
    first. Mutation: the two lines that offer it gone: caught."""
    sent = []
    server = sftp._MessageSFTPServer.__new__(sftp._MessageSFTPServer)
    monkeypatch.setattr(server, "_read_packet", lambda: (paramiko.sftp.CMD_INIT, struct.pack(">I", 3)))
    monkeypatch.setattr(paramiko.sftp.BaseSFTP, "_send_packet", lambda self, t, packet: sent.append((t, packet)))
    server._send_server_version()
    (kind, packet), = sent
    said = Message(packet.asbytes())
    assert kind == CMD_VERSION and said.get_int() == 3
    pairs = {}
    while said.get_remainder():
        name = said.get_text()
        pairs[name] = said.get_text()
    assert pairs["posix-rename@openssh.com"] == "1" and "check-file" in pairs


# -------------------------------------------------------------------------------------------------- the web's doors

def test_every_door_of_the_web_asks_the_one_rule():
    """The multipart upload, the first request of a pieced one and of an upload link. A name a file there has from before
    is kept (name_as_kept, tests/test_a_name_kept_from_before.py), which an upload link never replaces. Mutation: one of
    them with a rule of its own, or without the limit on a name's length: caught."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    for door, rule in (("async def upload_file(", "name_as_kept(db, "),
                       ("async def init_chunked_upload(", "item_names.as_given("),
                       ("def _receiver_open_session(", "item_names.as_given(")):
        start = source.index(door)
        body = source[start:source.index("\n\n\n", start)] if door.startswith("def") else \
            source[start:source.index("\n@app.", start)]
        assert body.index(rule) < body.index("_enforce_name_length("), door


def test_an_upload_takes_no_name_that_a_rename_refuses_as_too_long():
    from fastapi import HTTPException

    from app.api import api_server as api
    api._enforce_name_length("x" * 255)
    with pytest.raises(HTTPException) as refused:
        api._enforce_name_length("x" * 256)
    assert (refused.value.status_code, refused.value.detail) == (400, item_names.refusal("x" * 256))


def test_the_page_takes_away_the_spaces_a_person_typed_around_a_name():
    """The server keeps them, for programs whose files are called so; in a field on the page they are a slip.
    Mutation: the name of a new folder or a rename sent as typed: caught."""
    page = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    rename = page[page.index("async function renameVaultItem("):]
    assert "body = { new_name: newName.trim() };" in rename[:rename.index("\n}\n")]
    folder = page[page.index("async function createFolder("):]
    assert ".then((typed) => (typed || '').trim());" in folder[:folder.index("\n}\n")]
