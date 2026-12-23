"""A file whose name still has control characters is the one that is acted on, not the one named the same without them.

Every way a name comes in takes those characters out now (app/core/item_names.py). Up to 0.40.0 the direct upload kept
them, so a vault can hold ``a<TAB>b.txt`` beside ``ab.txt``. SFTP looked only for the name without them: the first could
not be reached at all, and whoever read, renamed or removed it by its own name got the second, read, renamed or gone.
Now the name is looked for as it was asked first (name_as_kept, app/services/vault_service.py), on every way that looks
a name up; and where nothing has it, without those characters, as a program asks that put a file under such a name.

Offline, on a real database (SQLite). tests/test_api_item_names_live.py asks the same of a running vault.
"""
import os

import paramiko
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_account_limits_enforcement import _multipart, _resumable_start  # noqa: E402
from test_host_accounts import world  # noqa: E402,F401
from test_item_names import _expires, _files, _folder, _folders, _put, _rename, _session, place  # noqa: E402,F401

from app.core import models as m, upload_marker  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.security import name_blind_index  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.sftp import sftp_server as sftp  # noqa: E402

pytestmark = pytest.mark.unit

# As one name without the character, and as it was kept with it.
PAIRS = [("ab.txt", "a\tb.txt"), ("Icon", "Icon\r"), ("two lines.txt", "two\n lines.txt"), ("x.txt", "x\x7f.txt")]
OK, GONE = paramiko.SFTP_OK, paramiko.SFTP_NO_SUCH_FILE


def _folder_from_before(w, name, inside=None):
    """A folder with a name that no way takes any more."""
    with w.factory() as db:
        vault = db.get(m.Vault, w.vault)
        row = m.Folder(vault_id=vault.id, parent_folder_id=inside, name=name, created_by=w.ada)
        db.add(row)
        db.flush()
        vs._seal_named_object(vault, row, is_file=False)
        db.commit()
        return row.id


@pytest.fixture
def both(place):  # noqa: F811
    """``both(plain, odd)``: the two files in one folder of the vault, one byte and more bytes long; and their ids."""
    def make(plain, odd):
        return _put(place, plain, b"p"), _put(place, odd, b"the one asked for")
    return make


# --------------------------------------------------------------------------------------------------------- over SFTP

@pytest.mark.parametrize("plain, odd", PAIRS)
def test_what_is_asked_for_is_what_is_shown_and_read(place, both, monkeypatch, plain, odd):  # noqa: F811
    """Mutation: the name looked for without its control characters alone, as it was: the other one's size: caught."""
    w = place
    plain_id, odd_id = both(plain, odd)
    s = _session(w, w.ada, monkeypatch)
    opened = []
    monkeypatch.setattr(vs.VaultService, "open_random_reader", lambda self, fid, user: opened.append(fid) or 1 / 0)
    assert sorted(a.filename for a in s.list_folder("/Papers")) == sorted([plain, odd])
    assert (s.stat(f"/Papers/{odd}").st_size, s.stat(f"/Papers/{plain}").st_size) == (17, 1)
    for name in (odd, plain):
        s.open(f"/Papers/{name}", os.O_RDONLY, None)
    assert opened == [odd_id, plain_id]


@pytest.mark.parametrize("plain, odd", PAIRS)
def test_what_is_asked_for_is_what_is_removed_and_renamed(place, both, monkeypatch, plain, odd):  # noqa: F811
    """The harm: the answer was that it is removed, and the other file was gone. Mutation: as above: caught."""
    w = place
    plain_id, odd_id = both(plain, odd)
    s = _session(w, w.ada, monkeypatch)
    assert s.rename(f"/Papers/{odd}", "/Papers/kept.txt") == OK
    assert _files(w) == {plain: (plain_id, b"p"), "kept.txt": (odd_id, b"the one asked for")}
    odd_id = _put(w, odd, b"again")
    assert s.remove(f"/Papers/{odd}") == OK
    assert set(_files(w)) == {plain, "kept.txt"}
    assert [(action, rid) for action, rid, _d in s.audited] == [("file_rename", str(_files(w)["kept.txt"][0])),
                                                               ("file_delete", str(odd_id))]


def test_where_the_other_is_all_there_is_it_is_still_found(place, monkeypatch):  # noqa: F811
    """A Mac puts ``Icon<CR>``, which is kept as ``Icon``, and asks for it at once. And a name with a NUL, which nothing
    can be stored under, asks the database for nothing it would refuse. Mutations: only the name as asked looked for;
    the NUL passed on: caught."""
    w = place
    _put(w, "Icon", b"mac")
    s = _session(w, w.ada, monkeypatch)
    assert s.stat("/Papers/Icon\r").st_size == 3
    with w.factory() as db:
        monkeypatch.setattr(db, "query", lambda *a: pytest.fail("a name no row can have was looked for"))
        assert vs.name_as_kept(db, w.vault, None, "Icon\0") == "Icon"
    assert s.remove("/Papers/Icon\r") == OK and _files(w) == {}


def test_one_that_has_expired_is_gone_and_nothing_goes_in_its_place(place, both, monkeypatch):  # noqa: F811
    """Until the run of the sweep its row is there. A program that listed it a moment ago and removes it now must not be
    given the other one. Mutation: the expired one left out of the look: the other one is deleted, caught."""
    w = place
    past = _expires(w, 1)
    plain_id = _put(w, "ab.txt", b"p")
    _put(w, "a\tb.txt", b"over", expires_at=past)
    s = _session(w, w.ada, monkeypatch)
    assert s.stat("/Papers/a\tb.txt") == s.remove("/Papers/a\tb.txt") == GONE
    assert s.rename("/Papers/a\tb.txt", "/Papers/c.txt") == GONE
    assert _files(w)["ab.txt"] == (plain_id, b"p")


def test_folders_are_told_apart_in_the_same_way(place, monkeypatch):  # noqa: F811
    """Mutations: a folder on the way looked for without the character alone; the folder that is renamed: caught."""
    w = place
    plain, odd = _folder(w, "ab"), _folder_from_before(w, "a\tb")
    _put(w, "plain.txt", b"1", folder=plain)
    inside = _put(w, "odd.txt", b"22", folder=odd)
    s = _session(w, w.ada, monkeypatch)
    assert [a.filename for a in s.list_folder("/Papers/a\tb")] == ["odd.txt"]
    assert [a.filename for a in s.list_folder("/Papers/ab")] == ["plain.txt"]
    assert s.stat("/Papers/a\tb/odd.txt").st_size == 2
    assert s.rename("/Papers/a\tb", "/Papers/moved") == OK
    assert _folders(w) == {"ab": plain, "moved": odd}
    odd = _folder_from_before(w, "a\tb")
    assert s.rmdir("/Papers/a\tb") == OK
    assert set(_folders(w)) == {"ab", "moved"} and set(_files(w)) == {"plain.txt", "odd.txt"}
    assert _files(w)["odd.txt"][0] == inside


def test_a_folder_made_under_such_a_name_is_found_by_it(place, monkeypatch):  # noqa: F811
    """A program that made ``Plans<CR>``, which is kept as ``Plans``, goes on in it by the name it gave. Mutations: a
    folder on the way, or one that is renamed, looked for only as it was asked: not found, caught."""
    w = place
    s = _session(w, w.ada, monkeypatch)
    assert s.mkdir("/Papers/Plans\r", None) == OK
    plans = _folders(w)["Plans"]
    _put(w, "one.txt", b"1", folder=plans)
    assert [a.filename for a in s.list_folder("/Papers/Plans\r")] == ["one.txt"]
    assert s.stat("/Papers/Plans\r/one.txt").st_size == 1
    assert s.rename("/Papers/Plans\r", "/Papers/Later") == OK
    assert _folders(w) == {"Later": plans}


def test_a_file_asked_for_is_not_taken_for_a_folder_nor_a_folder_for_a_file(place, monkeypatch):  # noqa: F811
    """``rm`` in some programs tries a file first and a folder second. Mutations: only the files, or only the folders,
    looked at for the name as asked: the file ``ab`` removed for the folder, the folder shown for the file: caught."""
    w = place
    _folder_from_before(w, "a\tb")
    kept = _put(w, "ab", b"p")
    s = _session(w, w.ada, monkeypatch)
    assert s.remove("/Papers/a\tb") == GONE and s.open("/Papers/a\tb", os.O_RDONLY, None) == GONE
    assert s.rename("/Papers/a\tb", "/Papers/moved") == OK
    assert _files(w) == {"ab": (kept, b"p")} and set(_folders(w)) == {"moved"}
    plans, odd = _folder(w, "Plans"), _put(w, "Pl\tans", b"a file")
    assert s.stat("/Papers/Pl\tans").st_size == 6
    assert s.rmdir("/Papers/Pl\tans") == GONE
    assert _folders(w)["Plans"] == plans and _files(w)["Pl\tans"][0] == odd


def test_a_write_over_it_and_a_rename_onto_it_replace_that_one(place, both, monkeypatch):  # noqa: F811
    """The other file was written over, and the one that was meant stayed as it was. Mutations: the name of a write, of
    a rename's target over SFTP, or in the service, without the character alone: caught."""
    w = place
    plain_id, odd_id = both("ab.txt", "a\tb.txt")
    new = _put(w, "a.partial", b"new")
    s = _session(w, w.ada, monkeypatch)
    assert s.rename("/Papers/a.partial", "/Papers/a\tb.txt") == paramiko.SFTP_FAILURE, "a plain rename never replaces"
    assert s.posix_rename("/Papers/a.partial", "/Papers/a\tb.txt") == OK
    assert _files(w) == {"ab.txt": (plain_id, b"p"), "a\tb.txt": (new, b"new")}
    assert s.audited[-1][2]["replaced"] == str(odd_id)
    written = []

    def opened(**how):
        written.append(how["filename"])
        raise RuntimeError("far enough")
    opened.RECORD_SIZE = 1
    monkeypatch.setattr(sftp, "_StreamingUpload", opened)
    monkeypatch.setattr(upload_marker, "place", lambda *a, **k: (upload_marker.SKIPPED, None))
    for name in ("a\tb.txt", "ab.txt", "n\tew.txt"):
        s.open(f"/Papers/{name}", os.O_WRONLY | os.O_CREAT, paramiko.SFTPAttributes())
    assert written == ["a\tb.txt", "ab.txt", "new.txt"], "and a new name still loses the character"


def test_a_rename_onto_the_name_a_file_was_put_under_replaces_it(place, monkeypatch):  # noqa: F811
    """No other file is meant: a Mac's ``Icon<CR>`` is kept as ``Icon``, and is saved anew under the name it was given.
    One that leaves nothing, or "..", replaces nothing. Mutation: the target looked for only as asked: caught."""
    w = place
    _put(w, "Icon", b"old")
    new = _put(w, "Icon.tmp", b"new")
    s = _session(w, w.ada, monkeypatch)
    assert s.posix_rename("/Papers/Icon.tmp", "/Papers/Icon\r") == OK and _files(w) == {"Icon": (new, b"new")}
    for name in (".\x01.", "\x01", " \x01"):
        assert s.posix_rename("/Papers/Icon", f"/Papers/{name}") == paramiko.SFTP_FAILURE
    assert _files(w) == {"Icon": (new, b"new")}


# --------------------------------------------------------------------------------------------------------- on the web

def test_a_rename_on_the_web_to_a_name_that_is_there_is_refused(place, both):  # noqa: F811
    w = place
    plain_id, odd_id = both("ab.txt", "a\tb.txt")
    third = _put(w, "third.txt", b"3")
    for name in ("a\tb.txt", "ab.txt"):
        with pytest.raises(ValueError, match="already exists in this location"):
            _rename(w, third, name)
    _rename(w, odd_id, "c\td.txt")
    assert _files(w) == {"ab.txt": (plain_id, b"p"), "cd.txt": (odd_id, b"the one asked for"),
                         "third.txt": (third, b"3")}


@pytest.mark.parametrize("door", ["multipart", "resumable"])
def test_an_upload_of_it_again_replaces_that_one(place, both, monkeypatch, door):  # noqa: F811
    """A program that keeps a folder in step sends the file again under the name it has. The direct upload replaced it
    in 0.40.0; the one in pieces replaced the other file. Mutation: either door without the look: caught."""
    w = place
    plain_id, odd_id = both("ab.txt", "a\tb.txt")
    if door == "multipart":
        _multipart(w, monkeypatch, w.ada, w.vault, 5, "a\tb.txt")
        now = _files(w)
        assert set(now) == {"ab.txt", "a\tb.txt"} and now["ab.txt"] == (plain_id, b"p")
        assert now["a\tb.txt"][0] != odd_id
        return
    for name, meant in (("a\tb.txt", "a\tb.txt"), ("ab.txt", "ab.txt"), ("n\tew.txt", "new.txt")):
        started = _resumable_start(w, w.ada, w.vault, 5, name)
        with w.factory() as db:
            session = db.get(m.ChunkedUploadSession, vs.uuid.UUID(str(started["session_id"])))
            assert session.name_bi == name_blind_index(w.vault, meant)


def test_a_file_is_moved_with_its_name_and_only_its_own_folder_counts(place, both):  # noqa: F811
    """A move and a copy take the name from the file's row, as it is, and look for that. Mutation: the folder left out
    of the look, or the vault: caught."""
    w = place
    here = _folder(w, "inside")
    plain_id, odd_id = _put(w, "ab.txt", b"p", folder=here), _put(w, "a\tb.txt", b"moved")
    with w.factory() as db:
        ada = db.get(m.User, w.ada)
        service = vs.VaultService(db, PermissionService(db))
        other = service.create_vault(name="Other", owner=ada).id
        assert vs.name_as_kept(db, w.vault, None, "a\tb.txt") == "a\tb.txt"
        assert vs.name_as_kept(db, w.vault, here, "a\tb.txt") == "ab.txt", "in another folder it is not there"
        assert vs.name_as_kept(db, other, None, "a\tb.txt") == "ab.txt", "nor in another vault"
        service.move_file(odd_id, ada, w.vault, here)
        assert vs.name_as_kept(db, w.vault, here, "a\tb.txt") == "a\tb.txt"
    assert _files(w) == {"ab.txt": (plain_id, b"p"), "a\tb.txt": (odd_id, b"moved")}
