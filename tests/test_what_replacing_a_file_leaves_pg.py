"""What replacing a file leaves behind, and what it must not take, on a real PostgreSQL (docker).

A program that saves a file over SFTP renames its new one onto the old one's name. It looks at the file that has the
name, and asks whether it may be deleted, before it holds the vault. Whatever has the name by then and is not that file
stays.

Whichever way a file is replaced, the activity log's row of the write names the one that went. It counts for the warning
about many deleted files where the person named it: a write that only meets its own old name is how a file is saved.
"""
import contextlib
import os
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chunked_finish_cancelled_pg import signed_in  # noqa: E402,F401
from test_deleting_an_account_in_a_case_pg import pg_url  # noqa: E402,F401
from test_replacing_a_file_by_its_routes_pg import _ask, _in_the_way, _send, web  # noqa: E402,F401
from test_replacing_a_file_pg import _files, _finish, _open, _rename, _stored  # noqa: E402
from test_upload_link_finish_pg import _session, world  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.sftp import sftp_server as sftp  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def counted(signed_in, monkeypatch):  # noqa: F811
    """What the warning about many deleted files was told, one entry a call: (who, which vault, how many)."""
    from app.services import security_monitor
    told = []

    def record(who, vault, file_count=1):
        with signed_in.engine.begin() as other:          # the write holds the vault from nobody by now
            other.execute(text("SELECT 1 FROM vaults WHERE id = :v FOR UPDATE NOWAIT"), {"v": vault})
        told.append((who, vault, file_count))
    monkeypatch.setattr(security_monitor, "get_security_monitor",
                        lambda db: SimpleNamespace(record_file_deletion=record))
    return told


@pytest.fixture
def program(signed_in, monkeypatch, counted):  # noqa: F811
    """The owner's SFTP program. ``at(name)``: a path in the vault; ``logged``: what it wrote into the activity log."""
    @contextlib.contextmanager
    def session():
        with contextlib.closing(_session(signed_in)) as db:
            yield db
            db.commit()
    monkeypatch.setattr(sftp, "get_db_context", session)
    w = signed_in
    its = sftp.SFTPServerInterface(server=SimpleNamespace(
        user_id=w.owner, user=None, session_token="t", client_address="192.0.2.7"))
    its._sftp_server = SimpleNamespace(_pending_status_desc=None)
    its._check_session_valid = lambda: True
    its._load_principal = lambda db: db.get(m.User, w.owner)
    its._vault_password_proven = lambda *a: True
    its.logged = []
    its._audit = lambda user, action, rid, details, status="success": its.logged.append((action, rid, details))
    with session() as db:
        name = db.get(m.Vault, w.vault).name
    its.at = lambda file: f"/{name}/{file}"
    return its


def _between(monkeypatch, does):
    """``does`` runs once, when the rename has looked and does not hold the vault yet."""
    real, left = vs.VaultService.rename_file, [does]

    def reached(self, *a, **k):
        if left:
            left.pop()()
        return real(self, *a, **k)
    monkeypatch.setattr(vs.VaultService, "rename_file", reached)


@pytest.mark.parametrize("limited", [False, True])
def test_a_file_the_rename_did_not_look_at_stays(signed_in, program, counted, monkeypatch, limited):  # noqa: F811
    """A colleague's file took the old one's place in between. A credential for the two files alone reaches no third.
    Mutation: whatever has the name goes: the colleague's file is lost, and the log names one that had gone before."""
    w = signed_in
    old, new = _stored(w), _stored(w, "plan.partial", b"the program's")
    if limited:
        for look in ("_scope_ok_file", "_scope_ok_item"):
            monkeypatch.setattr(program, look, lambda db, user, vault, fid: str(fid) in (old, new))
    theirs = []
    _between(monkeypatch, lambda: theirs.append(_stored(w, data=b"a colleague's", replaces=[old])))
    assert program.posix_rename(program.at("plan.partial"), program.at("plan.txt")) == sftp.paramiko.SFTP_FAILURE
    assert "already exists" in program._sftp_server._pending_status_desc
    assert _files(w) == {theirs[0]: ("plan.txt", b"a colleague's"), new: ("plan.partial", b"the program's")}
    assert program.logged == []
    assert counted == [(str(w.owner), str(w.vault), 1)], "the one the colleague chose to replace"


def _a_folder(w, name):
    db = _session(w)
    try:
        vs.VaultService(db, vs.PermissionService(db)).create_folder(w.vault, name, db.get(m.User, w.owner))
    finally:
        db.close()


def test_the_file_looked_at_went_and_a_folder_has_its_name(signed_in, program, monkeypatch):  # noqa: F811
    """Mutation: the rename still taken for one that replaces: a file and a folder of one name, on one path."""
    w = signed_in
    old, new = _stored(w), _stored(w, "plan.partial", b"the program's")

    def goes():
        _rename(w, old, "kept.txt")
        _a_folder(w, "plan.txt")
    _between(monkeypatch, goes)
    assert program.posix_rename(program.at("plan.partial"), program.at("plan.txt")) == sftp.paramiko.SFTP_FAILURE
    assert _files(w) == {old: ("kept.txt", b"the old one"), new: ("plan.partial", b"the program's")}


def test_the_file_looked_at_went_and_its_name_is_free(signed_in, program, counted, monkeypatch):  # noqa: F811
    """Mutation: the log and the count go by the look: a file is said to be replaced that is still there."""
    w = signed_in
    old, new = _stored(w), _stored(w, "plan.partial", b"the program's")
    _between(monkeypatch, lambda: _rename(w, old, "kept.txt"))
    assert program.posix_rename(program.at("plan.partial"), program.at("plan.txt")) == sftp.paramiko.SFTP_OK
    assert _files(w) == {old: ("kept.txt", b"the old one"), new: ("plan.txt", b"the program's")}
    assert program.logged == [("file_rename", new, {"vault_id": str(w.vault), "via": "sftp"})] and counted == []


def test_the_file_looked_at_is_replaced(signed_in, program, counted):  # noqa: F811
    w = signed_in
    old, new = _stored(w), _stored(w, "plan.partial", b"the program's")
    assert program.posix_rename(program.at("plan.partial"), program.at("plan.txt")) == sftp.paramiko.SFTP_OK
    assert _files(w) == {new: ("plan.txt", b"the program's")}
    assert program.logged == [("file_rename", new, {"vault_id": str(w.vault), "via": "sftp", "replaced": old})]
    assert counted == [(str(w.owner), str(w.vault), 1)]


@pytest.mark.parametrize("as_it_comes", [True, False])
def test_a_program_that_writes_over_a_file(signed_in, program, counted, monkeypatch, tmp_path,  # noqa: F811
                                           as_it_comes):
    """Stored as it comes, and from a temporary file (SFTP_STREAMING_UPLOAD). Mutation: either says nothing of the old
    file, or counts it: a folder kept in step would warn at every run."""
    w = signed_in
    monkeypatch.setattr(sftp.settings, "sftp_streaming_upload", as_it_comes)
    monkeypatch.setattr(sftp, "_SFTP_TMP_DIR", tmp_path / "up")
    old = _stored(w)
    handle = program.open(program.at("plan.txt"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, sftp.paramiko.SFTPAttributes())
    assert (handle.stream is not None) is as_it_comes
    assert handle.write(0, b"the program's") == sftp.paramiko.SFTP_OK
    handle.close()
    (new, stored), = _files(w).items()
    assert stored == ("plan.txt", b"the program's") and new != old
    assert program.logged == [("file_upload", new, {
        "vault_id": str(w.vault), "file_name": "plan.txt", "via": "sftp", "replaced": old})]
    assert counted == []


# --------------------------------------------------------------------------------------------------- on the web
WAYS = ("finish", "in one request", "copy", "move")
ACTIONS = {"copy": "file_copy", "move": "file_move"}


def _standing(w, monkeypatch, way):
    """A file that has the name where the write goes, and the write: ``write(**said)`` answers its new id, or the
    refusal."""
    if way in ACTIONS:
        mine, there = _in_the_way(w, monkeypatch)
        return there, lambda **said: _new_id(_ask(w, monkeypatch, way, mine, **said))
    old = _stored(w)
    if way == "finish":
        return old, lambda **said: _new_id(_finish(w, _open(w), **said))
    return old, lambda **said: _new_id(_send(w, **{k: v if v == "none" else ",".join(v) for k, v in said.items()}))


def _new_id(answer):
    if isinstance(answer, api.HTTPException):
        return answer
    return answer["files"][0]["id"] if "files" in answer else answer["id"]


def _rows(w):
    """What the activity log has of the files so far: [(action, details)]."""
    with w.engine.connect() as c:
        return [tuple(row) for row in c.execute(text(
            "SELECT action, details FROM audit_logs WHERE action LIKE 'file%' ORDER BY timestamp"))]


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize("way", WAYS)
def test_the_log_names_the_file_that_went(web, counted, monkeypatch, way, named):
    """One row, that of the write. Mutations: the row says nothing of it; a write that named no file counted, or
    one that did not; counted for somebody else, or for the vault it came from; counted while the write still
    holds the vault."""
    w = web
    old, write = _standing(w, monkeypatch, way)
    before = len(_rows(w))
    new = write(**({"replaces": [old]} if named else {"replace_same_name": True} if way in ACTIONS else {}))
    assert old not in {**_files(w), **_files(w, w.there)}
    (action, details), = _rows(w)[before:]
    assert (action, details["replaced"]) == (ACTIONS.get(way, "file_upload"), old) and new != old
    assert counted == ([(str(w.owner), str(w.there if way in ACTIONS else w.vault), 1)] if named else [])


@pytest.mark.parametrize("way", WAYS)
def test_a_refused_write_names_nothing(web, counted, monkeypatch, way):
    w = web
    old, write = _standing(w, monkeypatch, way)
    before = _rows(w)
    assert write(replaces="none").status_code == 409
    assert old in {**_files(w), **_files(w, w.there)}
    assert not [details for _, details in _rows(w)[len(before):] if "replaced" in details] and counted == []


def test_a_write_that_replaced_nothing_says_nothing_of_it(web, counted):
    """The file that was named had gone. Mutation: what was named is logged, not what went."""
    w = web
    assert _finish(w, _open(w), replaces=[str(uuid.uuid4())])["id"]
    assert "replaced" not in _rows(w)[-1][1] and counted == []


def test_an_expired_file_a_write_takes_away_is_named_too(web, counted):
    """It is in no list, but it was there until this write. Nobody chose to replace it, so it does not count."""
    w = web
    old = _stored(w)
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET expire_files_after_days = 1 WHERE id = :v"), {"v": w.vault})
        c.execute(text("UPDATE files SET expires_at = now() - interval '1 day' WHERE id = :i"), {"i": old})
    _stored(w, data=b"the new one")
    assert [name for name, _ in _files(w).values()] == ["plan.txt"]
    assert _rows(w)[-1][1]["replaced"] == old and counted == []


def test_shares_and_links_of_the_old_file_end(web):
    """As the window that offers to replace it says. When they move over to the new file one day, that sentence goes."""
    w = web
    old = _stored(w)
    db = _session(w)
    try:
        tag = m.ShareTag(name="t", color="blue")
        db.add(tag)
        db.flush()
        at = dict(vault_id=w.vault, target_type="file", target_file_id=uuid.UUID(old))
        ends = datetime.utcnow() + timedelta(days=1)
        db.add_all([m.Share(creator_id=w.owner, tag_id=tag.id, claim_audience="users", expires_at=ends, **at),
                    m.PublicLink(owner_id=w.owner, token_hash="0" * 64, token_len=22, **at)])
        db.commit()
        _stored(w, data=b"the new one", replaces=[old])
        assert (db.query(m.Share).count(), db.query(m.PublicLink).count()) == (0, 0)
    finally:
        db.close()


@pytest.mark.parametrize("way", WAYS)
def test_a_warning_that_fails_fails_no_write(web, monkeypatch, way):
    """Mutation: its error let through: the file is stored, and the person is told that it is not."""
    from app.services import security_monitor

    def broken(db):
        raise RuntimeError("no monitor")
    w = web
    old, write = _standing(w, monkeypatch, way)
    monkeypatch.setattr(security_monitor, "get_security_monitor", broken)
    assert write(replaces=[old]) in {**_files(w), **_files(w, w.there)}


@pytest.mark.parametrize("way", WAYS)
def test_an_alert_that_cannot_be_written_fails_no_write(web, monkeypatch, way):
    """The database refused it, and the request goes on with the same session. Mutation: not rolled back: a move is
    answered as failed that was done; the server's log silent about it."""
    from app.core import safe_log
    from app.services.security_monitor import SecurityMonitor
    w, tried, said = web, [], []
    old, write = _standing(w, monkeypatch, way)

    def refused(self, **alert):
        tried.append(alert["event_type"])
        self.db.execute(text("SELECT 1 / 0"))
    monkeypatch.setattr(SecurityMonitor, "_windowed_count", lambda *a, **k: 1000)
    monkeypatch.setattr(SecurityMonitor, "_raise_alert", refused)
    monkeypatch.setattr(safe_log, "safe_event", lambda code, *a, **k: said.append(code))
    assert write(replaces=[old]) in {**_files(w), **_files(w, w.there)}
    assert tried == ["bulk_file_deletion"] and "bulk-deletion.alert-failed" in said


def test_of_two_that_went_the_one_that_was_named_counts(counted, signed_in):  # noqa: F811
    """An encrypted vault can have two files of one name."""
    one, two = str(uuid.uuid4()), str(uuid.uuid4())
    assert vs.made_way((one, two)) == {"replaced": f"{one}, {two}"} and vs.made_way(()) == {}
    api._count_replaced(None, signed_in.owner, signed_in.vault, (one, two), frozenset({uuid.UUID(two)}))
    assert counted == [(str(signed_in.owner), str(signed_in.vault), 1)]


def test_the_warning_is_true_of_replaced_files_too():
    from app.services.security_monitor import SecurityMonitor
    said = {}
    SecurityMonitor.record_file_deletion(SimpleNamespace(
        _file_deletions=defaultdict(list), _windowed_count=lambda *a, **k: 12, bulk_deletion_window_seconds=60,
        bulk_deletion_threshold=10, _raise_alert=lambda **alert: said.update(alert)), "u", "v", file_count=1)
    assert "12 files deleted or replaced in vault v by user u in 60 seconds" in said["message"]
