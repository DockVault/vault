"""What replacing a file leaves behind, and what it must not take, on a real PostgreSQL (docker).

A program that saves a file over SFTP renames its new one onto the old one's name. It looks at the file that has the
name, and asks whether it may be deleted, before it holds the vault. Whatever has the name by then and is not that file
stays.
"""
import contextlib
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chunked_finish_cancelled_pg import signed_in  # noqa: E402,F401
from test_deleting_an_account_in_a_case_pg import pg_url  # noqa: E402,F401
from test_replacing_a_file_by_its_routes_pg import web  # noqa: E402,F401
from test_replacing_a_file_pg import _files, _rename, _stored  # noqa: E402
from test_upload_link_finish_pg import _session, world  # noqa: E402,F401
from app.core import models as m  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.sftp import sftp_server as sftp  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def counted(monkeypatch):
    """The deleted files the warning about many of them was told of, one entry a call."""
    from app.services import security_monitor
    told = []
    monkeypatch.setattr(security_monitor, "get_security_monitor", lambda db: SimpleNamespace(
        record_file_deletion=lambda who, vault, file_count=1: told.append(file_count)))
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
    assert (program.logged, counted) == ([], [])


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


def test_the_file_looked_at_went_and_its_name_is_free(signed_in, program, monkeypatch):  # noqa: F811
    w = signed_in
    old, new = _stored(w), _stored(w, "plan.partial", b"the program's")
    _between(monkeypatch, lambda: _rename(w, old, "kept.txt"))
    assert program.posix_rename(program.at("plan.partial"), program.at("plan.txt")) == sftp.paramiko.SFTP_OK
    assert _files(w) == {old: ("kept.txt", b"the old one"), new: ("plan.txt", b"the program's")}


def test_the_file_looked_at_is_replaced(signed_in, program, counted):  # noqa: F811
    w = signed_in
    old, new = _stored(w), _stored(w, "plan.partial", b"the program's")
    assert program.posix_rename(program.at("plan.partial"), program.at("plan.txt")) == sftp.paramiko.SFTP_OK
    assert _files(w) == {new: ("plan.txt", b"the program's")}
    assert program.logged == [("file_rename", new, {"vault_id": str(w.vault), "via": "sftp", "replaced": old})]
    assert counted == [1]
