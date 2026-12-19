"""The vault of an upload link that has ended goes, with the link, as soon as nothing is left in it
(app/core/emptied_link_vaults.py), where what links receive is kept after they end (receiver_keep_days_after_close:
the personal profile's preset).

Each way a vault is emptied or a link ends with nothing in its vault, through the real routes: revoking a link whose
vault holds nothing (its owner's and the administration's), Move to my vault taking the last file of an ended link,
its owner deleting the last file or the folder that holds it, moving the last file to another vault, and the expiry
sweep deleting the last file past its deadline, which deletes the vault in the same run. The vault goes as every vault
does (its rows, its storage grant, its directory) with the link's row, recorded in one vault_deleted audit row. Kept:
a live link's vault, a paused one's, empty or not; a vault with an upload in progress; a vault a legal hold keeps
anything of; and any link's vault where nothing is kept after a link ends (the standard profile's default).

Offline, on a real database (tests/test_account_limits_enforcement.py's people); tests/
test_emptied_upload_link_vaults_pg.py runs the deletion against a file stored at the same moment on PostgreSQL. The
count of a person's vaults, which no link's vault joins under the personal profile: tests/
test_account_limits_enforcement.py.
"""
import contextlib
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from test_account_limits_enforcement import (  # noqa: F401
    KIB, _create_link, _end_link, _own, _personal_links, _raw, _receiver_tag, _request, _revoke, _rows, _settings,
    _store, api, m, people, world)
from test_host_accounts import _insert
from test_upload_link_move_to_main_vault import _folder, _main, _move, _put

from app.core import emptied_link_vaults, file_expiry, kept_tables

pytestmark = pytest.mark.unit

GONE = emptied_link_vaults.REASON


@pytest.fixture
def mia(people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """mia under the personal profile with upload links on and her main vault made, a bearer token read as her
    account, no wait for a transfer slot, and ada, an administrator."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    monkeypatch.setattr(api, "_user_for_token", lambda token, db: db.get(m.User, uuid.UUID(token)))

    async def _no_wait(db, *, account=None):
        db.rollback()
        return None
    # The transfer slot of a move to another vault is the admission's own business
    # (tests/test_copies_admitted_on_the_transfer_ceiling.py).
    monkeypatch.setattr(api, "_admitted_holding_no_connection", _no_wait)
    main = _main(people.w, people.mia)
    assert main["available"] is True, main
    return SimpleNamespace(w=people.w, id=people.mia, ada=people.ada, tag=tag, main=uuid.UUID(main["vault_id"]))


def _link(p):
    """An upload link of mia's, through its route: (its id, its vault's id)."""
    made = _create_link(p.w, p.id, p.tag)
    return uuid.UUID(made["id"]), _rows(p.w, "receivers", id=uuid.UUID(made["id"]))[0]["vault_id"]


def _exists(p, link_id, vault_id) -> dict:
    return {"link": bool(_rows(p.w, "receivers", id=link_id)), "vault": bool(_rows(p.w, "vaults", id=vault_id))}


def _went(p, link_id, vault_id, by=None):
    """The vault went as every vault goes, with the link: its rows, its grants, its files' rows, its directory; one
    vault_deleted audit row says why, naming the link."""
    assert _exists(p, link_id, vault_id) == {"link": False, "vault": False}
    for table in ("vault_storage_grants", "files", "folders", "vault_members"):
        assert _rows(p.w, table, vault_id=vault_id) == [], table
    assert not (p.w.storage / str(vault_id)).exists(), "its directory is left"
    (row,) = [r for r in _rows(p.w, "audit_logs", action="vault_deleted") if r["resource_id"] == str(vault_id)]
    assert row["status"] == "success" and row["details"]["receiver_id"] == str(link_id), row
    assert row["details"]["reason"] == GONE and row["user_id"] == by, row


def _kept(p, link_id, vault_id):
    assert _exists(p, link_id, vault_id) == {"link": True, "vault": True}
    assert not [r for r in _rows(p.w, "audit_logs", action="vault_deleted") if r["resource_id"] == str(vault_id)]


def _admin_revoke(p, link_id):
    with p.w.factory() as db:
        return run_coroutine(_raw(api.admin_revoke_receiver)(receiver_id=link_id, request=_request(),
                                                             current_user=db.get(m.User, p.ada), db=db))


def _delete_file(p, vault_id, file_id):
    with p.w.factory() as db:
        return run_coroutine(_raw(api.delete_file)(vault_id=uuid.UUID(str(vault_id)), file_id=uuid.UUID(str(file_id)),
                                                   request=_request(), current_user=db.get(m.User, p.id), db=db,
                                                   x_vault_password=None))


def _delete_folder(p, vault_id, folder_id):
    with p.w.factory() as db:
        return run_coroutine(_raw(api.delete_folder)(vault_id=uuid.UUID(str(vault_id)),
                                                     folder_id=uuid.UUID(str(folder_id)), request=_request(),
                                                     current_user=db.get(m.User, p.id), db=db, x_vault_password=None))


def _move_file(p, vault_id, file_id, dest):
    request = _request()
    request.headers = {"authorization": f"Bearer {p.id}"}
    with p.w.factory() as db:
        return run_coroutine(_raw(api.move_file_endpoint)(
            vault_id=uuid.UUID(str(vault_id)), file_id=uuid.UUID(str(file_id)),
            body=api.ItemMoveCopy(dest_vault_id=dest), request=request, current_user=db.get(m.User, p.id), db=db,
            x_vault_password=None, x_dest_vault_password=None, x_file_password=None))


def _sweep(p, monkeypatch):
    """One run of the expiry sweep (file_expiry.sweep_once), its sessions on this database."""
    import app.core.database as database

    @contextlib.contextmanager
    def _context():
        db = p.w.factory()
        try:
            yield db
            db.commit()
        finally:
            db.close()
    monkeypatch.setattr(database, "get_db_context", _context)
    monkeypatch.setattr(file_expiry, "enforcement_enabled", lambda: True)
    return file_expiry.sweep_once()


def _past_its_deadline(p, file_id):
    files = p.w.md.tables["files"]
    with p.w.engine.begin() as c:
        c.execute(files.update().where(files.c.id == file_id).values(expires_at=datetime.utcnow() - timedelta(hours=1)))


# --------------------------------------------------------------------------- ending a link with nothing in its vault

@pytest.mark.parametrize("by", ["owner", "administration"])
def test_revoking_a_link_whose_vault_holds_nothing_deletes_the_vault_and_the_link(mia, by):
    link, vault = _link(mia)
    answer = _revoke(mia.w, mia.id, link) if by == "owner" else _admin_revoke(mia, link)
    assert answer == {"ok": True, "id": str(link), "revoked": True, "vault_deleted": True}, answer
    _went(mia, link, vault, by=mia.id if by == "owner" else mia.ada)
    revoked = "receiver_revoke" if by == "owner" else "receiver_admin_revoke"
    assert [r["resource_id"] for r in _rows(mia.w, "audit_logs", action=revoked)] == [str(link)]


def test_revoking_a_link_whose_vault_holds_a_file_keeps_both_until_the_file_goes(mia):
    link, vault = _link(mia)
    held = _store(mia.w, vault, mia.id, KIB)
    assert _revoke(mia.w, mia.id, link)["vault_deleted"] is False
    _kept(mia, link, vault)
    answer = _delete_file(mia, vault, held)
    assert answer["vault_deleted"] is True and answer["message"].endswith("deleted successfully"), answer
    _went(mia, link, vault, by=mia.id)


@pytest.mark.parametrize("how", ["expired", "used up"])
def test_a_link_that_ended_on_its_own_with_nothing_in_its_vault_goes_at_the_sweeps_next_run(mia, monkeypatch, how):
    """Nothing asks when time or its senders end a link: the sweep's next run deletes its vault, with the link."""
    link, vault = _link(mia)
    _end_link(mia.w, mia.id, {"id": str(link)}, how)
    _kept(mia, link, vault)
    assert _sweep(mia, monkeypatch) == 0, "no file was due"
    _went(mia, link, vault, by=None)


# --------------------------------------------------------------------------- the last file going

def test_deleting_the_folder_that_holds_the_last_file_deletes_the_vault(mia):
    link, vault = _link(mia)
    folder = _folder(mia, vault, "Scans")
    _put(mia, vault, "scan.pdf", b"s" * KIB, folder=folder)
    _revoke(mia.w, mia.id, link)
    answer = _delete_folder(mia, vault, folder)
    assert answer == {"message": 'Folder "Scans" deleted', "vault_deleted": True}, answer
    _went(mia, link, vault, by=mia.id)


def test_deleting_a_file_while_another_stays_keeps_the_vault_and_says_nothing_of_it(mia):
    link, vault = _link(mia)
    first, _second = (_store(mia.w, vault, mia.id, KIB) for _ in range(2))
    _revoke(mia.w, mia.id, link)
    answer = _delete_file(mia, vault, first)
    assert "vault_deleted" not in answer, answer
    _kept(mia, link, vault)


def test_moving_the_last_file_to_another_vault_deletes_the_vault_it_left(mia):
    link, vault = _link(mia)
    last = _store(mia.w, vault, mia.id, KIB)
    _revoke(mia.w, mia.id, link)
    answer = _move_file(mia, vault, last, mia.main)
    assert answer["message"] == "File moved" and answer["source_vault_deleted"] is True, answer
    _went(mia, link, vault, by=mia.id)
    assert _rows(mia.w, "files", id=uuid.UUID(answer["id"]))[0]["vault_id"] == mia.main


def test_move_to_my_vault_on_an_ended_link_deletes_its_vault_and_on_a_live_one_keeps_it(mia):
    ended, ended_vault = _link(mia)
    _store(mia.w, ended_vault, mia.id, KIB)
    _revoke(mia.w, mia.id, ended)
    live, live_vault = _link(mia)
    _store(mia.w, live_vault, mia.id, KIB)
    answer = _move(mia, ended)
    assert answer["moved_count"] == 1 and answer["vault_deleted"] is True and answer["status"] == "revoked", answer
    _went(mia, ended, ended_vault, by=mia.id)
    answer = _move(mia, live)
    assert answer["moved_count"] == 1 and answer["vault_deleted"] is False and answer["status"] == "active", answer
    _kept(mia, live, live_vault)


def test_a_move_that_leaves_a_file_behind_keeps_the_ended_links_vault(mia):
    """mia's file size is lowered below one file: the other moves, that one stays, and so does the vault."""
    link, vault = _link(mia)
    _store(mia.w, vault, mia.id, KIB)
    _store(mia.w, vault, mia.id, 12 * KIB)
    _revoke(mia.w, mia.id, link)
    _own(mia.w, mia.id, file_size_limit_bytes=8 * KIB)
    answer = _move(mia, link)
    assert (answer["moved_count"], answer["not_moved_count"], answer["vault_deleted"]) == (1, 1, False), answer
    _kept(mia, link, vault)


def test_the_sweep_that_deletes_the_last_file_deletes_the_vault_in_the_same_run(mia, monkeypatch):
    link, vault = _link(mia)
    last = _store(mia.w, vault, mia.id, KIB)
    _revoke(mia.w, mia.id, link)
    _past_its_deadline(mia, last)
    assert _sweep(mia, monkeypatch) == 1
    _went(mia, link, vault, by=None)
    assert [r["resource_id"] for r in _rows(mia.w, "audit_logs", action="file_expired")] == [str(last)]


# --------------------------------------------------------------------------- what stays

def test_a_live_or_paused_links_vault_with_nothing_in_it_stays(mia, monkeypatch):
    live, live_vault = _link(mia)
    paused, paused_vault = _link(mia)
    _end_link(mia.w, mia.id, {"id": str(paused)}, "paused")
    assert _sweep(mia, monkeypatch) == 0
    _kept(mia, live, live_vault)
    _kept(mia, paused, paused_vault)
    with mia.w.factory() as db:
        assert emptied_link_vaults.remove_if_emptied(db, live) is False
        assert emptied_link_vaults.remove_if_emptied(db, paused) is False
    _kept(mia, live, live_vault)


def test_a_vault_with_an_upload_in_progress_stays_until_it_ends(mia, monkeypatch):
    link, vault = _link(mia)
    session = _insert(mia.w, "chunked_upload_sessions", vault_id=vault, user_id=mia.id, total_size=KIB,
                      total_chunks=1, status="active", expires_at=datetime.utcnow() + timedelta(hours=1))
    assert _revoke(mia.w, mia.id, link)["vault_deleted"] is False
    _sweep(mia, monkeypatch)
    _kept(mia, link, vault)
    table = mia.w.md.tables["chunked_upload_sessions"]
    with mia.w.engine.begin() as c:
        c.execute(table.update().where(table.c.id == session).values(status="failed"))
    _sweep(mia, monkeypatch)
    _went(mia, link, vault, by=None)


def test_a_vault_a_legal_hold_keeps_stays(mia, monkeypatch):
    """A hold on the vault (kept_tables.vault_keeps; the legal-hold tables are PostgreSQL's alone): neither ending its
    empty link nor the sweep deletes it."""
    link, vault = _link(mia)
    monkeypatch.setattr(kept_tables, "vault_keeps", lambda db, vault_id: str(vault_id) == str(vault))
    assert _revoke(mia.w, mia.id, link)["vault_deleted"] is False
    assert _sweep(mia, monkeypatch) == 0
    _kept(mia, link, vault)


@pytest.mark.parametrize("kept_days", [None, 7])
def test_on_the_standard_profile_only_an_administrators_days_kept_delete_an_emptied_vault(
        people, monkeypatch, kept_days):  # noqa: F811 -- the fixture imported above
    """Without receiver_keep_days_after_close (the standard profile's default) an ended link's vault stays until its
    owner deletes it, as before; set by an administrator, the same rule as the personal preset."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True, receiver_keep_days_after_close=kept_days)
    tag = _receiver_tag(people.w)
    p = SimpleNamespace(w=people.w, id=people.mia, tag=tag)
    link, vault = _link(p)
    assert _revoke(people.w, people.mia, link)["vault_deleted"] is bool(kept_days)
    if kept_days:
        _went(p, link, vault, by=people.mia)
    else:
        _kept(p, link, vault)
        assert _sweep(p, monkeypatch) == 0
        _kept(p, link, vault)
