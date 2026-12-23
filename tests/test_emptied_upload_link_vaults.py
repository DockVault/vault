"""The vault of an upload link that has ended goes, with the link, as soon as nothing is left in it
(app/core/emptied_link_vaults.py), where what links receive is kept after they end (receiver_keep_days_after_close:
the personal profile's preset).

Each way a vault is emptied or a link ends with nothing in its vault, through the real routes: revoking a link whose
vault holds nothing (its owner's and the administration's), Move to my vault taking the last file of an ended link,
its owner deleting the last file or the folder that holds it, moving the last file to another vault, and the expiry
sweep deleting the last file past its deadline, which deletes the vault in the same run. The vault goes as every vault
does (its rows, its storage grant, its directory) with the link's row, recorded in one vault_deleted audit row. Kept:
a live link's vault, a paused one's, empty or not; a vault with an upload in progress; a vault a legal hold keeps
anything of; a vault a share or a public link reaches, or a device's grant or a temporary credential of its owner's
still in use (another person's, left when their membership ended, keeps nothing); and any link's vault where nothing
is kept after a link ends
(the standard profile's default); the vault of a link never given the days (receivers.keep_days_applied), one that
had ended before they were set among them, whatever its retention, and also when it is revoked afterwards (which
only marks it revoked: it had ended). Where an administrator sets the days on the standard profile, also a vault its
owner gave a folder, a member or a department.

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
    KIB, _create_link, _end_link, _member, _own, _personal_links, _raw, _receiver_tag, _request, _revoke, _rows,
    _settings, _store, api, m, people, world)
from test_host_accounts import _insert
from test_upload_link_move_to_main_vault import _folder, _main, _move, _put
from test_upload_link_personal_defaults import _extend, _make

from app.core import emptied_link_vaults, file_expiry, kept_tables, upload_link_deadlines

pytestmark = pytest.mark.unit

GONE = emptied_link_vaults.REASON


@pytest.fixture
def mia(people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """mia under the personal profile with upload links on and her main vault made, a bearer token read as her
    account, no wait for a transfer slot, ada, an administrator, and owen, another person."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    monkeypatch.setattr(api, "_user_for_token",
                        lambda token, db, let_in_before: db.get(m.User, uuid.UUID(token)))

    async def _no_wait(db, *_whose, **_what):
        db.rollback()
        return None
    # The transfer slot of a move to another vault is the admission's own business
    # (tests/test_copies_admitted_on_the_transfer_ceiling.py).
    monkeypatch.setattr(api, "_admitted_holding_no_connection", _no_wait)
    main = _main(people.w, people.mia)
    assert main["available"] is True, main
    return SimpleNamespace(w=people.w, id=people.mia, ada=people.ada, owen=people.owen, tag=tag,
                           main=uuid.UUID(main["vault_id"]))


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
    request = _request()
    request.headers = {"authorization": f"Bearer {p.id}"}
    with p.w.factory() as db:
        return run_coroutine(_raw(api.delete_folder)(vault_id=uuid.UUID(str(vault_id)),
                                                     folder_id=uuid.UUID(str(folder_id)), request=request,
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
    assert answer == {"ok": True, "id": str(link), "revoked": True, "vault_deleted": True, "ended_now": True}, answer
    _went(mia, link, vault, by=mia.id if by == "owner" else mia.ada)
    revoked = "receiver_revoke" if by == "owner" else "receiver_admin_revoke"
    assert [r["resource_id"] for r in _rows(mia.w, "audit_logs", action=revoked)] == [str(link)]


def test_revoking_a_link_whose_vault_holds_a_file_keeps_both_until_the_file_goes(mia):
    """The answer says the revoke ended the link (ended_now); revoked again, by its owner or an administrator, it
    says it was ended already. Mutation: the answer not saying which, caught."""
    link, vault = _link(mia)
    held = _store(mia.w, vault, mia.id, KIB)
    answer = _revoke(mia.w, mia.id, link)
    assert (answer["vault_deleted"], answer["ended_now"]) == (False, True), answer
    for again in (_revoke(mia.w, mia.id, link), _admin_revoke(mia, link)):
        assert (again["vault_deleted"], again["ended_now"]) == (False, False), again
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


def test_a_vault_kept_at_every_run_does_not_stop_the_sweep_reaching_the_vaults_after_it(mia, monkeypatch):
    """A run asks about a limited number of links (here one): a vault a hold keeps each time it is asked, taken first
    (the oldest link, and the first by id), does not stop the next run from reaching the one after it; the run after
    that comes round to the held one again. Taken from the start at every run, the held vault was asked about every
    time and the other never went."""
    monkeypatch.setattr(emptied_link_vaults, "_last_asked", None)
    held, other = sorted([_link(mia), _link(mia)])
    for link_id, _vault in (held, other):
        _end_link(mia.w, mia.id, {"id": str(link_id)}, "expired")
    _change(mia.w, "receivers", held[0], created_at=datetime.utcnow() - timedelta(days=1))
    monkeypatch.setattr(kept_tables, "vault_keeps", lambda db, vault_id: str(vault_id) == str(held[1]))
    asked, real = [], emptied_link_vaults.remove_if_emptied

    def _remove(db, receiver_id, **kw):
        asked.append(str(receiver_id))
        return real(db, receiver_id, **kw)
    monkeypatch.setattr(emptied_link_vaults, "remove_if_emptied", _remove)
    with mia.w.factory() as db:
        assert [emptied_link_vaults.sweep(db, limit=1) for _ in range(3)] == [0, 1, 0]
    assert asked == [str(held[0]), str(other[0]), str(held[0])], asked
    _kept(mia, *held)
    _went(mia, *other, by=None)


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


# --------------------------------------------------------------------------- what else keeps an emptied vault

def _standard(people, monkeypatch, days=7):  # noqa: F811 -- the fixture imported above
    """mia on the standard profile, upload links on, what links receive kept ``days`` after they end (None: not set)."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True, receiver_keep_days_after_close=days)
    return SimpleNamespace(w=people.w, id=people.mia, owen=people.owen, tag=_receiver_tag(people.w))


def _change(w, table, row_id, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == row_id).values(**values))


def _listed(p, link_id):
    """The link's row in its owner's list (GET /receivers) and in the administration's (GET /admin/receivers), the real
    routes."""
    with p.w.factory() as db:
        own = run_coroutine(_raw(api.list_receivers)(current_user=db.get(m.User, p.id), db=db))
        every = run_coroutine(_raw(api.admin_list_receivers)(current_user=db.get(m.User, p.ada), db=db, page=None))
    return ([r for r in own["receivers"] if r["id"] == str(link_id)][0],
            [r for r in every["receivers"] if r["id"] == str(link_id)][0])


def test_both_lists_say_whether_a_links_vault_goes_once_emptied(people, monkeypatch):  # noqa: F811
    """vault_goes_when_empty, in the owner's list and the administration's: true for a link given the days kept after
    it ends (receivers.keep_days_applied) where they are kept, false for one not given them, and false for every link
    once no days are kept: what an ended link's emptied vault does (the tests above), which the revoke's confirmation
    says (tests/test_revoking_an_upload_link_says_when_its_files_go.py). Mutation: the field left out of a list, or
    the mark not asked, caught."""
    p = _standard(people, monkeypatch)
    p.ada = people.ada
    given, _vault = _link(p)
    not_given, _other = _link(p)
    _change(p.w, "receivers", not_given, keep_days_applied=None)
    for row in _listed(p, given):
        assert (row["vault_goes_when_empty"], row["kept_days_after_close"]) == (True, 7), row
    for row in _listed(p, not_given):
        assert row["vault_goes_when_empty"] is False, row
    _settings(p.w, receiver_keep_days_after_close=None)
    for row in _listed(p, given):
        assert (row["vault_goes_when_empty"], row["kept_days_after_close"]) == (False, None), row


def _drop(w, table, **where):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.delete().where(*[t.c[k] == v for k, v in where.items()]))


def _give(p, vault, given, folder=None):
    """Give the vault ``given`` (a folder, a member, a department, a share or a public link); returns what takes it
    away again (a public link revoked, a share past its expiry)."""
    if given == "folder":
        made = _folder(p, vault, "Kept")
        return lambda: _drop(p.w, "folders", id=made)
    if given == "member":
        _member(p.w, vault, p.owen, write=False)
        return lambda: _drop(p.w, "vault_members", vault_id=vault)
    if given == "department":
        group = _insert(p.w, "groups", name="Readers")
        _insert(p.w, "vault_group_access", vault_id=vault, group_id=group, permission="read")
        return lambda: _drop(p.w, "vault_group_access", vault_id=vault)
    if given == "share":
        tag = _insert(p.w, "share_tags", name="Normal", is_active=True, max_lifetime_minutes=60,
                      default_lifetime_minutes=60, allow_view_only=True, default_view_only=False,
                      force_view_only=False, view_only_preview=False, allow_custom=True, allowed_audiences=[],
                      allowed_department_ids=[], allowed_user_ids=[], blocked_user_ids=[], auto_enroll_new_users=False)
        share = _insert(p.w, "shares", creator_id=p.id, vault_id=vault, tag_id=tag, target_type="vault",
                        claim_audience="users", audience_user_ids=[str(p.owen)], audience_department_ids=[],
                        expires_at=datetime.utcnow() + timedelta(days=1), view_only=False, view_only_preview=False,
                        status="active")
        return lambda: _change(p.w, "shares", share, expires_at=datetime.utcnow() - timedelta(minutes=1))
    assert given == "public link"
    made = _insert(p.w, "public_links", owner_id=p.id, token_hash=uuid.uuid4().hex, token_len=43, vault_id=vault,
                   target_type="folder", target_folder_id=folder, secret_kind="none", use_count=0,
                   download_count=0, bytes_served=0, revoked=False)
    return lambda: _change(p.w, "public_links", made, revoked=True)


def test_on_the_standard_profile_setting_the_days_deletes_no_vault_of_a_link_that_had_ended(
        people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """Links that ended long before an administrator sets the days, their vaults emptied by their owners: none goes, at
    the sweep or at a delete in one of them, nor that of a link made before that then expires on its own. A link
    revoked while they are set goes, and so does one made while they are set, as the personal profile's do."""
    p = _standard(people, monkeypatch, days=None)
    earlier, earlier_vault = _link(p)
    last = _store(p.w, earlier_vault, p.id, KIB)
    assert _revoke(p.w, p.id, earlier)["vault_deleted"] is False
    expiring, expiring_vault = _link(p)
    revoked_later, revoked_later_vault = _link(p)
    _settings(p.w, public_receivers_enabled=True, receiver_keep_days_after_close=7)
    _end_link(p.w, p.id, {"id": str(expiring)}, "expired")
    answer = _delete_file(p, earlier_vault, last)
    assert "vault_deleted" not in answer, answer
    _sweep(p, monkeypatch)
    _kept(p, earlier, earlier_vault)
    _kept(p, expiring, expiring_vault)
    assert _revoke(p.w, p.id, earlier)["vault_deleted"] is False, "revoked again"
    _kept(p, earlier, earlier_vault)

    assert _revoke(p.w, p.id, revoked_later)["vault_deleted"] is True
    _went(p, revoked_later, revoked_later_vault, by=p.id)
    made, made_vault = _link(p)
    _end_link(p.w, p.id, {"id": str(made)}, "expired")
    _sweep(p, monkeypatch)
    _went(p, made, made_vault, by=None)


def test_on_the_standard_profile_a_link_given_the_days_goes_whatever_number_is_set_later(
        people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """A link made while 7 days are set was given them: its emptied vault goes once it has ended, also after the
    number is changed to 30, where comparing its retention (7) with the days in force kept it for good."""
    p = _standard(people, monkeypatch, days=7)
    link, vault = _link(p)
    _end_link(p.w, p.id, {"id": str(link)}, "expired")
    _settings(p.w, public_receivers_enabled=True, receiver_keep_days_after_close=30)
    _sweep(p, monkeypatch)
    _went(p, link, vault, by=None)


def test_on_the_standard_profile_days_equal_to_a_link_types_retention_delete_no_vault_of_a_link_that_had_ended(
        people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """A link type keeps what its links receive 30 days (its retention default), so each link of it has that
    retention. Two of its links ended before an administrator sets 30 days kept after a link ends, one revoked and
    emptied by its owner as the days are set, one expired with nothing in it: neither vault goes, at the delete or at
    the sweep, though their retention is now the days in force. A link of the same type revoked once they are set
    goes. Mutation: the link's retention compared with the days in force instead of the mark: both vaults go, caught."""
    p = _standard(people, monkeypatch, days=None)
    _change(p.w, "receiver_tags", p.tag, retention_default_days=30)
    revoked, revoked_vault = _link(p)
    last = _store(p.w, revoked_vault, p.id, KIB)
    assert _revoke(p.w, p.id, revoked)["vault_deleted"] is False
    expired, expired_vault = _link(p)
    _end_link(p.w, p.id, {"id": str(expired)}, "expired")
    assert [_rows(p.w, "receivers", id=i)[0]["retention_days"] for i in (revoked, expired)] == [30, 30]
    _settings(p.w, public_receivers_enabled=True, receiver_keep_days_after_close=30)
    answer = _delete_file(p, revoked_vault, last)
    assert "vault_deleted" not in answer, answer
    _sweep(p, monkeypatch)
    _kept(p, revoked, revoked_vault)
    _kept(p, expired, expired_vault)

    later, later_vault = _link(p)
    assert _revoke(p.w, p.id, later)["vault_deleted"] is True
    _went(p, later, later_vault, by=p.id)


def _as_left(p, link_id, vault_id) -> dict:
    """What a revocation could change of a link and its vault: the link's mark (receivers.keep_days_applied), its
    files' deadlines and its vault's expiry."""
    vault = _rows(p.w, "vaults", id=vault_id)[0]
    return {"mark": _rows(p.w, "receivers", id=link_id)[0]["keep_days_applied"],
            "deadlines": sorted(r["expires_at"] for r in _rows(p.w, "files", vault_id=vault_id)),
            "vault expiry": (vault["expire_files_after_days"], vault["expire_files_unit"])}


@pytest.mark.parametrize("holding", ["a file", "nothing"])
@pytest.mark.parametrize("how", ["expired", "used up"])
@pytest.mark.parametrize("by", ["owner", "administration"])
def test_revoking_a_link_that_had_ended_while_no_days_were_set_changes_nothing_of_its_files_or_its_vault(
        people, monkeypatch, by, how, holding):  # noqa: F811 -- the fixture imported above
    """A link of a type that keeps what its links receive 30 days expires, or is used up, while no days kept after a
    link ends are set, holding a file (kept 30 days from its upload) or nothing. Then an administrator sets 7 days,
    and the link is revoked, by its owner or an administrator: it had ended already, so it is only marked revoked. It
    is not marked as given the days, its file keeps its deadline and its vault its expiry, the answer and the audit
    row are a revocation's, and its vault stays: at the revocation, once its last file is deleted, and at the sweep.
    Mutation: the revocation giving an ended link the days as it gives a live one (upload_link_deadlines.ended): the
    link marked, its file 7 days from now, its vault's expiry 7 days, and its emptied vault deleted, caught."""
    p = _standard(people, monkeypatch, days=None)
    _change(p.w, "receiver_tags", p.tag, retention_default_days=30)
    link, vault = _link(p)
    held = _store(p.w, vault, p.id, KIB) if holding == "a file" else None
    _end_link(p.w, p.id, {"id": str(link)}, how)
    before = _as_left(p, link, vault)
    assert before["mark"] is None and before["vault expiry"][0] == 30, before
    assert len(before["deadlines"]) == (0 if held is None else 1) and None not in before["deadlines"], before
    _settings(p.w, public_receivers_enabled=True, receiver_keep_days_after_close=7)

    if by == "owner":
        answer, action = _revoke(p.w, p.id, link), "receiver_revoke"
    else:
        answer, action = _admin_revoke(SimpleNamespace(w=p.w, ada=people.ada), link), "receiver_admin_revoke"
    assert answer == {"ok": True, "id": str(link), "revoked": True, "vault_deleted": False, "ended_now": False}, answer
    assert _rows(p.w, "receivers", id=link)[0]["revoked"] is True
    assert _as_left(p, link, vault) == before, "the revocation gave a link that had ended the days"
    assert [r["resource_id"] for r in _rows(p.w, "audit_logs", action=action)] == [str(link)]
    _kept(p, link, vault)
    if held is not None:
        answer = _delete_file(p, vault, held)
        assert "vault_deleted" not in answer, answer
    _sweep(p, monkeypatch)
    _kept(p, link, vault)


def _mark(p, link_id):
    return _rows(p.w, "receivers", id=link_id)[0]["keep_days_applied"]


def _given_a_file(p, link_id, *, uses_it_up=False):
    """A file received through the link, given its deadline as the finish gives it (upload_link_deadlines.for_upload)
    with the days in force; ``uses_it_up``: the upload that ends the link (its last allowed one)."""
    from app.core.account_limits import stored_settings
    from app.core.receiver_policy import keep_days_after_close
    vault_id = _rows(p.w, "receivers", id=link_id)[0]["vault_id"]
    arrived = _store(p.w, vault_id, p.id, KIB)
    with p.w.factory() as db:
        r = db.get(m.Receiver, link_id)
        if uses_it_up:
            r.max_uploads = r.upload_count = 1
        deadline = upload_link_deadlines.for_upload(db, r, None, keep_days_after_close(stored_settings(db)))
        if deadline is not None:
            db.query(m.File).filter(m.File.id == arrived).update({m.File.expires_at: deadline},
                                                                 synchronize_session=False)
        db.commit()


def test_a_link_is_marked_as_given_the_days_when_made_given_a_file_used_up_revoked_or_extended_under_them(
        people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """The mark (receivers.keep_days_applied) is written by the link's making while the days are set, and by each
    thing that gives a link made before them the days: an upload, the upload that uses it up, its revocation, its
    extension. None of these writes it while no days are set. Mutations: the mark not written at the making, or not by
    upload_link_deadlines._expiry_on: caught."""
    p = _standard(people, monkeypatch, days=None)
    ways = ("given a file", "used up", "revoked", "extended")

    def _made():
        return uuid.UUID(_make(p.w, p.id, p.tag, ttl_hours=72)["id"])

    def _given(how, link_id):
        if how == "revoked":                    # with a file in its vault, so the vault and the link stay
            _store(p.w, _rows(p.w, "receivers", id=link_id)[0]["vault_id"], p.id, KIB)
            _revoke(p.w, p.id, link_id)
        elif how == "extended":
            _extend(p.w, p.id, link_id, datetime.utcnow() + timedelta(days=5))
        else:
            _given_a_file(p, link_id, uses_it_up=how == "used up")

    without = {how: _made() for how in ways}
    before = {how: _made() for how in ways}
    for how, link_id in without.items():
        _given(how, link_id)
    assert {how: _mark(p, link_id) for how, link_id in {**without, "made": _made()}.items()} == dict.fromkeys(
        (*ways, "made")), "marked while no days are set"

    _settings(p.w, public_receivers_enabled=True, receiver_keep_days_after_close=7)
    for how, link_id in before.items():
        _given(how, link_id)
    assert {how: _mark(p, link_id) for how, link_id in {**before, "made": _made()}.items()} == dict.fromkeys(
        (*ways, "made"), True)


def _without_the_mark_kept(p, monkeypatch):
    """A link that ended under a release before the mark, its row left as that release leaves it (revoked, no mark),
    its last file deleted by its owner once the days are in force: the vault stays, at the delete and at the sweep.
    Marked, the same vault goes at the sweep's next run."""
    link, vault = _link(p)
    last = _store(p.w, vault, p.id, KIB)
    _change(p.w, "receivers", link, revoked=True, keep_days_applied=None)
    answer = _delete_file(p, vault, last)
    assert "vault_deleted" not in answer, answer
    _sweep(p, monkeypatch)
    _kept(p, link, vault)
    _change(p.w, "receivers", link, keep_days_applied=True)
    _sweep(p, monkeypatch)
    _went(p, link, vault, by=None)


def test_under_the_personal_profile_a_link_without_the_mark_keeps_its_emptied_vault(mia, monkeypatch):
    """Mutation: the mark not asked under the personal profile: the vault goes at the delete, caught."""
    _without_the_mark_kept(mia, monkeypatch)


def test_on_the_standard_profile_a_link_without_the_mark_keeps_its_emptied_vault(
        people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """Mutation: the link's retention (the days in force, 7) compared instead of the mark: the vault goes, caught."""
    _without_the_mark_kept(_standard(people, monkeypatch), monkeypatch)


@pytest.mark.parametrize("given", ["folder", "member", "department", "share", "public link"])
def test_on_the_standard_profile_a_vault_given_more_than_its_link_made_stays(
        people, monkeypatch, given):  # noqa: F811 -- the fixture imported above
    """A folder, a member, a department, a share or a public link on an ended link's emptied vault keeps it, at the
    revoke and at the sweep; taken away, the vault goes at the sweep's next run."""
    p = _standard(people, monkeypatch)
    link, vault = _link(p)
    take_away = _give(p, vault, given)
    assert _revoke(p.w, p.id, link)["vault_deleted"] is False
    _sweep(p, monkeypatch)
    _kept(p, link, vault)
    take_away()
    _sweep(p, monkeypatch)
    _went(p, link, vault, by=None)


@pytest.mark.parametrize("given", ["share", "public link"])
def test_under_the_personal_profile_a_share_or_a_public_link_keeps_an_emptied_vault(mia, monkeypatch, given):
    """There a link's own folders go with its vault, and a share or a public link keeps it; taken away, it goes."""
    link, vault = _link(mia)
    folder = _folder(mia, vault, "Scans")
    take_away = _give(SimpleNamespace(w=mia.w, id=mia.id, owen=mia.ada), vault, given, folder=folder)
    assert _revoke(mia.w, mia.id, link)["vault_deleted"] is False
    _sweep(mia, monkeypatch)
    _kept(mia, link, vault)
    take_away()
    _sweep(mia, monkeypatch)
    _went(mia, link, vault, by=None)


def _in_use(p, vault, what, whose=None):
    """Something in use that reaches the vault: ``what`` is "device grant" (a device with a live grant to sync it) or
    "temporary credential" (a live one named for it), of ``whose`` (mia, the vault's owner, unless another is named).
    Returns the ways it ends, by name: among them its owner's account deactivated, which signs it in nowhere."""
    now = datetime.utcnow()
    whose = whose or p.id
    deactivated = {"owner deactivated": lambda: _change(p.w, "users", whose, is_active=False)}
    if what == "device grant":
        device = _insert(p.w, "devices", user_id=whose, label="Laptop", secret_hash=uuid.uuid4().hex, epoch=1,
                         is_active=True, suspended=False)
        grant = _insert(p.w, "device_grants", device_id=device, vault_id=vault, is_active=True)
        return {"grant revoked": lambda: _change(p.w, "device_grants", grant, is_active=False),
                "device revoked": lambda: _change(p.w, "devices", device, is_active=False),
                "device expired": lambda: _change(p.w, "devices", device, expires_at=now - timedelta(minutes=1)),
                **deactivated}
    assert what == "temporary credential"
    credential = _insert(p.w, "temporary_credentials", user_id=whose, temp_username=f"t-{uuid.uuid4().hex[:12]}",
                         credential_hash="x", expires_at=now + timedelta(days=1),
                         deactivate_at=now + timedelta(minutes=20), is_active=True, vault_access_mode="selected",
                         can_create_temp_credentials=False)
    _insert(p.w, "temp_credential_vault_access", temp_credential_id=credential, vault_id=vault, vault_caps=[],
            passcode_use_count=0)
    return {"credential revoked": lambda: _change(p.w, "temporary_credentials", credential, is_active=False),
            "credential expired": lambda: _change(p.w, "temporary_credentials", credential,
                                                  expires_at=now - timedelta(minutes=1)),
            "credential finished": lambda: _change(p.w, "temporary_credentials", credential, slot_released_at=now),
            **deactivated}


_ENDINGS = [("device grant", "grant revoked"), ("device grant", "device revoked"), ("device grant", "device expired"),
            ("device grant", "owner deactivated"), ("temporary credential", "credential revoked"),
            ("temporary credential", "credential expired"), ("temporary credential", "credential finished"),
            ("temporary credential", "owner deactivated")]


def _kept_while_in_use(p, monkeypatch, what, ending):
    link, vault = _link(p)
    ends = _in_use(p, vault, what)
    assert _revoke(p.w, p.id, link)["vault_deleted"] is False
    _sweep(p, monkeypatch)
    _kept(p, link, vault)
    ends[ending]()
    _sweep(p, monkeypatch)
    _went(p, link, vault, by=None)


@pytest.mark.parametrize("what, ending", _ENDINGS)
def test_under_the_personal_profile_a_device_grant_or_a_temporary_credential_in_use_keeps_an_emptied_vault(
        mia, monkeypatch, what, ending):
    """A live grant of a device of the vault's owner to sync it, or a live temporary credential of the owner's named
    for it, keeps an ended link's emptied vault, at the revoke and at the sweep; once it has ended (the grant or the
    device revoked, the device expired; the credential revoked, expired, or its connection finished: its slot
    released; either's owner deactivated), the vault goes at the sweep's next run. Mutations: neither asked: the vault
    goes at the revoke, caught; a credential whose connection has finished still counted: the vault stays, caught; the
    owner's account not asked: the vault stays, caught."""
    _kept_while_in_use(mia, monkeypatch, what, ending)


@pytest.mark.parametrize("what, ending", _ENDINGS)
def test_on_the_standard_profile_a_device_grant_or_a_temporary_credential_in_use_keeps_an_emptied_vault(
        people, monkeypatch, what, ending):  # noqa: F811 -- the fixture imported above
    """As under the personal profile. Mutations: neither asked: the vault goes at the revoke, caught; a credential
    whose connection has finished still counted: the vault stays, caught; the owner's account not asked: the vault
    stays, caught."""
    _kept_while_in_use(_standard(people, monkeypatch), monkeypatch, what, ending)


def _left_by_another(p, vault, what):
    """owen made a member of the vault and given ``what`` for it (a device's live grant to sync it, or a live temporary
    credential named for it), then his membership ended: the grant or the credential is left, live, since nothing ends
    it with a membership (a device has no expiry unless one is set). Returns the table of the row that names the
    vault."""
    _member(p.w, vault, p.owen, write=False)
    _in_use(p, vault, what, whose=p.owen)
    _drop(p.w, "vault_members", vault_id=vault, user_id=p.owen)
    assert not _rows(p.w, "vault_members", vault_id=vault)
    return "device_grants" if what == "device grant" else "temp_credential_vault_access"


def _not_kept_by_another(p, what):
    """The link revoked with owen's grant or credential left on its emptied vault: the vault goes at once, with the
    grant or the credential's scope, which the audit row counts; owen's device or credential itself stays."""
    link, vault = _link(p)
    naming = _left_by_another(p, vault, what)
    assert len(_rows(p.w, naming, vault_id=vault)) == 1
    assert _revoke(p.w, p.id, link)["vault_deleted"] is True
    _went(p, link, vault, by=p.id)
    assert _rows(p.w, naming, vault_id=vault) == [], naming
    (row,) = [r for r in _rows(p.w, "audit_logs", action="vault_deleted") if r["resource_id"] == str(vault)]
    kind = "device_grants" if what == "device grant" else "temporary_credential_scopes"
    assert row["details"]["removed_with_vault"][kind] == 1, row["details"]
    assert _rows(p.w, "devices" if what == "device grant" else "temporary_credentials", user_id=p.owen)


@pytest.mark.parametrize("what", ["device grant", "temporary credential"])
def test_under_the_personal_profile_another_persons_grant_or_credential_keeps_no_emptied_vault(
        mia, monkeypatch, what):
    """A former member's device grant or temporary credential, left live after their membership ended, keeps nothing:
    only what is the vault's owner's does (the tests above). Mutation: anyone's grant or credential counted: the
    vault stays for as long as owen's lasts, which for a device is for good, caught."""
    _not_kept_by_another(mia, what)


@pytest.mark.parametrize("what", ["device grant", "temporary credential"])
def test_on_the_standard_profile_another_persons_grant_or_credential_keeps_no_emptied_vault(
        people, monkeypatch, what):  # noqa: F811 -- the fixture imported above
    """As under the personal profile; there his membership kept the vault while it lasted. Mutation: anyone's grant
    or credential counted: the vault stays, caught."""
    _not_kept_by_another(_standard(people, monkeypatch), what)


def test_a_suspended_device_still_keeps_an_emptied_vault(mia, monkeypatch):
    """A suspended device's owner may restore it, its grants as they were: its grant still keeps the vault."""
    link, vault = _link(mia)
    _in_use(mia, vault, "device grant")
    devices = mia.w.md.tables["devices"]
    with mia.w.engine.begin() as c:
        c.execute(devices.update().where(devices.c.user_id == mia.id).values(suspended=True))
    _revoke(mia.w, mia.id, link)
    _sweep(mia, monkeypatch)
    _kept(mia, link, vault)


def _what_went(p, monkeypatch, folders):
    """An ended link's emptied vault with what goes with it: two people's favourites, last-viewed times and own groups
    of it, an ended share, a revoked public link, a revoked device grant, an expired temporary credential's scope, and
    ``folders`` folders. The audit row of its deletion counts each kind, and names none."""
    link, vault = _link(p)
    for _ in range(folders):
        _folder(p, vault, f"Scans {uuid.uuid4().hex[:6]}")
    for person in (p.id, p.owen):
        _insert(p.w, "vault_favorites", user_id=person, vault_id=vault)
        _insert(p.w, "vault_views", user_id=person, vault_id=vault, viewed_at=datetime.utcnow())
        _insert(p.w, "personal_vault_groups", user_id=person, vault_id=vault, name="Scans")
    _give(p, vault, "share")()
    _give(p, vault, "public link")()
    _in_use(p, vault, "device grant")["grant revoked"]()
    _in_use(p, vault, "temporary credential")["credential expired"]()
    assert _revoke(p.w, p.id, link)["vault_deleted"] is True
    _went(p, link, vault, by=p.id)
    for table in ("vault_favorites", "vault_views", "personal_vault_groups", "shares", "public_links", "device_grants",
                  "temp_credential_vault_access"):
        assert _rows(p.w, table, vault_id=vault) == [], table
    (row,) = [r for r in _rows(p.w, "audit_logs", action="vault_deleted") if r["resource_id"] == str(vault)]
    assert row["details"]["removed_with_vault"] == {
        "folders": folders, "members": 0, "departments": 0, "favourites": 2, "views": 2, "own_groups": 2,
        "shares": 1, "public_links": 1, "device_grants": 1, "temporary_credential_scopes": 1}, row["details"]


def test_under_the_personal_profile_the_audit_row_counts_what_went_with_the_vault(mia, monkeypatch):
    """Mutation: the counts left out of the row: caught."""
    _what_went(SimpleNamespace(w=mia.w, id=mia.id, owen=mia.ada, tag=mia.tag), monkeypatch, folders=2)


def test_on_the_standard_profile_the_audit_row_counts_what_went_with_the_vault(
        people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """There a folder keeps the vault, so none goes with it. Mutation: the counts left out of the row: caught."""
    _what_went(_standard(people, monkeypatch), monkeypatch, folders=0)
