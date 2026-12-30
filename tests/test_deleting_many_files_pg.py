"""Many files of a vault deleted in one request, on a real PostgreSQL in a throwaway container (docker):
POST /vaults/{vault_id}/files/delete, VaultService.deletion_of_files.

Each file goes as it would alone, in a transaction of its own: the vault's row and then the file's are locked, the size
comes off the vault, the bytes go after the commit, and there is a record for each. So:

  * a hold placed, a rename or a second deletion at the same moment: neither waits for ever, nothing is counted twice,
    and what the hold covers is kept with its bytes;
  * a file that cannot go stays, named with why, and the others go;
  * who is no longer let in part way is told how many went, and refused with the others;
  * a request ends after a while and hands back what it did not get to;
  * an account deletes so many in a minute and no more.
"""
import inspect
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from test_two_at_once_pg import _at_once, _person, _request, engine, person, sessions  # noqa: F401
from _async_run import run_coroutine
from app.api import api_server as api
from app.core import kept_chats, kept_tables, models as m, rate_limiter, temp_scope
from app.core.authorization import PermissionService
from app.core.config import settings
from app.services import security_monitor
from app.services.audit_logger import AuditLogger
from app.services.vault_service import VaultService

pytestmark = [pytest.mark.unit, pytest.mark.docker]

MANY = 6


class _Counts:
    """What the limit of files a minute asks of Redis."""

    def __init__(self):
        self.kept = {}

    def incrby(self, key, amount):
        self.kept[key] = self.kept.get(key, 0) + amount
        return self.kept[key]

    def ttl(self, key):
        return -1

    def expire(self, key, seconds):
        assert seconds == 60


@pytest.fixture
def world(sessions, person, tmp_path, monkeypatch):                                          # noqa: F811
    """A person's vault with MANY files of ten bytes, and what is told of a deletion."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    told, counts, denied = [], _Counts(), []
    monkeypatch.setattr(temp_scope, "_audit_scope_denial", lambda user, vault, action, details: denied.append(details))
    monkeypatch.setattr(security_monitor, "get_security_monitor", lambda db: SimpleNamespace(
        record_file_deletion=lambda who, vault, file_count: told.append((who, vault, file_count))))
    monkeypatch.setattr(rate_limiter.rate_limiter, "redis", counts)
    monkeypatch.setattr(rate_limiter, "_cb_is_open", lambda now: False)
    monkeypatch.setattr(api, "_bearer_credentials", lambda request: SimpleNamespace(credentials="x"))
    monkeypatch.setattr(api, "_admitted_again", lambda db, *a: (db.get(m.User, person), None))
    monkeypatch.setattr(api, "DELETE_FILES_SECONDS", 600)       # only a test about that time runs out of it
    vault, other = uuid.uuid4(), uuid.uuid4()
    ids = [uuid.uuid4() for _ in range(MANY)]
    with sessions() as db:
        kept_tables.install(db)
        kept_chats.install(db)
        db.add(m.Vault(id=vault, name="v", owner_id=person, total_size_bytes=10 * MANY, file_count=MANY))
        db.add(m.Vault(id=other, name="another", owner_id=person, total_size_bytes=10, file_count=1))
        db.flush()
        for n, one in enumerate(ids):
            (tmp_path / f"{one}").write_bytes(b"x" * 10)
            db.add(m.File(id=one, vault_id=vault, name=f"{n}.txt", size_bytes=10, storage_path=str(one)))
        db.commit()

    def stands():
        """(the files' rows, what the vault counts, the stored bytes) as numbers of files, and which files have a
        record of their deletion, by their place in ``ids``. The record names no file: only its id is in it."""
        with sessions() as db:
            row = db.get(m.Vault, vault)
            assert row.total_size_bytes == 10 * row.file_count
            recorded = [ids.index(uuid.UUID(str(r.resource_id))) for r in
                        db.query(m.AuditLog).filter_by(action="file_delete", user_id=person).all()
                        if (r.details or {}).get("vault_id") == str(vault)]
            return (db.query(m.File).filter_by(vault_id=vault).count(), row.file_count,
                    sum((tmp_path / str(one)).exists() for one in ids), sorted(recorded))
    return SimpleNamespace(person=person, vault=vault, other=other, ids=ids, told=told, counts=counts, stands=stands,
                           blobs=tmp_path, denied=denied)


def _asked(world, ids=None, who=None, vault=None):
    """The request, as a function of a session: ``world``'s person deletes ``ids`` (all of the files)."""
    def ask(db):
        return inspect.unwrap(api.delete_files)(
            vault_id=vault or world.vault, body=api.FilesToDelete(ids=ids or world.ids), request=_request(),
            current_user=db.get(m.User, who or world.person), db=db, x_vault_password=None, x_vault_receipt=None)
    return ask


def _delete(sessions, world, *ids, **more):                                                  # noqa: F811
    with sessions() as db:
        return run_coroutine(_asked(world, list(ids) or None, **more)(db))


def test_all_of_them_go_each_with_its_record(sessions, world):                               # noqa: F811
    assert _delete(sessions, world) == {"deleted": MANY, "left": [], "later": []}
    assert world.stands() == (0, 0, 0, [*range(MANY)])
    assert world.told == [(str(world.person), str(world.vault), MANY)], "one word to the alert, with their number"


def test_one_note_names_them_all_until_their_bytes_are_gone(sessions, world, monkeypatch):   # noqa: F811
    """A server that stops part way finds in it what it still has to remove."""
    notes = world.blobs / ".removals"
    seen, destroy = [], VaultService._destroy

    def destroyed(self, *a, **k):
        seen.append([one.read_text(encoding="utf-8") for one in notes.iterdir()])
        return destroy(self, *a, **k)
    monkeypatch.setattr(VaultService, "_destroy", destroyed)
    assert _delete(sessions, world)["deleted"] == MANY
    assert [len(now) for now in seen] == [1] * MANY
    assert all(str(one) in note for (note,) in seen for one in world.ids)
    assert not list(notes.iterdir())


def test_no_file_goes_without_its_record(sessions, world, monkeypatch):                      # noqa: F811
    """The second one's record cannot be written: the third does not go, and the request says that it failed."""
    written, log = [], AuditLogger.log_action

    def log_action(self, *a, **k):
        written.append(k.get("action"))
        if len(written) == 2:
            raise RuntimeError("no room for a record")
        return log(self, *a, **k)
    monkeypatch.setattr(AuditLogger, "log_action", log_action)
    with pytest.raises(HTTPException) as failed:
        _delete(sessions, world)
    assert failed.value.status_code == 500
    assert world.stands()[0] == MANY - 2 and world.told == [(str(world.person), str(world.vault), 2)]


def test_what_is_not_there_is_named_and_the_others_go(sessions, world):                      # noqa: F811
    gone, elsewhere, expired = uuid.uuid4(), uuid.uuid4(), world.ids[2]
    with sessions() as db:
        db.add(m.File(id=elsewhere, vault_id=world.other, name="e", size_bytes=10, storage_path="elsewhere"))
        db.get(m.File, expired).expires_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    first, second = world.ids[:2]
    answer = _delete(sessions, world, first, gone, elsewhere, expired, first, second)
    assert answer == {"deleted": 2, "later": [],
                      "left": [{"id": str(one), "reason": "gone"} for one in (gone, elsewhere, expired)]}
    assert world.stands() == (4, 4, 4, [0, 1])
    assert world.denied == [], "nobody with limits asked for them"
    with sessions() as db:
        assert db.get(m.File, elsewhere) is not None, "a file of another vault went"
        assert db.get(m.Vault, world.other).file_count == 1


def _place_a_hold(on, world):
    """A case with a hold on the vault, as an approval writes it."""
    case = uuid.uuid4()
    on.execute(text(
        "INSERT INTO compliance_cases (id, status, purpose, legal_basis, auditor_id, auditor_username, "
        "justification_enc, owner_note_enc, hold_requested, access_days, requested_at, created_at, updated_at) VALUES "
        "(:id, 'hold_only', 'litigation_hold', 'legal_obligation', :who, 'a', 'sealed', 'sealed', true, 0, now(), "
        "now(), now())"), {"id": case, "who": world.person})
    on.execute(text("INSERT INTO legal_hold_vaults (case_id, vault_id, placed_by_username, placed_at) "
                    "VALUES (:c, :v, 'a', now())"), {"c": case, "v": world.vault})


def _kept(sessions, world):                                                                  # noqa: F811
    with sessions() as db:
        return db.query(m.HeldFile).filter_by(vault_id=world.vault).count()


def test_a_hold_placed_at_the_same_moment_keeps_every_file(sessions, engine, world):         # noqa: F811
    (answer,) = _at_once(sessions, engine, f"SELECT id FROM vaults WHERE id = '{world.vault}'", _asked(world),
                         then=lambda on: _place_a_hold(on, world))
    # As for one file: it leaves the list, and nobody is told that a hold keeps it.
    assert answer == {"deleted": MANY, "left": [], "later": []}
    assert world.stands() == (0, 0, MANY, [*range(MANY)])
    assert _kept(sessions, world) == MANY


def test_a_hold_placed_part_way_keeps_the_ones_after_it(sessions, engine, world, monkeypatch):  # noqa: F811
    asked = []

    def admitted_again(db, *a):
        asked.append(1)
        if len(asked) == 3:                             # between the second file and the third
            with engine.begin() as on:
                _place_a_hold(on, world)
        return db.get(m.User, world.person), None
    monkeypatch.setattr(api, "_admitted_again", admitted_again)
    assert _delete(sessions, world)["deleted"] == MANY
    assert world.stands()[:3] == (0, 0, MANY - 2)
    assert _kept(sessions, world) == MANY - 2


def test_the_answer_tells_nothing_of_a_hold(sessions, engine, world, monkeypatch):            # noqa: F811
    """The same is asked before a hold is placed and after: as many deleted, the same named as left, in the same order,
    and the same handed back when the time is over. (A large file that is kept is answered sooner, as when it is
    deleted alone: its bytes are not overwritten.)"""
    def answered(three):
        now = iter(range(100))
        monkeypatch.setattr(api, "_busy_time", SimpleNamespace(monotonic=lambda: next(now)))
        asked = [three[0], uuid.uuid4(), three[1], uuid.uuid4(), three[2]]
        answer = _delete(sessions, world, *asked)
        place = [str(one) for one in asked].index
        return (answer["deleted"], [(place(one["id"]), one["reason"]) for one in answer["left"]],
                [place(one) for one in answer["later"]], sorted(answer))
    monkeypatch.setattr(api, "DELETE_FILES_SECONDS", 4)
    before = answered(world.ids[:3])
    with engine.begin() as on:
        _place_a_hold(on, world)
    assert answered(world.ids[3:]) == before == (2, [(1, "gone"), (3, "gone")], [4], ["deleted", "later", "left"])
    assert _kept(sessions, world) == 2


def test_a_rename_at_the_same_moment(sessions, engine, world):                               # noqa: F811
    """Whichever comes first at the vault's row: the file goes, once, and nobody waits for ever."""
    async def rename(db):
        VaultService(db, PermissionService(db)).rename_file(
            world.ids[0], "renamed.txt", db.get(m.User, world.person), vault_id=world.vault)
        return "renamed"

    async def in_a_thread(db):
        import asyncio
        return await asyncio.to_thread(lambda: run_coroutine(rename(db)))
    deleted, renamed = _at_once(sessions, engine, f"SELECT id FROM vaults WHERE id = '{world.vault}'",
                                _asked_in_a_thread(world), in_a_thread)
    assert deleted == {"deleted": MANY, "left": [], "later": []}
    assert renamed in ("renamed", 404, "refused")
    assert world.stands()[:3] == (0, 0, 0)
    assert len(world.stands()[3]) == MANY


def _asked_in_a_thread(world, ids=None):
    """The request in a thread of its own: what waits for a row there leaves the other one running."""
    async def ask(db):
        import asyncio
        return await asyncio.to_thread(lambda: run_coroutine(_asked(world, ids)(db)))
    return ask


def test_a_second_deletion_at_the_same_moment(sessions, engine, world):                      # noqa: F811
    one, two = _at_once(sessions, engine, f"SELECT id FROM vaults WHERE id = '{world.vault}'",
                        _asked_in_a_thread(world), _asked_in_a_thread(world, world.ids[::-1]))
    assert one["deleted"] + two["deleted"] == MANY, (one, two)
    assert len(one["left"]) + len(two["left"]) == MANY
    assert {why["reason"] for why in one["left"] + two["left"]} == {"gone"}
    assert world.stands() == (0, 0, 0, [*range(MANY)])        # taken off the vault once, and recorded once
    assert sum(count for _who, _vault, count in world.told) == MANY


def test_a_file_somebody_holds_stays_and_the_others_go(sessions, engine, world):             # noqa: F811
    impatient = create_engine(engine.url, connect_args={"options": "-c lock_timeout=300"})
    try:
        with engine.connect() as holder:
            holder.execute(text(f"SELECT id FROM files WHERE id = '{world.ids[1]}' FOR UPDATE"))
            answer = _delete(sessionmaker(impatient, autoflush=False), world)
            assert answer == {"deleted": MANY - 1, "left": [{"id": str(world.ids[1]), "reason": "failed"}], "later": []}
            assert world.stands()[:3] == (1, 1, 1)
            holder.rollback()
    finally:
        impatient.dispose()
    assert _delete(sessions, world, world.ids[1])["deleted"] == 1
    assert world.stands() == (0, 0, 0, [*range(MANY)])


def _let_in(monkeypatch, world, times):
    asked = []

    def admitted_again(db, *a):
        asked.append(a)
        if len(asked) > times:
            raise HTTPException(status_code=401, detail="Session has been terminated")
        return db.get(m.User, world.person), None
    monkeypatch.setattr(api, "_admitted_again", admitted_again)
    return asked


def test_whoever_is_let_in_no_more_deletes_nothing_more(sessions, world, monkeypatch):       # noqa: F811
    asked = _let_in(monkeypatch, world, 2)
    answer = _delete(sessions, world)
    assert answer == {"deleted": 2, "left": [], "later": [str(one) for one in world.ids[2:]]}
    assert len(asked) == 3
    assert asked[0][1:] == (world.vault, None, "FILE_DELETE", "file.delete")
    assert world.stands() == (4, 4, 4, [0, 1])
    assert world.told == [(str(world.person), str(world.vault), 2)]
    with pytest.raises(HTTPException) as refused:                                            # and asked again
        _delete(sessions, world, *world.ids[2:])
    assert refused.value.status_code == 401
    assert world.stands()[:3] == (4, 4, 4) and len(world.told) == 1


def test_a_credential_cut_down_part_way_deletes_what_it_reaches(sessions, world, monkeypatch):  # noqa: F811
    """For all of the vault, and once two files are gone for its last two. What it asks outside leaves one record."""
    asked = []

    def admitted_again(db, *a):
        user = db.get(m.User, world.person)
        asked.append(a)
        reach = None if len(asked) <= 2 else {"files": [str(one) for one in world.ids[4:]], "folders": []}
        user._is_temp_session, user._temp_scope, user._temp_vault_mode = True, {"v": 1}, "selected"
        user._temp_vault_caps = {str(world.vault): ["vault.see_info", "vault.see_files", "file.delete"]}
        user._temp_vault_scope = {str(world.vault): reach}
        return user, None
    monkeypatch.setattr(api, "_admitted_again", admitted_again)
    assert _delete(sessions, world) == {
        "deleted": 4, "later": [], "left": [{"id": str(one), "reason": "gone"} for one in world.ids[2:4]]}
    assert world.stands() == (2, 2, 2, [0, 1, 4, 5])
    assert [(d["target_id"], d["file_count"]) for d in world.denied] == [(str(world.ids[2]), 2)]


def test_who_may_only_read_deletes_nothing(sessions, world):                                 # noqa: F811
    reader = _person(sessions)
    with sessions() as db:
        db.execute(m.vault_members.insert().values(vault_id=world.vault, user_id=reader, read_permission=True))
        db.commit()
    with pytest.raises(HTTPException) as refused:
        _delete(sessions, world, who=reader)
    assert refused.value.status_code == 403
    assert world.stands() == (MANY, MANY, MANY, []) and world.told == []


def test_a_request_hands_back_what_it_has_no_time_for(sessions, world, monkeypatch):         # noqa: F811
    monkeypatch.setattr(api, "DELETE_FILES_SECONDS", 0)
    answer = _delete(sessions, world)
    assert answer == {"deleted": 1, "left": [], "later": [str(one) for one in world.ids[1:]]}
    assert world.stands()[:3] == (MANY - 1,) * 3
    rounds = 1
    while answer["later"]:
        answer = _delete(sessions, world, *map(uuid.UUID, answer["later"]))
        rounds += 1
    assert (rounds, world.stands()) == (MANY, (0, 0, 0, [*range(MANY)]))


def test_so_many_in_a_minute_and_no_more(sessions, world, monkeypatch):                      # noqa: F811
    monkeypatch.setattr(api, "DELETE_FILES_A_MINUTE", 4)
    assert _delete(sessions, world, *world.ids[:2])["deleted"] == 2
    assert _delete(sessions, world, *world.ids[2:5])["deleted"] == 3                 # a request that began is finished
    with pytest.raises(HTTPException) as refused:
        _delete(sessions, world, world.ids[5])
    assert refused.value.status_code == 429
    assert refused.value.headers == {"Retry-After": "60"}
    assert world.stands()[:3] == (1, 1, 1)
    assert world.counts.kept == {f"files_deleted:{world.person}": 5}, "counted for the person, wherever the files were"


def test_a_request_names_no_more_than_the_page_sends():
    many = [uuid.uuid4() for _ in range(501)]
    assert len(api.FilesToDelete(ids=many[:500]).ids) == api.DELETE_FILES_AT_ONCE == 500
    for wrong in (many, [], ["../x"]):
        with pytest.raises(ValidationError):
            api.FilesToDelete(ids=wrong)
    page = (api.Path(__file__).resolve().parent.parent / "static/js/app.js").read_text(encoding="utf-8")
    assert "const DELETE_AT_ONCE = 500;" in page


def test_the_vaults_row_is_let_go_between_two_files(sessions, engine, world, monkeypatch):   # noqa: F811
    """Whoever else stores or renames in the vault waits for one file at most, not for all of them."""
    free = []

    def admitted_again(db, *a):
        with engine.connect() as on:
            began = time.monotonic()
            on.execute(text(f"SELECT id FROM vaults WHERE id = '{world.vault}' FOR UPDATE NOWAIT"))
            free.append(time.monotonic() - began)
            on.rollback()
        return db.get(m.User, world.person), None
    monkeypatch.setattr(api, "_admitted_again", admitted_again)
    assert _delete(sessions, world)["deleted"] == MANY
    assert len(free) == MANY
