"""Requests of one kind at the same moment that each look before they write, on a real PostgreSQL in a throwaway
container (docker). Another transaction holds the rows they write until every one of them waits for a lock, so each
would write after it looked and before it could see what the others wrote. Each looks in a turn, so one of them sees
the other. With each turn taken out its test fails: two folders lie inside each other and nothing in the vault leads
to them, two departments likewise, an account that must hold a second factor has none, and more links and devices are
made than one person may have, or a list may hold."""
import asyncio
import inspect
import io
import os
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from app.api import api_server as api, email_studio_router  # noqa: E402
from app.core import (  # noqa: E402
    contacts, kept_chats, kept_tables, lock_wait, models as m, one_at_a_time, otp_service, tripwire_expected,
    vault_access, webauthn_settings,
)
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.security import name_blind_index  # noqa: E402
from app.services import sso_providers  # noqa: E402
from app.services.vault_service import FileServiceError, VaultService  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-twoatonce-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=twoatonce", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    made = create_engine(f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/twoatonce", pool_size=12,
                         connect_args={"options": "-c lock_timeout=8000"})
    try:
        for _ in range(60):
            try:
                m.Base.metadata.create_all(made)
                break
            except OperationalError:
                time.sleep(1)
        else:
            pytest.fail("postgres never came up")
        yield made
    finally:
        made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True)


@pytest.fixture
def sessions(engine, monkeypatch):
    monkeypatch.setattr(api, "_global_settings_blob", lambda db: {
        "public_file_links_enabled": True, "public_note_link_user_cap": 2})
    monkeypatch.setattr(api, "_login_identifier", lambda db: "email")
    monkeypatch.setattr(api, "_audit_change", lambda *a, **k: None)
    return sessionmaker(engine, autoflush=False)


@pytest.fixture
def person(sessions):
    return _person(sessions)


def _person(sessions, role=m.RoleEnum.USER, **more):
    with sessions() as db:
        name = "p" + secrets.token_hex(6)
        db.add(m.User(id=(who := uuid.uuid4()), username=name, password_hash="x", role=role, is_active=True, **more))
        db.commit()
    return who


def _bare(route):
    """The route without what stands in front of it (the password asked for again)."""
    while hasattr(route, "__wrapped__"):
        route = route.__wrapped__
    return route


def _request():
    return SimpleNamespace(headers={}, client=None, state=SimpleNamespace(), scope={}, cookies={})


def _at_once(sessions, engine, held, *asked, then=None):
    """What came of each of ``asked`` (a function of a session and nothing else), all sent while another transaction
    holds the rows ``held`` selects, and let go once every one of them waits for a lock. ``then``: what that transaction
    does last, and saves."""
    def waiting():
        with engine.connect() as on:
            return on.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")).scalar()

    async def one(ask):
        with sessions() as db:
            try:
                return await lock_wait.alone(ask(db))
            except (HTTPException, FileServiceError) as refused:
                return getattr(refused, "status_code", "refused")

    async def all_of_them():
        with engine.connect() as holder:
            assert holder.execute(text(held + " FOR UPDATE")).all()
            tasks = [asyncio.create_task(one(ask)) for ask in asked]
            for _ in range(500):
                if await asyncio.to_thread(waiting) == len(tasks):
                    break
                await asyncio.sleep(0.01)
            else:
                raise AssertionError(f"not all wait: {[t for t in tasks if t.done()]}")
            if then is not None:
                then(holder)
                holder.commit()
            holder.rollback()
        return await asyncio.gather(*tasks)
    return run_coroutine(all_of_them())


def test_two_folders_moved_into_each_other(sessions, engine, person):
    vault, a, b = (uuid.uuid4() for _ in range(3))
    with sessions() as db:
        db.add(m.Vault(id=vault, name="v", owner_id=person))
        db.flush()
        db.add_all(m.Folder(id=i, vault_id=vault, name=str(i)) for i in (a, b))
        db.commit()

    def move(one, into):
        async def ask(db):
            read_before = db.query(m.Folder).filter_by(vault_id=vault).all()       # as a route may have
            assert len(read_before) == 2
            VaultService(db, PermissionService(db)).move_folder(one, db.get(m.User, person), vault, into)
            return "moved"
        return ask
    said = _at_once(sessions, engine, f"SELECT 1 FROM folders WHERE vault_id = '{vault}'", move(a, b), move(b, a))
    assert sorted(said) == ["moved", "refused"]
    with sessions() as db:
        assert db.query(m.Folder).filter_by(vault_id=vault, parent_folder_id=None).count() == 1


@pytest.mark.parametrize("moved", ["the file", "the folder it lies in"])
def test_what_is_moved_out_of_a_folder_that_is_being_deleted_stays(sessions, engine, person, tmp_path, monkeypatch,
                                                                   moved):
    """The delete has listed the files and waits while a move is on its way: it asks again where they lie."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    vault, folder, under, file = (uuid.uuid4() for _ in range(4))
    (tmp_path / "blob").write_bytes(b"x")
    with sessions() as db:
        db.add(m.Vault(id=vault, name="v", owner_id=person))
        db.flush()
        db.add(m.Folder(id=folder, vault_id=vault, name="f"))
        db.flush()
        db.add(m.Folder(id=under, vault_id=vault, name="u", parent_folder_id=folder))
        db.flush()
        db.add(m.File(id=file, vault_id=vault, folder_id=under, name="f", size_bytes=1, storage_path="blob"))
        db.commit()

    async def delete(db):
        me = db.get(m.User, person)
        return VaultService(db, PermissionService(db)).delete_folder_tree(vault, folder, me)

    def move(on):
        what = "files SET folder_id" if moved == "the file" else "folders SET parent_folder_id"
        on.execute(text(f"UPDATE {what} = NULL WHERE id = '{file if moved == 'the file' else under}'"))
    said, = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'", delete, then=move)
    assert (said.deleted, said.left, said.folder_deleted) == (0, 0, True)
    with sessions() as db:
        assert db.query(m.File.id).filter_by(id=file).one() and (tmp_path / "blob").exists()
        assert db.get(m.Folder, folder) is None


def test_a_folder_and_a_file_deleted_at_once_wait_for_a_lock_beside_the_others(sessions, engine, person, tmp_path,
                                                                               monkeypatch):
    """Their rows are deleted on the event loop (_deleted_off_the_loop): both reach the lock, though the first still
    waits for it, and the loop goes on. Mutation: the call of lock_wait.alone left out."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    vault, folder, inside, beside = (uuid.uuid4() for _ in range(4))
    with sessions() as db:
        kept_tables.install(db)     # asked, before the bytes go, whether a legal hold keeps the file
        kept_chats.install(db)
        db.add(m.Vault(id=vault, name="v", owner_id=person, total_size_bytes=5, file_count=2))
        db.flush()
        db.add(m.Folder(id=folder, vault_id=vault, name="f"))
        db.flush()
        for one, lies_in, size in ((inside, folder, 2), (beside, None, 3)):
            (tmp_path / str(one)).write_bytes(b"x" * size)
            db.add(m.File(id=one, vault_id=vault, folder_id=lies_in, name="n", size_bytes=size, storage_path=str(one)))
        db.commit()

    def delete(what, *ids):
        async def ask(db):
            service = VaultService(db, PermissionService(db))
            said = await api._deleted_off_the_loop(db, getattr(service, what)(*ids, db.get(m.User, person)))
            return said.folder_deleted if said else "gone"
        return ask
    said = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'",
                    delete("deletion_of_folder_tree", vault, folder), delete("deletion_of_file", beside))
    # Neither their bytes nor a note of them (app/core/removal_notes.py), whose directory stays.
    assert said == [True, "gone"] and [path for path in tmp_path.rglob("*") if path.is_file()] == []
    with sessions() as db:
        assert db.query(m.File.id).filter_by(vault_id=vault).count() == 0
        kept = db.get(m.Vault, vault)
        assert (kept.total_size_bytes, kept.file_count) == (0, 0)


def _three_files(sessions, person, tmp_path, monkeypatch):
    """A vault with "a" and "b", and a folder in it with "wanted". That it was opened is not noted: the note is written
    in a thread of its own, and would be one more that waits for the vault's row."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    monkeypatch.setattr(vault_access, "_due", lambda *a: False)
    vault, folder, a, b, c = (uuid.uuid4() for _ in range(5))
    with sessions() as db:
        db.add(m.Vault(id=vault, name="v", owner_id=person, total_size_bytes=3, file_count=3))
        db.flush()
        db.add(m.Folder(id=folder, vault_id=vault, name="f"))
        db.flush()
        for one, lies_in, name in ((a, None, "a"), (b, None, "b"), (c, folder, "wanted")):
            (tmp_path / str(one)).write_bytes(b"x")
            db.add(m.File(id=one, vault_id=vault, folder_id=lies_in, name=name, original_name=name, size_bytes=1,
                          storage_path=str(one), name_bi=name_blind_index(vault, name)))
        db.commit()
    return vault, a, b, c


def _rename_to_wanted(person, vault, file):
    async def ask(db):
        await _bare(api.rename_file)(vault, file, api.FileRename(new_name="wanted"), _request(),
                                     current_user=db.get(m.User, person), db=db, x_vault_password=None)
        return "done"
    return ask


def test_renames_and_a_move_to_one_name_wait_beside_the_others(sessions, engine, person, tmp_path, monkeypatch):
    """A rename takes its vault's row before it looks, a move the file's row. All three reach their lock on the one event
    loop, and one of them gets the name. Mutation: the call of lock_wait.alone left out of _at_once: the first holds up
    the other two."""
    vault, a, b, c = _three_files(sessions, person, tmp_path, monkeypatch)

    async def move(db):
        asked = _request()
        asked.headers["authorization"] = "Bearer none"
        await _bare(api.move_file_endpoint)(vault, c, api.ItemMoveCopy(dest_vault_id=vault), asked,
                                            current_user=db.get(m.User, person), db=db, x_vault_password=None,
                                            x_dest_vault_password=None, x_file_password=None)
        return "done"
    said = _at_once(sessions, engine, f"SELECT 1 FROM vaults, files WHERE vaults.id = '{vault}' AND files.id = '{c}'",
                    _rename_to_wanted(person, vault, a), _rename_to_wanted(person, vault, b), move)
    assert said.count("done") == 1 and set(said) <= {"done", 400, 409}, said     # 409: refused by the index
    with sessions() as db:
        assert db.query(m.File.id).filter_by(vault_id=vault, folder_id=None, name="wanted").count() == 1
        assert db.query(m.File.id).filter_by(vault_id=vault).count() == 3


def test_a_rename_and_the_deletion_of_its_vault_wait_beside_the_others(sessions, engine, person, tmp_path,
                                                                       monkeypatch):
    """The deletion takes the vault's row first too: neither ends the other, whichever comes first."""
    vault, a, _b, _c = _three_files(sessions, person, tmp_path, monkeypatch)

    async def delete(db):
        VaultService(db, PermissionService(db)).delete_vaults_rows_at_once([vault], db.get(m.User, person))
        db.commit()
        return "deleted"
    renamed, deleted = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'",
                                _rename_to_wanted(person, vault, a), delete)
    assert deleted == "deleted" and renamed in ("done", 404)
    with sessions() as db:
        assert db.get(m.Vault, vault) is None and not db.query(m.File.id).filter_by(vault_id=vault).count()


def test_a_file_deleted_as_it_is_renamed_is_not_found(sessions, engine, person, tmp_path, monkeypatch):
    """The rename has found the file and waits; the row is gone when its turn comes. It ended as an internal error.
    Mutation: the row not read again under its lock."""
    vault, a, _b, _c = _three_files(sessions, person, tmp_path, monkeypatch)
    waits, refresh = [], api.Session.refresh

    def gone_meanwhile(self, instance, *args, **kwargs):
        if isinstance(instance, m.File) and not waits:
            waits.append(instance.id)
            with sessions() as other:
                other.query(m.File).filter(m.File.id == a).delete()
                other.commit()
        return refresh(self, instance, *args, **kwargs)
    monkeypatch.setattr(api.Session, "refresh", gone_meanwhile)
    with sessions() as db, pytest.raises(HTTPException) as said:
        run_coroutine(_rename_to_wanted(person, vault, a)(db))
    assert waits == [a] and said.value.status_code == 404


@pytest.mark.parametrize("meanwhile", ["changed", "given to someone else", "deleted"])
def test_a_vaults_password_changed_as_it_was_changed(sessions, engine, person, monkeypatch, meanwhile):
    """Two changes from one password at once: both were told theirs is set, and the first one's was not. Mutation: the
    row not read again before the new password is written."""
    monkeypatch.setattr(vault_access, "_due", lambda *a: False)
    monkeypatch.setattr(api, "_hash_off_the_loop", _hashed)
    with sessions() as db:
        db.add(m.Vault(id=(vault := uuid.uuid4()), name="v", owner_id=person))
        db.commit()
    other = _person(sessions)

    async def change(db):
        await _bare(api.change_vault_password)(vault, {"new_password": "Another-1-word"}, _request(), None, None,
                                               db.get(m.User, person), db)
        return "changed"
    what = {"changed": f"UPDATE vaults SET password_hash = 'x' WHERE id = '{vault}'",
            "deleted": f"DELETE FROM vaults WHERE id = '{vault}'"}.get(
                meanwhile, f"UPDATE vaults SET owner_id = '{other}' WHERE id = '{vault}'")
    said = _at_once(sessions, engine, f"SELECT 1 FROM vaults WHERE id = '{vault}'", change,
                    then=lambda on: on.execute(text(what)))
    assert said == [{"changed": 401, "deleted": 404}.get(meanwhile, 403)]


async def _hashed(fn, *args):
    return "hashed"


@pytest.mark.parametrize("gone", ["vault", "folder"])
def test_a_folder_made_where_the_place_went(sessions, engine, person, tmp_path, monkeypatch, gone):
    """Told that the name is taken, in a vault or a folder that is not there. Mutation: what the database refused not
    told apart."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    with sessions() as db:
        kept_tables.install(db)
        kept_chats.install(db)
        db.add(m.Vault(id=(vault := uuid.uuid4()), name="v", owner_id=person))
        db.flush()
        db.add(m.Folder(id=(folder := uuid.uuid4()), vault_id=vault, name="f"))
        db.commit()

    async def make(db):
        try:
            return VaultService(db, PermissionService(db)).create_folder(vault, "new", db.get(m.User, person),
                                                                         parent_folder_id=folder)
        except FileServiceError as refused:
            return str(refused)
    row = vault if gone == "vault" else folder
    delete = text(f"DELETE FROM {gone}s WHERE id = '{row}'")
    said = _at_once(sessions, engine, f"SELECT 1 FROM {gone}s WHERE id = '{row}'", make,
                    then=lambda on: on.execute(delete))
    assert "deleted" in said[0], said


def test_two_departments_put_under_each_other(sessions, engine, person):
    a, b = uuid.uuid4(), uuid.uuid4()
    with sessions() as db:
        db.add_all(m.Group(id=i, name=str(i)) for i in (a, b))
        db.commit()

    def under(one, parent):
        async def ask(db):
            await _bare(api.update_group)(one, api.GroupUpdate(parent_id=parent), db.get(m.User, person), db,
                                          _request())
            return "moved"
        return ask
    said = _at_once(sessions, engine, f"SELECT 1 FROM groups WHERE id IN ('{a}', '{b}')", under(a, b), under(b, a))
    assert sorted(map(str, said)) == ["400", "moved"]


def test_what_a_removed_department_held_moves_up_one(sessions, person):
    """Mutation: the sub-groups moved up on the objects this session read: they become roots."""
    top, middle, low = (uuid.uuid4() for _ in range(3))
    with sessions() as db:
        for one, parent in ((top, None), (middle, top), (low, middle)):
            db.add(m.Group(id=one, name=str(one), parent_id=parent))
            db.flush()
        db.commit()
        assert [g.id for g in db.get(m.Group, middle).children] == [low]
        run_coroutine(_bare(api.delete_group)(middle, db.get(m.User, person), db, _request()))
    with sessions() as db:
        assert db.get(m.Group, low).parent_id == top and db.get(m.Group, middle) is None


def test_a_department_removed_as_its_parent_is_put_under_what_it_held(sessions, engine, person):
    """Top holds middle, middle holds low. While middle goes (low is put under top), middle is moved out of top, and
    top under low: each allowed by itself. The removal looks in the turn, so no two lie under each other."""
    top, middle, low = (uuid.uuid4() for _ in range(3))
    with sessions() as db:
        for one, parent in ((top, None), (middle, top), (low, middle)):
            db.add(m.Group(id=one, name=str(one), parent_id=parent))
            db.flush()
        db.commit()

    async def gone(db):
        return (await _bare(api.delete_group)(middle, db.get(m.User, person), db, _request())) and "gone"

    async def moved(db):
        route, me = _bare(api.update_group), db.get(m.User, person)
        await route(middle, api.GroupUpdate(parent_id=None), me, db, _request())
        await route(top, api.GroupUpdate(parent_id=low), me, db, _request())
        return "moved"
    said = _at_once(sessions, engine, f"SELECT 1 FROM groups WHERE id = '{low}'", gone, moved)
    with sessions() as db:
        lies = dict(db.query(m.Group.id, m.Group.parent_id).filter(m.Group.id.in_((top, middle, low))).all())
    seen, at = set(), low
    while at is not None:
        assert at not in seen, (said, lies)
        seen.add(at)
        at = lies.get(at)


@pytest.mark.parametrize("other", ["a passkey", "the authenticator app"])
def test_the_two_last_second_factors_removed(sessions, engine, person, monkeypatch, other):
    monkeypatch.setattr(api, "_second_factor_effective", lambda db, user: {"required": True, "allowed": True})
    monkeypatch.setattr(api, "_why_the_second_factor_stays", lambda db, user: None if webauthn_settings.
                        usable_passkeys(db, user.id) else "It is the last one.")
    monkeypatch.setattr(webauthn_settings, "why_a_key_is_no_factor", lambda *a, **k: None)
    monkeypatch.setattr(api, "_passkey_notice", lambda *a, **k: None)
    keys = [uuid.uuid4() for _ in range(2 if other == "a passkey" else 1)]
    with sessions() as db:
        db.add_all(m.WebAuthnCredential(id=k, user_id=person, credential_id=os.urandom(16), public_key_cose=b"x",
                                        cose_alg=-7, uv_initialized=True, label="k") for k in keys)
        if other != "a passkey":
            db.add(m.SecondFactorEnrollment(id=uuid.uuid4(), user_id=person, method="totp", status="active",
                                            confirmed_at=datetime.utcnow()))
        db.commit()

    def passkey(which):
        async def ask(db):
            return await _bare(api.remove_my_passkey)(which, _request(), db.get(m.User, person), db) and "removed"
        return ask

    async def app(db):
        return await _bare(api.disable_second_factor)(_request(), db.get(m.User, person), db) and "removed"
    asked = [passkey(k) for k in keys] + ([] if other == "a passkey" else [app])
    held = f"SELECT 1 FROM webauthn_credentials c WHERE c.user_id = '{person}'"
    if other != "a passkey":
        held = held.replace(" c WHERE", " c JOIN second_factor_enrollments e USING (user_id) WHERE")
    said = _at_once(sessions, engine, held, *asked)
    with sessions() as db:
        left = (db.query(m.WebAuthnCredential).filter_by(user_id=person).count()
                + db.query(m.SecondFactorEnrollment).filter_by(user_id=person).count())
    assert left == 1 and sorted(map(str, said)) == ["409", "removed"], said


def test_public_links_of_both_kinds_share_the_most_one_may_have(sessions, engine, person):
    vault, note, file, tag = (uuid.uuid4() for _ in range(4))
    with sessions() as db:
        db.add_all([m.Vault(id=vault, name="v", owner_id=person), m.Note(id=note, owner_id=person, title="t"),
                    m.NoteLinkTag(id=tag, name=str(tag), is_active=True, auto_enroll_new_users=True,
                                  allowed_targets=["note", "file"], require_secret="none", min_token_len=6)])
        db.flush()
        db.add(m.File(id=file, vault_id=vault, name="f", size_bytes=1, storage_path="x"))
        db.commit()

    async def note_link(db):
        await _bare(api.create_note_link)(api.NoteLinkCreate(note_id=note, tag_id=tag, ttl_hours=24), _request(),
                                          current_user=db.get(m.User, person), db=db)
        return "made"

    async def file_link(db):
        await _bare(api.create_public_link)(api.PublicLinkCreate(
            vault_id=vault, target_type="file", target_file_id=file, tag_id=tag, ttl_hours=24), _request(),
            current_user=db.get(m.User, person), db=db)
        return "made"
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'",
                    note_link, file_link, note_link, file_link)
    assert sorted(map(str, said)) == ["409", "409", "made", "made"]


def test_devices(sessions, engine, person, monkeypatch):
    monkeypatch.setattr(api.settings, "max_devices_per_user", 2)
    monkeypatch.setattr(api, "_page_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_audit_device", lambda *a, **k: None)

    async def register(db):
        await _bare(api.register_device_endpoint)(api.DeviceRegisterRequest(label="Laptop"), db.get(m.User, person),
                                                  db, _request())
        return "made"
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{person}'", *[register] * 4)
    assert sorted(map(str, said)) == ["409", "409", "made", "made"]


def test_wrong_guesses_at_an_emailed_code_each_count(sessions, engine, person):
    """Kept in the database, while the cache is away. Five at once: three may be made, and they end the code."""
    with sessions() as db:
        db.add(m.OtpCode(id=uuid.uuid4(), purpose="p", user_id=person, code_hash=otp_service.hash_code("123456", "x"),
                         attempts=0, max_attempts=3, expires_at=datetime.utcnow() + timedelta(minutes=5)))
        db.commit()

    async def guess(db):
        return otp_service._db_consume_verify(db, otp_service._db_load(db, "p", person), "wrong").reason
    said = _at_once(sessions, engine, f"SELECT 1 FROM otp_codes WHERE user_id = '{person}'", *[guess] * 5)
    assert sorted(said) == ["invalid"] * 3 + ["not_found"] * 2


def test_the_addresses_of_the_last_two_administrators_who_sign_in_by_address(sessions, engine):
    both = [_person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com") for _ in range(2)]
    ids = ", ".join(f"'{i}'" for i in both)
    with sessions() as db:
        db.query(m.User).filter(m.User.id.not_in(both)).update({"email": None})
        db.commit()

    def clear(who):
        async def ask(db):
            user = db.get(m.User, who)
            if api._clearing_email_locks_out_all_admins(db, user):
                return "refused"
            user.email = None
            db.commit()
            return "cleared"
        return ask
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id IN ({ids})", clear(both[0]), clear(both[1]))
    assert sorted(said) == ["cleared", "refused"]


@pytest.mark.parametrize("more", [{"is_locked": True}, {"is_active": False}, {"role": "user"}])
def test_an_administrator_taken_out_with_their_address_as_another_takes_their_own_away(sessions, engine, more):
    """The first locks every administrator's row, the second holds the turn at their addresses and writes its own row.
    Mutation: the turn asked for after the rows, and the database ends one of the two."""
    out, own, by = (_person(sessions, m.RoleEnum.ADMIN, email=f"{secrets.token_hex(4)}@example.com") for _ in range(3))

    async def clear(db):
        user = db.get(m.User, own)
        assert not api._clearing_email_locks_out_all_admins(db, user)
        user.email = None
        db.commit()
        return "cleared"

    async def take_out(db):
        me = db.get(m.User, by)
        with engine.connect() as on:                                 # the other one asks for the turn first
            waits = text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
            while not on.execute(waits).scalar():
                await asyncio.sleep(0.01)
        change = api.UserUpdate(email=None, **more)
        await _bare(api.update_user)(out, change, None, None, me, db, _request())
        return "taken out"
    turn = "SELECT pg_advisory_xact_lock({}, {}) FROM users WHERE id = '{}'".format(*one_at_a_time.ADMIN_ADDRESSES, by)
    assert _at_once(sessions, engine, turn, clear, take_out) == ["cleared", "taken out"]


@pytest.mark.parametrize("meanwhile", ["deleted", "given to someone else", "given a password"])
def test_a_vaults_deletion_that_waited_looks_at_the_vault_again(sessions, engine, person, tmp_path, monkeypatch,
                                                                meanwhile):
    """Two deletions of one vault, or its ownership given away while one waits. Mutation: the vault not read under its
    lock (delete_vault_rows): both answer that they deleted it and the log holds two rows of one deletion, or the
    person who no longer owns it deletes it. Another: ``opened_with`` left out of the route."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    monkeypatch.setattr(vault_access, "_due", lambda *a: False)
    vault, other = uuid.uuid4(), _person(sessions)
    with sessions() as db:
        kept_tables.install(db)     # asked whether a legal hold keeps the vault
        kept_chats.install(db)
        db.add(m.Vault(id=vault, name="v", owner_id=person))
        db.commit()

    async def delete(db):
        await _bare(api.delete_vault)(vault, _request(), None, None, db.get(m.User, person), db)
        return "deleted"
    held = f"SELECT 1 FROM vaults WHERE id = '{vault}'"
    if meanwhile == "deleted":
        assert sorted(map(str, _at_once(sessions, engine, held, delete, delete))) == ["404", "deleted"]
    else:
        what, answer = (f"owner_id = '{other}'", 403) if "someone" in meanwhile else ("password_hash = 'x'", 401)
        change = text(f"UPDATE vaults SET {what} WHERE id = '{vault}'")
        assert _at_once(sessions, engine, held, delete, then=lambda on: on.execute(change)) == [answer]
    with sessions() as db:
        assert db.query(m.Vault.id).filter_by(id=vault).count() == (meanwhile != "deleted")
        assert db.query(m.AuditLog).filter_by(action="vault_deleted", resource_id=str(vault)).count() == \
            (meanwhile == "deleted")


# One more in a list that holds so many: two asked for at once, each of which would be the last there is room for.

def _an_image(db, by):
    return email_studio_router.upload_resource(
        _request(), UploadFile(io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"0" * 20), filename="a.png"), db.get(m.User, by), db)


async def _a_provider(db, by):
    row = sso_providers.create(db, name=secrets.token_hex(4), by=db.get(m.User, by))
    db.commit()
    return row


async def _an_expected_detection(db, by):
    entry = tripwire_expected.add(db, detector_id="heartbeat", match={"client_ip": "192.0.2.7"}, reason="a test",
                                  actor=db.get(m.User, by))
    db.commit()
    return entry


@pytest.mark.parametrize("one_more, table, module, most", [
    (_an_image, m.EmailResource, email_studio_router, "_MAX_RESOURCE_COUNT"),
    (_a_provider, m.SsoProvider, sso_providers, "MAX_PROVIDERS"),
    (_an_expected_detection, m.TripwireExpected, tripwire_expected, "MAX_LIVE_PER_DETECTOR"),
], ids=["images", "providers", "expected detections"])
def test_two_that_come_at_once_do_not_pass_what_a_list_holds(sessions, engine, person, monkeypatch, one_more, table,
                                                             module, most):
    """Mutation: the turn taken out, or the images not counted again in it."""
    monkeypatch.setattr(email_studio_router, "_rate_limit", lambda *a, **k: None)
    monkeypatch.setattr(email_studio_router, "_audit", lambda *a, **k: None)
    with sessions() as db:
        monkeypatch.setattr(module, most, db.query(table).count() + 1)

    async def ask(db):
        try:
            return "made" if await one_more(db, person) else None
        except (HTTPException, sso_providers.Conflict, tripwire_expected.Refused):
            return "refused"
    lock = f"SELECT pg_advisory_xact_lock({one_at_a_time.SHORT_LISTS[0]}, {one_at_a_time.SHORT_LISTS[1]}) FROM users"
    assert sorted(_at_once(sessions, engine, f"{lock} WHERE id = '{person}'", ask, ask)) == ["made", "refused"]


@pytest.mark.parametrize("whose", ["asks", "asked"])
def test_contact_requests_at_once_do_not_pass_how_many_may_wait(sessions, engine, person, monkeypatch, whose):
    """Of one person to two, and of two to one. Mutation: the turn taken out."""
    monkeypatch.setattr(contacts, "PENDING_CAP" if whose == "asks" else "INCOMING_CAP", 1)
    others = [_person(sessions), _person(sessions)]
    pairs = [(person, one) if whose == "asks" else (one, person) for one in others]

    def ask(me, target):
        async def one(db):
            contacts.take_asking_turn(db, me)
            if contacts.waiting_from(db, me) >= contacts.PENDING_CAP:
                return "refused"
            return contacts.deliver(db, me, target).outcome
        return one
    held = f"SELECT pg_advisory_xact_lock({contacts.PAIR_LOCK}, hashtext('{whose}:{person}')) FROM users"
    said = _at_once(sessions, engine, f"{held} WHERE id = '{person}'", *(ask(*pair) for pair in pairs))
    assert sorted(said) == sorted([contacts.DELIVERED, "refused" if whose == "asks" else contacts.NOT_DELIVERED])


def test_a_contact_request_is_counted_in_the_askers_turn():
    source = inspect.getsource(api.send_contact_request)
    assert 0 < source.index("take_asking_turn(db") < source.index("waiting_from(db") < source.index("contacts.deliver(")
