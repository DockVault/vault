"""Move to my vault: what an upload link received, moved into its owner's main vault (POST
/receivers/{receiver_id}/move-to-main-vault, app/core/upload_link_move.py).

The files go into "Uploaded files/<the link's label>" in the main vault, with the link's folders made again there, each
file through the move the file route makes (VaultService.move_file): the owner's limits hold, and a file that does not
fit stays in the link's vault, whole, named in the answer with the reason, for a second press. A main vault that is
zero-knowledge or has a password of its own, a link vault with a password of its own, or no main vault: refused,
moving nothing. Only the link's owner, never a temporary session. One move of a link at a time.

Offline, on the real routes and a real database (tests/test_account_limits_enforcement.py's people);
tests/test_upload_link_move_to_main_vault_pg.py runs two presses at once on PostgreSQL.
"""
import uuid
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from test_account_limits_enforcement import (  # noqa: F401
    KIB, MIB, _own, _personal_links, _raw, _request, _rows, al, api, m, people, world)

from app.api import default_vault_router as dr
from app.core import upload_link_move as ulm
from app.core.authorization import PermissionService
from app.services import vault_service as vs

pytestmark = pytest.mark.unit


@pytest.fixture
def mia(people, monkeypatch):  # noqa: F811 -- the fixture imported above
    """mia under the personal profile with upload links on, her main vault made (as her first page makes it), and
    the bearer token of a request read as her account."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    monkeypatch.setattr(api, "_user_for_token",
                        lambda token, db, let_in_before: db.get(m.User, uuid.UUID(token)))
    main = _main(people.w, people.mia)
    assert main["available"] is True, main
    return SimpleNamespace(w=people.w, id=people.mia, owen=people.owen, tag=tag, main=uuid.UUID(main["vault_id"]))


def _main(w, user_id):
    with w.factory() as db:
        return _raw(dr.get_default_vault)(request=_request(), current_user=db.get(m.User, user_id), db=db)


def _link(p, label="Signed pages"):
    """An upload link of mia's, through its route: (its id, its vault's id)."""
    with p.w.factory() as db:
        made = run_coroutine(_raw(api.create_receiver)(
            payload=api.ReceiverCreate(tag_id=p.tag, label=label, max_total_bytes=MIB), request=_request(),
            current_user=db.get(m.User, p.id), db=db))
    return uuid.UUID(made["id"]), _rows(p.w, "receivers", id=uuid.UUID(made["id"]))[0]["vault_id"]


def _folder(p, vault_id, name, parent=None):
    with p.w.factory() as db:
        svc = vs.VaultService(db, PermissionService(db))
        return svc.create_folder(vault_id, name, db.get(m.User, p.id), parent_folder_id=parent).id


def _put(p, vault_id, name, data, folder=None):
    """A file stored through the real streaming upload and its finish, as mia."""
    with p.w.factory() as db:
        svc = vs.VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(vault_id, name, db.get(m.User, p.id), folder_id=folder,
                                              mime_type="application/octet-stream")
        with ctx:
            ctx.write_chunk(data)
        return svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum()).id


def _read(p, file_id):
    with p.w.factory() as db:
        reader = vs.VaultService(db, PermissionService(db)).open_download_stream(
            file_id, db.get(m.User, p.id), allow_share=False)
        try:
            return b"".join(reader.chunks())
        finally:
            reader.close()


def _tree(p, vault_id):
    """What a vault holds: {file name: its bytes, "folder name/": what it holds}, names read through the service."""
    with p.w.factory() as db:
        folders = [(f.id, f.parent_folder_id, f.name) for f in
                   db.query(m.Folder).filter(m.Folder.vault_id == uuid.UUID(str(vault_id))).all()]
        files = [(f.id, f.folder_id, f.original_name) for f in
                 db.query(m.File).filter(m.File.vault_id == uuid.UUID(str(vault_id))).all()]

    def node(parent):
        out = {name: _read(p, fid) for fid, at, name in files if at == parent}
        out.update({name + "/": node(fid) for fid, at, name in folders if at == parent})
        return out
    return node(None)


def _root_names(p, vault_id):
    with p.w.factory() as db:
        return sorted(f.name for f in db.query(m.Folder).filter(m.Folder.vault_id == uuid.UUID(str(vault_id)),
                                                                 m.Folder.parent_folder_id.is_(None)).all())


def _move(p, receiver_id, user_id=None, temp=False):
    user_id = user_id or p.id
    request = SimpleNamespace(headers={"authorization": f"Bearer {user_id}"}, client=SimpleNamespace(host="192.0.2.8"),
                              url=SimpleNamespace(path="/"), method="POST")
    with p.w.factory() as db:
        user = db.get(m.User, user_id)
        if temp:
            user._is_temp_session = True
        return run_coroutine(_raw(api.move_receiver_files_to_main_vault)(
            receiver_id=receiver_id, request=request, current_user=user, db=db))


def _refused(p, receiver_id, **kw):
    with pytest.raises(api.HTTPException) as refused:
        _move(p, receiver_id, **kw)
    return refused.value.status_code, refused.value.detail


def _audit(p, action):
    return _rows(p.w, "audit_logs", action=action)


def test_the_files_move_into_uploaded_files_under_the_links_label_with_its_folders(mia):
    link, drop = _link(mia)
    scans = _folder(mia, drop, "Scans")
    year = _folder(mia, drop, "2026", parent=scans)
    _folder(mia, drop, "Empty")
    _put(mia, drop, "cover.pdf", b"cover")
    _put(mia, drop, "page-1.pdf", b"page one", folder=scans)
    _put(mia, drop, "page-2.pdf", b"page two", folder=year)

    answer = _move(mia, link)

    assert sorted(f["name"] for f in answer["moved"]) == ["cover.pdf", "page-1.pdf", "page-2.pdf"]
    assert answer["not_moved"] == [] and answer["left"] == 0 and answer["status"] == "active"
    assert (answer["moved_count"], answer["not_moved_count"]) == (3, 0)
    assert (answer["vault_id"], answer["root_folder_name"], answer["folder_name"]) == (
        str(mia.main), "Uploaded files", "Signed pages")
    assert _tree(mia, mia.main) == {"Shared/": {}, "Uploaded files/": {"Signed pages/": {
        "cover.pdf": b"cover", "Empty/": {},
        "Scans/": {"page-1.pdf": b"page one", "2026/": {"page-2.pdf": b"page two"}}}}}
    # The link's vault is empty, and the link and its vault stay as they were.
    assert _tree(mia, drop) == {}
    assert _rows(mia.w, "vaults", id=drop)[0]["is_active"] and not _rows(mia.w, "receivers", id=link)[0]["revoked"]
    moved = _audit(mia, "file_move")
    assert len(moved) == 3 and all(r["details"]["receiver_id"] == str(link) for r in moved)
    (summary,) = _audit(mia, "receiver_moved_to_main_vault")
    assert summary["status"] == "success" and summary["resource_id"] == str(link)
    assert (summary["details"]["moved"], summary["details"]["not_moved"]) == (3, 0)


def test_uploaded_files_is_used_when_there_and_a_taken_label_takes_the_next_free_name(mia):
    """A folder "Uploaded files" of mia's own is used, what is in it untouched; the label's name is taken there, so
    the files go into "Signed pages (2)", and a later press into "(3)". A link without a label: "Upload link"."""
    root = _folder(mia, mia.main, "Uploaded files")
    _folder(mia, mia.main, "Signed pages", parent=root)
    _put(mia, mia.main, "mine.txt", b"mine", folder=root)
    link, drop = _link(mia)
    _put(mia, drop, "a.txt", b"a")
    assert _move(mia, link)["folder_name"] == "Signed pages (2)"
    _put(mia, drop, "b.txt", b"b")
    assert _move(mia, link)["folder_name"] == "Signed pages (3)"
    unnamed, its_vault = _link(mia, label=None)
    _put(mia, its_vault, "c.txt", b"c")
    assert _move(mia, unnamed)["folder_name"] == "Upload link"
    assert _tree(mia, mia.main)["Uploaded files/"] == {
        "mine.txt": b"mine", "Signed pages/": {}, "Signed pages (2)/": {"a.txt": b"a"},
        "Signed pages (3)/": {"b.txt": b"b"}, "Upload link/": {"c.txt": b"c"}}
    assert _root_names(mia, mia.main) == ["Shared", "Uploaded files"], "the one there, no second"


def test_a_label_is_taken_as_a_folder_name_takes_it():
    assert ulm.label_folder_name(" ../Q3/reports.. ") == "Q3reports"
    assert ulm.label_folder_name("a\x00b\x07c") == "abc"
    assert ulm.label_folder_name(" .. ") == ulm.label_folder_name(None) == "Upload link"
    assert len(ulm.label_folder_name("x" * 300)) == ulm.LABEL_MAX


def test_a_file_that_does_not_fit_stays_in_the_links_vault_whole_and_a_second_press_moves_it(mia):
    """mia's file size is lowered below one file: the others move, that one stays where it was, readable, and the
    answer names it with the limit's own sentence. With the limit raised, a second press moves it. Then the main
    vault's own size: what does not fit there stays too."""
    link, drop = _link(mia)
    scans = _folder(mia, drop, "Scans")
    big = _put(mia, drop, "big.bin", b"B" * (12 * KIB), folder=scans)
    _put(mia, drop, "small.bin", b"s" * KIB, folder=scans)
    _own(mia.w, mia.id, file_size_limit_bytes=8 * KIB)

    answer = _move(mia, link)

    assert [f["name"] for f in answer["moved"]] == ["small.bin"]
    assert answer["not_moved"] == [{"id": str(big), "name": "big.bin",
                                    "reason": al.file_size_refusal(12 * KIB, 8 * KIB, own=True)}]
    assert _tree(mia, drop) == {"Scans/": {"big.bin": b"B" * (12 * KIB)}}, "kept whole, its folder too"
    (summary,) = _audit(mia, "receiver_moved_to_main_vault")
    assert summary["status"] == "failure" and summary["details"]["not_moved"] == 1

    _own(mia.w, mia.id, file_size_limit_bytes=None)
    again = _move(mia, link)
    assert [f["id"] for f in again["moved"]] == [str(big)] and again["not_moved"] == []
    assert _tree(mia, mia.main)["Uploaded files/"] == {
        "Signed pages/": {"Scans/": {"small.bin": b"s" * KIB}},
        "Signed pages (2)/": {"Scans/": {"big.bin": b"B" * (12 * KIB)}}}
    assert _tree(mia, drop) == {}

    # The main vault's own size: room for one more file of 3 KiB, not two.
    _put(mia, drop, "one.bin", b"1" * (3 * KIB))
    _put(mia, drop, "two.bin", b"2" * (3 * KIB))
    stored = _rows(mia.w, "vaults", id=mia.main)[0]["total_size_bytes"]
    with mia.w.engine.begin() as c:
        t = mia.w.md.tables["vaults"]
        c.execute(t.update().where(t.c.id == mia.main).values(size_limit=stored + 4 * KIB))
    third = _move(mia, link)
    assert [f["name"] for f in third["moved"]] == ["one.bin"]
    assert [(f["name"], f["reason"]) for f in third["not_moved"]] == [("two.bin", vs._COPY_REFUSALS["vault"])]
    assert _tree(mia, drop) == {"two.bin": b"2" * (3 * KIB)}


def test_a_file_whose_original_goes_as_its_copy_is_stored_is_moved_and_said_so(mia, monkeypatch):
    """A file deleted in the link's vault (by its owner, or the expiry sweep) between its copy's store and its removal
    from there: the removal finds nothing. Its copy is in the main vault, so it is moved, with a note saying the
    original went meanwhile, and its file_move audit row is written. One deleted before its copy is stored is not
    moved, as before."""
    link, drop = _link(mia)
    after = _put(mia, drop, "after.txt", b"a")
    before = _put(mia, drop, "before.txt", b"b")
    real_delete, real_copy = vs.VaultService.delete_file, vs.VaultService._stream_copy_file_record

    def meanwhile(file_id):
        """Its owner deletes it, on a session of their own."""
        with mia.w.factory() as other:
            real_delete(vs.VaultService(other, PermissionService(other)), file_id, other.get(m.User, mia.id))

    def deleted_after_the_copy(self, file_id, user, *args, reason="deleted", **kw):
        if reason == "moved" and file_id == after:
            meanwhile(file_id)
        return real_delete(self, file_id, user, *args, reason=reason, **kw)

    def deleted_before_the_copy(self, source_file, user, *args, **kw):
        if source_file.id == before:
            meanwhile(source_file.id)
        return real_copy(self, source_file, user, *args, **kw)
    monkeypatch.setattr(vs.VaultService, "delete_file", deleted_after_the_copy)
    monkeypatch.setattr(vs.VaultService, "_stream_copy_file_record", deleted_before_the_copy)

    answer = _move(mia, link)

    (moved,) = answer["moved"]
    assert (moved["id"], moved["name"], moved["note"]) == (str(after), "after.txt", ulm.ORIGINAL_GONE)
    assert answer["not_moved"] == [{"id": str(before), "name": "before.txt", "reason": ulm.FILE_GONE}]
    assert _tree(mia, mia.main)["Uploaded files/"] == {"Signed pages/": {"after.txt": b"a"}}
    assert _tree(mia, drop) == {}
    (row,) = _audit(mia, "file_move")
    assert (row["resource_id"], row["details"]["new_file_id"]) == (str(after), moved["new_id"])


def test_a_press_that_moves_nothing_leaves_only_uploaded_files_in_the_main_vault(mia):
    """The folder it made for the link goes again; "Uploaded files", which it made too, stays: the moves of every
    link share it."""
    link, drop = _link(mia)
    folder = _folder(mia, drop, "Scans")
    _put(mia, drop, "big.bin", b"B" * (12 * KIB), folder=folder)
    _own(mia.w, mia.id, file_size_limit_bytes=8 * KIB)
    answer = _move(mia, link)
    assert answer["moved"] == [] and len(answer["not_moved"]) == 1 and answer["folder_id"] is None
    assert answer["root_folder_id"] is not None
    assert _tree(mia, mia.main) == {"Shared/": {}, "Uploaded files/": {}}
    assert _tree(mia, drop) == {"Scans/": {"big.bin": b"B" * (12 * KIB)}}


def test_a_press_that_moves_nothing_keeps_uploaded_files_for_another_links_move_that_found_it(mia, monkeypatch):
    """Two links' moves take a turn each, so they run at once: the second finds "Uploaded files", which the first
    made, and makes its own folder in it after the first, which moved nothing, has cleaned up. That folder is
    made where the second found it: "Uploaded files" was not taken away under it."""
    first, first_drop = _link(mia, "First")
    _put(mia, first_drop, "big.bin", b"B" * (12 * KIB))
    second, second_drop = _link(mia, "Second")
    _put(mia, second_drop, "small.bin", b"s" * KIB)
    _own(mia.w, mia.id, file_size_limit_bytes=8 * KIB)
    found, real_root = [], ulm._root_folder

    def found_while_the_first_press_ran(*args, **kw):
        if not found:
            found.append(real_root(*args, **kw))
        return found[0]
    monkeypatch.setattr(ulm, "_root_folder", found_while_the_first_press_ran)

    assert _move(mia, first)["moved"] == []
    answer = _move(mia, second)

    assert [f["name"] for f in answer["moved"]] == ["small.bin"] and answer["root_folder_id"] == str(found[0])
    assert _tree(mia, mia.main) == {"Shared/": {}, "Uploaded files/": {"Second/": {"small.bin": b"s" * KIB}}}
    assert _tree(mia, first_drop) == {"big.bin": b"B" * (12 * KIB)}


def test_an_empty_links_vault_moves_nothing_and_makes_no_folder(mia):
    link, _drop = _link(mia)
    answer = _move(mia, link)
    assert (answer["moved"], answer["not_moved"], answer["folder_id"], answer["left"]) == ([], [], None, 0)
    assert _tree(mia, mia.main) == {"Shared/": {}}


def test_past_the_most_one_press_moves_the_rest_waits_for_the_next(mia, monkeypatch):
    monkeypatch.setattr(vs.VaultService, "_COPY_MAX_ITEMS", 2)
    link, drop = _link(mia)
    for name in ("1.txt", "2.txt", "3.txt"):
        _put(mia, drop, name, name.encode())
    first = _move(mia, link)
    assert (len(first["moved"]), first["left"]) == (2, 1)
    second = _move(mia, link)
    assert (len(second["moved"]), second["left"]) == (1, 0) and _tree(mia, drop) == {}


@pytest.mark.parametrize("case", ["no main vault", "zero-knowledge main vault", "main vault password",
                                  "link vault password", "confidential link"])
def test_a_move_that_cannot_be_made_for_the_owner_is_refused_and_moves_nothing(mia, case):
    link, drop = _link(mia)
    _put(mia, drop, "a.txt", b"a")
    folders = sorted(str(f["id"]) for f in _rows(mia.w, "folders"))
    password = "$argon2id$v=19$m=65536,t=3,p=4$x$y"
    with mia.w.engine.begin() as c:
        vaults, receivers = mia.w.md.tables["vaults"], mia.w.md.tables["receivers"]
        if case == "no main vault":
            c.execute(mia.w.md.tables["system_folders"].delete())
            c.execute(mia.w.md.tables["default_vaults"].delete())
        elif case == "zero-knowledge main vault":
            c.execute(vaults.update().where(vaults.c.id == mia.main).values(type="zero_knowledge"))
        elif case == "main vault password":
            c.execute(vaults.update().where(vaults.c.id == mia.main).values(password_hash=password))
        elif case == "link vault password":
            c.execute(vaults.update().where(vaults.c.id == drop).values(password_hash=password))
        else:
            c.execute(receivers.update().where(receivers.c.id == link).values(kind="confidential"))
    said = {"no main vault": ulm.NO_MAIN_VAULT, "zero-knowledge main vault": ulm.MAIN_ZERO_KNOWLEDGE,
            "main vault password": ulm.MAIN_PASSWORD, "link vault password": ulm.DROP_PASSWORD,
            "confidential link": ulm.CONFIDENTIAL}[case]
    assert _refused(mia, link) == (409, said)
    assert [f["vault_id"] for f in _rows(mia.w, "files")] == [drop]
    assert sorted(str(f["id"]) for f in _rows(mia.w, "folders")) == folders, "no folder made"
    assert _audit(mia, "receiver_moved_to_main_vault") == []


def test_only_the_links_owner_moves_its_files_and_never_a_temporary_session(mia):
    link, drop = _link(mia)
    _put(mia, drop, "a.txt", b"a")
    assert _refused(mia, link, user_id=mia.owen) == (404, "Upload link not found")
    assert _refused(mia, uuid.uuid4()) == (404, "Upload link not found")
    assert _refused(mia, link, temp=True) == (403, "A temporary session cannot manage upload links.")
    assert [f["vault_id"] for f in _rows(mia.w, "files")] == [drop]


@pytest.mark.parametrize("group", ["FILE_DELETE", "FOLDER_MANAGE"])
def test_it_asks_what_a_move_asks_deleting_files_and_making_folders(mia, group):
    """The file move route's group (asked again once the move has its slot: the route's decorator asks it at the
    door) and the folders' group, for the folders it makes in the main vault."""
    link, drop = _link(mia)
    _put(mia, drop, "a.txt", b"a")
    folders = sorted(str(f["id"]) for f in _rows(mia.w, "folders"))
    with mia.w.engine.begin() as c:
        t = mia.w.md.tables["user_endpoint_permissions"]
        c.execute(t.delete().where((t.c.user_id == mia.id) & (t.c.endpoint_group == group)))
    status, detail = _refused(mia, link)
    assert status == 403 and detail.endswith("Required permission: " + group), detail
    assert [f["vault_id"] for f in _rows(mia.w, "files")] == [drop]
    assert sorted(str(f["id"]) for f in _rows(mia.w, "folders")) == folders, "no folder made"


def test_a_press_while_another_move_of_the_link_runs_is_told_so_and_makes_nothing(mia):
    """The link's turn held (as a move in progress holds it): the press is told so at once, and no folder is made.
    Once it is let go, the press moves the files. tests/test_upload_link_move_to_main_vault_pg.py holds it on
    PostgreSQL, where it is an advisory lock."""
    link, drop = _link(mia)
    _put(mia, drop, "a.txt", b"a")
    with mia.w.factory() as db:
        with ulm.turn(db, link) as held:
            assert held is db
            assert _refused(mia, link) == (409, ulm.BUSY)
            with ulm.turn(db, uuid.uuid4()) as other:
                assert other is db, "another link's turn is its own"
    assert _tree(mia, mia.main) == {"Shared/": {}}
    assert [f["name"] for f in _move(mia, link)["moved"]] == ["a.txt"]


def test_the_answer_says_an_ended_links_status_so_the_page_offers_no_second_ending(mia):
    link, drop = _link(mia)
    _put(mia, drop, "a.txt", b"a")
    with mia.w.engine.begin() as c:
        t = mia.w.md.tables["receivers"]
        c.execute(t.update().where(t.c.id == link).values(revoked=True))
    assert _move(mia, link)["status"] == "revoked"
