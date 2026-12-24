"""A folder that somebody changes or deletes while it is copied, on a real PostgreSQL in a throwaway container (docker;
VaultService.copy_folder). Its files are copied one after the other, and what goes comes between two of them: read once
at the start, the next one was "busy, try again", half a copy stayed and nothing was recorded. The change comes after
the first file is copied. Mutation: the files, or the folders, not read again: red."""
import contextlib
import os
import secrets
import uuid

import pytest

from test_replacing_a_file_pg import _finish, _open, _session, pg_url, signed_in, world  # noqa: F401
from app.core import models as m
from app.core.authorization import PermissionService
from app.services import vault_service as vs

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def tree(signed_in):                                                                         # noqa: F811
    """The folder "top" with a.txt, b.txt and c.txt, and in it "sub" with s.txt: six, and a folder to copy it to."""
    w = signed_in
    with contextlib.closing(_session(w)) as db:
        service, me = _service(w, db)
        w.top = service.create_folder(w.vault, "top-" + secrets.token_hex(3), me).id
        w.sub = service.create_folder(w.vault, "sub", me, parent_folder_id=w.top).id
        w.dest = service.create_folder(w.vault, "dest", me).id
        w.files = {name: uuid.UUID(_finish(w, _open(w, name, name.encode(), folder_id=folder))["id"])
                   for name, folder in (("a.txt", w.top), ("b.txt", w.top), ("c.txt", w.top), ("s.txt", w.sub))}
    return w


def _service(w, db):
    return vs.VaultService(db, PermissionService(db)), db.get(m.User, w.owner)


def _copied(w, monkeypatch, meanwhile):
    """The copy, with ``meanwhile`` done by another request once its first file is there: what was raised or None, and
    the names the copy holds."""
    real, left = vs.VaultService._copy_file_record, [meanwhile]

    def record(self, source, *args, **kwargs):
        first = source.id
        new = real(self, source, *args, **kwargs)
        if left:
            with contextlib.closing(_session(w)) as other:
                left.pop()(*_service(w, other), first)
        return new
    monkeypatch.setattr(vs.VaultService, "_copy_file_record", record)
    raised = None
    with contextlib.closing(_session(w)) as db:
        service, me = _service(w, db)
        try:
            service.copy_folder(w.top, me, w.vault, w.dest)
        except vs.FileServiceError as e:
            raised = e
        db.rollback()
        holds, level = [], [w.dest]
        while level:
            holds += [f.name for f in db.query(m.File).filter(m.File.folder_id.in_(level))]
            level = [f.id for f in db.query(m.Folder).filter(m.Folder.parent_folder_id.in_(level))]
    return raised, sorted(holds)


@pytest.mark.parametrize("what, copied", [("the next files", 4), ("the whole folder", 2), ("a file further down", 5),
                                          ("a folder further down", 4)])
def test_what_is_deleted_meanwhile_is_missing_and_it_is_said(tree, monkeypatch, what, copied):
    w = tree

    def meanwhile(service, me, first):
        if what == "the next files":
            for file_id in {w.files[name] for name in ("a.txt", "b.txt", "c.txt")} - {first}:
                service.delete_file(file_id, me)
        elif what == "a file further down":
            service.delete_file(w.files["s.txt"], me)
        else:
            service.delete_folder_tree(w.vault, w.top if what == "the whole folder" else w.sub, me)
    raised, holds = _copied(w, monkeypatch, meanwhile)
    assert isinstance(raised, vs.SourceChangedError), raised
    assert (raised.copied, raised.found) == (copied, 6)
    assert len(holds) == {"the next files": 2, "the whole folder": 1}.get(what, 3)


@pytest.mark.parametrize("what", ["deleted", "replaced"])
def test_something_new_further_down_does_not_make_up_for_what_is_missing(tree, monkeypatch, what):
    """One file went, another came to a folder not reached yet: as many were copied as there had been, and the copy was
    called whole. Mutation: what was left out not counted."""
    w, went = tree, []

    def meanwhile(service, me, first):
        name = next(n for n in ("a.txt", "b.txt", "c.txt") if w.files[n] != first)
        went.append(name)
        if what == "deleted":
            service.delete_file(w.files[name], me)
        else:
            _finish(w, _open(w, name, b"a newer text", folder_id=w.top), replaces=[str(w.files[name])])
        _finish(w, _open(w, "extra.txt", b"extra", folder_id=w.sub))
    raised, holds = _copied(w, monkeypatch, meanwhile)
    assert isinstance(raised, vs.SourceChangedError) and (raised.copied, raised.found) == (6, 7)
    assert holds == sorted({"a.txt", "b.txt", "c.txt", "s.txt", "extra.txt"} - set(went))


def test_a_folder_deleted_as_the_one_before_it_is_copied_is_left_out(tree, monkeypatch):
    """Both had been listed: the second is looked for again as its turn comes."""
    w, real, gone = tree, vs.VaultService._copy_folder_recursive, []
    with contextlib.closing(_session(w)) as db:
        service, me = _service(w, db)
        both = {w.sub, service.create_folder(w.vault, "sub two", me, parent_folder_id=w.top).id}

    def recursive(self, folder, user, vault_id, parent, counter):
        this = folder.id
        copy_id = real(self, folder, user, vault_id, parent, counter)
        if this in both and not gone:
            gone.extend(both - {this})
            with contextlib.closing(_session(w)) as other:
                service, me = _service(w, other)
                service.delete_folder_tree(w.vault, gone[0], me)
        return copy_id
    monkeypatch.setattr(vs.VaultService, "_copy_folder_recursive", recursive)
    raised, _holds = _copied(w, monkeypatch, lambda *_: None)
    assert isinstance(raised, vs.SourceChangedError), raised
    assert (raised.copied, raised.found) == (5 if gone == [w.sub] else 6, 7)


def test_a_file_deleted_as_it_is_read_is_left_out(tree, monkeypatch):
    """After it was looked for, before its bytes were opened."""
    w, real, left = tree, vs.VaultService.open_download_stream, [True]

    def opened(self, file_id, *args, **kwargs):
        if left:
            left.pop()
            with contextlib.closing(_session(w)) as other:
                service, me = _service(w, other)
                service.delete_file(file_id, me)
        return real(self, file_id, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, "open_download_stream", opened)
    raised, holds = _copied(w, monkeypatch, lambda *_: None)
    assert isinstance(raised, vs.SourceChangedError) and (raised.copied, raised.found) == (5, 6)
    assert len(holds) == 3


def test_a_file_whose_bytes_are_missing_is_a_fault_that_is_told(tree, monkeypatch):
    """It stands, so nobody deleted it: never counted as something that went. Mutation: every "not found" left out."""
    w = tree

    def meanwhile(service, me, first):
        for row in service.db.query(m.File).filter(m.File.vault_id == w.vault, m.File.folder_id == w.sub):
            os.remove(service.storage_path / row.storage_path)
    raised, _holds = _copied(w, monkeypatch, meanwhile)
    assert raised is not None and not isinstance(raised, vs.SourceChangedError)
    assert isinstance(raised, vs.FileNotFoundError), raised


def test_a_copy_deleted_before_the_answer_is_not_called_whole(tree, monkeypatch):
    """The copied folder alone went, once everything was in it. Mutation: the copy not looked for: red."""
    w, real = tree, vs.VaultService._copy_folder_recursive

    def recursive(self, folder, user, vault_id, parent, counter):
        copy_id = real(self, folder, user, vault_id, parent, counter)
        if parent == w.dest:
            with contextlib.closing(_session(w)) as other:
                service, me = _service(w, other)
                service.delete_folder_tree(w.vault, copy_id, me)
        return copy_id
    monkeypatch.setattr(vs.VaultService, "_copy_folder_recursive", recursive)
    raised, holds = _copied(w, monkeypatch, lambda *_: None)
    assert isinstance(raised, vs.DestinationGoneError) and raised.gone == "copy" and holds == []


def test_an_untouched_folder_is_copied_whole(tree, monkeypatch):
    raised, holds = _copied(tree, monkeypatch, lambda *_: None)
    assert raised is None and holds == ["a.txt", "b.txt", "c.txt", "s.txt"]
