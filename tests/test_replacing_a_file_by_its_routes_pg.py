"""What a write may replace, asked of the routes themselves (docker; test_replacing_a_file_pg.py asks the service).

A copy, a move and a direct upload are sent to the route's own function, on a real PostgreSQL in a throwaway container.
A file that is replaced is gone for good, so each of them asks two things: is it one of the files the write was told it
may replace, and may this person delete in that vault. The two are held apart here: each refusal is of a write that
passes the other question.
"""
import inspect
import io
import secrets
import uuid
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chunked_finish_cancelled_pg import MIB, REQUEST, _state, signed_in  # noqa: E402,F401
from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from test_replacing_a_file_pg import _files, _finish, _once, _open, _stored  # noqa: E402
from test_upload_link_finish_pg import _session, world  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def web(signed_in, monkeypatch):  # noqa: F811
    """The vault of test_replacing_a_file_pg.py, ``there``, a second one of its owner's, and ``bob``, a member of both
    who may write in the second and not delete. No transfer slot is waited for."""
    async def no_wait(db, *_, **__):
        db.rollback()
    monkeypatch.setattr(api, "_admitted_holding_no_connection", no_wait)
    w = signed_in
    db = _session(w)
    try:
        w.there = vs.VaultService(db, PermissionService(db)).create_vault(
            name="there-" + secrets.token_hex(3), owner=db.get(m.User, w.owner), description="d",
            vault_type="standard", size_limit=16 * MIB).id
    finally:
        db.close()
    with w.engine.begin() as c:
        w.bob = _person(c, "bob-" + secrets.token_hex(3))
        for vault, may_delete in ((w.vault, True), (w.there, False)):
            c.execute(m.vault_members.insert().values(vault_id=vault, user_id=w.bob, read_permission=True,
                                                      write_permission=True, delete_permission=may_delete))
    return w


def _limited(w, user, *there):
    """``user`` as a temporary credential: everything in the first vault, and these capabilities in the second."""
    user._is_temp_session, user._temp_vault_mode, user._temp_scope = True, "selected", {"caps": []}
    user._temp_vault_caps = {str(w.vault): ["file.download", "file.upload", "file.delete", "vault.see_files"],
                             str(w.there): list(there)}
    return user


def _ask(w, monkeypatch, act, file_id, who=None, limited=None, **said):
    """Copy or move the file into the second vault as ``who`` (the owner, when nobody is said)."""
    db = _session(w)
    try:
        user = db.get(m.User, who or w.owner)
        if limited is not None:
            _limited(w, user, *limited)
        with monkeypatch.context() as his:
            his.setattr(api, "_admitted_again", lambda db, token, vid, *a, **k: (user, db.get(m.Vault, vid)))
            return run_coroutine(inspect.unwrap(getattr(api, f"{act}_file_endpoint"))(
                w.vault, uuid.UUID(file_id), api.ItemMoveCopy(dest_vault_id=w.there, **said), REQUEST, user, db,
                None, None, None))
    except api.HTTPException as refused:
        return refused
    finally:
        db.close()


def _in_the_way(w, monkeypatch):
    """Two files of one name: the one to copy or move, and the one that stands in the second vault."""
    first = _stored(w, data=b"the old one")
    there = _ask(w, monkeypatch, "copy", first, replaces="none")["id"]
    return _stored(w, data=b"the new one"), there


@pytest.mark.parametrize("act", ["copy", "move"])
def test_a_file_that_was_not_named_stays(web, monkeypatch, act):
    """Its owner may delete it, so only the word of what may be replaced is between the two. Mutation: the route does
    not pass that word on -> whatever has the name goes."""
    w = web
    mine, there = _in_the_way(w, monkeypatch)
    for said in ("none", [str(uuid.uuid4())], [mine]):
        for by_name in ({}, {"replace_same_name": True}):
            refused = _ask(w, monkeypatch, act, mine, replaces=said, **by_name)
            assert refused.status_code == 409 and refused.more["reason"] == "name_taken", (said, refused)
            assert refused.more["can_replace"] and [f["id"] for f in refused.more["standing"]] == [there]
            assert _files(w, w.there) == {there: ("plan.txt", b"the old one")} and mine in _files(w)
    new = _ask(w, monkeypatch, act, mine, replaces=[there])["id"]
    assert _files(w, w.there) == {new: ("plan.txt", b"the new one")}
    assert (mine in _files(w)) is (act == "copy")


@pytest.mark.parametrize("who", ["a member who may write", "a credential that may upload"])
@pytest.mark.parametrize("act", ["copy", "move"])
def test_whoever_may_not_delete_there_replaces_nothing(web, monkeypatch, act, who):
    """The file is named, and was seen: only the right is missing. Mutation: the route does not ask for it -> what the
    credential's owner may do is done by the credential."""
    w = web
    mine, there = _in_the_way(w, monkeypatch)
    him = {"who": w.bob} if who.startswith("a member") else {"limited": ["file.upload", "vault.see_files"]}
    for said in ({"replaces": [there]}, {"replaces": [there], "replace_same_name": True}, {"replace_same_name": True}):
        refused = _ask(w, monkeypatch, act, mine, **him, **said)
        assert isinstance(refused, api.HTTPException) and refused.status_code == 409, (said, refused)
        assert not (getattr(refused, "more", None) or {}).get("can_replace"), said
        if "replaces" in said:                      # it named the file: told which one is there, and that it may not
            assert (refused.more["reason"], refused.more["can_replace"]) == ("name_taken", False), said
        assert _files(w, w.there) == {there: ("plan.txt", b"the old one")} and mine in _files(w), said
    # The same credential with the right does it: the refusals above were for the right alone.
    if "limited" in him:
        him["limited"].append("file.delete")
        new = _ask(w, monkeypatch, act, mine, replaces=[there], **him)["id"]
        assert _files(w, w.there) == {new: ("plan.txt", b"the new one")}


def _send(w, name="plan.txt", data=b"the new one", **said):
    """A direct upload, its one file in the request itself."""
    db = _session(w)
    request = SimpleNamespace(**{**vars(REQUEST), "headers": {**REQUEST.headers, "content-length": str(len(data))}})
    try:
        return run_coroutine(inspect.unwrap(api.upload_file)(
            w.vault, [api.UploadFile(io.BytesIO(data), filename=name, size=len(data))], request, None,
            current_user=db.get(m.User, w.owner), db=db, x_vault_password=None, **said))
    except api.HTTPException as refused:
        return refused
    finally:
        db.close()


def test_a_direct_upload_replaces_only_what_it_named(web, monkeypatch):
    """Refused before a byte is written, and of a file that a colleague stored while the bytes were written. Mutations:
    the first look gone; the word not passed on to the finish (the colleague's file gone)."""
    w, seen = web, []
    old = _stored(w)
    with monkeypatch.context() as first:
        first.setattr(vs.VaultService, "upload_file_streaming", lambda *a, **k: pytest.fail("bytes were written"))
        refused = _send(w, replaces="none")
    assert refused.status_code == 409 and [f["id"] for f in refused.more["standing"]] == [old], refused
    _once(monkeypatch, "finalize_streaming_upload", lambda: seen.append(_stored(w, data=b"a colleague's")))
    refused = _send(w, replaces=old)
    assert refused.status_code == 409 and [f["id"] for f in refused.more["standing"]] == seen, refused
    assert _files(w) == {seen[0]: ("plan.txt", b"a colleague's")} and _state(w).paths == _state(w).blobs
    assert _send(w, replaces=seen[0])["files"]
    assert [content for _, content in _files(w).values()] == [b"the new one"]


def test_the_bytes_of_a_replaced_file_go_with_it(web):
    """A person who replaced a file is not to find that its content is still on the disk. Mutation: never removed."""
    w = web
    before = _stored(w) and _state(w).blobs
    _stored(w, data=b"the new one", replaces=list(_files(w)))
    after = _state(w)
    assert len(before) == 1 and after.blobs == after.paths and not before & after.blobs


def test_who_stands_in_the_way_is_told_as_the_folder_shows_it(web):
    """A credential for one folder is not told of a file outside it, and nobody but a member who changed a file.
    Mutations: the scope not asked; the name told to a credential."""
    w = web
    old = uuid.UUID(_stored(w))
    db = _session(w)
    try:
        user, vault = db.get(m.User, w.owner), db.get(m.Vault, w.vault)
        folder = m.Folder(id=uuid.uuid4(), vault_id=w.vault, name="f")
        db.add(folder)
        db.commit()
        [told] = api._name_taken(db, user, vault, [old]).more["standing"]
        assert told["modified_by_name"] == user.username
        _limited(w, user)
        [told] = api._name_taken(db, user, vault, [old]).more["standing"]
        assert told["id"] == str(old) and told["modified_by_name"] is None
        user._temp_vault_scope = {str(w.vault): {"folders": [str(folder.id)], "files": []}}
        assert api._name_taken(db, user, vault, [old]).more == {
            "reason": "name_taken", "can_replace": False, "standing": []}
        assert api._of_the_files_seen(db, user, w.vault, frozenset([old])) == frozenset()
    finally:
        db.close()


def _bob_may(w, delete):
    with w.engine.begin() as c:
        c.execute(m.vault_members.update().where(m.vault_members.c.vault_id == w.vault,
                                                 m.vault_members.c.user_id == w.bob).values(delete_permission=delete))


def test_the_right_to_replace_is_asked_again_as_the_file_is_stored(web, monkeypatch):
    """Taken away while the bytes were written: the file stays, and the upload waits for its person. Mutation: only
    the first look asks -> the old file is gone."""
    w = web
    old = _stored(w)
    monkeypatch.setattr(api, "_admitted_again",
                        lambda db, token, vid, *a, **k: (db.get(m.User, w.bob), db.get(m.Vault, vid)))
    sid = _open(w, user_id=w.bob)
    _once(monkeypatch, "upload_file_streaming", lambda: _bob_may(w, False))
    told, store = [], vs.VaultService.finalize_streaming_upload
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload",
                        lambda self, *a, **k: told.append(k["may_replace"]) or store(self, *a, **k))
    for _ in range(2):                              # as it is stored, and when it is sent again: at the first look
        refused = _finish(w, sid, who=w.bob, replaces=[old])
        assert (refused.status_code, refused.more["reason"], refused.more["can_replace"]) == (409, "name_taken", False)
    # The service is told that nothing may go: the rule for names in the database does not see every double name of a
    # zero-knowledge vault.
    assert told == [frozenset()], told
    assert "only somebody who may delete files here can replace it" in refused.detail, refused.detail
    assert _files(w) == {old: ("plan.txt", b"the old one")} and _state(w).sessions[sid] == "active"
    # Nothing to replace is no matter of that right, and with it the same bytes are stored.
    free = _finish(w, _open(w, "free.txt", user_id=w.bob), who=w.bob, replaces=[old])["id"]
    _bob_may(w, True)
    new = _finish(w, sid, who=w.bob, replaces=[old])["id"]
    assert _files(w) == {free: ("free.txt", b"the new one"), new: ("plan.txt", b"the new one")}


def test_a_refused_upload_gives_its_name_back_and_one_still_on_its_way_keeps_it(web, monkeypatch):
    """Through the route. Mutations: not given back -> a colleague's list says "uploading" for as long as it waits;
    given back when the vault was only busy, or a part was missing -> somebody else takes the name from under it."""
    w, gave = web, []
    monkeypatch.setattr(api, "_release_web_upload_name",
                        lambda vault, folders, name, session: gave.append((vault, folders, name, session)))

    def refused(sid, **said):
        async def body():
            return said
        db = _session(w)
        try:
            with pytest.raises(api.HTTPException) as answer:
                run_coroutine(inspect.unwrap(api.complete_chunked_upload)(
                    w.vault, sid, SimpleNamespace(**{**vars(REQUEST), "json": body}), db.get(m.User, w.owner), db,
                    None, None))
            return answer.value.status_code
        finally:
            db.close()
    old = _stored(w)
    gave.clear()
    sid = _open(w)
    assert refused(sid, replaces="none") == 409 and gave == [(w.vault, [None], "plan.txt", sid)], gave
    # Sent again under another name that is taken too: that name, not the first one's.
    _stored(w, "second.txt")
    gave.clear()
    assert refused(sid, replaces="none", new_name={"file_name": "second.txt"}) == 409
    assert gave[-1] == (w.vault, [None], "second.txt", sid), gave
    gave.clear()
    part = _open(w, "half.txt", total_chunks=2)
    assert refused(part, replaces="none") == 409 and gave == [], gave
    with monkeypatch.context() as busy:
        def full(*args, **kwargs):
            raise api.HTTPException(status_code=503, detail="busy")
        busy.setattr(api, "_refuse_a_taken_name", full)
        assert refused(sid, replaces=[old]) == 503 and gave == [], gave
    # No upload of that id: there is no name to give back.
    assert refused(uuid.uuid4()) == 404 and gave == []


def test_a_new_name_leaves_the_first_one_free(web, monkeypatch):
    """The upload held its first name against everybody else. Mutation: not let go -> a colleague is told that a file
    is being uploaded which nobody sends."""
    w, let_go = web, []
    _stored(w)
    sid = _open(w)
    monkeypatch.setattr(api, "_release_web_upload_name",
                        lambda vault, folders, name, session: let_go.append((name, session)))
    assert _finish(w, sid, replaces="none", new_name={"file_name": "plan - 1.txt"})["name"] == "plan - 1.txt"
    assert let_go[0] == ("plan.txt", sid)


def test_a_new_zero_knowledge_name_is_sealed_and_found(web, monkeypatch):
    """A readable name is refused, and the new one is looked for under its own search values, not the first one's.
    Mutations: a readable name taken; its seal not looked at; the old search values kept."""
    committed, checked, Row = [], [], SimpleNamespace
    db = Row(commit=lambda: committed.append(1), refresh=lambda row: None)
    monkeypatch.setattr(api, "_is_zk_vault", lambda vault: True)
    monkeypatch.setattr(api, "_require_zk_sealed_names", lambda *names: checked.append(names))
    first = dict(enc_name="first", enc_mime="mime", name_bi="b1", name_bi_candidates=["b1", "b0"])
    for wrong in (dict(file_name="plan.txt"), dict(file_name="plan.txt", enc_name="e", name_bi="b"),
                  dict(enc_name="e"), dict(name_bi="b")):
        session = Row(**first)
        with pytest.raises(api.HTTPException) as refused:
            api._rename_the_upload(db, None, session, api.UploadNewName(**wrong))
        assert refused.value.status_code == 400 and vars(session) == first and not committed
    session = Row(**first)
    api._rename_the_upload(db, None, session, api.UploadNewName(enc_name="second", name_bi="b2"))
    assert checked == [("second", "mime")] and committed
    assert (session.enc_name, session.name_bi, session.name_bi_candidates) == ("second", "b2", None)
