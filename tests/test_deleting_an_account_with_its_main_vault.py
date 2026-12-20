"""Deleting an account whose main vault the personal profile took from the person's own vault, or filled through an
upload link (DELETE /users/{id}, api_server.delete_user and _main_vault_in_the_way).

The main vault goes with its owner's account, but not over what other people keep in it: while it gives other people
access, or holds files someone else uploaded, the delete is refused (409) and the answer says which. A vault taken
as the main vault (app/core/default_vault.py, adopt) is the main vault like any other: once its owner gave someone
access to it, the delete stops there. What came in through an upload link is stored as the link's owner's (the
link's finish stores it with the owner as the uploader), and Move to my vault stores it again as the person who
moves it, so it never stands in the way. Offline, on the real routes and a real database
(tests/test_account_limits_enforcement.py's people); tests/test_api_chat.py runs the refusal on a live server.
"""
import re
import uuid
from pathlib import Path

import pytest

from _async_run import run_coroutine
from test_account_limits_enforcement import (  # noqa: F401
    _create_sized, _member, _personal, _raw, _request, _rows, api, m, people, world)
from test_emptied_upload_link_vaults import _link, mia  # noqa: F401
from test_personal_main_vault_is_the_one_vault import _main
from test_upload_link_move_to_main_vault import _move, _put

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent


def _delete_user(w, admin_id, user_id):
    with w.factory() as db:
        admin = db.get(m.User, admin_id)
        return run_coroutine(_raw(api.delete_user)(user_id=uuid.UUID(str(user_id)), current_user=admin, db=db,
                                                   request=_request()))


def _refused(w, admin_id, user_id):
    with pytest.raises(api.HTTPException) as refused:
        _delete_user(w, admin_id, user_id)
    return refused.value.status_code, refused.value.detail


def test_a_main_vault_taken_from_the_persons_own_vault_stops_the_delete_once_it_gives_others_access(
        people, monkeypatch):  # noqa: F811
    """mia's one vault, taken as her main vault, then shared with owen: the delete is refused and says so; once
    owen's access is taken away, the account goes, and the vault with it. Mutation: the main vault's members not
    asked, caught."""
    _personal(monkeypatch)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    own = _create_sized(people.w, people.mia, 0.5, "Mine")
    main = _main(people.w, people.mia)
    assert main["available"] is True and main["vault_id"] == str(own.id), main
    _member(people.w, own.id, people.owen)
    status, detail = _refused(people.w, people.ada, people.mia)
    assert status == 409 and "main vault gives 1 other person(s) access" in detail, detail
    assert _rows(people.w, "users", id=people.mia) and _rows(people.w, "vaults", id=own.id)
    t = people.w.md.tables["vault_members"]
    with people.w.engine.begin() as c:
        c.execute(t.delete().where(t.c.vault_id == own.id, t.c.user_id == people.owen))
    _delete_user(people.w, people.ada, people.mia)
    assert not _rows(people.w, "users", id=people.mia) and not _rows(people.w, "vaults", id=own.id)


def test_files_that_came_in_through_an_upload_link_never_stop_the_delete(mia):  # noqa: F811
    """A file received on mia's upload link (stored as hers, as the link's finish stores it), moved into her main
    vault with Move to my vault, and the link revoked, its emptied vault going with it: nothing of anyone else's is
    left, and the account goes with its main vault and the file."""
    link_id, link_vault = _link(mia)
    _put(mia, link_vault, "signed.pdf", b"signed pages\n")
    out = _move(mia, link_id)
    assert [f["name"] for f in out["moved"]] == ["signed.pdf"], out
    (moved,) = [f for f in _rows(mia.w, "files", vault_id=mia.main)]
    assert moved["uploaded_by"] == mia.id
    with mia.w.factory() as db:
        run_coroutine(_raw(api.revoke_receiver)(receiver_id=link_id, request=_request(),
                                                current_user=db.get(m.User, mia.id), db=db))
    assert not _rows(mia.w, "vaults", id=link_vault)
    _delete_user(mia.w, mia.ada, mia.id)
    assert not _rows(mia.w, "users", id=mia.id) and not _rows(mia.w, "vaults", id=mia.main)
    assert not _rows(mia.w, "files", id=moved["id"])


def test_an_upload_links_finish_stores_the_file_as_the_links_owner():
    """What makes a received file the owner's: the link's finish hands the link's owner to the store as the uploader
    (the anonymous sender has no account), and a move stores the copy as the person who moves it."""
    src = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    start = src.index("async def receiver_complete_upload(")
    body = src[start:src.index("\n@app.", start)]
    call = re.search(r"upload_file_streaming\((?:[^()]|\([^()]*\))*\)", body)
    assert call and re.search(r"\buser=owner\b", call.group(0)), call and call.group(0)
    move = (ROOT / "app" / "core" / "upload_link_move.py").read_text(encoding="utf-8")
    assert "service.move_file(file_id, user, main_vault_id, dest)" in move
