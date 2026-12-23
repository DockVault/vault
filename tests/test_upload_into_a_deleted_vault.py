"""An upload into a vault that is deleted meanwhile, and a vault that is not one's own, answered in words, offline on
a real database (SQLite).

A vault's deletion takes its directory, and the file being written in it, while nothing holds the vault. The upload's
last step then failed on a missing file or a missing row, and the sender was told of an internal error. Each step now
asks whether the vault went (app/services/vault_service.py, said_when_its_vault_went).
tests/test_upload_into_a_vault_being_deleted_live.py deletes a vault under a running upload.

The refusals of a vault carried its id ("User lacks write permission for vault 3f2b..."), and the page shows them as
they are: beside an upload whose vault was deleted, say. They are sentences now.
"""
import ast
import re
import uuid
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _person, world  # noqa: E402,F401

from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionDeniedError, PermissionService, ResourceNotFoundError  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = pytest.mark.unit

API = ast.parse((Path(__file__).resolve().parents[1] / "app" / "api" / "api_server.py").read_text(encoding="utf-8"))
ANY_ID = re.compile(r"[0-9a-f]{8}-?[0-9a-f]{4}", re.I)


@pytest.fixture
def place(world):  # noqa: F811
    w = world
    w.ada, w.bob = _person(w, "ada"), _person(w, "bob")
    with w.factory() as db:
        w.vault = vs.VaultService(db, PermissionService(db)).create_vault(name="Papers", owner=db.get(m.User, w.ada)).id
    return w


def _step(db, vault_id, fails):
    @vs.said_when_its_vault_went(db, vault_id)
    def step(size, *, checksum):
        if fails is not None:
            raise fails
        return size, checksum
    return step


FAILURES = [FileNotFoundError("/app/storage/1/2"), AttributeError("'NoneType' object has no attribute 'dek'"),
            ValueError("Vault not found")]


@pytest.mark.parametrize("failure", FAILURES, ids=lambda f: type(f).__name__)
def test_a_step_that_fails_because_its_vault_went_says_so(place, failure):
    """Mutation: the vault not looked for: the failure reaches the route's answer for an internal error, caught."""
    w = place
    with w.factory() as db, w.factory() as other:
        step = _step(db, w.vault, failure)
        db.get(m.Vault, w.vault)
        other.query(m.Vault).filter(m.Vault.id == w.vault).delete()
        other.commit()
        with pytest.raises(vs.DestinationGoneError) as gone:
            step(1, checksum="c")
    assert str(gone.value) == ("The vault this file was going into was deleted before the file was stored. Nothing has "
                               "been stored.")
    assert gone.value.gone == "vault", "the reason the answer carries beside the sentence"
    assert gone.value.__cause__ is failure


def test_any_other_failure_stays_what_it_was_and_a_step_that_works_is_left_alone(place, monkeypatch):
    """Mutation: every failure told as a deleted vault: caught."""
    w = place
    folder_went = vs.DestinationGoneError("folder")
    with w.factory() as db:
        for failure in FAILURES + [folder_went]:
            with pytest.raises(type(failure)) as raised:
                _step(db, w.vault, failure)(1, checksum="c")
            assert raised.value is failure
        assert _step(db, w.vault, None)(1, checksum="c") == (1, "c")

    class Away:
        def rollback(self):
            raise RuntimeError("the database is out of reach")
    with pytest.raises(FileNotFoundError):
        _step(Away(), w.vault, FAILURES[0])(1, checksum="c")


def _named(tree, name):
    (found,) = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
    return found


@pytest.mark.parametrize("route,steps", [("_receiver_finish", ["_assemble", "_record"]),
                                         ("_complete_chunked_upload", ["_assemble", "_record", "_told"])])
def test_every_step_of_a_pieced_uploads_finish_asks(route, steps):
    """The steps that write the file, or its row, or read the row back. Mutation: one left out: caught."""
    asked = [n.name for n in ast.walk(_named(API, route)) if isinstance(n, ast.FunctionDef)
             and any(ast.unparse(d) == "said_when_its_vault_went(db, vault_id)" for d in n.decorator_list)]
    assert sorted(asked) == steps


def test_the_plain_upload_asks_before_it_answers_with_an_internal_error():
    """Mutation: not asked: caught."""
    last = [h for h in ast.walk(_named(API, "upload_file")) if isinstance(h, ast.ExceptHandler)
            and "Upload failed." in ast.unparse(h) and "file_upload" in ast.unparse(h)]
    assert last, "the handler of a file that failed"
    first = min(last, key=lambda h: len(ast.unparse(h))).body[0]
    assert ast.unparse(first.test) == "vault_is_gone(db, vault_id)"
    assert [ast.unparse(line) for line in first.body] == [
        "gone = DestinationGoneError('vault')",
        "raise RefusedWithMore(status.HTTP_409_CONFLICT, detail=str(gone), more=_what_is_gone(gone)) from e"]


# ------------------------------------------------------------------------------------------ words for people

@pytest.mark.parametrize("wanted", list(m.VaultPermissionEnum))
def test_a_vault_that_is_not_yours_is_refused_in_a_sentence_without_its_id(place, wanted):
    """Mutation: the id back in the sentence: caught."""
    w = place
    with w.factory() as db:
        with pytest.raises(PermissionDeniedError) as refused:
            PermissionService(db).require_vault_permission(db.get(m.User, w.bob), w.vault, wanted)
    said = str(refused.value)
    assert said.startswith("You do not have") and said.endswith(" this vault.") and not ANY_ID.search(said)


def test_a_vault_or_folder_that_is_not_there_is_said_without_an_id(place):
    """Mutation: an id back in one of them: caught."""
    w, gone = place, uuid.uuid4()
    with w.factory() as db:
        ada, may = db.get(m.User, w.ada), PermissionService(db)
        service = vs.VaultService(db, may)
        asked = [lambda: may.require_vault_permission(ada, gone, m.VaultPermissionEnum.READ),
                 lambda: service.get_vault(gone, ada), lambda: service.delete_vault(gone, ada),
                 lambda: service.update_vault(gone, ada, name="x"), lambda: service.get_folder(gone, ada)]
        for ask in asked:
            with pytest.raises((ResourceNotFoundError, vs.VaultNotFoundError, vs.FolderNotFoundError)) as refused:
                ask()
            assert "not found" in str(refused.value) and not ANY_ID.search(str(refused.value)), str(refused.value)
