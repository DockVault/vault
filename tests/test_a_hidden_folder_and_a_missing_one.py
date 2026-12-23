"""A credential limited to some folders is not told whether another folder is there, or a file outside them.

Whoever holds a folder's id could ask: an upload in parts, a move and a copy answered 404 for a folder that is not in
the vault and 403 for a hidden one, and every other route said the refusal in other words for each.

- The scope checks refuse both in the same words (app/services/vault_service.py), a folder of another vault among them.
- The routes that look the folder or the file up themselves ask for the scope first.
- With a server, every route that takes a folder: tests/test_api_a_folder_that_is_gone.py.
"""
import inspect
import uuid
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _case_access_helpers import db, folder, people, quiet, settings  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import temp_scope  # noqa: E402
from app.core.authorization import PermissionDeniedError  # noqa: E402
from app.services import vault_service  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def limited(db, people, monkeypatch):
    """A temporary credential of olga's that may see one folder of her vault."""
    monkeypatch.setattr(temp_scope, "_audit_scope_denial", lambda *a, **k: None)
    mine = folder(db, people.v1, name="Mine")
    seen = {str(people.v1.id): {"files": [], "folders": [str(mine.id)]}}
    return SimpleNamespace(
        user=SimpleNamespace(id=people.olga.id, _is_temp_session=True, _temp_scope={"v": 1},
                             _temp_vault_mode="selected", _temp_vault_scope=seen),
        vault=people.v1, mine=mine, below=folder(db, people.v1, parent=mine, name="Below"),
        hidden=folder(db, people.v1, name="Beside"), elsewhere=folder(db, people.v2, name="Elsewhere"))


@pytest.mark.parametrize("check", [vault_service.require_folder_scope, vault_service.require_item_scope])
def test_the_scope_checks_say_the_same_of_both(db, limited, check):
    """Mutation: either of them with words of its own for a folder that is not there: caught."""
    def said(folder_id):
        with pytest.raises(PermissionDeniedError) as refused:
            check(db, limited.user, limited.vault.id, folder_id)
        return str(refused.value)
    assert said(limited.hidden.id) == said(uuid.uuid4()) == said(limited.elsewhere.id) == temp_scope.OUT_OF_SCOPE
    for seen in (limited.mine, limited.below):
        assert check(db, limited.user, limited.vault.id, seen.id) is None
    everything = SimpleNamespace(id=limited.user.id)
    assert check(db, everything, limited.vault.id, uuid.uuid4()) is None, "who is not limited is told by the route"


def test_words_that_are_no_id_are_refused_as_a_hidden_folder(db, limited):
    with pytest.raises(PermissionDeniedError) as refused:
        vault_service.require_folder_scope(db, limited.user, limited.vault.id, "not-an-id")
    assert str(refused.value) == temp_scope.OUT_OF_SCOPE


@pytest.mark.parametrize("route, check, missing", [
    (api.init_chunked_upload, "require_folder_scope(", "DestinationGoneError('folder')"),
    (api.move_folder_endpoint, "require_item_scope(", "Folder not found in"),
    (api.copy_folder_endpoint, "require_item_scope(", "Folder not found in")])
def test_a_route_asks_for_the_scope_before_it_looks_the_folder_up(route, check, missing):
    """Mutation: any of the three the other way round, as it was: caught."""
    source = inspect.getsource(inspect.unwrap(route))
    assert source.count(missing) == 1
    assert 0 < source.index(check) < source.index(missing)


@pytest.mark.parametrize("route", [api.move_file_endpoint, api.copy_file_endpoint])
def test_a_move_and_a_copy_ask_for_the_scope_before_they_look_the_file_up(route):
    """Mutation: either the other way round, as it was: caught."""
    source = inspect.getsource(inspect.unwrap(route))
    assert source.count("File not found in this vault") == 1
    assert 0 < source.index("require_item_scope(") < source.index("db.query(File.id)")
