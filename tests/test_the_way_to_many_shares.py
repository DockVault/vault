"""Offline: the folders on the way to what somebody has shares of or a credential for (_scope_nav_folder_ids,
app/services/vault_service.py), asked for all of them at once: the same ones that each one's own ancestry gives, in as
many statements as the folders are deep, however many shares there are."""
import random
import uuid

import pytest
from sqlalchemy import event

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _file, _insert, _person, _vault, world  # noqa: E402,F401

from app.core import models as m  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = pytest.mark.unit


def _one_by_one(db, vault_id, scope):
    nav = set()
    for folder in scope["folders"]:
        nav.update(vs.folder_ancestry(db, vault_id, uuid.UUID(folder)))
    for one in scope["files"]:
        found = db.query(m.File.folder_id).filter(m.File.id == uuid.UUID(one), m.File.vault_id == vault_id).first()
        nav.update(vs.folder_ancestry(db, vault_id, found[0]) if found else ())
    return nav


@pytest.fixture
def tree(world):
    """Forty folders under one another at random in ``w.V``, two of them each above the other, one whose parent is in
    another vault, and files in and beside them."""
    w, pick = world, random.Random(7)
    olga = _person(w, "olga")
    w.V, w.X = _vault(w, olga, "Plans"), _vault(w, olga, "Others")
    far = _insert(w, "folders", vault_id=w.X, name="far")
    w.folders = [_insert(w, "folders", vault_id=w.V, name="astray", parent_folder_id=far)]
    for n in range(40):
        w.folders.append(_insert(w, "folders", vault_id=w.V, name=f"f{n}",
                                 parent_folder_id=pick.choice([None, *w.folders])))
    a, b = (_insert(w, "folders", vault_id=w.V, name=name) for name in ("round", "and round"))
    t = w.md.tables["folders"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == a).values(parent_folder_id=b))
        c.execute(t.update().where(t.c.id == b).values(parent_folder_id=a))
    w.folders += [a, b, far, uuid.uuid4()]
    w.files = [_file(w, w.V, n, folder=pick.choice([None, *w.folders[:-2]]), uploaded_by=olga) for n in range(1, 60)]
    w.files += [_file(w, w.X, 99, folder=far, uploaded_by=olga), uuid.uuid4()]
    return w


def test_the_way_to_all_of_them_is_the_way_to_each(tree):
    w, pick = tree, random.Random(11)
    with w.factory() as db:
        for _ in range(60):
            scope = {"files": [str(one) for one in pick.sample(w.files, pick.randint(0, 9))],
                     "folders": [str(one) for one in pick.sample(w.folders, pick.randint(0, 4))]}
            assert vs._scope_nav_folder_ids(db, w.V, scope) == _one_by_one(db, w.V, scope), scope
        assert vs._scope_nav_folder_ids(db, w.V, {}) == set()


def test_many_shares_take_no_more_statements_than_one(tree):
    """(mutation: one statement for each share -> sixty)"""
    w, asked = tree, []

    def noted(*args):
        asked.append(args[2])
    event.listen(w.engine, "before_cursor_execute", noted)
    with w.factory() as db:
        vs._scope_nav_folder_ids(db, w.V, {"files": [str(one) for one in w.files], "folders": []})
        event.remove(w.engine, "before_cursor_execute", noted)
        deepest = max(len(vs.folder_ancestry(db, w.V, one)) for one in w.folders)
    assert len(asked) <= 1 + deepest < 20


def test_very_many_are_asked_for_in_lots(tree):
    w = tree
    with w.factory() as db:
        many = {"files": [str(uuid.uuid4()) for _ in range(2500)] + [str(w.files[0])], "folders": []}
        assert vs._scope_nav_folder_ids(db, w.V, many) == _one_by_one(db, w.V, {"files": many["files"][-1:],
                                                                                "folders": []})
    assert [len(lot) for lot in vs._in_lots(many["files"])] == [1000, 1000, 501]
