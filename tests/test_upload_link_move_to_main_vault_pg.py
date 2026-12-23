"""Two presses of Move to my vault on one upload link at once, on a real PostgreSQL in a throwaway container (docker;
POST /receivers/{receiver_id}/move-to-main-vault, app/core/upload_link_move.py turn).

A move takes the link's turn (an advisory lock held by the connection the move runs on, across its many commits)
before it reads what the link's vault holds, and keeps it to its end. A second press while the first runs is told so
at once, and makes nothing. Held at either point of the first move:

  * before its folders: the files read, nothing made yet in the main vault;
  * after its folder: "Uploaded files/<label>" made and committed, no file moved yet.

The second press is refused (409); the first, let go, moves every file once, into the one "<label>" folder. Without
the turn the second made a folder of its own ("<label> (2)", or failed on the folders' unique index) and moved the
files the first had read, which the first then found gone. Afterwards no lock of the class is left, and a later press
moves what came since. Each press runs in a thread with a connection of its own.
tests/test_upload_link_move_to_main_vault.py covers the answers offline.
"""
import secrets
import threading
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.api import default_vault_router  # noqa: E402
from app.core import endpoint_permissions  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import upload_link_move as ulm  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
MIB = 1024 ** 2
LABEL = "Signed pages"


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


class _Side(threading.Thread):
    """One press: ``step`` with a session of its own; ``outcome`` is its answer, or what it raised."""

    def __init__(self, url, step):
        super().__init__(daemon=True)
        self.url, self.step, self.outcome = url, step, None

    def run(self):
        engine = create_engine(self.url)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        try:
            self.outcome = ("ok", self.step(db))
        except api.HTTPException as refused:
            self.outcome = (refused.status_code, refused.detail)
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", f"{type(failed).__name__}: {str(failed)[:300]}")
        finally:
            db.close()
            engine.dispose()


class _Gate:
    """Holds the first that comes to it until it is opened."""

    def __init__(self):
        self.reached, self.open = threading.Event(), threading.Event()

    def __call__(self):
        if not self.reached.is_set():
            self.reached.set()
            assert self.open.wait(60), "the gate was never opened"


@pytest.fixture
def link(pg_url, tmp_path, monkeypatch):  # noqa: F811
    """cy, her main vault, and an upload link of hers whose vault holds three files."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path / "storage"))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    monkeypatch.setattr(api, "_user_for_token",
                        lambda token, db, let_in_before: db.get(m.User, uuid.UUID(token)))

    async def _no_wait(db, *_whose, **_what):
        db.rollback()
        return None
    # The transfer slot is the admission's own business (tests/test_copies_admitted_on_the_transfer_ceiling.py);
    # here it would only make the second press wait for the first's.
    monkeypatch.setattr(api, "_admitted_holding_no_connection", _no_wait)
    engine = create_engine(pg_url)
    with engine.begin() as c:
        cy = _person(c, "cy-" + secrets.token_hex(3))
    db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    try:
        user = db.get(m.User, cy)
        request = SimpleNamespace(headers={}, client=None, state=SimpleNamespace())
        main = default_vault_router.get_default_vault(request=request, current_user=user, db=db)
        assert main["available"] is True, main
        svc = vs.VaultService(db, PermissionService(db))
        drop = svc.create_vault(name="drop-" + secrets.token_hex(4), owner=user, description="Upload link drop",
                                vault_type="standard", size_limit=MIB)
        receiver = m.Receiver(owner_id=cy, vault_id=drop.id, label=LABEL, kind="standard",
                              token_hash=secrets.token_hex(32), token_len=20, secret_kind="none",
                              max_total_bytes=MIB)
        db.add(receiver)
        db.commit()
        made = SimpleNamespace(url=pg_url, engine=engine, cy=cy, main=uuid.UUID(main["vault_id"]), drop=drop.id,
                               id=receiver.id)
    finally:
        db.close()
    for name in ("a.txt", "b.txt", "c.txt"):
        _put(made, name)
    yield made
    engine.dispose()


def _put(link, name):
    db = sessionmaker(bind=link.engine)()
    try:
        svc = vs.VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(link.drop, name, db.get(m.User, link.cy), folder_id=None,
                                              mime_type="text/plain")
        with ctx:
            ctx.write_chunk(name.encode() * 10)
        svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum())
    finally:
        db.close()


def _press(link):
    request = SimpleNamespace(headers={"authorization": f"Bearer {link.cy}"}, client=None)
    return _Side(link.url, lambda db: run_coroutine(_raw(api.move_receiver_files_to_main_vault)(
        receiver_id=link.id, request=request, current_user=db.get(m.User, link.cy), db=db)))


def _state(link) -> dict:
    """The folders under "Uploaded files" in the main vault by name, and how many files each vault holds."""
    db = sessionmaker(bind=link.engine)()
    try:
        roots = [f for f in db.query(m.Folder).filter(m.Folder.vault_id == link.main,
                                                      m.Folder.parent_folder_id.is_(None)).all()
                 if f.name == ulm.ROOT_NAME]
        under = sorted(f.name for f in db.query(m.Folder).filter(
            m.Folder.parent_folder_id.in_([r.id for r in roots])).all()) if roots else []
        return {"roots": len(roots), "under": under,
                "main files": db.query(m.File).filter(m.File.vault_id == link.main).count(),
                "drop files": db.query(m.File).filter(m.File.vault_id == link.drop).count()}
    finally:
        db.close()


def _turns_held(link) -> int:
    with link.engine.connect() as c:
        return c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c"),
                         {"c": ulm.TURN_LOCK}).scalar()


@pytest.mark.parametrize("held", ["before its folders", "after its folder"])
def test_a_second_press_while_a_move_runs_is_refused_and_every_file_moves_once_into_one_folder(link, monkeypatch,
                                                                                            held):
    """Mutation: the turn always given (no lock taken): the second press moves, caught."""
    gate = _Gate()
    if held == "before its folders":
        real = ulm._root_folder
        monkeypatch.setattr(ulm, "_root_folder", lambda *a, **k: (gate(), real(*a, **k))[1])
    else:
        real = ulm._new_folder
        monkeypatch.setattr(ulm, "_new_folder", lambda *a, **k: (real(*a, **k), gate())[0])
    first = _press(link)
    first.start()
    assert gate.reached.wait(30), first.outcome
    try:
        second = _press(link)
        second.start()
        second.join(30)
        assert not second.is_alive(), "the second press waited for the first"
        assert second.outcome == (409, ulm.BUSY), second.outcome
        assert _turns_held(link) == 1, "the first holds the link's turn"
    finally:
        gate.open.set()
        first.join(60)
    assert first.outcome[0] == "ok", first.outcome
    answer = first.outcome[1]
    assert sorted(f["name"] for f in answer["moved"]) == ["a.txt", "b.txt", "c.txt"] and answer["not_moved"] == []
    assert answer["folder_name"] == LABEL
    assert _state(link) == {"roots": 1, "under": [LABEL], "main files": 3, "drop files": 0}
    assert _turns_held(link) == 0, "the turn was let go"

    # A later press moves what came since, into a folder of its own.
    _put(link, "d.txt")
    later = _press(link)
    later.start()
    later.join(60)
    assert later.outcome[0] == "ok", later.outcome
    assert ([f["name"] for f in later.outcome[1]["moved"]], later.outcome[1]["folder_name"]) == (
        ["d.txt"], f"{LABEL} (2)")
    assert _state(link) == {"roots": 1, "under": [LABEL, f"{LABEL} (2)"], "main files": 4, "drop files": 0}
    assert _turns_held(link) == 0
