"""A route that turns any error into a 500 and met a lock held for longer than a request waits: 503 with the wait, as
the wait itself is answered, unless a second try would do harm (app/api/api_server.py, _http_exception_handler and
DoneInPart).

A 503 with Retry-After invites the same request once more, and the web app sends some again by itself (the reads of a
vault with a password, a preview, every request of an upload). So every such route is listed here with what a second
try finds, and the ones that keep their 500 are run.
"""
import ast
import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy.exc import OperationalError

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core.crypto_providers import ProviderError  # noqa: E402
from app.core.lock_wait import LockWaitGivenUp  # noqa: E402
from app.core.transfer_admission import TransferAdmission  # noqa: E402
from test_uploads_asked_again_after_the_wait import _raw, _request, _World  # noqa: E402

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[1]

DONE_IN_PART = "keeps its 500 once something was done that a second try would do again"
SAFE = "nothing was done, or the second try writes the same values"
GONE = "it is gone: 404, in words"
THERE = "it is there: 409, in words"
READS = "it only reads"

# (file, route): what a second try finds after a wait that ran out, wherever in the route it did.
ROUTES = {
    ("api_server.py", "set_receiver_retention"): SAFE,
    ("api_server.py", "_receiver_open_session"): SAFE,           # its row rolled back, its space given back
    ("api_server.py", "_receiver_finish"): DONE_IN_PART,
    ("api_server.py", "delete_vault"): GONE,
    ("api_server.py", "update_vault_info"): SAFE,
    ("api_server.py", "change_vault_password"): DONE_IN_PART,
    ("api_server.py", "update_vault_settings"): SAFE,
    ("api_server.py", "_permissions_refusals"): READS,           # list_vault_permissions', here and in a thread
    ("api_server.py", "grant_vault_permission"): SAFE,           # told and mailed only as the person is added
    ("api_server.py", "revoke_vault_permission"): GONE,
    ("api_server.py", "rotate_vault_encryption_key"): SAFE,      # it always refuses
    ("api_server.py", "_listing_refusals"): READS,               # list_vault_files', on the loop and in a thread
    ("api_server.py", "upload_file"): DONE_IN_PART,
    ("api_server.py", "_complete_chunked_upload"): DONE_IN_PART,
    ("api_server.py", "_serve_file"): DONE_IN_PART,              # only where the share's count was not given back
    ("api_server.py", "delete_file"): GONE,
    ("api_server.py", "delete_files"): GONE,                     # each that is, by its id; the others are deleted
    ("api_server.py", "rename_file"): SAFE,
    ("api_server.py", "create_folder"): THERE,
    ("api_server.py", "delete_folder"): GONE,
    ("api_server.py", "resolve_security_alert"): SAFE,
    ("api_server.py", "grant_user_permission"): SAFE,            # one commit, with its record
    ("api_server.py", "revoke_user_permission"): SAFE,           # one commit, with its record
    ("api_server.py", "get_file_info"): READS,
    ("api_server.py", "get_monitoring_metrics"): READS,
    ("api_server.py", "get_security_alerts"): READS,
    ("api_server.py", "get_security_metrics"): READS,
    ("api_server.py", "get_user_security_activity"): READS,
    ("api_server.py", "get_vault_key_history"): READS,
    ("api_server.py", "preview_render_file"): READS,
    ("ecc_router.py", "decompress_point"): READS,
    ("ecc_router.py", "register_public_key"): THERE,
}


def _catches_everything(handler):
    return handler.type is None or ast.unparse(handler.type) in ("Exception", "BaseException")


def _makes_a_500(node):
    return any(isinstance(n, ast.Raise) and n.exc is not None
               and any(word in ast.unparse(n.exc) for word in ("HTTP_500", "status_code=500", "HTTPException(500",
                                                               "DoneInPart("))
               for n in ast.walk(node))


def _functions_that_make_a_500_of_anything():
    found, done = set(), set()
    for path in sorted((ROOT / "app" / "api").rglob("*.py")):
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any(isinstance(n, ast.ExceptHandler) and _catches_everything(n) and _makes_a_500(n)
                       for n in ast.walk(fn)):
                    found.add((path.name, fn.name))
                if any(isinstance(n, ast.Call) and ast.unparse(n.func) == "DoneInPart" for n in ast.walk(fn)):
                    done.add((path.name, fn.name))
    return found, done


def test_every_route_that_makes_a_500_of_anything_says_what_a_second_try_finds():
    found, done = _functions_that_make_a_500_of_anything()
    listed = {route for route, word in ROUTES.items() if word != READS}
    assert found - set(ROUTES) == set(), "look at what a second try would do, and list the route here"
    assert listed - found == set(), "listed and gone"
    assert done == {route for route, word in ROUTES.items() if word == DONE_IN_PART}


class _Refused(Exception):
    def __init__(self, pgcode):
        super().__init__("canceling statement")
        self.pgcode = pgcode


def _ran_out(pgcode=S.LOCK_WAIT_RAN_OUT):
    return OperationalError("UPDATE vaults", {}, _Refused(pgcode))


def _answer(exc):
    S._busy_logged.clear()
    path = "/vaults/{vault_id}"
    request = SimpleNamespace(method="PATCH", url=SimpleNamespace(path=path),
                              scope={"route": SimpleNamespace(path=path)})
    response = run_coroutine(S._http_exception_handler(request, exc))
    return response.status_code, json.loads(response.body)["detail"], response.headers.get("retry-after")


def _made_of(exc, make=lambda: HTTPException(status_code=500, detail="Failed"), told=True):
    """The 500 a route makes of ``exc`` in its ``except Exception``, naming its cause or not."""
    try:
        try:
            raise exc
        except Exception as e:  # noqa: BLE001
            if told:
                raise make() from e
            raise make()
    except HTTPException as made:
        return made


@pytest.mark.parametrize("told", [True, False])
def test_a_500_made_of_a_lock_wait_that_ran_out_is_the_busy_answer(told, capsys):
    assert _answer(_made_of(_ran_out(), told=told)) == (503, S.BUSY_TRY_AGAIN, "5")
    said = capsys.readouterr().out
    assert "busy: a lock was held for longer than a request waits (PATCH /vaults/{vault_id})" in said, said


def test_the_log_says_when_too_many_waited_and_says_it_once_in_a_while(capsys):
    """However many are given up at once: a line each fills the log. Mutations: the lock's own words; a line each."""
    given_up = OperationalError("UPDATE vaults", {}, LockWaitGivenUp("too many"))
    assert _answer(_made_of(given_up)) == (503, S.BUSY_TRY_AGAIN, "5")
    S._busy_logged.clear()
    request = SimpleNamespace(method="PATCH", scope={"route": SimpleNamespace(path="/vaults/{vault_id}")})
    for _ in range(20):
        assert run_coroutine(S._lock_wait_ran_out_handler(request, given_up)).status_code == 503
    said = capsys.readouterr().out.splitlines()
    assert said == ["⚠ busy: too many requests waited for a lock (PATCH /vaults/{vault_id})"] * 2


def test_a_500_made_of_another_database_error_stays_one():
    status, detail, retry = _answer(_made_of(_ran_out("57014")))
    assert (status, retry) == (500, None) and detail != S.BUSY_TRY_AGAIN


@pytest.mark.parametrize("beneath", [_ran_out, lambda: ProviderError("none could do it")],
                         ids=["a lock wait that ran out", "encryption that could not run"])
def test_a_route_that_did_something_already_keeps_its_500(beneath):
    """A 503 is sent again by the page. Mutation: either of the two answers without the look at DoneInPart."""
    assert _answer(_made_of(beneath()))[0] == 503
    status, detail, retry = _answer(_made_of(beneath(), make=lambda: S.DoneInPart("Failed")))
    assert (status, retry) == (500, None) and detail not in (S.BUSY_TRY_AGAIN, S.ENCRYPTION_UNAVAILABLE)


# ---- a vault's password: the new one holds, and the request sent again would bring the old one ---------------------


@pytest.mark.parametrize("at, status", [("commit", 503), ("record", 500)])
def test_a_vaults_password_changed_already_is_not_asked_for_again(monkeypatch, at, status):
    kept = []

    class Db:
        def commit(self):
            if at == "commit":
                raise _ran_out()
            kept.append(vault.password_hash)

        def rollback(self):
            pass

    def record(**_said):
        raise _ran_out()

    async def get_vault(*_a, **_k):
        return vault

    async def hashed(_hash, password):
        return "hash of " + password
    vault = SimpleNamespace(password_hash="hash of old", updated_at=None)
    monkeypatch.setattr(S, "VaultService", lambda *a: SimpleNamespace(get_vault=get_vault))
    monkeypatch.setattr(S, "PermissionService", lambda *a: None)
    monkeypatch.setattr(S, "AuditLogger", lambda *a: SimpleNamespace(log_action=record))
    monkeypatch.setattr(S, "_off_the_loop", lambda service: service)
    monkeypatch.setattr(S, "_hash_off_the_loop", hashed)
    monkeypatch.setattr(S, "_is_vault_owner_or_admin", lambda *a: True)
    monkeypatch.setattr(S.one_at_a_time, "as_it_stands", lambda db, row: row)
    monkeypatch.setattr(S, "get_client_ip", lambda request: "192.0.2.1")
    with pytest.raises(HTTPException) as failed:
        run_coroutine(_raw(S.change_vault_password)(
            vault_id=uuid.uuid4(), password_update={"current_password": "old", "new_password": "new"},
            request=_request(), current_user=SimpleNamespace(id=uuid.uuid4()), db=Db()))
    assert _answer(failed.value)[0] == status
    assert kept == (["hash of new"] if at == "record" else [])


# ---- an upload of several files ------------------------------------------------------------------------------------


class _Written:
    """The file an upload writes, as far as the route sees it."""

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def write_chunk(self, chunk):
        pass

    def sync_written(self):
        pass

    def get_checksum(self):
        return "sum"

    def get_total_size(self):
        return 3


class _File:
    content_type = "text/plain"

    def __init__(self, filename):
        self.filename, self.left = filename, [b"abc"]

    async def read(self, _size=-1):
        return self.left.pop() if self.left else b""


def _upload(monkeypatch, names, fails_at, how):
    """Send ``names`` in one request; the row of ``fails_at`` (or, stored, its record) waits for a lock in vain. The
    error the route ends with, the files stored and the files removed."""
    world = _World(monkeypatch, TransferAdmission(limit=1, max_waiting=4, wait_seconds=30))
    world.db.scalar = lambda: 0
    stored, removed = [], []

    class Service(S.VaultService):
        def upload_file_streaming(self, *, file_name, **_k):
            return {"storage_path": file_name}, _Written()

        def finalize_streaming_upload(self, *, file_info, **_k):
            name = file_info["storage_path"]
            if name == fails_at and how == "row":
                raise _ran_out()
            if name == fails_at and isinstance(how, BaseException):
                raise how
            stored.append(name)
            return SimpleNamespace(id=uuid.uuid4(), original_name=name, size_bytes=3, mime_type="text/plain",
                                   replaced=())

        def remove_unrecorded(self, file_info):
            removed.append(file_info["storage_path"])

    def record(**said):
        in_vain = how == "every record" or how == "record" and said["status"] == "success"
        if in_vain and said["action"] == "file_upload":
            raise _ran_out()
    from app.core import upload_marker
    from app.services import activity_monitor
    quiet = SimpleNamespace(start_operation=lambda **k: None, complete_operation=lambda *a, **k: None,
                            is_cancelled=lambda *a: False, update_progress=lambda *a, **k: None)
    monkeypatch.setattr(S, "VaultService", Service)
    monkeypatch.setattr(S, "AuditLogger", lambda db: SimpleNamespace(log_action=record))
    monkeypatch.setattr(S, "start_operation", lambda *a: None)
    monkeypatch.setattr(S, "end_operation", lambda *a: None)
    monkeypatch.setattr(S, "_reject_unreplaceable_upload", lambda *a: None)
    monkeypatch.setattr(S, "_principal_can_replace_file", lambda *a: True)
    monkeypatch.setattr(S, "_refuse_over_owner_storage", lambda *a: None)
    monkeypatch.setattr(S, "_vault_activity_fields", lambda *a: {})
    monkeypatch.setattr(activity_monitor, "ProgressTracker", lambda: quiet)
    monkeypatch.setattr(upload_marker, "claim", lambda *a, **k: None)
    monkeypatch.setattr(upload_marker, "remove", lambda *a: None)
    with pytest.raises(HTTPException) as failed:
        run_coroutine(_raw(S.upload_file)(
            world.vault_id, [_File(name) for name in names], _request(), folder_id=None,
            current_user=world.door_user, db=world.db, x_vault_password="the vault's password"))
    return failed.value, stored, removed


def test_an_upload_that_stored_nothing_is_busy_and_leaves_no_file(monkeypatch):
    """The web app sends it again: the file written for a row that was not is removed, or each try would leave one."""
    failed, stored, removed = _upload(monkeypatch, ["a.txt"], "a.txt", "row")
    assert (_answer(failed)[0], stored, removed) == (503, [], ["a.txt"])


@pytest.mark.parametrize("refused, status", [
    (RuntimeError("anything"), 500), (S.PermissionDeniedError("no"), 403), (S.DuplicateNameError("taken"), 409)])
def test_an_upload_refused_for_anything_as_its_row_is_written_leaves_no_file(monkeypatch, refused, status):
    """Only a wait for a lock that ran out removed it: after any other failure the file stayed on the disk with no row.
    Mutation: the removal taken out of the route."""
    failed, stored, removed = _upload(monkeypatch, ["a.txt"], "a.txt", refused)
    assert (_answer(failed)[0], stored, removed) == (status, [], ["a.txt"])


def test_an_upload_with_a_file_stored_already_is_not_asked_for_again(monkeypatch):
    failed, stored, removed = _upload(monkeypatch, ["a.txt", "b.txt"], "b.txt", "row")
    assert (_answer(failed)[0], stored, removed) == (500, ["a.txt"], ["b.txt"])


@pytest.mark.parametrize("how", ["record", "every record"])          # the failure's own record too
def test_a_stored_file_whose_record_waited_in_vain_stays_and_is_not_asked_for_again(monkeypatch, how):
    failed, stored, removed = _upload(monkeypatch, ["a.txt"], None, how)
    assert (_answer(failed)[0], stored, removed) == (500, ["a.txt"], [])


# ---- a download through a share, counted before its bytes are sent --------------------------------------------------


@pytest.mark.parametrize("given_back, status", [(True, 503), (False, 500)])
def test_a_shares_download_is_asked_for_again_only_when_its_count_was_given_back(monkeypatch, given_back, status):
    world = _World(monkeypatch, TransferAdmission(limit=1, max_waiting=4, wait_seconds=30))
    world.fresh_user._share_vault_scope = {str(world.vault_id): True}
    claims = []

    def give_back(ids):
        if not given_back:
            raise _ran_out()
        claims.extend(ids)

    def waited_in_vain(*_a, **_k):
        raise _ran_out()
    monkeypatch.setattr(S.VaultService, "open_download_stream", waited_in_vain, raising=False)
    monkeypatch.setattr(S, "PermissionService", lambda db: SimpleNamespace(
        burn_share_download=lambda *a: (True, ["claim"]), refund_share_download=give_back))
    monkeypatch.setattr(S, "require_file_scope", lambda *a: None)
    monkeypatch.setattr(S, "require_download_scope", lambda *a: None)
    monkeypatch.setattr(S, "folder_ancestry", lambda *a: [])
    monkeypatch.setattr(S, "start_operation", lambda *a: None)
    monkeypatch.setattr(S, "end_operation", lambda *a: None)
    with pytest.raises(HTTPException) as failed:
        run_coroutine(S._serve_file(world.vault_id, uuid.uuid4(), _request(), None, world.door_user, world.db,
                                    "the vault's password", as_preview=False, view_only_ok=False))
    assert (_answer(failed.value)[0], claims) == (status, ["claim"] if given_back else [])
