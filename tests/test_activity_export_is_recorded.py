"""An Activity export is recorded before a row of it is sent, or it is not made.

An export holds up to 100,000 rows of personal data (usernames, addresses, browsers). Its audit row
used to be written best-effort, so when audit inserts failed (a full disk, say) while reads still
worked, the export went out and left no trace of who took it. It is now refused with 503 instead.
The route's own function runs here with the log's writer and the row count stood in for.
"""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core.models import RoleEnum  # noqa: E402
from app.services import activity_events as ev  # noqa: E402

pytestmark = pytest.mark.unit

ADMIN = SimpleNamespace(id="a-1", username="alice", role="admin")


class _Db:
    def __init__(self):
        self.rolled_back = 0

    def query(self, *_a):
        return None

    def rollback(self):
        self.rolled_back += 1


@pytest.fixture
def export(monkeypatch):
    """Run the export route; `fail` decides whether its audit row can be written. The process has read the audit
    log's integrity chain (a new one: nothing archived), as the web process does before it serves."""
    from app.core import audit_integrity
    read = audit_integrity.ChainState()
    read.view_read = True
    monkeypatch.setattr(audit_integrity, "_state", read)
    written = []

    class _Logger:
        fail = False

        def __init__(self, _db):
            pass

        def log_action(self, **row):
            if _Logger.fail:
                raise RuntimeError("could not extend file: No space left on device")
            written.append(row)

    monkeypatch.setattr(api, "AuditLogger", _Logger)
    monkeypatch.setattr(api, "_hidden_cases", lambda db, viewer: {})    # no compliance case concerns whoever exports
    monkeypatch.setattr(ev, "build_events_query", lambda *_a, **_k: SimpleNamespace(
        order_by=lambda *_x: SimpleNamespace(count=lambda: 42)))

    def run(fail):
        _Logger.fail = fail
        db = _Db()
        return db, written, lambda: api.activity_export(
            format="csv", category=[], channel=[], status=[], action=[], user="bob", user_match="exact",
            no_account=False, ip=None, q=None, temp_credential_id=None, temp_credential=None, vault_id=None,
            from_date=None, to_date=None, current_user=ADMIN, db=db)
    return run


def test_an_export_is_recorded_before_it_is_sent(export):
    _db, written, call = export(fail=False)
    response = call()
    assert isinstance(response, StreamingResponse)
    (row,) = written
    assert (row["action"], row["status"], row["user"]) == ("audit_exported", "success", ADMIN)
    assert row["details"]["rows"] == 42 and row["details"]["filters"] == {"user": "bob", "user_match": "exact"}


def test_an_export_whose_record_cannot_be_written_is_refused(export):
    db, written, call = export(fail=True)
    with pytest.raises(HTTPException) as refused:
        call()
    assert refused.value.status_code == 503
    assert "not made" in refused.value.detail
    assert written == [] and db.rolled_back == 1


@pytest.mark.parametrize("why", ["nothing", "signed out", "role", "account"])
def test_an_export_ends_when_whoever_asked_may_no_longer_read_it(export, monkeypatch, why):
    """Asked again before each batch, as a download asks: signed out, switched off, no longer an administrator, or the
    account gone. Mutation: ``still_let`` left out of ``fetch``."""
    _db, _written, _call = export(fail=False)
    batches, ended = [], []

    class _Asked:
        def __init__(self, token):
            assert token == "the-token"

        def ended(self):
            return "signed out" in ended

    class _Reads:
        def get(self, _model, _id):
            return None if "account" in ended else SimpleNamespace(
                id=ADMIN.id, role=RoleEnum.USER if "role" in ended else RoleEnum.ADMIN)

        def query(self, *_a):
            return self

        def close(self):
            pass

    def page(*_a):
        batches.append(1)
        if len(batches) == 2:
            ended.append(why)                       # while the second batch goes out
        rows = [SimpleNamespace(timestamp=None, id=n) for n in range(2)] if len(batches) < 4 else []
        return SimpleNamespace(all=lambda: rows)
    from app.core import database
    monkeypatch.setattr(api.live_session, "DownloadSession", _Asked)
    monkeypatch.setattr(database, "SessionLocal", _Reads)
    monkeypatch.setattr("app.api.activity_viewer.reads_by_right", lambda db, viewer: False)
    monkeypatch.setattr(ev, "EXPORT_BATCH", 2)
    monkeypatch.setattr(ev, "export_page", page)
    monkeypatch.setattr(ev, "row_view", lambda row: {})
    monkeypatch.setattr(ev, "withhold", lambda s, viewer, got, views, **_k: views)
    monkeypatch.setattr("app.services.activity_names.temp_credential_names", lambda s, views: None)
    monkeypatch.setattr("app.services.activity_names.recorded_names_for", lambda s, viewer, got, unlocked: [None] * 2)
    monkeypatch.setattr("app.services.activity_names.unlocked_vaults", lambda *a: {})
    response = api.activity_export(
        format="csv", category=[], channel=[], status=[], action=[], user=None, user_match="contains",
        no_account=False, ip=None, q=None, temp_credential_id=None, temp_credential=None, vault_id=None,
        from_date=None, to_date=None, current_user=ADMIN, db=_Db(),
        request=SimpleNamespace(headers={"authorization": "Bearer the-token"}))

    async def read():
        async for _line in response.body_iterator:
            pass
    if why == "nothing":
        run_coroutine(read())
        assert len(batches) == 4
    else:
        with pytest.raises(api.PermissionDeniedError):
            run_coroutine(read())
        assert len(batches) == 2, "a batch was read after it"
