"""A chat's file rows keep the id of the file they were sent with (app/core/chat.py), and the start adds what a
reference to a file needs before it builds the kept tables (app/api/api_server.py).

What only PostgreSQL shows is tests/test_chat_references_pg.py's.
"""
import ast
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_rooms_core import _me, _own_vault, place  # noqa: E402,F401

from app.core import chat  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


def _file(w, vault_id, name="file.pdf", *, size=5, mime="application/pdf", folder=None, **columns):
    fid = uuid.uuid4()
    with w.factory() as db:
        db.add(m.File(id=fid, vault_id=vault_id, folder_id=folder, name=name, original_name=name, size_bytes=size,
                      storage_path=f"{vault_id}/{fid}", mime_type=mime, **columns))
        db.commit()
    return fid


def _rows(w, **where):
    with w.factory() as db:
        return db.query(m.ChatAttachment).filter_by(**where).order_by(m.ChatAttachment.position).all()


# --------------------------------------------------------------------------- the id a row pointed at, in the Chats
def test_a_file_sent_in_a_chat_keeps_the_id_it_pointed_at_on_every_row(place, monkeypatch):  # noqa: F811
    """The sender's row keeps the file sent; a copy, once made, keeps the copy; a copy still on its way points at
    nothing yet."""
    from app.core import default_vault
    from app.services.vault_service import VaultService
    w = place
    vault = _own_vault(w, w.ada)
    shared = uuid.uuid4()                                           # bob's main vault and its Shared folder
    target = SimpleNamespace(vault_id=_own_vault(w, w.bob), shared_folder_id=shared)
    with w.factory() as db:
        db.add(m.Folder(id=shared, vault_id=target.vault_id, name="Shared"))
        db.commit()
    with w.factory() as db:
        cid = chat.create_group(db, _me(db, w.ada), "Team", [w.bob]).id
    sent = _file(w, vault, "terms.pdf")
    monkeypatch.setattr(chat, "_check_files", lambda db, me, conv, files, passwords: [
        chat.Source(vault, sent, "terms.pdf", "application/pdf", 5)])
    monkeypatch.setattr(chat, "_refuse_strangers_for_files", lambda db, me, others: None)
    with w.factory() as db:
        posted = chat.post(db, _me(db, w.ada), cid, "terms", files=[(vault, sent)])
        mid, (waiting,) = posted.message.id, posted.pending
    (source,) = _rows(w, message_id=mid, state="source")
    assert (source.file_id, source.sent_file_id) == (sent, sent)
    (pending,) = _rows(w, message_id=mid, state="pending")
    assert (pending.file_id, pending.sent_file_id, pending.source_file_id) == (None, None, sent)
    copy = uuid.uuid4()

    class Reader:
        def chunks(self):
            yield b"terms"

        def close(self):
            pass

    class Upload:
        total_bytes = 5

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def write_chunk(self, chunk):
            pass

    def finalize(self, info, total, digest):
        made = m.File(id=copy, vault_id=target.vault_id, folder_id=target.shared_folder_id, name="terms.pdf",
                      original_name="terms.pdf", size_bytes=total, storage_path="z")
        self.db.add(made)
        self.db.flush()
        return made
    monkeypatch.setattr(default_vault, "ensure", lambda db, user: target)
    monkeypatch.setattr(VaultService, "_refuse_a_copy_without_room", lambda self, *a, **k: None)
    monkeypatch.setattr(VaultService, "open_download_stream", lambda self, *a, **k: Reader())
    monkeypatch.setattr(VaultService, "upload_file_streaming", lambda self, *a, **k: (None, Upload()))
    monkeypatch.setattr(VaultService, "finalize_streaming_upload", finalize)
    with w.factory() as db:
        assert chat._deliver_one(db, waiting) == cid
    (delivered,) = _rows(w, message_id=mid, state="delivered")
    assert (delivered.holder_id, delivered.file_id, delivered.sent_file_id) == (w.bob, copy, copy)


# --------------------------------------------------------------------------- the start
def test_the_start_adds_the_state_and_the_column_before_it_builds_the_kept_tables():
    """The kept tables copy the live tables' columns when they are installed: the statements that add ``ref`` and
    ``sent_file_id`` run before, or a kept attachment would have no ``sent_file_id`` until the next start."""
    from app.api import api_server as api
    source = (Path(__file__).resolve().parent.parent / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    (func,) = [n for n in ast.parse(source).body
               if isinstance(n, ast.FunctionDef) and n.name == "_run_lightweight_migrations"]
    body = ast.get_source_segment(source, func)
    assert body.index("*CHAT_ATTACHMENT_REFERENCES_DDL") < body.index("kept_chats.install(db)")
    assert body.index("*CHAT_ATTACHMENT_REFERENCES_DDL") < body.index("kept_tables.install(db)")
    joined = "\n".join(api.CHAT_ATTACHMENT_REFERENCES_DDL)
    assert "ADD COLUMN IF NOT EXISTS sent_file_id UUID" in joined and "'ref'" in joined
    assert "idx_chat_attachment_sent_file" in joined
