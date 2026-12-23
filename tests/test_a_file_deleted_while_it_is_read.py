"""A download, a copy or a move that is under way while its file is deleted says that, not that the file is damaged
(BoundedDownload.tell_a_deletion_from_damage in app/services/download_stream.py), offline.

A deleted file is overwritten in place, for seconds when it is large, and unlinked only then. Whoever reads it meanwhile
reads random bytes from a file that still has its name. That was recorded as damage, and a share's download was given
back for it: whoever can delete a file could keep a share's count of downloads down.
"""
import hashlib
import secrets
import uuid

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_removal_notes import world  # noqa: E402,F401
from app.core import models as m  # noqa: E402
from app.core.security import EncryptionError, GcmChunkStreamCodec, ObjectChangedDuringRead  # noqa: E402
from app.services.download_stream import ChecksumMismatch  # noqa: E402
from app.services.encrypted_file_storage import overwrite  # noqa: E402
from app.services.streaming_upload import StreamingUploadContext  # noqa: E402
from app.services.vault_service import is_refundable_serve_failure  # noqa: E402

pytestmark = pytest.mark.unit

PIECE, PIECES = 1024 * 1024, 4


def _stored(world, kind):  # noqa: F811
    """A file of four pieces: encrypted here, or (zero-knowledge) as the browser sent it, which nothing here can check
    but the checksum. Its vault, its row and its path."""
    pieces = [secrets.token_bytes(PIECE) for _ in range(PIECES)]
    row = m.File(id=uuid.uuid4(), vault_id=world.vault.id, size_bytes=PIECE * PIECES, storage_path=world.blob(),
                 checksum_sha256=hashlib.sha256(b"".join(pieces)).hexdigest())
    path = world.root / row.storage_path
    if kind == "zero_knowledge":
        world.vault.type = "zero_knowledge"
        path.write_bytes(b"".join(pieces))
    else:
        path.unlink()
        with StreamingUploadContext(row.id, path, GcmChunkStreamCodec(world.vault.id, row.id)) as writer:
            for piece in pieces:
                writer.write_chunk(piece)
    world.db.add(row)
    world.db.commit()
    return row, path


def _read_while(world, row, path, happens, how="whole"):  # noqa: F811
    """What a download ends with that has begun when ``happens`` and the bytes are overwritten."""
    download = world.service()._open_stored_file(row, world.vault, row.id, whole=False)
    with download:
        if how == "whole":
            pieces = download.chunks()
            next(pieces)
        else:
            assert len(download.read_range(0, 100)) == 100
        world.db.rollback()                      # as the routes do before the bytes are sent
        happens(row.id)
        overwrite(path)
        assert path.exists()
        with pytest.raises(Exception) as ended:
            if how == "whole":
                list(pieces)
            else:
                download.read_range(PIECE * 2, 100)
    return ended.value


def _deleted(world):  # noqa: F811
    def happens(file_id):
        with world.make() as db:
            db.query(m.File).filter(m.File.id == file_id).delete()
            db.commit()
    return happens


@pytest.mark.parametrize("kind, how", [("standard", "whole"), ("standard", "range"), ("zero_knowledge", "whole")])
def test_a_file_deleted_while_it_is_read_is_said_as_that(world, kind, how):  # noqa: F811
    """Mutation: the row not asked for: damage, and a share's download given back."""
    row, path = _stored(world, kind)
    ended = _read_while(world, row, path, _deleted(world), how)
    assert type(ended) is ObjectChangedDuringRead and not is_refundable_serve_failure(ended)


@pytest.mark.parametrize("kind, how, damage", [
    ("standard", "whole", EncryptionError), ("standard", "range", EncryptionError),
    ("zero_knowledge", "whole", ChecksumMismatch)])
def test_a_damaged_file_whose_row_stands_is_still_damage(world, kind, how, damage):  # noqa: F811
    """Mutation: every failure taken for a deletion."""
    row, path = _stored(world, kind)
    ended = _read_while(world, row, path, lambda _id: None, how)
    assert type(ended) is damage and is_refundable_serve_failure(ended)


def test_when_the_row_cannot_be_asked_for_it_is_damage(world, monkeypatch):  # noqa: F811
    """An alarm too many, never one too few."""
    row, path = _stored(world, "standard")
    service = world.service()
    monkeypatch.setattr(world, "service", lambda: service)

    def breaks(file_id):
        _deleted(world)(file_id)
        monkeypatch.setattr(service.db, "get_bind", lambda: 1 / 0)
    assert type(_read_while(world, row, path, breaks)) is EncryptionError
