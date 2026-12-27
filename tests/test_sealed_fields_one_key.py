"""The sealed fields of one row are opened with one key, which is derived once for them (security._opener).

A file's name, type and checksum have the same key, a vault's name and description too, and a note's title and text.
It was derived anew for each field, and the key it comes from as well. Here: a row gets its fields as they were sealed
from two derivations; a field of one row does not open as another's, though they follow each other; and no key outlives
the row or the list it was derived for.
"""
import uuid

import pytest
from cryptography.exceptions import InvalidTag

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import models as m, security as s  # noqa: E402

pytestmark = pytest.mark.unit

A, B, C = (uuid.UUID(int=n) for n in (0xa, 0xb, 0xc))


@pytest.fixture
def derived(monkeypatch):
    """The keys that are derived, by the name of what derives them."""
    s._runtime_settings()
    made = []

    def noted(name):
        real = getattr(s, name)

        def derive(*args):
            made.append(name)
            return real(*args)
        monkeypatch.setattr(s, name, derive)
    for name in ("_name_encryption_root", "_name_object_key", "_note_encryption_root", "_note_object_key"):
        noted(name)
    return made


def _sealed(vault, row, **fields):
    return {column: s.encrypt_object_field(vault, row, text, field) for column, (text, field) in fields.items()}


def _a_file():
    return m.File(id=B, vault_id=A, **_sealed(
        A, B, enc_name=("Ω plan.pdf", "name"), enc_mime=("application/pdf", "mime"), enc_checksum=("ab" * 32, "checksum")))


ROWS = {
    "a file": (_a_file, m._decrypt_file_names,
               {"name": "Ω plan.pdf", "original_name": "Ω plan.pdf", "mime_type": "application/pdf",
                "checksum_sha256": "ab" * 32}),
    "a vault": (lambda: m.Vault(id=A, **_sealed(
        A, A, enc_name=("Plans", "name"), enc_description=("of 2027", "description"))),
        m._decrypt_vault_fields, {"name": "Plans", "description": "of 2027"}),
    "an upload under way": (lambda: m.ChunkedUploadSession(
        id=B, vault_id=A, **_sealed(A, B, enc_name=("big.iso", "name"), enc_mime=("application/x-iso", "mime"))),
        m._decrypt_chunked_session_name, {"filename": "big.iso", "mime_type": "application/x-iso"}),
    "a note": (lambda: m.Note(id=B, title=s.encrypt_note_field(B, "Monday", "title"),
                              body=s.encrypt_note_field(B, "to do", "body")),
               m._decrypt_note_fields, {"title": "Monday", "body": "to do"}),
    "a note's link": (lambda: m.NoteLink(id=B, title_snapshot=s.encrypt_note_field(B, "Monday", "title_snapshot"),
                                         body_snapshot=s.encrypt_note_field(B, "to do", "body_snapshot")),
                      m._decrypt_notelink_snapshot, {"title_snapshot": "Monday", "body_snapshot": "to do"}),
}


@pytest.mark.parametrize("which", ROWS)
def test_a_rows_fields_are_opened_with_one_key(derived, which):
    make, opens, fields = ROWS[which]
    row = make()
    derived.clear()
    opens(row)
    assert {name: getattr(row, name) for name in fields} == fields
    assert len(derived) == len(set(derived)) == 2, derived


def test_a_field_that_does_not_open_leaves_the_others_theirs(derived, capsys):
    row = _a_file()
    row.enc_checksum = s.encrypt_object_field(A, C, "ab" * 32, "checksum")      # of another file
    row.enc_mime = "no base64"
    m._decrypt_file_names(row)
    assert (row.original_name, row.mime_type, row.checksum_sha256) == ("Ω plan.pdf", None, None)
    said = capsys.readouterr().out
    assert said.count(str(B)) == 2 and "plan" not in said


@pytest.mark.parametrize("opener, one, seal", (
    (s.object_fields_opener, s.decrypt_object_field, s.encrypt_object_field),
    (s.note_fields_opener, s.decrypt_note_field, s.encrypt_note_field)), ids=("names", "notes"))
def test_rows_that_follow_each_other_have_each_its_own_key(derived, opener, one, seal):
    rows = [(A, B), (A, C), (B, C), (A, B)] if one is s.decrypt_object_field else [(B,), (C,), (B,)]
    texts = [(row, seal(*row, f"text {n}", "title"), f"text {n}") for n, row in enumerate(rows)]
    derived.clear()
    opened = opener()
    assert [opened(*row, token, "title") for row, token, _text in texts] == [text for *_, text in texts]
    assert len(derived) == 1 + len(rows)                    # the key all come from once, and one for each
    assert [one(*row, token, "title") for row, token, _text in texts] == [text for *_, text in texts]
    for other, field in ((rows[1], "title"), (rows[0], "body")):
        opened(*rows[0], texts[0][1], "title")
        with pytest.raises(InvalidTag):
            opened(*other, texts[0][1], field)


def test_no_key_is_kept_for_the_next_row_or_list(derived):
    token = s.encrypt_object_field(A, B, "text", "name")
    for made in (lambda: s.decrypt_object_field(A, B, token, "name"),
                 lambda: s.object_fields_opener()(A, B, token, "name")):
        for _ in range(2):
            derived.clear()
            assert made() == "text" and sorted(derived) == ["_name_encryption_root", "_name_object_key"]
