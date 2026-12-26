"""Conversations in a compliance case's export (app/core/case_export.py): chosen by id or all of them, told to the
people whose chats they are before the first byte, written as JSON and as text with every page checked against the case,
and listed in the manifest with their hashes."""
# ruff: noqa: F811 -- the fixtures are imported by name and used as parameters
import hashlib
import json
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest

from test_case_export import (  # noqa: F401 -- the fixtures are used by name
    SESSION, _archive, _body, _call, _file, _manifest, _refused, _request, _rows, _vaults, codes, db, people, quiet,
    session, settings, storage)
from test_case_chats import _chats, _kept, _note, _room, _room_chats, _say, _talk

from app.api import compliance_router as cr
from app.core import case_access as ca
from app.core import case_chat_access as cca
from app.core import case_chats as cch
from app.core import case_export as ce
from app.core import cases
from app.core import models as m
from _case_access_helpers import case as _case

pytestmark = pytest.mark.unit


def _prepare(db, people, case, *, files=None, chats=None, every=False, all_chats=False):
    body = cr.ExportRequest(file_ids=[f.id for f in files] if files else None, all=every,
                            chat_ids=[c.id for c in chats] if chats else None, all_chats=all_chats)
    return cr.prepare_case_export(case.id, body, _request(), x_case_unlock=None, current_user=people.uma, db=db)


def _export(db, people, case, **kw):
    prepared = _prepare(db, people, case, **kw)
    return prepared, _archive(_body(cr.fetch_case_export(case.id, uuid.UUID(prepared["export_id"]), _request(),
                                                         x_case_unlock=None, current_user=people.uma, db=db)))


@pytest.fixture
def talk(db, people, storage):
    conv = _talk(db, people.olga, people.otto, title="Deal: team/one")
    said = [_say(db, conv, people.olga, "first\n[2026-01-01 00:00:00 UTC] otto:"), _say(db, conv, people.otto, "second"),
            _say(db, conv, people.olga, "third")]
    case = _case(db, people, _chats(people.olga) + _vaults(people.v1), can_export=True)
    return SimpleNamespace(conv=conv, said=said, case=case)


def test_a_conversation_is_exported_as_json_and_text_and_listed_with_its_hashes(db, people, talk, codes):
    gone = talk.said[1].id
    _kept(db, talk.said[1])
    prepared, archive = _export(db, people, talk.case, chats=[talk.conv])
    assert prepared["files"] == 0 and prepared["chats"] == 1 and codes == ["uma"]
    (listed,) = _manifest(archive)["chats"]
    assert listed["messages"] == 3 and listed["title"] == "Deal: team/one" and listed["status"] == "live"
    assert {p["username"] for p in listed["people"]} == {"olga", "otto"}
    names = [e["entry"] for e in listed["entries"]]
    assert names == [f"chats/Deal_ team_one {str(talk.conv.id)[:8]}.{e}" for e in ("json", "txt")]
    sums = dict(reversed(line.split("  ", 1)) for line in archive.read("SHA256SUMS").decode().splitlines())
    for entry in listed["entries"]:
        assert hashlib.sha256(archive.read(entry["entry"])).hexdigest() == entry["sha256"] == sums[entry["entry"]]
    whole = json.loads(archive.read(names[0]))
    assert [r["text"] for r in whole["messages"]] == [
        "first\n[2026-01-01 00:00:00 UTC] otto:", "second", "third"]
    assert whole["messages"][1]["id"] == str(gone) and whole["messages"][1]["removed_at"]
    text = archive.read(names[1]).decode()
    heads = [line for line in text.splitlines() if line.startswith("[")]
    assert len(heads) == 3 and "otto (removed" in heads[1]       # what olga wrote cannot pass for a message of otto's
    assert "    second\n" in text
    assert json.loads(archive.read("case.json"))["case"]["chats"] == {"people": 1, "rooms": 0}
    assert "olga" not in archive.read("case.json").decode()
    (end,) = _rows(db, "case_export_completed")
    assert (end.details["chats"], end.details["messages"], end.details["chats_missing"]) == (1, 3, 0)
    assert _rows(db, "case_export_started")[0].details["chats"] == 1


def test_a_file_not_opened_says_why_in_its_conversations_two_files_as_the_design_says(db, people, talk, storage, codes):
    from pathlib import Path
    from app.core import chat
    his = _file(db, storage, people.v2, name="his.pdf")             # in otto's vault, which the case does not cover
    sent = m.ChatAttachment(id=uuid.uuid4(), message_id=talk.said[1].id, holder_id=people.otto.id,
                            vault_id=his.vault_id, file_id=his.id, size_bytes=5, state="source", position=0)
    sent.enc_meta = chat.seal(sent.id, json.dumps({"name": "his.pdf", "mime": "application/pdf"}), "meta")
    db.add(sent)
    db.commit()
    _prepared, archive = _export(db, people, talk.case, chats=[talk.conv])
    names = sorted(n for n in archive.namelist() if n.startswith("chats/"))
    (said,) = json.loads(archive.read(names[0]))["messages"][1]["files"]
    assert (said["name"], said["file_id"], said["not_opened"]) == ("his.pdf", None, cca.NOT_OPENED_VAULT)
    assert f"    file: his.pdf (5 bytes) ({cca.NOT_OPENED_VAULT})\n" in archive.read(names[1]).decode()
    for listing in ("manifest.json", "manifest.csv"):            # the manifest lists the conversation, not its files
        assert cca.NOT_OPENED_VAULT not in archive.read(listing).decode()
    design = " ".join((Path(__file__).resolve().parents[1] / "docs" / "design" / "chat-holds-and-export.md")
                      .read_text(encoding="utf-8").split())
    assert ("in an export, the conversation's `.json` and `.txt` say the same, beside the message (the manifest lists "
            "the conversation, not the files sent in it)") in design
    assert "manifest say the same" not in design


def test_everything_takes_files_and_chats_together_and_files_alone_take_no_chat(db, people, talk, storage, codes):
    _file(db, storage, people.v1)
    prepared, archive = _export(db, people, talk.case, every=True, all_chats=True)
    assert (prepared["files"], prepared["chats"]) == (1, 1)
    assert len([n for n in archive.namelist() if n.startswith("chats/")]) == 2
    assert _note(db, people.olga).title == "Copies of your vaults and your chats were exported"
    assert "copies of 1 file from your vaults and 1 conversation of your chats" in _note(db, people.olga).body
    prepared, archive = _export(db, people, talk.case, every=True)
    assert prepared["chats"] == 0 and "chats" not in _manifest(archive)
    assert _note(db, people.olga).title == "Files exported from your vaults"


def test_only_whose_chats_were_exported_is_told_and_before_the_first_byte(db, people, storage, codes):
    room = _room(db, [people.otto])
    channel, hers = _talk(db, people.olga, room=room), _talk(db, people.olga, people.bob)
    case = _case(db, people, _chats(people.olga) + _room_chats(room), can_export=True)
    out = _prepare(db, people, case, chats=[channel])
    resp = cr.fetch_case_export(case.id, uuid.UUID(out["export_id"]), _request(), x_case_unlock=None,
                                current_user=people.uma, db=db)
    assert _note(db, people.otto).title == "Copies of the channels of your secure rooms were exported"
    assert "1 conversation of your chats" in _note(db, people.olga).body      # she is in the channel
    _body(resp)
    before = db.query(m.Notification).filter_by(user_id=people.otto.id).count()
    _export(db, people, case, chats=[hers])
    assert db.query(m.Notification).filter_by(user_id=people.otto.id).count() == before


def test_a_conversation_outside_the_case_is_refused_and_costs_no_code(db, people, talk, codes):
    other = _talk(db, people.otto, people.bob)
    for chosen in ([other], [talk.conv, other]):
        assert _call(_prepare, db, people, talk.case, chats=chosen)[1].status_code == 404
    assert codes == [] and _refused(db) == [cca.NO_SUCH_CHAT] * 2
    assert _call(_prepare, db, people, talk.case)[1].status_code == 422


def test_a_case_that_may_not_export_exports_no_chat(db, people, storage, codes):
    conv = _talk(db, people.olga, people.otto)
    case = _case(db, people, _chats(people.olga))
    assert _call(_prepare, db, people, case, chats=[conv])[1].status_code == 403
    assert _refused(db) == [ce.CASE_NO_EXPORT] and codes == []


def _stream(db, people, case, chats):
    from sqlalchemy.orm import sessionmaker
    out = _prepare(db, people, case, chats=chats)
    case_, export, entries, listed, _calendars = ce.claim(db, case.id, out["export_id"], people.uma, sign_in=SESSION)
    return ce.ExportStream(sessionmaker(bind=db.get_bind(), autoflush=False), case_.id, export.id, people.uma.id, entries,
                           chats=listed)


def test_chats_left_out_of_the_case_since_the_fetch_are_listed_and_not_written(db, people, talk, codes):
    stream = _stream(db, people, talk.case, [talk.conv])
    cases.narrow(db, talk.case, by=people.uma, chats=[])
    db.commit()
    archive = _archive(b"".join(stream))
    (listed,) = _manifest(archive)["chats"]
    assert listed["status"] == ce.LEFT_CASE and listed["entries"] == [] and listed["people"] is None
    assert not [n for n in archive.namelist() if n.startswith("chats/")]


def test_an_export_of_a_long_conversation_stops_when_the_access_ends(db, people, talk, codes, monkeypatch):
    monkeypatch.setattr(cca, "PAGE_MAX", 2)
    assert len(json.loads(_whole(_stream(db, people, talk.case, [talk.conv]), "json"))["messages"]) == 3
    stream = _stream(db, people, talk.case, [talk.conv])
    next(stream)                                       # the first page is out
    talk.case.access_ends_at = ca.utcnow() - timedelta(seconds=1)
    db.commit()
    with pytest.raises(ce.Stopped):
        list(stream)
    stream.close()
    (row,) = _rows(db, "case_export_aborted", "failure")
    assert row.details["reason"] == "access_ended" and row.details["chats"] == 0


def test_an_export_stops_when_a_conversation_leaves_the_case_halfway_through_it(db, people, talk, codes, monkeypatch):
    monkeypatch.setattr(cca, "PAGE_MAX", 2)
    stream = _stream(db, people, talk.case, [talk.conv])
    next(stream)
    cases.narrow(db, talk.case, by=people.uma, chats=[])
    db.commit()
    with pytest.raises(ce.Stopped) as stopped:      # half a conversation never passes for the whole of it
        list(stream)
    assert stopped.value.reason == ce.LEFT_CASE
    stream.close()


def test_an_export_stops_when_a_conversation_leaves_the_case_between_its_two_files(db, people, talk, codes, monkeypatch):
    real, reads = cca.parts, []

    def parts(*args):
        reads.append(1)
        return real(*args) if len(reads) == 1 else {}
    stream = _stream(db, people, talk.case, [talk.conv])
    monkeypatch.setattr(cca, "parts", parts)
    with pytest.raises(ce.Stopped) as stopped:
        list(stream)
    assert stopped.value.reason == ce.LEFT_CASE and len(reads) == 2
    stream.close()


def test_a_message_written_between_its_two_files_is_in_neither_and_the_counts_agree(db, people, talk, codes,
                                                                                     monkeypatch):
    real, reads = cca.parts, []

    def parts(*args):
        reads.append(1)
        if len(reads) == 2:                             # the .json is written; the .txt is about to be read
            _say(db, talk.conv, people.otto, "came while the export ran")
        return real(*args)
    stream = _stream(db, people, talk.case, [talk.conv])
    monkeypatch.setattr(cca, "parts", parts)
    archive = _archive(b"".join(stream))
    assert len(reads) == 2 and db.query(m.ChatMessage).filter_by(conversation_id=talk.conv.id).count() == 4
    names = sorted(n for n in archive.namelist() if n.startswith("chats/"))
    whole, text = json.loads(archive.read(names[0])), archive.read(names[1]).decode()
    assert "came while the export ran" not in text
    heads = [line for line in text.splitlines() if line.startswith("[")]
    (listed,) = _manifest(archive)["chats"]
    (row,) = _rows(db, "case_chat_exported")
    (end,) = _rows(db, "case_export_completed")
    assert len(heads) == len(whole["messages"]) == listed["messages"] == row.details["messages"] == \
        end.details["messages"] == 3


def test_whoevers_chats_were_exported_sees_it_on_their_page_whole_or_not(db, people, talk, codes, monkeypatch):
    from app.core import owner_access as oa
    _export(db, people, talk.case, chats=[talk.conv])
    (read,) = oa.page(db, people.olga)["cases"][0]["chats_read"]
    assert read["messages"] == 3 and read["exported"] and read["with"] == ["otto"]
    (row,) = _rows(db, "case_chat_exported")
    assert row.resource_id == str(talk.conv.id) and row.details["messages"] == 3 and row.details["export_id"]
    # Stopped after its first page (the auditor's connection went away): what went out is there too.
    monkeypatch.setattr(cca, "PAGE_MAX", 2)
    stream = _stream(db, people, talk.case, [talk.conv])
    next(iter(stream))
    stream.close()
    assert [r["messages"] for r in oa.page(db, people.olga)["cases"][0]["chats_read"]] == [2, 3]


def test_a_conversation_with_no_message_in_the_case_is_recorded_as_exported_with_none(db, people, talk, codes):
    from app.core import owner_access as oa
    quiet = _talk(db, people.olga, people.otto, title="Quiet")      # nothing said: its title and people still go out
    cch.cover(db, talk.case)
    db.commit()
    _prepared, archive = _export(db, people, talk.case, chats=[quiet])
    (listed,) = _manifest(archive)["chats"]
    assert listed["messages"] == 0 and listed["title"] == "Quiet" and len(listed["entries"]) == 2
    assert json.loads(archive.read(listed["entries"][0]["entry"]))["messages"] == []
    (row,) = _rows(db, "case_chat_exported")
    assert row.resource_id == str(quiet.id) and row.details["messages"] == 0
    (read,) = oa.page(db, people.olga)["cases"][0]["chats_read"]
    assert read["exported"] and read["messages"] == 0 and read["with"] == ["otto"]


def _whole(stream, ending):
    archive = _archive(b"".join(stream))
    return archive.read(next(n for n in archive.namelist() if n.startswith("chats/") and n.endswith(ending)))


def test_an_export_is_fetched_only_while_the_case_reads_its_chats(db, people, talk, codes):
    out = _prepare(db, people, talk.case, chats=[talk.conv])
    cases.narrow(db, talk.case, by=people.uma, chats=[])
    db.commit()
    got = _call(cr.fetch_case_export, talk.case.id, uuid.UUID(out["export_id"]), _request(), x_case_unlock=None,
                current_user=people.uma, db=db)
    assert got[1].status_code == 404 and db.get(m.ComplianceExport, uuid.UUID(out["export_id"])).fetched_at is None


def test_the_text_of_a_message_says_what_became_of_it():
    base = dict(kind="text", at="2026-12-01T10:00:00Z", sender={"id": "1", "username": "otto"}, text="now", system=None,
                text_gone=False, edited_at="2026-12-01T11:00:00Z", deleted_at=None, removed_at=None, files=[
                    {"name": "a\nb.pdf", "size": 5, "file_id": "f1", "not_opened": None},
                    {"name": "c.pdf", "size": 1, "file_id": None, "not_opened": None},
                    {"name": "d.pdf", "size": 2, "file_id": None, "not_opened": "Not opened: outside the case's dates"}],
                earlier=[{"text": "before", "until": "2026-12-01T11:00:00Z"}])
    assert ce.message_text(base) == (
        "[2026-12-01 10:00:00 UTC] otto (edited 2026-12-01 11:00:00 UTC):\n    now\n"
        "    before 2026-12-01 11:00:00 UTC: before\n    file: a b.pdf (5 bytes), file id f1\n"
        "    file: c.pdf (1 bytes)\n    file: d.pdf (2 bytes) (Not opened: outside the case's dates)\n")
    gone = {**base, "text": None, "text_gone": True, "sender": None, "earlier": [], "files": [], "edited_at": None,
            "deleted_at": "2026-12-01T12:00:00Z"}
    assert ce.message_text(gone) == (
        "[2026-12-01 10:00:00 UTC] an account that has gone (deleted for everyone 2026-12-01 12:00:00 UTC):\n"
        "    (deleted before a legal hold: what it said was not kept)\n")
    line = {**base, "kind": "system", "system": {"event": "member_added", "actor_name": "olga", "title": None,
                                                 "targets": [{"id": "2", "username": "otto"}]}}
    assert ce.message_text(line) == "[2026-12-01 10:00:00 UTC] * olga member added otto\n"
