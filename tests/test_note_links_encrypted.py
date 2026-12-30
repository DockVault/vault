"""A public link to a copy of a note that the owner's browser encrypted (docs/design/vault-note-encryption-v1.md,
section 6), offline: what the server takes, keeps and gives to whom. It never gets the key in the address, and nothing
here opens. What a page does with it is in tests/test_note_link_page_js.py."""
import base64
import threading
import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from test_hybrid_key_routes import world  # noqa: F401  (a fixture)
from test_notes_encrypted import ann, ask, encrypted, person, readable, reason, w  # noqa: F401  (w, ann: fixtures)

import _sealed_notes as sn

from app.api import api_server as api
from app.core import live_session, rate_limiter
from app.core import models as m
from app.core import note_encryption as ne

pytestmark = pytest.mark.unit

WORDS = (ne.PLACEHOLDER_TITLE, ne.PLACEHOLDER_LINK_BODY)


@pytest.fixture(autouse=True)
def links(w, monkeypatch):                                                                          # noqa: F811
    """Links are switched on, and there is one type of them."""
    w.blob["public_note_links_enabled"] = True
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(api._notelink_attempts, "locked", lambda token_hash: False)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_link_owner_if_live", lambda db, owner: db.get(m.User, owner))
    with w.factory() as db:
        tag = m.NoteLinkTag(id=uuid.uuid4(), name="Open", auto_enroll_new_users=True)
        db.add(tag)
        db.commit()
        w.tag = str(tag.id)
    return w


def sealed(**other) -> dict:
    """As a page sends a link's copy."""
    key = sn.b64(ne.LINK_WRAP_HEADER + base64.b64decode(sn.key())[len(ne.WRAP_HEADER):])
    return {**sn.sealed(), "key": key, **other}


def share(w, who, note, **body):                                                                    # noqa: F811
    return ask(w, who, "POST", "/note-links", note_id=note, tag_id=w.tag, **body)


def shared(w, who, note, **body):                                                                   # noqa: F811
    """(the answer to a link made encrypted, what was sent)"""
    copy, one = sealed(), str(uuid.uuid4())
    status, link = share(w, who, note, id=one, sealed=copy, **body)
    assert status == 200 and link["id"] == one, link
    return link, copy


def redeem(w, link, **body):                                                                        # noqa: F811
    return ask(w, None, "POST", f"/note-links/{link['token']}/redeem", **{"peek": False, **body})


def test_an_encrypted_copy_is_kept_and_given_back_as_it_came(w, ann):                               # noqa: F811
    """Mutations: the note's words copied beside it, the text left out of the answer or the owner's key put into it."""
    link, copy = shared(w, ann, encrypted(w, ann))
    assert link["encrypted"] is True and (link["title"], link["body"]) == WORDS
    with w.factory() as db:
        kept = db.get(m.NoteLink, uuid.UUID(link["id"]))
        assert (kept.sealed_key, kept.sealed_text) == (copy["key"], base64.b64decode(copy["text"]))
        assert (kept.title_snapshot, kept.body_snapshot, kept.message, kept.encrypted) == (*WORDS, None, True)
    status, got = redeem(w, link)
    assert status == 200 and got.pop("brand")
    assert got == {"title": WORDS[0], "body": WORDS[1], "encrypted": True, "link_id": link["id"],
                   "sealed_text": copy["text"], "secret_kind": "none", "message": None}


def test_a_readable_note_may_be_shared_encrypted_too(w, ann):                                       # noqa: F811
    """The person said yes to encryption and the note was not taken over yet. Its words are nowhere in the link."""
    note = readable(w, ann, "plan", "buy bread")
    link, _copy = shared(w, ann, note)
    assert (link["title"], link["body"]) == WORDS
    with w.factory() as db:
        assert db.get(m.Note, uuid.UUID(note)).body == "buy bread"


def test_a_link_as_there_were_before_stays_one(w, ann):                                             # noqa: F811
    status, link = share(w, ann, readable(w, ann), message="hello")
    assert status == 200 and link["encrypted"] is False and (link["title"], link["body"]) == ("plan", "buy bread")
    status, got = redeem(w, link)
    assert status == 200 and got["encrypted"] is False and got["body"] == "buy bread" and got["message"] == "hello"
    assert "sealed_text" not in got and "link_id" not in got
    (listed,) = ask(w, ann, "GET", "/note-links")[1]["links"]
    assert "sealed" not in listed and listed["body"] == "buy bread"


def test_the_first_look_says_that_the_copy_is_encrypted_and_spends_nothing(w, ann):                 # noqa: F811
    """So a page that was given half an address says so before a view is gone. Mutation: `encrypted` left out."""
    note = encrypted(w, ann)
    link, _copy = shared(w, ann, note, max_uses=1)
    status, got = redeem(w, link, peek=True)
    assert status == 200 and got["available"] is True and got["encrypted"] is True and "sealed_text" not in got
    coded, _copy = shared(w, ann, note, secret_kind="pin", pin="4711")
    status, got = redeem(w, coded, peek=True)
    assert status == 401 and got["detail"] == {"error": "secret_required", "secret_kind": "pin", "encrypted": True}
    with w.factory() as db:
        assert {l.use_count for l in db.query(m.NoteLink)} == {0}
    assert redeem(w, link)[0] == 200 and redeem(w, link)[0] == 404


def test_the_owner_gets_the_key_and_the_text_in_their_list_and_nobody_else_does(w, ann):            # noqa: F811
    link, copy = shared(w, ann, encrypted(w, ann))
    (listed,) = ask(w, ann, "GET", "/note-links")[1]["links"]
    assert listed["encrypted"] is True and listed["sealed"] == {"key": copy["key"], "text": copy["text"]}
    assert ask(w, person(w, name="ben"), "GET", "/note-links")[1]["links"] == []
    with w.factory() as db:
        kept = db.get(m.NoteLink, uuid.UUID(link["id"]))
        for_admin = api._notelink_admin_dict(kept, None, None)
        assert for_admin["title"] == WORDS[0] and for_admin["encrypted"] is True
        assert not {"sealed", "body", "token"} & set(for_admin)


def _note_key(copy):
    return {**copy, "key": sn.key()}


@pytest.mark.parametrize("change, status, why", [
    (lambda b: b.pop("id"), 400, "link_id_needed"),
    (lambda b: b.update(message="for you"), 400, "link_message_readable"),
    (lambda b: b.update(sealed=_note_key(b["sealed"])), 400, "note_not_sealed"),
    (lambda b: b["sealed"].update(text=sn.b64(b"plain words")), 400, "note_not_sealed"),
    (lambda b: b["sealed"].update(key_sha384="0" * 96), 409, "note_key_changed"),
    (lambda b: b.pop("sealed"), 409, "note_encrypted"),
], ids=lambda one: one if isinstance(one, str) else "")
def test_what_no_page_sends_is_refused_and_nothing_is_shared(w, ann, change, status, why):          # noqa: F811
    """Each with its own reason. Mutations: a check left out, each caught."""
    body = {"id": str(uuid.uuid4()), "sealed": sealed()}
    change(body)
    assert reason(share(w, ann, encrypted(w, ann), **body), status) == why
    with w.factory() as db:
        assert db.query(m.NoteLink).count() == 0


def _shares(w, ann, note, block):                                                                   # noqa: F811
    return share(w, ann, note, id=str(uuid.uuid4()), sealed=sealed(text=sn.b64(sn.text(block))))


def test_a_copy_is_as_long_as_the_longest_note_with_a_title_and_a_message(w, ann):                    # noqa: F811
    """By what the setting says. Mutations: the message not counted, the highest setting there is counted."""
    w.blob["note_max_chars"] = 100
    longest = ne.block_for(4 * (100 + 255 + 500) + ne.BLOCK_FIXED_BYTES)
    assert longest == 4096 and ne.block_for(4 * (100 + 255) + ne.BLOCK_FIXED_BYTES) == 2048
    for note in (encrypted(w, ann), readable(w, ann)):
        assert _shares(w, ann, note, longest)[0] == 200
        assert reason(_shares(w, ann, note, longest * 2), 400) == "note_too_long"
    # Whatever the note's own length is, the setting allows it.
    w.blob["note_max_chars"] = 5_000
    whole = ne.block_for(4 * (5_000 + 255 + 500) + ne.BLOCK_FIXED_BYTES)
    for note in (encrypted(w, ann), readable(w, ann)):
        assert _shares(w, ann, note, whole)[0] == 200


@pytest.mark.parametrize("kind", ["encrypted", "readable"])
def test_a_note_from_before_the_setting_was_lowered_is_shared_whole(w, ann, kind):                    # noqa: F811
    """As a link to a readable note always was. Mutation: only the setting asked."""
    w.blob["note_max_chars"] = 5_000
    note = (readable(w, ann, "long", "x" * 5_000) if kind == "readable"
            else encrypted(w, ann, **sn.sealed(24_576)))
    w.blob["note_max_chars"] = 100
    whole = ne.block_for(4 * (5_000 + 255 + 500) + ne.BLOCK_FIXED_BYTES)
    got = _shares(w, ann, note, whole)
    assert got[0] == 200, got
    assert reason(_shares(w, ann, note, whole + 3 * ne.BLOCK_STEP), 400) == "note_too_long"


def test_a_long_copy_is_read_aside_and_only_of_whoever_may_make_the_link(w, ann, monkeypatch):      # noqa: F811
    """Mutations: read on the event loop; read before the type of link is asked for or how many one has: all caught."""
    note, read, checked = encrypted(w, ann), [], ne.checked

    def seen(*given, **more):
        read.append(threading.current_thread().name)
        return checked(*given, **more)
    monkeypatch.setattr(ne, "checked", seen)

    async def signed_in(_authorization):                # asked before a body this long is read
        return live_session.LIVE
    monkeypatch.setattr(live_session, "caller_state", signed_in)
    long = 32 * ne.BLOCK_STEP
    with w.factory() as db:
        closed = m.NoteLinkTag(id=uuid.uuid4(), name="Closed", auto_enroll_new_users=False)
        db.add(closed)
        db.commit()
        closed = str(closed.id)
    copy = {"note_id": note, "sealed": sealed(text=sn.b64(sn.text(long)))}
    for tag, most, status in ((str(uuid.uuid4()), 5, 404), (closed, 5, 403), (w.tag, 0, 409)):
        monkeypatch.setattr(api.note_link_policy, "public_note_link_user_cap", lambda blob, most=most: most)
        got = ask(w, ann, "POST", "/note-links", id=str(uuid.uuid4()), tag_id=tag, **copy)
        assert got[0] == status and read == [], got
    monkeypatch.setattr(api.note_link_policy, "public_note_link_user_cap", lambda blob: 5)
    assert _shares(w, ann, note, long)[0] == 200
    (thread,) = read
    assert thread.startswith("stored-bytes")


def test_an_id_in_use_is_nobodys_to_take(w, ann):                                                   # noqa: F811
    link, copy = shared(w, ann, encrypted(w, ann))
    ben = person(w, name="ben")
    assert ask(w, ben, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    got = share(w, ben, encrypted(w, ben), id=link["id"], sealed=sealed())
    assert reason(got) == "link_id_taken"
    assert redeem(w, link)[1]["sealed_text"] == copy["text"]


def test_a_readable_note_is_shared_encrypted_only_where_notes_may_be(w, ann):                       # noqa: F811
    """And an encrypted one whatever is set by then: it cannot be shared in any other way."""
    note, plain = encrypted(w, ann), readable(w, ann)
    w.offered = False
    assert reason(share(w, ann, plain, id=str(uuid.uuid4()), sealed=sealed()), 403) == "notes_encryption_off"
    shared(w, ann, note)


def test_the_list_of_links_is_counted_with_what_it_carries(w, ann, monkeypatch):                    # noqa: F811
    """A long list goes out in parts by its size, and most of an encrypted link's is its text. Mutation: `weighs` left
    out."""
    from app.core import long_lists
    shared(w, ann, encrypted(w, ann))
    sizes = []
    is_short = long_lists.is_short
    monkeypatch.setattr(long_lists, "is_short", lambda rows: sizes.extend(rows) or is_short(rows))
    assert ask(w, ann, "GET", "/note-links")[0] == 200
    ((_id, size),) = sizes
    assert size >= ne.sealed_bytes(ne.SMALL_BLOCKS[0]) * 4 // 3


def test_a_long_copy_waits_its_turn_as_a_long_text_does(w, ann, monkeypatch):                       # noqa: F811
    """It is counted before it is read, and the view is spent last. Mutation: the encrypted text left out of what is
    counted, or counted without what base64 adds, so that it is read and answered at once."""
    from app.core import hash_slots, opened_note
    status, link = share(w, ann, encrypted(w, ann), id=str(uuid.uuid4()), max_uses=1,
                         sealed=sealed(text=sn.b64(sn.text(4096))))
    assert status == 200
    monkeypatch.setattr(opened_note, "AT_ONCE_BYTES", ne.sealed_bytes(4096) * 4 // 3)
    seen = []

    def held(self, *a, **k):
        seen.append(a)
        raise hash_slots.Busy("no memory was free")
    monkeypatch.setattr(opened_note.OpenedNote, "__init__", held)
    assert redeem(w, link)[0] == 503 and len(seen) == 1
    with w.factory() as db:
        assert db.get(m.NoteLink, uuid.UUID(link["id"])).use_count == 0


@pytest.mark.parametrize("halves", [{"encrypted": True}, {"sealed_key": "k"}, {"sealed_text": b"t"},
                                    {"encrypted": True, "sealed_key": "k"}, {"sealed_key": "k", "sealed_text": b"t"}])
def test_the_database_refuses_half_an_encrypted_link(w, ann, halves):                               # noqa: F811
    with w.factory() as db:
        db.add(m.NoteLink(owner_id=ann, token_hash=uuid.uuid4().hex, token_len=10, **halves))
        with pytest.raises(IntegrityError):
            db.commit()
