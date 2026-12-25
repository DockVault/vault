"""The task that encrypts the notes a person had before they chose it (app/core/note_takeover.py,
static/js/notes-takeover.js), offline: the vault's own routes, the page's runner, handler and crypto library in Node,
and the notes read back with a second implementation of the format (tests/note_reference.py).

Whatever breaks off, a note is readable as it was, or encrypted with the very words it had. What two requests at once
do to a confirmation is in tests/test_notes_encrypted_pg.py."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as _s
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends
from sqlalchemy import text

import note_reference as reference
from test_hybrid_key_routes import world  # noqa: F401  (a fixture)
from test_notes_encrypted import LONG_AGO, WORDS, ask, confirm, has_key, person, readable, row, w  # noqa: F401
from test_client_tasks_api import clock  # noqa: F401  (a fixture)

import _sealed_notes as sn

from app.api import api_server as api
from app.api import user_management_api
from app.core import client_tasks as ct
from app.core import database
from app.core import models as m
from app.core import note_takeover

pytestmark = pytest.mark.unit

HARNESS = Path(__file__).parent / "js" / "notes_takeover.js"
KEY = ec.generate_private_key(ec.SECP384R1())
PEM = KEY.private_bytes(_s.Encoding.PEM, _s.PrivateFormat.PKCS8, _s.NoEncryption()).decode("ascii")
PUBLIC_PEM = KEY.public_key().public_bytes(_s.Encoding.PEM, _s.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
# Words the page would clean in a new note, and that must come out as they went in.
NOTES = {" plan ": "buy bread\r\n", "Ünï": "\u2028 a text\twith\u0000 all sorts \U0001f511", "only a title": "",
         "long": "x" * 9000}


@pytest.fixture
def ann(w, clock, monkeypatch):                                                                            # noqa: F811
    """Somebody with notes, who chose to have them encrypted after they wrote them."""
    who = person(w, name="ann")
    has_key(w, who, PUBLIC_PEM)
    w.notes = {}
    with w.factory() as db:
        for title, body in NOTES.items():
            db.add(m.Note(id=(one := uuid.uuid4()), owner_id=who, title=title, body=body, updated_at=LONG_AGO))
            w.notes[str(one)] = (title, body)
        db.commit()
    assert ask(w, who, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    w.audits.clear()

    def mine(db=Depends(database.get_db)):
        return db.get(m.User, who)
    monkeypatch.setitem(api.app.dependency_overrides, user_management_api.get_current_user, mine)
    return who


def page(w, who, tmp_path, *, before=None, after=None, again=False, yes=None, known=None):    # noqa: F811
    """One unlock in one page. ``before(method, path)`` runs ahead of a request and may answer in the server's place;
    ``after(method, path)`` runs once the server did it and may say what becomes of the page: "closed" ends it with
    the answer on its way, "lost" loses the answer, and the rest is the harness's. ``yes``: the notes there were when
    the person said yes in this browser, by default those there are now; False: they never did here. Returns
    (what it says at the end or None where it was closed, the requests)."""
    node = shutil.which("node")
    assert node, "Node is required: the task cannot be skipped into passing"
    given = tmp_path / "page.json"
    given.write_text(json.dumps({"pem": PEM, "account": str(who), "again": again, "yes": yes, "known": known}),
                     encoding="utf-8")
    requests = []
    with (tmp_path / "page.err").open("w", encoding="utf-8") as errors, subprocess.Popen(
            [node, str(HARNESS), str(given)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True,
            encoding="utf-8", env={**os.environ, "TZ": "Asia/Tokyo"}) as proc:      # not the server's time
        try:
            for line in proc.stdout:
                message = json.loads(line)
                if "request" not in message:
                    assert message["ok"], message
                    # What the library says of a failure is a code: no word of a note.
                    assert all(re.fullmatch(r"error: crypto [\w.-]+ [A-Z_]+", said) for said in message["console"])
                    return message, requests
                method, path, body = message["request"]
                requests.append((method, path, body))
                got = before and before(method, path)
                status, data = got or ask(w, who, method, path, **(body or {}))
                then = after and after(method, path)
                if then == "closed":
                    return None, requests
                proc.stdin.write(json.dumps({"status": status, "data": data, "then": then, "lost": then == "lost"})
                                 + "\n")
                proc.stdin.flush()
        finally:
            proc.kill()
    raise AssertionError((tmp_path / "page.err").read_text(encoding="utf-8")[-2000:])


def once(step, what):
    """``what`` at the first request that is ``step`` ("PUT", "GET" or "POST" of a note's encrypted version)."""
    left = [what]

    def at(method, path):
        if left and "/beside" in path and method == step:
            one = left.pop()
            return one() if callable(one) else one
    return at


def opened(w, who, note):                                                                     # noqa: F811
    """The words of a note as they stand: read as they are, or opened with the person's key."""
    kept = row(w, note)
    if kept["at"] is None:
        return "readable", kept["title"], kept["body"]
    assert (kept["title"], kept["body"]) == WORDS
    got = reference.open_note(reference.PARTS["note"].p384_suite, kept["key"], kept["text"], note, str(who),
                              kept["revision"], KEY.private_numbers().private_value.to_bytes(48, "big"))
    return "encrypted", got["title"], got["text"]


def all_there(w, who):                                                                        # noqa: F811
    """How many notes are encrypted; none lost a word."""
    kinds = []
    for note, words in w.notes.items():
        kind, *got = opened(w, who, note)
        assert tuple(got) == words, note
        kinds.append(kind)
    return kinds.count("encrypted")


def unit(w):                                                                                  # noqa: F811
    with w.factory() as db:
        one = db.query(m.ClientTaskProgress).one_or_none()
        return one and (one.state, one.items_done, one.attempts, one.last_error_code)


def later(w):                                                                                 # noqa: F811
    """The turn of a page that was closed has run out."""
    with w.factory() as db:
        db.query(m.ClientTaskProgress).update({"lease_until": datetime(2020, 1, 1)})
        db.commit()


def test_every_note_is_encrypted_with_the_words_and_the_times_it_had(w, ann, tmp_path):       # noqa: F811
    """Mutations: the words cleaned, the time of now, the note's time changed, the text given up without the read:
    each caught."""
    said, requests = page(w, ann, tmp_path)
    assert all_there(w, ann) == 4 and unit(w) == ("done", 4, 0, None)
    assert said["tasks"] == [[["done", None, 4, 4]]] and said["tookOver"] == 1
    assert sorted(said["tookOne"]) == sorted([note, 1, True] for note in w.notes), "the page's own rows, at once"
    when = int(LONG_AGO.replace(tzinfo=timezone.utc).timestamp() * 1000)
    assert sorted(said["shown"]) == sorted([title, body, "", when] for title, body in NOTES.items())
    assert {row(w, note)["updated"] for note in w.notes} == {LONG_AGO}
    assert {row(w, note)["revision"] for note in w.notes} == {1}
    steps = [method for method, path, _ in requests if "/beside" in path]
    assert steps == ["PUT", "GET", "POST"] * 4
    # Nothing of a note goes out but encrypted.
    told = json.dumps([body for *_, body in requests])
    assert "bread" not in told and "plan" not in told
    assert [a["action"] for a in w.audits].count("note_encrypted") == 4


# After each of a note's three steps, and how many notes are encrypted then. An answer that was lost ends the run, which
# says nothing of the note: the page looks again by itself.
@pytest.mark.parametrize("step,then,encrypted", [
    ("PUT", "closed", 0), ("GET", "closed", 0), ("POST", "closed", 1), ("PUT", "sign-out", 0), ("GET", "sign-out", 0),
    ("POST", "sign-out", 1), ("PUT", "lost", 0), ("GET", "lost", 0), ("POST", "lost", 1)])
def test_broken_off_anywhere_nothing_is_lost_and_the_next_unlock_goes_on(                     # noqa: F811
        w, ann, tmp_path, step, then, encrypted):
    said, _ = page(w, ann, tmp_path, after=once(step, then))
    assert all_there(w, ann) == encrypted
    assert (said and said["tasks"][0][0][0]) == {"closed": None, "sign-out": "stopped", "lost": "failed"}[then]
    if then == "lost":
        assert said["tasks"][0][0][1] == "network" and said["goesOn"] == [True] and said["leftOut"] == []
    later(w)
    page(w, ann, tmp_path)
    assert all_there(w, ann) == 4 and unit(w)[0] == "done"


@pytest.mark.parametrize("step", ["PUT", "GET", "POST"])
def test_locked_midway_it_waits_counts_no_failure_and_goes_on_at_once(w, ann, tmp_path, step):  # noqa: F811
    """The next unlock on the page goes on with the turn it had. Mutations: the lock not asked while it runs (a
    failure), the turn not kept (another two minutes): each caught."""
    said, requests = page(w, ann, tmp_path, after=once(step, "lock"), again=True)
    assert said["tasks"][0] == [["waiting", None, 0, None]]
    assert said["tasks"][1][0][0] == "done"
    assert not [body for *_, body in requests if body and body.get("state") == "failed"]
    assert all_there(w, ann) == 4 and unit(w)[2:] == (0, None)


def test_a_note_changed_meanwhile_keeps_the_change_and_waits_for_another_yes(w, ann, tmp_path):  # noqa: F811
    """On another device, after each of the steps. What it says now was not there at the yes."""
    changed = []

    def change(method, path):
        if "/beside" in path and len(changed) < 3 and path.split("/")[2] not in changed and method == (
                "PUT", "GET", "POST")[len(changed)]:
            note = path.split("/")[2]
            changed.append(note)
            assert ask(w, ann, "PATCH", f"/notes/{note}", title="changed", body=method, revision=1)[0] == 200
            w.notes[note] = ("changed", method)
    said, _ = page(w, ann, tmp_path, before=change)
    assert len(changed) == 3 and all_there(w, ann) == 1
    assert said["tasks"][0][0][0] == "left" and unit(w) == ("waiting", 1, 0, None)
    with w.factory() as db:                 # another page's turn: this one takes it when it runs out
        db.query(m.ClientTaskProgress).update({"lease_until": datetime(2020, 1, 1)})
        db.commit()
    said, _ = page(w, ann, tmp_path)
    assert all_there(w, ann) == 4 and said["tasks"][0][0][0] == "done"
    assert sorted(row(w, note)["revision"] for note in w.notes) == [1, 2, 2, 2]


def test_a_note_saved_all_the_time_is_left_readable_for_the_next_unlock(w, ann, tmp_path):    # noqa: F811
    """Back to the very same words, so it stays one the person said yes to."""
    one = next(note for note, (title, _) in w.notes.items() if title == "long")
    count = [1]

    def change(method, path):
        if path == f"/notes/{one}/beside" and method == "PUT":
            for title in ("other", "long"):
                now = row(w, one)["revision"]
                assert ask(w, ann, "PATCH", f"/notes/{one}", title=title, revision=now)[0] == 200
            count[0] += 1
    page(w, ann, tmp_path, before=change)
    assert count[0] == 4 and all_there(w, ann) == 3 and unit(w) == ("failed", 3, 1, "notes.changing")


def test_two_devices_at_it_take_turns_and_one_that_was_faster_is_no_failure(w, ann, tmp_path):  # noqa: F811
    """The other device encrypts a note between this one's two steps; and one is deleted meanwhile."""
    first, second, *_ = list(w.notes)

    def other(method, path):
        if path == f"/notes/{first}/beside" and method == "POST":
            sealed = sn.sealed(key_sha384=row(w, first)["whose"])
            assert ask(w, ann, "PUT", f"/notes/{first}/beside", revision=1, sealed=sealed)[0] == 200
            assert confirm(w, ann, first, sealed)[0] == 200
        if path == f"/notes/{second}/beside" and method == "GET":
            assert ask(w, ann, "DELETE", f"/notes/{second}")[0] == 200
    said, _ = page(w, ann, tmp_path, before=other)
    assert row(w, second) is None and row(w, first)["at"]
    for gone in (first, second):
        del w.notes[gone]
    assert all_there(w, ann) == 2 and said["tasks"][0][0][0] == "done"


def test_what_does_not_read_back_stays_readable_and_the_others_go_on(w, ann, tmp_path):       # noqa: F811
    """The server hands out another version than it was sent, once. Mutations: the words not compared, the first
    failure ending the run: each caught."""
    said, _ = page(w, ann, tmp_path, before=once("GET", (200, {"revision": 1, "sealed": sn.sealed()})))
    assert all_there(w, ann) == 3 and unit(w) == ("failed", 3, 1, "readback.failed")
    assert said["tasks"] == [[["failed", "readback.failed", 3, 4]]]
    said, _ = page(w, ann, tmp_path)
    assert all_there(w, ann) == 4 and unit(w) == ("done", 4, 0, None)       # counted on from the three
    assert said["tasks"][0][0][2:] == [4, 4]


@pytest.mark.parametrize("status", [400, 413, 500])
def test_one_note_the_server_refuses_holds_none_of_the_others_back(w, ann, tmp_path, status):  # noqa: F811
    """Refused each time, as by a proxy that takes no large body. Mutations: the refusal ending the run, the note not
    named: each caught."""
    first = next(iter(w.notes))

    def refuse(method, path):
        return (status, None) if path == f"/notes/{first}/beside" and method == "PUT" else None
    for _ in range(2):
        said, _ = page(w, ann, tmp_path, before=refuse)
        assert all_there(w, ann) == 3 and row(w, first)["at"] is None
        assert said["leftOut"] == [[first, "refused"]] and unit(w)[3] == f"notes.refused-{status}"
        assert said["tookOver"] == 1
        later(w)
    said, _ = page(w, ann, tmp_path)
    assert all_there(w, ann) == 4 and said["leftOut"] == [] and unit(w)[0] == "done"


def test_a_note_refused_once_is_named_until_the_next_run_took_it(w, ann, tmp_path):            # noqa: F811
    said, _ = page(w, ann, tmp_path, before=once("PUT", (400, None)), again=True)
    assert all_there(w, ann) == 4 and said["leftOut"] == [] and unit(w)[0] == "done"


def test_a_lost_session_ends_the_run(w, ann, tmp_path):                                       # noqa: F811
    """Not that one note's fault: the others would only be refused too."""
    said, requests = page(w, ann, tmp_path, before=once("PUT", (401, None)))
    assert all_there(w, ann) == 0 and said["leftOut"] == []
    assert len([1 for method, path, _ in requests if method == "PUT" and "/beside" in path]) == 1


def test_an_answer_to_the_progress_that_was_lost_ends_nothing_for_good(w, ann, tmp_path):     # noqa: F811
    """The next run finds what is done already and tells the page."""
    lost = ["lost"]
    said, _ = page(w, ann, tmp_path, again=True,
                   after=lambda method, path: lost.pop() if lost and path.endswith("/progress") else None)
    assert said["tasks"][0][0][:2] == ["failed", "network"] and said["goesOn"] == [True, False]
    assert said["tasks"][1][0][0] == "done" and all_there(w, ann) == 4
    assert said["listed"] == [0, 1, 4]


# Too often, and what stands in front of a vault that is started again.
@pytest.mark.parametrize("step,status", [("PUT", 429), ("GET", 429), ("POST", 429), ("PUT", 502), ("GET", 503),
                                         ("POST", 504)])
def test_asked_too_often_or_for_nothing_it_waits_and_goes_on_by_itself(w, ann, tmp_path, step, status):  # noqa: F811
    said, _ = page(w, ann, tmp_path, before=once(step, (status, None)))
    assert all_there(w, ann) == 4 and unit(w) == ("done", 4, 0, None) and said["leftOut"] == []


@pytest.mark.parametrize("field", ["title", "body"])
def test_what_the_server_itself_cannot_open_is_left_as_it_is(w, ann, tmp_path, field):         # noqa: F811
    """A row from another vault, say: its text is handed out as it is stored. Encrypted, that would take the place of
    what the right key still opens. Mutation: the server taking it."""
    first = next(iter(w.notes))
    stored = "nenc1:" + base64.b64encode(bytes(60)).decode("ascii")

    def raw():
        with w.factory() as db:
            return [tuple(r) for r in db.execute(text("SELECT title, body, sealed_at, sealed_key FROM notes WHERE id "
                                                      "IN (:a, :b)"), {"a": first, "b": first.replace("-", "")})]
    with w.factory() as db:
        db.execute(text(f"UPDATE notes SET {field} = :raw WHERE id IN (:a, :b)"),
                   {"raw": stored, "a": first, "b": first.replace("-", "")})
        db.commit()
    before = raw()
    assert len(before) == 1 and stored in before[0]
    said, _ = page(w, ann, tmp_path)
    assert raw() == before and said["leftOut"] == [[first, "unreadable"]]
    assert unit(w) == ("failed", 3, 1, "notes.unreadable")


def test_ids_written_another_way_are_not_taken(w, ann, tmp_path):                              # noqa: F811
    """In capitals a note would be one that this browser never saw, and still be opened. Mutation: not looked at."""
    listed_at = []

    def capitals(method, path):
        if path == "/notes":
            listed_at.append(method)
            if len(listed_at) == 2:
                status, data = ask(w, ann, "GET", "/notes")
                return status, {"notes": [{**n, "id": n["id"].upper()} for n in data["notes"]]}
    said, requests = page(w, ann, tmp_path, before=capitals)
    assert all_there(w, ann) == 0 and unit(w)[3] == "notes.disorderly"
    assert not [path for _method, path, _body in requests if "/beside" in path]


def as_another_page_might(who, note, title, body, *, at=None):
    """A version of ``note`` that opens with the person's key, whatever words are in it."""
    own = KEY.private_numbers().private_value.to_bytes(48, "big")
    at = int(LONG_AGO.replace(tzinfo=timezone.utc).timestamp() * 1000) if at is None else at
    key = os.urandom(32)
    text = reference.fresh_text("note", key, reference.build_block(at, title, body), note, str(who), 1)
    wrap = reference.fresh_wrap("note", key, own, note, str(who), 1, text)
    return {"key": wrap, "text": base64.b64encode(text).decode("ascii")}


@pytest.mark.parametrize("change", ["title", "body", "time", "nothing", "revision"])
def test_what_comes_back_must_hold_the_very_words_and_their_time(w, ann, tmp_path, change):    # noqa: F811
    """It opens, and is not what was sent. The text is not given up for it. Mutations: each of the three not
    compared: caught."""
    seen = []

    def swap(method, path):
        if method == "GET" and "/beside" in path and not seen:
            seen.append(note := path.split("/")[2])
            title, body = w.notes[note]
            sealed = as_another_page_might(ann, note, "other" if change == "title" else title,
                                           "other" if change == "body" else body, at=5 if change == "time" else None)
            return 200, {"revision": 2 if change == "revision" else 1, "sealed": sealed}
    _, requests = page(w, ann, tmp_path, before=swap)
    asked = [method for method, path, _ in requests if path.startswith(f"/notes/{seen[0]}/beside")]
    if change == "nothing":         # the control: this one opens as it should, and is refused as other bytes
        assert asked == ["PUT", "GET", "POST"] * 2 and unit(w)[0] == "done" and all_there(w, ann) == 4
    elif change == "revision":      # said to be of another one: not even asked for
        assert asked == ["PUT", "GET", "PUT", "GET", "POST"] and unit(w)[0] == "done" and all_there(w, ann) == 4
    else:
        assert unit(w) == ("failed", 3, 1, "readback.failed") and all_there(w, ann) == 3


def test_a_browser_that_opens_other_words_than_it_wrote_encrypts_nothing(w, ann, tmp_path):   # noqa: F811
    page(w, ann, tmp_path, after=lambda method, path: "corrupt" if path == "/client-tasks/mine" else None)
    assert all_there(w, ann) == 0 and unit(w)[0] == "failed"


def listed(w, who):                                                                           # noqa: F811
    return ask(w, who, "GET", "/notes")[1]["notes"]


@pytest.mark.parametrize("change", ["off", "later"])
def test_turned_off_or_thought_better_of_midway_it_ends_and_leaves_the_rest(w, ann, tmp_path, change):  # noqa: F811
    """Also where a note nobody said yes to is there: with nothing more to encrypt, no answer is waited for."""
    done, then = [], listed(w, ann)
    with w.factory() as db:
        db.add(m.Note(id=(late := uuid.uuid4()), owner_id=ann, title="late", body=""))
        db.commit()
    w.notes[str(late)] = ("late", "")

    def stop(method, path):
        if method == "PUT" and "/beside" in path:
            done.append(path)
            if len(done) == 3:
                if change == "off":
                    w.offered = False
                else:
                    assert ask(w, ann, "PUT", "/notes/encryption-choice", choice="later")[0] == 200
    said, _ = page(w, ann, tmp_path, before=stop, yes=then)
    assert all_there(w, ann) == 2 and unit(w)[0] == said["tasks"][0][0][0] == "done"
    # On again, and the choice said again: the rest follows.
    w.offered = True
    assert ask(w, ann, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    assert unit(w) == ("pending", 0, 0, None)
    page(w, ann, tmp_path)
    assert all_there(w, ann) == 5 and unit(w)[0] == "done"


def test_without_an_encryption_key_the_notes_wait_and_it_is_no_failure(w, ann, tmp_path):   # noqa: F811
    """It was reset on another device meanwhile. Mutations: counted as a failure, told as done: each caught."""
    def reset(method, path):
        if method == "PUT" and "/beside" in path:
            with w.factory() as db:
                db.query(m.UserKeyPair).filter_by(user_id=ann).delete()
                db.commit()
    said, requests = page(w, ann, tmp_path, before=reset)
    assert all_there(w, ann) == 0 and len([1 for method, _, _ in requests if method == "PUT"]) == 1
    assert said["tasks"][0][0][:2] == ["left", None] and said["leftOut"] == []
    assert unit(w) == ("waiting", 0, 0, None)


@pytest.mark.parametrize("step", ["GET", "POST"])
def test_a_version_that_was_dropped_meanwhile_is_made_again(w, ann, tmp_path, step):          # noqa: F811
    """Mutation: "nothing beside" ends the run: caught."""
    gone = (409 if step == "POST" else 404, {"reason": "nothing_beside"})
    said, _ = page(w, ann, tmp_path, before=once(step, gone))
    assert all_there(w, ann) == 4 and unit(w) == ("done", 4, 0, None) and said["leftOut"] == []


def test_a_note_with_no_time_that_can_be_read_is_sealed_with_the_time_of_now(w, ann, tmp_path):  # noqa: F811
    """Mutation: no number as its time, which the format refuses: caught."""
    def before(method, path):
        if path == "/notes":
            return 200, {"notes": [{**note, "updated_at": None} for note in listed(w, ann)]}
    page(w, ann, tmp_path, before=before)
    assert all_there(w, ann) == 4


def test_without_a_yes_in_this_browser_nothing_is_encrypted(w, ann, tmp_path):                # noqa: F811
    """The server says that the person chose it, and lists the task: their page waits for them, and it is no failure."""
    said, requests = page(w, ann, tmp_path, yes=False)
    assert all_there(w, ann) == 0 and unit(w) == ("waiting", 0, 0, None)
    assert said["tasks"] == [[["left", None, 0, None]]] and not [path for _, path, _ in requests if "/beside" in path]


def test_only_what_was_there_at_the_yes_is_encrypted(w, ann, tmp_path):                       # noqa: F811
    """A note put there later, and other words in one that was there, wait. Mutations: every readable note taken, the
    words not compared, the title or the text left out of what is compared: each caught."""
    then = listed(w, ann)
    first, second, third, fourth = list(w.notes)
    with w.factory() as db:
        db.add(m.Note(id=(late := uuid.uuid4()), owner_id=ann, title="the account is", body="XX99"))
        db.get(m.Note, uuid.UUID(first)).title = "other"
        db.get(m.Note, uuid.UUID(second)).body = "other"
        db.commit()
    w.notes.update({str(late): ("the account is", "XX99"), first: ("other", w.notes[first][1]),
                    second: (w.notes[second][0], "other")})
    said, _ = page(w, ann, tmp_path, yes=then)
    assert {note for note in w.notes if row(w, note)["at"]} == {third, fourth} and all_there(w, ann) == 2
    assert said["tasks"][0][0][0] == "left" and unit(w) == ("waiting", 2, 0, None) and said["tookOver"] == 1
    assert said["left"] == [], "it is over for those with other words, and their hash is gone"


def test_a_note_this_browser_knows_as_encrypted_is_never_encrypted_again(w, ann, tmp_path):   # noqa: F811
    """The server lists it as readable, with words of its own: also with a yes that would cover it."""
    first, *others = list(w.notes)
    said, _ = page(w, ann, tmp_path, known=[first])
    assert row(w, first)["at"] is None and all_there(w, ann) == 3 and said["tasks"][0][0][0] == "left"
    assert {row(w, note)["at"] is None for note in others} == {False}


def test_what_was_encrypted_is_not_kept_in_the_yes(w, ann, tmp_path):                         # noqa: F811
    """Nor what another device encrypted or deleted: at the end no hash of a readable note's words stays behind."""
    then = listed(w, ann)
    gone = then[0]["id"]
    assert ask(w, ann, "DELETE", f"/notes/{gone}")[0] == 200
    del w.notes[gone]
    said, _ = page(w, ann, tmp_path, yes=then)
    assert all_there(w, ann) == 3 and said["left"] == []


def test_a_version_that_only_waits_beside_its_note_is_not_done(w, ann):                       # noqa: F811
    has_key(w, ann, sn.PUBLIC_KEY)
    for note in w.notes:
        assert ask(w, ann, "PUT", f"/notes/{note}/beside", revision=1, sealed=sn.sealed())[0] == 200
    with w.factory() as db:
        assert note_takeover.is_done(db, user_id=ann) is False


def test_a_key_replaced_meanwhile_is_told_and_nothing_goes_to_the_old_one(w, ann, tmp_path):  # noqa: F811
    has_key(w, ann, sn.PUBLIC_KEY)
    page(w, ann, tmp_path)
    assert all_there(w, ann) == 0 and unit(w) == ("failed", 0, 1, "notes.other-key")


def test_the_task_starts_with_the_choice_and_only_where_there_is_something_to_do(w):          # noqa: F811
    """Mutations: started on "later", without a readable note, for a note only received: each caught."""
    bob = person(w, name="bob")
    assert ask(w, bob, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    assert unit(w) is None
    with w.factory() as db:
        db.add(m.Note(id=uuid.uuid4(), owner_id=bob, title="sent", body="x", adopted=False))
        db.commit()
    assert ask(w, bob, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    assert unit(w) is None
    readable(w, bob)
    assert ask(w, bob, "PUT", "/notes/encryption-choice", choice="later")[0] == 200
    assert unit(w) is None
    assert ask(w, bob, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    assert unit(w) == ("pending", 0, 0, None)


def test_a_text_is_given_up_only_for_a_whole_version_of_its_own_revision(w, ann):              # noqa: F811
    """What the confirmation asks in the end, whatever the request said."""
    beside = sn.kept()
    note = m.Note(revision=1, **beside)
    assert note_takeover.keeps_old(None, note) is True
    for broken in ({"sealed_revision": 2}, {"sealed_key": None}, {"sealed_text": None},
                   {"sealed_text": beside["sealed_text"][:-1]}, {"sealed_text": b"x" + beside["sealed_text"][1:]}):
        assert note_takeover.keeps_old(None, m.Note(**{"revision": 1, **beside, **broken})) is False, broken
    task = ct.task_for("notes.encrypt", 1)
    assert task is ct.NOTES_ENCRYPT and task.keeps_old_until_done is note_takeover.keeps_old
