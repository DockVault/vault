"""Nothing a person writes in the calendar leaves their page in the clear: a word that stands in all of it is looked for
in what the pages send, in every column of the database, in the log, in what goes to open pages and to devices, and in
what stays in the browser. Also where the server holds a copy of the key and opens the text, and where a page sends it
something it must refuse.
"""
import base64
import json
import logging
import secrets
import uuid

import calendar_reference as reference
import pytest
from _calendar_people import people, plain, r, w, world  # noqa: F401
from sqlalchemy import MetaData, select

from app.core import models as m
from app.core import push_notices

pytestmark = pytest.mark.ui

WORD = "Zwetschgendatschi"
SHEET = "desk.readOne(a).then((s) => "


def spellings(word):
    """The word as it stands in a text, in UTF-16, in hex, and in base64 wherever in the text it begins."""
    raw = word.encode()
    found = {raw, raw.lower(), raw.upper(), word.encode("utf-16-le"), raw.hex().encode()}
    for before in range(3):
        # Without the first and the last sign where they also hold something of what stands beside the word.
        found.add(base64.b64encode(b"\0" * before + raw)[(0, 2, 3)[before]:(before + len(raw)) * 8 // 6])
    return found


def has_it(what, word=WORD):
    raw = what if isinstance(what, bytes) else (
        what if isinstance(what, str) else json.dumps(what, default=str, ensure_ascii=False)).encode()
    return any(one in raw for one in spellings(word))


def cells(r, word=WORD):  # noqa: F811
    """(table, column) of every place in the database that has the word."""
    found, there = set(), MetaData()
    there.reflect(r.engine)
    with r.engine.connect() as c:
        for table in there.tables.values():
            for row in c.execute(select(table)):
                found |= {(table.name, name) for name, value in row._mapping.items()
                          if value is not None and has_it(value if isinstance(value, bytes) else str(value), word)}
    return found


@pytest.fixture
def seen(people, monkeypatch, caplog, capfd):  # noqa: F811
    """``seen()`` gives where the word was found, by name."""
    r, jobs, said = people.w, [], []  # noqa: F811
    monkeypatch.setattr(push_notices, "later", jobs.append)
    people.page.on("console", lambda message: said.append(message.text))
    caplog.set_level(logging.DEBUG)

    def look():
        out, err = capfd.readouterr()
        kept = people.page.evaluate("""() => JSON.stringify([
            Object.entries(window.kept).map(([name, all]) => [name, [...all]]),
            { ...localStorage }, { ...sessionStorage }, document.cookie])""")
        logged = [record.getMessage() + str(record.args) + str(record.exc_info and record.exc_info[1])
                  for record in caplog.records]
        places = {"the pages' requests": people.page.evaluate("() => JSON.stringify(window.asked)"), "the log": logged,
                  "what the server printed": out + err, "what goes to open pages": r.told,
                  "what goes to devices": repr(jobs), "what stays in the browser": kept, "the page's log": said}
        assert r.told and jobs and logged and len(kept) > 100, "there is nothing to look through"
        return {name for name, what in places.items() if has_it(what)} | {
            f"{table}.{column}" for table, column in cells(r)}
    return look


@pytest.mark.parametrize("which", ["nobody", "server"])
def test_a_word_in_all_that_people_write_is_found_nowhere(people, seen, which):  # noqa: F811
    people.w.rule(which)
    marked = {"title": f"{WORD} at noon", "text": f"Bring {WORD}.", "place": f"Room {WORD}", "readers": which}
    id_ = people.save("ada", people.new("ada", "bob", **marked))
    people.do("bob", SHEET + "desk.answer(s, { answer: 'maybe', text: b, proposes: null }, c))", id_, f"no {WORD}?")
    people.save("ada", people.draft("ada", id_, text=f"More {WORD}", when=[
        {"day": "2027-03-02", "clock": "10:00", "minutes": 30, "zone": "Europe/Athens"}]))
    assert WORD in people.read("bob", id_)["words"]["text"], "the word is not in what they wrote"
    (note,) = people.run("ada", SHEET + "desk.notes(s))", id_)
    assert WORD in note["text"]
    kind = {"id": "a", "name": WORD, "colour": "teal"}
    people.run("ada", "desk.keepKinds((words) => ({ ...words, kinds: [a] }))", kind)
    assert people.run("ada", "desk.kinds()")["words"]["kinds"] == [kind]
    people.do("ada", SHEET + "desk.cancel(s, b))", id_)
    assert seen() == set()


BROKEN = {
    "no end": lambda words: words[:-2],
    "a field more": lambda words: words[:-1] + f',"{WORD}":"{WORD}"}}'.encode(),
    "twice the same field": lambda words: words[:-1] + f',"title":"{WORD}"}}'.encode(),
    "a number that is none": lambda words: words.replace(b'"all_day":false', b'"all_day":' + WORD.encode()),
    "another word than beside it": lambda words: words.replace(b'"state":"planned"', f'"state":"{WORD}"'.encode()),
}


@pytest.mark.parametrize("how", BROKEN)
def test_a_text_the_server_opens_and_refuses_is_not_told_on(people, seen, how):  # noqa: F811
    """A page that writes nonsense, with the copy of the key that lets the server look: what it cannot read stands in
    no error, and so in no log."""
    people.w.rule("server")
    good = people.save("ada", people.new("ada", "bob", title=WORD, readers="server"))
    (body,) = people.page.evaluate("""() => window.asked.filter(([, method, path]) => method === 'POST'
        && path === '/calendar/events').map(([, , , body]) => body)""")
    key, id_ = base64.b64decode(body["copies"]["key"]), str(uuid.uuid4())
    ada = people.id["ada"]
    block = reference.open_text(key, base64.b64decode(body["text"]), ada, good, 1)
    got = reference.read_block("event", block)
    raw = reference.spell(got["words"])

    def send(words):
        text = reference.seal_text(key, reference.make_block("event", words, copies=1, saved_at=got["saved_at"]), ada,
                                   id_, 1, blob_id=secrets.token_bytes(16), nonce=secrets.token_bytes(12))
        return people.w.ask(people.w.ada, "POST", "/calendar/events",
                            {**body, "id": id_, "text": base64.b64encode(text).decode()})
    broken = BROKEN[how](raw)
    assert broken != raw
    status, answer = send(broken)
    assert (status, answer["reason"]) == (422, "copy_does_not_fit") and not has_it(answer)
    assert seen() == set()
    assert send(raw)[0] == 201, "it is refused for something else"


def test_a_page_that_sends_words_in_the_clear_is_refused_and_they_are_kept_nowhere(people, seen):  # noqa: F811
    id_ = people.save("ada", people.new("ada", "bob", title=WORD))
    (body,) = people.page.evaluate("""() => window.asked.filter(([, method, path]) => method === 'POST'
        && path === '/calendar/events').map(([, , , body]) => body)""")
    clear = base64.b64encode(json.dumps({"title": WORD}).encode().ljust(700)).decode()
    ask = people.w.ask
    for wrong in ({"text": clear}, {"text": WORD}, {"title": WORD}, {"state": WORD}, {"times": [[WORD, 1, 0]]},
                  {"people": [{"id": people.id["ada"], "key": clear}]}, {"id": WORD}):
        status, _answer = ask(people.w.ada, "POST", "/calendar/events", {**body, "id": str(uuid.uuid4()), **wrong})
        assert status == 422, wrong
    assert ask(people.w.ada, "PUT", f"/calendar/events/{id_}/mine", {"shows_as": WORD})[0] == 422
    assert ask(people.w.ada, "GET", f"/calendar?from={WORD}&to={WORD}")[0] == 422
    assert ask(people.w.ada, "GET", f"/calendar/events/{WORD}/notes")[0] == 422
    assert seen() == set()


def test_the_search_finds_a_word_that_is_there(people):  # noqa: F811
    """What the others rest on: each form it may have is found, in every kind of column."""
    for before in range(4):
        assert has_it(base64.b64encode(b"x" * before + WORD.encode() + b"yz")), before
        assert has_it(base64.b64encode(b"x" * before + WORD.encode())), before
    assert has_it({"a": [WORD]}) and has_it(WORD.encode().hex()) and has_it(WORD.encode("utf-16-le"))
    assert not has_it("Zwetschgen") and not has_it(base64.b64encode(b"Zwetschgen, Datschi"))
    people.save("ada", people.new("ada", "bob"))
    assert cells(people.w) == set()
    with people.w.factory() as db:
        db.query(m.CalendarEvent).update({"sealed_text": b"\xff\x00" + WORD.encode()})
        db.query(m.CalendarPerson).update({"sealed_key": base64.b64encode(b"a" + WORD.encode()).decode()})
        db.commit()
    assert cells(people.w) == {("calendar_events", "sealed_text"), ("calendar_people", "sealed_key")}
