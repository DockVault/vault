"""A compliance case over a calendar that holds a text no page writes: it is listed as one that could not be read, by
its id, and everything else of the case comes, on the page and in the export (app/core/case_calendar_access.py)."""
# ruff: noqa: F811 -- the fixtures are imported by name and used as parameters
import hashlib
import json
from datetime import timedelta

import pytest

from test_case_export import (  # noqa: F401 -- the fixtures are used by name
    _file, _manifest, _rows, _vaults, codes, db, people, quiet, session, settings, storage)
from test_case_calendar_read import AT, HOUR, IN_MAY, MAY, _again, _answer, _event
from test_case_export_calendars import _covers, _export, _names, _three

from app.core import calendar_format as cf
from app.core import case_calendar_access as cca
from app.core import models as m

pytestmark = pytest.mark.unit

FAR_OFF = 2 ** 53 - 1                   # the largest number a text may hold: there is no date for it
TIME = [cf.seconds(AT), cf.seconds(AT + HOUR), 0]
# Words of an event, each of another kind than a page writes.
ODD = {
    "the title a number": {"title": 5}, "the title a list": {"title": ["a"]}, "no title": {"title": None},
    "the place a list": {"place": ["a"]}, "the text an object": {"text": {"a": 1}}, "the text a number": {"text": 5},
    "no times": {"times": None}, "an empty list of times": {"times": []}, "the times a word": {"times": "x"},
    "the times an object": {"times": {"a": 1}}, "a time of one number": {"times": [[1]]},
    "a time that is a number": {"times": [1]}, "a time far off": {"times": [[FAR_OFF, FAR_OFF, 0]]},
    "a time before all": {"times": [[-FAR_OFF, -FAR_OFF, 0]]}, "a time of words": {"times": [["a", "b", 0]]},
    "a time that ends before it begins": {"times": [[TIME[1], TIME[0], 0]]},
    "a time of true and false": {"times": [[False, True, 0]]},
    "a time of no known kind": {"times": [[*TIME[:2], [0]]]}, "the second time a word": {"times": [TIME, "x"]},
}
ODD_NOTES = {
    "the text a number": {"text": 5}, "the text a list": {"text": ["a"]}, "no text": {"text": None},
    "a word suggested": {"proposes": "ab"}, "a time far off": {"proposes": [FAR_OFF, FAR_OFF]},
    "a time of words": {"proposes": ["a", "b"]}, "half a time": {"proposes": [1]}, "a number": {"proposes": 7},
    "a time that ends before it begins": {"proposes": [TIME[1], TIME[0]]},
}


def _digest(entry, sealed):
    return (entry["text_sha384"], entry["text_bytes"]) == (hashlib.sha384(sealed).hexdigest(), len(sealed))


@pytest.mark.parametrize("told", [True, False], ids=["the vault knows when", "only the months are told"])
@pytest.mark.parametrize("which", list(ODD))
def test_an_event_no_page_writes_is_one_that_could_not_be_read(db, people, codes, storage, which, told):
    words = {**ODD[which], **({} if told else {"months": [MAY, MAY]})}
    fine, odd = _event(db, people.otto, people.olga, title="Fine"), _event(db, people.otto, people.olga, **words)
    report = _file(db, storage, people.v1, name="report.txt", content=b"figures", created_at=AT, updated_at=AT)
    case = _covers(db, people, people.olga, more=_vaults(people.v1), **IN_MAY)

    page = cca.page(db, case.id, people.uma, people.olga.id, MAY)
    shown = {e["id"]: e for e in page["events"]}
    assert (page["gone"], page["outside"]) == (0, 0) and set(shown) == {str(fine.id), str(odd.id)}
    assert (shown[str(fine.id)]["title"], shown[str(fine.id)]["why"]) == ("Fine", None)
    entry = shown[str(odd.id)]
    assert entry["why"] == cca.CANNOT_READ and entry["title"] is entry["text"] is entry["place"] is None
    assert entry["times"] == ([TIME] if told else []) and entry["months"] == [MAY, MAY], "what the vault knows itself"
    assert {p["username"] for p in entry["people"]} == {"otto", "olga"} and entry["organiser"]["username"] == "otto"

    _prepared, archive = _export(db, people, case, whose=[people.olga], files=[report])
    whole, text, ics = _three(archive)
    exported = {e["id"]: e for e in whole["events"]}
    assert exported[str(fine.id)]["title"] == "Fine" and "SUMMARY:Fine" in ics and ics.count("BEGIN:VEVENT") == 1
    assert exported[str(odd.id)]["why"] == cca.CANNOT_READ and _digest(exported[str(odd.id)], odd.sealed_text)
    (line,) = [i for i, one in enumerate(text.splitlines()) if "could not be read" in one]
    assert text.splitlines()[line + 1].strip() == f"event {odd.id}", "by its number"
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["status"], listed["events"], listed["not_opened"]) == ("live", 2, 1)
    assert any(name.endswith("report.txt") for name in archive.namelist()), "the files of the case come too"
    assert len(_rows(db, "case_export_completed")) == 1


@pytest.mark.parametrize("which", list(ODD_NOTES))
def test_a_note_no_page_writes_is_one_that_could_not_be_read(db, people, codes, which):
    event = _event(db, people.otto, people.olga, people.bob)
    odd = _answer(db, event, people.bob, "no", **{"text": "Late", **ODD_NOTES[which]})
    fine = _answer(db, event, people.olga, "yes", text="Gladly")
    case = _covers(db, people, people.otto)
    said = {n["id"]: n for n in cca.notes(db, case.id, people.uma, people.otto.id, event.id)["notes"]}
    assert said[str(fine)]["text"] == "Gladly"
    assert (said[str(odd)]["why"], said[str(odd)]["text"], said[str(odd)]["proposes"], said[str(odd)]["username"],
            said[str(odd)]["answer"]) == (cca.CANNOT_READ, None, None, "bob", "no")
    _prepared, archive = _export(db, people, case, whose=[people.otto])
    whole, text, _ics = _three(archive)
    notes = {n["id"]: n for n in whole["events"][0]["notes"]}
    assert notes[str(odd)]["why"] == cca.CANNOT_READ and notes[str(fine)]["text"] == "Gladly"
    assert _digest(notes[str(odd)], db.get(m.CalendarAnswer, odd).sealed_note)
    assert f"    bob wrote (no): could not be read (note {odd})" in text.splitlines()
    assert "    olga wrote (yes): Gladly" in text.splitlines()


def test_what_a_page_writes_is_read_whatever_it_says(db, people, codes):
    """Nothing a page writes is taken for one that is not: no words at all, whole days, a time left out, a far year."""
    day = [cf.seconds(AT.replace(hour=0)), cf.seconds(AT.replace(hour=0) + timedelta(days=1))]
    late = [cf.seconds(AT.replace(year=2199)), cf.seconds(AT.replace(year=2199) + HOUR), 0]
    for words in ({"title": "", "text": "", "place": ""}, {"times": [[*day, 0]], "all_day": True},
                  {"times": [TIME, [day[0] + 90_000, day[1] + 90_000, 1], late]},
                  {"times": [[TIME[0], TIME[0], 0]]}, {"title": "\u202eX\x00", "text": "\U0001f600\n\u2028"}):
        event = _event(db, people.otto, people.olga, **words)
        _answer(db, event, people.olga, "maybe", text="", proposes=[0, 0])
    case = _covers(db, people, people.olga)
    assert [e["why"] for e in cca.page(db, case.id, people.uma, people.olga.id, MAY)["events"]] == [None] * 5
    whole, _text, _ics = _three(_export(db, people, case, whose=[people.olga])[1])
    assert [e["why"] for e in whole["events"]] == [None] * 5
    assert [n["why"] for e in whole["events"] for n in e["notes"]] == [None] * 5


def test_an_odd_text_saved_over_a_good_one_does_not_hide_that_the_event_is_there(db, people, codes):
    event = _event(db, people.otto, people.olga)
    case = _covers(db, people, people.olga)
    _again(db, event, (AT, AT + HOUR, 0), title={"a": [1]})
    (shown,) = cca.page(db, case.id, people.uma, people.olga.id, MAY)["events"]
    assert shown["why"] == cca.CANNOT_READ and shown["changed_since"] and shown["id"] == str(event.id)
    _prepared, archive = _export(db, people, case, whose=[people.olga])
    (entry,) = json.loads(archive.read(_names(archive)[1]))["events"]
    assert entry["why"] == cca.CANNOT_READ and entry["text_revision"] == 2
