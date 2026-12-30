"""A calendar of a compliance case's export (app/core/case_export.py) as text to read, and as a calendar file.

Both are made of what the export's ``.json`` holds of the same events, page by page, and never say more than it does.
What somebody wrote is indented in the text, a title stands on one line in quotation marks, and a mark that turns the
direction of writing is left out: nothing somebody wrote can pass for another event, or for what the export says of one.

Under a legal hold the text says of an event that was deleted, or moved out of the case's dates, when that was and that
what is shown is what the hold last kept of it (as_kept), and gives each earlier version and each note the hold kept,
marked as such. The calendar file leaves both out: either would stand in it as if it took place. An event found outside
the dates once it was open, of which the hold kept earlier versions, stands in the text with those and nothing it says.

The calendar file (RFC 5545) holds the events that have words. Every time stands in it by itself, as a moment in UTC:
the server works out no rule of a series and knows no time zone, and a calendar program shows each time right all the
same. What an event says is written with its first time alone, or a long text in a long series would make the file
hundreds of times as large.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Iterator, List, Optional

from app.core import calendar as cal
from app.core import case_calendar_access as access

GONE = "an account that has gone"
TIMES_SHOWN = 20                # of one event, in the text; all are in the .json
INDENT = "    "
_WHY = {
    access.PEOPLE_ONLY: "exists, cannot be opened by administrators: only the people in it can read what it says",
    access.CANNOT_OPEN: "exists, could not be opened: what it says is not in this export",
    access.CANNOT_READ: "exists, could not be read: what it says is not in this export",
    access.OUTSIDE: "took place outside the case's dates: what it says is not in this export",
}
# The marks that turn the direction of writing: with one, a name or a title can show what stands after it as its own.
_TURNS = dict.fromkeys([0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)])
_NOTE_WHY = {access.PEOPLE_ONLY: "cannot be opened by administrators", access.CANNOT_OPEN: "could not be opened",
             access.CANNOT_READ: "could not be read"}


def _plain(text: Optional[str]) -> str:
    return (text or "").translate(_TURNS)


def _one_line(text: Optional[str]) -> str:
    return " ".join(_plain(text).split())


def _quoted(title: str) -> str:
    return '"' + title.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _name(username: Optional[str]) -> str:
    return _one_line(username) or GONE


def _moment(seconds: int) -> datetime:
    return cal.EPOCH + timedelta(seconds=seconds)


def _time(time, all_day: bool) -> str:
    """A time, [its start, its end, ...], in words."""
    start, end = _moment(time[0]), _moment(time[1])
    if all_day:
        last = max(start, end - timedelta(days=1))
        return f"{start:%Y-%m-%d}" + (f" to {last:%Y-%m-%d}" if last > start else "") + ", all day"
    if end <= start:
        return f"{start:%Y-%m-%d %H:%M} UTC"
    return f"{start:%Y-%m-%d %H:%M} to " + (f"{end:%H:%M}" if end.date() == start.date() else f"{end:%Y-%m-%d %H:%M}"
                                            ) + " UTC"


def _taking_place(event: dict) -> list:
    """The times at which it takes place; where there is none, all it has, as a case's page shows them."""
    return [t for t in event["times"] if t[2] == cal.TAKES_PLACE] or event["times"]


def _answers(answers: Iterable[dict], event: dict) -> str:
    """"yes", or "no for 2027-05-03 09:00 to 10:00 UTC; maybe for ..."."""
    said, times = [], {t[0]: t for t in event["times"]}
    for a in answers:
        of = "" if a["time"] < 0 else f" for {_time(times.get(a['time'], (a['time'], a['time'])), event['all_day'])}"
        said.append(f"{a['answer']}{of}{', suggested another time' if a.get('suggests') else ''}")
    return "; ".join(said) or "no answer"


def _indented(text: str, by: str) -> str:
    return ("\n" + by).join(_plain(text).splitlines() or [""])


def _day(moment: str) -> str:
    """A moment of the .json, as the text shows it."""
    return f"{moment[:16].replace('T', ' ')} UTC"


def _months(months: Iterable[int], told: bool = False) -> str:
    """``told``: why no more than the months is given is said beside them."""
    first, last = (f"{month // 100}-{month % 100:02d}" for month in months)
    if told:
        return first if first == last else f"{first} to {last}"
    return f"{first} to {last}, the vault was not told when"


def head_text(calendar: dict) -> str:
    """What the text begins with. ``calendar``: as the .json says whose it is."""
    out = [f"Calendar of {_name(calendar['username'])}", f"Person {calendar['id']}", "All times are in UTC."]
    if calendar["changed"]:
        out.append(f"Events they had left, changed since and so not here: {calendar['changed']}")
    if calendar["deleted"]:
        out.append(f"Events deleted since the case began, and so not here: {calendar['deleted']}")
    if calendar["unknown"]:
        out.append("Events changed or deleted, where it is not known whether they took place within the case's dates: "
                   f"{calendar['unknown']}")
    return "\n".join(out) + "\n\n"


def _when(iso: Optional[str]) -> str:
    return _day(iso) if iso else "at a time not known"


def _until(event: dict, username: Optional[str]) -> Optional[str]:
    """That they had left it, and that what is shown of it was changed since."""
    if not event["left_at"]:
        return None
    changed = event.get("changed_after")
    return f"{_name(username)} was in it until {_day(event['left_at'])}" + (
        f", changed since: {_when(changed['at'])}" if changed else "")


def _is_now(moved: dict) -> str:
    """Where an event that was moved out of the case's dates takes place now."""
    now = [t for t in moved["times"] if t[2] == cal.TAKES_PLACE] or moved["times"]
    return (_time(now[0], moved["all_day"]) if now else _months(moved["months"])) + (
        f" and {len(now) - 1} more times" if len(now) > 1 else "")


def as_kept(event: dict, username: Optional[str]) -> Optional[str]:
    """What became of an event that is shown by a version a legal hold kept, and that this is what is shown: the last
    the hold kept, which need not be the last there was, since the hold may have been released before. Of one that was
    found outside the case's dates: that, and how many earlier versions were kept, which may lie within them or not."""
    outside = event["why"] == access.OUTSIDE
    if not event.get("kept_version") and not outside:
        return None
    said, since = [], event["moved_since"]
    if event["removed_why"]:
        said.append(f"Deleted {_when(event['removed_at'])}.")
    if outside:
        left, many = event["left_at"] and event["kept_version"], event["earlier_count"]
        said.append((f"The last version that {_name(username)} saw and a legal hold kept took" if left else
                     "The last version that a legal hold kept took" if event["removed_why"] else "It now takes")
                    + " place outside the case's dates, so what it says, who is in it and what was written with the "
                      "answers are not in this export.")
        said.append("A legal hold kept one earlier version of it that may lie within the dates: it follows, without "
                    "its words if it lies outside them." if many == 1 else
                    f"A legal hold kept {many} earlier versions of it that may lie within the dates: they follow, and "
                    "one that lies outside them is without its words.")
        if event.get("kept_notes"):
            said.append(f"The same goes for the notes written to {'it' if many == 1 else 'them'}.")
        return " ".join(said)
    if since:
        said.append(f"Moved out of the case's dates {_when(since['at'])}, to {_is_now(since)}.")
    within = " within them" if since else ""
    said.append(f"Shown as the last version{within} that {_name(username)} saw and the legal hold kept."
                if event["left_at"] else f"Shown as the legal hold last kept it{within}.")
    return " ".join(said)


def _also(times: list, all_day: bool) -> List[str]:
    """The times of an event after its first."""
    out = [f"{INDENT}also: {_time(t, all_day)}" for t in times[1:TIMES_SHOWN]]
    if len(times) > TIMES_SHOWN:
        out.append(f"{INDENT}and {len(times) - TIMES_SHOWN} more times: all are in the .json")
    return out


def _moved_text(event: dict, first: str, times: list) -> str:
    """An event that was moved out of the case's dates: when it was and when it is, and nothing it says."""
    return "\n".join([
        f"[{first}] An event (moved out of the case's dates on {_day(event['moved']['at'])}, now on "
        f"{_is_now(event['moved'])}: what it says now is not in this export)",
        f"{INDENT}event {event['id']}", *_also(times, event["all_day"]),
        f"{INDENT}organised by: {_name(event['organiser']['username'])}"]) + "\n"


def _state(event: dict) -> Optional[str]:
    """Whether the event, or an earlier version of it, was cancelled, or a vote on its time."""
    return ("cancelled" if event["state"] == cal.CANCELLED else
            f"cancelled after {_moment(event['cancelled_from']):%Y-%m-%d %H:%M} UTC"
            if event["cancelled_from"] is not None else "a vote on the time" if event["state"] == cal.VOTE else None)


def event_text(event: dict, username: Optional[str]) -> str:
    """One event of the calendar of ``username`` as the text shows it, with the notes that stand; what a legal hold kept
    beside it (kept_text) and an empty line follow."""
    times = _taking_place(event)
    outside = event["why"] == access.OUTSIDE
    first = _time(times[0], event["all_day"]) if times else _months(event["months"], told=outside)
    if event["moved"]:
        return _moved_text(event, first, times)
    marks = [_WHY[event["why"]] if event["why"] and not outside else None, _state(event),
             f"changed on {_day(event['changed_since'])}, after the case began" if event["changed_since"] else None,
             f"closed to administrators on {_day(event['closed_since'])}, after the case began"
             if event["closed_since"] else None,
             _until(event, username), "deleted" if event.get("removed_why") else None,
             "moved out of the case's dates" if event.get("moved_since") else None]
    title = _one_line(event["title"])
    title = ("An event outside the case's dates" if outside else "An event" if event["why"] else
             _quoted(title) if title else "No title")
    out = [f"[{first}] {title}" + "".join(f" ({mark})" for mark in marks if mark), f"{INDENT}event {event['id']}"]
    kept = as_kept(event, username)
    if kept:
        out.append(f"{INDENT}{kept}")
    if event["series"]:
        out.append(f"{INDENT}one time of the series {event['series']}")
    out += _also(times, event["all_day"])
    if event["place"]:
        out.append(f"{INDENT}where: {_one_line(event['place'])}")
    if event["organiser"]:
        out.append(f"{INDENT}organised by: {_name(event['organiser']['username'])}")
    if event["people"] is not None:
        out += [f"{INDENT}in it: {_name(p['username'])}" + (
            "" if p["id"] == event["organiser"]["id"] or p["answers"] is None
            else f" ({_answers(p['answers'], event)})") for p in event["people"]]
    elif event["people_why"] == access.HIDDEN:
        out.append(f"{INDENT}who else is invited is shown to the organiser only")
    out += [f"{INDENT}{'had been taken out of it' if p['taken_out'] else 'had left it'}: {_name(p['username'])}, "
            f"{_day(p['at'])}" for p in event.get("had_left") or ()]
    if event["answers"]:
        out.append(f"{INDENT}their answer: {_answers(event['answers'], event)}")
    if event["text"]:
        out += [f"{INDENT}text:", f"{INDENT * 2}{_indented(event['text'], INDENT * 2)}"]
    out += [_note_text(note, event) for note in event["notes"]]
    return "\n".join(out) + "\n"


def _note_text(note: dict, event: dict) -> str:
    if note["why"] == access.OUTSIDE:
        return (f"{INDENT}a note ({_gone(note)}): written to an earlier version that took place outside the case's "
                "dates, so what it says and who wrote it are not in this export")
    said = _NOTE_WHY[note["why"]] if note["why"] else _indented(note["text"], INDENT * 2)
    if note["why"] == access.CANNOT_READ:
        said += f" (note {note['id']})"
    if note["proposes"]:
        said += f"{' ' if said else ''}(suggests {_time(note['proposes'], event['all_day'])})"
    gone = f", {_gone(note)}" if note.get("removed_why") else ""
    if note.get("left_at"):
        gone += f", was in it until {_day(note['left_at'])}"
    return f"{INDENT}{_name(note['username'])} wrote ({_answers([note], event)}{gone}): {said}"


def _gone(note: dict) -> str:
    return (f"{'written over' if note['removed_why'] == access.REPLACED else 'deleted'} {_when(note['removed_at'])}, "
            "kept by a legal hold")


def kept_text(what: str, kept: dict, event: dict) -> str:
    """One of the ``notes`` or of the ``earlier`` versions that a legal hold kept beside ``event``."""
    return (_note_text(kept, event) if what == "notes" else _earlier_text(kept, event["organiser"] is None)) + "\n"


def goes_on_text(event: dict, part: int) -> str:
    """Before the rest of what was kept beside ``event``, which part ``part`` of the calendar holds."""
    return f"What a legal hold kept beside event {event['id']} goes on from part {part}:\n"


def _earlier_text(before: dict, organiser: bool) -> str:
    """An earlier version that a legal hold kept, indented under its event. ``organiser``: with who organised it, where
    the event itself does not say it."""
    times = _taking_place(before)
    title = _one_line(before["title"])
    title = "an earlier version" if before["why"] else _quoted(title) if title else "No title"
    out = [f"{INDENT}earlier version, revision {before['revision']}, until {_when(before['until'])}: {title}"
           + "".join(f" ({mark})" for mark in (_WHY[before["why"]] if before["why"] else None, _state(before)) if mark)]
    out += [f"{INDENT * 2}{'also' if i else 'when'}: {_time(t, before['all_day'])}"
            for i, t in enumerate(times[:TIMES_SHOWN])]
    if before["place"]:
        out.append(f"{INDENT * 2}where: {_one_line(before['place'])}")
    if organiser and before["organiser"]:
        out.append(f"{INDENT * 2}organised by: {_name(before['organiser']['username'])}")
    if before["people"] is not None:
        out += [f"{INDENT * 2}in it: {_name(p['username'])}" for p in before["people"]]
    if before["text"]:
        out += [f"{INDENT * 2}text:", f"{INDENT * 3}{_indented(before['text'], INDENT * 3)}"]
    return "\n".join(out)


# --------------------------------------------------------------------------- the calendar file

ICS_HEAD = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//DockVault//Case export//EN\r\nCALSCALE:GREGORIAN\r\n"
ICS_END = "END:VCALENDAR\r\n"
_STATUS = {cal.VOTE: "TENTATIVE", cal.CANCELLED: "CANCELLED"}


def _escaped(text: str) -> str:
    """A text as a value of the file: a line in it is no line of the file, and no control character is left, nor a mark
    that turns the direction of writing."""
    out = _plain(text).replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,")
    return "".join(ch for ch in "\\n".join(out.splitlines()) if ch >= " " and ch != "\x7f" or ch == "\t")


def _folded(line: str) -> str:
    """At most 75 bytes in a line, and no letter cut in two."""
    out: List[str] = []
    part, size = "", 0
    for letter in line:
        its = len(letter.encode("utf-8"))
        if size + its > 75:
            out.append(part)
            part, size = " ", 1
        part, size = part + letter, size + its
    return "\r\n".join([*out, part]) + "\r\n"


def ics(event: dict, now: datetime, username: Optional[str]) -> Iterator[str]:
    """The entries of ``event`` in the calendar file of ``username``, one for each time at which it takes place; none
    without words. Of an event they had left, each says so. Neither one deleted nor one moved out of the case's dates:
    either would stand there as if it took place."""
    if event["why"] or event.get("removed_why") or event.get("moved_since"):
        return
    cancelled_from = event["cancelled_from"]
    first = True
    for start, end, what in event["times"]:
        if what != cal.TAKES_PLACE:
            continue
        lines = ["BEGIN:VEVENT", f"UID:{event['id']}-{start}@dockvault", f"DTSTAMP:{now:%Y%m%dT%H%M%SZ}"]
        for name, at in (("DTSTART", start), ("DTEND", end)):
            if name == "DTSTART" or end > start:
                lines.append(f"{name};VALUE=DATE:{_moment(at):%Y%m%d}" if event["all_day"]
                             else f"{name}:{_moment(at):%Y%m%dT%H%M%SZ}")
        lines.append(f"SUMMARY:{_escaped(event['title'])}")
        if event["place"]:
            lines.append(f"LOCATION:{_escaped(event['place'])}")
        says = [_until(event, username), event["text"] and (
            event["text"] if first else "What it says is with its first time.")]
        if any(says):
            lines.append("DESCRIPTION:" + _escaped("\n".join(one for one in says if one)))
        over = cancelled_from is not None and start > cancelled_from
        state = cal.CANCELLED if over else event["state"]
        lines += [f"STATUS:{_STATUS.get(state, 'CONFIRMED')}", "END:VEVENT"]
        first = False
        yield "".join(_folded(line) for line in lines)
