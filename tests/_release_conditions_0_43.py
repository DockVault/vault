"""The upgrade matrix's edge into 0.43.0, as far as it is known: its kind and flags (EDGE, from SOURCE_FLOOR or later)
and its conditions (CONDITIONS, in the order the edge lists them), each with its text (SUMMARY) and, where the database
shows it, its query (DETECT) and what that reads (READS). The release commit writes them on the edge into 0.43.0 of
docs/upgrade-matrix.json; until then they live here, so the tests can check each against the models, against the
release before and against the code it describes, and check the release commit's matrix against this file
(tests/test_release_conditions_0_43.py).

What 0.42.1 cannot read, or would do nothing for, is kept as four rows of data_requirements
(app/core/rollback_markers.py): older-releases-refuse-encrypted-notes, while somebody has an encrypted note;
cases-asking-for-calendars, while a compliance case that is not closed asks for one; calendars-kept-by-legal-holds,
while what a hold kept of a calendar waits for its purge; and events-in-the-calendar, while there is an event. 0.42.1
refuses to start on each, and so does every older one back to 0.33.1 (app/core/data_requirements.py, unmet).
dockvault.py update asks the running vault for them and refuses to go back unless --force-downgrade is given. The first
four conditions say so (blocks_rollback). The rows of version-3 wraps ask for a later release and are that one's to
list.

reversible is true: a vault where nobody made an event or encrypted a note goes back as it is, and where a row stands
the vault itself stops the way back and says why. requires_backup is false: the update alone writes nothing 0.42.1
cannot read.

The tool shows on the way back only the conditions whose text begins "Going back" (plan_downgrade_path): the fifth. The
last three say what may have to be looked at before the update; nothing in the database shows them.

The release keeps the matrix's schema_version (SCHEMA_VERSION), as the releases before did.
"""
import copy
import datetime

import _release_conditions_0_42 as the_release_before
from _later_advisories import without_later_advisories

INTO = "0.43.0"
# Every edge into INTO leaves from SOURCE_FLOOR or later: 0.42.1, the release 0.43.0 is built on. 0.42.0 is the same
# release, tagged and not published, and goes through it.
SOURCE_FLOOR = the_release_before.PUBLISHED_AS
# What the code calls that line's release: its rows and suites name 0.42.0.
LINE_BEFORE = the_release_before.INTO
# The edge's own fields: a direct step that can be taken back while no row stands.
EDGE = {"from": SOURCE_FLOOR, "to": INTO, "kind": "direct", "reversible": True, "requires_backup": False}
SCHEMA_VERSION = 3

# The rows a 0.43.0 database may hold that 0.42.1 refuses to start on and that 0.43.0 introduced
# (app/core/rollback_markers.py, KEYS), each with the condition that lists it.
ROW_CONDITION = {"older-releases-refuse-encrypted-notes": "older-releases-refuse-encrypted-notes",
                 "cases-asking-for-calendars": "older-releases-refuse-cases-with-calendars",
                 "calendars-kept-by-legal-holds": "older-releases-refuse-kept-calendars",
                 "events-in-the-calendar": "older-releases-refuse-events"}
ROW_KEYS = tuple(ROW_CONDITION)

DETECT = {cid: ("SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = "
                f"'{key}'") for key, cid in ROW_CONDITION.items()}

SUMMARY = {
    "older-releases-refuse-encrypted-notes": (
        "From 0.43.0 people can have their notes encrypted in their browser, once an administrator offers it "
        "(Encrypted notes in Settings, Accounts & Access, or NOTES_ENCRYPTION=offer in .env; off after an update). "
        "While an encrypted note exists, the table data_requirements records it: 0.42.1 refuses to start, as does "
        "every older release back to 0.33.1, since it cannot show the note. To go back, each person turns the "
        "encryption of their notes off, on the page of their encryption key, or deletes them, and adds the encrypted "
        "notes that were sent to them to their own so that administrators can read them, or deletes those. The check "
        "lists the record."),
    "older-releases-refuse-cases-with-calendars": (
        "While a compliance case that is not closed asks for somebody's calendar, the table data_requirements records "
        "it: 0.42.1 refuses to start, as does every older release back to 0.33.1, because it would record none of the "
        "events the case covers. To go back, narrow each such case to leave its calendars out, or close it, and start "
        "0.43.0 once. Closing a case releases its legal hold. The check lists the record."),
    "older-releases-refuse-kept-calendars": (
        "What a legal hold kept of a calendar is purged COMPLIANCE_HOLD_PURGE_DELAY_DAYS after the hold's release. "
        "Until then the table data_requirements records it: 0.42.1 refuses to start, as does every older release back "
        "to 0.33.1, because it would keep it past that date. Nothing but the purge ends this. The check lists the "
        "record."),
    "older-releases-refuse-events": (
        "While there is an event in the calendar, the table data_requirements records it: 0.42.1 refuses to start, as "
        "does every older release back to 0.33.1, because nobody would see their events there or be reminded of them. "
        "To go back, everybody deletes the events they made (one with others in it is cancelled first), and takes the "
        "events of deleted accounts out of their calendar. ALLOW_START_ON_NEWER_DATA=true starts 0.42.1 all the same: "
        "the events are kept, and are there again after the next update. The check lists the record."),
    "going-back-to-0-42-1": (
        "Going back, while there is no event in the calendar and no encrypted note: run python dockvault.py update "
        "--tag v0.42.1. Where CRYPTO_ALLOWED_SUITES in .env is a list, take the names 0.43.0 brought out of it first: "
        "0.42.1 does not start with a name it does not know. A public link to a copy of an encrypted note shows two "
        "lines there in place of the note. The names of people's kinds of event and their working hours stay in the "
        "database, unread, and are there again after the next update."),
    "calendar-from-the-first-start": (
        "From the first start on 0.43.0 people have a Calendar page and can invite those they can reach. To leave it "
        "off, write CALENDAR_ENABLED=false into .env before the update, or turn Calendar off in Settings, Chats and "
        "rooms. What is written in an event is encrypted in the browser. Whether administrators can read it is chosen "
        "for each event, and 'Vault', which lets them, is proposed; Who can open events, on the same page, sets it for "
        "everybody. Whoever has no encryption key yet sets one up before their first event. Update the checkout as "
        "well (git fetch --tags && git checkout v0.43.0): the setup of an older one leaves the new lines out of .env."),
    "cases-from-before-cover-no-calendar": (
        "Only where compliance cases or legal holds are used: one made before 0.43.0 covers no calendar, also where it "
        "covers that person's chats. If it should cover their events, choose the person's calendar in the case after "
        "the update. An event changed or deleted before that is not kept."),
    "suites-of-notes-and-events": (
        "Where CRYPTO_ALLOWED_SUITES in .env is a list, 0.43.0 writes a line into its log at each start until the list "
        "also names dv-wrap-note-p384-gcm-v4, dv-wrap-notelink-p384-gcm-v4, dv-wrap-event-p384-gcm-v4, "
        "dv-wrap-answer-p384-gcm-v4, dv-wrap-book-p384-gcm-v4, dv-wrap-roster-p384-gcm-v4, "
        "dv-wrap-notecopy-p384-gcm-v4 and dv-seal-item-key-v1. Notes and events work all the same. Add them after "
        "the update: 0.42.1 does not start with them. Without the line, or with default, there is nothing to do."),
}

# Every condition of 0.43.0, in the order the release commit writes them on the edge.
CONDITIONS = (*ROW_CONDITION.values(), "going-back-to-0-42-1", "calendar-from-the-first-start",
              "cases-from-before-cover-no-calendar", "suites-of-notes-and-events")
# The conditions whose rows stop the upgraded deployment going back across the edge.
BLOCKS_ROLLBACK = set(ROW_CONDITION.values())
# Checked on the upgraded database: going back.
ON_UPGRADED = set(ROW_CONDITION.values())
# The tables each query reads, and the columns of each it names.
READS = {cid: {"data_requirements": {"key", "requires_at_least", "reason", "since"}} for cid in DETECT}


def _version_key(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def condition(cid: str) -> dict:
    """The condition ``cid`` as the release commit writes it on the edge: the text kept here, the query where it has
    one, and the rollback flag."""
    out = {"id": cid, "summary": SUMMARY[cid]}
    if cid in DETECT:
        out["detect"] = DETECT[cid]
    if cid in BLOCKS_ROLLBACK:
        out["blocks_rollback"] = True
    return out


# Every condition, as the edge carries it, in its order.
KEPT = tuple(condition(cid) for cid in CONDITIONS)


def edge(source: str = SOURCE_FLOOR) -> dict:
    """The edge into INTO from ``source`` as the release commit writes it."""
    return dict(EDGE, **{"from": source}, conditions=copy.deepcopy(list(KEPT)))


def edge_problems(matrix: dict) -> list:
    """What the edges into INTO of an upgrade matrix (docs/upgrade-matrix.json, as loaded) lack, as a list of
    sentences; empty when the matrix does not declare INTO, or when every edge into it that can be taken leaves from
    SOURCE_FLOOR or later and is EDGE carrying exactly KEPT, in that order."""
    if INTO not in matrix.get("versions", {}):
        return []
    edges = [e for e in matrix.get("edges", []) if e.get("to") == INTO and e.get("kind") != "blocked"]
    if not edges:
        return [f"no edge that can be taken goes into {INTO}"]
    problems = []
    for found in edges:
        where = f"the edge {found.get('from')} -> {INTO}"
        if _version_key(found["from"]) < _version_key(SOURCE_FLOOR):
            problems.append(f"{where} skips {SOURCE_FLOOR}: an edge into {INTO} leaves from {SOURCE_FLOOR} or later")
        problems += [f"{where} has {key} {found.get(key)!r}, not {value!r}"
                     for key, value in EDGE.items() if key != "from" and found.get(key) != value]
        have = found.get("conditions", [])
        if [c.get("id") for c in have] != list(CONDITIONS):
            problems.append(f"{where} lists the conditions {[c.get('id') for c in have]}, not {list(CONDITIONS)}")
        elif have != list(KEPT):
            problems.append(f"{where} gives a condition another text, query or flag than the one kept here")
    return problems


def before_the_release(matrix: dict) -> dict:
    """A copy of ``matrix`` without INTO: every release from INTO on, every edge to or from one, every line from
    INTO's on, and every advisory fixed from INTO on with each reference to it, taken out."""
    out = copy.deepcopy(matrix)
    floor = _version_key(INTO)
    out["versions"] = {v: entry for v, entry in out["versions"].items() if _version_key(v) < floor}
    out["edges"] = [e for e in out["edges"] if _version_key(e["from"]) < floor and _version_key(e["to"]) < floor]
    out["lines"] = {line: dict(entry) for line, entry in out.get("lines", {}).items()
                    if _version_key(line + ".0") < floor}
    without_later_advisories(out, INTO)
    return out


def newest_below(matrix: dict) -> str:
    """The newest release below INTO: SOURCE_FLOOR, or a later release of the line before."""
    return max(before_the_release(matrix)["versions"], key=_version_key)


def with_the_release(matrix: dict) -> dict:
    """``matrix`` as the release commit makes it from this file: the releases below INTO, then INTO declared, no
    earlier than any release below it, secure and not end-of-life, with the line before it ending the day it ships
    (until 1.0 only the newest release is supported; the older lines keep their ends) and its own line the newest,
    and one edge into it, from the newest release below it (SOURCE_FLOOR or later), with every condition. The note and
    the least memory are stand-ins: the release commit writes the release's own
    (tests/test_upgrade_matrix_least_memory.py ties the numbers to the code)."""
    data = before_the_release(matrix)
    newest = newest_below(matrix)
    released = max(entry["released"] for entry in data["versions"].values())
    ends = datetime.date.fromisoformat(released).isoformat()
    before = ".".join(newest.split(".")[:2])
    data["versions"][INTO] = {
        "released": released,
        "notes": f"The release. {before}.x is supported until {ends}, the day this release ships.",
        "support": {"eol": False, "secure": True},
        "least_memory_mib": {"without_sftp": 288, "with_sftp": 400}}
    data["lines"] = {**{line: {"security_fixes_until": ends if line == before
                               else entry.get("security_fixes_until") or ends}
                        for line, entry in data["lines"].items()},
                     ".".join(INTO.split(".")[:2]): {"security_fixes_until": None}}
    data["edges"].append(edge(newest))
    return data
