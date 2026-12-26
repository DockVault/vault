"""The triggers that keep true which events a compliance case covers, and the start's check that they stand (those of
the chats: app/core/kept_chats.py). What a case covers of the calendars: app/core/case_events.py.

While the access of a case is open or suspended, or its hold stands, a covered person who comes into an event brings it
into the case, whoever put them there and by whatever path; one who goes ends their part of it, with the last revision of
the event that stood while they were in it. The end is written for every case that has the row, open or not: it is what
happened.

Every trigger is ENABLE ALWAYS and checked at the start. PostgreSQL only.
"""
from __future__ import annotations

from sqlalchemy import text

from app.core import kept_chats as kc
from app.core import kept_tables as kt

COVERED = "compliance_case_events"
PEOPLE = "calendar_people"
PERSON_EVENTS = "person_events"         # the scope kind (app/core/case_rules.py)

# Who is in which event, and what a case covers of them, change in turn: whoever comes into one or goes takes this lock
# shared (the triggers below), and a step that writes a case's cover takes it alone (case_events.lock), each until its
# transaction ends. Every write of the calendar holds its event's row before it, and that step takes its turn before
# the events: the step gives way (case_events.LOCK_WAIT_MS).
TURN = (0x6b63, 2)
_TAKE_TURN = f"    PERFORM pg_advisory_xact_lock_shared({TURN[0]}, {TURN[1]});\n"
_NOW = "(statement_timestamp() AT TIME ZONE 'utc')"
# The cases whose cover follows what happens. A suspended one is taken up again as it stands, with no new cover.
_FOLLOWS = ("(c.status IN ('active', 'suspended') OR EXISTS (SELECT 1 FROM legal_hold_vaults h WHERE h.case_id = c.id "
            "AND h.released_at IS NULL))")

TRIGGERS = (
    kc.Trigger("trg_calendar_people_cover", PEOPLE, "dv_case_event_came", kc._ROW | kc._INSERT),
    kc.Trigger("trg_calendar_people_cover_end", PEOPLE, "dv_case_event_left", kc._ROW | kc._BEFORE | kc._DELETE),
)

CAME_BODY = (
    f"\nBEGIN\n{_TAKE_TURN}"
    f"    INSERT INTO {COVERED} (case_id, event_id, through_id, since, first_revision)\n"
    f"    SELECT c.id, NEW.event_id, NEW.user_id, {_NOW}, "
    "(SELECT e.revision FROM calendar_events e WHERE e.id = NEW.event_id)\n"
    "    FROM compliance_cases c JOIN compliance_case_scopes s ON s.case_id = c.id\n"
    f"    WHERE s.kind = '{PERSON_EVENTS}' AND s.target_id = NEW.user_id AND {_FOLLOWS}\n"
    "    ON CONFLICT DO NOTHING;\n    RETURN NULL;\nEND\n")

# Whoever the organiser took out (their row of calendar_past_people names nothing they left with, and is written before
# their place goes: calendar._out) went with a new revision, which is not theirs any more. An event deleted whole is not
# there to be read, and needs no revision: they were in it to its end.
LEFT_BODY = (
    f"\nBEGIN\n{_TAKE_TURN}"
    f"    UPDATE {COVERED} cc SET until = {_NOW}, last_revision = (\n"
    "        SELECT e.revision - (EXISTS (SELECT 1 FROM calendar_past_people p WHERE p.event_id = e.id "
    "AND p.user_id = OLD.user_id AND p.left_with IS NULL))::int\n"
    "        FROM calendar_events e WHERE e.id = OLD.event_id)\n"
    "    WHERE cc.event_id = OLD.event_id AND cc.through_id = OLD.user_id AND cc.until IS NULL;\n"
    "    RETURN OLD;\nEND\n")


def function_bodies() -> dict:
    """{function name: body} for every trigger function."""
    return {"dv_case_event_came": CAME_BODY, "dv_case_event_left": LEFT_BODY}


def install(db) -> None:
    """(Re)create every trigger, in ``db``'s transaction (the caller commits once)."""
    for name, body in function_bodies().items():
        db.execute(text(kt.function_ddl(name, body)))
    for trigger in TRIGGERS:
        for statement in trigger.ddl():
            db.execute(text(statement))


def problems(db) -> list:
    """What is wrong with the triggers, or the table they write, in plain words; empty when nothing is."""
    found = [] if kt.columns_of(db, COVERED) else [f"the table {COVERED} is missing"]
    return found + kc.trigger_problems(db, TRIGGERS) + kc.function_problems(db, function_bodies())


def verify(db) -> None:
    """Refuse to serve without every trigger as install() makes them (as kept_chats.verify)."""
    try:
        found = problems(db)
    except Exception as exc:  # noqa: BLE001 -- a database that cannot answer is not a pass
        raise RuntimeError("Could not check the triggers that say which calendar events a case covers: "
                           f"{type(exc).__name__}: {exc}") from exc
    if found:
        raise RuntimeError("The triggers that say which calendar events a case covers are not as they must be: "
                           + "; ".join(found) + ". A case would not cover an event somebody it is about comes into. "
                           "Check the migration output above for the step that failed.")
