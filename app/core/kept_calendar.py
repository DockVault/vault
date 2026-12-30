"""The triggers that keep true which events a compliance case covers, and the start's check that they stand (those of
the chats: app/core/kept_chats.py). What a case covers of the calendars: app/core/case_events.py.

While the access of a case is open or suspended, or its hold stands, a covered person who comes into an event brings it
into the case, whoever put them there and by whatever path; one who goes ends their part of it, with the last revision of
the event that stood while they were in it. The end is written for every case that has the row, open or not: it is what
happened.

While an event is under a legal hold (a case that covers it, ``compliance_case_events``, has a hold that stands; a row
whose part has ended still holds it), the database keeps, in the transaction that changes or deletes it and whatever
does so (a save, an answer, a deleted account, a cascade, any path written later), the event as it was at each
revision: its row, its times, its people with the keys wrapped to them at that revision, who had left it, the answers
as they stood, and the vault's copies of the keys to its text and its notes. Without the wraps of that very revision a
text sealed for its people alone could never be opened again. A save changes the revision before it writes the new
times, people and wraps, so the trigger on the event's row copies the whole of what stood; what goes at another moment
(a person who leaves, an answer written over, a key copy) has a trigger of its own. A cascade from a deleted event finds
no event and keeps nothing more: the event's own trigger copied it all. Each trigger takes the event's row FOR KEY SHARE
before it asks whether a hold stands, so it waits for an approval that holds the row, then sees its hold.

Before a version of an event goes, a new one saved or the event deleted, its times are kept for each case that has it
through somebody who was in that version, as far as they lie within the case's dates, while the case is one whose cover
follows what happens: it goes on showing that there was an event then (app/core/case_calendar_access.py). So is the
moment when administrators, who could open an event, no longer can. Neither says a word of what the event says.

Every trigger is ENABLE ALWAYS and checked at the start. PostgreSQL only.
"""
from __future__ import annotations

from sqlalchemy import text

from app.core import kept_chats as kc
from app.core import kept_tables as kt

COVERED = "compliance_case_events"
EVENT_TIMES = "compliance_case_event_times"
PEOPLE = "calendar_people"
EVENTS = "calendar_events"
PERSON_EVENTS = "person_events"         # the scope kind (app/core/case_rules.py)

# Who is in which event, and what a case covers of them, change in turn: whoever comes into one or goes takes this lock
# shared (the triggers below), and a step that writes a case's cover takes it alone (case_events.lock), each until its
# transaction ends. Every write of the calendar holds its event's row before it, and that step takes its turn before
# the events: the step gives way (case_events.LOCK_WAIT_MS).
TURN = (0x6b61, 1)
_TAKE_TURN = f"    PERFORM pg_advisory_xact_lock_shared({TURN[0]}, {TURN[1]});\n"
_NOW = "(statement_timestamp() AT TIME ZONE 'utc')"
# The cases whose cover follows what happens. A suspended one is taken up again as it stands, with no new cover.
_FOLLOWS = ("(c.status IN ('active', 'suspended') OR EXISTS (SELECT 1 FROM legal_hold_vaults h WHERE h.case_id = c.id "
            "AND h.released_at IS NULL))")

TRIGGERS = (
    kc.Trigger("trg_calendar_people_cover", PEOPLE, "dv_case_event_came", kc._ROW | kc._INSERT),
    kc.Trigger("trg_calendar_people_cover_end", PEOPLE, "dv_case_event_left", kc._ROW | kc._BEFORE | kc._DELETE),
    kc.Trigger("trg_calendar_events_times", EVENTS, "dv_case_event_times", kc._ROW | kc._BEFORE | kc._UPDATE,
               column="revision"),
    kc.Trigger("trg_calendar_events_times_end", EVENTS, "dv_case_event_times", kc._ROW | kc._BEFORE | kc._DELETE),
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

# The version that goes, its times not yet written anew: every write of the calendar saves the event's row before its
# times (calendar._write). Which of its times count, and that one is over as its end begins, as
# case_event_dates._within has it. The months of an event whose times the vault was not told stand as one time.
TIMES_BODY = (
    f"\nBEGIN\n    IF TG_OP = 'UPDATE' AND NEW.revision = OLD.revision THEN RETURN NEW; END IF;\n{_TAKE_TURN}"
    f"    INSERT INTO {EVENT_TIMES} (case_id, through_id, event_id, starts_at, ends_at, told, all_day, gone_at)\n"
    f"    SELECT DISTINCT cc.case_id, cc.through_id, OLD.id, t.starts_at, t.ends_at, t.told, OLD.all_day, {_NOW}\n"
    f"    FROM {COVERED} cc JOIN compliance_cases c ON c.id = cc.case_id CROSS JOIN (\n"
    "        SELECT starts_at, ends_at, true AS told FROM calendar_times WHERE event_id = OLD.id AND (what = 0 OR "
    "NOT EXISTS (SELECT 1 FROM calendar_times o WHERE o.event_id = OLD.id AND o.what = 0))\n"
    "        UNION ALL SELECT make_date(OLD.month_from / 100, OLD.month_from % 100, 1)::timestamp, "
    "make_date(OLD.month_to / 100, OLD.month_to % 100, 1) + interval '1 month', false\n"
    "        WHERE NOT EXISTS (SELECT 1 FROM calendar_times o WHERE o.event_id = OLD.id)) t\n"
    f"    WHERE cc.event_id = OLD.id AND (cc.until IS NULL OR cc.last_revision = OLD.revision) AND {_FOLLOWS}\n"
    "        AND (c.files_to IS NULL OR t.starts_at <= c.files_to) AND (c.files_from IS NULL OR "
    "GREATEST(t.starts_at, t.ends_at - interval '1 second') >= c.files_from)\n"
    "    ON CONFLICT (case_id, through_id, event_id, starts_at, ends_at) DO UPDATE SET gone_at = EXCLUDED.gone_at, "
    f"told = {EVENT_TIMES}.told OR EXCLUDED.told, all_day = EXCLUDED.all_day;\n"
    f"    UPDATE {COVERED} cc SET times_kept_at = {_NOW}, closed_at = CASE WHEN TG_OP = 'UPDATE' "
    "AND OLD.readers = 'server' AND NEW.readers <> 'server' THEN {now} ELSE cc.closed_at END\n"
    f"    FROM compliance_cases c WHERE c.id = cc.case_id AND {_FOLLOWS}\n"
    "        AND cc.event_id = OLD.id AND (cc.until IS NULL OR cc.last_revision = OLD.revision);\n"
    "    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;\n    RETURN NEW;\nEND\n").replace("{now}", _NOW)


# --------------------------------------------------------------------------- what a hold keeps

# The live tables and the tables that keep their rows. Each kept table has the live one's columns and
# kept_tables.EXTRA_COLUMNS; the times and the people also the revision of the event they stood in, the key copies the
# event they open (a note's copy reaches it by its answer, which may be gone by then).
EVENTS, TIMES, PLACES, PAST, ANSWERS, COPIES = ("calendar_events", "calendar_times", "calendar_people",
                                                "calendar_past_people", "calendar_answers", "item_key_copies")
KEPT = ((EVENTS, "held_calendar_events"), (TIMES, "held_calendar_times"), (PLACES, "held_calendar_people"),
        (PAST, "held_calendar_past_people"), (ANSWERS, "held_calendar_answers"), (COPIES, "held_item_key_copies"))
HELD = dict(KEPT)
EXTRA = {"held_calendar_times": (("revision", "integer"),), "held_calendar_people": (("revision", "integer"),),
         "held_item_key_copies": (("event_id", "uuid"),)}
# Only a key copy is kept once: an event stands once for every revision (and a revision may come twice: the organiser's
# account goes, then the event), an answer once for every time it was written over, a person once for every revision.
WITH_ID = ("held_item_key_copies",)
# One version's times and people, among those of thousands of the event, and its copy of the key, are found by these.
INDEXES = {"held_calendar_events": ("id",), "held_calendar_answers": ("event_id", "id"),
           "held_calendar_times": ("event_id, revision",), "held_calendar_people": ("event_id, revision",),
           "held_item_key_copies": ("event_id", "item_id")}
# What the store of the item keys calls an event's key and a note's (models.item_copies_go_with).
EVENT_KIND, ANSWER_KIND = "event", "answer"
# A change of these keeps the row: an event's revision, its state, the time from which a series is cancelled, its
# organiser (a deleted account empties it); an answer written over in place.
EVENT_CHANGES = ("revision", "state", "cancelled_from", "organiser_id")
ANSWER_CHANGES = ("number", "answer", "revision", "suggestion", "sealed_note")

# The one question every trigger asks: the event is under a hold.
HELD_EVENT = ("SELECT 1 FROM compliance_case_events cc JOIN legal_hold_vaults h ON h.case_id = cc.case_id "
              "AND h.released_at IS NULL WHERE cc.event_id = {event}")
_WAIT = "    PERFORM 1 FROM calendar_events e WHERE e.id = {event} FOR KEY SHARE;\n"
_GONE = "    IF NOT FOUND THEN\n        RETURN OLD;\n    END IF;\n"

KEEP_TRIGGERS = (
    kc.Trigger("trg_calendar_events_keep", EVENTS, "dv_keep_calendar_event", kc._ROW | kc._BEFORE | kc._UPDATE,
               column=EVENT_CHANGES),
    kc.Trigger("trg_calendar_events_keep_delete", EVENTS, "dv_keep_calendar_event", kc._ROW | kc._BEFORE | kc._DELETE),
    kc.Trigger("trg_calendar_people_keep", PLACES, "dv_keep_calendar_person", kc._ROW | kc._BEFORE | kc._DELETE),
    kc.Trigger("trg_calendar_past_people_keep", PAST, "dv_keep_calendar_past_person",
               kc._ROW | kc._BEFORE | kc._DELETE),
    kc.Trigger("trg_calendar_answers_keep", ANSWERS, "dv_keep_calendar_answer", kc._ROW | kc._BEFORE | kc._UPDATE,
               column=ANSWER_CHANGES),
    kc.Trigger("trg_calendar_answers_keep_delete", ANSWERS, "dv_keep_calendar_answer",
               kc._ROW | kc._BEFORE | kc._DELETE),
    kc.Trigger("trg_item_key_copies_keep", COPIES, "dv_keep_item_key_copy", kc._ROW | kc._BEFORE | kc._DELETE),
) + tuple(kc.Trigger(f"trg_{live}_hold_truncate", live, "dv_hold_no_calendar_truncate", kc._BEFORE | kc._TRUNCATE)
          for live, _kept in KEPT)
ALL_TRIGGERS = TRIGGERS + KEEP_TRIGGERS


def _copy(kept: str, columns, source: str, *, extra: str = "", extra_value: str = "", rows: str = "") -> str:
    """The INSERT that copies a row (``source``: OLD, or the alias of ``rows``) into ``kept``."""
    columns = list(columns)
    target = ", ".join(kt._q(c) for c in columns)
    values = ", ".join(f"{source}.{kt._q(c)}" for c in columns)
    again = " ON CONFLICT (id) DO NOTHING" if kept in WITH_ID else ""
    return (f"        INSERT INTO {kept} ({target}{extra}, kept_at, kept_reason, kept_by)\n"
            f"        SELECT {values}{extra_value}, {_NOW}, why, left(who, 64){rows}{again};\n")


def _declare(columns: dict, *, more: str = "") -> str:
    """The start of a keeping function: why (the transaction's reason, else ``deleted``; ``replaced`` for a row written
    over), as whom, and the column lists it was made for."""
    reasons = ", ".join(f"'{r}'" for r in kt.REASONS if r != kt.DEFAULT_REASON)
    made_for = " ".join(f"{live}={kt.signature(columns[live])}" for live, _kept in KEPT)
    return (f"\nDECLARE\n    why text := current_setting('{kt.REASON_SETTING}', true);\n"
            f"    who text := NULLIF(current_setting('{kt.ACTOR_SETTING}', true), '');\n{more}"
            f"BEGIN\n    -- columns: {made_for}\n"
            f"    IF TG_OP = 'UPDATE' THEN\n        why := 'replaced';\n"
            f"    ELSIF why IS NULL OR why NOT IN ({reasons}) THEN\n        why := '{kt.DEFAULT_REASON}';\n"
            "    END IF;\n")


def _unchanged(columns) -> str:
    """An UPDATE that changed none of ``columns`` keeps nothing (UPDATE OF fires when the column is set at all)."""
    same = " AND ".join(f"OLD.{c} IS NOT DISTINCT FROM NEW.{c}" for c in columns)
    return f"    IF TG_OP = 'UPDATE' AND {same} THEN\n        RETURN NEW;\n    END IF;\n"


_RETURN = "    IF TG_OP = 'DELETE' THEN\n        RETURN OLD;\n    END IF;\n    RETURN NEW;\nEND\n"


def _event_body(columns: dict) -> str:
    """The event as it was: its row, its times and people at that revision; deleted, also who had left it and the
    answers, which go after it (their own triggers then find no event). Its key copies and its answers' go after it
    too: their own trigger keeps them, looking for the answer among those kept here."""
    return (_declare(columns) + _unchanged(EVENT_CHANGES)
            + f"    IF EXISTS ({HELD_EVENT.format(event='OLD.id')}) THEN\n"
            + _copy(HELD[EVENTS], columns[EVENTS], "OLD")
            + _copy(HELD[TIMES], columns[TIMES], "t", extra=", revision", extra_value=", OLD.revision",
                    rows=" FROM calendar_times t WHERE t.event_id = OLD.id")
            + _copy(HELD[PLACES], columns[PLACES], "p", extra=", revision", extra_value=", OLD.revision",
                    rows=" FROM calendar_people p WHERE p.event_id = OLD.id")
            + "        IF TG_OP = 'DELETE' THEN\n"
            + _copy(HELD[PAST], columns[PAST], "p", rows=" FROM calendar_past_people p WHERE p.event_id = OLD.id")
            + _copy(HELD[ANSWERS], columns[ANSWERS], "a", rows=" FROM calendar_answers a WHERE a.event_id = OLD.id")
            + "        END IF;\n    END IF;\n" + _RETURN)


def _person_body(columns: dict) -> str:
    """A person's place, as it stood at the event's revision now, when it goes alone: they leave, or their account
    goes. Not where the event's own trigger kept that very place at that revision already, as it is; an earlier
    revision does not count, and says nothing of what they were in last (somebody without an encryption key has no
    key that would tell the two apart). Nor where they were taken out by a save (LEFT_BODY has how that is told): it
    changed the revision first, the event's trigger kept them at the one before, and the new one is not theirs."""
    same = " AND ".join(f"k.{c} IS NOT DISTINCT FROM OLD.{c}" for c in ("added_at", "key_sha384", "key_revision",
                                                                       "answer_no"))
    return (_declare(columns, more="    revision_now integer;\n")
            + "    SELECT e.revision INTO revision_now FROM calendar_events e WHERE e.id = OLD.event_id\n"
            "    FOR KEY SHARE;\n"
            + _GONE
            + f"    IF EXISTS ({HELD_EVENT.format(event='OLD.event_id')})\n"
            f"       AND NOT EXISTS (SELECT 1 FROM {HELD[PLACES]} k WHERE k.event_id = OLD.event_id "
            f"AND k.user_id = OLD.user_id AND k.revision = revision_now AND {same})\n"
            "       AND NOT EXISTS (SELECT 1 FROM calendar_past_people p WHERE p.event_id = OLD.event_id "
            "AND p.user_id = OLD.user_id AND p.left_with IS NULL) THEN\n"
            + _copy(HELD[PLACES], columns[PLACES], "OLD", extra=", revision", extra_value=", revision_now")
            + "    END IF;\n    RETURN OLD;\nEND\n")


def _row_body(live: str, columns: dict, changes=()) -> str:
    """A row of ``live`` (an event's) as it was, deleted or (``changes``) written over."""
    return (_declare(columns) + (_unchanged(changes) if changes else "")
            + _WAIT.format(event="OLD.event_id") + _GONE
            + f"    IF EXISTS ({HELD_EVENT.format(event='OLD.event_id')}) THEN\n"
            + _copy(HELD[live], columns[live], "OLD") + "    END IF;\n" + _RETURN)


def _copy_body(columns: dict) -> str:
    """The vault's copy of the key to an event's text, or to a note, when it goes: a newer revision replaced it, the
    event or the answer went (after them: look for the answer among those kept too), "Vault" became "Nobody else"."""
    return (_declare(columns, more="    event uuid;\n")
            + f"    IF OLD.kind = '{EVENT_KIND}' THEN\n        event := OLD.item_id;\n"
            f"    ELSIF OLD.kind = '{ANSWER_KIND}' THEN\n"
            "        SELECT a.event_id INTO event FROM calendar_answers a WHERE a.id = OLD.item_id;\n"
            "        IF event IS NULL THEN\n"
            f"            SELECT k.event_id INTO event FROM {HELD[ANSWERS]} k WHERE k.id = OLD.item_id LIMIT 1;\n"
            "        END IF;\n    END IF;\n"
            "    IF event IS NULL THEN\n        RETURN OLD;\n    END IF;\n"
            + _WAIT.format(event="event")
            + f"    IF EXISTS ({HELD_EVENT.format(event='event')}) THEN\n"
            + _copy(HELD[COPIES], columns[COPIES], "OLD", extra=", event_id", extra_value=", event")
            + "    END IF;\n    RETURN OLD;\nEND\n")


TRUNCATE_BODY = (
    "\nBEGIN\n"
    f"    IF EXISTS (SELECT 1 FROM {COVERED} cc JOIN legal_hold_vaults h ON h.case_id = cc.case_id "
    "AND h.released_at IS NULL)\n"
    + "".join(f"       OR EXISTS (SELECT 1 FROM {kept})\n" for _live, kept in KEPT)
    + "    THEN\n"
    "        RAISE EXCEPTION '% cannot be emptied while a legal hold stands or kept rows wait for their purge', "
    f"TG_TABLE_NAME\n            USING HINT = '{kt.HOLD_HINT}';\n"
    "    END IF;\n    RETURN NULL;\nEND\n")


def function_bodies(live_columns: dict = None) -> dict:
    """{function name: body} for every trigger function; those that keep only with ``live_columns``, {live table:
    [columns]}."""
    bodies = {"dv_case_event_came": CAME_BODY, "dv_case_event_left": LEFT_BODY, "dv_case_event_times": TIMES_BODY}
    if live_columns:
        bodies.update(dv_keep_calendar_event=_event_body(live_columns),
                      dv_keep_calendar_person=_person_body(live_columns),
                      dv_keep_calendar_past_person=_row_body(PAST, live_columns),
                      dv_keep_calendar_answer=_row_body(ANSWERS, live_columns, ANSWER_CHANGES),
                      dv_keep_item_key_copy=_copy_body(live_columns),
                      dv_hold_no_calendar_truncate=TRUNCATE_BODY)
    return bodies


# --------------------------------------------------------------------------- building and checking them

def install(db) -> None:
    """Build or align the kept tables of the calendar and (re)create every trigger, in ``db``'s transaction (the caller
    commits once)."""
    live_columns = {}
    for live, kept in KEPT:
        live_cols = kt.columns_of(db, live)
        if not live_cols:
            raise RuntimeError(f"the table {live} does not exist")
        live_columns[live] = [c[0] for c in live_cols]
        if not kt.columns_of(db, kept):
            db.execute(text(f"CREATE TABLE IF NOT EXISTS {kept} (LIKE {live})"))
        wanted = live_cols + [(n, k, False) for n, k in EXTRA.get(kept, ())]
        for statement in kt.alignment(wanted, kt.columns_of(db, kept)):
            db.execute(text(statement.format(table=kept)))
        if kept in WITH_ID and not kt._has_primary_key(db, kept):
            db.execute(text(f"ALTER TABLE {kept} ADD PRIMARY KEY (id)"))
        for column in INDEXES.get(kept, ("event_id",)):
            db.execute(text(f"CREATE INDEX IF NOT EXISTS idx_{kept}_{column.replace(', ', '_')} ON {kept} ({column})"))
    for name, body in function_bodies(live_columns).items():
        db.execute(text(kt.function_ddl(name, body)))
    for trigger in ALL_TRIGGERS:
        for statement in trigger.ddl():
            db.execute(text(statement))


def problems(db) -> list:
    """What is wrong with the triggers, the table they write or the kept tables, in plain words; empty when nothing
    is."""
    found = [f"the table {table} is missing" for table in (COVERED, EVENT_TIMES) if not kt.columns_of(db, table)]
    live_columns = {}
    for live, kept in KEPT:
        live_cols = kt.columns_of(db, live)
        live_columns[live] = [c[0] for c in live_cols]
        have = {name: kind for name, kind, _ in kt.columns_of(db, kept)}
        if not have:
            found.append(f"the table {kept} is missing")
            continue
        for name, kind in [(c[0], c[1]) for c in live_cols] + list(EXTRA.get(kept, ())) + list(kt.EXTRA_COLUMNS):
            if have.get(name) != kind:
                found.append(f"{kept}.{name} is missing or not {kind}")
    found += kc.trigger_problems(db, ALL_TRIGGERS)
    if all(live_columns.values()):
        found += kc.function_problems(db, function_bodies(live_columns))
    else:
        found += kc.function_problems(db, function_bodies())
    return found


def verify(db) -> None:
    """Refuse to serve without every kept table and trigger as install() makes them (as kept_chats.verify)."""
    try:
        found = problems(db)
    except Exception as exc:  # noqa: BLE001 -- a database that cannot answer is not a pass
        raise RuntimeError("Could not check the triggers that say which calendar events a case covers and what a "
                           "legal hold keeps of them: "
                           f"{type(exc).__name__}: {exc}") from exc
    if found:
        raise RuntimeError("The triggers that say which calendar events a case covers, or what a legal hold keeps of "
                           "them, are not as they must be: "
                           + "; ".join(found) + ". A case would not cover an event somebody it is about comes into, "
                           "and an event changed or deleted under a legal hold would not be kept. Check the migration "
                           "output above for the step that failed.")


# --------------------------------------------------------------------------- the purge after a release

def _models() -> list:
    """(model, its event column) of everything kept of the calendar."""
    from app.core import models as m
    return [(m.HeldCalendarEvent, m.HeldCalendarEvent.id), (m.HeldCalendarTime, m.HeldCalendarTime.event_id),
            (m.HeldCalendarPerson, m.HeldCalendarPerson.event_id),
            (m.HeldCalendarPastPerson, m.HeldCalendarPastPerson.event_id),
            (m.HeldCalendarAnswer, m.HeldCalendarAnswer.event_id), (m.HeldItemKeyCopy, m.HeldItemKeyCopy.event_id)]


def size(db, narrow=lambda q, kept, event: q) -> tuple:
    """(events, bytes): of how many events something is kept, and about how much their versions and the notes of
    answers take, counted as the calendar counts them (app/core/calendar.py). ``narrow`` (the query, the kept table's
    model, its event column) leaves out what is not asked about."""
    from sqlalchemy import func, union
    from app.core import calendar as cal
    from app.core.models import HeldCalendarAnswer as A, HeldCalendarEvent as K, HeldCalendarPerson as P
    which = union(*(narrow(db.query(its), kept, its).statement
                    for kept, its in ((K, K.id), (P, P.event_id), (A, A.event_id)))).subquery()
    note = func.coalesce(cal.length(db, A.sealed_note), 0) + cal.A_NOTE
    return db.query(func.count()).select_from(which).scalar(), sum(
        int(narrow(db.query(func.coalesce(func.sum(its), 0)), kept, event).scalar())
        for its, kept, event in ((K.bytes, K, K.id), (note, A, A.event_id)))


def purgeable(column, now):
    """Kept rows (``column``: their event) that may be purged: no case that covers the event has a hold that stands,
    nor one whose release or lapse waits for its purge."""
    from sqlalchemy import and_, exists, or_
    from app.core.models import ComplianceCaseEvent as C, LegalHoldVault as H
    return ~exists().where(and_(C.event_id == column, H.case_id == C.case_id,
                                or_(H.released_at.is_(None), H.purge_after.is_(None), H.purge_after > now)))


def covers_in_use(db, events) -> set:
    """Of ``events``, those a case's record of what it covers (``compliance_case_events``) is locked for by another
    transaction now: an undo of a release locks its case's records FOR UPDATE before it reads the time
    (legal_holds.undo_release; case_events.lock), and they are all it can lock for an event deleted since. The others'
    records are taken FOR KEY SHARE, SKIP LOCKED, until the transaction ends: an undo that comes after waits for this
    one, then finds its time past. A purge leaves what such an event kept for its next pass."""
    from app.core.models import ComplianceCaseEvent as C
    ids = sorted(set(events), key=str)
    if not ids:
        return set()
    key = (C.case_id, C.event_id, C.through_id, C.since)
    every = set(db.query(*key).filter(C.event_id.in_(ids)).all())
    had = set(db.query(*key).filter(C.event_id.in_(ids)).order_by(*key)
              .with_for_update(key_share=True, skip_locked=True).all())
    return {row[1] for row in every - had}


def _one_to_purge(db, now, passed: set):
    """An event with kept rows to purge, its row locked while it has one, and the cases' records of it taken
    (covers_in_use); one an approval or an undo locked first is left alone (``passed`` then holds it), or None."""
    from app.core.models import CalendarEvent
    for _model, column in _models():
        q = db.query(column).filter(column.isnot(None), purgeable(column, now))
        if passed:
            q = q.filter(column.notin_(passed))
        found = q.first()
        while found is not None:
            got = (db.query(CalendarEvent.id).filter(CalendarEvent.id == found[0])
                   .with_for_update(skip_locked=True).first())
            if (got is not None or db.query(CalendarEvent.id).filter(CalendarEvent.id == found[0]).first()
                    is None) and not covers_in_use(db, [found[0]]):
                return found[0]
            passed.add(found[0])
            found = q.filter(column.notin_(passed)).first()
    return None


def purge(session_factory, *, now, time_left=lambda: True, record=None, limit_statements=None) -> int:
    """Delete what a hold kept of the calendar once every hold over it is released and past its delay: an event a
    transaction, its ``held_calendar_purged`` row in it (how many revisions and answers). Returns how many events."""
    from app.services.audit_logger import AuditLogger
    done, passed = 0, set()
    while time_left():
        db = session_factory()
        try:
            if limit_statements:
                limit_statements(db)
            event = _one_to_purge(db, now, passed)
            if event is None:
                db.rollback()
                return done
            gone = {}
            for model, column in _models():
                # Asked again now that the event is locked: a hold placed meanwhile keeps its rows.
                gone[model.__tablename__] = (db.query(model).filter(column == event, purgeable(column, now))
                                             .delete(synchronize_session=False))
                if record and gone[model.__tablename__]:
                    record(db, gone[model.__tablename__], model.__tablename__)
            if any(gone.values()):
                db.add(AuditLogger(db).build_row(
                    action="held_calendar_purged", status="success", resource_type="calendar_event",
                    resource_id=str(event), details={"revisions": gone[HELD[EVENTS]], "answers": gone[HELD[ANSWERS]]}))
                done += 1
            passed.add(event)
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
    return done
