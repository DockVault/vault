"""The in-app notifications a notice writes for many people at once, in a fixed number of statements.

What holds:

- One notification for each person named who has an account (one that has none is left out, as a foreign-key
  failure left them out before), written in the caller's transaction; the caller commits. That holds for an
  account deleted at the same moment too: the rows are chosen under the lock their foreign key takes anyway, so
  the write waits for the deletion and leaves that one out. Without it the key failed, and with it the notices
  of everybody else named.
- ``dedup_prefix``: each row's dedup key is ``<prefix>:<account id>``, and a person who already has a row with that
  key (UNIQUE user_id, dedup_key) is skipped while the others are written: one person's conflict drops nobody else.
  That is why the writers used a savepoint per person; ON CONFLICT DO NOTHING gives the same, per person.
- ``once``: the same key is written to the notice ledger first, and a person is notified only when both rows are
  new, as when both were added in one savepoint: the ledger row of someone not notified (their notification was
  already there) is taken back in the same transaction.
- The statements do not grow with the people: on PostgreSQL an INSERT ... SELECT over the accounts (the database
  makes the ids), elsewhere one multi-row INSERT with ids made here.
- Returns the ids of the people a notification was written for, in the order they were named.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Iterable, List, Optional

from sqlalchemy import Boolean, DateTime, String, and_, cast, delete, func, literal, null, select


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _as_uuid(value) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def write(db, user_ids: Optional[Iterable] = None, *, ntype: str, title: str, body: Optional[str] = None,
          target: Optional[str] = None, dedup_prefix: Optional[str] = None, once: bool = False,
          active_only: bool = False) -> List[uuid.UUID]:
    """Write the notifications (the module's text). ``user_ids``: the people, or None for every account
    (``active_only``: every active one)."""
    from app.core.models import NoticeLedger, Notification
    wanted = None if user_ids is None else list(dict.fromkeys(_as_uuid(u) for u in user_ids if u))
    if wanted is not None and not wanted:
        return []
    postgres = db.get_bind().dialect.name == "postgresql"
    insert = _insert_in_sql if postgres else _insert_rows
    now = _now()
    candidates = wanted
    ledger_new: set = set()
    if once and dedup_prefix:
        ledger_new = insert(db, NoticeLedger, {"created_at": now}, dedup_prefix, candidates, active_only)
        if not ledger_new:
            return []
        candidates = [who for who in wanted] if wanted is not None else sorted(ledger_new, key=str)
        candidates = [who for who in candidates if who in ledger_new]
    notified = insert(db, Notification, {"type": ntype, "title": title, "body": body, "target": target,
                                         "is_read": False, "created_at": now}, dedup_prefix, candidates, active_only)
    taken_back = ledger_new - notified
    if taken_back:
        db.execute(delete(NoticeLedger).where(and_(
            NoticeLedger.user_id.in_(list(taken_back)),
            NoticeLedger.dedup_key.in_([f"{dedup_prefix}:{who}" for who in taken_back]))))
    order = wanted if wanted is not None else sorted(notified, key=str)
    return [who for who in order if who in notified]


def _accounts(among, active_only):
    from app.core.models import User
    clauses = []
    if among is not None:
        clauses.append(User.id.in_(list(among)))
    if active_only:
        clauses.append(User.is_active.is_(True))
    return clauses


ROWS_AT_ONCE = 1000             # the rows of one INSERT on SQLite: at nine values a row, well under its 32766


_TYPES = {"type": String, "title": String, "body": String, "target": String, "is_read": Boolean,
          "created_at": DateTime}


def _insert_in_sql(db, model, fixed: dict, dedup_prefix, among, active_only) -> set:
    """PostgreSQL: INSERT ... SELECT over the accounts, ON CONFLICT DO NOTHING, RETURNING the user ids."""
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from app.core.models import User
    key = (literal(dedup_prefix + ":", String) + cast(User.id, String)) if dedup_prefix else null()
    names = ["id", "user_id", "dedup_key", *fixed]
    chosen = select(func.gen_random_uuid(), User.id, key,
                    *[literal(value, _TYPES[name]) for name, value in fixed.items()])
    clauses = _accounts(among, active_only)
    if clauses:
        chosen = chosen.where(and_(*clauses))
    chosen = chosen.with_for_update(read=True, key_share=True, of=User)
    stmt = pg_insert(model).from_select(names, chosen).on_conflict_do_nothing().returning(model.user_id)
    return {_as_uuid(row[0]) for row in db.execute(stmt).all()}


def _insert_rows(db, model, fixed: dict, dedup_prefix, among, active_only) -> set:
    """Any other database (SQLite): the accounts in one query, then a multi-row INSERT for each ROWS_AT_ONCE of
    them (SQLite takes at most 32766 values in one statement), ON CONFLICT DO NOTHING, RETURNING the user ids."""
    from sqlalchemy.dialects.sqlite import insert as lite_insert
    from app.core.models import User
    query = select(User.id)
    clauses = _accounts(among, active_only)
    if clauses:
        query = query.where(and_(*clauses))
    people = [row[0] for row in db.execute(query).all()]
    if not people:
        return set()
    rows = [{"id": uuid.uuid4(), "user_id": who, "dedup_key": f"{dedup_prefix}:{who}" if dedup_prefix else None,
             **fixed} for who in people]
    written = set()
    for at in range(0, len(rows), ROWS_AT_ONCE):
        stmt = lite_insert(model).values(rows[at:at + ROWS_AT_ONCE]).on_conflict_do_nothing().returning(model.user_id)
        written |= {_as_uuid(row[0]) for row in db.execute(stmt).all()}
    return written
