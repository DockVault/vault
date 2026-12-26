"""What the records of a case's cover share, of its chats (app/core/case_chats.py) and of its calendars
(app/core/case_events.py): the turn a step takes before it writes them, and the cover of a case that a release without
them approved.
"""
from __future__ import annotations

import random
import time
from typing import Callable, Tuple

from app.core import case_rules as rules

# What a lock not had raises: lock_timeout (55P03), the statement's own timeout (57014), a deadlock ended here (40P01).
_NOT_HAD = ("55P03", "57014", "40P01")

# The cases whose cover may still be written: open ones.
OPEN = (rules.ACTIVE, rules.SUSPENDED, rules.HOLD_ONLY)


class Busy(Exception):
    """What is to be covered stayed with other work: nothing of it is locked, and the step can be asked for again."""


def under_the_turn(db, turn: Tuple[int, int], work: Callable, *, tries: int, wait_ms: int):
    """Take the advisory lock ``turn`` alone, until the transaction ends, and answer ``work()``, which takes the rows to
    lock. Each lock is waited for ``wait_ms``; then every one taken here is let go of and all of it asked for again,
    ``tries`` times. Raises Busy, the transaction as it was, when they are not to be had. PostgreSQL only."""
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError
    from app.core import settings_store
    own = db.execute(text("SELECT current_setting('lock_timeout')")).scalar()
    limit = text("SELECT set_config('lock_timeout', :wait, true)")
    for _ in range(tries):
        point = db.begin_nested()
        try:
            db.execute(limit, {"wait": f"{wait_ms}ms"})
            db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), dict(zip("ck", turn)))
            settings_store.forget(db)
            found = work()
            db.execute(limit, {"wait": own})
        except DBAPIError as exc:
            point.rollback()                    # every lock taken since goes with it, and the setting
            if getattr(getattr(exc, "orig", None), "pgcode", None) not in _NOT_HAD:
                raise
            time.sleep(random.uniform(0.05, 0.2))
            continue
        point.commit()
        return found
    raise Busy()


def unrecorded(db, kinds, word: str, action: str) -> list:
    """The ids of the open cases whose scope asks for ``kinds`` and that a release which did not know them approved or
    held: no row under the case says what its approval, its hold or a later cover covered of them (a count named
    ``word`` in the details of ``case_approved``, ``hold_placed`` or ``action``). A case whose cover found nothing has
    such a row, and is not asked for again. The question is put to the audit log: should a case's rows be archived or
    removed while it is open, the case is covered again, once, which adds nothing it did not cover."""
    from app.core.models import AuditLog, ComplianceCase, ComplianceCaseScope as S
    ids = [i for (i,) in db.query(ComplianceCase.id).filter(
        ComplianceCase.status.in_(OPEN),
        ComplianceCase.id.in_(db.query(S.case_id).filter(S.kind.in_(kinds)))).order_by(ComplianceCase.id)]
    out = []
    for case_id in ids:
        said = db.query(AuditLog.details).filter(
            AuditLog.case_id == case_id, AuditLog.action.in_(("case_approved", "hold_placed", action)))
        if not any(isinstance(details, dict) and word in details for (details,) in said):
            out.append(case_id)
    return out


def cover_unrecorded(db, case_ids, cover: Callable, *, word: str, action: str, what: str, logger) -> list:
    """Write the cover of each of ``case_ids`` (unrecorded) as its approval writes it (``cover(case)``: the locks and
    the records; it answers how many), with an audit row ``action`` under the case saying so, one case per transaction.
    A case that fails, busy or by any other error, is rolled back and asked for again at the next start or daily pass;
    the others go on. The container's log says that there is one and the error's kind, never which: the Compliance page
    shows it to those who may see it. Returns the ids of the cases covered."""
    from app.core import cases
    from app.core.models import ComplianceCase
    done = []
    for case_id in case_ids:
        try:
            # The case's row first, as an approval or a close holds it, and its status read again under it: a case
            # closed since the question was asked is left as it is.
            case = (db.query(ComplianceCase).filter(ComplianceCase.id == case_id).populate_existing()
                    .with_for_update().first())
            if case is None or case.status not in OPEN:
                db.rollback()
                continue
            covered = cover(case)
            cases._audit(db, action, case, actor_name=cases.SYSTEM, details={word: covered})
            db.commit()
            done.append(case_id)
        except Exception as exc:  # noqa: BLE001 -- one case's failure never stops the others
            db.rollback()
            logger.warning("The %s of a compliance case are not covered yet (%s): asked again at the next pass. "
                           "Look at the cases on the Compliance page.", what, type(exc).__name__)
    return done
