"""Reminders before a share, a public link, a note link or an upload link expires.

Every ``INTERVAL_SECONDS`` the web process looks for the account-made things that expire within
``WINDOW_HOURS``, still work, and were made for longer than that window, and tells each one's maker once
per thing and expiry date (so an extension, which moves the date, earns one more reminder). A thing made for
less than the window is not reminded: its maker chose that lifetime minutes ago, and a reminder that arrives
ten minutes after the making tells them nothing. A link whose uses are spent, or an upload link whose
uploads are, is not reminded either: there is nothing left to extend. The telling itself (an in-app notice,
and the optional email) is the caller's: this module only decides what is due, so it can be read and tested
without the web app.

Nothing here reads a name that is sealed at rest (a vault's, a note's or a file's): a thing is named by
its kind only (a share of a vault, a folder or a file; a public link by its tag; a note link; an upload link
by its label, which is not sealed), and the notice deep-links to the page that manages it.

Where the deployment keeps what an upload link received a number of days after the link ends
(receiver_keep_days_after_close: app/core/receiver_policy.py, app/core/upload_link_deadlines.py), the link's owner is
also told before those files are deleted: once DELETION_STEPS[0] days before the first of them goes, and once more
DELETION_STEPS[1] day before (kind ``receiver_files``, one reminder per link, deadline and step). Whether the link has
ended is not asked: an open link's files go only after its expiry and those days, unless an upload finished as the
link was extended kept the deadline before the extension, and then its owner is told as well.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Callable, Optional

WINDOW_HOURS = 48
INTERVAL_SECONDS = 600
# The days before what an ended upload link received is deleted that its owner is told, the first first.
DELETION_STEPS = (3, 1)
# How long the notice ledger remembers what was told: a reminder's key carries the expiry date and an upload
# notice's its hour, so nothing is due again under a key this old.
LEDGER_DAYS = 30

_executor: Optional[ThreadPoolExecutor] = None


def _long_lived(created_at: Optional[datetime], expires_at: datetime, window: timedelta) -> bool:
    """Made at least a window before it expires. A thing whose making is not recorded is taken as long-lived."""
    return created_at is None or created_at <= expires_at - window


def _spent(used: Optional[int], cap: Optional[int]) -> bool:
    """A capped link whose uses (or uploads) are all taken: it no longer works, so nothing is left to extend."""
    return cap is not None and (used or 0) >= cap


def due(db, now: Optional[datetime] = None, within_hours: int = WINDOW_HOURS) -> list:
    """Everything that expires within ``within_hours``, still works and was made for longer than that, as
    dicts the caller tells about: kind (share | public_link | note_link | receiver), id, owner_id, title,
    expires_at, target (the page in the web app that manages it). A link whose owner may no longer publish
    (deactivated, locked by an administrator, or an account that does not include public links:
    app/core/link_owner.py) is dead and is not reminded."""
    from sqlalchemy.orm import load_only
    from app.core.models import Share, PublicLink, NoteLink, Receiver, NoteLinkTag, User
    from app.core.link_owner import may_publish
    from app.core.account_limits import stored_settings

    live_owner = {}
    settings_read = []

    def owner_live(owner_id) -> bool:
        if owner_id not in live_owner:
            if not settings_read:
                settings_read.append(stored_settings(db))   # the per-person default, read once for the pass
            live_owner[owner_id] = may_publish(db.query(User).filter(User.id == owner_id).first(), db,
                                               blob=settings_read[0])
        return live_owner[owner_id]

    now = now or datetime.utcnow()
    window = timedelta(hours=within_hours)
    until = now + window
    items = []

    # Only the kind of a share's target is named: the vault's name is sealed at rest, and a notice's
    # title is a plaintext column. The target is the maker's own list of shares.
    shares = (db.query(Share).filter(Share.status == "active", Share.expires_at > now, Share.expires_at <= until)
              .order_by(Share.expires_at).all())
    for s in shares:
        if not _long_lived(s.created_at, s.expires_at, window):
            continue
        what = {"vault": "a vault", "folder": "a folder", "file": "a file"}.get(s.target_type, "an item")
        items.append({"kind": "share", "id": str(s.id), "owner_id": str(s.creator_id),
                      "title": f"Your share of {what}",
                      "expires_at": s.expires_at, "target": "#shared/by-me"})

    # A tag's name is a policy name an administrator wrote, not a sealed one.
    links = (db.query(PublicLink).filter(PublicLink.revoked.is_(False), PublicLink.expires_at.isnot(None),
                                         PublicLink.expires_at > now, PublicLink.expires_at <= until)
             .order_by(PublicLink.expires_at).all())
    tag_ids = {l.tag_id for l in links if l.tag_id}
    tags = dict(db.query(NoteLinkTag.id, NoteLinkTag.name).filter(NoteLinkTag.id.in_(tag_ids)).all()) if tag_ids else {}
    for l in links:
        if (not _long_lived(l.created_at, l.expires_at, window) or _spent(l.use_count, l.max_uses)
                or not owner_live(l.owner_id)):
            continue
        tag = tags.get(l.tag_id)
        items.append({"kind": "public_link", "id": str(l.id), "owner_id": str(l.owner_id),
                      "title": f"Your public link ({tag} link)" if tag else "Your public link",
                      "expires_at": l.expires_at, "target": f"#vault/{l.vault_id}/public-links"})

    # Never the note's title: it is sealed at rest, like the note it was copied from. Only the columns
    # used below are read: the text a link carries may be long.
    notes = (db.query(NoteLink)
             .options(load_only(NoteLink.owner_id, NoteLink.created_at, NoteLink.expires_at, NoteLink.use_count,
                                NoteLink.max_uses))
             .filter(NoteLink.revoked.is_(False), NoteLink.expires_at.isnot(None),
                     NoteLink.expires_at > now, NoteLink.expires_at <= until)
             .order_by(NoteLink.expires_at).all())
    for n in notes:
        if (not _long_lived(n.created_at, n.expires_at, window) or _spent(n.use_count, n.max_uses)
                or not owner_live(n.owner_id)):
            continue
        items.append({"kind": "note_link", "id": str(n.id), "owner_id": str(n.owner_id),
                      "title": "Your note link",
                      "expires_at": n.expires_at, "target": "#notes/shared"})

    # An upload link's label is the owner's plain name for it (the drop vault's own name is random).
    receivers = (db.query(Receiver).filter(Receiver.revoked.is_(False), Receiver.expires_at.isnot(None),
                                           Receiver.expires_at > now, Receiver.expires_at <= until)
                 .order_by(Receiver.expires_at).all())
    for r in receivers:
        if (not _long_lived(r.created_at, r.expires_at, window) or _spent(r.upload_count, r.max_uploads)
                or not owner_live(r.owner_id)):
            continue
        items.append({"kind": "receiver", "id": str(r.id), "owner_id": str(r.owner_id),
                      "title": f"Your upload link {r.label}" if r.label else "Your upload link",
                      "expires_at": r.expires_at, "target": "#uploadlinks/drops"})
    items.extend(_deletions_due(db, now))
    return items


def _deletions_due(db, now: datetime) -> list:
    """What upload links received that is deleted within DELETION_STEPS[0] days, where the deployment keeps it a
    number of days after the link ends: one item a link, at the first of its files to go, with the step it is told at
    (``step``: the days of DELETION_STEPS it is within, the nearest)."""
    from sqlalchemy import func
    from app.core import file_expiry
    from app.core.account_limits import stored_settings
    from app.core.models import File, Receiver, User
    from app.core.receiver_policy import keep_days_after_close

    if not keep_days_after_close(stored_settings(db)) or not file_expiry.enforcement_enabled():
        # Nothing is deleted when file expiry is switched off (ENFORCE_FILE_EXPIRY=false): nothing to tell.
        return []
    until = now + timedelta(days=DELETION_STEPS[0])
    rows = (db.query(Receiver, func.min(File.expires_at))
            .join(File, File.vault_id == Receiver.vault_id)
            .filter(File.expires_at.isnot(None), File.expires_at > now, File.expires_at <= until)
            .group_by(Receiver.id).all())
    items = []
    for r, first in rows:
        first = file_expiry.as_stored_utc(first)
        owner = db.query(User.is_active).filter(User.id == r.owner_id).scalar()
        if not owner:
            continue
        step = min(d for d in DELETION_STEPS if first <= now + timedelta(days=d))
        items.append({"kind": "receiver_files", "id": str(r.id), "owner_id": str(r.owner_id),
                      "title": (f"What your upload link {r.label} received" if r.label
                                else "What your upload link received"),
                      "expires_at": first, "target": "#uploadlinks/drops", "step": step})
    return items


def dedup_key(item: dict) -> str:
    """One reminder per thing and expiry date: a thing extended to another day is reminded again. A deletion is told
    once per step too (DELETION_STEPS)."""
    key = f"expiry_reminder:{item['kind']}:{item['id']}:{item['expires_at'].date().isoformat()}"
    return f"{key}:{item['step']}d" if item.get("step") else key


def in_words(expires_at: datetime, now: Optional[datetime] = None) -> str:
    now = now or datetime.utcnow()
    hours = max(0, int((expires_at - now).total_seconds() // 3600))
    if hours < 1:
        return "within the hour"
    if hours < 24:
        return f"in about {hours} hour{'s' if hours != 1 else ''}"
    days = hours // 24
    return f"in about {days} day{'s' if days != 1 else ''}"


def prune_ledger(db, now: Optional[datetime] = None) -> int:
    """Forget what was told more than ``LEDGER_DAYS`` ago (the notice ledger, which keeps a once-only notice
    from coming back after the person dismisses it). Returns how many rows went."""
    from app.core.models import NoticeLedger

    now = now or datetime.utcnow()
    return (db.query(NoticeLedger).filter(NoticeLedger.created_at < now - timedelta(days=LEDGER_DAYS))
            .delete(synchronize_session=False))


def sweep_once(tell: Callable[[dict], bool], now: Optional[datetime] = None) -> int:
    """Tell each maker about what is due; ``tell(item)`` returns True when a notice was written (a second
    call for the same thing and date is its own no-op). Returns how many notices were written. Never
    raises past one failed item. Also prunes the notice ledger."""
    from app.core.database import get_db_context
    from app.core.safe_log import safe_event

    written = 0
    try:
        with get_db_context() as db:
            items = due(db, now=now)
    except Exception as e:  # noqa: BLE001
        safe_event("expiry-reminders.read.failed", e)
        return 0
    try:
        with get_db_context() as db:
            prune_ledger(db, now=now)
    except Exception as e:  # noqa: BLE001
        safe_event("expiry-reminders.ledger.failed", e)
    for item in items:
        try:
            if tell(item):
                written += 1
        except Exception as e:  # noqa: BLE001
            safe_event("expiry-reminders.tell.failed", e)
    if written:
        safe_event("expiry-reminders.sent", sent=written)
    return written


def _pool() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="expiry-reminders")
    return _executor


async def run_forever(tell: Callable[[dict], bool], interval_seconds: float = INTERVAL_SECONDS) -> None:
    """The web process's reminder loop: :func:`sweep_once` every ``interval_seconds`` on a thread of its
    own. Survives any error; ends only when cancelled."""
    from app.core import one_at_a_time
    from app.core.safe_log import safe_event
    loop = asyncio.get_running_loop()
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            # One process of the deployment at a time (app/core/one_at_a_time.py).
            await loop.run_in_executor(_pool(), one_at_a_time.run_alone, one_at_a_time.EXPIRY_REMINDERS, sweep_once,
                                       tell)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            safe_event("expiry-reminders.loop.failed", e)
