"""What a vault stored of addresses before it was told to keep none (KEEP_NO_ADDRESSES, app/core/addresses.py), and
the record of the switch itself.

The record. ``record`` runs once at each start of the web process, under the start's turn: the row ``address_keeping``
of system_settings says whether the vault keeps addresses, since when, and, while it keeps none, how far what was
stored before has gone. A start that changes it writes one Activity row (``address_keeping_changed``). A vault that
never turned the switch on has no such row.

What was stored goes with the pruner's passes (app/core/retention.py, every 15 minutes as shipped), in two jobs:

- run_stored (``stored_addresses``): what is no record: the address beside a session, a sign-in under way and an
  anonymous upload; an identity provider's token that names one, kept with a session for signing out there too; counts
  and locks kept under an address, in the database and in the cache; the cache's copy on its disk, over only once the
  cache's own account shows one that was begun after that and ended well (``_cache_copies``); the words of a notice; a
  saved search's address; a detection marked expected by its address (the entry goes: it could match nothing again).
- run_recorded (``recorded_addresses``): the security alerts and the failed sign-ins kept in full, and the audit log.
  The hold switch stops it, and so does what stops every deletion of records: a restore of a backup until it is
  accepted and for some days after, and a chain of the audit log that does not check out (``_held_back``). A row that a
  legal hold or a compliance case keeps stays as it is until it is let go.
  The audit log's addresses are taken out by a removal of recorded values (app/core/audit_value_removal.py) that this
  job asks for in the server's name: of addresses only, sealed in the audit log's chain like any other, and without
  the waiting time an administrator's has, because .env asks for it and not an account. It begins once the hour it was
  asked in is sealed, so it is done within about two hours and a half where nothing is held. The record names it, and
  each change of the switch begins the record anew: only a removal asked for since the switch was last turned on
  counts. Before "gone" is said the log is looked through for one address left, and a new removal asked for when there
  is one: another process of the vault may have run on with the old .env for a while. It may still do so afterwards, and
  write rarely: so once a day the events written since the last look are looked at (``_written_after_gone``), and where
  one holds an address "gone" is taken back and all of this goes on. Such a process follows the recording levels while
  it runs, so its events often hold none and only its sessions, counts and failed sign-ins do: each look asks these too
  (``_written_beside``).

Each ends with PostgreSQL's own statistics on its tables (``_statistics``): a sample of the values of a column, and of
an index over a part of one, which the server keeps apart from the rows and which would name addresses that are gone
from them.

The files of the log pull are cleaned when they are opened (app/services/log_sink.py). ``status`` says how far it is,
for the Settings page and the start's lines: done, or what it waits for. What none of this reaches is in
docs/guides/hardening.md: copies of the database made before, its write-ahead log until it is written over, the output
a container kept, a proxy, the host.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from app.core import addresses
from app.core.address_text import holds_address, value_without_addresses, without_addresses
from app.core.cache_names import ours

RECORD_KEY = "address_keeping"
CHANGED_ACTION = "address_keeping_changed"
KEPT, NONE_KEPT = "addresses kept", "no addresses kept"
# The notices whose words named the address a sign-in came from.
NOTICE_TYPES = ("temp_login", "second_factor_recovery_used")

HELD = "the hold switch is on"
# Why nothing recorded is changed, the hold switch apart (_held_back). The words of a restore not finished and of a
# chain that stopped say what whoever runs the vault has to do.
RESTORE_OPEN = ("{step}: a restore of a backup is not finished, and nothing recorded is deleted or changed until it "
                "is, and for {days} days after")
RESTORED = "in the days after a restore nothing recorded is deleted or changed"
CHAIN_STOPPED = ("the audit log's integrity chain does not check out ({kind}); the integrity status on the Activity "
                 "page says what to do")
# Events that hold an address and that no removal reaches (_unreached); the hardening guide has each case.
DATED_AHEAD = ("{rows} events of the activity log dated ahead, the latest {latest} UTC: each goes once its time has "
               "come, and the hardening guide says what to do where that is far off")
UNDATED = "{rows} events of the activity log with no time: the hardening guide says what to do"
# From the second such entry on (_ask_for_a_removal), in Settings and in the log. Never at a start: that may be the one
# it asks for.
OLD_SETTINGS = ("An entry written since this was turned on, at {at} UTC, holds an address, so a part of this vault "
                "still runs with the old settings (.env). Restart all of it (python dockvault.py restart), if you "
                "have not done so since then.")
AUDIT_WAITS = "the audit log's addresses are being taken out"
LOOK_NOT_ENDED = "the last look through the activity log for one left did not end in its time, and is tried again"
STORED_WAITS = "sessions, counts and notices are being gone through"
STATISTICS_WAIT = "the database's statistics on the values that were taken out are being made again"
CACHE_AWAY = "the cache cannot be reached"
CACHE_UNDER_WAY = "a sign-in or a download begun before is still in the cache, for ten minutes at most"
CACHE_WRITES = "the cache is writing its copy on the disk again"
CACHE_FAILED = "the cache could not write its copy on the disk again, and its own log says why"
# Said once in the log, and in Settings from then on: the vault cannot see to this.
CACHE_UNSEEN = ("The cache server (Redis) does not let this vault see or renew what it keeps beside its keys: a copy "
                "on its disk, and a list of slow commands. Those from before may still name addresses. Whoever runs "
                "that server can have the copy written again (BGSAVE, and BGREWRITEAOF where appendonly is on) "
                "and empty the list (SLOWLOG RESET)")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(at: Optional[datetime]) -> Optional[str]:
    return at.isoformat(timespec="seconds") + "Z" if at else None


# --------------------------------------------------------------------------- the record of the switch

def recorded(db) -> Optional[dict]:
    """The record, or None in a vault that has none (it never kept no addresses)."""
    from app.core.models import SystemSetting
    row = db.get(SystemSetting, RECORD_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) else None


def record(db, *, new_database: bool, now: Optional[datetime] = None) -> Optional[tuple]:
    """Record whether this start's vault keeps addresses. (before, after) when the last start's did otherwise, with one
    Activity row in the same transaction; else None. In a ``new_database`` there is nothing to take out. Commits."""
    from app.core import settings_store
    before = recorded(db)
    keeps = addresses.keeps_addresses()
    if (before is None and keeps) or (before is not None and bool(before.get("keeps")) is keeps):
        return None
    now = now or _utcnow()
    value = {"keeps": keeps, "since": _iso(now)}
    if before is not None and before.get("removal"):
        value["removal"] = True                   # a removal of ours stands in the audit log's chain: for good
    if not keeps:
        value["waits"] = []
        if new_database and before is None:       # nothing was stored before: nothing to do, or to say
            value.update(stored=True, cleared_at=_iso(now), fresh=True)
    settings_store.write(db, RECORD_KEY, value)
    if before is None and new_database:
        db.commit()
        return None
    from app.services.audit_logger import AuditLogger
    words = (NONE_KEPT, KEPT) if keeps else (KEPT, NONE_KEPT)
    db.add(AuditLogger(db).build_row(action=CHANGED_ACTION, status="success", user=None, resource_type="deployment",
                                     details={"old": words[0], "new": words[1]}))
    db.commit()
    return words


def _note(db, **changes) -> None:
    """Change the record in ``db``'s transaction; only while it says that no address is kept."""
    from app.core import settings_store
    value = recorded(db)
    if value is None or value.get("keeps"):
        return
    new = {**value, **changes}
    if new != value:
        settings_store.write(db, RECORD_KEY, new)


def _held_back() -> Optional[dict]:
    """What keeps the pruner from changing anything recorded, as retention.chain_holds takes it: {"restore": what
    finishes one that is not, "days": how long it then goes on}, {"until": the end of the days after a restore},
    {"stopped": why the audit log's chain, which this process could not read through, does not check out} or
    {"hold": True}; {} when nothing does, None when this process has not read the chain and cannot tell."""
    from app.core import audit_chain_honour as honour
    from app.core import audit_integrity, retention, setting_changes, settings_registry
    st = audit_integrity.state()
    if st.restore_mark() is not None:
        return {"restore": st.restore_step(), "days": int(settings_registry.resolve(setting_changes.DELAY_KEY))}
    stopped = st.stopped.kind if st.stopped is not None else st.read_stopped
    if stopped and not st.view_read:
        return {"stopped": stopped}
    try:
        until, state = st.trusted(lambda view: (st.grace_until(), honour.honoured_state(
            view, st.known_record(), st.clock()) if view.newest_policy() is not None else {}))
    except Exception:  # noqa: BLE001 -- ViewUnread as well: what cannot be read is no answer, and the page says that
        return None
    if until is not None:
        return {"until": _iso(until)}
    return {"hold": True} if (state.get(retention.HOLD_KEY) or {}).get("value") else {}


def _note_what_holds(p) -> None:
    """Keep in the record what _held_back says, for a process that has not read the chain yet: the next start, before it
    has, and the administration on demand. A restore not finished is not kept there: its mark is a file, which each
    process reads for itself."""
    held = _held_back()
    if held is None or addresses.keeps_addresses():
        return
    held = {} if "restore" in held else held
    with p.transaction() as db:
        if ((recorded(db) or {}).get("held") or {}) != held:
            _note(db, held=held)


def _held_now(value: dict) -> Optional[dict]:
    """_held_back, or what the record ``value`` says of it while this process cannot tell."""
    held = _held_back()
    if held is None:
        held = value.get("held")
        if held and held.get("until") and held["until"] <= _iso(_utcnow()):
            held = None
    return held


def _why_held(held: Optional[dict]) -> Optional[dict]:
    """{"why": the reason in words, "until": when it ends at the earliest, or None} of _held_back's answer; None when it
    names none, or the hold switch, which has words of its own."""
    held = held or {}
    if held.get("restore"):
        why = RESTORE_OPEN.format(step=held["restore"], days=held["days"])
    elif held.get("stopped"):
        why = CHAIN_STOPPED.format(kind=held["stopped"])
    elif held.get("until"):
        why = RESTORED
    else:
        return None
    return {"why": why, "until": held.get("until")}


def status(db) -> dict:
    """{"kept": bool} for the Settings page; and in a vault that keeps none: ``since``, ``fresh`` (it never kept any),
    ``cleared_at`` (None until what was stored before is gone), ``held`` (why nothing recorded changes now and until
    when, _why_held, or None), ``waits`` (what it still waits for besides, in words), ``soon`` (nothing holds it up: it
    is done within a day), ``old_settings`` (that a part of the vault still writes addresses, in words, or None) and
    ``beyond`` (what is left to whoever runs the cache, in words, or None)."""
    if addresses.keeps_addresses():
        return {"kept": True}
    value = recorded(db) or {}
    held, waits, soon = None, [], False
    if not value.get("cleared_at"):
        from app.core import retention
        back = _held_now(value)
        held = _why_held(back)
        waits = [str(w) for w in value.get("waits") or []]
        if held:                                  # the job that says what it waits for does not run meanwhile
            waits = [] if value.get("stored") else [(value.get("cache") or {}).get("waits") or STORED_WAITS]
        if retention.hold_in_force() or (back or {}).get("hold"):
            waits = [HELD] + [w for w in waits if w != HELD]
        soon = back is not None and not held and not waits
    return {"kept": False, "since": value.get("since"), "fresh": bool(value.get("fresh")),
            "cleared_at": value.get("cleared_at"), "held": held, "waits": waits, "soon": soon,
            "old_settings": None if value.get("cleared_at") else _old_settings(value),
            "beyond": CACHE_UNSEEN + "." if (value.get("cache") or {}).get("unseen") else None}


def _old_settings(value: dict) -> Optional[str]:
    """What the record ``value`` says of a part of the vault that still writes addresses, or None. One such entry may be
    of the moment the vault was restarted in."""
    if int(value.get("again") or 0) < 2:
        return None
    return OLD_SETTINGS.format(at=str(value.get("again_at"))[:16].replace("T", " "))


def first_to_tell(p) -> bool:
    """Whether the administrators are still to be told that a removal the server asked for by itself is complete: of
    the first since the switch went on, however many it asks for."""
    with p.transaction() as db:
        value = recorded(db)
        if value is None or value.get("keeps"):
            return True
        _note(db, told=True)
        return not value.get("told")


def start_line(state: dict) -> Optional[str]:
    """What a start says of ``status``."""
    if state.get("kept", True):
        return None
    if state.get("fresh"):
        return "KEEP_NO_ADDRESSES is on: this vault keeps no addresses."
    if state.get("cleared_at"):
        return (f"KEEP_NO_ADDRESSES is on: this vault keeps no addresses. Those it stored before are gone since "
                f"{state['cleared_at']}.")
    held, waits = state.get("held"), "; ".join(state.get("waits") or [])
    line = "KEEP_NO_ADDRESSES is on: this vault keeps no addresses. Those it stored before are being taken out"
    if waits:
        line += f" (waiting: {waits})"
    elif state.get("soon"):
        line += ", within a day"
    if held:
        until = f" until {held['until']} at the earliest" if held["until"] else ""
        return (f"{line}. Those in the activity log, the security alerts and the failed sign-ins wait{until}: "
                f"{held['why']}.")
    return line + ("." if waits else "; a line here and the Settings page say when.")


# --------------------------------------------------------------------------- the pieces

def _in_batches(p, model, conditions, change) -> int:
    """``change(db, rows)`` on the rows of ``model`` meeting ``conditions``, one batch a transaction, with the pass's
    record of how many. Rows another transaction holds are left to the next pass."""
    from app.core.retention import JobResult
    key = model.__mapper__.primary_key[0]
    done = 0
    while p.time_left() and not p.held_now():
        with p.transaction() as db:
            rows = db.query(model).filter(*conditions).order_by(key).limit(p.batch_rows).with_for_update(
                skip_locked=True).all()
            change(db, rows)
            p.record(db, JobResult(cleared=len(rows)), model.__tablename__)
        done += len(rows)
        if len(rows) < p.batch_rows:
            break
    return done


def _empty(name: str, value=None):
    def change(_db, rows):
        for row in rows:
            setattr(row, name, value)
    return change


def _dropped(p, model, name: str, conditions=()) -> int:
    """Delete the rows of ``model`` whose text ``name`` holds an address: counts kept under one. The text is read here
    and not in the database, which cannot tell an address from a stand-in."""
    from app.core.retention import JobResult
    key, column = model.__mapper__.primary_key[0], getattr(model, name)
    with p.transaction() as db:
        found = [k for k, text in db.query(key, column).filter(*conditions).yield_per(1000) if holds_address(text)]
    for start in range(0, len(found), p.batch_rows):
        with p.transaction() as db:
            gone = db.query(model).filter(key.in_(found[start:start + p.batch_rows])).delete(synchronize_session=False)
            p.record(db, JobResult(deleted=gone), model.__tablename__)
    return len(found)


def _notice(row) -> None:
    said = without_addresses(row.body or "", "\0")
    row.body = said.replace(" from \0", "").replace("\0", "an address not kept")


def _notices(p) -> int:
    from app.core.models import Notification as N
    from app.core.retention import JobResult
    with p.transaction() as db:
        found = [k for k, body in db.query(N.id, N.body).filter(N.type.in_(NOTICE_TYPES), N.body.like("% from %"))
                 .yield_per(1000) if holds_address(body)]
    for start in range(0, len(found), p.batch_rows):
        with p.transaction() as db:
            rows = db.query(N).filter(N.id.in_(found[start:start + p.batch_rows])).all()
            for row in rows:
                _notice(row)
            p.record(db, JobResult(cleared=len(rows)), N.__tablename__)
    return len(found)


def _searches_and_expected(p) -> int:
    """The address in a saved search, and the entries of expected detections that name one."""
    from app.core.models import ActivitySavedSearch, TripwireExpected
    from app.core.retention import JobResult
    done = 0
    with p.transaction() as db:
        for row in db.query(ActivitySavedSearch).all():
            if isinstance(row.filters, dict) and "ip" in row.filters:
                row.filters = {k: v for k, v in row.filters.items() if k != "ip"}
                done += 1
        p.record(db, JobResult(cleared=done), ActivitySavedSearch.__tablename__)
    with p.transaction() as db:
        gone = [row for row in db.query(TripwireExpected).all()
                if isinstance(row.match, dict) and "client_ip" in row.match]
        for row in gone:
            db.delete(row)
        p.record(db, JobResult(deleted=len(gone)), TripwireExpected.__tablename__)
    return done + len(gone)


def _token(sealed) -> tuple:
    """(whether the vault can open an identity provider's token it keeps ``sealed``, whether it is to go: it names an
    address, or cannot be opened)."""
    from app.core.security import SecretPurpose, decrypt_secret_strict
    from app.services.sso_sign_in import hint_to_keep
    try:
        hint = decrypt_secret_strict(_text(sealed), SecretPurpose.SSO_ID_TOKEN)
    except Exception:  # noqa: BLE001
        return False, True
    return True, hint_to_keep(hint) != hint


def _provider_tokens(p) -> int:
    """An identity provider's token kept with a session for signing out there too, where it names an address: the mark
    that there was one takes its place (app/services/sso_sign_in.py hint_to_keep). One the vault cannot open goes: it
    could not be sent either."""
    from app.core.models import SsoSession as S
    from app.core.retention import JobResult
    from app.core.security import encrypt_secret
    from app.services.sso_sign_in import NO_HINT
    found = {}
    with p.transaction() as db:
        for key, sealed in db.query(S.session_id, S.id_token_enc).filter(S.id_token_enc.isnot(None)).yield_per(1000):
            opened, names_one = _token(sealed)
            if names_one:
                found[key] = (sealed, encrypt_secret(NO_HINT) if opened else None)
    keys = sorted(found, key=str)
    for start in range(0, len(keys), p.batch_rows):
        with p.transaction() as db:
            # A session that ended or was renewed since has given its token up: only what was read is replaced.
            done = sum(db.query(S).filter(S.session_id == key, S.id_token_enc == found[key][0]).update(
                {S.id_token_enc: found[key][1]}, synchronize_session=False) for key in keys[start:start + p.batch_rows])
            p.record(db, JobResult(cleared=done), S.__tablename__)
    return len(keys)


def _cache(redis) -> int:
    """Delete the cache's counts kept under an address: a key named after one, and a field of a link's wrong answers;
    and an identity provider's token that names one and waits for a sign-in's second step, which would put it into the
    database. The vault's own keys only: a cache may serve other programs too."""
    from app.core.sso_state import LOGOUT_HINT_PREFIX
    gone = 0
    for raw in redis.scan_iter(count=500):
        name = _text(raw)
        if not ours(name):
            continue
        waiting = redis.get(raw) if name.startswith(LOGOUT_HINT_PREFIX) else None
        if holds_address(name) or (waiting and _token(waiting)[1]):
            gone += int(redis.delete(raw) or 0)
    for raw in redis.scan_iter(count=500, _type="HASH"):
        fields = [f for f in redis.hkeys(raw) if holds_address(_text(f))] if ours(_text(raw)) else []
        if fields:
            gone += int(redis.hdel(raw, *fields) or 0)
    return gone


# A sign-in or a download begun before the switch has the address in its value, not in its name, and ends within this.
_UNDER_WAY_SECONDS = 600


def _under_way(redis) -> bool:
    """Whether a value among the vault's own keys names an address. None that was begun since the switch does."""
    for raw in redis.scan_iter(count=500, _type="STRING"):
        if ours(_text(raw)) and holds_address(_text(redis.get(raw) or "")):
            return True
    return False


class _Unseen(Exception):
    """The cache's server does not answer this: a server of the operator's own whose account for the vault may not ask,
    or a hosted one without the command."""


_REFUSED = ("unknown command", "not allowed", "not permitted", "not supported", "no permissions", "disabled")


def _ask(question):
    from redis.exceptions import NoPermissionError, ResponseError
    try:
        return question()
    except ResponseError as exc:
        if isinstance(exc, NoPermissionError) or any(words in str(exc).lower() for words in _REFUSED):
            raise _Unseen from exc
        raise


# How long one pass waits for the cache to write a copy, and how long between two looks: a large one goes on by itself.
_COPY_SECONDS, _COPY_PAUSE_SECONDS = 10, 0.5
# What INFO says of each copy: whether its last writing ended well, and when the last good one ended (it does not say
# that of the appendonly file's).
_COPIES = {"rewrite": ("aof_last_bgrewrite_status", None), "save": ("rdb_last_bgsave_status", "rdb_last_save_time")}


def _cache_copies(redis, begun: dict) -> Optional[str]:
    """Have the cache write its copy on the disk again, where it keeps one: until then it holds the keys _cache deleted.
    None once INFO shows of each copy one that was begun after the deletion, by this function, and ended well; else what
    it waits for, in words. ``begun`` says which were begun, in which run of the server, and is changed here: a copy
    that takes long is looked at again by the next pass."""
    from redis.exceptions import ResponseError
    asked = {}
    for name in ("save", "appendonly"):
        asked.update({_text(k): _text(v) for k, v in (_ask(lambda: redis.config_get(name)) or {}).items()})
    if not {"save", "appendonly"} <= set(asked):
        raise _Unseen
    wanted = {"rewrite": asked["appendonly"] == "yes", "save": bool(asked["save"])}
    ends = time.monotonic() + _COPY_SECONDS
    for kind in [k for k, on in wanted.items() if on]:
        how, when = _COPIES[kind]
        while True:
            now = _ask(lambda: redis.info())
            if not {"run_id", how, "rdb_bgsave_in_progress", "aof_rewrite_in_progress"} <= set(now):
                raise _Unseen
            if begun.get("run") != now["run_id"]:         # started again: what was begun in the run before broke off
                begun.clear()
                begun["run"] = now["run_id"]
            if not any(int(now.get(k) or 0) for k in ("rdb_bgsave_in_progress", "aof_rewrite_in_progress",
                                                      "aof_rewrite_scheduled")):
                if kind in begun and now[how] != "ok":
                    del begun[kind]
                    return CACHE_FAILED
                if kind in begun and (when is None or now.get(when) != begun[kind]):
                    break
                # Not begun yet; or no good one ended since: one that was stopped, or that took less than the second
                # in which the one before it ended.
                begun[kind] = now.get(when)
                try:
                    _ask(lambda: redis.bgrewriteaof() if kind == "rewrite" else redis.bgsave(schedule=False))
                except ResponseError as exc:
                    del begun[kind]
                    if not any(words in str(exc).lower() for words in ("in progress", "right now")):
                        return CACHE_FAILED
            if time.monotonic() >= ends:
                return CACHE_WRITES
            time.sleep(_COPY_PAUSE_SECONDS)
    return None


_SLOW_COMMANDS = 100_000                           # all of them: a server keeps 128 unless it is told otherwise


def _slow_commands(redis) -> None:
    """Empty the server's list of slow commands where one of them names an address. The list is the whole server's: its
    other programs lose theirs with it."""
    if any(holds_address(_text(entry.get("command"))) for entry in _ask(lambda: redis.slowlog_get(_SLOW_COMMANDS))):
        _ask(lambda: redis.slowlog_reset())


def _text(value) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _cache_cleared(p) -> Optional[str]:
    """Take the addresses out of the cache: its keys, its copy on the disk and its list of slow commands. None when that
    is over, else what it waits for, in words. Where the server does not answer, that is not waited for: it is said
    once (CACHE_UNSEEN), here and in ``status``."""
    from app.core import retention
    with p.transaction() as db:
        value = recorded(db) or {}
    before = value.get("cache") or {}
    begun, unseen, waits = dict(before.get("begun") or {}), False, None
    try:
        from app.core.database import redis_client
        if _cache(redis_client):
            begun = {}
        since = datetime.fromisoformat(str(value["since"]).rstrip("Z"))
        if (p.now - since).total_seconds() < _UNDER_WAY_SECONDS and _under_way(redis_client):
            waits = CACHE_UNDER_WAY
        else:
            for step in (lambda: _cache_copies(redis_client, begun), lambda: _slow_commands(redis_client)):
                try:
                    waits = step() or waits
                except _Unseen:
                    unseen = True
        if waits == CACHE_FAILED:
            retention._say(f"Warning: {CACHE_FAILED}; the next pass tries again")
    except Exception as exc:  # noqa: BLE001 -- asked again by the next pass
        retention._say(f"Warning: the cache's counts under an address could not be cleared ({type(exc).__name__}); "
                       "the next pass tries again")
        waits = CACHE_AWAY
    if unseen and not before.get("unseen"):
        retention._say(f"Warning: KEEP_NO_ADDRESSES: {CACHE_UNSEEN}")
    with p.transaction() as db:
        _note(db, cache={k: v for k, v in (("waits", waits), ("begun", begun), ("unseen", unseen)) if v})
    return waits


# The columns the two jobs empty that PostgreSQL samples (it does so with JSONB, audit_logs.recorded, and not with
# JSON), and whether any address still in a sample is one left behind: a person's own words may name one, and a sealed
# or packed value says nothing.
_SAMPLED_STORED = {"active_sessions": {"ip_address": True}, "receiver_upload_sessions": {"client_ip": True},
                   "pending_logins": {"client_ip": True}, "sign_in_lockouts": {"source": True},
                   "sign_in_phantoms": {"key": True}, "rate_limit_records": {"identifier": True},
                   "notifications": {"body": False}, "sso_sessions": {"id_token_enc": False}}
_SAMPLED_RECORDED = {"security_alerts": {"ip_address": True, "message": True}, "security_records": {"address": True},
                     "audit_logs": {"ip_address": True, "recorded": True}, "audit_archive_blocks": {"payload": False}}
_ANALYZE_SECONDS, _ANALYZE_LOCK_SECONDS = 300, 2
# Dropping a column's sample needs the table for itself for a moment. While that is waited for, everybody who asks for
# the table after it waits too, sign-ins included: so it waits this long only, and a few times with a pause between.
_LOCK_MS, _LOCK_TRIES, _LOCK_PAUSE_SECONDS = 150, 4, 0.5


def _pgcode(exc) -> Optional[str]:
    return getattr(getattr(exc, "orig", None), "pgcode", None)


def _lock_not_had(exc) -> bool:
    return _pgcode(exc) == "55P03"                                                 # lock_timeout ran out


def _statistics(p, tables) -> bool:
    """Make PostgreSQL's statistics on ``tables`` ({table: {column: whether an address in its sample is one left}})
    again from the rows as they are now. It takes no sample of a table with no rows and keeps the one it had: there,
    and where one still names an address, the column's is dropped by giving the column the type it has, which writes no
    row. An index with a sample of its own that names one is built again (_indexes_made_again). False when it could not
    be done now: the next pass tries again. It ends at the first table that stays busy: whoever holds it (a backup)
    holds the others as well."""
    from sqlalchemy import text
    done = True
    for table, columns in tables.items():
        try:
            with p.transaction() as db:
                if db.get_bind().dialect.name != "postgresql":
                    return True
                db.execute(text(f"SET LOCAL statement_timeout = {_ANALYZE_SECONDS * 1000}"))
                db.execute(text(f"SET LOCAL lock_timeout = {_ANALYZE_LOCK_SECONDS * 1000}"))
                db.execute(text(f"ANALYZE {table}"))
            for column in _still_sampled(p, table, columns):
                _sample_dropped(p, table, column)
            done = _indexes_made_again(p, table) and done
        except Exception as exc:  # noqa: BLE001 -- asked again by the next pass
            from app.core import retention
            busy = _lock_not_had(exc)
            retention._say(f"Warning: the database's statistics on {table} could not be made again "
                           f"({'somebody uses the table for long, a backup perhaps' if busy else type(exc).__name__}); "
                           "the next pass tries again")
            done = False
            if busy:
                break
    return done


def _sample_dropped(p, table, column) -> None:
    """Drop PostgreSQL's sample of ``column``: the column is given the type it has. That also puts back how the server
    stores the type's values, which is set again where it was chosen (the packed audit blocks, stored without a
    second compression). A table that stays busy raises."""
    from sqlalchemy import text
    for turn in range(1, _LOCK_TRIES + 1):
        try:
            with p.transaction() as db:
                db.execute(text(f"SET LOCAL lock_timeout = {_LOCK_MS}"))
                asked = text("SELECT format_type(atttypid, atttypmod), CASE attstorage WHEN 'e' THEN 'EXTERNAL' WHEN "
                             "'m' THEN 'MAIN' WHEN 'x' THEN 'EXTENDED' ELSE 'PLAIN' END FROM pg_attribute "
                             "WHERE attrelid = to_regclass(:t) AND attname = :c")
                kind, stored = db.execute(asked, {"t": table, "c": column}).one()
                db.execute(text(f"ALTER TABLE {table} ALTER COLUMN {column} TYPE {kind}"))
                if db.execute(asked, {"t": table, "c": column}).one()[1] != stored:
                    db.execute(text(f"ALTER TABLE {table} ALTER COLUMN {column} SET STORAGE {stored}"))
            return
        except Exception as exc:  # noqa: BLE001 -- raised again but for a lock that may be free in a moment
            if turn == _LOCK_TRIES or not _lock_not_had(exc):
                raise
        time.sleep(_LOCK_PAUSE_SECONDS)


def _still_sampled(p, table, columns) -> List[str]:
    """The ``columns`` of ``table`` whose sample is an old one: any there is while the table has no rows, and one that
    holds an address where none may be left."""
    from sqlalchemy import text
    with p.transaction() as db:
        empty = db.execute(text(f"SELECT 1 FROM {table} LIMIT 1")).first() is None
        samples = db.execute(text(
            "SELECT attname, most_common_vals::text, histogram_bounds::text FROM pg_stats "
            "WHERE schemaname = current_schema() AND tablename = :t"), {"t": table}).all()
    return [name for name, common, bounds in samples if name in columns
            and (empty or (columns[name] and (holds_address(common) or holds_address(bounds))))]


def _indexes_made_again(p, table) -> bool:
    """An index over a part of a column (the address in audit_logs.recorded) has a sample of its own, under its own
    name, and keeps it once no row belongs to it any more: only an index made anew is without. So each of the vault's
    own on ``table`` (app/core/background_maintenance.py STEPS) whose sample names an address is dropped and built
    again beside whoever reads and writes, each in a transaction of its own. A build that broke off, now or before, is
    finished first. False while one is not there as it should be."""
    from sqlalchemy import text
    from app.core import background_maintenance as bm
    todo = []
    with p.transaction() as db:
        engine = db.get_bind().engine
        for step in bm.STEPS:
            if step.kind != bm.CREATE_INDEX or f" ON {table} " not in step.sql:
                continue
            samples = db.execute(text(
                "SELECT most_common_vals::text, histogram_bounds::text FROM pg_stats "
                "WHERE schemaname = current_schema() AND tablename = :i"), {"i": step.name}).all()
            if any(holds_address(sample) for row in samples for sample in row):
                todo.append(bm.rebuild_index(step))
            elif bm.index_state(db, step.name) != "valid":
                todo.append(step)
    made = bm.run_steps(engine, todo) if todo else {}
    return all(outcome in ("present", "built", "rebuilt") for outcome in made.values())


# --------------------------------------------------------------------------- the two jobs

def _done(p, name: str) -> bool:
    """Whether the record says ``name`` is over; True in a vault that keeps addresses, where there is nothing to do."""
    if addresses.keeps_addresses():
        return True
    with p.transaction() as db:
        value = recorded(db)
        return value is None or bool(value.get("keeps")) or bool(value.get(name))


def run_stored(p):
    """The pruner's ``stored_addresses`` job: nothing in a vault that keeps addresses, or once it is over."""
    from app.core import models as m
    from app.core.retention import JobResult
    from app.core.sign_in_lockout import ACCOUNT_WIDE
    result = JobResult()
    if not _done(p, "cleared_at"):
        _note_what_holds(p)
    if _done(p, "stored"):
        return result
    result.cleared += _in_batches(p, m.ActiveSession, [m.ActiveSession.ip_address != ""], _empty("ip_address", ""))
    result.cleared += _in_batches(p, m.ReceiverUploadSession, [m.ReceiverUploadSession.client_ip.isnot(None)],
                                  _empty("client_ip"))
    result.cleared += _in_batches(p, m.PendingLogin, [m.PendingLogin.client_ip.isnot(None)], _empty("client_ip"))
    lockouts = m.SignInLockout
    result.deleted += _dropped(p, lockouts, "source", [lockouts.source != ACCOUNT_WIDE])
    result.deleted += _dropped(p, m.SignInPhantom, "key")
    result.deleted += _dropped(p, m.RateLimitRecord, "identifier")
    result.cleared += _notices(p)
    result.cleared += _searches_and_expected(p)
    cache_waits = _cache_cleared(p)
    result.cleared += _provider_tokens(p)         # after the cache, from where one may have come a moment before
    if not cache_waits:
        with p.transaction() as db:
            over = not _left(db, _STORED)
        if over and _statistics(p, _SAMPLED_STORED):
            with p.transaction() as db:
                _note(db, stored=True)
    return result


def _with_one(db, conditions=()) -> list:
    """The ids of the security alerts that hold an address: in their column, their words or their details."""
    from app.core.models import SecurityAlert as A
    return [k for k, address, message, details
            in db.query(A.id, A.ip_address, A.message, A.details).filter(*conditions).yield_per(1000)
            if address or holds_address(message) or value_without_addresses(details) != details]


def _alerts(p) -> int:
    from app.core import retention
    from app.core.models import SecurityAlert as A
    from app.core.security_records import ADDRESS_TOKEN
    may = retention.deletable(A, p.now)
    with p.transaction() as db:
        found = _with_one(db, may)
    for start in range(0, len(found), p.batch_rows):
        if p.held_now():
            break
        with p.transaction() as db:
            rows = db.query(A).filter(A.id.in_(found[start:start + p.batch_rows]), *may).all()
            for row in rows:
                row.message = without_addresses(row.message or "", ADDRESS_TOKEN)
                row.details = value_without_addresses(row.details)
                row.ip_address = None
            p.record(db, retention.JobResult(cleared=len(rows)), A.__tablename__)
    return len(found)


def run_recorded(p):
    """The pruner's ``recorded_addresses`` job, which the hold switch stops: nothing in a vault that keeps addresses,
    and once it is over a look once a day. Says when everything stored before is gone."""
    from app.core import retention
    from app.core.models import SecurityRecord
    result, found = retention.JobResult(), None
    if _done(p, "cleared_at"):
        found = _written_after_gone(p)
        if found is None:
            return result
    result.cleared += _alerts(p)
    result.cleared += _in_batches(p, SecurityRecord, retention.deletable(
        SecurityRecord, p.now, SecurityRecord.address.isnot(None)), _empty("address"))
    audit = _audit_log(p, found)
    with p.transaction() as db:
        value = recorded(db) or {}
        waits = [] if value.get("stored") else [(value.get("cache") or {}).get("waits") or STORED_WAITS]
        waits += [f"{n} {words}" for n, words, _ in _left(db, _RECORDED)] + _alerts_left(db)
        waits += [audit] if audit else []
    if not waits:
        waits = _audit_rows_left(p)
    if not waits and not _statistics(p, _SAMPLED_RECORDED):
        waits = [STATISTICS_WAIT]
    # Once they are gone no event dated ahead holds one: what is found later was written since, whatever its time.
    over = {"cleared_at": None} if waits else {"cleared_at": _iso(p.now), "looked": _iso(p.now), "ahead": None}
    with p.transaction() as db:
        _note(db, waits=waits, **over)
    if not waits:
        retention._say("KEEP_NO_ADDRESSES: the addresses this vault stored before are gone")
    return result


# The columns looked at again before a job says it is over: (what they are, the model, the column, its empty value, the
# column with the time the row was written).
_STORED = (("sessions", "ActiveSession", "ip_address", "", "started_at"),
           ("uploads under way", "ReceiverUploadSession", "client_ip", None, "created_at"),
           ("sign-ins under way", "PendingLogin", "client_ip", None, "created_at"))
_RECORDED = (("failed sign-ins a hold keeps as they are", "SecurityRecord", "address", None, "at"),)


def _left(db, columns) -> List[tuple]:
    """(how many rows still hold an address, what they are, the time of the newest) for each of ``columns`` with one."""
    from sqlalchemy import func
    from app.core import models
    out = []
    for words, model, name, empty, written in columns:
        column, at = (getattr(getattr(models, model), n) for n in (name, written))
        n, newest = db.query(func.count(), func.max(at)).filter(
            column.isnot(None) if empty is None else column != empty).one()
        if n:
            out.append((n, words, newest))
    return out


def _alerts_left(db) -> List[str]:
    n = len(_with_one(db))
    return [f"{n} security alerts a hold keeps as they are"] if n else []


def _audit_log(p, found: Optional[datetime] = None) -> Optional[str]:
    """Bring the removal of the audit log's addresses forward: ask for it when it was not asked for since the switch
    went on; ``found`` is the time of what _written_after_gone found, which asks for another. What it waits for, in
    words, or None when it is complete."""
    from app.core import audit_integrity as ai
    from app.core import audit_value_removal as removal
    from app.core.models import AuditValueRemoval
    st = ai.state()
    if st.stopped is not None:
        return CHAIN_STOPPED.format(kind=st.stopped.kind)
    if not st.view_read or not st.view.position or st.view.newest_policy() is None:
        return "the audit log's chain is not being sealed"
    with p.transaction() as db:
        value = recorded(db) or {}
        seq = removal.asked_for_no_addresses(st.view, value.get("asked"))
    if seq is None or (found is not None and seq in st.view.finals):
        return _ask_for_a_removal(p, st, found, value.get("ahead"))
    if seq in st.view.finals:
        return None
    with p.transaction() as db:
        row = db.get(AuditValueRemoval, removal.fmt.as_uuid(st.view.requests[seq].get("request")))
        why = row.waiting if row is not None else None
    if why:
        from app.core.compliance_retention import without_numbers
        return f"{AUDIT_WAITS}: {without_numbers(why)}"
    return AUDIT_WAITS


def _ask_for_a_removal(p, st, found: Optional[datetime] = None, ahead: Optional[list] = None) -> str:
    """Ask for a removal of the audit log's addresses unless one stands that is not over, and keep in the record which
    it is, in the transaction of its request seal. While the switch is not in the chain yet nothing is asked: the next
    pass's sealing puts it there. ``found``: the time of the entry for which the look asks, ``ahead``: _dated_ahead as
    it is now. The record counts those that a part of the vault wrote with the old settings; the second says so."""
    from app.core import audit_integrity as ai
    from app.core import audit_value_removal as removal
    from app.core import retention
    warning = None
    with ai.ChainWriter(ai._engine_of(p.session_factory), st) as w:
        value = recorded(w.db) or {}
        seq = removal.asked_for_no_addresses(w.st.view, value.get("asked"))
        if not value.get("keeps", True) and (seq is None or seq in w.st.view.finals):
            asked = removal.request_no_addresses(w)
            if asked is not None:
                changes = {"removal": True, "asked": asked["id"]}
                if found is not None:
                    changes.update(ahead=ahead, stored=False)      # what stands beside the log is gone through again
                    if _written_since(value, found):
                        changes.update(again=int(value.get("again") or 0) + 1, again_at=_iso(found))
                        warning = _old_settings(changes)
                _note(w.db, **changes)
    if warning:
        retention._say(f"Warning: KEEP_NO_ADDRESSES: {warning}")
    return AUDIT_WAITS


def _dated_ahead(db, now: datetime) -> Optional[list]:
    """The first and the last time of the events dated after this hour, whatever they hold, or None."""
    from sqlalchemy import func
    from app.core import audit_value_removal as removal
    from app.core.models import AuditLog as A
    first, last = db.query(func.min(A.timestamp), func.max(A.timestamp)).filter(
        A.timestamp >= removal.scope_end(now)).one()
    return [_iso(first), _iso(last)] if first is not None else None


def _written_since(value: dict, at: datetime) -> bool:
    """Whether an event of ``at`` was written since the switch went on, as far as its time tells: one that the last look
    saw dated ahead, by a clock that was wrong, is an old one whose time has come."""
    ahead = value.get("ahead") or ["~", ""]
    return str(value.get("since") or "") <= _iso(at) and not ahead[0] <= _iso(at) <= ahead[1]


_LOOK_SECONDS = 300                               # as long as an ANALYZE of the same table may take
# How often the events written since are looked at once the addresses are gone, and from how long before the last look
# on: one may reach the database some time after the time it is dated.
_LOOK_EVERY, _LOOK_BACK = timedelta(days=1), timedelta(hours=2)


def _in_time(p, question):
    """What ``question(db)`` returns, in a transaction with the time a look through the audit log may take; None where
    that ran out, which the log then says."""
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError
    from app.core import retention
    try:
        with p.transaction() as db:
            if db.get_bind().dialect.name == "postgresql":
                db.execute(text(f"SET LOCAL statement_timeout = {_LOOK_SECONDS * 1000}"))
            return question(db)
    except DBAPIError as exc:
        if _pgcode(exc) != "57014":                                                # statement_timeout ran out
            raise
        retention._say(f"Warning: KEEP_NO_ADDRESSES: {LOOK_NOT_ENDED}")
        return None


def _audit_rows_left(p) -> List[str]:
    """Look, once nothing else is waited for, whether a row of the audit log holds an address all the same, and ask for
    a new removal when it does. What is waited for, in words."""
    from app.core import audit_integrity as ai
    from app.core import audit_value_removal as removal
    from app.core.audit_rewrite import removal_scope
    st = ai.state()
    with p.transaction() as db:
        value = recorded(db) or {}
    seq = removal.asked_for_no_addresses(st.view, value.get("asked"))
    if seq is None:
        return [AUDIT_WAITS]
    # The details from as far back as _written_after_gone reads them: what that finds, this finds.
    read_to = removal_scope(st.view.requests[seq])[1] - _LOOK_BACK

    def one_left(db):
        left, ahead = removal.address_left(db, st.view, p.now, read_to), _dated_ahead(db, p.now)
        found = left.at or _written_beside(db)
        if found is None:
            _note(db, ahead=ahead)
        return left, found, ahead
    seen = _in_time(p, one_left)
    if seen is None:
        return [LOOK_NOT_ENDED]
    left, found, ahead = seen
    return [_ask_for_a_removal(p, st, found, ahead)] if found is not None else _unreached(left)


def _written_beside(db) -> Optional[datetime]:
    """The time of the newest row outside the audit log that holds an address, or None. Asked only where the passes have
    gone through these and none is held back: so a part of the vault with the old settings wrote it since."""
    from app.core.models import SignInLockout as L
    times = [newest for _, _, newest in _left(db, _STORED + _RECORDED)]
    times += [began for source, began in db.query(L.source, L.window_start).yield_per(1000) if holds_address(source)]
    return max((at for at in times if at is not None), default=None)


def _written_after_gone(p) -> Optional[datetime]:
    """Once a day after "gone": whether an event written since the last look holds an address, or a row beside the log,
    so that a part of the vault still runs with the old settings. Its time, and "gone" is taken back; None when there is
    none, or no look is due. The record keeps when the last one was, so that a restart neither repeats nor forgets
    one."""
    from app.core import audit_integrity as ai
    from app.core import audit_value_removal as removal
    if addresses.keeps_addresses():
        return None
    with p.transaction() as db:
        value = recorded(db) or {}
    last = value.get("looked") or value.get("cleared_at")
    if value.get("keeps", True) or not last:
        return None
    last = datetime.fromisoformat(last.rstrip("Z"))
    if last <= p.now < last + _LOOK_EVERY:
        return None
    # A last look dated after now was made by a clock that was ahead, less than a day of running time ago.
    since = min(last, p.now - _LOOK_EVERY) - _LOOK_BACK

    def one_since(db):
        left = removal.address_left(db, ai.state().view, p.now, since, True)
        found = left.at or left.latest or _written_beside(db)
        _note(db, **({"looked": _iso(p.now)} if found is None else {"cleared_at": None, "fresh": False}))
        return found
    return _in_time(p, one_since)


def _unreached(left) -> List[str]:
    """The events that hold an address and that no removal reaches (audit_value_removal.Left), in words."""
    out = []
    if left.ahead:
        out.append(DATED_AHEAD.format(rows=left.ahead, latest=left.latest.strftime("%Y-%m-%d %H:%M")))
    if left.undated:
        out.append(UNDATED.format(rows=left.undated))
    return out
