"""Changing the personal values of sealed audit rows while the integrity chain stays valid: ``rewrite`` seals.

Two changes rewrite rows:

- a removal of the values recorded under earlier recording levels (app/core/audit_value_removal.py): once a level
  has been tightened, an administrator may ask for the rows written before to keep only what the levels in force
  record (seal reason ``levels``, naming the removal's ``request`` seal);
- keeping full addresses for a number of days only (``audit_ip_full_days``, AUDIT_IP_FULL_DAYS in .env; no limit by
  default): an address recorded in full is shortened to the network it is in once its row is that many days old,
  in a day the archive holds once the whole day is that old (seal reason ``shorten-ip``, the pruner's
  ``audit_ip_shortening`` job). Setting a number, or a smaller one, deletes
  sooner: it waits the reduction delay like any such change (app/core/setting_changes.py).

What a row keeps (reduced()): of each kind of personal data whose level is below full, what a row written at that
level keeps of the values it holds (app/core/audit_privacy.py):

- an address (the ip_address column, and each detail classified as an address): shortened, it goes into
  ``recorded`` as the network it is in (``recorded.ip``, ``recorded.details``); not recorded, it goes, with a
  shortened form already in ``recorded``;
- the browser's description (the user_agent column, and such details), and email addresses in the details: gone;
- a name typed at a failed sign-in (the username of a failed sign-in row with no account and no temporary
  credential, whose name is now no account's, temporary credential's or the server's), and text typed into an
  Activity filter (the details classified so): as a fingerprint, its fingerprint goes into ``recorded``; not
  recorded, it goes, with a fingerprint already there;
- vault, file and folder names (``recorded.names``): as fingerprints, the sealed names go and the fingerprints stay;
  not recorded, both go. A name an earlier release left in a row's details goes too.

Nothing else changes: the stable fields (so the stable root and the ids), the endpoint, the error, the temporary
credential's name, the details of other kinds, and keys nothing classifies. A row that holds nothing above the levels
is not touched, and neither is a row an erase changed.

One transaction per unit, under the chain lock:

- the hours of rows of one UTC day: each hour's rows checked against its seal first (and each row an erase changed
  against that erase's seal); an hour that does not check out is reported and left as it is, and one with rows that
  arrived after its seal within the late window waits for that seal. Its nonces are materialised and its salt
  deleted, then each changed row takes its reduced values and a fresh random nonce, so the commitment root its seal
  kept can no longer be tested against guesses of the old values. The hour's new figures must keep its count, its
  stable root and its ids; one ``rewrite`` seal carries the day's hours;
- an archived day, through the block-rewrite primitive (app/core/audit_archive.py): each part holding a changed row
  written anew and checked as stored, its changed hours' salts dropped and every changed row given a fresh nonce;
  the ``rewrite`` seal, then the day's ``archive`` seal of cause ``rewrite``. A day archived over several passes is
  a unit up to the end of its parts: its later hours, still rows, are reached after it as hours of rows. A day with
  rows of audit_logs in the hours its parts hold is reported (row-in-archived-day) and left as it is.

The units go oldest first. Rows dated before the chain's first hour, which no seal covers, are one unit that does
not check out (row-before-genesis). The shortening reports a unit that does not check out and passes over it; a
removal reports it and waits there, since it must reach every row it covers: rows before the first hour hold it
until they are gone from audit_logs (an acknowledgment of the finding does not release it, since the next pass finds
the rows again). The shortening takes an archived day once the whole day is past its cutoff (the day's blocks are
written once, not once an hour), and passes over a day archived in a later release's block format, which this
release neither checks nor changes; a removal waits at such a day (it cannot complete in this release).

Nothing is rewritten while the hold switch is on (the jobs are held), while a restore is not finished or its grace
runs, or while a rule another part of the app registers holds deletions back (person_erase.register_wait: legal
holds and open cases).
"""
from __future__ import annotations

import functools
import json
import re
import secrets
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from app.core import audit_chain_format as fmt
from app.core import settings_registry as registry

FULL_DAYS_KEY = "audit_ip_full_days"
LEVELS = "levels"
SHORTEN = "shorten-ip"
REASONS = (LEVELS, SHORTEN)
HOUR = timedelta(hours=1)
_PLACEHOLDER = re.compile(r"^erased-[0-9a-f]{8}$")
_UNREADABLE = object()

registry.register(registry.SettingSpec(
    level=registry.ADVANCED, since="0.34.0", step_up=registry.MANAGED_STEP_UP,
    key=FULL_DAYS_KEY, kind="int", default=0, env="audit_ip_full_days", minimum=1, maximum=36500, unlimited=0,
    reduction=registry.LOWER, group="audit_retention", unit="days",
    label="Keep full addresses in audit rows for",
    help="After this, an address recorded in full is shortened to the network it is in (a /24, or a /48 for IPv6); "
         "in a day the archive holds, once the whole day is that old. No limit keeps addresses as they were "
         "recorded."))


def _ap():
    from app.core import audit_privacy
    return audit_privacy


def _ai():
    from app.core import audit_integrity
    return audit_integrity


# --------------------------------------------------------------------------- what a rewritten row keeps

class Context:
    """What reduced() needs besides the row: the usernames of the accounts and the names of the temporary credentials
    that exist now (a failed sign-in for one names it, and keeps its name at every level)."""

    def __init__(self, accounts=(), credentials=()):
        self.accounts = frozenset(accounts)
        self.credentials = frozenset(credentials)

    @classmethod
    def load(cls, db) -> "Context":
        from app.core.models import TemporaryCredential, User
        return cls((u for (u,) in db.query(User.username).all() if u),
                   (c for (c,) in db.query(TemporaryCredential.temp_username).all() if c))


@functools.lru_cache(maxsize=1)
def typed_actions() -> frozenset:
    from app.core import audit_catalog
    return frozenset(a.name for a in audit_catalog.ACTIONS if a.typed_name)


@functools.lru_cache(maxsize=1)
def _system_names() -> frozenset:
    from app.core.credential_changes import HOST_OPERATOR
    return frozenset({HOST_OPERATOR, _ap().SERVER_CONFIGURATION})


def is_typed_name(row: Mapping, ctx: Context) -> bool:
    """Whether the row's username is a name someone typed at a failed sign-in, as far as a stored row can tell: a
    row of a typed-name action with no account and no temporary credential, whose username is now no account's,
    temporary credential's, the server's, or an erase's placeholder."""
    name = row.get("username")
    if not isinstance(name, str) or not name or row.get("action") not in typed_actions():
        return False
    if row.get("user_id") is not None or row.get("temp_credential_id") is not None:
        return False
    return (name not in ctx.accounts and name not in ctx.credentials and name not in _system_names()
            and not _PLACEHOLDER.match(name))


def _load(value):
    """A JSON column as read (its stored text, or already decoded): the value, None for NULL, or _UNREADABLE."""
    if value is None or isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return _UNREADABLE


def _other_form(kind: str, level: str, value):
    """What a value of ``kind`` above ``level`` leaves in ``recorded``: a shortened address, a fingerprint, or None."""
    ap = _ap()
    if kind == ap.ADDRESS and level == ap.SHORTENED and isinstance(value, str):
        return ap.shorten(value)
    if kind == ap.SIGNIN_NAME and level == ap.FINGERPRINT and isinstance(value, str) and value:
        from app.core.audit_fingerprints import SIGNIN, fingerprint
        return fingerprint(SIGNIN, value)
    return None


def _above(levels: Mapping[str, str], kind: Optional[str]) -> Optional[str]:
    """The level ``kind``'s values are brought down to, or None when its level is full (or it is no personal kind)."""
    ap = _ap()
    policy = ap.KIND_POLICY.get(kind) if kind is not None else None
    if policy is None:
        return None
    level = levels.get(policy, ap.FULL)
    return None if level == ap.FULL else level


def _reduce_details(value: dict, levels, moved: dict, prefix: str = "") -> Tuple[dict, bool]:
    """(the details kept, whether any value went): each value of a personal kind above its level taken out, with
    what its level keeps put into ``moved`` (path -> value)."""
    ap = _ap()
    out, changed = {}, False
    for key, v in value.items():
        path = prefix + str(key)
        kind = ap.kind_of(path)
        if kind == ap.NESTED and isinstance(v, dict):
            inner, inner_changed = _reduce_details(v, levels, moved, path + ".")
            out[key] = inner
            changed = changed or inner_changed
            continue
        level = _above(levels, kind)
        if level is None or v is None:
            out[key] = v
            continue
        other = _other_form(kind, level, v)
        if other is not None:
            moved[path] = other
        changed = True
    return out, changed


def details_without_addresses(details: dict) -> dict:
    """``details`` with every value of the kind address taken out, as the removal of recorded addresses leaves them."""
    ap = _ap()
    return _reduce_details(details, {ap.IP: ap.NONE}, {})[0]


def _dump(value) -> Optional[str]:
    return None if value is None else json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def reduced(row: Mapping, levels: Mapping[str, str], ctx: Context) -> Optional[dict]:
    """The committed columns of ``row`` that change when it keeps only what ``levels`` record (kind -> level; a kind
    left out is full), as {column: new value} with the JSON columns as text, or None when nothing changes. ``row``
    is as read: the committed columns (JSON columns as their stored text, or decoded), with ``action``,
    ``temp_credential_id`` and ``user_id``."""
    ap = _ap()
    recorded = _load(row.get("recorded"))
    if recorded is _UNREADABLE or (recorded is not None and not isinstance(recorded, dict)):
        return None                       # a recorded value this release does not read is left as it is
    recorded = dict(recorded or {})
    out: dict = {}
    # The address, the browser's description and a typed name, in their own columns.
    ip_level = _above(levels, ap.ADDRESS)
    if ip_level is not None and row.get("ip_address") is not None:
        out["ip_address"] = None
        other = _other_form(ap.ADDRESS, ip_level, row.get("ip_address"))
        if other is not None and recorded.get("ip") is None:
            recorded["ip"] = other
    if ip_level == ap.NONE and "ip" in recorded:
        del recorded["ip"]
    if _above(levels, ap.AGENT) is not None and row.get("user_agent") is not None:
        out["user_agent"] = None
    name_level = _above(levels, ap.SIGNIN_NAME)
    if name_level is not None and is_typed_name(row, ctx):
        out["username"] = None
        other = _other_form(ap.SIGNIN_NAME, name_level, row.get("username"))
        if other is not None and recorded.get("signin_name") is None:
            recorded["signin_name"] = other
    if name_level == ap.NONE and "signin_name" in recorded:
        del recorded["signin_name"]
    # The details: what is above its level goes, its other form into recorded.details.
    details = _load(row.get("details"))
    moved: dict = {}
    if isinstance(details, dict):
        kept, changed = _reduce_details(details, levels, moved)
        if changed:
            out["details"] = _dump(kept)
    recorded_details = dict(recorded.get("details") or {}) if isinstance(recorded.get("details"), dict) else None
    if recorded_details is not None:
        for path in list(recorded_details):
            if _above(levels, ap.kind_of(path)) == ap.NONE:
                del recorded_details[path]
    if moved:
        recorded_details = dict(recorded_details or {})
        for path, value in moved.items():
            recorded_details.setdefault(path, value)
    if recorded_details is not None:
        if recorded_details:
            recorded["details"] = recorded_details
        else:
            recorded.pop("details", None)
    # Vault, file and folder names: the sealed names go below full, the fingerprints too at none.
    names_level = levels.get(ap.NAMES, ap.FULL)
    names = recorded.get("names")
    if isinstance(names, dict) and names_level != ap.FULL:
        if names_level == ap.NONE:
            del recorded["names"]
        else:
            values = names.get("values")
            if isinstance(values, dict):
                recorded["names"] = dict(names, values={
                    path: ({k: v for k, v in kept.items() if k != "sealed"} if isinstance(kept, dict) else kept)
                    for path, kept in values.items()})
    after = recorded or None
    if not _same(after, _load(row.get("recorded"))):
        out["recorded"] = _dump(after)
    return out or None


def _same(a, b) -> bool:
    """Whether two decoded JSON values are the same value (as the chain encodes them)."""
    if a is None or b is None:
        return a is None and b is None
    try:
        return fmt.canonical_json(a) == fmt.canonical_json(b)
    except Exception:  # noqa: BLE001 -- a value the format cannot canonicalise: compared as Python values
        return a == b


def shortened(row: Mapping) -> Optional[dict]:
    """reduced() for keeping full addresses no longer: the addresses alone brought down to shortened."""
    ap = _ap()
    return reduced(row, {ap.IP: ap.SHORTENED}, Context())


# --------------------------------------------------------------------------- the prefilter

def _key_names(kinds) -> Tuple[set, set]:
    """(the last parts, the whole paths) of every detail key classified as one of ``kinds``."""
    ap = _ap()
    last, whole = set(), set()
    for path, kind in ap.DETAIL_KEYS.items():
        if kind in kinds and not path.endswith(".*"):
            last.add(path.rsplit(".", 1)[-1])
            whole.add(path)
    return last, whole


def prefilter(model, levels: Mapping[str, str]) -> list:
    """Conditions every row reduced() would change meets (more rows meet them: reduced() decides), as one or_(), or
    none when every level is full."""
    from sqlalchemy import Text, and_, cast, or_
    ap = _ap()
    details, recorded = cast(model.details, Text), cast(model.recorded, Text)
    conds = []

    def keys_in(column, names):
        return [column.contains(f'"{n}"') for n in sorted(names)]
    ip, agent, email = levels.get(ap.IP, ap.FULL), levels.get(ap.USER_AGENT, ap.FULL), levels.get(ap.EMAILS, ap.FULL)
    signin, names = levels.get(ap.SIGNIN_NAMES, ap.FULL), levels.get(ap.NAMES, ap.FULL)
    if ip != ap.FULL:
        last, whole = _key_names({ap.ADDRESS})
        conds += [model.ip_address.isnot(None)] + keys_in(details, last)
        if ip == ap.NONE:
            conds += keys_in(recorded, whole | {"ip"})
    if agent != ap.FULL:
        conds += [model.user_agent.isnot(None)] + keys_in(details, _key_names({ap.AGENT})[0])
    if email != ap.FULL:
        conds += keys_in(details, _key_names({ap.EMAIL})[0])
    if signin != ap.FULL:
        last, whole = _key_names({ap.SIGNIN_NAME})
        conds += [and_(model.action.in_(sorted(typed_actions())), model.username.isnot(None),
                       model.user_id.is_(None), model.temp_credential_id.is_(None))] + keys_in(details, last)
        if signin == ap.NONE:
            conds += keys_in(recorded, whole | {"signin_name"})
    if names != ap.FULL:
        conds += keys_in(recorded, {"names"}) + keys_in(details, _key_names({ap.NAME})[0])
    return [or_(*conds)] if conds else []


# --------------------------------------------------------------------------- one unit

class NotRewritten(Exception):
    """A unit that cannot be rewritten now: ``kind`` is a finding (reported), or None (it waits). ``later_format``:
    an archived day of a later release's block format, which this release never changes (not a finding). ``until``
    is the end of the unit (step() sets it); ``rows``, for rows before the chain's first hour, how many hold it."""

    def __init__(self, message: str, kind: Optional[str] = None, *, later_format: bool = False):
        super().__init__(message)
        self.kind = kind
        self.later_format = later_format
        self.until: Optional[datetime] = None
        self.rows: Optional[int] = None


def _write_row(db, row_id, new: dict, nonce: bytes) -> None:
    from sqlalchemy import null
    from app.core.models import AuditLog as A
    values = {A.seal_nonce: nonce}
    for column, value in new.items():
        if column in ("details", "recorded"):
            values[getattr(A, column)] = json.loads(value) if value is not None else null()
        else:
            values[getattr(A, column)] = value
    db.query(A).filter(A.id == row_id).update(values, synchronize_session=False)


def _keeps_stable(fig, root) -> bool:
    return (fig.count, fig.root_s, fig.ids_digest) == (root.count, root.root_s, root.ids_digest) \
        and not fig.missing_nonce


def _took(r: Mapping, want: dict, nonce: bytes) -> bool:
    """Whether the row as read back holds the values written and the nonce."""
    if r["seal_nonce"] != nonce:
        return False
    for column, value in want.items():
        if column in ("details", "recorded"):
            if not _same(_load(r[column]), _load(value)):
                return False
        elif r[column] != value:
            return False
    return True


def rewrite_hour(w, hour: datetime, change: Callable[[dict], Optional[dict]], *, now: datetime,
                 before: datetime, conditions: Sequence = ()) -> Tuple[int, Optional[list]]:
    """Rewrite the rows of the sealed ``hour`` (those before ``before``) that ``change`` changes, in ``w``'s
    transaction: (rows changed, the hour's entry for the rewrite seal), or (0, None) when none changes. ``conditions``
    are the run's (they count the rows before the chain's first hour that hold it). Raises NotRewritten."""
    from sqlalchemy import func
    from app.core import audit_chain_prune as prune_mod
    from app.core.models import AuditLog as A
    ai = _ai()
    db, view = w.db, w.st.view
    held = ai.hour_held(view, w.record, hour)
    if held is not None:
        raise NotRewritten(f"{fmt.hour_text(hour)}'s seal {held} was appended by another writer and waits for the "
                           "host operator")
    entry = view.entry_for(hour)
    if entry is None:
        first = view.first_hour()
        if first is not None and hour < first:
            # Rows dated before the chain began: no seal covers them, so none can bind a rewrite of them (verify
            # reports them, row-before-genesis). They are one unit, up to the chain's first hour.
            n = int(db.query(func.count()).select_from(A).filter(
                *conditions, A.timestamp < first, A.timestamp < before).scalar() or 0)
            nr = NotRewritten(f"audit_logs holds {n} row{'' if n == 1 else 's'} dated before the chain's first hour, "
                              f"{fmt.hour_text(first)}, that this run must reach, and no seal covers "
                              f"{'it' if n == 1 else 'them'}; nothing before it was rewritten", "row-before-genesis")
            nr.until, nr.rows = first, n
            raise nr
        raise NotRewritten(f"{fmt.hour_text(hour)} is not sealed yet")
    root_entry = entry.root
    if root_entry.sealed_at >= now - ai.LATE_WINDOW and int(
            db.query(func.count()).select_from(A).filter(A.timestamp >= hour, A.timestamp < hour + HOUR).scalar()
            or 0) > root_entry.count:
        raise NotRewritten(f"rows arrived in {fmt.hour_text(hour)} after its seal, and the sealer seals them first")
    try:
        root, wr, salt, _c_prev = prune_mod._verify_hour(w, hour)
    except prune_mod.HourNotVerified as nv:
        if nv.kind == "rows-altered":
            raise NotRewritten(f"the rows of {fmt.hour_text(hour)} no longer give its seal; nothing in it was "
                               "rewritten", "rows-altered") from None
        raise NotRewritten(f"an erased row of {fmt.hour_text(hour)} is not what its erase seal says; nothing in it "
                           "was rewritten", nv.kind) from None
    users = dict(db.query(A.id, A.user_id).filter(A.timestamp >= hour, A.timestamp < hour + HOUR).all())
    # A compliance case's rows stay as they are (retention.register_keep_as_is): they are not rewritten.
    from app.core import retention
    clause = retention.kept_as_is(A, now)
    kept = set()
    if clause is not None:
        kept = {i for (i,) in db.query(A.id).filter(A.timestamp >= hour, A.timestamp < hour + HOUR, clause).all()}
    changes = {}
    for r in ai.iter_rows(db, hour, hour + HOUR):
        if r["timestamp"] is None or r["timestamp"] >= before or str(r["id"]) in view.erased_rows or r["id"] in kept:
            continue
        new = change(dict(r, user_id=users.get(r["id"])))
        if new:
            changes[r["id"]] = new
    if not changes:
        return 0, None
    prune_mod._materialise(w, hour, salt, wr)
    db.flush()
    nonces = {}
    for row_id, new in changes.items():
        nonces[row_id] = secrets.token_bytes(16)
        _write_row(db, row_id, new, nonces[row_id])
    db.flush()
    for r in ai.iter_rows(db, hour, hour + HOUR):
        if r["id"] in changes and not _took(r, changes[r["id"]], nonces[r["id"]]):
            raise NotRewritten(f"a row of {fmt.hour_text(hour)} did not take its new values", "unjustified")
    fig = ai.hour_figures(ai.iter_rows(db, hour, hour + HOUR), None)
    if not _keeps_stable(fig, root):
        raise NotRewritten(f"the rewritten rows of {fmt.hour_text(hour)} would change its stable fields or its rows; "
                           "nothing was rewritten", "rows-altered")
    if wr is not None:
        wr.row_ids = fig.ids
    return len(changes), ai.hour_entry(hour, root.seq, fig)


def rewrite_archived_day(w, day, change: Callable[[dict], Optional[dict]], *, now: datetime, before: datetime,
                         kept_out: Optional[dict] = None):
    """Rewrite the archived rows of ``day`` (those before ``before``) that ``change`` changes, in ``w``'s
    transaction, through the block-rewrite primitive: its Rewritten (the rewrite seal's entries and the new parts),
    or None when none changes. ``kept_out[day]``, when given, is set to how many of those rows a compliance case
    keeps as they are (left unchanged). Raises NotRewritten."""
    from app.core import audit_archive as arc
    view = w.st.view
    erased = view.erased_rows
    if kept_out is not None:
        kept_out[day] = 0

    def wanted(row) -> Optional[dict]:
        t = row.get("timestamp")
        if t is None or t >= before or str(row["id"]) in erased:
            return None
        return change(row)

    def pick(rows):
        # A compliance case's rows stay as they are (retention.register_keep_as_is): they are not rewritten.
        found = {}

        def changing():
            for r in rows:
                if wanted(r):
                    found[r["id"]] = r["timestamp"]
                    yield r
        kept = arc.kept_as_is(w.db, changing(), now)
        if kept_out is not None:
            kept_out[day] = kept_out.get(day, 0) + sum(1 for i in found if i in kept)
        return {i: t for i, t in found.items() if i not in kept}

    def transform(row):
        new = wanted(row)
        if new:
            row.update(new)
            row["seal_nonce"] = secrets.token_bytes(16)
        return row
    later = f"{day.isoformat()} is archived in a later release's block format, which this release does not change"
    try:
        rw = arc.rewrite_day(w, day, pick, transform, now)
    except arc.NotVerified as nv:
        if nv.kind == arc.LATER_FORMAT:
            raise NotRewritten(later, later_format=True) from None
        raise NotRewritten(f"{nv}; nothing in {day.isoformat()} was rewritten", nv.kind) from None
    except arc.LaterFormatDay:
        raise NotRewritten(later, later_format=True) from None
    except arc.NotArchivable as why:
        raise NotRewritten(str(why)) from None
    if rw is None:
        return None
    for e in rw.entries:
        root = arc._root(w.db, view, fmt.parse_time_text(e[0]))
        if root is None or (int(e[2]), bytes.fromhex(e[4]), bytes.fromhex(e[6])) != (root.count, root.root_s,
                                                                                        root.ids_digest):
            raise NotRewritten(f"the rewritten rows of {day.isoformat()} would change its stable fields or its rows; "
                               "nothing was rewritten", "rows-altered")
    return rw


def kept_in_archived_day(w, day, change: Callable[[dict], Optional[dict]], *, now: datetime, before: datetime) -> int:
    """How many archived rows of ``day`` (before ``before``) ``change`` would change that a compliance case keeps as
    they are, each part read and checked; nothing written. Raises NotRewritten."""
    from app.core import audit_archive as arc
    view = w.st.view
    entry = view.archives.get(day)
    if entry is None or not entry.parts:
        return 0
    erased = view.erased_rows
    total = 0
    for part in sorted(entry.parts, key=lambda p: p.first_hour):
        try:
            reader = arc.PartReader(w.db, view, day, part)
        except arc.NotVerified as nv:
            raise NotRewritten(f"{nv}; nothing in {day.isoformat()} was read", nv.kind) from None

        def changing():
            for row in reader.rows():
                t = row.get("timestamp")
                if t is not None and t < before and str(row["id"]) not in erased and change(row):
                    yield row
        total += len(arc.kept_as_is(w.db, changing(), now))
        try:
            reader.finish()
        except arc.NotVerified as nv:
            raise NotRewritten(f"{nv}; nothing in {day.isoformat()} was read", nv.kind) from None
    return total


# --------------------------------------------------------------------------- a run over the rows

class Scope:
    """What one run rewrites: the rows before ``before`` (an hour boundary) that ``change`` changes, found among the
    rows ``conditions`` select (a superset); sealed with ``reason``, and for a removal its ``request_seq`` and
    ``through``."""

    def __init__(self, reason: str, before: datetime, change: Callable[[dict], Optional[dict]], conditions: list,
                 *, request_seq: Optional[int] = None, through: Optional[str] = None):
        self.reason, self.before, self.change, self.conditions = reason, before, change, conditions
        self.request_seq, self.through = request_seq, through
        # {day: rows a compliance case keeps as they are}, for each archived day a step reads (rewrite_archived_day).
        self.kept_archived: dict = {}

    def detail(self, policy_seq: int, entries: list, *, final: bool = False) -> dict:
        d = {"reason": self.reason, "policy_seq": policy_seq, "request_seq": self.request_seq, "hours": entries}
        if self.request_seq is not None:
            d.update(through=self.through, final=bool(final))
        return d


CHANGED, CLEAN, FINISHED = "changed", "clean", "finished"


def _next_hot_hours(db, scope: Scope, cursor: datetime, limit: int = 48) -> List[datetime]:
    """The hours of rows the conditions select from ``cursor`` on, within the UTC day of the first such row: each
    transaction reads one day's rows, never the whole table (the first is found in the timestamp's order)."""
    from app.core import audit_archive as arc
    from app.core import audit_chain_prune as prune_mod
    from app.core.models import AuditLog as A
    if not scope.conditions:
        return []
    first = (db.query(A.timestamp).filter(*scope.conditions, A.timestamp >= cursor, A.timestamp < scope.before)
             .order_by(A.timestamp).limit(1).scalar())
    if first is None:
        return []
    start = _ai().hour_floor(first)
    end = min(arc.day_start(start.date()) + timedelta(days=1), scope.before)
    return prune_mod._hours_matching(db, list(scope.conditions) + [A.timestamp >= start], end, limit)


def _span(entry) -> Tuple[datetime, datetime]:
    """(the first hour, the end of the last hour) of an archived day's parts. A day archived over several passes
    holds its later hours as rows until the pass that archives them."""
    return min(p.first_hour for p in entry.parts), max(p.last_hour for p in entry.parts) + HOUR


def _rows_in_parts(db, entry) -> Optional[datetime]:
    """The first hour of an archived day's parts that audit_logs holds rows in, or None."""
    from sqlalchemy import func
    from app.core.models import AuditLog as A
    for part in sorted(entry.parts, key=lambda p: p.first_hour):
        t = db.query(func.min(A.timestamp)).filter(A.timestamp >= part.first_hour,
                                                    A.timestamp < part.last_hour + HOUR).scalar()
        if t is not None:
            return _ai().hour_floor(t)
    return None


def step(p, w, scope: Scope, cursor: datetime) -> tuple:
    """One transaction of a run: (outcome, the new cursor, rows changed, oldest, newest, the unit: "day" for an
    archived day, "hours" for hours of rows, None when FINISHED). The rows and archived parts before ``cursor`` are
    done. An archived day is a unit up to the end of its parts, not of the day: a day archived over several passes
    still holds its later hours as rows, and those are reached after it as hours of rows (a pass that archives them
    meanwhile makes the day a unit again, its earlier parts then holding nothing to change). The earliest of the
    next archived day and the next hours of rows goes next, and a day with rows of audit_logs in the hours its parts
    hold is reported (row-in-archived-day), not rewritten. Hours of rows taken run within one day and never into an
    archived day's parts: a day is archived from its first sealed hour on, so the hours of a day that come before
    its parts are hours before the chain began, which no seal covers: rewrite_hour reports them as one unit
    (row-before-genesis), up to the chain's first hour. Writes a rewrite seal only when it returns CHANGED. Raises
    NotRewritten."""
    from app.core import audit_archive as arc
    view = w.st.view
    newest = view.newest_policy()
    days = []
    for d, e in sorted(view.archives.items()):
        if not e.parts or arc.day_start(d) >= scope.before:
            continue
        first, end = _span(e)
        if end > cursor:
            days.append((d, first, end))
    hot = _next_hot_hours(w.db, scope, cursor)
    if days and (not hot or days[0][1] <= hot[0]):
        day, _first, end = days[0]
        try:
            stray = _rows_in_parts(w.db, view.archives[day])
            if stray is not None:
                # Rows in an archived hour: no legitimate path writes them (the pruner reports them too).
                raise NotRewritten(f"rows of audit_logs are in {fmt.hour_text(stray)}, which is archived; nothing in "
                                   f"{day.isoformat()} was rewritten", "row-in-archived-day")
            rw = rewrite_archived_day(w, day, scope.change, now=p.now, before=scope.before,
                                      kept_out=scope.kept_archived)
        except NotRewritten as nr:
            nr.until = nr.until or end
            raise
        if rw is None:
            return CLEAN, end, 0, None, None, "day"
        seal = w.append("rewrite", detail=scope.detail(newest[0], rw.entries))
        arc.seal_rewrite(w, day, seal.seq, rw, p.now)
        return CHANGED, end, rw.changed, rw.oldest, rw.newest, "day"
    if not hot:
        return FINISHED, cursor, 0, None, None, None
    day = hot[0].date()
    entries, changed, reached = [], 0, cursor
    for hour in hot:
        if hour.date() != day or changed >= p.batch_rows:
            break
        try:
            # Each hour in a savepoint: an hour that cannot be rewritten leaves nothing behind, and the hours before
            # it are sealed now; it is met again, first, by the next transaction.
            with w.db.begin_nested():
                n, entry = rewrite_hour(w, hour, scope.change, now=p.now, before=scope.before,
                                        conditions=scope.conditions)
        except NotRewritten as nr:
            if entries:
                break
            nr.until = nr.until or hour + HOUR
            raise
        reached = hour + HOUR
        if entry is not None:
            entries.append(entry)
            changed += n
    if not entries:
        return CLEAN, reached, 0, None, None, "hours"
    w.append("rewrite", detail=scope.detail(newest[0], entries))
    hours = [fmt.parse_time_text(e[0]) for e in entries]
    return CHANGED, reached, changed, min(hours), max(hours) + HOUR, "hours"


# --------------------------------------------------------------------------- keeping full addresses for N days

_cursors: Dict[tuple, datetime] = {}
_EPOCH = datetime(1970, 1, 1)
# Per run of the shortening (the key of _cursors), what it passed over because a compliance case keeps it as it is:
# {id: time} of rows of audit_logs, and {day: how many rows} of archived days. Kept in this process only, as the
# cursor is: after a restart the run reads everything again from the first hour.
_kept_rows: Dict[tuple, Dict] = {}
_kept_days: Dict[tuple, Dict] = {}


def full_days(st) -> Optional[int]:
    """The days an address stays in full, as the chain gives them (the honoured state's and the newest policy seal's,
    the longer of the two), or None for no limit, or when the chain cannot give them (then nothing is shortened)."""
    from app.core import audit_chain_policy as pol
    from app.core import audit_chain_policy_seals as ps
    values = ps.numbers(st)
    if values is None:
        return None
    days = []
    for value in (values.get(FULL_DAYS_KEY, 0), pol.value_of(st.view.newest_state(), FULL_DAYS_KEY)):
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            return None
        days.append(value)
    return max(days)


def cutoff(view, before: datetime) -> datetime:
    """Where the shortening stops now: ``before``, or the start of the archived day it runs through. Such a day is
    shortened once the whole day is past the cutoff, its blocks written once and not once an hour, so an address
    there stays in full up to a day longer than the setting says."""
    from app.core import audit_archive as arc
    for d, e in view.archives.items():
        start = arc.day_start(d)
        if e.parts and start < before < start + timedelta(days=1):
            return start
    return before


# The columns shortened() reads (an address is in ip_address, or under an address key of details; its shortened form
# goes into recorded): what the shortening's notes and its look load of a row, and nothing more.
SHORTEN_COLUMNS = ("ip_address", "details", "recorded")


def _address_rows(db, *conditions, at_once: Optional[int] = None):
    """(id, time, the columns shortened() reads) of the rows of audit_logs that meet ``conditions``; read ``at_once``
    rows at a time, for a reader that may stop early."""
    from app.core.models import AuditLog as A
    cols = [getattr(A, c) for c in SHORTEN_COLUMNS]
    found = db.query(A.id, A.timestamp, *cols).filter(*conditions)
    for r in found if at_once is None else found.yield_per(at_once):
        yield r[0], r[1], dict(zip(SHORTEN_COLUMNS, r[2:]))


def _kept_to_shorten(db, now: datetime, start: datetime, end: datetime) -> Dict:
    """{id: time} of the rows of audit_logs from ``start`` to ``end`` whose address the shortening would shorten but
    which a compliance case keeps as they are (retention.kept_as_is)."""
    from app.core import retention
    from app.core.models import AuditLog as A
    ap = _ap()
    clause = retention.kept_as_is(A, now)
    if clause is None or end <= start:
        return {}
    return {row_id: t for row_id, t, values in _address_rows(db, *prefilter(A, {ap.IP: ap.SHORTENED}),
                                                              A.timestamp >= start, A.timestamp < end, clause)
            if shortened(values) is not None}


def _in_archived_part(view, t: datetime) -> bool:
    """Whether the hour of ``t`` is in a part of an archived day."""
    entry = view.archives.get(t.date())
    if entry is None or not entry.parts:
        return False
    hour = _ai().hour_floor(t)
    return any(p.first_hour <= hour <= p.last_hour for p in entry.parts)


def _let_go(w, key: tuple, before: datetime, now: datetime) -> Optional[datetime]:
    """Where the shortening goes back to for what a compliance case kept as it was when the run passed it and has let
    go of since: the hour of such a row that still holds a full address, or that is no longer a row because the
    archive moved it (its day is read again there), and the start of an archived day in which fewer rows are kept
    than when it was read. None when there is none. What a case still keeps stays noted; what it let go is not.

    Of the noted rows, only the ids a case still keeps are read, then the columns shortened() reads of the others (a
    few, once a case lets them go): the notes grow with what the cases keep. The notes change only once both the
    rows and the days have been read: a read that fails (a statement's timeout, a lost connection) leaves every
    note as it was, and the next pass looks again."""
    from app.core import audit_archive as arc
    from app.core import retention
    from app.core.models import AuditLog as A
    db = w.db
    back: List[datetime] = []
    rows = _kept_rows.get(key) or {}
    let_go: List = []
    if rows:
        clause = retention.kept_as_is(A, now)
        ids = list(rows)
        still = set()
        if clause is not None:
            for first in range(0, len(ids), 500):
                still |= {i for (i,) in db.query(A.id).filter(A.id.in_(ids[first:first + 500]), clause)}
        let_go = [i for i in ids if i not in still]
        present = {}
        for first in range(0, len(let_go), 500):
            for row_id, _t, values in _address_rows(db, A.id.in_(let_go[first:first + 500])):
                present[row_id] = values
        for row_id in let_go:
            t, values = rows[row_id], present.get(row_id)
            if values is None:
                if _in_archived_part(w.st.view, t):
                    back.append(t)
            elif shortened(values) is not None:
                back.append(t)
    days = _kept_days.get(key) or {}
    read: Dict = {}
    for day, n in sorted(days.items()):
        try:
            kept = kept_in_archived_day(w, day, shortened, now=now, before=before)
        except NotRewritten:
            continue                        # read again at the next pass
        if kept < n:
            back.append(arc.day_start(day))
        read[day] = kept
    # Both read: only now does the run forget what a case let go of.
    for row_id in let_go:
        rows.pop(row_id, None)
    for day, kept in read.items():
        if kept:
            days[day] = kept
        else:
            days.pop(day, None)
    return _ai().hour_floor(min(back)) if back else None


def _note_kept(db, key: tuple, now: datetime, start: datetime, end: datetime, scope: "Scope") -> None:
    """Note what a step of the shortening passed over, from ``start`` to ``end``, because a compliance case keeps it
    as it is: the rows of audit_logs, and the archived days it read (scope.kept_archived)."""
    rows = _kept_to_shorten(db, now, start, end)
    if rows:
        _kept_rows.setdefault(key, {}).update(rows)
    if scope.kept_archived:
        days = _kept_days.setdefault(key, {})
        for day, n in scope.kept_archived.items():
            if n:
                days[day] = n
            else:
                days.pop(day, None)


def shorten_job(p):
    """The pruner's audit_ip_shortening job: addresses whose rows are older than audit_ip_full_days shortened, through
    rewrite seals of reason shorten-ip (an archived day once the whole day is past the cutoff). A day archived in a
    later release's block format is passed over; a unit that does not check out, rows dated before the chain's first
    hour among them, is reported and passed over. Returns a retention.JobResult (the rows changed, as cleared).

    The run passes over the rows a compliance case keeps as they are, and notes them as it passes (in an archived
    day, how many the day keeps). Once a pass, each noted row is looked at again, and each noted day read again: the
    run goes back to the first one a case has let go of since, as a row or in the archived day the archive moved it
    into, even once it has reached the cutoff, so such an address is shortened too and never waits for a restart."""
    from app.core import person_erase as pe
    from app.core import retention
    from app.core.models import AuditLog
    ai = _ai()
    ap = _ap()
    result = retention.JobResult()
    st = ai.state()
    if st.stopped is not None or not st.view_read or not st.view.position or st.view.newest_policy() is None:
        return result
    days = full_days(st)
    if days is None:
        return result
    why = st.holds_deletion()
    if why:
        ai._say(f"The pruner's audit_ip_shortening job shortens nothing: {why}")
        return result
    engine = ai._engine_of(p.session_factory)
    key = (id(st), st.view.generation)
    for noted in (_kept_rows, _kept_days):
        for other in [k for k in noted if k != key]:
            del noted[other]                        # another generation's: its run starts again from the first hour
    # A compliance case's rows stay as they are (retention.register_keep_as_is), noted as the run passes them.
    conditions = retention.changeable(AuditLog, p.now, *prefilter(AuditLog, {ap.IP: ap.SHORTENED}))
    findings: Dict[str, str] = {}
    looked = False
    while p.time_left() and not p.held_now():
        before = cutoff(st.view, ai.hour_floor(min(p.now, st.clock()) - timedelta(days=days)))
        cursor = _cursors.get(key, _EPOCH)
        if cursor >= before and (looked or not (_kept_rows.get(key) or _kept_days.get(key))):
            break
        outcome = None
        with ai.ChainWriter(engine, st) as w:
            if w.st.holds_deletion():
                break
            waits = pe.rule_waits(w.db, p.now)
            if waits:
                ai._say(f"The pruner's audit_ip_shortening job waits: {waits}")
                break
            if not looked:
                # Once a pass: back to what a case kept when the run passed it and has let go of since.
                looked = True
                back = _let_go(w, key, before, p.now)
                if back is not None and back < cursor:
                    cursor = back
                    _cursors[key] = cursor
                if cursor >= before:
                    w.written = []
                    w.db.rollback()
                    break
            start = cursor
            scope = Scope(SHORTEN, before, shortened, conditions)
            try:
                outcome, cursor, changed, oldest, newest, _unit = step(p, w, scope, cursor)
                _note_kept(w.db, key, p.now, start, before if outcome == FINISHED else min(cursor, before), scope)
            except NotRewritten as nr:
                w.written = []
                w.db.rollback()
                if nr.later_format and nr.until is not None:
                    # This release neither checks nor changes such a day: the run goes on after it, as the audit
                    # job's prune does (no finding).
                    ai._say(f"The pruner's audit_ip_shortening job passes over a day: {nr}")
                    outcome, cursor, changed = CLEAN, nr.until, 0
                elif not nr.kind or nr.until is None:
                    ai._say(f"The pruner's audit_ip_shortening job waits: {nr}")
                    break
                else:
                    # A finding: the unit is left as it is (reported), and the run goes on after it, as the audit
                    # job's prune does; this process tries it again after a restart.
                    findings[nr.kind] = f"{nr}; its addresses were not shortened"
                    outcome, cursor, changed = CLEAN, nr.until, 0
            if outcome == CHANGED:
                batch = retention.JobResult()
                batch.cleared = changed
                batch.oldest, batch.newest = oldest, newest
                p.record(w.db, batch, AuditLog.__tablename__)
            else:
                w.written = []
                w.db.rollback()
        if outcome == FINISHED:
            # Every row and archived day before the cutoff is done: the next pass reads only what has aged since.
            _cursors[key] = before
            break
        _cursors[key] = cursor
        result.cleared += changed
    if findings:
        ai.report_failures(st, p.session_factory, findings)
    return result


# --------------------------------------------------------------------------- what audit verify checks (step 4)

def removal_scope(request: Mapping) -> Tuple[Dict[str, str], datetime]:
    """(levels, before) of a removal's request seal: every kind's level, at least one below full, and the hour
    boundary its rows lie before. Raises ValueError for one that is not well formed."""
    ap = _ap()
    new = request.get("new")
    if not isinstance(new, dict) or set(new) != {"levels", "before"}:
        raise ValueError("a removal's scope is its levels and the time its rows lie before")
    levels = new["levels"]
    if not isinstance(levels, dict) or set(levels) != set(ap.POLICY_KEYS):
        raise ValueError("a removal names a level for each kind")
    for key, level in levels.items():
        if level not in ap.CHOICES[key]:
            raise ValueError(f"{level!r} is not a level of {key}")
    if all(level == ap.FULL for level in levels.values()):
        raise ValueError("a removal with every level full removes nothing")
    before = fmt.parse_time_text(new["before"])
    if before != _ai().hour_floor(before):
        raise ValueError("a removal's rows lie before an hour boundary")
    return dict(levels), before


def removal_request_problem(d: Mapping, sealed_at: datetime) -> Optional[str]:
    """Why a removal's request seal is not well formed, or None. Its rows are those written before the end of the
    hour it was sealed in."""
    if any(d.get(f) is not None for f in ("setting", "old", "subject", "placeholder")):
        return "a removal request naming a setting, an old value or an erase's fields"
    try:
        _levels, before = removal_scope(d)
    except (TypeError, ValueError) as why:
        return f"a removal request that is not well formed ({why})"
    if before != _ai().hour_floor(sealed_at) + HOUR:
        return "a removal request whose rows do not end with the hour it was asked in"
    return None


def no_address_levels() -> Dict[str, str]:
    """The levels a removal asked for by the server has: addresses at none, every other kind in full."""
    ap = _ap()
    return {key: ap.NONE if key == ap.IP else ap.FULL for key in ap.POLICY_KEYS}


def no_addresses_problem(d: Mapping, inputs: Mapping) -> Optional[str]:
    """Why a removal the server itself asked for is not one it may ask for, or None. It may in a vault whose .env keeps
    no addresses (``inputs``: those of the policy seal in force), and for the addresses alone. Such a request waits for
    no delay: the delay gives administrators the time to stop another account's request, and this one is .env's."""
    from app.core import audit_chain_policy as pol
    if not pol.no_addresses(inputs):
        return "a removal asked for by the server, whose .env keeps addresses"
    if removal_scope(d)[0] != no_address_levels():
        return "a removal asked for by the server of more than addresses"
    return None


def rewrite_problem(view, seal) -> Optional[str]:
    """Step 4 for a rewrite seal, beyond what every prune or rewrite seal is held to (each hour follows its root seal
    and keeps its stable root and ids; one day; the policy seal in force; outside a restore's grace): a shortening of
    addresses only while full addresses are kept for a number of days, over hours that many days old; a removal's
    seals only while it is pending, from its delay on, over its own scope, the last one final and with no hour."""
    from app.core import audit_chain_policy as pol
    d = seal.detail if isinstance(seal.detail, dict) else {}
    reason, hours = d.get("reason"), d.get("hours") or []
    try:
        starts = [fmt.parse_time_text(h[0]) for h in hours]
    except (TypeError, ValueError, IndexError):
        return "a rewrite seal with a bad hour"
    if reason == SHORTEN:
        if any(f in d for f in ("through", "final")) or d.get("request_seq") is not None:
            return "a shortening of addresses naming a request"
        if not hours:
            return "a rewrite seal with no hours"
        newest = view.newest_policy()
        days = pol.value_of((newest[1].get("state") or {}) if newest else {}, FULL_DAYS_KEY)
        if not isinstance(days, int) or isinstance(days, bool) or days <= 0:
            return "a shortening of addresses while full addresses are kept with no limit"
        if any(h + HOUR > seal.sealed_at - timedelta(days=days) for h in starts):
            return "a shortening of addresses in rows younger than the days they are kept in full"
        return None
    if reason != LEVELS:
        return "a rewrite seal for no reason a rewrite has"
    req_seq = d.get("request_seq")
    req = view.requests.get(req_seq) if isinstance(req_seq, int) and not isinstance(req_seq, bool) else None
    if req is None or req.get("what") != "removal":
        return "a rewrite seal for levels that names no removal"
    if req_seq not in view.pending_requests():
        return "a rewrite seal for a removal that is not pending"
    try:
        _levels, before = removal_scope(req)
        not_before = fmt.parse_time_text(req.get("not_before"))
    except (TypeError, ValueError):
        return "a rewrite seal for a removal that is not well formed"
    if d.get("through") != fmt.hour_text(before - HOUR) or not isinstance(d.get("final"), bool):
        return "a rewrite seal whose scope is not its removal's"
    if req_seq not in view.rewrite_through and seal.sealed_at < not_before + pol.gaps_after(view.times, req_seq,
                                                                                           seal.sealed_at):
        return "a removal before its request's delay has run"
    if d["final"] and hours:
        return "a removal's last seal that rewrites hours"
    if not d["final"] and not hours:
        return "a rewrite seal with no hours"
    if any(h >= before for h in starts):
        return "a rewrite seal for an hour after its removal's scope"
    return None
