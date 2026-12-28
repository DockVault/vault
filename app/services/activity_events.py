"""The Activity page's Events tab: the audit log, filtered and paged.

Everything a filter needs to decide lives here and is testable without a database: which stored action
names a category means (from app.core.audit_catalog), which stored statuses a status choice means, how an
IP or CIDR filter is read, and the keyset cursor. `build_events_query` applies them to a SQLAlchemy query.
"""
import base64
import binascii
import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Sequence, Tuple

from app.core import addresses, audit_catalog

# A status choice, and the stored values it matches. "Failed" covers every spelling the code has used.
STATUS_GROUPS = {
    "success": ("success",),
    "authorized": ("authorized",),
    "failed": ("failure", "failed", "error", "refused"),
}

# The channels a filter can pick, plus "unknown" for rows with none (older rows, background work).
CHANNEL_CHOICES = ("web", "sftp", "public_link", "upload_link", "device_sync", "unknown")

# Rows whose action the catalog does not know, written by an older release.
LEGACY_CATEGORY = "legacy"

MAX_PAGE = 200
MAX_TEXT = 128
# The page sizes the Activity page offers. The API takes any size up to MAX_PAGE.
PAGE_SIZES = (25, 50, 100)
# The furthest a numbered page may start (page x size). A page past it is reached by walking the pages
# before it, each continuing from the last one's cursor, so the database never skips this many rows.
MAX_OFFSET = 100_000
# The most row ids one request for specific rows (the live list's `ids`) may name.
MAX_IDS = 200
# The most seconds a read of newer rows may reach back before its starting point, to catch rows that
# committed late (a safety poll).
MAX_OVERLAP = 300
# The most event names one filter may list.
MAX_ACTIONS = 50
# A username typeahead's longest prefix and most suggestions.
MAX_PREFIX = 64
MAX_SUGGESTIONS = 20


def statuses_for(choices: Iterable[str]) -> List[str]:
    out: List[str] = []
    for c in choices:
        out.extend(STATUS_GROUPS.get(c, ()))
    return out


def parse_ip_filter(text: Optional[str]):
    """An exact address or a CIDR block, as an ipaddress network; None for an empty or invalid filter.
    A bare address becomes a single-address network, so one code path serves both."""
    text = (text or "").strip()
    if not text or len(text) > 64 or "%" in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def encode_cursor(timestamp: datetime, row_id) -> str:
    raw = f"{timestamp.isoformat()}|{row_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: Optional[str]) -> Optional[Tuple[datetime, uuid.UUID]]:
    """The (timestamp, id) a page continues after; None for a missing or malformed cursor, which reads
    as the first page rather than an error."""
    if not cursor or len(cursor) > 200:
        return None
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        ts_text, id_text = raw.split("|", 1)
        return datetime.fromisoformat(ts_text), uuid.UUID(id_text)
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None


def like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def build_events_query(q, AuditLog, *, categories: Sequence[str] = (), channels: Sequence[str] = (),
                       statuses: Sequence[str] = (), username: Optional[str] = None,
                       ip: Optional[str] = None, text: Optional[str] = None,
                       temp_credential_id: Optional[str] = None, temp_credential: Optional[str] = None,
                       ids: Sequence[str] = (), actions: Sequence[str] = (), user_exact: bool = False,
                       no_account: bool = False, vault_id: Optional[str] = None,
                       start: Optional[datetime] = None, end: Optional[datetime] = None,
                       case_id=None, case_vaults: Sequence[str] = (), hidden_cases=None,
                       words_kept: bool = False, own_refusals: Optional[str] = None):
    """Apply the Events filters to a query over AuditLog. Unknown choices are ignored, never errors. A case
    selected (``case_id``, with ``case_vaults`` its vaults' ids, app/services/activity_case.py) keeps its own rows
    and the events on its vaults.

    ``hidden_cases`` is what the viewer may not read (cases.hidden_from). Those rows are shown as hidden_view
    shows them, so no filter tells more of them: one that reads what is not shown (any but the category, the time and
    the row's id) leaves them out, and a search finds them by the words shown (HIDDEN_LABEL).

    ``words_kept``: whoever asks is not shown what people named their devices (app/core/run_admins.py details_shown),
    so the searched text is not looked for in the details of such a row: a search would tell the name letter by
    letter.

    ``own_refusals`` is the auditor whose own refused requests for a case are shown as they were answered
    (cases.own_refusals): a searched text is looked for in what those rows show of their details."""
    from sqlalchemy import String, and_, case, cast, false, literal, not_, or_, select

    # The searched text is left to its own condition below, which matches the words a hidden row shows.
    if hidden_cases and reads_hidden(dict(
            channels=channels, statuses=statuses, username=username, ip=ip, temp_credential_id=temp_credential_id,
            temp_credential=temp_credential, actions=actions, no_account=no_account, vault_id=vault_id,
            case_id=case_id)):
        q = q.filter(shown_rows(AuditLog, hidden_cases))

    if categories:
        known = [c for c in categories if audit_catalog.category_label(c)]
        conds = []
        if known:
            conds.append(AuditLog.action.in_(audit_catalog.stored_names(known)))
        if LEGACY_CATEGORY in categories:
            every = [n for a in audit_catalog.ACTIONS for n in (a.name,) + a.aliases]
            conds.append(~AuditLog.action.in_(every))
        q = q.filter(or_(*conds) if conds else false())

    if channels:
        picked = [c for c in channels if c in CHANNEL_CHOICES and c != "unknown"]
        conds = []
        if picked:
            conds.append(AuditLog.channel.in_(picked))
        if "unknown" in channels:
            conds.append(AuditLog.channel.is_(None))
        q = q.filter(or_(*conds) if conds else false())

    if statuses:
        wanted = statuses_for(statuses)
        q = q.filter(AuditLog.status.in_(wanted) if wanted else false())

    if username:
        # A name typed at a failed sign-in may be recorded as its fingerprint (app/core/audit_fingerprints.py):
        # the typed text matches it exactly, and a fingerprint (a saved search keeps one) matches that.
        by_fingerprint = signin_fingerprint_match(AuditLog, username[:MAX_TEXT])
        if user_exact:
            from sqlalchemy import func
            q = q.filter(or_(func.lower(AuditLog.username) == username[:MAX_TEXT].lower(), by_fingerprint))
        else:
            q = q.filter(or_(AuditLog.username.ilike(f"%{like_escape(username[:MAX_TEXT])}%", escape="\\"),
                             by_fingerprint))

    if no_account:
        # A name no account had: typed at a failed sign-in, an account deleted since, the server's operator
        # acting from the host (credential_changes.HOST_OPERATOR, which no account may take) or the server's
        # configuration signing a version of the recording levels (audit_privacy.SERVER_CONFIGURATION). A typed
        # name recorded as its fingerprint is one too.
        q = q.filter(or_(and_(AuditLog.user_id.is_(None), AuditLog.username.isnot(None)),
                         AuditLog.recorded["signin_name"].as_string().isnot(None)))

    if actions:
        wanted = stored_action_names(actions)
        q = q.filter(AuditLog.action.in_(wanted) if wanted else false())

    if case_id is not None:
        vids = sorted({str(v) for v in case_vaults or ()})
        q = q.filter(or_(AuditLog.case_id == case_id,
                         and_(AuditLog.resource_type == "vault", AuditLog.resource_id.in_(vids)),
                         AuditLog.details["vault_id"].as_string().in_(vids)))

    if vault_id:
        try:
            vid = str(uuid.UUID(str(vault_id)))
        except (ValueError, TypeError):
            q = q.filter(false())
        else:
            # The vault itself, or anything in it: the rows name it in `details` (see activity_names).
            q = q.filter(or_(and_(AuditLog.resource_type == "vault", AuditLog.resource_id == vid),
                             AuditLog.details["vault_id"].as_string() == vid))

    net = parse_ip_filter(ip)
    if ip and (net is None or not addresses.keeps_addresses()):
        q = q.filter(false())                      # an unreadable IP filter matches nothing, nor one where none is kept
    elif net is not None:
        if net.num_addresses == 1:
            full = AuditLog.ip_address == str(net.network_address)
        else:
            # Only rows whose stored value is a plain address are cast; anything else never matches.
            # CASE keeps the cast from being evaluated on the rest.
            pattern = r"^[0-9.]+$" if net.version == 4 else r"^[0-9a-fA-F:]+$"
            full = case(
                (AuditLog.ip_address.op("~")(pattern),
                 cast(AuditLog.ip_address, _inet()).op("<<=")(cast(literal(str(net)), _inet()))),
                else_=False)
        # A row recorded with a shortened address keeps the network it is in (recorded.ip), not the address.
        q = q.filter(or_(full, shortened_match(AuditLog, net)))

    if text:
        like = f"%{like_escape(text[:MAX_TEXT])}%"
        labelled = actions_labelled(text[:MAX_TEXT])
        in_details = cast(AuditLog.details, String).ilike(like, escape="\\")
        if words_kept:
            from app.core.run_admins import NAMED_BY_PEOPLE
            in_details = and_(AuditLog.action.notin_(tuple(NAMED_BY_PEOPLE)), in_details)
        if own_refusals:
            from app.core.case_rows import answered_text, refusals_of
            own = refusals_of(AuditLog, own_refusals)
            in_details = or_(and_(not_(own), in_details),
                             and_(own, answered_text(AuditLog).ilike(like, escape="\\")))
        found = or_(
            AuditLog.action.in_(labelled) if labelled else false(),
            AuditLog.action.ilike(like, escape="\\"),
            AuditLog.username.ilike(like, escape="\\"),
            AuditLog.resource_id.ilike(like, escape="\\"),
            AuditLog.error_message.ilike(like, escape="\\"),
            in_details,
            signin_fingerprint_match(AuditLog, text[:MAX_TEXT]),
        )
        if hidden_cases:
            found = and_(shown_rows(AuditLog, hidden_cases), found)
            if text[:MAX_TEXT].strip().lower() in HIDDEN_LABEL.lower():
                found = or_(found, hidden_cases.rows(AuditLog))
        q = q.filter(found)

    if temp_credential_id:
        try:
            q = q.filter(AuditLog.temp_credential_id == uuid.UUID(str(temp_credential_id)))
        except (ValueError, TypeError):
            q = q.filter(false())

    if temp_credential:
        # By name: the name the row stored (0.33.0 on), or for an older row the name of the credential
        # it records, while that credential still exists.
        from app.core.models import TemporaryCredential
        like = f"%{like_escape(temp_credential[:MAX_TEXT])}%"
        q = q.filter(or_(
            AuditLog.temp_credential_name.ilike(like, escape="\\"),
            and_(AuditLog.temp_credential_name.is_(None),
                 AuditLog.temp_credential_id.in_(
                     select(TemporaryCredential.id).where(TemporaryCredential.temp_username.ilike(like, escape="\\")))),
        ))

    if ids:
        wanted = parse_ids(ids)
        q = q.filter(AuditLog.id.in_(wanted) if wanted else false())

    if start is not None:
        q = q.filter(AuditLog.timestamp >= start)
    if end is not None:
        q = q.filter(AuditLog.timestamp < end)
    return q


# The Events filters an archived part's aggregates can answer: they count rows by hour, action, status and
# channel (app/core/audit_archive_format.py), so the category, event, status and channel filters, and a time
# range in whole hours. Any other filter (a person, an address, text, a vault, a credential, rows by id) needs
# the rows themselves.
AGGREGATE_FILTERS = frozenset({"categories", "actions", "statuses", "channels", "start", "end"})


def is_empty_filter(value) -> bool:
    return value is None or value is False or value == "" or value == [] or value == ()


# What is said of a row about a case its viewer may not see, and the filters that read nothing more of it. Every such
# row is of this category (app/core/audit_catalog.py), so the counts by category stay as they are.
HIDDEN_LABEL = "Compliance event"
HIDDEN_CATEGORY = "compliance"
SHOWN_OF_HIDDEN = frozenset({"categories", "start", "end", "ids", "hidden_cases", "words_kept", "own_refusals"})


def reads_hidden(filters: dict) -> bool:
    """Whether build_events_query's keyword arguments ``filters`` read more of a row than hidden_view shows."""
    return any(key not in SHOWN_OF_HIDDEN and not is_empty_filter(value) for key, value in filters.items())


def shown_rows(AuditLog, hidden_cases):
    """The rows shown as they were recorded: all but those of ``hidden_cases`` (case_rows.Hidden)."""
    from sqlalchemy import not_
    return not_(hidden_cases.rows(AuditLog))


def aggregate_countable(filters: dict) -> bool:
    """Whether build_events_query's keyword arguments ``filters`` can be counted from aggregates alone. They do not
    say which rows are about a case, so with ``hidden_cases`` a filter that leaves those rows out needs the rows."""
    if not is_empty_filter(filters.get("hidden_cases")) and reads_hidden(filters):
        return False
    return all(key in AGGREGATE_FILTERS for key, value in filters.items()
               if key not in ("hidden_cases", "words_kept", "own_refusals") and not is_empty_filter(value))


def aggregate_match(categories: Sequence[str] = (), channels: Sequence[str] = (), statuses: Sequence[str] = (),
                    actions: Sequence[str] = (), **_time):
    """A predicate ``(action, status, channel) -> bool`` that matches the rows build_events_query's category,
    channel, status and event filters match, the same values ignored, unknown or empty in the same way (a NULL
    action, status or channel matches what SQL matches it with). The time range is the caller's."""
    tests = []
    if categories:
        known = [c for c in categories if audit_catalog.category_label(c)]
        names = frozenset(audit_catalog.stored_names(known)) if known else frozenset()
        legacy = LEGACY_CATEGORY in categories
        every = frozenset(n for a in audit_catalog.ACTIONS for n in (a.name,) + a.aliases)
        tests.append(lambda a, s, c: a is not None and (a in names or (legacy and a not in every)))
    if channels:
        picked = frozenset(c for c in channels if c in CHANNEL_CHOICES and c != "unknown")
        unknown = "unknown" in channels
        tests.append(lambda a, s, c: (c is not None and c in picked) or (unknown and c is None))
    if statuses:
        wanted = frozenset(statuses_for(statuses))
        tests.append(lambda a, s, c: s is not None and s in wanted)
    if actions:
        wanted_actions = frozenset(stored_action_names(actions))
        tests.append(lambda a, s, c: a is not None and a in wanted_actions)
    return lambda action, status, channel: all(t(action, status, channel) for t in tests)


def is_fingerprint(text) -> bool:
    from app.core.audit_fingerprints import is_fingerprint as check
    return check((text or "").strip())


def signin_fingerprint_match(AuditLog, text: str):
    """Rows whose typed name was recorded as the fingerprint of ``text`` (or as ``text``, when it is a
    fingerprint). Matches nothing when no fingerprint can be made."""
    from sqlalchemy import false
    from app.core.audit_fingerprints import SIGNIN, fingerprint
    text = (text or "").strip()
    if not text:
        return false()
    try:
        wanted = text if is_fingerprint(text) else fingerprint(SIGNIN, text)
    except Exception:  # noqa: BLE001 -- no key: the full-value filters still apply
        return false()
    return AuditLog.recorded["signin_name"].as_string() == wanted


def shortened_match(AuditLog, net):
    """Rows whose shortened address (recorded.ip, app/core/audit_privacy.py) is in ``net`` or holds it:
    for an address, or a block inside one shortened network, the one network it is in (an equality the
    index on recorded.ip serves); for a wider block, every network inside it."""
    from sqlalchemy import case, cast, literal
    from app.core.audit_privacy import SHORT_PREFIX, shorten
    prefix = SHORT_PREFIX[net.version]
    recorded_ip = AuditLog.recorded["ip"].as_string()
    if net.prefixlen >= prefix:
        network = shorten(net.network_address)
        return recorded_ip == network
    pattern = r"^[0-9.]+/[0-9]+$" if net.version == 4 else r"^[0-9a-fA-F:]+/[0-9]+$"
    return case((recorded_ip.op("~")(pattern),
                 cast(recorded_ip, _inet()).op("<<=")(cast(literal(str(net)), _inet()))),
                else_=False)


def _inet():
    from sqlalchemy.dialects.postgresql import INET
    return INET()


def stored_action_names(names: Iterable[str]) -> List[str]:
    """The stored names an event filter matches: a catalog name brings its older spellings with it,
    and a name the catalog does not know (an older release's) matches itself. At most MAX_ACTIONS."""
    out: List[str] = []
    for name in list(names)[:MAX_ACTIONS]:
        if not isinstance(name, str) or not name or len(name) > 100:
            continue
        entry = audit_catalog.lookup(name)
        for stored in ((entry.name,) + entry.aliases) if entry else (name,):
            if stored not in out:
                out.append(stored)
    return out


def actions_labelled(text: str) -> List[str]:
    """The stored names of the events whose label contains `text` (any case), so a search for what
    the page shows ("Sign-in failed") finds those rows."""
    t = (text or "").strip().lower()
    if not t:
        return []
    return [n for a in audit_catalog.ACTIONS if any(t in label.lower() for label in audit_catalog.labels_of(a))
            for n in (a.name,) + a.aliases]


def split_ids(values: Iterable[str]) -> List[str]:
    """Row ids given as repeated values, comma-separated values, or both."""
    return [p.strip() for v in values for p in str(v).split(",") if p.strip()]


def parse_ids(values: Iterable[str]) -> List[uuid.UUID]:
    """The row ids that read as UUIDs, at most MAX_IDS, each once; the rest are ignored."""
    out: List[uuid.UUID] = []
    for v in values:
        try:
            u = uuid.UUID(str(v))
        except (ValueError, TypeError, AttributeError):
            continue
        if u not in out:
            out.append(u)
        if len(out) >= MAX_IDS:
            break
    return out


def newer_than(q, AuditLog, anchor: Tuple[datetime, uuid.UUID]):
    """Rows after the anchor in time (the live list's `after`), the id breaking a tie as the page
    order does."""
    from sqlalchemy import and_, or_
    ts, row_id = anchor
    return q.filter(or_(AuditLog.timestamp > ts, and_(AuditLog.timestamp == ts, AuditLog.id > row_id)))


def read_anchor(value: Optional[str]):
    """What `after` names: ("id", UUID) for a row id, ("cursor", (timestamp, id)) for a row's cursor,
    or None when it is neither."""
    if not value:
        return None
    try:
        return ("id", uuid.UUID(value))
    except ValueError:
        pass
    cur = decode_cursor(value)
    return ("cursor", cur) if cur else None


def page_count(total: int, size: int) -> int:
    """How many numbered pages `total` rows fill, at least one (an empty result is page 1 of 1)."""
    return max(1, -(-max(0, total) // max(1, size)))


def page_offset(page: int, size: int) -> Optional[int]:
    """The rows before a numbered page, or None when that is more than MAX_OFFSET (the page is then
    reached through the cursors of the pages before it)."""
    offset = (max(1, page) - 1) * max(1, size)
    return offset if offset <= MAX_OFFSET else None


def page_window(page: int, size: int, total: int):
    """How to read a numbered page without skipping more than MAX_OFFSET rows: ("newest", offset,
    count) counts from the newest row; ("oldest", offset, count) counts from the oldest row, for a page
    near the end (the rows then come oldest first and are turned round). None when the page is more
    than MAX_OFFSET rows from both ends. A page past the end reads nothing."""
    size = max(1, size)
    first = (max(1, page) - 1) * size             # rows before the page, counted from the newest
    if first >= total:
        return ("newest", first, 0)               # past the end: nothing to read
    count = min(size, total - first)
    if first <= MAX_OFFSET:
        return ("newest", first, count)
    from_oldest = total - first - count           # rows after the page, counted from the oldest
    if from_oldest <= MAX_OFFSET:
        return ("oldest", from_oldest, count)
    return None


class PageTooFar(ValueError):
    """A numbered page more than MAX_OFFSET rows from both ends of the list."""


def numbered_page(base, AuditLog, page: int, size: int, total: int):
    """(rows newest first, whether older rows follow) for a numbered page of `base`, read without
    skipping more than MAX_OFFSET rows: from the newest row for a page near the start, from the oldest
    for a page near the end. Raises PageTooFar for a page far from both."""
    window = page_window(page, size, total)
    if window is None:
        raise PageTooFar(page)
    side, skip, count = window
    if not count:
        return [], False
    if side == "newest":
        rows = (base.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
                .offset(skip).limit(count).all())
        return rows, skip + count < total
    rows = base.order_by(AuditLog.timestamp.asc(), AuditLog.id.asc()).offset(skip).limit(count).all()
    return list(reversed(rows)), skip > 0


#: Up to this many events that match are counted and paged from one read of the table.
FEW = 5_000


def few_found(q, AuditLog, filters: dict):
    """The (time, id) of every row of ``q``, newest first, when ``filters`` choose rows and at most FEW match;
    otherwise None. A page is found by walking the rows from the newest, which is quick where many match. Where few do,
    the walk goes through the whole table after the count already has: these are then read once, for both."""
    if not any(key not in _CHOOSE_NO_ROWS and not is_empty_filter(value) for key, value in filters.items()):
        return None
    found = q.order_by(None).with_entities(AuditLog.timestamp, AuditLog.id).limit(FEW + 1).all()
    return None if len(found) > FEW else sorted(((ts, row_id) for ts, row_id in found), reverse=True)


#: The filters that leave most rows in, or are answered by the walk itself: a time range is a part of it.
_CHOOSE_NO_ROWS = frozenset({"start", "end", "ids", "hidden_cases", "words_kept", "own_refusals", "user_exact"})


def page_of_few(q, AuditLog, found, cursor, page: Optional[int], size: int):
    """(rows newest first, whether older rows follow) of what few_found found: after ``cursor`` when there is one,
    otherwise the numbered ``page``, or the newest rows without one."""
    if cursor is not None:
        first = next((n for n, key in enumerate(found) if key < cursor), len(found))
    else:
        first = (max(1, page or 1) - 1) * size
    ids = [row_id for _ts, row_id in found[first:first + size]]
    if not ids:
        return [], False
    rows = q.filter(AuditLog.id.in_(ids)).order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).all()
    return rows, first + size < len(found)


def after_cursor(q, AuditLog, cursor: Optional[Tuple[datetime, uuid.UUID]]):
    """Rows older than the cursor, in the page order (newest first, id as the tie-break)."""
    if cursor is None:
        return q
    from sqlalchemy import and_, or_
    ts, row_id = cursor
    return q.filter(or_(AuditLog.timestamp < ts, and_(AuditLog.timestamp == ts, AuditLog.id < row_id)))


def is_host_operator(r) -> bool:
    """Whether a row is the server's operator acting from the host, not a person with an account. Every row the
    operator writes from the host carries credential_changes.HOST_OPERATOR and no account (the host tool, the host's
    deletion of a person and its invitations, the administration on demand it starts and stops, its temporary
    administrators), whatever its action: a deletion or an account switched off is a person's action too, so the row's
    actor decides, not its action. No account's name holds an "@", so only a name typed at a failed sign-in (the
    catalogue's typed_name) can be the same text, and stays a typed name; so does a row of an action the catalogue does
    not know."""
    from app.core.credential_changes import HOST_OPERATOR
    if getattr(r, "user_id", None) is not None or r.username != HOST_OPERATOR:
        return False
    entry = audit_catalog.lookup(r.action or "")
    return entry is not None and not entry.typed_name


def recorded_by_earlier_release(r) -> bool:
    """Whether a row was written by a release without the recording levels after they began on this vault."""
    from app.core.audit_privacy import levels_began
    began = levels_began()
    ts = getattr(r, "timestamp", None)
    if began is None or ts is None or getattr(r, "privacy_version", None) is not None:
        return False
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts > began


def recorded_value(r, key: str):
    """A value the row's recording policy kept in another form (recorded[key]), or None."""
    recorded = getattr(r, "recorded", None)
    value = recorded.get(key) if isinstance(recorded, dict) else None
    return value if isinstance(value, str) else None


def row_view(r) -> dict:
    entry = audit_catalog.lookup(r.action or "")
    ts = r.timestamp
    if ts is not None and ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)       # stored naive in UTC
    return {
        "id": str(r.id),
        # Where this row sits in the list: `cursor` continues after it (older rows), `after` reads the
        # rows next to it on the newer side. Opaque to the client.
        "cursor": encode_cursor(r.timestamp, r.id) if r.timestamp is not None else None,
        "timestamp": ts.isoformat() if ts else None,
        "username": r.username,
        "user_id": str(r.user_id) if getattr(r, "user_id", None) else None,
        # A name typed at a failed sign-in, recorded as its fingerprint (app/core/audit_fingerprints.py).
        "signin_fingerprint": recorded_value(r, "signin_name"),
        # Shown as "Server operator", not as its internal name.
        "host_operator": is_host_operator(r),
        "temp_credential_id": str(r.temp_credential_id) if r.temp_credential_id else None,
        "temp_credential_name": getattr(r, "temp_credential_name", None),
        "action": r.action,
        "label": audit_catalog.row_label(r.action or "", r.details),
        "category": entry.category if entry else LEGACY_CATEGORY,
        "severity": entry.severity if entry else "info",
        # Written by the server on its own (the file-expiry sweep): no person acted.
        "automatic": bool(entry and entry.automatic),
        "status": r.status,
        "channel": r.channel,
        # The address in full, or the network a shortened one is in (recorded.ip).
        "ip_address": addresses.address_to_show(r.ip_address or recorded_value(r, "ip")),
        # The recording policy the row was written under (app/core/audit_privacy.py): None for a row from an
        # earlier release, -1 for one recorded without its personal values.
        "privacy_version": getattr(r, "privacy_version", None),
        # Written with no version after the levels began: by an earlier release, rolled back to, which records
        # everything in full whatever the levels say.
        "recorded_by_earlier_release": recorded_by_earlier_release(r),
        "method": r.method,
        "endpoint": r.endpoint,
        "user_agent": r.user_agent,
        "resource_type": r.resource_type,
        "resource_id": r.resource_id,
        "details": addresses.details_to_show(r.details),
        "error_message": r.error_message,
    }


def hidden_view(r) -> dict:
    """row_view of a row about a case its viewer may not see (cases.hidden_from): that there was a compliance event, and
    when. Every other field is there and empty; ``withheld`` tells the page so."""
    whole = row_view(r)
    return {**dict.fromkeys(whole), "id": whole["id"], "cursor": whole["cursor"], "timestamp": whole["timestamp"],
            "label": HIDDEN_LABEL, "category": HIDDEN_CATEGORY, "severity": "info", "host_operator": False,
            "automatic": False, "recorded_by_earlier_release": False, "names": {}, "recorded_names": None,
            "withheld": True}


def hidden_among(db, viewer, rows):
    """What ``viewer`` may not read of ``rows`` (cases.hidden_from). One look-up for them all, and none when no row can
    be about a case."""
    from app.core import case_rows
    if not any(case_rows.may_be_hidden(r) for r in rows):
        return case_rows.Hidden()
    from app.core.cases import hidden_from
    return hidden_from(db, viewer)


def _as_answered(event: dict) -> dict:
    """``event``, a refused request for a case, for the auditor who asked: the reason the answer gave, and nothing
    beside the id they sent. A name, or why none is shown, would say whether there is such a vault or file."""
    from app.core.case_rows import as_answered
    return {**event, "details": as_answered(event["details"]), "names": {}, "recorded_names": None}


def withhold(db, viewer, rows, events: List[dict], known=None, words_kept: Optional[bool] = None,
             own_refusals: Optional[str] = None) -> List[dict]:
    """``events``, the views of ``rows`` with the names ``viewer`` may read, with hidden_view in the place of each
    row about a case they may not see, and an auditor's own refused requests as they were answered. Looked up after
    the rows were read, so a case begun meanwhile counts. ``known`` is what is already known to be hidden from them: an
    export looks once while it answers the request, and streams after it. What people named their devices is left out
    for a temporary administrator of a personal deployment (app/core/run_admins.py details_shown). ``words_kept``:
    whether it is, and ``own_refusals``: whose refused requests are shown so ("" for nobody's), where that was asked
    before the stream began."""
    from app.core import run_admins
    if run_admins.kept_from_people(viewer) if words_kept is None else words_kept:
        for event in events:
            event["details"] = run_admins.without_names(event["action"], event["details"])
    if own_refusals is None:
        from app.core.cases import own_refusals as whose
        own_refusals = whose(viewer)
    if own_refusals:
        from app.core.case_rows import is_refusal_of
        events = [_as_answered(event) if is_refusal_of(r, own_refusals) else event for r, event in zip(rows, events)]
    hidden = [h for h in (hidden_among(db, viewer, rows), known) if h]
    if not hidden:
        return events
    return [hidden_view(r) if any(h.holds(r) for h in hidden) else event for r, event in zip(rows, events)]


# --- Username typeahead ---------------------------------------------------------------------------
# Suggestions come from the accounts table only. The log also holds every name typed at a failed
# sign-in, which can be a password typed into the username box, and a typeahead over it would list them
# to anyone walking the prefixes. Those names stay findable through the Person filter, never suggested.

def typeahead_prefix(text: Optional[str]) -> Optional[str]:
    """The prefix a typeahead searches for: trimmed and lower-cased, None when empty or too long."""
    text = (text or "").strip().lower()
    if not text or len(text) > MAX_PREFIX:
        return None
    return text


def username_suggestions(db, text: Optional[str], limit: int = 10) -> List[dict]:
    """Accounts whose username starts with `text`, in name order, at most `limit` (MAX_SUGGESTIONS), each
    with its id and whether it is active. Never a name from the log alone: a name typed at a failed sign-in or a
    deleted account's (see above)."""
    from sqlalchemy import func
    from app.core.models import User
    prefix = typeahead_prefix(text)
    limit = max(1, min(int(limit or 10), MAX_SUGGESTIONS))
    if prefix is None:
        return []
    like = like_escape(prefix) + "%"
    accounts = db.query(User.id, User.username, User.is_active).filter(
        func.lower(User.username).like(like, escape="\\")).order_by(
        func.lower(User.username).collate("C")).limit(limit).all()
    return [{"id": str(uid), "username": u, "account": True, "active": bool(a)} for uid, u, a in accounts if u]


def temp_credential_suggestions(db, text: Optional[str], limit: int = 8) -> List[dict]:
    """Temporary credentials whose name starts with `text` (two characters or more), newest first, at
    most `limit` (MAX_SUGGESTIONS): id, name, state and expiry. Never the note, which is free text."""
    from sqlalchemy import func
    from app.core.models import TemporaryCredential as TC
    prefix = typeahead_prefix(text)
    if prefix is None or len(prefix) < 2:
        return []
    limit = max(1, min(int(limit or 8), MAX_SUGGESTIONS))
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    rows = (db.query(TC.id, TC.temp_username, TC.is_active, TC.expires_at)
            .filter(func.lower(TC.temp_username).like(like_escape(prefix) + "%", escape="\\"))
            .order_by(TC.created_at.desc()).limit(limit).all())
    out = []
    for cid, name, active, expires in rows:
        exp = expires.replace(tzinfo=None) if expires is not None and expires.tzinfo else expires
        state = "turned_off" if not active else ("expired" if exp is not None and exp <= now else "active")
        out.append({"id": str(cid), "name": name, "state": state,
                    "expires_at": exp.replace(tzinfo=timezone.utc).isoformat() if exp else None})
    return out


# --- Export ----------------------------------------------------------------------------------------

# The most rows one export holds. A larger result stops here and says so in its last line.
EXPORT_CAP = 100_000
EXPORT_BATCH = 1000
EXPORT_FORMATS = ("csv", "ndjson")

# (column heading, row_view key), in the order a CSV export lists them.
EXPORT_COLUMNS = (
    ("Time (UTC)", "timestamp"), ("Event", "label"), ("Action", "action"), ("Category", "category"),
    ("Status", "status"), ("User", "username"), ("Temporary credential", "temp_credential_name"),
    ("Channel", "channel"), ("IP address", "ip_address"), ("Method", "method"), ("Route", "endpoint"),
    ("User agent", "user_agent"), ("Resource type", "resource_type"), ("Resource ID", "resource_id"),
    ("Details", "details"), ("Error", "error_message"),
    # What the recording levels kept in another form: a typed name's fingerprint, and the names' fingerprints
    # of a vault the exporting administrator can read.
    ("Typed name (fingerprint)", "signin_fingerprint"), ("Recorded names", "recorded_names"),
    ("Temporary credential ID", "temp_credential_id"),
)


def export_filters(*, started: datetime, end: Optional[datetime] = None, **filters) -> dict:
    """The Events filters for an export, its end clamped to the moment the export started: the export
    then holds exactly the rows it counted, and not its own audit row or anything written while it
    streams."""
    filters["end"] = min(end, started) if end else started
    return filters


def export_page(q, AuditLog, filters: dict, after, batch: int = EXPORT_BATCH):
    """One batch of an export: the rows after the cursor, newest first, at most `batch`."""
    return (after_cursor(build_events_query(q, AuditLog, **filters), AuditLog, after)
            .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
            .limit(batch))


def formula_safe(value):
    """A CSV cell a spreadsheet would run as a formula (=, +, -, @, tab, carriage return first) gets a
    leading quote. Audit cells hold text anyone can influence, such as a username typed at sign-in."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _cell(value):
    import json
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return formula_safe(str(value))


_HEAD_NOW = object()


def archive_lines(note: Optional[dict]) -> List[str]:
    """What an export says of the archive (app/services/activity_archive.py's note for its range): the archived
    days it could not read, or, when its range had no start, that the archived days are not in it."""
    if not note:
        return []
    if not note.get("searched"):
        return [f"Days up to {note['newest_day']} are archived and not in this export. Export a range that starts "
                f"on or before that day to include them (at most {note['max_days']} archived days at a time)."]
    out = []
    for gone in note.get("unreadable") or []:
        out.append(f"The archived day {gone['day']} could not be read ({gone['reason']}), so its events are not in "
                   "this export.")
    return out


def export_lines(fetch_batch, fmt: str, total: int, cap: int = EXPORT_CAP, head=_HEAD_NOW,
                 archive: Optional[dict] = None):
    """The export, a line at a time. `fetch_batch(after)` returns (row_views, next_cursor) for the rows
    after the cursor (None: from the newest). Stops at `cap` rows; when more matched, a line says how many
    were left out. `archive` (the archive search's note for the range) adds a line for each archived day
    the export could not read, or one saying the archived days are not in it. The last line carries the
    audit chain's head as it stood when the export started (app/core/audit_integrity.py): an anchor for
    checking the log later; the export itself is not verifiable, since it carries no nonces. No head yet,
    no line."""
    import csv
    import io
    import json

    if head is _HEAD_NOW:
        from app.core import audit_integrity
        head = audit_integrity.head_for_export()

    def csv_line(cells):
        buf = io.StringIO()
        csv.writer(buf).writerow(cells)
        return buf.getvalue()

    if fmt == "csv":
        yield csv_line([h for h, _ in EXPORT_COLUMNS])
    sent, after = 0, None
    while sent < cap:
        rows, after = fetch_batch(after)
        for row in rows[:cap - sent]:
            if fmt == "csv":
                yield csv_line([_cell(row.get(k)) for _, k in EXPORT_COLUMNS])
            else:
                yield json.dumps(row, default=str) + "\n"
            sent += 1
        if not rows or after is None:
            break
    if total > sent and sent >= cap:           # the cap cut it short (not rows deleted meanwhile)
        note = (f"Export stopped at {sent} of {total} events. Narrow the filters to export the rest.")
        if fmt == "csv":
            yield csv_line(["# " + note])
        else:
            yield json.dumps({"truncated": True, "exported": sent, "total": total, "message": note}) + "\n"
    for note in archive_lines(archive):
        if fmt == "csv":
            yield csv_line(["# " + note])
        else:
            yield json.dumps({"archive": True, "message": note}) + "\n"
    if head:
        if fmt == "csv":
            yield csv_line([f"# Audit chain head when this export started: {head}"])
        else:
            yield json.dumps({"audit_chain_head": head}) + "\n"
