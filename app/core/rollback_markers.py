"""Keep an earlier release from starting while this release holds state that release would open again.

Some of what this release stores, an earlier one cannot read: it would serve again what an operator closed, or set
aside what a person chose. So while such state holds, a row stays in ``data_requirements`` (the table every release
from 0.33.1 reads at its start, app/core/data_requirements.py: it refuses to start when a row names a version above
its own, unless ALLOW_START_ON_NEWER_DATA is set), and ``dockvault.py update`` refuses the rollback, naming the row
(app/core/host_compliance.py, downgrade_blockers). Each row says why and how to undo it with this release.

The rows (ROWS), each with the question that says whether its state holds now (holds):

- ``admin-surface-on-demand``: the last start served the administration only on demand (ADMIN_SURFACE=on_demand,
  recorded by app/core/surface_mode.py). An earlier release ignores the setting and serves the administration at the
  web address.
- ``deployment-profile-personal``: the last start ran DEPLOYMENT_PROFILE=personal (recorded by
  app/core/deployment_profile.py). An earlier release knows no profile and opens again everything it holds.
- ``credentials-without-administrator-power``: a temporary credential made where administrator power did not apply
  (``minted_with_admin_power`` false) is still in force, and its owner holds the administrator role. An earlier
  release knows no such flag and gives its sessions the owner's power. "In force" is what an earlier release still
  accepts: active, its connection not finished, and neither its validity nor its lifetime over.
- ``discovery-and-reach-narrowed``: the deployment's own discovery policy (in .env, or saved in the settings) is
  narrower than an earlier release's, which lets anyone find anyone by the start of a name and share with anyone. The
  personal profile's own values are its row's, not this one's.
- ``people-privacy-choices``: a person chose who may find them or reach them (``findable_by``, ``reachable_by``: any
  value but anyone). An earlier release ignores the choice. No operator's step keeps it: the row ends when they all
  choose anyone again, or are deleted.
- ``people-group-choices``: a person chose who may put them into a group chat without asking (``group_addable_by``:
  any value but anyone, also where it is the deployment's default). A release before 0.41.0 ignores the choice and
  shows no invitation. No operator's step keeps it, as for the row above. NULL, nobody chosen, writes no row, not even
  under the personal profile, where the default is to ask first: 0.40.0 starts there while nobody has chosen, adds
  people to groups as it always did, and shows no invitation.
- ``public-links-withheld-with-live-links``: a person whose public links are off (their own value, else the
  deployment's per-person default as it is in force, the personal profile's included) owns a note, file or upload
  link that is neither revoked, nor expired, nor used up. An earlier release knows no such extra and answers those
  links again. A use spent does not write the row (it may stay until the pruner's pass); a use given back does.
- ``host-invitations-with-limits``: an invitation not yet accepted, revoked or expired gives the account it makes a
  limit (storage, vaults, file size) or withholds an extra (``limits``, written by the host's invite). An earlier
  release makes the account with the deployment's defaults.
- ``admin-access-narrowed``: the administration answers only from the networks or host names the deployment lists
  (ADMIN_ALLOWED_NETWORKS or ADMIN_ALLOWED_HOSTS in .env, or a list saved in Settings, Security that is not empty,
  app/core/admin_access_settings.py). An earlier release knows none of them and answers the administration from
  every network that reaches the web address. A saved list the lock sets aside counts too, the safe side. The
  administration on demand needs ADMIN_ALLOWED_NETWORKS, so it holds this row as well as admin-surface-on-demand.
- ``run-administrators``: an account made for a run of the administration on demand (``users.admin_run_id`` set,
  app/core/run_admins.py) is active or holds the administrator role. A release before 0.39.0 does not know such an
  account: it would let it sign in at the administration with the password alone, and at the web address as a user,
  and would never delete it. An account its run's close switched off is inactive but still an administrator, which
  any administrator there could make active again: it holds the row until it is deleted. One the deletion could not
  reach, kept as a user and inactive, signs in nowhere there either, so it holds no row.
- ``secure-rooms``: a secure room that is not erased, or an active account a room's invitation made
  (``users.room_guest``). A release before 0.40.0 knows no rooms: nobody reaches their vaults and messages there, a
  room is neither closed on its date nor erased on time, and its guests are ordinary accounts from outside, which may
  be given anything and may make temporary credentials and sign in over SFTP.
- ``people-from-outside-narrowed``: the saved settings keep accounts from outside to rooms, or take temporary
  credentials or SFTP from them (app/core/room_settings.py), and an active account from outside exists. An earlier
  release knows none of the three settings. A saved value the lock sets aside counts too, the safe side.
- ``cases-asking-for-chats``: a compliance case that is not closed (pending, active, suspended, or keeping only its
  hold) asks for a person's chats or a room's channels. A release before 0.40.0 knows no chats: a case approved or
  held there records none of them, so its auditor reads none and its hold keeps none.
- ``keeps-no-addresses``: the last start kept no client addresses (KEEP_NO_ADDRESSES=true, recorded by
  app/core/address_removal.py). An earlier release ignores the setting and writes them down again.
- ``addresses-taken-out-of-the-audit-log``: a removal of the addresses in the audit log that .env asked for stands in
  the log's chain (app/core/audit_value_removal.py, request_no_addresses). A release before 0.42.0 takes no removal
  from the server and none without a waiting time: its check of the audit log fails. For good, as the chain is.
- ``cases-asking-for-calendars``: such a case asks for a person's calendar. A release before 0.43.0 knows no calendar:
  a case approved or held there records none of its events.
- ``calendars-kept-by-legal-holds``: a legal hold kept versions of calendar events, or of their answers, that changed
  or went while a case covered them (app/core/kept_calendar.py), and they wait for their purge. A release before 0.43.0
  knows no calendar: it never purges them, so they outlive the date their hold's release set. The cases' row above
  holds while their case is open; this one holds from its close until the purge, whose deletion of the last kept
  rows the session's listener notes.
- ``events-in-the-calendar``: an event stands in the calendar. A release before 0.43.0 knows no calendar: nobody sees
  their events there, nobody is reminded, and past events are not deleted on time. Nothing of them is lost.
- ``older-releases-refuse-pq-wraps``: a person's hybrid key, or a private-key envelope of version 2 or later
  exists (app/core/pq_wrap_marker.py). A release before 0.41.0 reads neither.
- ``older-releases-refuse-pq-only-vaults``: a zero-knowledge vault keeps a file or a name under a key epoch with no
  version-2 wrap left, or its current epoch was made version-3 only (app/core/pq_retire_marker.py). A release that
  serves no version-3 wrap cannot open them.
- ``older-releases-refuse-version-3-wraps``: a version-3 key wrap of any kind exists (app/core/pq_key_wraps_marker.py).
  A release with no reader of them serves none and leaves them behind.
- ``older-releases-refuse-encrypted-notes``: a note its owner's browser encrypted exists
  (app/core/note_encryption_marker.py). A release before 0.43.0 shows placeholder text in its place.

Each row asks for the release that introduced it (Row.introduced): 0.37.0 for the first rows, 0.39.0 for
``run-administrators``, 0.40.0 for the two of the rooms and ``cases-asking-for-chats``, 0.41.0 for
``people-group-choices`` and the hybrid keys, 0.42.0 for the two of addresses, 0.43.0 for the encrypted notes and
the three of the calendar. A build made before that release asks for its own version instead, so it starts on its
own data (required_version). A row about records no release up to 0.43 reads (the version-3 wraps and the vaults that
only they open) asks for 0.44.0, so that none of them starts on data a later release wrote; a release without the reader
raises it, the one that brings the reader makes it its own version (see ROWS). A build older than the version a row
already asks for leaves that row as it is, also when ALLOW_START_ON_NEWER_DATA started it
(recording_marker.asks_above_this_build).

How a row keeps in step with its state. sync(db, key) answers the question in the caller's transaction and writes
the row (recording_marker.write_row, the shared upsert) or removes it. It first takes a lock of its own for the row
(LOCK_CLASS, held to the end of the transaction), after the state was written: of two transactions that change the state
at once, the later one asks only once the earlier one has committed, so it sees both changes. On other databases
there is one writer at a time anyway.

It runs:

- just before each commit of a session whose transaction changed the state (session listeners note the change: each
  object flushed, and each INSERT, UPDATE or DELETE the session runs for a model; install()), as the last thing the
  transaction does, after every other lock it takes; a statement the session does not run for a model marks its
  session itself (mark). A row is so written and removed in the transaction of the change: one rolled back leaves no
  row behind. On PostgreSQL each row is brought in line in a savepoint: when it cannot be (its turn not given within
  the lock timeout), it is written without asking, the safe side, and the change still commits. A row whose state is
  that of any one of many subjects (Row.each: the vaults of ``older-releases-refuse-pq-only-vaults``) is asked there
  about the subjects the transaction touched, and about the others only when none of those holds and the row is
  there; a change it cannot tie to a subject asks about them all.
- at each start (check_at_start), after the start recorded the profile and the way it serves the administration, and
  before anything is served: the rows read from .env and from those records.
- by every pass of the pruner (app/core/retention.py): a state that ends with time (a credential's end, a link's or an
  invitation's expiry) leaves its row until then.
- before downgrade_blockers answers (in_line): what it names is the state now.

A release older than the reader of that table (before 0.33.1) is not protected by these rows.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional

from sqlalchemy import text

from app.core import kept_calendar, note_encryption_marker, pq_key_wraps_marker, pq_retire_marker, pq_wrap_marker

TABLE = "data_requirements"
# The first release that keeps these rows: the oldest that can be gone back to while their state holds.
INTRODUCED = "0.37.0"
# The rows' lock: (LOCK_CLASS, the row's place in ROWS), taken by sync() in that order.
LOCK_CLASS = 0x6762

ADMIN_ON_DEMAND = "admin-surface-on-demand"
PERSONAL_PROFILE = "deployment-profile-personal"
CREDENTIALS = "credentials-without-administrator-power"
DISCOVERY = "discovery-and-reach-narrowed"
PRIVACY = "people-privacy-choices"
LINKS = "public-links-withheld-with-live-links"
INVITATIONS = "host-invitations-with-limits"
ADMIN_ACCESS = "admin-access-narrowed"
RUN_ADMINISTRATORS = "run-administrators"
SECURE_ROOMS = "secure-rooms"
FROM_OUTSIDE = "people-from-outside-narrowed"
CASE_CHATS = "cases-asking-for-chats"
CASE_EVENTS = "cases-asking-for-calendars"
KEPT_EVENTS = "calendars-kept-by-legal-holds"
EVENTS = "events-in-the-calendar"
GROUP_CHOICES = "people-group-choices"
NO_ADDRESSES = "keeps-no-addresses"
ADDRESSES_REMOVED = "addresses-taken-out-of-the-audit-log"
PQ_WRAPS = pq_wrap_marker.KEY
PQ_ONLY_VAULTS = pq_retire_marker.KEY
PQ_KEY_WRAPS = pq_key_wraps_marker.KEY
ENCRYPTED_NOTES = note_encryption_marker.KEY
# The settings that narrow what accounts from outside may do, each with the value that narrows (app/core/room_settings.py).
FROM_OUTSIDE_NARROWED = {"externals_only_through_rooms": True, "external_temp_credentials": False,
                         "external_sftp": False}

# Where the session keeps the rows its transaction must bring in line before it commits.
_MARKED = "rollback_markers.marked"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _postgres(db) -> bool:
    bind = db.get_bind()
    return bind is not None and bind.dialect.name == "postgresql"


# --------------------------------------------------------------------------- the questions

def _on_demand(db, now) -> bool:
    from app.core import surface_mode
    return surface_mode.recorded_mode(db) == "on_demand"


def _personal(db, now) -> bool:
    from app.core import deployment_profile
    return deployment_profile.recorded(db) == deployment_profile.PERSONAL


# A temporary credential in force as an earlier release (0.36.1) checks one at each request and each SFTP operation:
# active, its connection not finished, and now within its validity and its lifetime (each skipped when unset). A
# session of it never outlives those, so the credential's own columns answer. Its owner's role is ADMIN as stored.
CREDENTIALS_SQL = ("SELECT 1 FROM temporary_credentials t JOIN users u ON u.id = t.user_id "
                   "WHERE t.minted_with_admin_power = false AND u.role = 'ADMIN' AND t.is_active = true "
                   "AND t.slot_released_at IS NULL AND (t.deactivate_at IS NULL OR t.deactivate_at >= :now) "
                   "AND (t.expires_at IS NULL OR t.expires_at >= :now) LIMIT 1")


def _with_now(sql: str):
    from sqlalchemy import DateTime, bindparam
    return text(sql).bindparams(bindparam("now", type_=DateTime()))


def _credentials(db, now) -> bool:
    return db.execute(_with_now(CREDENTIALS_SQL), {"now": now}).first() is not None


def discovery_narrowed(policy) -> bool:
    """Whether the discovery ``policy`` (contacts.Policy) lets fewer people find or reach a person than an earlier
    release does."""
    from app.core import contacts
    return (policy.discovery != contacts.PREFIX or policy.contacts_only is True
            or policy.reachable == contacts.CONTACTS or policy.findable != contacts.ANYONE)


def _discovery(db, now) -> bool:
    from app.core import contacts
    return discovery_narrowed(contacts.policy(db, own=True))


# A person's own choice of who may find or reach them, other than anyone (NULL follows the deployment's default, which
# the discovery row or the profile's stands for). A value that cannot be read counts: the app reads it as closed.
PRIVACY_SQL = ("SELECT 1 FROM users WHERE (findable_by IS NOT NULL AND findable_by <> 'anyone') "
               "OR (reachable_by IS NOT NULL AND reachable_by <> 'anyone') LIMIT 1")


def _privacy(db, now) -> bool:
    return db.execute(text(PRIVACY_SQL)).first() is not None


# The live links of each kind, as the vault counts them (its revoke of every live link) and an earlier release answers
# them: neither revoked, nor expired, nor used up. A link used up stays so: only the give-back of a use that failed
# (a Core statement, which marks the row) makes one live again. A paused upload link counts: its owner may resume it.
LINK_TABLES = ("note_public_links", "public_links", "receivers")
_USES = {"note_public_links": ("use_count", "max_uses"), "public_links": ("use_count", "max_uses"),
         "receivers": ("upload_count", "max_uploads")}
_LIVE = ("SELECT 1 FROM {table} l WHERE l.owner_id = u.id AND l.revoked = false "
         "AND (l.expires_at IS NULL OR l.expires_at >= :now) AND (l.{most} IS NULL OR l.{used} < l.{most})")


def links_sql(tables=LINK_TABLES) -> str:
    """A person whose public links are off (``:default``: the deployment's per-person default in force) owning a
    live link in any of ``tables``."""
    live = " OR ".join(f"EXISTS ({_LIVE.format(table=table, used=_USES[table][0], most=_USES[table][1])})"
                       for table in tables)
    return f"SELECT 1 FROM users u WHERE COALESCE(u.public_links_entitled, :default) = false AND ({live}) LIMIT 1"


def _links(db, now) -> bool:
    from sqlalchemy import Boolean, bindparam
    from app.core import account_limits
    tables = tuple(table for table in LINK_TABLES if _has_table(db, table))
    if not tables:
        return False
    default = account_limits.defaults(account_limits.stored_settings(db))[account_limits.PUBLIC_LINKS]
    sql = _with_now(links_sql(tables)).bindparams(bindparam("default", type_=Boolean()))
    return db.execute(sql, {"now": now, "default": bool(default)}).first() is not None


# What an invitation's limits name (app/core/account_limits.py, granted_columns): the limits, and the extras.
LIMIT_COLUMNS = ("storage_quota_bytes", "vault_limit", "file_size_limit_bytes")
EXTRA_COLUMNS = ("zero_knowledge_entitled", "public_links_entitled")
OPEN_INVITATIONS_SQL = ("SELECT limits FROM account_invitations WHERE accepted_at IS NULL AND revoked_at IS NULL "
                        "AND expires_at >= :now AND limits IS NOT NULL")


def limits_held_back(limits) -> bool:
    """Whether an invitation's ``limits`` set a limit or withhold an extra, which an earlier release would not give."""
    import json
    if isinstance(limits, str):
        try:
            limits = json.loads(limits)
        except ValueError:
            return True             # unreadable: counted, the wider reading
    if not isinstance(limits, dict):
        return limits is not None
    return (any(limits.get(column) is not None for column in LIMIT_COLUMNS)
            or any(limits.get(column) is False for column in EXTRA_COLUMNS))


def _invitations(db, now) -> bool:
    return any(limits_held_back(row[0]) for row in db.execute(_with_now(OPEN_INVITATIONS_SQL), {"now": now}))


# The two settings of the registry that narrow where the administration answers from (app/core/admin_access_settings.py,
# KEYS), and the two .env lines they narrow (app/core/config.py).
ADMIN_ACCESS_KEYS = ("admin_access_networks", "admin_access_hosts")
ADMIN_ACCESS_ENV = ("admin_allowed_networks", "admin_allowed_hosts")


def _admin_access(db, now) -> bool:
    """.env lists a network or a host name, or a saved list is not empty (an empty one, or a value that is not a list,
    narrows nothing). .env is read as this process started: each start syncs the row (check_at_start)."""
    from app.core import config
    if any(entry.strip() for name in ADMIN_ACCESS_ENV
           for entry in str(getattr(config.settings, name, "") or "").split(",")):
        return True
    if not _has_table(db, "managed_settings"):
        return False
    from sqlalchemy import select
    from app.core.models import ManagedSetting
    values = db.execute(select(ManagedSetting.value).where(ManagedSetting.key.in_(ADMIN_ACCESS_KEYS))).scalars()
    return any(isinstance(value, list) and len(value) > 0 for value in values)


# An account made for a run of the administration on demand that an earlier release would let sign in: active, or
# holding the administrator role (stored as ADMIN), as a switched-off account does until it is deleted. One kept as
# a user and inactive signs in nowhere there.
RUN_ADMINISTRATORS_SQL = ("SELECT 1 FROM users WHERE admin_run_id IS NOT NULL "
                          "AND (is_active = true OR role = 'ADMIN') LIMIT 1")


def _run_administrators(db, now) -> bool:
    if not _has_column(db, "users", "admin_run_id"):
        return False
    return db.execute(text(RUN_ADMINISTRATORS_SQL)).first() is not None


def _rooms(db, now) -> bool:
    from sqlalchemy import select
    from app.core.models import Room, User
    if _has_table(db, "rooms") and db.execute(select(Room.id).where(Room.state != "erased").limit(1)).first():
        return True
    return _has_column(db, "users", "room_guest") and db.execute(select(User.id).where(
        User.room_guest.is_(True), User.is_active.is_(True)).limit(1)).first() is not None


def _case_chats(db, now) -> bool:
    from app.core import case_rules as rules
    return _case_asks_for(db, rules.CHAT_KINDS)


def _case_events(db, now) -> bool:
    from app.core import case_rules as rules
    return _case_asks_for(db, (rules.PERSON_EVENTS,))


# What a legal hold keeps of the calendar (app/core/kept_calendar.py, KEPT).
KEPT_EVENT_TABLES = tuple(kept for _live, kept in kept_calendar.KEPT)


# A hold that stands over an event its case recorded: the triggers keep what changes of it, also once the case was
# narrowed to leave its calendars out and no case asks for one (kept_calendar.HELD_EVENT).
STANDING_EVENT_HOLD_SQL = ("SELECT 1 FROM compliance_case_events cc JOIN legal_hold_vaults h ON h.case_id = cc.case_id "
                           "AND h.released_at IS NULL LIMIT 1")


def _kept_events(db, now) -> bool:
    """Whether a legal hold keeps anything of a calendar, or stands and will (STANDING_EVENT_HOLD_SQL). The kept rows
    are written by the database's triggers, which
    no listener sees, and only while a case that asks for a calendar is open: its cases' row holds then, and the close
    of the last such case moves this one. A save that kept a version and has not yet committed is not seen; while a
    case still asks for a calendar that is no matter (its own close asks again), but once none does, nothing would.
    So then, on PostgreSQL, the kept tables are taken in SHARE mode and asked again: such a save is waited for. One
    whose trigger found the hold just before the close, and writes after it, is seen by the next pass of the pruner,
    the next start, or dockvault.py update (in_line)."""
    def kept():
        return db.execute(text(" UNION ALL ".join(f"SELECT 1 FROM {table}" for table in KEPT_EVENT_TABLES)
                               + " LIMIT 1")).first() is not None
    if kept() or db.execute(text(STANDING_EVENT_HOLD_SQL)).first() is not None:
        return True
    if not _postgres(db) or _case_events(db, now):
        return False
    db.execute(text(f"LOCK TABLE {', '.join(KEPT_EVENT_TABLES)} IN SHARE MODE"))
    return kept()


def _events(db, now) -> bool:
    return db.execute(text("SELECT 1 FROM calendar_events LIMIT 1")).first() is not None


def _case_asks_for(db, kinds) -> bool:
    """Whether a case that is not closed asks for one of ``kinds``."""
    from sqlalchemy import select
    from app.core import case_rules as rules
    from app.core.models import ComplianceCase, ComplianceCaseScope
    return db.execute(select(ComplianceCaseScope.case_id).join(
        ComplianceCase, ComplianceCase.id == ComplianceCaseScope.case_id).where(
        ComplianceCaseScope.kind.in_(kinds), ComplianceCase.status.notin_(rules.FINAL)).limit(1)).first() \
        is not None


# A person's own choice of who puts them into a group chat without asking, read as PRIVACY_SQL reads the other two.
GROUP_CHOICES_SQL = ("SELECT 1 FROM users WHERE group_addable_by IS NOT NULL AND group_addable_by <> 'anyone' LIMIT 1")


def _group_choices(db, now) -> bool:
    return _has_column(db, "users", "group_addable_by") and db.execute(text(GROUP_CHOICES_SQL)).first() is not None


def _no_addresses(db, now) -> bool:
    from app.core import address_removal
    return (address_removal.recorded(db) or {}).get("keeps") is False


def _addresses_removed(db, now) -> bool:
    from app.core import address_removal
    return bool((address_removal.recorded(db) or {}).get("removal"))


def _from_outside(db, now) -> bool:
    from sqlalchemy import select
    from app.core.models import ManagedSetting, RoleEnum, User
    saved = db.execute(select(ManagedSetting.key, ManagedSetting.value).where(
        ManagedSetting.key.in_(tuple(FROM_OUTSIDE_NARROWED)))).all()
    if not any(value is FROM_OUTSIDE_NARROWED[key] for key, value in saved):
        return False
    return db.execute(select(User.id).where(User.role == RoleEnum.EXTERNAL, User.is_active.is_(True)).limit(1)
                      ).first() is not None


# --------------------------------------------------------------------------- the rows

@dataclass(frozen=True)
class Each:
    """The question of a row whose state holds while one of many subjects holds (a vault, for example), split so
    the commit of a transaction asks first about the subjects it touched (sync, among).

    of(obj, which): the ids of the subjects a new (0), deleted (1) or changed (2) object written by the ORM is
    about, or None when they cannot be told.
    among(db, ids, now): whether one of the subjects ``ids`` holds. beside(db, ids, now): whether a subject not in
    ``ids`` holds."""
    of: Callable
    among: Callable
    beside: Callable


@dataclass(frozen=True)
class Row:
    key: str
    reason: str
    undo: str
    holds: Callable
    # The tables the question reads: a database without one of them holds nothing of the row.
    tables: tuple = ()
    # The release that introduced the row: the oldest that can be gone back to while its state holds.
    introduced: str = INTRODUCED
    # For a row whose state is that of any one of many subjects: its question split by subject (Each). None: the
    # commit asks the whole question (holds).
    each: Optional[Each] = None


_THEN_START = "then start DockVault {version} or later once so it removes this marker."

ROWS = (
    Row(ADMIN_ON_DEMAND,
        "The administration runs only on demand from the host (ADMIN_SURFACE=on_demand). A release before "
        "{introduced} ignores the setting and serves the administration at the web address.",
        "If DEPLOYMENT_PROFILE=personal is set, set it to standard first (personal does not start otherwise), which "
        "opens again what that profile holds: sign-up and invitations as stored, each person's limits and extras, "
        "the deployment's own discovery settings, temporary credentials and SFTP. Then set ADMIN_SURFACE=combined, "
        "or remove "
        "the line, and start DockVault {version} or later once so it removes this marker: that start serves the "
        "administration at the web address again and signs everyone out.",
        _on_demand, ("system_settings",)),
    Row(PERSONAL_PROFILE,
        "This deployment runs DEPLOYMENT_PROFILE=personal: no sign-up or invitations in the app, each person's limits "
        "and extras from the host, people found by exact username and shared with as contacts only, no temporary "
        "credentials or SFTP. A release before {introduced} knows no profile and opens all of it again.",
        "Set DEPLOYMENT_PROFILE=standard, so the settings as stored apply again (ADMIN_SURFACE may stay on_demand), "
        + _THEN_START,
        _personal, ("system_settings",)),
    Row(CREDENTIALS,
        "Temporary credentials of administrators made where administrator power did not apply are still in force. A "
        "release before {introduced} would give their sessions administrator power.",
        "Revoke those temporary credentials, or wait until they end, " + _THEN_START,
        _credentials, ("temporary_credentials", "users")),
    Row(DISCOVERY,
        "This deployment narrows who may find and reach whom (DIRECTORY_DISCOVERY, SHARE_WITH_CONTACTS_ONLY, "
        "DEFAULT_FINDABLE_BY or DEFAULT_REACHABLE_BY, in .env or saved in the settings). A release before "
        "{introduced} knows none of them: anyone finds anyone by the start of a name and may share with anyone.",
        "Remove those lines from .env and set the four back in the settings (prefix, off, anyone, anyone), "
        + _THEN_START,
        _discovery, ("system_settings",)),
    Row(PRIVACY,
        "People chose who may find them or reach them. A release before {introduced} ignores their choice: anyone "
        "finds them by the start of their name and may share with them.",
        "nothing the operator does undoes it, since it is their choice. It ends when each of them chooses anyone "
        "again in their own privacy settings, or their account is deleted; until then only "
        "ALLOW_START_ON_NEWER_DATA starts this version, which ignores their choice while it runs.",
        _privacy, ("users",)),
    Row(LINKS,
        "People whose public links were taken away still own note, file or upload links that are not revoked, "
        "expired or used up. A release before {introduced} would answer those links again.",
        "Revoke those links, or give those people public links again (python -m app.core.host_operator "
        "set-entitlements --public-links on), " + _THEN_START,
        _links, ("users",)),
    Row(INVITATIONS,
        "Open invitations made from the host give the account a limit or withhold an extra. A release before "
        "{introduced} would make the account with the deployment's defaults instead.",
        "Revoke those invitations (python -m app.core.host_operator revoke-invite --email with the address each was "
        "made for), or wait until they expire, and invite those people again once the earlier release runs; "
        + _THEN_START,
        _invitations, ("account_invitations",)),
    Row(ADMIN_ACCESS,
        "The administration answers only from the networks or host names this deployment lists "
        "(ADMIN_ALLOWED_NETWORKS or ADMIN_ALLOWED_HOSTS in .env, or the lists saved in Settings, Security). A release "
        "before {introduced} knows none of them: it answers the administration from every network that reaches the "
        "web address.",
        "Remove ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS from .env and clear the two lists in Settings, "
        "Security (or from the host: python -m app.core.host_operator clear-admin-access --confirm "
        "clear-admin-access), " + _THEN_START + " The administration on demand (ADMIN_SURFACE=on_demand) needs "
        "ADMIN_ALLOWED_NETWORKS (often gateway alone), so it holds this marker as well as "
        "admin-surface-on-demand, the safe side: set ADMIN_SURFACE=combined in the same change. Or accept that "
        "the earlier release answers the administration from every network: ALLOW_START_ON_NEWER_DATA=true "
        "starts it.",
        _admin_access),
    Row(RUN_ADMINISTRATORS,
        "Temporary administrators made for a run of the administration on demand still exist. A release before "
        "{introduced} does not know them: it would let them sign in at the administration with the password alone, "
        "and at the web address as users, and would never delete them.",
        "Stop the administration (python dockvault.py admin stop) and remove them (python dockvault.py admin "
        "account remove), or wait for the vault to delete them; " + _THEN_START + " Or accept that the earlier "
        "release keeps them: ALLOW_START_ON_NEWER_DATA=true starts it.",
        _run_administrators, ("users",), "0.39.0"),
    Row(SECURE_ROOMS,
        "This deployment holds secure rooms, or accounts made by a room's invitation. A release before {introduced} "
        "knows no rooms: nobody reaches their files and messages, no room is closed or erased on time, and those "
        "accounts are no longer held to their rooms.",
        "Have each room's admins take out what is to be kept, then close and delete every room (a closed room no "
        "admin can delete any more is erased by the pruner once it has been kept as long as Settings, Chats and "
        "rooms, Keep a closed room at most allows: set that to a number of days and wait for the next erasure pass), "
        "and deactivate or delete the accounts their invitations made; " + _THEN_START + " A room a legal hold keeps "
        "can be neither deleted nor erased until its hold ends, so going back waits for the hold. Or accept that the "
        "rooms cannot be reached "
        "until a release that knows them runs again: deactivate those accounts, and ALLOW_START_ON_NEWER_DATA=true "
        "starts this version.",
        _rooms, ("users",), "0.40.0"),
    Row(FROM_OUTSIDE,
        "Accounts from outside this vault are kept to secure rooms, or may not make temporary credentials or use SFTP "
        "(Settings, Chats and rooms). A release before {introduced} knows none of the three settings: such an account "
        "may be given anything, make temporary credentials and sign in over SFTP.",
        "Deactivate the accounts from outside, or set the three back in Settings, Chats and rooms (people from outside "
        "only in rooms: off; temporary credentials and SFTP for people from outside: on; while SETTINGS_LOCKED_KEYS "
        "names them, take them out of it first), " + _THEN_START,
        _from_outside, ("users", "managed_settings"), "0.40.0"),
    Row(CASE_CHATS,
        "Compliance cases that are not closed ask for people's chats or a room's channels. A release before "
        "{introduced} knows no chats: a case approved or held there records none of them, so its auditor reads none "
        "and its hold keeps none, while the case says it covers them.",
        "Narrow each such case to leave its chats out. A case under a legal hold is best narrowed, or waited for "
        "until its hold ends: closing it releases the hold, and what the hold kept is purged after the delay. A case "
        "with no hold may also be closed, withdrawn or rejected. First download any export of one still waiting "
        "(fetched from the earlier release, an export leaves its chats out); " + _THEN_START + " Or accept "
        "that the earlier release reads and keeps none of their chats (this version covers them again at its next "
        "start): ALLOW_START_ON_NEWER_DATA=true starts it.",
        _case_chats, ("compliance_cases", "compliance_case_scopes"), "0.40.0"),
    Row(GROUP_CHOICES,
        "People chose who may put them into a group chat without asking. A release before {introduced} ignores their "
        "choice: anyone who may message them puts them into groups, and invitations not yet answered are not shown "
        "there.",
        "nothing the operator does undoes it, since it is their choice. It ends when each of them chooses anyone "
        "again in their own privacy settings, or their account is deleted; until then only "
        "ALLOW_START_ON_NEWER_DATA starts this version, which ignores their choice while it runs.",
        _group_choices, ("users",), "0.41.0"),
    # Each post-quantum row asks for a release that reads what it is about: hybrid keys and newer envelopes, 0.41.0.
    # No release up to 0.43 reads a version-3 wrap or opens a vault that only such wraps open, so those two rows ask
    # for 0.44.0, which refuses them all, a later 0.43 too. A release that still has no reader raises the row above
    # itself; the commit that brings the reader names it in its module's READERS and has the row ask for the release
    # that ships it.
    Row(PQ_WRAPS, pq_wrap_marker.REASON, pq_wrap_marker.UNDO, pq_wrap_marker.holds, pq_wrap_marker.TABLES,
        "0.41.0"),
    Row(PQ_ONLY_VAULTS, pq_retire_marker.REASON, pq_retire_marker.UNDO, pq_retire_marker.holds,
        pq_retire_marker.TABLES, "0.44.0",
        Each(pq_retire_marker.vaults_of, pq_retire_marker.holds_among, pq_retire_marker.holds_beside)),
    Row(PQ_KEY_WRAPS, pq_key_wraps_marker.REASON, pq_key_wraps_marker.UNDO, pq_key_wraps_marker.holds,
        pq_key_wraps_marker.TABLES, "0.44.0"),
    Row(NO_ADDRESSES,
        "This vault keeps no client addresses (KEEP_NO_ADDRESSES=true). A release before {introduced} ignores the "
        "setting and writes addresses down again: beside sessions, in Activity, in alerts, in notices and in its log.",
        "Set KEEP_NO_ADDRESSES=false, or remove the line, " + _THEN_START + " Addresses are written down from that "
        "start on, as the other settings say.",
        _no_addresses, ("system_settings",), "0.42.0"),
    Row(ADDRESSES_REMOVED,
        "The addresses recorded before KEEP_NO_ADDRESSES was turned on were taken out of the audit log, and the log's "
        "chain of seals says so. A release before {introduced} does not know a removal .env asks for: its check of the "
        "audit log fails, and it seals and deletes no audit rows.",
        # Its first words are what dockvault.py tells a change without an undo by (NO_UNDO_OPENING).
        "This cannot be undone. Restore a backup made before KEEP_NO_ADDRESSES was turned on: the log's chain of seals "
        "is never rewritten. ALLOW_START_ON_NEWER_DATA starts this version all the same, with its check of the audit "
        "log failing while it runs.",
        _addresses_removed, ("system_settings",), "0.42.0"),
    Row(ENCRYPTED_NOTES, note_encryption_marker.REASON, note_encryption_marker.UNDO, note_encryption_marker.holds,
        note_encryption_marker.TABLES, "0.43.0"),
    Row(CASE_EVENTS,
        "Compliance cases that are not closed ask for people's calendars. A release before {introduced} knows no "
        "calendar: a case approved or held there records none of its events, so its auditor reads none, while the "
        "case says it covers them.",
        "Narrow each such case to leave its calendars out. A case under a legal hold is best narrowed, or waited for "
        "until its hold ends: closing it releases the hold, and what the hold kept is purged after the delay. A case "
        "with no hold may also be closed, withdrawn or rejected; " + _THEN_START + " Or accept that the earlier "
        "release covers none of their calendars (this version covers them again at its next start): "
        "ALLOW_START_ON_NEWER_DATA=true starts it.",
        _case_events, ("compliance_cases", "compliance_case_scopes"), "0.43.0"),
    Row(KEPT_EVENTS,
        "Legal holds keep versions of calendar events, and of the answers to them, that changed or went while a case "
        "covered them, until they are purged, COMPLIANCE_HOLD_PURGE_DELAY_DAYS after the hold's release. A release "
        "before {introduced} knows no calendar: it never purges them, so they are kept past that date, until a "
        "release that knows them runs again.",
        "Wait until what the holds kept of calendars is purged: every legal hold over a calendar released (closing "
        "its case releases it), and COMPLIANCE_HOLD_PURGE_DELAY_DAYS passed since; " + _THEN_START + " Or accept "
        "that the earlier release keeps them past their purge (this version purges them at its next pass): "
        "ALLOW_START_ON_NEWER_DATA=true starts it.",
        _kept_events, KEPT_EVENT_TABLES, "0.43.0"),
    Row(EVENTS,
        "There are events in the calendar. A release before {introduced} knows no calendar: nobody sees their events "
        "or is reminded of them there, and past events are not deleted on time.",
        "Ask everybody to delete the events they made (one with others in it is cancelled first), and to take the "
        "events of deleted accounts out of their calendar; " + _THEN_START + " Or accept that there is no calendar "
        "until DockVault {version} or later runs again: ALLOW_START_ON_NEWER_DATA=true starts this version, the events are "
        "kept, and they are there as before once a release that knows them runs.",
        _events, ("calendar_events",), "0.43.0"),
)
BY_KEY = {row.key: row for row in ROWS}
KEYS = tuple(row.key for row in ROWS)


def required_version(key: str) -> str:
    """The version the row ``key`` asks for: the release that introduced it, or this build's own version when it is
    an earlier one (a build made before the release must still start on its own data)."""
    from app.core import recording_marker
    introduced = BY_KEY[key].introduced
    running = recording_marker.running_version()
    have = recording_marker._parse(running)
    return running if have is not None and have < recording_marker._parse(introduced) else introduced


def texts(key: str) -> tuple:
    """(reason, undo) of the row ``key``, as written."""
    row = BY_KEY[key]
    return row.reason.format(introduced=row.introduced), row.undo.format(version=required_version(key))


_FOUND: dict = {}


def _has_table(db, table: str) -> bool:
    """Whether ``db``'s database has ``table``, asked on the session's own connection (a connection of the pool,
    returned with a rollback, would end the transaction on a database of one connection); remembered per engine once
    found."""
    import weakref
    from sqlalchemy import inspect as sa_inspect
    engine = getattr(db.get_bind(), "engine", None)
    found = _FOUND.setdefault(table, weakref.WeakSet())
    if engine is not None and engine in found:
        return True
    if not sa_inspect(db.connection()).has_table(table):
        return False
    if engine is not None:
        found.add(engine)
    return True


_COLUMNS_FOUND: dict = {}


def _has_column(db, table: str, column: str) -> bool:
    """Whether ``table`` of ``db``'s database has ``column``, asked as _has_table asks; remembered per engine once
    found."""
    import weakref
    from sqlalchemy import inspect as sa_inspect
    engine = getattr(db.get_bind(), "engine", None)
    found = _COLUMNS_FOUND.setdefault((table, column), weakref.WeakSet())
    if engine is not None and engine in found:
        return True
    if column not in {c["name"] for c in sa_inspect(db.connection()).get_columns(table)}:
        return False
    if engine is not None:
        found.add(engine)
    return True


def _readable(db, row: Row) -> bool:
    return all(_has_table(db, table) for table in row.tables)


def holds(db, key: str, *, now: Optional[datetime] = None) -> bool:
    """Whether the state of the row ``key`` holds now, read from ``db``."""
    row = BY_KEY[key]
    return _readable(db, row) and bool(row.holds(db, now or _utcnow()))


def _take_turn(db, key: str) -> None:
    if not _postgres(db):
        return
    from app.core import settings_store
    db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": LOCK_CLASS, "k": KEYS.index(key) + 1})
    settings_store.forget(db)


def _row_there(db, key: str) -> bool:
    return _has_table(db, TABLE) and db.execute(text(f"SELECT 1 FROM {TABLE} WHERE key = :key"),
                                                 {"key": key}).first() is not None


def _holds_after(db, key: str, now: datetime, among) -> bool:
    """Whether the state of the row ``key`` holds after a transaction that touched only the subjects ``among``
    (Row.each): yes when one of them holds; otherwise no when the row is not there (no other subject held at the
    last answer, and a subject's change is answered by the commit of its own transaction), else whether another
    subject holds. The whole question when ``among`` is None or the row has no Each."""
    row = BY_KEY[key]
    if among is None or row.each is None:
        return holds(db, key, now=now)
    if not _readable(db, row):
        return False
    if row.each.among(db, among, now):
        return True
    return _row_there(db, key) and bool(row.each.beside(db, among, now))


def sync(db, key: str, *, now: Optional[datetime] = None, among=None) -> bool:
    """Bring the row ``key`` in line with its state, in the caller's transaction (the caller commits), under the
    row's lock: written while the state holds, removed otherwise. Returns whether the row is there. ``among``: the
    subjects the transaction touched, for a row that has an Each (_holds_after); None asks the whole question."""
    from app.core import recording_marker
    when = now or _utcnow()
    _take_turn(db, key)
    there = _holds_after(db, key, when, among)
    recording_marker._ensure_table(db)
    if not there:
        db.execute(text(f"DELETE FROM {TABLE} WHERE key = :key"), {"key": key})
        return False
    reason, undo = texts(key)
    recording_marker.write_row(db, key, required_version(key), reason, undo, when)
    return True


def sync_all(db, *, now: Optional[datetime] = None) -> dict:
    """sync() of every row, in their order. Returns {key: whether the row is there}."""
    return {key: sync(db, key, now=now) for key in KEYS}


def holding(db, *, now: Optional[datetime] = None) -> list:
    """The keys of the rows whose state holds now, in their order."""
    return [key for key in KEYS if holds(db, key, now=now)]


def check_at_start() -> Optional[dict]:
    """sync_all() in a transaction of its own, at the start. Never raises: a failure is said, and the pruner's next
    pass syncs again. Returns {key: whether the row is there}, or None when it could not be checked."""
    from app.core.database import get_db_context
    try:
        with get_db_context() as db:
            there = sync_all(db)
            db.commit()
            return there
    except Exception as exc:  # noqa: BLE001
        print(f"Warning: the rollback markers were not brought in line ({type(exc).__name__})")
        return None


def in_line(db) -> Optional[list]:
    """For downgrade_blockers: sync_all() in a transaction of its own, then None. When it cannot run, the keys whose
    state holds (holding), so they are named all the same; [] when even that cannot be read. Never raises."""
    import sys
    try:
        sync_all(db)
        db.commit()
        return None
    except Exception as exc:  # noqa: BLE001 -- answered from the state, below
        db.rollback()
        print(f"Warning: the rollback markers were not brought in line ({type(exc).__name__}); naming them from "
              "the state", file=sys.stderr)
    try:
        return holding(db)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        print(f"Warning: the state behind the rollback markers was not read ({type(exc).__name__})",
              file=sys.stderr)
        return []


# --------------------------------------------------------------------------- the transactions that change the state

def _note(session, keys, subjects=None) -> None:
    """Keep ``keys`` for the commit of ``session``'s transaction. They are kept with the transaction they belong to, so
    one that ended without a commit (a rollback, a close) leaves nothing for the next: no listener of a transaction's
    end is needed (app/core/after_commit.py keeps the only one). Keys kept while the session had no transaction yet (a
    statement's listener runs before the statement begins one; a mark may come before any statement) are taken by the
    transaction that begins next, with the keys it keeps itself.

    ``subjects``: {key: the ids of the subjects the change touched, or None when it may touch any}, for the rows
    that have an Each; kept beside the keys and joined (_noted_subjects)."""
    transaction = session.get_transaction()
    held = session.info.get(_MARKED)
    if held is None or (held[0] is not None and held[0] is not transaction):
        held = (transaction, set(), {})
    elif held[0] is None:
        held = (transaction, held[1], held[2])
    session.info[_MARKED] = held
    held[1].update(keys)
    for key, ids in (subjects or {}).items():
        before = held[2].get(key, set())
        held[2][key] = None if ids is None or before is None else before | set(ids)


def _noted(session) -> set:
    """The keys kept for the transaction in progress (one that began after the keys were kept takes them too)."""
    held = session.info.get(_MARKED)
    if held is None or (held[0] is not None and held[0] is not session.get_transaction()):
        return set()
    return held[1]


def _noted_subjects(session) -> dict:
    """{key: the subjects the transaction in progress touched, or None for any}, for the rows that have an Each. A
    key kept with no subjects at all is not in it, and is asked the whole question."""
    held = session.info.get(_MARKED)
    if held is None or (held[0] is not None and held[0] is not session.get_transaction()):
        return {}
    return held[2]


def _any_subject(keys) -> dict:
    """{key: None} for those of ``keys`` whose row has an Each: a change that may touch any of its subjects."""
    return {key: None for key in keys if key in BY_KEY and BY_KEY[key].each is not None}


def mark(db, *keys: str) -> None:
    """Have the rows ``keys`` brought in line just before ``db``'s transaction commits: for a statement that changes
    their state without the ORM (the session's listeners see most such statements too; the mark says so where it is
    written, and the contract test asks for it). A row that has an Each is then asked about all its subjects."""
    if callable(getattr(db, "get_transaction", None)) and isinstance(getattr(db, "info", None), dict):
        _note(db, keys, _any_subject(keys))


_CASE_ROWS = (CASE_CHATS, CASE_EVENTS, KEPT_EVENTS)
# The columns whose change moves a row's state, by table: (the rows a new object moves, the rows a deleted one moves,
# {column: the rows its change moves}).
_CHANGES = {
    "temporary_credentials": ((CREDENTIALS,), (CREDENTIALS,),
                              {column: (CREDENTIALS,) for column in (
                                  "is_active", "slot_released_at", "deactivate_at", "expires_at",
                                  "minted_with_admin_power", "user_id")}),
    # A deleted account's member rows and notes go by the database's ON DELETE CASCADE, which no listener sees: the
    # deletion itself moves the post-quantum vaults' row (every vault is asked: the rows are gone by then) and the
    # encrypted notes'.
    "users": ((), (CREDENTIALS, PRIVACY, LINKS, RUN_ADMINISTRATORS, SECURE_ROOMS, FROM_OUTSIDE, GROUP_CHOICES,
                   PQ_ONLY_VAULTS, ENCRYPTED_NOTES),
              {"role": (CREDENTIALS, RUN_ADMINISTRATORS, FROM_OUTSIDE), "findable_by": (PRIVACY,), "reachable_by": (PRIVACY,),
               "group_addable_by": (GROUP_CHOICES,),
               "public_links_entitled": (LINKS,), "is_active": (RUN_ADMINISTRATORS, SECURE_ROOMS, FROM_OUTSIDE),
               "admin_run_id": (RUN_ADMINISTRATORS,), "room_guest": (SECURE_ROOMS,)}),
    "rooms": ((SECURE_ROOMS,), (SECURE_ROOMS,), {"state": (SECURE_ROOMS,)}),
    "notes": ((ENCRYPTED_NOTES,), (ENCRYPTED_NOTES,), {"sealed_at": (ENCRYPTED_NOTES,)}),
    # Whoever deletes an event, its organiser, the pruner or the deletion of an account, does it with a statement here;
    # what the database's ON DELETE CASCADE takes along with a series was not the last one.
    "calendar_events": ((EVENTS,), (EVENTS,), {}),
    # A case's close or narrowing ends the cases' row and may start the kept calendars' (_kept_events).
    "compliance_cases": ((), _CASE_ROWS, {"status": _CASE_ROWS}),
    "compliance_case_scopes": (_CASE_ROWS, _CASE_ROWS, {column: _CASE_ROWS for column in ("kind", "case_id")}),
    # What a hold kept, deleted (its purge, app/core/kept_calendar.py: the last one takes the row away); written only
    # by the database's triggers.
    **{table: ((KEPT_EVENTS,), (KEPT_EVENTS,), {}) for table in KEPT_EVENT_TABLES},
    **{table: ((LINKS,), (LINKS,), {column: (LINKS,) for column in ("revoked", "expires_at", "owner_id",
                                                                    _USES[table][1])})
       for table in LINK_TABLES},
    "account_invitations": ((INVITATIONS,), (INVITATIONS,),
                            {column: (INVITATIONS,) for column in ("accepted_at", "revoked_at", "expires_at",
                                                                    "limits")}),
    # Any hybrid key holds the row of keys, and any version-3 wrap the row of wraps, whatever their columns say; an
    # envelope by its version (a new or changed one moves the row only when the version before or after is a newer
    # one: _moved).
    "user_key_components": ((PQ_WRAPS,), (PQ_WRAPS,), {}),
    "key_wraps": ((PQ_KEY_WRAPS,), (PQ_KEY_WRAPS,), {}),
    "user_keypairs": ((PQ_WRAPS,), (PQ_WRAPS,), {"encrypted_private_key": (PQ_WRAPS,)}),
    # What can start the post-quantum vaults' row (app/core/pq_retire_marker.py): a vault made with no version-2 wrap
    # of its key (_moved), a vault's epochs, mode or team keys changed, a vault deleted; a member row written without
    # a version-2 wrap (_moved), its wrap retired or cleared, switched off, moved to another vault or removed (also by
    # an account's deletion: the users rule). What only ends it (a file or name gone) is not watched: the pruner's
    # pass and the start end it.
    "vaults": ((PQ_ONLY_VAULTS,), (PQ_ONLY_VAULTS,),
               {column: (PQ_ONLY_VAULTS,) for column in ("v3_only_epoch", "retirement_epoch", "dek_version", "type",
                                                          "key_wrapping_mode", "team_key")}),
    "vault_member_keys": ((PQ_ONLY_VAULTS,), (PQ_ONLY_VAULTS,),
                          {column: (PQ_ONLY_VAULTS,) for column in ("retired_at", "encrypted_dek", "is_active",
                                                                     "vault_id")}),
}
# The rows of system_settings whose value moves a row's state, by key: the records of the last start, and the general
# settings (the four discovery settings saved there).
_SETTINGS = {"admin_surface_mode": (ADMIN_ON_DEMAND,), "deployment_profile": (PERSONAL_PROFILE, DISCOVERY, LINKS),
             "address_keeping": (NO_ADDRESSES, ADDRESSES_REMOVED), "global": (DISCOVERY, LINKS)}
# The tables of settings kept one row per key, and the rows of data_requirements each key's value moves: the settings
# above, and the registry's two lists that narrow where the administration answers from and the three settings that
# narrow what accounts from outside may do.
_KEYED = {"system_settings": _SETTINGS, "managed_settings": {
    **{key: (ADMIN_ACCESS,) for key in ADMIN_ACCESS_KEYS}, **{key: (FROM_OUTSIDE,) for key in FROM_OUTSIDE_NARROWED}}}


def _moved(obj, which: int) -> tuple:
    """The rows a new (0), deleted (1) or changed (2) ``obj`` moves."""
    from sqlalchemy import inspect as sa_inspect
    table = getattr(type(obj), "__tablename__", None)
    if table in _KEYED:
        identity = sa_inspect(obj).identity
        keys = _KEYED[table].get(identity[0] if identity else getattr(obj, "key", None), ())
        if which == 2 and keys and not sa_inspect(obj).attrs.value.history.has_changes():
            return ()
        return keys
    rule = _CHANGES.get(table)
    if rule is None:
        return ()
    if table == "users" and which == 0:
        # A new account moves a row only when it is made with a choice of its own (none is today), for a run of the
        # administration on demand, by a room's invitation, or for someone from outside.
        chose = getattr(obj, "findable_by", None) is not None or getattr(obj, "reachable_by", None) is not None
        made_for_a_run = getattr(obj, "admin_run_id", None) is not None
        from app.core.models import RoleEnum
        return (((PRIVACY,) if chose else ()) + ((RUN_ADMINISTRATORS,) if made_for_a_run else ())
                + ((GROUP_CHOICES,) if getattr(obj, "group_addable_by", None) is not None else ())
                + ((SECURE_ROOMS,) if getattr(obj, "room_guest", None) else ())
                + ((FROM_OUTSIDE,) if getattr(obj, "role", None) == RoleEnum.EXTERNAL else ()))
    if table == "notes" and which < 2:          # a readable note, made or deleted, asks nothing
        return rule[which] if getattr(obj, "sealed_at", None) is not None else ()
    if table == "vaults" and which == 0:
        return (PQ_ONLY_VAULTS,) if getattr(obj, "v3_only_epoch", None) is not None else ()
    if table == "vault_member_keys" and which == 0:
        written_without = getattr(obj, "retired_at", None) is not None or getattr(obj, "encrypted_dek", None) is None
        return (PQ_ONLY_VAULTS,) if written_without else ()
    if table == "user_keypairs" and which < 2:
        return (PQ_WRAPS,) if which == 1 or pq_wrap_marker.is_newer_envelope(obj.encrypted_private_key) else ()
    if which < 2:
        return rule[which]
    state = sa_inspect(obj)
    if table == "user_keypairs":
        return (PQ_WRAPS,) if _envelope_moved(state.attrs["encrypted_private_key"].history) else ()
    moved = tuple(key for column, keys in rule[2].items() if state.attrs[column].history.has_changes()
                  for key in keys)
    if table in _USES and not moved and _gave_back(state.attrs[_USES[table][0]].history):
        return (LINKS,)
    return moved


def _envelope_moved(history) -> bool:
    """Whether a change of an envelope may move the row: the value before or after is a newer envelope. A value set
    without its old one loaded may have replaced a newer one: counted, the safe side."""
    if not history.added and not history.deleted:
        return False
    if history.added and not history.deleted and not history.unchanged:
        return True
    return any(pq_wrap_marker.is_newer_envelope(value) for value in (*history.added, *history.deleted))


def _gave_back(history) -> bool:
    """Whether a link's count of uses went down: a use given back may make a used-up link live again (a use spent
    only ends it, and is not watched: nothing is written when a link is used). A count set without its old value
    loaded may have gone down: counted, the safe side."""
    if not history.added:
        return False
    if not history.deleted:
        return not history.unchanged
    try:
        return history.added[0] < history.deleted[0]
    except TypeError:       # an expression (count + 1), not a number: a Core statement's, never a give-back here
        return False


def changed_rows(session) -> set:
    """The rows the pending changes of ``session`` (new, changed and deleted objects) may move."""
    found = set()
    for objects, which in ((session.new, 0), (session.deleted, 1), (session.dirty, 2)):
        for obj in objects:
            found.update(_moved(obj, which))
    return found


def _before_flush(session, flush_context, instances) -> None:
    found = changed_rows(session)
    if found:
        _note(session, found)


def _columns_written(statement):
    """The names of the columns an UPDATE statement sets, or None when they cannot be told."""
    values = getattr(statement, "_values", None) or dict(getattr(statement, "_ordered_values", None) or ())
    if not values:
        return None
    return {getattr(column, "key", None) or getattr(column, "name", None) or str(column) for column in values}


def _on_execute(state) -> None:
    """An INSERT, UPDATE or DELETE the session runs for a model (a Core statement, a query's update() or delete()):
    the rows its table moves, as the flush notes them for objects. A use counted is not watched (see _gave_back)."""
    if not (state.is_insert or state.is_update or state.is_delete):
        return
    table = getattr(getattr(state.statement, "table", None), "name", None)
    if table in _KEYED:
        _note(state.session, {key for keys in _KEYED[table].values() for key in keys})
        return
    rule = _CHANGES.get(table)
    if rule is None:
        return
    if state.is_insert:
        # An account inserted by a statement may carry a choice of its own, a run's id or a room's mark, or be from
        # outside: counted, the safe side.
        moved = rule[0] or ((PRIVACY, RUN_ADMINISTRATORS, SECURE_ROOMS, FROM_OUTSIDE, GROUP_CHOICES)
                            if table == "users" else ())
    elif state.is_delete:
        moved = rule[1]
    else:
        written = _columns_written(state.statement)
        moved = tuple(key for column, keys in rule[2].items() if written is None or column in written
                      for key in keys)
    if moved:
        _note(state.session, moved, _any_subject(moved))


# The tables whose objects can move a row that has an Each: only their objects are looked at after a flush.
def _each_tables() -> frozenset:
    each = {row.key for row in ROWS if row.each is not None}
    return frozenset(table for table, rule in _CHANGES.items()
                     if each & {*rule[0], *rule[1], *(key for keys in rule[2].values() for key in keys)})


def _after_flush(session, flush_context) -> None:
    """The subjects each flushed object is about, for the rows with an Each it moves (Each.of). Read after the flush,
    when a new object has its id; the lists and the changes of the flush are still there."""
    tables = _each_tables()
    found: dict = {}
    for objects, which in ((session.new, 0), (session.deleted, 1), (session.dirty, 2)):
        for obj in objects:
            if getattr(type(obj), "__tablename__", None) not in tables:
                continue
            for key in _moved(obj, which):
                each = BY_KEY[key].each if key in BY_KEY else None
                if each is None:
                    continue
                ids = each.of(obj, which)
                before = found.get(key, set())
                found[key] = None if ids is None or before is None else before | set(ids)
    if found:
        _note(session, (), found)


def _before_commit(session) -> None:
    if session.in_nested_transaction():
        return
    found = changed_rows(session)
    if not found and not _noted(session):
        return
    session.flush()     # the transaction's last changes, so the questions read them
    keys = set(_noted(session)) | found
    # The subjects each row's change touched (None, or a key with none kept: the whole question).
    subjects = dict(_noted_subjects(session))
    session.info.pop(_MARKED, None)
    now = _utcnow()
    for key in KEYS:            # in their order: the rows' locks are always taken the same way
        if key not in keys:
            continue
        among = subjects.get(key)
        if not _postgres(session):
            sync(session, key, now=now, among=among)
            continue
        # In a savepoint: a row that cannot be brought in line (its turn not given within the connection's lock
        # timeout, a database still without a column the question reads) never stops the change. The row is written
        # without asking instead, the safe side: an earlier release is refused until the next start, pass or
        # downgrade-blockers asks again. Only when even that write fails does the commit fail.
        point = session.begin_nested()
        try:
            sync(session, key, now=now, among=among)
            point.commit()
        except Exception as exc:  # noqa: BLE001 -- answered by the write below
            point.rollback()
            _write_without_asking(session, key, now, exc)


def _write_without_asking(session, key: str, now, exc) -> None:
    from app.core import recording_marker
    print(f"Warning: the rollback marker {key} was not brought in line ({type(exc).__name__}); it is written until "
          "the next check")
    recording_marker._ensure_table(session)
    reason, undo = texts(key)
    recording_marker.write_row(session, key, required_version(key), reason, undo, now)


# Set on the Session class once install() has added the listeners to it.
_INSTALLED = "_rollback_markers_installed"


def install() -> None:
    """Listen on every session for the changes that move a row, and bring the rows in line before each commit.
    Idempotent; app/core/models.py calls it when it is imported, before any session of the app exists (adding a
    listener to the Session class while SQLAlchemy runs its listeners breaks that run: app/core/after_commit.py)."""
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    if getattr(Session, _INSTALLED, False):
        return
    event.listen(Session, "before_flush", _before_flush)
    event.listen(Session, "after_flush", _after_flush)
    event.listen(Session, "do_orm_execute", _on_execute)
    event.listen(Session, "before_commit", _before_commit)
    setattr(Session, _INSTALLED, True)
