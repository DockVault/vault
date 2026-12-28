"""Secure rooms: closed spaces where the deployment's own people work with people from outside it.

A room has members, each with a role:

- ``admin``: only the deployment's own people. They decide the allow list, the room's guest maximum, its roles and
  its life. A room always keeps at least one active admin of the deployment's own.
- ``manager``: may add and remove people. A manager from outside adds only people from outside whose confirmed
  address the allow list lets in, and removes only people from outside of their own side (the domain they came in
  with). ``overseer`` marks a manager who reads every channel but those marked internal-only.
- ``member``.

Nobody from outside the deployment joins a room unless its allow list lets them in: a domain (any confirmed address
at exactly that domain) or one address. A room starts with an empty list. An address counts only once the vault has
confirmed it (app/core/email_confirmation.py); a domain on the list proves nothing about an address nobody confirmed.

Limits: PLAN_MAX_ROOMS (rooms), PLAN_MAX_GUESTS_PER_ROOM (people from outside in one room, which the room's admins
may lower), PLAN_MAX_GUESTS_TOTAL (people from outside across all rooms, each counted once). People from outside take
no PLAN_MAX_USERS place. Changes that add a room or a guest take the rooms lock (0x726d), so two at once cannot both
pass a limit.

A room someone is not in answers as not found, the same as one that does not exist: nothing tells a person which
rooms there are. A closed room is read-only.
"""
from __future__ import annotations

import re
import uuid
from datetime import timedelta
from typing import NamedTuple, Optional

from app.core import after_commit
from app.core import profile_photos
from app.core import room_settings as rs

LOCK = 0x726d
ROOMS_KEY = "rooms"          # making a room (PLAN_MAX_ROOMS)
GUESTS_KEY = "guests"        # adding a person from outside (PLAN_MAX_GUESTS_TOTAL)

ADMIN = "admin"
MANAGER = "manager"
MEMBER = "member"
ROLES = (ADMIN, MANAGER, MEMBER)

ACTIVE = "active"
CLOSED = "closed"

NAME_MAX = 120
MAX_ALLOW_ENTRIES = 500

CREATE_LIMIT = (20, 3600, "room_create")
CHANGE_LIMIT = (120, 60, "room_change")
PEOPLE_LIMIT = (60, 60, "room_people")

NOT_FOUND = "Room not found."
READ_ONLY = "This room is closed; nothing in it can be changed."

# Mail services anyone may get an address at. Letting one of them in lets in anyone, so it asks to be confirmed.
PUBLIC_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
    "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net",
    "gmx.de", "web.de", "mail.com", "zoho.com", "yandex.com", "yandex.ru", "mail.ru", "tutanota.com", "tuta.io",
    "fastmail.com", "hey.com", "qq.com", "163.com", "126.com",
})

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class RoomError(Exception):
    def __init__(self, status: int, detail: str, code: Optional[str] = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.code = code            # what a page tells apart from other refusals of this status (UNCONFIRMED_SIGN_UP)


# --------------------------------------------------------------------------- who may use rooms

def is_external(user) -> bool:
    from app.core.models import RoleEnum
    return getattr(user, "role", None) == RoleEnum.EXTERNAL


def refusal(user, *, record_only: bool = False) -> Optional[str]:
    """Why ``user`` may not use rooms now, or None. ``record_only``: asked for the administrators' record of rooms
    alone (overview), which a temporary administrator may read (app/core/run_admins.py); it may do nothing else."""
    if not rs.value(rs.ENABLED):
        return "Secure rooms are turned off on this vault."
    if getattr(user, "_is_temp_session", False):
        return "A temporary credential cannot use secure rooms."
    if not getattr(user, "is_active", False):
        return "This account is not active."
    from app.core import run_admins
    if run_admins.is_one(user) and not record_only:
        return run_admins.NO_ROOMS
    return None


SECOND_FACTOR = ("This room asks for a sign-in with a second factor. Add an authenticator app in your account's "
                 "security settings, then sign in again.")


def second_factor_refusal(room, user) -> Optional[str]:
    """Why ``user``'s sign-in does not reach ``room``, which asks for a second factor, or None. A sign-in counts when
    it had two kinds of factor (its token's mfa_at); a request not made with such a token (none, or another door)
    does not."""
    if not getattr(room, "require_second_factor", False):
        return None
    return None if getattr(user, "_mfa_at", None) else SECOND_FACTOR


def require(user) -> None:
    why = refusal(user)
    if why:
        raise RoomError(403, why)


NOT_GIVEN_ROOMS = "An administrator has not given this account the permission to make secure rooms."
ROOMS_WHERE_ADMINISTERED = ("This account administers the vault: make secure rooms where the vault serves its "
                            "administration.")


# A room's vaults are standard ones: the server reads them to preview and to check who may open what.
ONLY_ZERO_KNOWLEDGE = ("This vault allows zero-knowledge vaults only, and a secure room's vaults are standard ones.")
REQUIRES_ZERO_KNOWLEDGE = ("Your organization requires zero-knowledge vaults, and a secure room's vaults are standard "
                           "ones.")
CHANNEL_REQUIRES_ZERO_KNOWLEDGE = (REQUIRES_ZERO_KNOWLEDGE + " Someone in the channel who may make standard vaults can "
                                   "open its files first; then you can use them.")


def vault_type_refusal(db, user=None) -> Optional[str]:
    """Why a room's vault, always a standard one, may not be made here, or None: the deployment allows zero-knowledge
    vaults only (PLAN_ALLOWED_VAULT_TYPES), or, with ``user``, they are required to make only those
    (api_server._resolve_vault_type_for_create, which every other vault's create asks)."""
    from fastapi import HTTPException
    from app.api import api_server as api
    if "standard" not in api._allowed_vault_types():
        return ONLY_ZERO_KNOWLEDGE
    if user is not None:
        try:
            api._resolve_vault_type_for_create(user, "standard", db)
        except HTTPException:
            return REQUIRES_ZERO_KNOWLEDGE
    return None


def creation_refusal(db, user) -> Optional[str]:
    """Why ``user`` may not make a room, or None."""
    why = refusal(user)
    if why:
        return why
    if is_external(user):
        return "Accounts from outside this vault cannot make rooms."
    why = vault_type_refusal(db, user)
    if why:
        return why
    from app.core.endpoint_permissions import endpoint_permission_denial
    try:
        who = rs.value(rs.CREATORS)
    except Exception:  # noqa: BLE001 -- unreadable: the narrowest choice
        who = rs.CREATORS_ADMINS
    if who == rs.CREATORS_PEOPLE:
        if endpoint_permission_denial(db, user, "VAULT_CREATE") is not None:
            return "This account may not make rooms."
        return None
    if who == rs.CREATORS_GRANTED:
        # An administrator passes (endpoint_permission_denial); anyone else holds the permission an administrator
        # gave. A temporary credential never reaches here (refusal above).
        if endpoint_permission_denial(db, user, "ROOM_CREATE") is not None:
            # An administrator's account where the administration is not served acts as a user, which holds the
            # user role's defaults only: a grant does not help it, so it is told where to make the room instead.
            from app.core.admin_power import administration_elsewhere
            if administration_elsewhere(user):
                return ROOMS_WHERE_ADMINISTERED
            return NOT_GIVEN_ROOMS
        return None
    from app.core.admin_power import acts_as_admin
    if not acts_as_admin(user):
        return "Only administrators may make rooms on this vault."
    return None


# --------------------------------------------------------------------------- limits and turns

def _ceiling(name: str) -> Optional[int]:
    """A PLAN_* ceiling: None when unlimited (negative), else the number."""
    from app.core.config import settings
    value = int(getattr(settings, name, -1))
    return None if value < 0 else value


def _turn(db, *keys) -> None:
    """The rooms lock for each key, in the order given (PostgreSQL). Deployment-wide keys come before a room's, and
    nothing that holds a room's key takes a deployment-wide one. A room's turn comes before a conversation's lock
    (app/core/chat.py _lock: deleting a channel takes the room's turn, then the channel's lock, then its group call's
    row), and nothing that holds a conversation's lock or a call's row takes a room's turn. So two changes never wait
    on each other in a circle. What this transaction read of the settings before the wait is dropped, as every turn
    does."""
    if db.get_bind().dialect.name != "postgresql":
        return
    from sqlalchemy import text
    from app.core import settings_store
    for key in keys:
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": LOCK, "k": str(key)})
        settings_store.forget(db)


def _hold(db, me, room_id, *wide, second_factor: bool = True):
    """Take the room's turn (after the deployment-wide keys ``wide``), then read the room and ``me``'s place in it
    afresh: every check a change makes is made on what holds while it holds the turn, never on what was read
    before the wait (an object read earlier in the session is read again)."""
    rid = _uuid(room_id)
    _turn(db, *wide, rid)
    db.expire_all()
    return find(db, me, rid, second_factor=second_factor)


def _hold_channel(db, me, room_id, channel_id):
    _hold(db, me, room_id)
    return find_channel(db, me, room_id, channel_id)


def guest_ids(db, room_id) -> list:
    """The accounts from outside the deployment in ``room_id``."""
    from app.core.models import RoleEnum, RoomMember, User
    rows = (db.query(RoomMember.user_id).join(User, User.id == RoomMember.user_id)
            .filter(RoomMember.room_id == room_id, User.role == RoleEnum.EXTERNAL).all())
    return [r[0] for r in rows]


def guests_total(db) -> int:
    """People from outside in any room, each counted once, and the active accounts a room's invitation made that are
    in no room now: such an account takes no user place (app/core/host_accounts.py places_taken), so it keeps its
    guest place until it is deactivated or deleted."""
    from sqlalchemy import and_, func, select, union
    from app.core.models import RoleEnum, RoomMember, User
    in_rooms = (select(RoomMember.user_id.label("uid")).join(User, User.id == RoomMember.user_id)
                .where(User.role == RoleEnum.EXTERNAL))
    made = select(User.id.label("uid")).where(and_(User.room_guest.is_(True), User.role == RoleEnum.EXTERNAL,
                                                   User.is_active.is_(True)))
    both = union(in_rooms, made).subquery()
    return db.execute(select(func.count()).select_from(both)).scalar() or 0


def guest_maximum(room) -> Optional[int]:
    """The most people from outside ``room`` takes: its own number within PLAN_MAX_GUESTS_PER_ROOM (None: none)."""
    ceiling = _ceiling("plan_max_guests_per_room")
    own = room.max_guests
    if own is None:
        return ceiling
    return own if ceiling is None else min(own, ceiling)


# --------------------------------------------------------------------------- names and addresses

def _seal(row_id, text: str) -> str:
    from app.core.security import encrypt_chat_field
    return encrypt_chat_field(row_id, text, "room_name")


def name_of(room) -> str:
    from app.core.security import decrypt_chat_field
    try:
        return decrypt_chat_field(room.id, room.enc_name, "room_name")
    except Exception:  # noqa: BLE001 -- a name that does not open reads as no name, never as its seal
        return ""


def clean_name(name) -> str:
    from app.core import chat
    if not isinstance(name, str):
        raise RoomError(400, "A room's name is text.")
    try:
        name = " ".join(chat.clean_text(name, limit=NAME_MAX * 4).split())
    except chat.ChatError as exc:
        raise RoomError(exc.status, exc.detail)
    if not name:
        raise RoomError(400, "A room needs a name.")
    if len(name) > NAME_MAX:
        raise RoomError(400, f"A room's name holds at most {NAME_MAX} characters.")
    return name


def clean_domain(value) -> str:
    """A domain as the allow list holds it: lower case, in its ASCII form, without a leading ``@`` or a final dot.
    Refused (400) unless it has at least two labels."""
    if not isinstance(value, str):
        raise RoomError(400, "A domain is text.")
    value = value.strip().lstrip("@").rstrip(".").lower()
    try:
        value = value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise RoomError(400, "That is not a domain.")
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels) \
            or labels[-1].isdigit():
        raise RoomError(400, "That is not a domain.")
    return value


def clean_address(value) -> str:
    """An address as the allow list holds it: as the vault compares addresses, its domain in ASCII form."""
    from app.core.email_identity import normalize_email
    if not isinstance(value, str) or value.count("@") != 1:
        raise RoomError(400, "That is not an email address.")
    local, _, domain = value.strip().partition("@")
    if not local or len(local) > 64:
        raise RoomError(400, "That is not an email address.")
    address = normalize_email(f"{local}@{clean_domain(domain)}")
    if not address:
        raise RoomError(400, "That is not an email address.")
    return address


def entry_detail(kind: str, value: str) -> dict:
    """An allow-list entry as an audit row's details: a domain as ``domain``, an address as ``email`` (recorded as
    the deployment records email addresses)."""
    return {"kind": kind, "domain" if kind == "domain" else "email": value}


def domain_of(address: Optional[str]) -> Optional[str]:
    if not address or "@" not in address:
        return None
    try:
        return clean_domain(address.rsplit("@", 1)[1])
    except RoomError:
        return None


def _same_side(one: Optional[str], other: Optional[str]) -> bool:
    """Whether two people from outside are of one side (company) in a room. A side that is not known (an account made
    external with no address) matches no side, not even another that is not known."""
    return one is not None and one == other


# --------------------------------------------------------------------------- finding a room

def _uuid(value):
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise RoomError(404, NOT_FOUND)


def membership(db, room_id, user_id):
    from app.core.models import RoomMember
    return db.get(RoomMember, (room_id, user_id))


def find(db, me, room_id, *, second_factor: bool = True):
    """``(room, my membership)`` for a room ``me`` is in. Not found otherwise, whether or not the room exists; also
    an erased room, and a closed one for someone from outside. A room that asks for a sign-in with a second factor
    refuses one without it (``second_factor`` False: only to leave it, which shows nothing of the room)."""
    from app.core.models import Room
    require(me)
    rid = _uuid(room_id)
    mine = membership(db, rid, me.id)
    room = db.get(Room, rid) if mine is not None else None
    if room is None or not reachable(room, me):
        raise RoomError(404, NOT_FOUND)
    why = second_factor_refusal(room, me) if second_factor else None
    if why:
        raise RoomError(403, why)
    return room, mine


def reachable(room, user) -> bool:
    """Whether ``room``'s state lets ``user``, one of its members, in: an open room; a closed one only for the
    deployment's own people; an erased one for nobody."""
    if room.state == ACTIVE:
        return True
    return room.state == CLOSED and not is_external(user)


def _writable(room) -> None:
    if room.state != ACTIVE:
        raise RoomError(409, READ_ONLY)


def _is_admin(mine, me) -> bool:
    """An admin of the room: one of the vault's own people with the role. An account an administrator made
    external since keeps no admin power here (account_changed takes the role away at once)."""
    return mine.room_role == ADMIN and not is_external(me)


def _need_admin(mine, me) -> None:
    if not _is_admin(mine, me):
        raise RoomError(403, "Only the room's admins may do that.")


def _need_manager(mine) -> None:
    if mine.room_role not in (ADMIN, MANAGER):
        raise RoomError(403, "Only the room's admins and managers may do that.")


def _active_internal_admins(db, room_id) -> list:
    from app.core.models import RoleEnum, RoomMember, User
    rows = (db.query(RoomMember.user_id).join(User, User.id == RoomMember.user_id)
            .filter(RoomMember.room_id == room_id, RoomMember.room_role == ADMIN, User.is_active.is_(True),
                    User.role != RoleEnum.EXTERNAL).all())
    return [r[0] for r in rows]


# --------------------------------------------------------------------------- the allow list

def allow_entries(db, room_id) -> list:
    from app.core.models import RoomAllowEntry
    return (db.query(RoomAllowEntry).filter(RoomAllowEntry.room_id == room_id)
            .order_by(RoomAllowEntry.kind, RoomAllowEntry.value).all())


def qualifies(db, room_id, user) -> bool:
    """Whether the allow list of ``room_id`` lets ``user`` in. The deployment's own people need no entry. A person
    from outside needs an address the vault confirmed, named on the list or at a domain on it."""
    if not is_external(user):
        return True
    from app.core import email_confirmation
    from app.core.email_identity import normalize_email
    from app.core.models import RoomAllowEntry
    if not email_confirmation.confirmed(user):
        return False
    address = normalize_email(user.email)
    domain = domain_of(address)
    if not address:
        return False
    hits = db.query(RoomAllowEntry.id).filter(
        RoomAllowEntry.room_id == room_id,
        ((RoomAllowEntry.kind == "address") & (RoomAllowEntry.value == address))
        | ((RoomAllowEntry.kind == "domain") & (RoomAllowEntry.value == (domain or "")))).first()
    return hits is not None


def add_allow(db, me, room_id, kind: str, value, *, confirm_public: bool = False):
    """Let a domain or an address into the room (its admins). A public mail domain is refused (409) unless
    ``confirm_public``: it would let anyone in."""
    from app.core.models import RoomAllowEntry
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    if kind == "domain":
        value = clean_domain(value)
        if value in PUBLIC_DOMAINS and not confirm_public:
            raise RoomError(409, f"Anyone can get an address at {value}. Letting it in lets anyone in who has one.")
    elif kind == "address":
        value = clean_address(value)
    else:
        raise RoomError(400, "An entry is a domain or an address.")
    existing = db.query(RoomAllowEntry).filter(RoomAllowEntry.room_id == room.id, RoomAllowEntry.kind == kind,
                                               RoomAllowEntry.value == value).first()
    if existing is not None:
        return existing, False
    if db.query(RoomAllowEntry).filter(RoomAllowEntry.room_id == room.id).count() >= MAX_ALLOW_ENTRIES:
        raise RoomError(409, f"A room's list holds at most {MAX_ALLOW_ENTRIES} entries.")
    entry = RoomAllowEntry(id=uuid.uuid4(), room_id=room.id, kind=kind, value=value, added_by=me.id)
    db.add(entry)
    db.commit()
    return entry, True


def remove_allow(db, me, room_id, entry_id) -> tuple:
    """Take an entry off the list (its admins). Nobody leaves by it: the answer names the people from outside who
    no longer qualify, for the admin to remove if they choose."""
    from app.core.models import RoomAllowEntry, User
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    eid = _uuid(entry_id)
    entry = db.query(RoomAllowEntry).filter(RoomAllowEntry.id == eid, RoomAllowEntry.room_id == room.id).first()
    if entry is None:
        raise RoomError(404, "Entry not found.")
    removed = {"kind": entry.kind, "value": entry.value}
    db.delete(entry)
    db.flush()
    stranded = [uid for uid in guest_ids(db, room.id) if not qualifies(db, room.id, db.get(User, uid))]
    db.commit()
    return removed, stranded


# --------------------------------------------------------------------------- rooms

def create(db, me, name):
    """Make a room, its maker its first admin. Refused past PLAN_MAX_ROOMS."""
    from app.core.models import Room, RoomMember
    why = creation_refusal(db, me)
    if why:
        if why == NOT_GIVEN_ROOMS:
            from app.core.endpoint_permissions import _audit_endpoint_denial
            _audit_endpoint_denial(db, me, "ROOM_CREATE", "missing_required_group")
        raise RoomError(403, why)
    name = clean_name(name)
    _turn(db, ROOMS_KEY)
    ceiling = _ceiling("plan_max_rooms")
    if ceiling is not None and db.query(Room).count() >= ceiling:
        raise RoomError(409, "This vault holds as many rooms as its plan allows.")
    room = Room(id=uuid.uuid4(), state=ACTIVE, created_by=me.id)
    room.enc_name = _seal(room.id, name)
    db.add(room)
    db.flush()
    db.add(RoomMember(room_id=room.id, user_id=me.id, room_role=ADMIN, invited_by=None))
    db.flush()
    _tie_if_held(db, room.id, me.id)
    _make_general(db, room, me)
    _sync(db, room.id, me.id)
    db.commit()
    return room


def rename(db, me, room_id, name):
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    name = clean_name(name)
    room.enc_name = _seal(room.id, name)
    db.commit()
    return room


def set_guest_maximum(db, me, room_id, maximum: Optional[int]):
    """The room's own guest maximum (its admins): None for the plan's, otherwise 0 up to PLAN_MAX_GUESTS_PER_ROOM.
    Lower than the guests already in it is allowed: nobody leaves, and nobody more comes in."""
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    if maximum is not None:
        if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 0:
            raise RoomError(400, "The guest maximum is a number, 0 or more.")
        ceiling = _ceiling("plan_max_guests_per_room")
        if ceiling is not None and maximum > ceiling:
            raise RoomError(400, f"This vault's plan allows at most {ceiling} guests in a room.")
    room.max_guests = maximum
    db.commit()
    return room


def my_rooms(db, me) -> list:
    """``[(room, membership)]`` for the rooms ``me`` is in, newest first."""
    from app.core.models import Room, RoomMember
    require(me)
    rows = (db.query(Room, RoomMember).join(RoomMember, RoomMember.room_id == Room.id)
            .filter(RoomMember.user_id == me.id).order_by(Room.created_at.desc()).all())
    return [(r, m) for r, m in rows if reachable(r, me)]


def unread(db, me) -> dict:
    """``me``'s unread messages and missed calls: {"total", "rooms": [{"id", "unread", "members", "channels": [{"id",
    "unread", "missed_calls", "muted"}]}]}, ``missed_calls`` being how many of ``unread`` are calls. A muted channel
    keeps its own number and is in neither the room's nor the total. ``members``: how many people the room has, as its
    card says; the page spreads its next question over them. A room that asks for a second factor this sign-in did not
    use is left out, as its card shows no number."""
    from sqlalchemy import func
    from app.core import chat
    from app.core.models import RoomMember
    ids = [r.id for r, _ in my_rooms(db, me) if not second_factor_refusal(r, me)]
    found = chat.unread_in_rooms(db, me, ids)
    people = dict(db.query(RoomMember.room_id, func.count(RoomMember.user_id)).filter(RoomMember.room_id.in_(ids))
                  .group_by(RoomMember.room_id).all()) if ids else {}
    out = [{"id": str(rid), "unread": sum(n.total for _, n, muted in found[rid] if not muted),
            "members": people.get(rid, 0),
            "channels": [{"id": str(c), "unread": n.total, "missed_calls": n.calls, "muted": muted}
                         for c, n, muted in found[rid]]} for rid in ids]
    return {"total": sum(r["unread"] for r in out), "rooms": out}


def listed(db, room, mine, me) -> dict:
    """A room in ``me``'s list: what :func:`view` shows, or, when the room asks for a second factor this sign-in did
    not use, only its name and that it does."""
    if second_factor_refusal(room, me):
        return {"id": str(room.id), "name": name_of(room), "state": room.state, "role": mine.room_role,
                "second_factor_needed": True}
    return view(db, room, mine)


def view(db, room, mine) -> dict:
    """What a member sees of a room. Its admins and managers see the allow list (a manager invites within it)."""
    from app.core.models import RoomMember, User
    guests = len(guest_ids(db, room.id))
    out = {
        "id": str(room.id),
        "name": name_of(room),
        "state": room.state,
        "role": mine.room_role,
        "overseer": bool(mine.overseer),
        "created_at": room.created_at.isoformat() if room.created_at else None,
        "closes_at": room.closes_at.isoformat() if room.closes_at else None,
        "closed_at": room.closed_at.isoformat() if room.closed_at else None,
        "retention_days": room.retention_days,
        "retention_effective_days": retention_of(room),
        "retention_ceiling_days": retention_ceiling(),
        "erasure_due_at": due.isoformat() if (due := erasure_due_at(room)) else None,
        "members": db.query(RoomMember).filter(RoomMember.room_id == room.id).count(),
        "guests": guests,
        "guest_maximum": guest_maximum(room),
        "general_id": str(general.id) if (general := _general(db, room.id)) is not None else None,
        "unread": _unread(db, room.id, mine.user_id),
        "require_second_factor": bool(room.require_second_factor),
    }
    viewer = db.get(User, mine.user_id)
    inside = viewer is not None and not is_external(viewer)
    if inside and mine.room_role in (ADMIN, MANAGER):
        # The list names other sides' domains and addresses: the vault's own admins and managers only.
        out["allow"] = [{"id": str(e.id), "kind": e.kind, "value": e.value} for e in allow_entries(db, room.id)]
    if inside and mine.room_role == ADMIN:
        out["own_guest_maximum"] = room.max_guests
        # The room's whole total counts channels a member may not be in: its admins only.
        out["storage_used"], out["storage_limit"] = storage_used(db, room.id), storage_limit()
        out["plan_guest_maximum"] = _ceiling("plan_max_guests_per_room")
    return out


def _unread(db, room_id, user_id) -> int:
    """New messages for ``user_id`` across the room's channels they are in and have not muted."""
    from app.core import chat
    from app.core.models import User
    user = db.get(User, user_id)
    if user is None:
        return 0
    return sum(c["unread"] for c in chat.list_for(db, user, room_id=room_id) if not c["muted"])


def members(db, me, room_id) -> list:
    """The room's people as a member sees them. A person from outside sees the deployment's people by name, and the
    people from outside of other sides too: everyone in a room knows who else is in it. Addresses go to the room's
    admins and managers: a guest's (the room's list let it in) to those of the vault's own, and a manager from
    outside their own side's; an address of one of the vault's own only as a vault's member list would show it
    (contacts.emails_shown: not of one who hid from their contacts too; under exact_username or off, or with
    share_with_contacts_only, a contact's; none while the deployment shows addresses to administrators only)."""
    from app.core.models import RoomMember, User
    room, mine = find(db, me, room_id)
    outside_me = is_external(me)
    rows = (db.query(RoomMember, User).join(User, User.id == RoomMember.user_id)
            .filter(RoomMember.room_id == room.id).order_by(User.username).all())
    shown = set()
    if mine.room_role in (ADMIN, MANAGER) and not outside_me:
        from app.core import contacts
        pol, scope = _discovery(db)
        shown = contacts.emails_shown(db, me, [u.id for _m, u in rows if not is_external(u)], pol, scope=scope)
    out = []
    for member, user in rows:
        item = {
            "id": str(user.id),
            "username": user.username,
            "name": user.username,          # a full name is only for app/core/person_card.py to show
            "role": member.room_role,
            "overseer": bool(member.overseer),
            "external": is_external(user),
            # Which company someone from outside comes from: told to the vault's own people, and to people from
            # outside of the same side, never across sides.
            "side": member.side if (not outside_me or _same_side(member.side, mine.side)) else None,
            "active": bool(user.is_active),
        }
        # Addresses: the vault's own admins and managers see the guests' and those of their own people the member
        # lists would show them; a manager from outside their own side's.
        if mine.room_role in (ADMIN, MANAGER):
            if outside_me:
                show = is_external(user) and _same_side(member.side, mine.side)
            else:
                show = is_external(user) or shown is None or str(user.id) in shown
            if show:
                item["email"] = user.email
        out.append(item)
    return profile_photos.add_to(db, me, out)


# --------------------------------------------------------------------------- people

# The one answer to an account that may not be added, whoever asks: nobody by that id, one switched off, a temporary
# administrator, one of the vault's own the adder may not reach or would not find, someone from outside the room's
# list does not let in (or, for a manager from outside, of another side). Else the id would tell which.
NOBODY_TO_ADD = "No one you may add has that account."


def _discovery(db) -> tuple:
    """The discovery policy in force and the directory_search_scope, from one read of the settings."""
    from app.core import contacts, policy_settings
    blob = contacts.stored_settings(db)
    return contacts.policy(blob=blob), policy_settings.search_scope(blob)


def _strangers(db, me, scope):
    """The department condition a stranger to ``me`` must pass to be found (contacts.visible), or None: under the
    directory_search_scope same_department, sharing a department with ``me``, unless ``me`` acts with administrator
    power, as the search has it."""
    from app.core import contacts
    from app.core.admin_power import acts_as_admin
    if scope != "same_department" or acts_as_admin(me):
        return None
    return contacts.same_department(me.id)


def _own_by_name(db, me, username):
    """The account of the vault's own named exactly ``username`` (byte for byte) that ``me`` may add: one they would
    find by that name (contacts.visible: under prefix and exact_username, a contact or someone findable by anyone, in
    their departments under the department scope; under off, nobody) or one of their contacts, and whom they may
    reach as a vault's access is given (contacts.reach_conditions). One statement, the rule in its WHERE: nobody by
    that name and someone out of reach are the same None. Whoever typed the name knows it, so the names rule of an
    account id (_may_add_own) is not asked."""
    from sqlalchemy import or_
    from app.core import contacts
    from app.core.models import User
    if not isinstance(username, str) or not username:
        return None
    pol, scope = _discovery(db)
    return (db.query(User).filter(
        User.username == username, User.id != me.id, User.admin_run_id.is_(None),
        or_(contacts.visible(me.id, pol, strangers=_strangers(db, me, scope)), contacts.contact_exists(me.id, User.id)),
        *contacts.reach_conditions(me, pol, standing=True, scope=scope)).limit(1).first())


# The most people the room's lookup lists at once.
PEOPLE_LISTED = 20
NOT_FOR_OUTSIDE = "Someone from outside adds people from outside of their own side only."


def charges_lookup(db, me, room_id, text: str = "", *, by_name: bool = False) -> bool:
    """Whether a lookup of a person through the room, its own people search for ``text`` (people_to_add) or an add by
    username (``by_name``, add_member), is charged on the lookup's limits per account and per address. The caller's
    place is checked first, with the answers the lookup and the add give (the room found, an admin or manager; from
    outside, the lookup's refusal), so that a guest or a plain member spends nothing of an address's lookups; an add
    by username from outside, answered as for nobody, is charged nothing. Then charged only where the lookup may find
    a stranger (search.directory_finds_strangers), and for the people search only for text it looks up: typed, and
    under prefix discovery at least contacts.MIN_PREFIX characters."""
    from app.core import contacts
    from app.core import search
    _room, mine = find(db, me, room_id)
    _need_manager(mine)
    if is_external(me):
        if by_name:
            return False
        raise RoomError(403, NOT_FOR_OUTSIDE)
    if not by_name:
        text = (text or "").strip()[:255]
        if not text:
            return False
        if contacts.policy(db).discovery == contacts.PREFIX and len(text) < contacts.MIN_PREFIX:
            return False
    return search.directory_finds_strangers(db, me)


def people_to_add(db, me, room_id, text: str = "", *, limit: int = PEOPLE_LISTED) -> dict:
    """The vault's own people an admin or manager of the vault's own may add to the room, by what they typed, under
    the deployment's discovery rules and not the chat's: ``{"people": [{"id", "username"}], "discovery"}``. Under
    prefix, the start of a username or address (MIN_PREFIX characters at least; an address as
    contacts.address_matches says) of someone they would find; under
    exact_username, the one account of that exact username they would find, then their contacts whose username starts
    with it; under off, their contacts whose username starts with it. With nothing typed, their contacts. Only people
    they may reach (contacts.reach_conditions), not already in the room, ordered by username; each may be added by
    the username listed (_own_by_name). Answers whether or not the chat is on. Someone from outside, and a member who
    adds nobody, are refused."""
    from sqlalchemy import or_
    from app.core import contacts, person_card
    from app.core.models import RoomMember, User
    room, mine = find(db, me, room_id)
    _need_manager(mine)
    if is_external(me):
        raise RoomError(403, NOT_FOR_OUTSIDE)
    pol, scope = _discovery(db)
    text = (text or "").strip()[:255]
    inside = db.query(RoomMember.user_id).filter(RoomMember.room_id == room.id)
    base = (User.id != me.id, User.admin_run_id.is_(None), ~User.id.in_(inside),
            *contacts.reach_conditions(me, pol, standing=True, scope=scope))
    like = contacts.escape_like(text) + "%"
    mine_only = contacts.contact_exists(me.id, User.id)
    if not text or pol.discovery == contacts.OFF:
        named = (User.username.ilike(like, escape="\\"),) if text else ()
        rows = (db.query(User.id, User.username).filter(mine_only, *named, *base)
                .order_by(User.username).limit(limit).all())
    elif pol.discovery == contacts.EXACT:
        exact = contacts.find_exact(db, me.id, text, pol, strangers=_strangers(db, me, scope), narrow=base)
        rows = [exact] if exact else []
        rows += [r for r in contacts.contact_suggestions(db, me.id, text, pol, limit=limit, narrow=base)
                 if not exact or r[0] != exact[0]]
        rows = rows[:limit]
    elif len(text) < contacts.MIN_PREFIX:
        rows = []
    else:
        rows = (db.query(User.id, User.username)
                .filter(contacts.visible(me.id, pol, strangers=_strangers(db, me, scope)),
                        or_(User.username.ilike(like, escape="\\"), contacts.address_matches(me, text)), *base)
                .order_by(User.username).limit(limit).all())
    people = profile_photos.add_to(db, me, [{"id": str(uid), "username": name} for uid, name in rows])
    return {"people": person_card.full_names(db, me, people), "discovery": pol.discovery}


def _may_add_own(db, me, target) -> bool:
    """Whether ``me`` may put ``target``, one of the vault's own, in a room, which shows everyone in it the others'
    names: someone they may reach as a vault's access is given (contacts.reach_conditions: active and not external,
    under directory_search_scope same_department in a department of theirs, and as the discovery policy and the
    person's own choices let them), and whose name the search would not keep from them (contacts.names_shown: under
    exact_username, someone who is not their contact). An administrator acting with administrator power, everyone."""
    from app.core import contacts
    pol, scope = _discovery(db)
    if contacts.reachable_account(db, me, target.id, pol, standing=True, scope=scope) is None:
        return False
    named = contacts.names_shown(db, me, [target.id], pol, scope=scope)
    return named is None or str(target.id) in named


def add_member(db, me, room_id, user_id=None, *, role: str = MEMBER, username=None):
    """Add an account to a room, named by its id or, for one of the vault's own, by its exact username (``username``,
    as the room's lookup lists people: _own_by_name). Admins add anyone the room lets in, as any role (people from
    outside never as admin); managers add members. One of the vault's own is added only by someone who may reach them
    and would find them (_may_add_own, _own_by_name). A manager from outside adds only people from outside of their
    own side (an address at the domain the manager's side is) whom the allow list lets in. Every account that may not
    be added is answered alike (NOBODY_TO_ADD). A person from outside counts against the room's guest maximum and
    PLAN_MAX_GUESTS_TOTAL."""
    from app.core import run_admins
    from app.core.models import RoomMember, User
    room, mine = _hold(db, me, room_id, GUESTS_KEY)
    _need_manager(mine)
    _writable(room)
    if role not in ROLES:
        raise RoomError(400, "A role is admin, manager or member.")
    if role != MEMBER and not _is_admin(mine, me):
        raise RoomError(403, "Only the room's admins may give a role.")
    by_name = username is not None
    if by_name == (user_id is not None):
        raise RoomError(400, "Name one account: its id or its username.")
    if by_name:
        target = None if is_external(me) else _own_by_name(db, me, username)
    else:
        target = db.get(User, _uuid_or_400(user_id))
    if target is None or not target.is_active or run_admins.is_one(target):
        addable = False
    elif by_name:
        addable = True                          # found under the rules, in the one statement that read it
    elif is_external(me):
        addable = (is_external(target) and _same_side(domain_of(target.email), mine.side)
                   and qualifies(db, room.id, target))
    elif is_external(target):
        addable = qualifies(db, room.id, target)
    else:
        addable = _may_add_own(db, me, target)
    if not addable:
        # Whoever adds learns nothing of an account they may not add: one answer for all of them.
        raise RoomError(404, NOBODY_TO_ADD)
    outside = is_external(target)
    if outside and role == ADMIN:
        raise RoomError(403, "A room's admins are people of this vault.")
    if membership(db, room.id, target.id) is not None:
        raise RoomError(409, "That person is already in the room.")
    if outside:
        why = _seats_left(db, room, already_guest=_guest_elsewhere(db, target.id))
        if why:
            raise RoomError(409, why)
    member = RoomMember(room_id=room.id, user_id=target.id, room_role=role, invited_by=me.id,
                        side=domain_of(target.email) if outside else None)
    db.add(member)
    db.flush()
    _tie_if_held(db, room.id, target.id)
    _sync(db, room.id, target.id)
    _general_line(db, room.id, me, "added", [target.id])
    db.commit()
    return member


def left_without_admin(db, user) -> list:
    """The names of the open rooms ``user`` is the only active admin of among the vault's own: made an account from
    outside (which is never a room's admin), it would leave them with nobody to run them. A closed room changes
    nothing more: it is read only, read further only through a compliance case that names it, and erased when its
    keeping time ends; an erased one holds nothing.

    In the rooms' turns, held until the caller's transaction ends: another admin who leaves at the same moment, or is
    made an account from outside too, has gone or waits, and then finds this one gone (app/services/sign_in.py, "The
    order of the locks", 5a)."""
    from app.core.models import Room, RoomMember

    def theirs():
        return sorted((room_id for (room_id,) in db.query(RoomMember.room_id).filter(
            RoomMember.user_id == user.id, RoomMember.room_role == ADMIN)), key=str)
    _turn(db, *theirs())
    out = []
    for room_id in theirs():
        room = db.get(Room, room_id, populate_existing=True)
        if room is None or room.state != ACTIVE:
            continue
        if [a for a in _active_internal_admins(db, room_id) if a != user.id]:
            continue
        out.append(name_of(room))
    return out


def account_changed(db, user, actor=None) -> None:
    """``user``'s account changed under the rooms (an administrator, or single sign-on, set its role): in the
    caller's transaction, before its commit. An account now from outside keeps no admin role or overseer mark in any
    room, and its seats follow (out of every internal-only channel at once), and so do the open invitations it made
    (_withdraw_invitations); one of the vault's own again keeps the room's role it has, and no side. The room's record
    of who changed what is the account's own audit row. A closed or erased room keeps its admins as they were, for the
    record: nobody from outside reaches a closed room, and its channels give an admin from outside no seat. The rooms
    are taken in one order, as two such changes at once each lock a channel of every room they share."""
    from app.core.models import Room, RoomMember
    rows = db.query(RoomMember).filter(RoomMember.user_id == user.id).order_by(RoomMember.room_id).all()
    outside = is_external(user)
    for member in rows:
        if outside:
            room = db.get(Room, member.room_id)
            if member.room_role == ADMIN and room is not None and room.state == ACTIVE:
                member.room_role = MEMBER
            member.overseer = False
            member.side = member.side or domain_of(user.email)
        else:
            member.side = None
    if not outside:
        # One of the vault's own takes a place like any other account from now on.
        user.room_guest = False
    db.flush()
    for member in rows:
        _sync(db, member.room_id, user.id, actor)
        _sync_outside_overseers(db, member.room_id)
        _withdraw_invitations(db, member.room_id, user.id)


def _uuid_or_400(value):
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise RoomError(400, "That is not an account.")


def set_role(db, me, room_id, user_id, *, role: Optional[str] = None, overseer: Optional[bool] = None):
    """Change a member's role or overseer mark (the room's admins). People from outside are never admins; an
    overseer is a manager; the last active admin of the deployment's own keeps the role. The open invitations the
    member made that their new role may not give are withdrawn with the change (``invitations_withdrawn`` on the
    membership returned says how many)."""
    from app.core.models import User
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    target_id = _uuid_or_400(user_id)
    member = membership(db, room.id, target_id)
    if member is None:
        raise RoomError(404, "That person is not in the room.")
    user = db.get(User, target_id)
    new_role = member.room_role if role is None else role
    if new_role not in ROLES:
        raise RoomError(400, "A role is admin, manager or member.")
    if new_role == ADMIN and (user is None or is_external(user)):
        raise RoomError(403, "A room's admins are people of this vault.")
    if member.room_role == ADMIN and new_role != ADMIN:
        if [a for a in _active_internal_admins(db, room.id) if str(a) != str(target_id)] == []:
            raise RoomError(409, "A room keeps at least one admin. Make someone else admin first.")
    new_overseer = bool(member.overseer) if overseer is None else bool(overseer)
    if new_role != MANAGER:
        if overseer:
            raise RoomError(400, "An overseer is a manager.")
        new_overseer = False
    before = (member.room_role, bool(member.overseer))
    member.room_role = new_role
    member.overseer = new_overseer
    db.flush()
    _sync(db, room.id, target_id, me)
    _sync_outside_overseers(db, room.id)
    withdrawn = _withdraw_invitations(db, room.id, target_id)
    db.commit()
    member.invitations_withdrawn = withdrawn       # not a column: for the caller's record
    return member, before


def remove_member(db, me, room_id, user_id) -> tuple:
    """Take someone out of a room, or leave it (``user_id`` is ``me``). Admins remove anyone; a manager of the
    deployment's own removes members; a manager from outside removes members from outside of their own side. The
    last active admin of the deployment's own cannot leave or be removed. The open invitations the person made in
    the room are withdrawn with them (``invitations_withdrawn`` in the answer says how many)."""
    from app.core.models import User
    target_id = _uuid_or_400(user_id)
    leaving = str(target_id) == str(me.id)
    # Leaving needs no second factor: a member the room's rule shuts out may still go.
    room, mine = _hold(db, me, room_id, second_factor=not leaving)
    if not leaving:
        _need_manager(mine)
        _writable(room)
    member = membership(db, room.id, target_id)
    if member is None:
        raise RoomError(404, "That person is not in the room.")
    user = db.get(User, target_id)
    if not leaving and not _is_admin(mine, me):
        if member.room_role != MEMBER:
            raise RoomError(403, "Only the room's admins may remove an admin or a manager.")
        if is_external(me):
            if user is None or not is_external(user) or not _same_side(member.side, mine.side):
                raise RoomError(403, "A manager from outside this vault removes only people from their own side.")
    if member.room_role == ADMIN and not (user is not None and is_external(user)):
        if [a for a in _active_internal_admins(db, room.id) if str(a) != str(target_id)] == []:
            raise RoomError(409, "A room keeps at least one admin. Make someone else admin first.")
    removed = {"role": member.room_role, "external": bool(user is not None and is_external(user))}
    _keep_for_their_cases(db, room.id, target_id)
    db.delete(member)
    db.flush()
    _sync(db, room.id, target_id, me)
    _sync_outside_overseers(db, room.id)
    removed["invitations_withdrawn"] = _withdraw_invitations(db, room.id, target_id)
    _general_line(db, room.id, me, "left" if leaving else "removed", [] if leaving else [target_id])
    db.commit()
    return removed, leaving


def _keep_for_their_cases(db, room_id, user_id) -> None:
    """Someone a hold keeps (hold_refusals.custodian_keeping: a case about them, or about their chats) who leaves
    the room or is removed from it leaves it kept for those cases (compliance_case_rooms, which
    hold_refusals.room_keeping reads), as while they were in it: going does not end what the hold kept of the room.
    Asked under the room's turn and then the turn of holds and deletions (shared, to the commit): a hold placed at the
    same moment waits, and finds them gone."""
    from app.core import hold_refusals, legal_holds
    from app.core.models import ComplianceCase, ComplianceCaseRoom
    keeping = hold_refusals.custodian_keeping(db, user_id)
    if keeping is None:
        return
    for case_id, _number in keeping.standing + keeping.waiting:
        case = db.get(ComplianceCase, case_id)
        legal_holds.tie_room(db, case, room_id, user_id)
        db.query(ComplianceCaseRoom).filter(ComplianceCaseRoom.case_id == case_id, ComplianceCaseRoom.room_id == room_id,
                                            ComplianceCaseRoom.user_id == user_id).update({"left_at": _now()})


def _tie_if_held(db, room_id, user_id) -> None:
    """Someone a hold keeps who joins a room ties it to their cases (legal_holds.tie_room): the room is kept for them
    and its vaults held, as for a room they were in when the hold was placed. Under the turn of holds and deletions,
    shared (custodian_keeping takes it), to the commit. Asked before the person's seats in the channels are written
    (_sync): a seat takes the turn of who is in which conversation (app/core/kept_chats.py TURN), which a hold's
    placement takes after the turn of holds, so the other order would have the two wait for each other."""
    from app.core import hold_refusals, legal_holds
    from app.core.models import ComplianceCase
    keeping = hold_refusals.custodian_keeping(db, user_id)
    if keeping is None:
        return
    for case_id, _number in keeping.standing:
        legal_holds.tie_room(db, db.get(ComplianceCase, case_id), room_id, user_id)


# --------------------------------------------------------------------------- channels

GENERAL = "general"
PRIVATE = "private"
GENERAL_NAME = "General"
MAX_CHANNELS = 200
CHANNEL_NOT_FOUND = "Channel not found."


def _chat_error(exc) -> RoomError:
    return RoomError(exc.status, exc.detail)


def _channels(db, room_id) -> list:
    from app.core.models import ChatConversation
    return (db.query(ChatConversation).filter(ChatConversation.room_id == room_id)
            .order_by(ChatConversation.created_at, ChatConversation.id).all())


def _general(db, room_id):
    from app.core.models import ChatConversation
    return (db.query(ChatConversation)
            .filter(ChatConversation.room_id == room_id, ChatConversation.channel == GENERAL).first())


def _seat(db, conv_id, user_id):
    from app.core.models import ChatMember
    return db.get(ChatMember, (conv_id, user_id))


def _by_role(db, member, user, conv) -> bool:
    """Whether a room role puts ``user`` in channel ``conv``: a room's admins are in every channel, its overseers in
    every one not internal-only. An account from outside holds no admin seat, whatever its row says. An overseer from
    outside reads only where nobody else from outside is of another side: a channel someone from outside of another
    side is in by hand, or, with nobody from outside in it by hand, any channel while the room has an overseer from
    outside of another side (each would read the other there), puts them in it by no role. A side that is not known
    matches none."""
    if member.room_role == ADMIN:
        return not is_external(user)
    if member.room_role != MANAGER or not member.overseer or conv.internal_only:
        return False
    if not is_external(user):
        return True
    others = _outside_sides_by_hand(db, conv, user.id) or _outside_overseer_sides(db, conv.room_id, user.id)
    return all(_same_side(side, member.side) for side in others)


def _outside_sides_by_hand(db, conv, but) -> list:
    """The sides of the people from outside in channel ``conv`` by hand (not by their role), but ``but``: None for
    one whose side is not known, or who is in no room's row any more."""
    from sqlalchemy import and_, or_
    from app.core.models import ChatMember, RoomMember, User
    rows = (db.query(RoomMember.side).select_from(ChatMember)
            .join(User, User.id == ChatMember.user_id)
            .outerjoin(RoomMember, and_(RoomMember.room_id == conv.room_id, RoomMember.user_id == ChatMember.user_id))
            .filter(ChatMember.conversation_id == conv.id, ChatMember.user_id != but, User.role == _external_role(),
                    or_(ChatMember.by_role.is_(None), ChatMember.by_role.is_(False)))
            .all())
    return [side for (side,) in rows]


def _outside_overseer_sides(db, room_id, but) -> list:
    """The sides of the room's overseers from outside, but ``but``."""
    from app.core.models import RoomMember, User
    rows = (db.query(RoomMember.side).join(User, User.id == RoomMember.user_id)
            .filter(RoomMember.room_id == room_id, RoomMember.user_id != but, RoomMember.room_role == MANAGER,
                    RoomMember.overseer.is_(True), User.role == _external_role())
            .all())
    return [side for (side,) in rows]


def _sync_outside_overseers(db, room_id) -> None:
    """Bring every overseer from outside in the room in line (the caller holds the room's turn): which channels they
    read follows who else from outside is in each, so a change to a channel's people or the room's overseers moves
    them."""
    from app.core.models import RoomMember, User
    ids = [uid for (uid,) in db.query(RoomMember.user_id).join(User, User.id == RoomMember.user_id)
           .filter(RoomMember.room_id == room_id, RoomMember.room_role == MANAGER, RoomMember.overseer.is_(True),
                   User.role == _external_role()).all()]
    for uid in ids:
        _sync(db, room_id, uid)


def _sync(db, room_id, user_id, actor=None, new_channel=None) -> None:
    """Bring ``user_id``'s seats in the room's channels in line with their membership and role (the caller holds the
    room's turn): out of every channel when out of the room; in General while in it; in each channel their role puts
    them in, from its start; out of a channel their role no longer puts them in, unless someone added them to it. A
    person from outside is taken out of an internal-only channel whatever put them there. Each channel other than
    General they are taken out of gets a line saying so (_seat_gone), as General gets one from the caller: what a case
    on their chats covers there ends at it.

    An overseer from outside reads from its start only a channel made while their role put them in it
    (``new_channel``, the one being made): seated in any other, they read from its newest message on, and its files
    stay closed to them (_late_outside_seat), since another side may have been in it before."""
    from app.core.models import ChatMember, User
    member = membership(db, room_id, user_id)
    user = db.get(User, user_id)
    for conv in _channels(db, room_id):
        seat = _seat(db, conv.id, user_id)
        if member is None or user is None or (conv.internal_only and is_external(user)):
            if seat is not None:
                _lose_seat(db, conv, seat, user, actor)
            continue
        if conv.channel == GENERAL:
            if seat is None:
                db.add(ChatMember(conversation_id=conv.id, user_id=user_id, place="member",
                                  joined_seq=conv.last_seq or 0))
            elif seat.by_role:
                seat.by_role = None
        elif _by_role(db, member, user, conv):
            if seat is None:
                late = is_external(user) and conv.id != new_channel
                db.add(ChatMember(conversation_id=conv.id, user_id=user_id, place="member",
                                  joined_seq=(conv.last_seq or 0) if late else 0, by_role=True))
        elif seat is not None and seat.by_role:
            _lose_seat(db, conv, seat, user, actor)
    db.flush()


def _seat_gone(db, conv, user, actor, since: int) -> None:
    """The line in a channel (not General) saying ``user`` is out of it: removed by ``actor``, removed with no one
    named when nobody did it (an account made one from outside by single sign-on, say), or left when they went
    themselves. It keeps ``since``, the message after which they read there: a seat by role comes with no line, and an
    overseer from outside can have come late to it. None for an account already gone."""
    from app.core import chat
    if conv.channel == GENERAL or user is None:
        return
    locked = chat._lock(db, conv.id)
    if actor is None or str(actor.id) != str(user.id):
        chat._system(db, locked, actor, "removed", targets=[user.id], since=since)
    else:
        chat._system(db, locked, user, "left", since=since)


# A seat in a private channel that goes with a change elsewhere (a role, a removal from the room, an account made
# external, someone of another side added to a channel) is told to the channel once the change commits, through
# the after-commit dispatcher: the page of the person who lost it, with the channel open, asks for it, is answered
# that there is none, and lets it go; the others' pages read its people again. General is told by the routes that
# change the room's people, and a channel's own change by its route.
_SEATS_LOST = "room_seats_lost"


def _lose_seat(db, conv, seat, user, actor) -> None:
    """``user``'s seat in ``conv`` goes: the channel is told after the commit, and has its line (_seat_gone)."""
    if conv.channel != GENERAL:
        after_commit.later(db, _SEATS_LOST, (str(conv.id), str(seat.user_id)))
    since = int(seat.joined_seq or 0)
    db.delete(seat)
    _seat_gone(db, conv, user, actor, since)


def _tell_seats_lost(items) -> None:
    import logging
    from app.core import chat, database
    from app.core.models import ChatConversation
    lost = {}
    for conv_id, user_id in items:
        lost.setdefault(conv_id, []).append(user_id)
    for conv_id, people in lost.items():
        try:
            with database.get_db_context() as db:
                conv = db.get(ChatConversation, uuid.UUID(conv_id))
                if conv is None:
                    continue        # deleted meanwhile: its deletion told its people
                told = dict.fromkeys([str(u) for u in chat.member_ids(db, conv.id)] + people)
                chat.nudge(list(told), conv.id, "members", seq=conv.last_seq, db=db)
        except Exception as exc:  # noqa: BLE001 -- the change is committed; the pages catch up by themselves
            logging.getLogger(__name__).warning("a lost seat in a room's channel was not told: %s",
                                                type(exc).__name__)


after_commit.handler(_SEATS_LOST, _tell_seats_lost)


def _sync_channel(db, room_id, conv, *, made: bool = False) -> None:
    """Every member of the room whom their role puts in channel ``conv``: ``made``, the channel is being made (so
    nothing was said or shared in it yet)."""
    from app.core.models import RoomMember
    for member in db.query(RoomMember).filter(RoomMember.room_id == room_id).all():
        _sync(db, room_id, member.user_id, new_channel=conv.id if made else None)


def _late_outside_seat(user, seat) -> bool:
    """Whether ``seat`` is an overseer from outside's seat by role in a channel made before it (_sync): the channel's
    files are closed to it, as what was said before it is."""
    return seat is not None and bool(seat.by_role) and is_external(user) and int(seat.joined_seq or 0) != 0


def _general_line(db, room_id, actor, event: str, targets) -> None:
    """A line in the room's General channel: someone added, removed or leaving."""
    from app.core import chat
    general = _general(db, room_id)
    if general is not None:
        conv = chat._lock(db, general.id)
        chat._system(db, conv, actor, event, targets=targets)


def _make_general(db, room, me) -> None:
    from app.core import chat
    from app.core.models import ChatConversation
    conv = ChatConversation(id=uuid.uuid4(), kind=chat.GROUP, created_by=me.id, room_id=room.id, channel=GENERAL,
                            internal_only=False)
    conv.enc_title = chat.seal(conv.id, GENERAL_NAME, "title")
    db.add(conv)
    db.flush()


def find_channel(db, me, room_id, channel_id):
    """``(room, my room membership, channel)`` for a channel ``me`` is in, of a room they are in. Not found, as for
    no channel at all, for one of another room, one they are not in (a private channel is not known outside it),
    and an internal-only one for someone from outside."""
    from app.core.models import ChatConversation
    room, mine = find(db, me, room_id)
    try:
        cid = _uuid(channel_id)
    except RoomError:
        raise RoomError(404, CHANNEL_NOT_FOUND)
    conv = (db.query(ChatConversation)
            .filter(ChatConversation.id == cid, ChatConversation.room_id == room.id).first())
    if conv is None or (conv.internal_only and is_external(me)):
        raise RoomError(404, CHANNEL_NOT_FOUND)
    _need_seat(db, conv, me)
    return room, mine, conv


def channels(db, me, room_id) -> list:
    """The room's channels ``me`` is in, as the chat lists conversations, newest first, each with ``may_leave``: not
    General, nor a channel their own role in the room puts them in (remove_from_channel refuses both)."""
    from app.core import chat
    from app.core.models import ChatConversation
    room, mine = find(db, me, room_id)
    out = chat.list_for(db, me, room_id=room.id)
    rows = {str(c.id): c for c in db.query(ChatConversation).filter(ChatConversation.room_id == room.id)}
    for entry in out:
        conv = rows.get(entry["id"])       # None: deleted since the list was read
        entry["may_leave"] = conv is not None and conv.channel != GENERAL and not _by_role(db, mine, me, conv)
    return out


def _clean_channel_name(name) -> str:
    from app.core import chat
    try:
        name = chat.clean_title(name)
    except chat.ChatError as exc:
        raise _chat_error(exc)
    if not name:
        raise RoomError(400, "A channel needs a name.")
    return name


def _room_people(db, room_id, ids) -> list:
    """The accounts among ``ids`` that are in the room, as (room membership, user)."""
    from app.core.models import RoomMember, User
    wanted = set()
    for i in ids or []:
        try:
            wanted.add(_uuid(i))
        except RoomError:
            raise RoomError(400, "That is not an account.")
    if not wanted:
        return []
    return (db.query(RoomMember, User).join(User, User.id == RoomMember.user_id)
            .filter(RoomMember.room_id == room_id, RoomMember.user_id.in_(wanted)).all())


def create_channel(db, me, room_id, name, *, people=(), internal_only: bool = False):
    """A private channel of the room (its admins and managers), with ``me`` and the room's people among ``people``.
    An internal-only channel is made by the vault's own people only and never holds anyone from outside."""
    from app.core import chat
    from app.core.models import ChatConversation, ChatMember
    room, mine = _hold(db, me, room_id)
    _need_manager(mine)
    _writable(room)
    internal_only = bool(internal_only)
    if internal_only and is_external(me):
        raise RoomError(403, "Only people of this vault make internal-only channels.")
    name = _clean_channel_name(name)
    if db.query(ChatConversation).filter(ChatConversation.room_id == room.id).count() >= MAX_CHANNELS:
        raise RoomError(409, f"A room holds at most {MAX_CHANNELS} channels.")
    chosen = _room_people(db, room.id, people)
    if internal_only and any(is_external(u) for _m, u in chosen):
        raise RoomError(403, "People from outside this vault are never in an internal-only channel.")
    conv = ChatConversation(id=uuid.uuid4(), kind=chat.GROUP, created_by=me.id, room_id=room.id, channel=PRIVATE,
                            internal_only=internal_only)
    conv.enc_title = chat.seal(conv.id, name, "title")
    db.add(conv)
    db.flush()
    db.add(ChatMember(conversation_id=conv.id, user_id=me.id, place="member"))
    for _m, user in chosen:
        if str(user.id) != str(me.id):
            db.add(ChatMember(conversation_id=conv.id, user_id=user.id, place="member"))
    db.flush()
    chat._system(db, conv, me, "created", title=name)
    _sync_channel(db, room.id, conv, made=True)
    db.commit()
    return conv


def _need_seat(db, conv, me) -> None:
    """``me`` is in the channel (a room's admins and overseers are in every one their role puts them in)."""
    if _seat(db, conv.id, me.id) is None:
        raise RoomError(404, CHANNEL_NOT_FOUND)


def change_channel(db, me, room_id, channel_id, *, name=None, internal_only=None):
    """Rename a channel (its admins and managers who are in it; General by the room's admins only), or mark it
    internal-only (the vault's own admins and managers; never General, and never while someone from outside is in
    it). Internal-only is never lifted: what was said and kept in it was for the vault's own people only. The channel,
    and whether it was internal-only before, as it stood in the room's turn."""
    from app.core import chat
    from app.core.models import ChatMember, User
    room, mine, conv = _hold_channel(db, me, room_id, channel_id)
    was_internal_only = bool(conv.internal_only)
    _need_manager(mine)
    _writable(room)
    _need_seat(db, conv, me)
    if conv.channel == GENERAL and not _is_admin(mine, me):
        raise RoomError(403, "Only the room's admins change General.")
    flip = internal_only is not None and bool(internal_only) != bool(conv.internal_only)
    if flip and is_external(me):
        raise RoomError(403, "Only people of this vault change whether a channel is internal-only.")
    if flip and conv.channel == GENERAL:
        raise RoomError(409, "General holds everyone in the room; it cannot be internal-only.")
    if flip and not internal_only:
        raise RoomError(409, INTERNAL_STAYS)
    name = _clean_channel_name(name) if name is not None else None
    conv = chat._lock(db, conv.id)
    if flip and internal_only:
        outside = (db.query(User).join(ChatMember, ChatMember.user_id == User.id)
                   .filter(ChatMember.conversation_id == conv.id, User.role == _external_role()).all())
        # Whom their room role holds in the channel is told by the rule removal uses (remove_from_channel), not by
        # what seated them: someone added by hand and made an overseer later is held by the role all the same.
        held = [u for u in outside
                if (m := membership(db, room.id, u.id)) is not None and _by_role(db, m, u, conv)]
        if len(held) < len(outside):
            raise RoomError(409, OUTSIDE_IN_CHANNEL)
        if held:
            # Only overseers from outside, in the channel by their role: nobody removes them from it.
            raise RoomError(409, OUTSIDE_OVERSEER_IN_CHANNEL)
    if name is not None:
        conv.enc_title = chat.seal(conv.id, name, "title")
        chat._system(db, conv, me, "renamed", title=name)
    if flip:
        conv.internal_only = bool(internal_only)
        db.flush()
        _sync_channel(db, room.id, conv)
    db.commit()
    return conv, was_internal_only


OUTSIDE_IN_CHANNEL = "People from outside this vault are in this channel; remove them first."
OUTSIDE_OVERSEER_IN_CHANNEL = ("An overseer from outside this vault is in this channel by their role in the room; "
                               "change their role in the room first.")
INTERNAL_STAYS = ("An internal-only channel stays internal-only: what was said and kept in it was for this vault's "
                  "people only. Make a new channel for people from outside.")


def _external_role():
    from app.core.models import RoleEnum
    return RoleEnum.EXTERNAL


def add_to_channel(db, me, room_id, channel_id, people) -> list:
    """Add people of the room to a private channel (its admins and managers who are in it). Nobody from outside the
    vault joins an internal-only channel. An overseer from outside who came late to it by their role is among the
    added (their seat keeps the message they read from; the channel's earlier files open to them, as to anyone added
    by hand). Returns the ids added."""
    from app.core import chat
    from app.core.models import ChatMember
    room, mine, conv = _hold_channel(db, me, room_id, channel_id)
    _need_manager(mine)
    _writable(room)
    _need_seat(db, conv, me)
    if conv.channel == GENERAL:
        raise RoomError(409, "Everyone in the room is in General.")
    conv = chat._lock(db, conv.id)
    chosen = _room_people(db, room.id, people)
    if not chosen:
        raise RoomError(400, "Add people who are in the room.")
    if conv.internal_only and any(is_external(u) for _m, u in chosen):
        raise RoomError(403, "People from outside this vault are never in an internal-only channel.")
    added = []
    for _m, user in chosen:
        seat = _seat(db, conv.id, user.id)
        if seat is None:
            db.add(ChatMember(conversation_id=conv.id, user_id=user.id, place="member", joined_seq=conv.last_seq or 0))
            added.append(str(user.id))
        elif seat.by_role:
            if _late_outside_seat(user, seat):
                added.append(str(user.id))  # the channel's earlier files open to them now: the channel is told
            seat.by_role = None         # now there because someone added them, whatever their role becomes
    if not added:
        db.commit()
        return []
    db.flush()
    chat._system(db, conv, me, "added", targets=sorted(added))
    # Someone from outside of another side now in it takes an overseer from outside out of it (_by_role).
    _sync_outside_overseers(db, room.id)
    db.commit()
    return sorted(added)


def remove_from_channel(db, me, room_id, channel_id, user_id) -> bool:
    """Take someone out of a private channel, or leave it (``user_id`` is ``me``). Its admins and managers who are in
    it remove others; a manager from outside removes only people from outside of their own side. Nobody leaves
    General but by leaving the room, and the room's admins and overseers stay in the channels their role puts them
    in. Returns whether ``me`` left."""
    from app.core import chat
    from app.core.models import User
    room, mine, conv = _hold_channel(db, me, room_id, channel_id)
    target_id = _uuid_or_400(user_id)
    leaving = str(target_id) == str(me.id)
    if not leaving:
        _writable(room)     # leaving a channel stays open in a closed room, as leaving the room does
    _need_seat(db, conv, me)
    if conv.channel == GENERAL:
        raise RoomError(409, "Everyone in the room is in General; leave the room instead.")
    if not leaving:
        _need_manager(mine)
    conv = chat._lock(db, conv.id)
    seat = _seat(db, conv.id, target_id)
    if seat is None:
        raise RoomError(404, "That person is not in the channel.")
    target_member = membership(db, room.id, target_id)
    user = db.get(User, target_id)
    if target_member is not None and user is not None and _by_role(db, target_member, user, conv):
        raise RoomError(409, "The room's admins and overseers are in every channel their role opens to them; "
                             "change their role in the room instead.")
    if not leaving and is_external(me):
        if user is None or not is_external(user) or target_member is None \
                or not _same_side(target_member.side, mine.side):
            raise RoomError(403, "A manager from outside this vault removes only people from their own side.")
    since = int(seat.joined_seq or 0)
    db.delete(seat)
    db.flush()
    # With where they read from (_seat_gone): someone added by hand may have come by their role before that.
    chat._system(db, conv, me, "left" if leaving else "removed", targets=[] if leaving else [target_id], since=since)
    _sync_outside_overseers(db, room.id)
    db.commit()
    return leaving


class ChannelGone(NamedTuple):
    """What the frames telling of a channel's deletion need, read as it was deleted: whether the room asks for a second
    factor, the channel's people, and the group call deleted with it (group_calls.going_on), or None."""
    second_factor: bool
    people: list
    call: object


def delete_channel(db, me, room_id, channel_id) -> ChannelGone:
    """Delete a private channel and what was written in it (the room's admins). General stays while the room does.
    What the frames telling of it need is read under the room's turn and the channel's lock, as the deletion is made:
    a change that waited for either is seen (the room's rule, someone added, a group call started meanwhile, which goes
    with the channel), so the frames reach the sessions the room reaches and everyone the channel had."""
    from app.core import chat, group_calls
    room, mine, conv = _hold_channel(db, me, room_id, channel_id)
    _need_admin(mine, me)
    _writable(room)
    if conv.channel == GENERAL:
        raise RoomError(409, "General stays while the room does.")
    asks = bool(room.require_second_factor)
    from app.core.models import Vault
    # A room a legal hold keeps keeps its channels too: asked under the room's turn, before the channel's lock, in
    # the order the room's erasure and a hold's placement take them (the turn of holds, then a conversation).
    _refuse_while_held(db, me, room, db.query(Vault).filter(Vault.channel_id == conv.id).all())
    # The channel's lock, after the room's turn (as adding people takes them): a group call starts under it, so one
    # started meanwhile is seen here, and none starts until the channel is gone.
    chat._lock(db, conv.id)
    gone = ChannelGone(asks, channel_member_ids(db, conv.id), group_calls.going_on(db, conv.id))
    files = db.query(Vault).filter(Vault.channel_id == conv.id).all()
    # The channel's files go with it, in the same transaction, under the room's turn held to the commit: a vault
    # asked for meanwhile waits, and finds no channel. A legal hold refuses, as for any vault.
    removed = _delete_vault_rows(db, me, files)
    conv = db.get(type(conv), conv.id)
    db.delete(conv)
    db.commit()
    _remove_vault_dirs(db, removed)
    return gone


def channel_member_ids(db, conv_id) -> list:
    from app.core import chat
    return chat.member_ids(db, conv_id)


# --------------------------------------------------------------------------- the room's vaults
#
# A room keeps its files in vaults of its own: vaults with the room's id and no owner (vaults.owner_id is NULL only
# for them; a check constraint keeps every other vault owned). A room-wide vault reaches everyone in the room; a
# channel's vault (vaults.channel_id) reaches the channel's people only, so nobody from outside opens an internal-only
# channel's files there. The server copies or moves them to no vault people from outside open, unless one of the room's
# admins or managers who is one of the vault's own people does it (copy_refusal). What each may do comes from the room
# (vault_powers), asked in the vault access check (app/core/authorization.py): never from vault members, groups or
# shares, which a room vault does not take.

ROOM_VAULT_NAME = "Room files"
CHANNEL_VAULT_NAME = "Channel files"
MAX_ROOM_VAULTS = 20
VAULT_NOT_FOUND = "Vault not found."
STAYS_IN_ROOM = "Files of a secure room stay in the room."
PREVIEW_ONLY = "You can view the files of this room's vault in your browser, but not download or copy them."
KEPT_FROM_GUESTS = ("This channel's files are kept from people from outside, so they are not copied or moved to a "
                    "vault people from outside can open. One of the room's admins or managers may do it, if they are "
                    "not a person from outside themselves.")
VIEW_ONLY_FOR_GUESTS = ("People from outside may only view this vault's files, so they are not copied or moved to a "
                        "vault where people from outside could download them. One of the room's admins or managers "
                        "may do it, if they are not a person from outside themselves.")


def is_room_vault(vault) -> bool:
    return vault is not None and getattr(vault, "room_id", None) is not None


def vault_powers(db, user, vault) -> Optional[dict]:
    """What ``user`` may do in the room vault ``vault``, as the vault access check answers it, or None: nothing.

    Someone in the room reads its room-wide vaults, and a channel's vault when they are in the channel (never an
    internal-only one from outside). While the room is open they add files, and its admins and managers delete
    them; a closed room's vaults are read only. Nobody manages a room vault's access: the room decides it. A vault
    marked read-only lets people from outside view its files in the browser, but not download or add any (``download``
    False)."""
    from app.core.models import ChatConversation, Room
    if not is_room_vault(vault) or refusal(user):
        return None
    member = membership(db, vault.room_id, user.id)
    room = db.get(Room, vault.room_id)
    if member is None or room is None or not reachable(room, user) or second_factor_refusal(room, user):
        return None
    outside = is_external(user)
    if vault.channel_id is not None:
        conv = db.get(ChatConversation, vault.channel_id)
        if conv is None or conv.room_id != room.id or (conv.internal_only and outside):
            return None
        seat = _seat(db, conv.id, user.id)
        if seat is None or _late_outside_seat(user, seat):
            return None
    preview_only = bool(vault.room_read_only) and outside
    writable = room.state == ACTIVE and not preview_only
    return {"read": True, "write": writable, "delete": writable and member.room_role in (ADMIN, MANAGER),
            "manage": False, "download": not preview_only}


def _reaches_guests(db, vault, unknown: bool) -> bool:
    """Whether people from outside the vault may be among those ``vault`` reaches: every room vault but an
    internal-only channel's. ``unknown``: the answer when its channel cannot be read."""
    from app.core.models import ChatConversation
    if vault.channel_id is None:
        return True
    conv = db.get(ChatConversation, vault.channel_id)
    if conv is None:
        return unknown
    return not conv.internal_only


def copy_refusal(db, user, source, dest) -> Optional[str]:
    """Why ``user`` may not copy or move a file from the room vault ``source`` into ``dest``, a vault of the same room,
    or None. Two marks are kept: an internal-only channel's files go to no vault people from outside open, and a vault
    read-only for them sends its files to none where people from outside may download. Nothing else is asked: a
    private channel that is not internal-only is no copy boundary for its members, who may copy its files into a
    room-wide vault. The room's admins and managers who are not people from outside, who decide both marks, may.
    This stops the server's own copy or move, not a person who downloads a file and uploads it again where they may.
    Says nothing of either vault's files or people."""
    if not _reaches_guests(db, dest, unknown=True):
        return None
    if not _reaches_guests(db, source, unknown=False):
        why = KEPT_FROM_GUESTS
    elif bool(source.room_read_only) and not bool(dest.room_read_only):
        why = VIEW_ONLY_FOR_GUESTS
    else:
        return None
    mine = membership(db, source.room_id, user.id)
    if mine is not None and mine.room_role in (ADMIN, MANAGER) and not is_external(user):
        return None
    return why


def download_refused(db, user, vault_id) -> bool:
    """True when ``vault_id`` is a room vault ``user`` may view but not download from (read-only, from outside)."""
    from app.core.models import Vault
    vault = db.query(Vault).filter(Vault.id == vault_id).first() if vault_id is not None else None
    if not is_room_vault(vault):
        return False
    powers = vault_powers(db, user, vault)
    return powers is None or not powers.get("download", False)


def stands_in_for_file_groups(db, user, vault_id) -> bool:
    """Whether the room stands in for the file permission groups ``user`` would need on ``vault_id``: someone from
    outside holds none of those groups, and in a room vault they reach the room is what decides (vault_powers)."""
    from app.core.models import Vault
    if not is_external(user) or vault_id is None:
        return False
    try:
        vault = db.get(Vault, uuid.UUID(str(vault_id)))
    except (ValueError, TypeError):
        return False
    return is_room_vault(vault) and vault_powers(db, user, vault) is not None


def storage_limit() -> Optional[int]:
    """How many bytes the files of one room may take, all its vaults together (rooms_storage_gb), or None: no limit."""
    gib = int(rs.value(rs.STORAGE) or 0)
    return gib * 1024 ** 3 if gib > 0 else None


def storage_used(db, room_id) -> int:
    """What the files of the room's vaults take, in bytes."""
    from sqlalchemy import func
    from app.core.models import Vault
    return int(db.query(func.coalesce(func.sum(Vault.total_size_bytes), 0)).filter(Vault.room_id == room_id).scalar())


def storage_short(db, vault, size: int, *, credit: int = 0) -> Optional[tuple]:
    """``(used, limit)`` in bytes when the room of ``vault`` has no space for ``size`` more, else None (a vault of no
    room: always None). ``credit``: bytes that leave the room's vaults as these arrive (a move between two of them)."""
    if not is_room_vault(vault) or size <= 0:
        return None
    limit = storage_limit()
    if limit is None:
        return None
    used = max(0, storage_used(db, vault.room_id) - int(credit or 0))
    return (used, limit) if used + size > limit else None


def storage_text(limit: int) -> str:
    """What whoever sends a file the room has no space for is told: the limit, not what is stored, which counts the
    files of channels they may not be in."""
    from app.core.account_limits import size_words
    return (f"This room has no space left for this file: its files may take {size_words(limit)} in all. Delete files "
            f"nobody needs, or ask an administrator of this vault for more storage for rooms.")


def take_storage_turn(db, vault) -> None:
    """This transaction's turn at what the room of ``vault`` stores, held until it ends: two files finishing into two
    of its vaults at once read each other's bytes. A turn of its own (a change of the room never waits for a file),
    taken before the vault's row, as the deployment's and an owner's are (VaultService._claim_room)."""
    if is_room_vault(vault) and storage_limit() is not None:
        _turn(db, f"storage:{vault.room_id}")


def _make_vault(db, room, *, channel_id=None, name):
    why = vault_type_refusal(db)
    if why:
        raise RoomError(403, why)
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    from app.core import legal_holds
    # A room a hold keeps: its new vault is held with it, in the transaction that makes it.
    return VaultService(db, PermissionService(db)).create_vault(
        name, None, room_id=room.id, channel_id=channel_id,
        with_vault=lambda vault: legal_holds.hold_new_room_vault(db, room.id, vault.id))


def _vault_dict(db, vault, powers) -> dict:
    return {"id": str(vault.id), "name": vault.name, "channel_id": str(vault.channel_id) if vault.channel_id else None,
            "read_only": bool(vault.room_read_only), "files": int(vault.file_count or 0),
            "size_bytes": int(vault.total_size_bytes or 0),
            "can_add": bool(powers["write"]), "can_download": bool(powers["download"]),
            "can_delete_files": bool(powers["delete"])}


def vaults(db, me, room_id) -> list:
    """The room's vaults ``me`` reaches: the room-wide ones, then their channels' (oldest first)."""
    from app.core.models import Vault
    room, _mine = find(db, me, room_id)
    out = []
    rows = (db.query(Vault).filter(Vault.room_id == room.id, Vault.is_active.is_(True))
            .order_by(Vault.channel_id.isnot(None), Vault.created_at, Vault.id).all())
    for vault in rows:
        powers = vault_powers(db, me, vault)
        if powers is not None:
            out.append(_vault_dict(db, vault, powers))
    return out


def find_vault(db, me, room_id, vault_id):
    """``(room, my membership, vault)`` for a vault of the room ``me`` reaches; not found otherwise."""
    from app.core.models import Vault
    room, mine = find(db, me, room_id)
    try:
        vid = _uuid(vault_id)
    except RoomError:
        raise RoomError(404, VAULT_NOT_FOUND)
    vault = db.query(Vault).filter(Vault.id == vid, Vault.room_id == room.id, Vault.is_active.is_(True)).first()
    if vault is None or vault_powers(db, me, vault) is None:
        raise RoomError(404, VAULT_NOT_FOUND)
    return room, mine, vault


def create_vault(db, me, room_id, name=None):
    """A room-wide vault (the room's admins), up to MAX_ROOM_VAULTS of them."""
    from app.core.models import Vault
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    why = vault_type_refusal(db, me)
    if why:
        raise RoomError(403, why)
    title = clean_name(name) if name else ROOM_VAULT_NAME
    count = (db.query(Vault).filter(Vault.room_id == room.id, Vault.channel_id.is_(None)).count())
    if count >= MAX_ROOM_VAULTS:
        raise RoomError(409, f"A room has at most {MAX_ROOM_VAULTS} vaults of its own.")
    return _make_vault(db, room, name=title)


CHANNEL_FILES_CLOSED = "This channel's files were shared before you could read it."


def channel_vault(db, me, room_id, channel_id):
    """``(vault, made)``: the channel's vault, made the first time someone in the channel asks for it (an open
    room only). One the organization requires to make zero-knowledge vaults does not make it, as they make no other
    standard vault; made by another, they use it as the room allows. An overseer from outside seated after the channel
    was made gets none (_late_outside_seat)."""
    from app.core.models import Vault
    room, _mine, conv = _hold_channel(db, me, room_id, channel_id)
    if _late_outside_seat(me, _seat(db, conv.id, me.id)):
        raise RoomError(403, CHANNEL_FILES_CLOSED)
    existing = db.query(Vault).filter(Vault.channel_id == conv.id).first()
    if existing is not None:
        return existing, False
    _writable(room)
    why = vault_type_refusal(db, me)
    if why:
        raise RoomError(403, CHANNEL_REQUIRES_ZERO_KNOWLEDGE if why == REQUIRES_ZERO_KNOWLEDGE else why)
    return _make_vault(db, room, channel_id=conv.id, name=CHANNEL_VAULT_NAME), True


def change_vault(db, me, room_id, vault_id, *, name=None, read_only=None):
    """Rename a room vault (its admins and managers) or mark it read-only for people from outside or not (the
    vault's own admins and managers: someone from outside does not decide what people from outside may take)."""
    from app.core.models import Vault
    _hold(db, me, room_id)
    room, mine, vault = find_vault(db, me, room_id, vault_id)
    _need_manager(mine)
    _writable(room)
    if read_only is not None and is_external(me):
        raise RoomError(403, "Only this vault's own people decide what people from outside may download.")
    title = clean_name(name) if name is not None else None
    vault = db.query(Vault).populate_existing().filter(Vault.id == vault.id).with_for_update().first()
    if title is not None:
        from app.services.vault_service import _seal_vault_name
        _seal_vault_name(vault, title)
    if read_only is not None:
        vault.room_read_only = bool(read_only)
    db.commit()
    db.refresh(vault)
    return vault


HELD_MEANWHILE = "A legal hold placed meanwhile keeps a vault of this room: nothing was deleted."


def _delete_vault_rows(db, me, vaults) -> list:
    """Delete the rows of the room vaults ``vaults`` and what they hold, in the caller's transaction (it commits, then
    removes their directories with _remove_vault_dirs). A legal hold that keeps anything of one, or messages under a
    hold that point at a file of one, refuses: 409, recorded under its case, nothing deleted; the database's refusal
    (a hold placed after the question) gives the same answer. Returns the ids deleted."""
    from app.core import hold_refusals
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    ids = [v.id for v in vaults]
    for vault_id in ids:
        keeping = hold_refusals.vault_keeping(db, vault_id)
        if keeping is not None:
            answer = _vault_answer(db, me, vault_id, keeping)
            hold_refusals.record(db, me, hold_refusals.VAULT, keeping, vault_id=vault_id)
            raise RoomError(409, answer)
    try:
        VaultService(db, PermissionService(db)).delete_vaults_rows_at_once(ids, me)
    except Exception as exc:
        if not hold_refusals.is_trigger_refusal(exc):
            raise
        db.rollback()
        raise RoomError(409, _held_meanwhile(db, me, ids)) from None
    return ids


def _refuse_while_held(db, me, room, going) -> None:
    """A room a legal hold keeps (_held) keeps each of its vaults and channels as well as itself: deleting one is
    refused as erasing the room is, with the same answer (_kept_answer), recorded the same way (_erase_refused).
    ``going``: the vaults the deletion takes. One that a hold keeps itself is answered first, as its own (_vault_answer),
    and recorded under the cases that keep that vault, with it; then the room."""
    from app.core import hold_refusals
    from app.core.models import Vault
    for vault in sorted(going, key=lambda v: str(v.id)):
        keeping = hold_refusals.vault_keeping(db, vault.id)
        if keeping is not None:
            answer = _vault_answer(db, me, vault.id, keeping)
            hold_refusals.record(db, me, hold_refusals.VAULT, keeping, vault_id=vault.id)
            raise RoomError(409, answer)
    gone = {v.id for v in going}
    others = [v for v in db.query(Vault).filter(Vault.room_id == room.id).order_by(Vault.id).all()
              if v.id not in gone]
    if _held(db, room, others):
        _erase_refused(db, me, room, others, deleting=min(gone, key=str) if gone else None)
        raise RoomError(409, _kept_answer(me))


def _held_meanwhile(db, me, ids) -> str:
    """The database refused to delete one of the vaults ``ids`` (its trigger: a hold placed after the question): the
    refusal recorded under the case that keeps it, and its sentence (_vault_answer). Never raises."""
    from app.core import hold_refusals
    from app.core.admin_power import acts_as_admin
    held, keeping = None, None
    try:
        for vault_id in ids:
            keeping = hold_refusals.vault_keeping(db, vault_id)
            if keeping is not None:
                held = vault_id
                break
    except Exception:  # noqa: BLE001 -- the refusal stands without naming its case
        db.rollback()
        keeping = None
    answer = _vault_answer(db, me, held, keeping) if keeping is not None else None
    hold_refusals.record(db, me, hold_refusals.VAULT, keeping or hold_refusals.Keeping(), vault_id=held)
    return answer or (HELD_MEANWHILE if acts_as_admin(me) else ROOM_KEPT)


def _vault_answer(db, me, vault_id, keeping) -> str:
    """What a refused deletion of a room vault tells ``me``. The vault's own sentence, with its case, for a hold a case
    placed on this vault by name (its scope names the vault: the room's admins are told of those, as a vault's owner
    is) and to one who was told of it (hold_refusals.told_of): who came to run the room later was not. The same
    sentence for the vault's administrators, naming the case only when they may read it. Any other hold, one through the
    room (a case naming the room, or someone held in it) or one of messages that point at its files, is told only as
    the room being kept (_kept_answer): it must not tell the others in the room that someone among them is being
    investigated."""
    from app.core import hold_refusals
    from app.core.admin_power import acts_as_admin
    from app.core.models import ComplianceCaseScope as S
    if acts_as_admin(me) and hold_refusals.named_to(db, me, keeping):
        return hold_refusals.vault_text(keeping)
    cases = {case_id for case_id, _number in keeping.standing + keeping.waiting}
    named = {c for (c,) in db.query(S.case_id).filter(S.kind == "vault", S.target_id == vault_id,
                                                         S.case_id.in_(cases))} if cases else set()
    if cases and named == cases and not keeping.messages_point and hold_refusals.told_of(db, me, cases):
        return hold_refusals.vault_text(keeping)
    if acts_as_admin(me):
        return hold_refusals.vault_text(keeping, named=False)
    return _kept_answer(me)


def _remove_vault_dirs(db, ids) -> None:
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    service = VaultService(db, PermissionService(db))
    for vault_id in ids:
        try:
            service.remove_vault_dir(vault_id)
        except Exception:  # noqa: BLE001 -- the rows are gone; a directory left is the service's own sweep's
            pass


def delete_vault(db, me, room_id, vault_id) -> None:
    """Delete a room-wide vault and its files (the room's admins). A channel's vault goes with its channel."""
    _hold(db, me, room_id)
    room, mine, vault = find_vault(db, me, room_id, vault_id)
    _need_admin(mine, me)
    _writable(room)
    if vault.channel_id is not None:
        raise RoomError(409, "A channel's files go with the channel.")
    _refuse_while_held(db, me, room, [vault])
    gone = _delete_vault_rows(db, me, [vault])
    db.commit()
    _remove_vault_dirs(db, gone)


# --------------------------------------------------------------------------- the second factor

def set_second_factor(db, me, room_id, on: bool):
    """Ask, or stop asking, for a sign-in with a second factor (the room's admins). Turned on, the room refuses every
    sign-in that did not use one, its admins' too, so an admin turns it on only from such a sign-in. Returns the room
    and how many of its people hold no second factor yet (they reach it once they add one and sign in again)."""
    from app.core.active_factors import active_factors
    from app.core.models import RoomMember
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    if not isinstance(on, bool):
        raise RoomError(400, "The second factor is asked for, or not: true or false.")
    if on and not getattr(me, "_mfa_at", None):
        raise RoomError(409, "Sign in with a second factor first: the room would turn you away too.")
    room.require_second_factor = on
    db.commit()
    people = [r[0] for r in db.query(RoomMember.user_id).filter(RoomMember.room_id == room.id).all()]
    without = sum(1 for uid in people if not active_factors(db, uid).can_be_shown) if on else 0
    return room, without


# --------------------------------------------------------------------------- invitations

INVITATION_DAYS = 7
MAX_OPEN_INVITATIONS = 200          # open invitations in one room
INVITATIONS_PER_HOUR = 50           # made in one room
INVITATIONS_PER_ADDRESS_DAY = 5     # made to one address in one room
CODE_MINUTES = 15
CODE_ATTEMPTS = 5                   # wrong codes before a code is spent
CODES_PER_INVITATION = 5
CODE_WAIT_SECONDS = 60
INVITATION_NOT_FOUND = "Invitation not found."
WRONG_CODE = "That code is not right, or it has expired. Ask for a new one."
NOT_YOUR_INVITATION = "This invitation is for another address. Sign in with the account that has it."
# An invitation lets someone from outside the vault in. An account of the vault's own is added to the room by a manager
# instead, so an account made with the wrong role never reaches the room as one of the vault's own through a link.
# What to do then depends on who the person is, so the words name both ways in: someone from outside asks an
# administrator to give the account the role it should have had (the same link then lets it in), and one of the
# vault's own people asks a manager.
NOT_ONE_FROM_OUTSIDE = ("If you are from outside the vault, ask an administrator of the vault to give {it} the role "
                        "External (an account from outside), then {again}. If you are one of the vault's own people, "
                        "ask a manager of the room to add you.")
ONLY_FROM_OUTSIDE = ("This invitation is for someone from outside the vault, and this account is one of the vault's "
                     "own. " + NOT_ONE_FROM_OUTSIDE.format(it="your account", again="open this link again"))
NOT_FROM_OUTSIDE = "not_from_outside"


def _pepper(purpose: str) -> str:
    """The HMAC key for a room invitation's token or code: the invitation pepper (else the JWT secret), apart from
    every other use of it by ``purpose``."""
    from app.core.config import settings
    base = (getattr(settings, "invite_token_pepper", None) or "").strip() or settings.jwt_secret_key
    return f"{base}:room_invitation:{purpose}"


def _hash(value: str, purpose: str) -> str:
    from app.core import invitations
    return invitations.hash_invite_token(value, _pepper(purpose))


def _matches(value: str, purpose: str, stored: Optional[str]) -> bool:
    from app.core import invitations
    return bool(stored) and invitations.invite_tokens_match(value, _pepper(purpose), stored)


def _now():
    from datetime import datetime
    return datetime.utcnow()


def _open(inv, now) -> bool:
    return inv.revoked_at is None and inv.accepted_at is None and inv.expires_at > now


def _open_query(db, now):
    from app.core.models import RoomInvitation
    return db.query(RoomInvitation).filter(RoomInvitation.revoked_at.is_(None), RoomInvitation.accepted_at.is_(None),
                                           RoomInvitation.expires_at > now)


def _may_invite_as(member, user) -> frozenset:
    """The roles ``user``, whose place in a room is ``member`` (None: not in it), may give an invitation into it now,
    as invite() asks: a member's, the room's admins and managers; a manager's, its admins. None once they are out of
    the room, or their account is gone or no longer active."""
    if member is None or user is None or not getattr(user, "is_active", False):
        return frozenset()
    roles = set()
    if member.room_role in (ADMIN, MANAGER):
        roles.add(MEMBER)
    if _is_admin(member, user):
        roles.add(MANAGER)
    return frozenset(roles)


def _withdraw_invitations(db, room_id, user_id) -> int:
    """Withdraw the open invitations ``user_id`` made in ``room_id`` that their place there no longer lets them give
    (_may_invite_as): every one once they are out of the room or no admin or manager of it, a manager's once they are
    no admin. In the caller's transaction (which holds the room's turn), so an invitation never outlives the place it
    was made from. How many were withdrawn."""
    from app.core.models import RoomInvitation, User
    may = _may_invite_as(membership(db, room_id, user_id), db.get(User, user_id))
    now = _now()
    q = _open_query(db, now).filter(RoomInvitation.room_id == room_id, RoomInvitation.created_by == user_id)
    if may:
        q = q.filter(RoomInvitation.room_role.notin_(sorted(may)))
    gone = q.all()
    for inv in gone:
        inv.revoked_at = now
    if gone:
        db.flush()
    return len(gone)


def allowed_address(db, room_id, address) -> bool:
    """Whether the room's allow list names ``address``, or its domain. (Confirming the address is acceptance's.)"""
    from app.core.models import RoomAllowEntry
    domain = domain_of(address)
    if not address or not domain:
        return False
    return db.query(RoomAllowEntry.id).filter(
        RoomAllowEntry.room_id == room_id,
        ((RoomAllowEntry.kind == "address") & (RoomAllowEntry.value == address))
        | ((RoomAllowEntry.kind == "domain") & (RoomAllowEntry.value == domain))).first() is not None


def _seats_left(db, room, *, but=None, already_guest: bool = False) -> Optional[str]:
    """Why the room, or the vault, takes no more people from outside, counting its guests and open invitations
    (``but``: an invitation being used, whose place becomes its account's), or None. ``already_guest``: the person
    is a guest of another room already, so the vault's total does not grow."""
    from app.core.models import RoomInvitation
    now = _now()
    room_open = _open_query(db, now).filter(RoomInvitation.room_id == room.id)
    all_open = _open_query(db, now)
    if but is not None:
        room_open = room_open.filter(RoomInvitation.id != but.id)
        all_open = all_open.filter(RoomInvitation.id != but.id)
    maximum = guest_maximum(room)
    if maximum is not None and len(guest_ids(db, room.id)) + room_open.count() >= maximum:
        return "This room holds as many guests as it allows."
    total = _ceiling("plan_max_guests_total")
    if total is not None and not already_guest and guests_total(db) + all_open.count() >= total:
        return "This vault holds as many guests as its plan allows."
    return None


def _guest_elsewhere(db, user_id) -> bool:
    """Whether the account is counted among the vault's guests already (guests_total): in a room, or an active
    account a room's invitation made."""
    from app.core.models import RoleEnum, RoomMember, User
    if db.query(RoomMember).filter(RoomMember.user_id == user_id).first() is not None:
        return True
    user = db.get(User, user_id)
    return bool(user is not None and user.room_guest and user.is_active and user.role == RoleEnum.EXTERNAL)


def invite(db, me, room_id, email, *, role: str = MEMBER):
    """Invite an address the room's list lets in (its admins and managers; managers invite members, admins also
    managers). A manager from outside invites only addresses at their own side's domain, as they add people, and any
    other address is answered as nobody they may add (NOBODY_TO_ADD). An open invitation to the same address in the
    room is replaced. While open it holds a guest place. Returns ``(invitation, token)``: the token is the link's and
    is shown once."""
    from datetime import timedelta
    from app.core import invitations
    from app.core.models import RoomInvitation
    room, mine = _hold(db, me, room_id, GUESTS_KEY)
    _need_manager(mine)
    _writable(room)
    if role not in (MEMBER, MANAGER):
        raise RoomError(400, "An invitation is to a member or a manager.")
    if role != MEMBER and not _is_admin(mine, me):
        raise RoomError(403, "Only the room's admins may give a role.")
    address = clean_address(email)
    if is_external(me) and (not _same_side(domain_of(address), mine.side) or not allowed_address(db, room.id, address)):
        # A manager from outside learns nothing of an address they may not invite: one answer for all of them.
        raise RoomError(404, NOBODY_TO_ADD)
    if not allowed_address(db, room.id, address):
        raise RoomError(403, "This room's list does not let that address in.")
    now = _now()
    made = db.query(RoomInvitation).filter(RoomInvitation.room_id == room.id)
    if made.filter(RoomInvitation.created_at > now - timedelta(hours=1)).count() >= INVITATIONS_PER_HOUR:
        raise RoomError(429, "This room has sent as many invitations as it may this hour.")
    # Counted per inviter: one manager's invitations do not use up another's, or the admins'.
    if (made.filter(RoomInvitation.email == address, RoomInvitation.created_by == me.id,
                    RoomInvitation.created_at > now - timedelta(days=1)).count() >= INVITATIONS_PER_ADDRESS_DAY):
        raise RoomError(429, "You have invited that address as often as you may today.")
    # An open invitation to the address is replaced, when the caller may withdraw it (revoke_invitation's rule).
    admin = _is_admin(mine, me)
    for old in _open_query(db, now).filter(RoomInvitation.room_id == room.id, RoomInvitation.email == address).all():
        if not admin and old.created_by != me.id:
            raise RoomError(409, "An invitation to that address is open already.")
        old.revoked_at = now
    db.flush()
    if _open_query(db, now).filter(RoomInvitation.room_id == room.id).count() >= MAX_OPEN_INVITATIONS:
        raise RoomError(409, f"A room has at most {MAX_OPEN_INVITATIONS} open invitations.")
    why = _seats_left(db, room)
    if why:
        raise RoomError(409, why)
    token, prefix = invitations.mint_invite()
    from app.core import credential_changes
    inv = RoomInvitation(id=uuid.uuid4(), room_id=room.id, email=address, room_role=role, token_prefix=prefix,
                         token_hash=_hash(token, "token"), created_by=me.id, created_at=now,
                         expires_at=now + timedelta(days=INVITATION_DAYS),
                         made_as=credential_changes.made_as(db, me.id, now))
    db.add(inv)
    db.commit()
    return inv, token


def _state(inv, now) -> str:
    if inv.accepted_at is not None:
        return "accepted"
    if inv.revoked_at is not None:
        return "revoked"
    return "open" if inv.expires_at > now else "expired"


def invitation_dict(inv) -> dict:
    return {"id": str(inv.id), "email": inv.email, "role": inv.room_role, "state": _state(inv, _now()),
            "created_by": str(inv.created_by) if inv.created_by else None,
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
            "expires_at": inv.expires_at.isoformat() if inv.expires_at else None}


def room_invitations(db, me, room_id) -> list:
    """The room's invitations, newest first (its admins and managers; a manager from outside, their own)."""
    from app.core.models import RoomInvitation
    room, mine = find(db, me, room_id)
    _need_manager(mine)
    q = db.query(RoomInvitation).filter(RoomInvitation.room_id == room.id)
    if is_external(me):
        q = q.filter(RoomInvitation.created_by == me.id)
    return q.order_by(RoomInvitation.created_at.desc()).limit(MAX_OPEN_INVITATIONS).all()


def revoke_invitation(db, me, room_id, invitation_id):
    """Withdraw an open invitation (its admins any; a manager the ones they made)."""
    from app.core.models import RoomInvitation
    room, mine = _hold(db, me, room_id)
    _need_manager(mine)
    inv = db.query(RoomInvitation).filter(RoomInvitation.id == _uuid(invitation_id),
                                          RoomInvitation.room_id == room.id).first()
    if inv is None or (not _is_admin(mine, me) and inv.created_by != me.id):
        raise RoomError(404, INVITATION_NOT_FOUND)
    if not _open(inv, _now()):
        raise RoomError(409, "That invitation is no longer open.")
    inv.revoked_at = _now()
    db.commit()
    return inv


def resolve(db, token, *, lock: bool = False):
    """The open invitation ``token`` is the link of, in a room that is open, or None: one answer for a token that
    never existed, one used, withdrawn or expired, and one of a closed room. ``lock``: the row locked and read
    afresh (PostgreSQL)."""
    from app.core import invitations
    from app.core.models import Room, RoomInvitation
    if not isinstance(token, str) or not token or len(token) > 128 or not rs.value(rs.ENABLED):
        return None
    q = db.query(RoomInvitation).filter(RoomInvitation.token_prefix == invitations.token_prefix(token))
    if lock:
        q = q.populate_existing()
        if db.get_bind().dialect.name == "postgresql":
            q = q.with_for_update()
    now = _now()
    for inv in q.all():
        if _matches(token, "token", inv.token_hash):
            room = db.get(Room, inv.room_id)
            if not _open(inv, now) or room is None or room.state != ACTIVE:
                return None
            return inv
    return None


def _hold_invitation(db, token):
    """The invitation, under the guests' and its room's turn, read afresh and locked."""
    inv = resolve(db, token)
    if inv is None:
        raise RoomError(404, INVITATION_NOT_FOUND)
    _turn(db, GUESTS_KEY, inv.room_id)
    db.expire_all()
    inv = resolve(db, token, lock=True)
    if inv is None:
        raise RoomError(404, INVITATION_NOT_FOUND)
    return inv


def describe(db, token) -> dict:
    """What the page of an invitation shows before anything is proven: the address it is for, half hidden, and how
    long it stays open. Not the room's name, nor who sent it."""
    inv = resolve(db, token)
    if inv is None:
        raise RoomError(404, INVITATION_NOT_FOUND)
    local, _, domain = inv.email.partition("@")
    return {"email_hint": f"{local[:1]}***@{domain}", "expires_at": inv.expires_at.isoformat(),
            "role": inv.room_role}


def send_code(db, token):
    """A new one-time code for the invitation's address. Returns ``(invitation, code)``: the caller mails the code
    to ``invitation.email``, never anywhere else. At most CODES_PER_INVITATION, one a minute."""
    from datetime import timedelta
    from app.core import otp_service
    inv = _hold_invitation(db, token)
    now = _now()
    if (inv.codes_sent or 0) >= CODES_PER_INVITATION:
        raise RoomError(429, "No more codes can be sent for this invitation. Ask for a new invitation.")
    if inv.code_sent_at is not None and (now - inv.code_sent_at).total_seconds() < CODE_WAIT_SECONDS:
        raise RoomError(429, "A code was just sent. Wait a minute before asking for another.")
    code = otp_service.generate_code()
    inv.code_hash = _hash(code, "code")
    inv.code_expires_at = now + timedelta(minutes=CODE_MINUTES)
    inv.code_sent_at = now
    inv.code_attempts = 0
    inv.codes_sent = (inv.codes_sent or 0) + 1
    db.commit()
    return inv, code


def _spend_code(db, inv, code) -> None:
    """Check ``code`` against the invitation's. A wrong one counts (and is kept, committed, before the refusal); the
    right one is spent with the acceptance's commit."""
    good = (inv.code_hash is not None and inv.code_expires_at is not None and inv.code_expires_at > _now()
            and (inv.code_attempts or 0) < CODE_ATTEMPTS and isinstance(code, str)
            and _matches(code.strip(), "code", inv.code_hash))
    if not good:
        if inv.code_hash is not None:
            inv.code_attempts = (inv.code_attempts or 0) + 1
            if inv.code_attempts >= CODE_ATTEMPTS:
                inv.code_hash = None
        db.commit()
        raise RoomError(400, WRONG_CODE)
    inv.code_hash = None


def _join(db, inv, user, *, new_account: bool = False) -> None:
    """Put ``user`` in the invitation's room, as its role, and use the invitation (the caller holds the turns). Only
    an account from outside joins this way (ONLY_FROM_OUTSIDE).
    ``new_account``: the account was made for this invitation just now; the caller asked the vault's guest total
    before making it (once flushed, it counts among the guests itself)."""
    from app.core.models import Room, RoomMember, User
    room = db.get(Room, inv.room_id)
    _writable(room)
    inviter = db.get(User, inv.created_by) if inv.created_by else None
    # An invitation goes with its maker's place: one whose maker is out of the room, or no longer holds a role that
    # gives its role, answers as a withdrawn one does (removal and a change of role withdraw them; this holds too for
    # what those missed, an account deleted or deactivated among them).
    if inv.room_role not in _may_invite_as(membership(db, room.id, inv.created_by) if inviter else None, inviter):
        raise RoomError(404, INVITATION_NOT_FOUND)
    if membership(db, room.id, user.id) is not None:
        raise RoomError(409, "You are in this room already.")
    if not is_external(user):
        raise RoomError(403, ONLY_FROM_OUTSIDE, code=NOT_FROM_OUTSIDE)
    if not qualifies(db, room.id, user):
        raise RoomError(403, "This room's list no longer lets this address in.")
    why = _seats_left(db, room, but=inv, already_guest=new_account or _guest_elsewhere(db, user.id))
    if why:
        raise RoomError(409, why)
    db.add(RoomMember(room_id=room.id, user_id=user.id, room_role=inv.room_role, invited_by=inv.created_by,
                      side=domain_of(user.email)))
    db.flush()
    _tie_if_held(db, room.id, user.id)
    _sync(db, room.id, user.id)
    _general_line(db, room.id, inviter or user, "added", [user.id])
    inv.accepted_at = _now()
    inv.accepted_user_id = user.id


# An account holds the invitation's address and never proved it: whoever has the code may take the address from it.
UNCONFIRMED_SIGN_UP = "unconfirmed_sign_up"
# A sign-up is an account of the vault's own (role User), which the invitation does not let in (_join): signing in
# with it would only be refused. The words are the same whoever holds the address, so they tell nothing of it.
SIGNED_UP_UNCONFIRMED = ("Someone signed up with this address and never confirmed it. If that was you: a sign-up is an "
                         "account of the vault's own, which an invitation does not let in. "
                         + NOT_ONE_FROM_OUTSIDE.format(it="it", again="sign in with it and open the invitation again")
                         + " If it was not you, take the address: that account stays, without it.")
ADDRESS_HELD = ("An account already has this address. Sign in with it, then open the invitation again: that works for "
                "an account from outside the vault. An invitation does not let in an account of the vault's own. "
                + NOT_ONE_FROM_OUTSIDE.format(it="it", again="open the invitation again"))


def _unconfirmed_sign_up(db, address):
    """The account that holds ``address``, when a person signed up with it and nobody ever confirmed it: their own
    word against the code sent to that mailbox. None for any other: an address the vault confirmed, an account an
    administrator, an invitation or a provider made, an administrator's or an outside one, and one that was
    deactivated or locked (what an administrator stopped is not undone by a room's invitation)."""
    from app.core import email_confirmation, privileged_accounts
    from app.core.email_identity import find_user_by_email
    from app.core.models import ExternalIdentity, RoleEnum
    user = find_user_by_email(db, address)
    if (user is None or user.role != RoleEnum.USER or user.created_by is not None or not user.is_active
            or user.is_locked or getattr(user, "sso_only", False) or email_confirmation.confirmed(user)
            or privileged_accounts.kind(db, user) is not None
            or db.query(ExternalIdentity.id).filter(ExternalIdentity.user_id == user.id).first() is not None):
        return None
    return user


def accept_as_new(db, token, *, code, username: str, password_hash: str, take_address: bool = False):
    """Use an invitation to make an account from outside the vault, its address proven by the code, and put it in
    the room. The username and the password were checked by the caller. Returns ``(account, room id)``.

    ``take_address``: the person says the sign-up that holds the address unconfirmed is not theirs (_make_guest); the
    account's ``taken_from`` is then that sign-up's id, else None."""
    inv = _hold_invitation(db, token)
    _spend_code(db, inv, code)
    try:
        return _make_guest(db, inv, username, password_hash, take_address)
    except RoomError:
        db.rollback()       # nothing of the attempt stays: no account, the code not spent
        raise


JUST_TAKEN = "That username or address was taken a moment ago. Try again."


def _name_it_last(db, user) -> None:
    """The guest's username judged against every other account's, in any case, as the last thing before the commit:
    under the turn at the places every path that makes an account takes (host_accounts.check_a_place), so two made at
    once are told apart. The rooms' own ceilings count a guest, so no limit is asked here."""
    from sqlalchemy.exc import OperationalError
    from app.core import host_accounts
    from app.services import sign_in
    try:
        host_accounts.check_a_place(db, None, account=user, wait=sign_in.with_a_short_wait)
    except host_accounts.NameTaken:
        raise RoomError(409, "That username is taken.")
    except OperationalError as exc:
        if getattr(getattr(exc, "orig", None), "pgcode", None) != "55P03":       # lock_not_available
            raise
        raise RoomError(503, "The vault is busy. Try again in a moment.")


def _make_guest(db, inv, username, password_hash, take_address=False):
    """The account. An unconfirmed sign-up that holds the address loses it when ``take_address`` says so: only the
    address, in this transaction. The sign-up itself is never handed over, since whoever made it knows its password."""
    from sqlalchemy.exc import IntegrityError
    from app.core import email_confirmation
    from app.core.email_identity import email_in_use
    from app.core.models import RoleEnum, Room, User
    from app.core.username_identity import username_in_use
    holder = _unconfirmed_sign_up(db, inv.email)
    if holder is not None:
        if not take_address:
            raise RoomError(409, SIGNED_UP_UNCONFIRMED, code=UNCONFIRMED_SIGN_UP)
        holder.email = None
        db.flush()              # before the new account's row: the address is unique
    if email_in_use(db, inv.email):
        raise RoomError(409, ADDRESS_HELD)
    if username_in_use(db, username) or email_in_use(db, username):
        raise RoomError(409, "That username is taken.")
    room = db.get(Room, inv.room_id)
    _writable(room)
    why = _seats_left(db, room, but=inv)        # a new account is nobody's guest yet: it takes a new place
    if why:
        raise RoomError(409, why)
    from app.core import credential_changes
    # Who stood behind the invitation, as kept when it was made: its maker may be deleted by now (created_by is
    # then empty), and the account may be made a user, or more, within the 14 days the rule reads it.
    user = User(id=uuid.uuid4(), username=username, email=inv.email, password_hash=password_hash,
                role=RoleEnum.EXTERNAL, is_active=True, room_guest=True, sftp_enabled=False,
                created_by=inv.created_by,
                made_as=credential_changes.made_as(db, inv.created_by, _now(), inv.made_as))
    email_confirmation.confirm(user)
    db.add(user)
    try:
        db.flush()
        _join(db, inv, user, new_account=True)
        _name_it_last(db, user)
        db.commit()
    except IntegrityError:              # an account made meanwhile holds the name, byte for byte, or the address
        raise RoomError(409, JUST_TAKEN)
    user.taken_from = holder.id if holder is not None else None     # not a column: for the caller's record
    return user, inv.room_id


def accept_signed_in(db, me, token, *, code=None):
    """Use an invitation for the signed-in account that has its address: confirmed already, or proven now by the
    code. Returns the room. An account of the vault's own is refused before its code is looked at: the invitation and
    its code stay as they were, for the account from outside it is meant for."""
    from app.core import email_confirmation
    from app.core.email_identity import normalize_email
    from app.core.models import Room
    require(me)
    inv = _hold_invitation(db, token)
    if normalize_email(me.email) != inv.email:
        raise RoomError(403, NOT_YOUR_INVITATION)
    if not is_external(me):
        raise RoomError(403, ONLY_FROM_OUTSIDE, code=NOT_FROM_OUTSIDE)
    if not email_confirmation.confirmed(me):
        _spend_code(db, inv, code)
        email_confirmation.confirm(me)
    try:
        _join(db, inv, me)
    except RoomError:
        db.rollback()
        raise
    db.commit()
    return db.get(Room, inv.room_id)


# --------------------------------------------------------------------------- a room's life
#
# active -> closed (its closing date, or an admin) -> erased (its retention after closing, or an admin deleting it).
# A closed room is read only, and closed to people from outside it: they no longer find it, its channels or its
# files. Its admins still read it. Erasing deletes its channels with what was written in them, its vaults with their
# files, its invitations, its list and everyone but its admins; the row stays, with its name, dates and admins. A
# legal hold on any of its vaults, or on anyone in it, keeps the whole room.

ERASED = "erased"
CLOSE_FIRST = "Close the room before deleting it."
ROOM_HELD = "A legal hold keeps what this room holds: nothing of it can be deleted until the hold ends."
ROOM_KEPT = "This cannot be deleted yet. The vault's administrators can tell you why."


def _kept_answer(actor) -> str:
    """What a refusal by _held tells ``actor``. The vault's administrators are told a hold keeps the room, as their
    own views and the audit show it. Anyone else, the room's admins among them, is told only that the room is kept:
    a hold on someone in it must not tell the others in it that the person is being investigated. The refusal's
    record, under each case that keeps the room, says why for everyone (_erase_refused)."""
    from app.core.admin_power import acts_as_admin
    return ROOM_HELD if actor is None or acts_as_admin(actor) else ROOM_KEPT
LONGEST_CLOSING_DAYS = 36500


def retention_ceiling() -> Optional[int]:
    """The longest a closed room is kept, in days (rooms_retention_max_days), or None: no limit."""
    try:
        days = int(rs.value(rs.RETENTION_MAX) or 0)
    except (TypeError, ValueError):
        return None
    return days if days > 0 else None


def retention_of(room, ceiling=...) -> Optional[int]:
    """How many days after closing ``room`` is erased: what its admins chose, within the deployment's limit; the
    limit when they chose nothing; None (kept until deleted) while neither says. ``ceiling``: the limit, read already
    (retention_ceiling)."""
    if ceiling is ...:
        ceiling = retention_ceiling()
    days = room.retention_days
    if days is None:
        return ceiling
    return min(days, ceiling) if ceiling is not None else days


def erasure_due_at(room, ceiling=...):
    from datetime import timedelta
    days = retention_of(room, ceiling)
    if room.state != CLOSED or room.closed_at is None or days is None:
        return None
    return room.closed_at + timedelta(days=days)


_UNSET = object()


def set_life(db, me, room_id, *, closes_at=_UNSET, retention_days=_UNSET):
    """Set when the room closes by itself (an open room's admins; None: when an admin closes it) and how long after
    closing it is kept (its admins, open or closed; None: the deployment's longest). Within the deployment's
    limit."""
    from datetime import timedelta
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    if room.state == ERASED:
        raise RoomError(404, NOT_FOUND)
    if closes_at is not _UNSET:
        _writable(room)
        if closes_at is not None:
            now = _now()
            if closes_at.tzinfo is not None:
                from datetime import timezone
                closes_at = closes_at.astimezone(timezone.utc).replace(tzinfo=None)
            if closes_at <= now:
                raise RoomError(400, "The closing date is in the past.")
            if closes_at > now + timedelta(days=LONGEST_CLOSING_DAYS):
                raise RoomError(400, "The closing date is too far ahead.")
        room.closes_at = closes_at
    if retention_days is not _UNSET:
        if retention_days is not None:
            if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 1:
                raise RoomError(400, "Keep it a whole number of days, 1 or more.")
            ceiling = retention_ceiling()
            if ceiling is not None and retention_days > ceiling:
                raise RoomError(400, f"This vault keeps a closed room at most {ceiling} days.")
            if retention_days > LONGEST_CLOSING_DAYS:
                raise RoomError(400, f"Keep it at most {LONGEST_CLOSING_DAYS} days.")
        room.retention_days = retention_days
    db.commit()
    return room


def _close(db, room, actor) -> None:
    """Close ``room`` (the caller holds its turn and commits): read only from now on, its open invitations
    withdrawn, a line in General when an admin did it."""
    from app.core.models import RoomInvitation
    now = _now()
    room.state = CLOSED
    room.closed_at = now
    (db.query(RoomInvitation)
     .filter(RoomInvitation.room_id == room.id, RoomInvitation.revoked_at.is_(None),
             RoomInvitation.accepted_at.is_(None))
     .update({RoomInvitation.revoked_at: now}, synchronize_session=False))
    if actor is not None:
        _general_line(db, room.id, actor, "room_closed", ())


def close(db, me, room_id):
    """Close the room (its admins). It cannot be opened again."""
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    _writable(room)
    _close(db, room, me)
    db.commit()
    return room


def _held(db, room, vaults) -> Optional[str]:
    """Why a legal hold keeps ``room``, or None: one of its vaults kept (messages under a hold that point at a file of
    one included, hold_refusals.vault_keeping), a case that asked for the room's vaults (hold_refusals.room_keeping:
    tied to the room, so the vaults and channels made in it after the case are kept too), or someone in it a held
    custodian. Takes the turn of holds and deletions shared (Postgres), held to the commit: no hold is placed
    between this answer and the deletion it allows."""
    from app.core import hold_refusals
    from app.core.models import RoomMember
    for vault in vaults:
        if hold_refusals.vault_keeping(db, vault.id) is not None:
            return ROOM_HELD
    if hold_refusals.room_keeping(db, room.id) is not None:
        return ROOM_HELD
    for (user_id,) in db.query(RoomMember.user_id).filter(RoomMember.room_id == room.id).all():
        if hold_refusals.custodian_keeping(db, user_id) is not None:
            return ROOM_HELD
    return None


def _erase_refused(db, actor, room, vaults, deleting=None) -> bool:
    """An erasure ``actor`` asked for, refused because a hold keeps ``room`` (_held, or the database's refusal of a
    hold placed after that question): recorded once under every case that keeps it, as a vault's deletion is. A case
    that keeps one of its vaults (a hold on it, what one kept of it, or messages under a hold that point at a file of
    it) is recorded with that vault, the first in id order; a case about someone in the room (its custodian), with
    that person; a case that asked for the room's vaults, with the vault the step deletes (``deleting``), else the
    room's first in id order (or none). Not for the pruner's erasure, which asks again every day. Whether a row was
    recorded; never raises."""
    from dataclasses import replace
    from app.core import hold_refusals
    from app.core.models import RoomMember, User
    try:
        found = []
        for vault in sorted(vaults, key=lambda v: str(v.id)):
            keeping = hold_refusals.vault_keeping(db, vault.id)
            if keeping is not None:
                found.append((keeping, {"vault_id": vault.id}))
        keeping = hold_refusals.room_keeping(db, room.id)
        if keeping is not None:
            first = deleting or min((v.id for v in vaults), key=str, default=None)
            found.append((keeping, {"vault_id": first} if first is not None else {}))
        for (user_id,) in (db.query(RoomMember.user_id).filter(RoomMember.room_id == room.id)
                           .order_by(RoomMember.user_id).all()):
            keeping = hold_refusals.custodian_keeping(db, user_id)
            if keeping is not None:
                found.append((keeping, {"target": db.get(User, user_id)}))
        seen = set()
        for keeping, about in found:
            def unseen(entries):
                return [e for e in entries if e[0] not in seen]
            # A hold that stands keeps the vault past any purge time, so its date is written on no row, as when the
            # vault alone is deleted (hold_refusals.record), whichever case is recorded first.
            mine = replace(keeping, standing=unseen(keeping.standing), waiting=unseen(keeping.waiting),
                           by_messages=unseen(keeping.by_messages),
                           purge_after=None if keeping.standing else keeping.purge_after)
            if mine.cases():
                seen |= {case_id for case_id, _ in mine.cases()}
                hold_refusals.record(db, actor, hold_refusals.VAULT, mine, **about)
        if found and not seen:                          # kept rows whose hold is gone: one row naming no case
            keeping, about = found[0]
            hold_refusals.record(db, actor, hold_refusals.VAULT, keeping, **about)
        return bool(found)
    except Exception:  # noqa: BLE001 -- the refusal stands unrecorded
        db.rollback()
        return False


def _erase(db, room, actor) -> list:
    """Erase ``room`` in the caller's transaction (it holds the turn, commits, then removes the vaults' directories
    with _remove_vault_dirs). Refused, nothing deleted, while a legal hold keeps it: when ``actor`` asked for it (not
    the pruner), the refusal is recorded under the case that keeps a vault of it. Returns the vault ids deleted."""
    from app.core.authorization import PermissionService
    from app.core.models import ChatConversation, RoomAllowEntry, RoomInvitation, RoomMember, Vault
    from app.services.vault_service import VaultService
    from app.core import hold_refusals
    vaults = db.query(Vault).filter(Vault.room_id == room.id).all()
    if _held(db, room, vaults):
        if actor is not None:
            _erase_refused(db, actor, room, vaults)
        raise RoomError(409, _kept_answer(actor))
    ids = [v.id for v in vaults]
    try:
        VaultService(db, PermissionService(db)).delete_vaults_rows_at_once(ids, actor)
    except Exception as exc:
        # The database refused a vault a hold placed after the question keeps: the same answer, nothing deleted,
        # and the refusal recorded as the question's is (the vaults read again, as the rollback left them).
        if not hold_refusals.is_trigger_refusal(exc):
            raise
        db.rollback()
        if actor is not None and not _erase_refused(
                db, actor, room, db.query(Vault).filter(Vault.room_id == room.id).all()):
            hold_refusals.record(db, actor, hold_refusals.VAULT, hold_refusals.Keeping())
        raise RoomError(409, _kept_answer(actor)) from None
    for conv in db.query(ChatConversation).filter(ChatConversation.room_id == room.id).all():
        db.delete(conv)
    db.query(RoomInvitation).filter(RoomInvitation.room_id == room.id).delete(synchronize_session=False)
    db.query(RoomAllowEntry).filter(RoomAllowEntry.room_id == room.id).delete(synchronize_session=False)
    (db.query(RoomMember).filter(RoomMember.room_id == room.id, RoomMember.room_role != ADMIN)
     .delete(synchronize_session=False))
    room.state = ERASED
    room.erased_at = _now()
    db.flush()
    return ids


def _to_tell(db, room) -> dict:
    """Whom an erased room's open pages are told by, read before it is erased (tell_erased): the vault's own people in
    it, its General channel and whether it asks for a second factor. Nobody from outside: a closed room is closed to
    them, and they were told when it closed."""
    from app.core import chat
    general = _general(db, room.id)
    if general is None:
        return {}
    return {"people": [str(i) for i in chat._from_this_vault(db, chat.member_ids(db, general.id))],
            "general": str(general.id), "room": str(room.id), "second_factor": bool(room.require_second_factor)}


def tell_erased(gone: dict) -> None:
    """The people of ``gone`` (_to_tell) read their rooms again. After the commit; best-effort."""
    from app.core import chat
    if gone:
        chat.nudge(gone["people"], gone["general"], "members", second_factor=gone["second_factor"],
                   room_id=gone["room"])


def delete_room(db, me, room_id) -> dict:
    """Erase a closed room now (its admins), whatever its retention says. A legal hold refuses. Returns what
    tell_erased needs."""
    room, mine = _hold(db, me, room_id)
    _need_admin(mine, me)
    if room.state != CLOSED:
        raise RoomError(409, CLOSE_FIRST)
    told = _to_tell(db, room)
    gone = _erase(db, room, me)
    db.commit()
    _remove_vault_dirs(db, gone)
    return told


def close_due(p):
    """The pruner's job: close the open rooms whose closing date has come, each in a transaction of its own under
    its turn, and its people's open pages told."""
    from app.core import chat, retention
    from app.core.models import Room
    done = retention.JobResult()
    with p.transaction() as db:
        due = [r for (r,) in db.query(Room.id).filter(Room.state == ACTIVE, Room.closes_at.isnot(None),
                                                         Room.closes_at <= p.now).all()]
    for rid in due:
        if not p.time_left():
            break
        try:
            with p.transaction() as db:
                _turn(db, rid)
                db.expire_all()
                room = db.get(Room, rid)
                if room is None or room.state != ACTIVE or room.closes_at is None or room.closes_at > p.now:
                    continue
                _close(db, room, None)
                general = _general(db, rid)
                told = (str(general.id), [str(i) for i in chat.member_ids(db, general.id)]) if general else None
                one = retention.JobResult(cleared=1)
                p.record(db, one, "rooms")
            done.cleared += 1                       # counted once its transaction committed
            if told:
                # Everyone in it, from outside too: their open pages let it go.
                chat.nudge(told[1], told[0], "members", tell_outside=True)
        except Exception as exc:  # noqa: BLE001 - one room that fails keeps none of the others open
            _log().warning("a secure room was not closed this pass: %s", type(exc).__name__)
    return done


def erase_due(p):
    """The pruner's job: erase the closed rooms whose retention has run out, each in a transaction of its own under
    its turn; a held room is left for a later pass. Stopped by the hold switch."""
    from app.core import retention
    from app.core.models import Room
    done = retention.JobResult()
    with p.transaction() as db:
        # Oldest first: a room that fails is tried again next pass, after those closed before it, never in their way.
        due = [r.id for r in db.query(Room).filter(Room.state == CLOSED).order_by(Room.closed_at, Room.id).all()
               if (at := erasure_due_at(r)) is not None and at <= p.now]
    for rid in due:
        if not p.time_left() or p.held_now():
            break
        gone = []
        try:
            with p.transaction() as db:
                _turn(db, rid)
                db.expire_all()
                room = db.get(Room, rid)
                if room is None or room.state != CLOSED or (at := erasure_due_at(room)) is None or at > p.now:
                    continue
                told = _to_tell(db, room)
                gone = _erase(db, room, None)
                closed_at = room.closed_at
                one = retention.JobResult(deleted=1, oldest=closed_at, newest=closed_at)
                p.record(db, one, "rooms")
            done.add(1, closed_at, closed_at)       # counted once its transaction committed
            tell_erased(told)
        except RoomError:
            continue                    # held: kept, and asked again next pass
        except Exception as exc:  # noqa: BLE001 - one room that fails (a statement past the pass's time) blocks no other
            _log().warning("a secure room was not erased this pass: %s", type(exc).__name__)
            continue
        _remove_vault_dirs_by_id(p, gone)
    return done


def _log():
    import logging
    return logging.getLogger(__name__)


def _remove_vault_dirs_by_id(p, ids) -> None:
    if not ids:
        return
    db = p.session_factory()
    try:
        _remove_vault_dirs(db, ids)
    finally:
        db.close()


# --------------------------------------------------------------------------- the deployment's administrators

def _need_deployment_admin(me, *, record_only: bool = False) -> None:
    from app.core.admin_power import acts_as_admin
    why = refusal(me, record_only=record_only)
    if why:
        raise RoomError(403, why)
    if is_external(me) or not acts_as_admin(me):
        raise RoomError(403, "Only the vault's administrators may do that.")


# Handing a room over: the administrator names one of the vault's own people, who becomes its admin. The administrator
# does not join it. Reading what a room holds is a compliance case that names the room (app/core/cases.py).
HAND_OVER_TO_SELF = ("You cannot hand a room over to yourself. Reading what a room holds needs an approved compliance "
                     "case that names the room.")
HAND_OVER_TO_WHOM = ("Hand the room over to one of this vault's own active people: not an account from outside, a "
                     "temporary administrator or a temporary credential.")
ALREADY_ITS_ADMIN = "That person is already an admin of the room."
HAND_OVER_LISTED = 20
# The picker reads candidates a page at a time until it has HAND_OVER_LISTED, and at most HAND_OVER_SCANNED of them: a
# search narrows it.
HAND_OVER_PAGE = 100
HAND_OVER_SCANNED = 500
# A closed room is not handed over: whoever it went to would read all it holds, which for a room nobody runs any more
# is what a compliance case is for. It is erased when its keeping time ends.
HAND_OVER_CLOSED = ("A closed room is not handed over. What it holds is read through a compliance case that names it, "
                    "and it is erased when its keeping time ends.")
# The person a room goes to reads everything in it, so the administrator who hands it over must not be able to sign
# in as them: otherwise the administrator could read the room through them. An account at least 14 days old (the
# tenure app/core/credential_changes.py asks of an approver), with a password of its own or signing in only through
# its provider, with no open reset link someone else made, whose sign-in nobody else changed in the last 14 days. Who
# made the account is not asked: an account's maker can be deleted or demoted, and in a vault whose one administrator
# made everyone, no room could ever be handed over.
HAND_OVER_PRIVILEGED = ("Hand the room over to someone who is not an administrator and holds no auditor right: "
                        "they reach other people's data already.")
HAND_OVER_LOCKED = "That person's account is locked by an administrator."
HAND_OVER_NEW_ACCOUNT = ("That person's account is less than 14 days old. Hand the room to someone else, or wait until "
                         "it is 14 days old.")
HAND_OVER_UNKNOWN_AGE = ("When that person's account was made is not recorded, so it is taken as new. Hand the room to "
                         "someone else.")
HAND_OVER_PASSWORD_NOT_OWN = ("Someone else set that person's password, so they could sign in as them. The person "
                              "sets a password of their own first.")
HAND_OVER_PASSWORD_LATELY_OWN = ("Until less than 14 days ago, that person's password was one someone else set or one "
                                 "nobody knew, or it changed, or may have, in the 14 days before this vault's upgrade "
                                 "to 0.40.0, when whose it had been could not be told. Hand the room to someone else, "
                                 "or wait until those 14 days have passed.")
HAND_OVER_OPEN_LINK = ("Someone else made a password reset link for that person that is still open. Hand the room to "
                       "someone else, or wait until the link is used or expires.")
HAND_OVER_RECENT_CHANGE = ("Someone else changed how that person signs in within the last 14 days. Hand the room to "
                           "someone else, or wait until those 14 days have passed.")
HAND_OVER_RECENT_LINK = ("A sign-in at a provider was linked to that person's account within the last 14 days, and "
                         "not by them. Hand the room to someone else, or wait until those 14 days have passed.")
HAND_OVER_HELD_CHANGE = ("A change to that person's sign-in is waiting for another administrator's approval. Hand the "
                         "room to someone else, or wait until it is decided or expires.")
HAND_OVER_TENURE = timedelta(days=14)
# What the picker says when it stopped reading at HAND_OVER_SCANNED with accounts still unread: the people listed are
# only the first it could list, and finding nobody there does not mean nobody may be chosen.
HAND_OVER_NARROW = ("Only the first accounts in name order were read, and there are more: type more of a name or "
                    "address to narrow the search.")
# What the picker says under the people it lists, always: whom it lists, and why someone may be missing. General
# reasons, beside the rules they stand for (_not_independent, hand_over_people); never which holds for a person.
HAND_OVER_WHO = "People whose account you could get into yourself are left out."
HAND_OVER_MISSING = (
    f"At most {HAND_OVER_LISTED} people are listed. Type more of a name or address to find the others.",
    "Their account is less than 14 days old, or when it was made is not recorded.",
    "Someone else set their password, or they replaced such a password less than 14 days ago.",
    "Someone else changed their sign-in, or linked it to a provider, in the last 14 days.",
    "A reset link someone else made is still open, or a change to their sign-in waits for approval.",
    "They are an administrator, an auditor, locked, inactive, from outside this vault, or already an admin of this "
    "room.",
)


def _not_independent(db, me, target, now=None):
    """Why ``target``, one of the vault's own active people, may not be handed a room, or None: someone the
    administrator could sign in as, or who reaches other people's data already. An administrator or an auditor (or one
    proposed: app/core/privileged_accounts.py); an account an administrator locked; an account made in the last 14 days,
    by anyone (an administrator, a sign-up, a provider's first sign-in); one whose password someone else set, unless the
    account signs in only through its provider (``users.sso_only``: not any password nobody can type), or was until less
    than 14 days ago (``users.password_set_by_other_ended_at``: the person set one of their own, and the one who set it
    could have signed in as them and done it; or it was taken back when they were made an administrator, and whoever
    made them one may hold the link that chooses the next; or the person's first password of their own replaced one
    nobody knew, as an account a provider made holds, and waits the same 14 days; or, for an account there before the
    upgrade to 0.40.0, its own change in the 14 days before it, or the upgrade itself, as
    password_origin.fill_ended_at_upgrade records them); one for which a reset link someone else made is still open;
    one whose sign-in someone else changed in the last 14 days (its password, a reset link, its second factor, its
    address, an SSH key or a passkey); one to which a provider's identity was linked in the last 14 days, other than by
    the person themselves; one with a change to its sign-in waiting for approval.
    ``me`` is not asked: what an administrator can do after the hand-over (reset the person's password, or sign in as
    them at a provider they run) is recorded, and the hand-over tells the room and the other administrators.

    A person who changes a password an administrator set (at their first sign-in, say) waits 14 days from that
    change before a room can be handed to them: the administrator could have signed in as them and made it.

    Not stopped: an account prepared 14 days ahead, new or existing. An administrator who moved its address to a
    mailbox they hold and later used the forgot-password form (which sends to the new address once 14 days have
    passed) passes these rules after 14 days."""
    from app.core import password_origin, privileged_accounts
    from app.core import credential_changes as cc
    from app.services.auth_service import admin_locked
    now = now or cc.utcnow()
    if privileged_accounts.kind(db, target) is not None:
        return HAND_OVER_PRIVILEGED
    if admin_locked(target):
        return HAND_OVER_LOCKED
    # An account whose making time is not known is treated as new: refused, never let through, and told why (it
    # would never turn 14 days old).
    if target.created_at is None:
        return HAND_OVER_UNKNOWN_AGE
    if target.created_at > now - HAND_OVER_TENURE:
        return HAND_OVER_NEW_ACCOUNT
    if password_origin.is_set_by_other(target) and not _signs_in_only_through_a_provider(target):
        return HAND_OVER_PASSWORD_NOT_OWN
    if password_origin.set_by_other_ended_since(target, now - HAND_OVER_TENURE):
        return HAND_OVER_PASSWORD_LATELY_OWN
    if _open_link_by_another(db, target, now):
        return HAND_OVER_OPEN_LINK
    if cc.last_applied(db, target.id, now) is not None:
        return HAND_OVER_RECENT_CHANGE
    if _linked_not_by_them(db, target, now):
        return HAND_OVER_RECENT_LINK
    # A held change can outlive the window of the change that held it: approved later, it applies what the
    # administrator who asked chose (a password, an address), to an account that went through meanwhile.
    if cc.open_requests(db, now, target_ids=[target.id]):
        return HAND_OVER_HELD_CHANGE
    return None


def _signs_in_only_through_a_provider(target) -> bool:
    """Whether nobody can sign in to ``target`` with a password: the account signs in only through its provider
    (``users.sso_only``: the password door refuses it, and no reset link is made or honoured for it) and its password
    is the one nobody can type that the flag wrote. Not any password nobody can type: one taken back at a promotion
    leaves the account with no provider to sign in through, and the next password it gets is one somebody chooses."""
    from app.core import password_origin
    return bool(getattr(target, "sso_only", False)) and password_origin.nobody_knows(target)


def _open_link_by_another(db, target, now) -> bool:
    """Whether a password reset link another account made for ``target`` is still open (not used, not expired):
    whoever holds it can choose the person's password. One the person asked for, or the host operator made, goes to
    the person or stays on the host."""
    from sqlalchemy import and_, or_
    from app.core.models import PasswordResetToken as Link
    made_by_another = or_(Link.made_by_other.is_(True),
                          and_(Link.made_by_other.is_(None), Link.created_by.isnot(None),
                               Link.created_by != Link.user_id))
    return db.query(Link.id).filter(Link.user_id == target.id, Link.consumed_at.is_(None), Link.expires_at > now,
                                    made_by_another).first() is not None


def _linked_not_by_them(db, target, now) -> bool:
    """Whether an identity at a provider was linked to ``target`` within the last 14 days other than by the person
    themselves (``external_identities.linked_by`` other than "self"): by a verified address at a provider's sign-in,
    through an invitation, at a first sign-in, by an administrator. Whoever runs that provider signs in as the
    person through it. A provider an administrator adds that links by address reaches every account with a
    confirmed address and no second factor of its own (app/services/sso_sign_in.py); the person and the
    administrators are told of such a link."""
    from app.core.models import ExternalIdentity
    return db.query(ExternalIdentity.id).filter(ExternalIdentity.user_id == target.id,
                                                ExternalIdentity.linked_by != "self",
                                                ExternalIdentity.linked_at > now - HAND_OVER_TENURE).first() is not None


def _room_to_hand_over(db, room_id):
    """The room an administrator would hand over: 404 when it is not there or erased, 409 when it is closed."""
    from app.core.models import Room
    room = db.get(Room, room_id)
    if room is None or room.state == ERASED:
        raise RoomError(404, NOT_FOUND)
    if room.state != ACTIVE:
        raise RoomError(409, HAND_OVER_CLOSED)
    return room


def _hand_over_target(db, me, room_id, user_id):
    """``(account, its membership or None)`` for the person ``me`` would hand ``room_id`` over to: one of the vault's
    own active people, never ``me``, never a temporary administrator (a temporary credential is no account), nobody
    ``me`` could sign in as (_not_independent), not already one of its admins."""
    from app.core import run_admins
    from app.core.models import User
    target_id = _uuid_or_400(user_id)
    if str(target_id) == str(me.id):
        raise RoomError(403, HAND_OVER_TO_SELF)
    target = db.get(User, target_id)
    if target is None or not target.is_active or is_external(target) or run_admins.is_one(target):
        raise RoomError(400, HAND_OVER_TO_WHOM)
    why = _not_independent(db, me, target)
    if why:
        raise RoomError(400, why)
    mine = membership(db, room_id, target.id)
    if mine is not None and mine.room_role == ADMIN:
        raise RoomError(409, ALREADY_ITS_ADMIN)
    return target, mine


def may_hand_over(db, me, room_id, user_id) -> None:
    """Refuse whoever may not hand the room over, a room that is not there or is closed, and a person it may not go
    to, before the administrator is asked to confirm it (hand_over asks them all again, under the room's turn)."""
    _need_deployment_admin(me)
    room = _room_to_hand_over(db, _uuid(room_id))
    _hand_over_target(db, me, room.id, user_id)


def hand_over_people(db, me, room_id, text: str = "") -> dict:
    """The people a vault administrator may hand ``room_id`` over to, by the start of their username or address (the
    first few without one): the vault's own active people, not the administrator, not a temporary administrator, not
    already its admins, and only those the administrator could not sign in as (_not_independent; that
    someone was not listed by that rule is not said: the page always gives the reasons there are, HAND_OVER_MISSING).
    ``cut_short``: reading stopped at HAND_OVER_SCANNED with accounts still unread (the page then says to narrow the
    search: HAND_OVER_NARROW).
    Nothing of the room: not whether a person is in it (the administrators see how many are, never who), nor what it
    holds."""
    from app.core import contacts, person_card
    from app.core import credential_changes as cc
    from app.core.models import RoleEnum, RoomMember, User
    _need_deployment_admin(me)
    room = _room_to_hand_over(db, _uuid(room_id))
    admins = db.query(RoomMember.user_id).filter(RoomMember.room_id == room.id, RoomMember.room_role == ADMIN)
    query = db.query(User).filter(User.is_active.is_(True), User.role != RoleEnum.EXTERNAL,
                                  User.role != RoleEnum.ADMIN, User.admin_run_id.is_(None), User.id != me.id,
                                  ~User.id.in_(admins))
    text = (text or "").strip()[:255]
    if text:
        like = contacts.escape_like(text) + "%"
        query = query.filter(User.username.ilike(like, escape="\\") | User.email.ilike(like, escape="\\"))
    query = query.order_by(User.username, User.id)
    now = cc.utcnow()
    found, read = [], 0
    while len(found) < HAND_OVER_LISTED and read < HAND_OVER_SCANNED:
        page = query.offset(read).limit(HAND_OVER_PAGE).all()
        read += len(page)
        for user in page:
            if len(found) == HAND_OVER_LISTED:
                break
            if _not_independent(db, me, user, now) is None:
                found.append(user)
        if len(page) < HAND_OVER_PAGE:
            break
    # Stopped at the cap, not at the end, with fewer listed than asked for: said, so the answer is never taken for a
    # complete one.
    cut_short = (len(found) < HAND_OVER_LISTED and read >= HAND_OVER_SCANNED
                 and query.offset(read).limit(1).first() is not None)
    people = profile_photos.add_to(db, me, [{"id": str(u.id), "username": u.username, "email": u.email}
                                            for u in found])
    return {"people": person_card.full_names(db, me, people), "cut_short": cut_short}


def overview(db, me) -> list:
    """Every room, for the deployment's administrators, a temporary administrator among them (the list is a record of
    the rooms; it opens none, and no chat): its name, state, dates, admins, how many people are in it and how many
    of them are from outside (``guests``), and what its files take (``storage_used``, bytes). Nothing of what is
    written or kept in it. Read in the same few statements however many rooms there are."""
    from sqlalchemy import case, func
    from app.core.models import RoleEnum, Room, RoomMember, User, Vault
    _need_deployment_admin(me, record_only=True)
    every = db.query(Room).order_by(Room.created_at.desc()).all()
    admins = {}
    for room_id, uid, username in (db.query(RoomMember.room_id, User.id, User.username)
                                   .join(User, User.id == RoomMember.user_id)
                                   .filter(RoomMember.room_role == ADMIN).order_by(User.username).all()):
        admins.setdefault(room_id, []).append({"id": str(uid), "username": username})
    people = {room_id: (int(count or 0), int(guests or 0)) for room_id, count, guests in (
        db.query(RoomMember.room_id, func.count(RoomMember.user_id),
                 func.sum(case((User.role == RoleEnum.EXTERNAL, 1), else_=0)))
        .join(User, User.id == RoomMember.user_id).group_by(RoomMember.room_id).all())}
    storage = {room_id: int(size or 0) for room_id, size in (
        db.query(Vault.room_id, func.coalesce(func.sum(Vault.total_size_bytes), 0))
        .filter(Vault.room_id.isnot(None)).group_by(Vault.room_id).all())}
    ceiling = retention_ceiling()
    iso = (lambda v: v.isoformat() if v else None)
    out = []
    for room in every:
        count, guests = people.get(room.id, (0, 0))
        out.append({
            "id": str(room.id), "name": name_of(room), "state": room.state,
            "created_at": iso(room.created_at), "closes_at": iso(room.closes_at), "closed_at": iso(room.closed_at),
            "erased_at": iso(room.erased_at), "retention_days": retention_of(room, ceiling),
            "erasure_due_at": iso(erasure_due_at(room, ceiling)),
            "admins": admins.get(room.id, []),
            "members": count, "guests": guests, "storage_used": storage.get(room.id, 0),
        })
    return out


def hand_over(db, me, room_id, user_id, *, ip=None):
    """A vault administrator hands an open room over to one of the vault's own people, who becomes its admin (to
    recover a room whose admins are gone): said in its General channel, and written in the audit log
    (``room_handed_over``, from ``ip``) in the same commit, so a hand-over is never left without its row. The
    administrator does not join the room. Not a closed or erased room (_room_to_hand_over). The row names who it went
    to, never whether they were in the room. The count of people in the room (overview) does show that, for this one
    person: it grows by one when they were not in it. That is accepted and documented (docs/design/secure-rooms.md,
    section 2). Returns ``(room, the new admin, the room role they had before or None)``."""
    from app.core.models import RoomMember
    from app.services.audit_logger import AuditLogger
    _need_deployment_admin(me)
    rid = _uuid(room_id)
    _turn(db, rid)
    db.expire_all()
    room = _room_to_hand_over(db, rid)
    target, theirs = _hand_over_target(db, me, rid, user_id)
    before = theirs.room_role if theirs is not None else None
    if theirs is None:
        db.add(RoomMember(room_id=rid, user_id=target.id, room_role=ADMIN, invited_by=me.id))
        _tie_if_held(db, rid, target.id)
    else:
        theirs.room_role = ADMIN
        theirs.overseer = False
        theirs.side = None
    db.flush()
    _sync(db, rid, target.id)
    _general_line(db, rid, me, "room_handed_over", [target.id])
    db.add(AuditLogger(db).build_row(action="room_handed_over", status="success", user=me, ip_address=ip,
                                     resource_type="room", resource_id=str(rid),
                                     details={"target_user_id": str(target.id)}))
    db.commit()
    return room, target, before


# --------------------------------------------------------------------------- people from outside, outside rooms

OUTSIDE_ONLY_IN_ROOMS = "Accounts from outside this vault are given access only through its secure rooms."
NO_TEMP_FOR_OUTSIDE = "Accounts from outside this vault cannot make temporary credentials."


def externals_only_through_rooms() -> bool:
    try:
        return bool(rs.value(rs.EXTERNALS_ONLY))
    except Exception:  # noqa: BLE001 -- a setting that cannot be read keeps people from outside in their rooms
        return True


def refused_outside_rooms(user) -> bool:
    """Whether ``user``, from outside the vault, may be given nothing outside a room: every such account while
    externals_only_through_rooms is on; an account a room's invitation made, always (it is new: the setting's
    upgrade default keeps only what accounts that came before rooms could do)."""
    return is_external(user) and (bool(getattr(user, "room_guest", False)) or externals_only_through_rooms())


def kept_in_rooms():
    """refused_outside_rooms as a condition on User, for a query: true of the accounts given nothing outside a
    room."""
    from sqlalchemy import and_
    from app.core.models import RoleEnum, User
    if externals_only_through_rooms():
        return User.role == RoleEnum.EXTERNAL
    return and_(User.role == RoleEnum.EXTERNAL, User.room_guest.is_(True))


def people_only_in_rooms(db) -> int:
    """How many people who can sign in reach nothing here but their rooms (kept_in_rooms): with rooms turned off they
    find nothing in the vault."""
    from app.core.models import User
    return db.query(User.id).filter(kept_in_rooms(), User.is_active.is_(True)).count()


# The permission groups that reach outside a room (a vault of one's own, temporary credentials, the vault's people or
# record): never granted to an account from outside while the vault gives such accounts access only through rooms.
OUTSIDE_ROOM_GROUPS = frozenset({"VAULT_CREATE", "TEMP_CREDS_MANAGE", "TEMP_CREDS_VIEW", "USER_MANAGE", "USER_VIEW",
                                 "AUDIT_VIEW"})


def grant_refusal(user, group: str) -> Optional[str]:
    """Why ``group`` may not be granted to ``user`` (an administrator's grant), or None."""
    if group in OUTSIDE_ROOM_GROUPS and refused_outside_rooms(user):
        return OUTSIDE_ONLY_IN_ROOMS
    if group == "ROOM_CREATE" and is_external(user):
        return "Accounts from outside this vault cannot make rooms."
    if group in ("TEMP_CREDS_MANAGE", "TEMP_CREDS_VIEW"):
        return temp_credentials_refusal(user)
    return None


def temp_credentials_refusal(user) -> Optional[str]:
    """Why ``user`` may not make a temporary credential, as one from outside the vault, or None. An account a room's
    invitation made never does."""
    if not is_external(user):
        return None
    if getattr(user, "room_guest", False):
        return NO_TEMP_FOR_OUTSIDE
    try:
        allowed = bool(rs.value(rs.EXTERNAL_TEMP))
    except Exception:  # noqa: BLE001 -- unreadable: refused
        allowed = False
    return None if allowed else NO_TEMP_FOR_OUTSIDE


def sftp_open_to(user) -> bool:
    """Whether ``user`` may use SFTP: the account's own switch, and for one from outside the vault, external_sftp.
    An account a room's invitation made never does (its rooms' vaults are not reached over SFTP)."""
    if not getattr(user, "sftp_enabled", False):
        return False
    if not is_external(user):
        return True
    if getattr(user, "room_guest", False):
        return False
    try:
        return bool(rs.value(rs.EXTERNAL_SFTP))
    except Exception:  # noqa: BLE001 -- unreadable: refused
        return False
