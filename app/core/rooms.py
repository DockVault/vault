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
from typing import Optional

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
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# --------------------------------------------------------------------------- who may use rooms

def is_external(user) -> bool:
    from app.core.models import RoleEnum
    return getattr(user, "role", None) == RoleEnum.EXTERNAL


def refusal(user) -> Optional[str]:
    """Why ``user`` may not use rooms now, or None."""
    if not rs.value(rs.ENABLED):
        return "Secure rooms are turned off on this vault."
    if getattr(user, "_is_temp_session", False):
        return "A temporary credential cannot use secure rooms."
    if not getattr(user, "is_active", False):
        return "This account is not active."
    return None


def require(user) -> None:
    why = refusal(user)
    if why:
        raise RoomError(403, why)


def creation_refusal(db, user) -> Optional[str]:
    """Why ``user`` may not make a room, or None."""
    why = refusal(user)
    if why:
        return why
    if is_external(user):
        return "Accounts from outside this vault cannot make rooms."
    if rs.value(rs.CREATORS) == rs.CREATORS_ADMINS:
        from app.core.admin_power import acts_as_admin
        if not acts_as_admin(user):
            return "Only administrators may make rooms on this vault."
        return None
    from app.core.endpoint_permissions import endpoint_permission_denial
    if endpoint_permission_denial(db, user, "VAULT_CREATE") is not None:
        return "This account may not make rooms."
    return None


# --------------------------------------------------------------------------- limits and turns

def _ceiling(name: str) -> Optional[int]:
    """A PLAN_* ceiling: None when unlimited (negative), else the number."""
    from app.core.config import settings
    value = int(getattr(settings, name, -1))
    return None if value < 0 else value


def _turn(db, *keys) -> None:
    """The rooms lock for each key, in the order given (PostgreSQL). Deployment-wide keys come before a room's, and
    nothing that holds a room's key takes a deployment-wide one, so two changes never wait on each other in a
    circle. What this transaction read of the settings before the wait is dropped, as every turn does."""
    if db.get_bind().dialect.name != "postgresql":
        return
    from sqlalchemy import text
    from app.core import settings_store
    for key in keys:
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": LOCK, "k": str(key)})
        settings_store.forget(db)


def guest_ids(db, room_id) -> list:
    """The accounts from outside the deployment in ``room_id``."""
    from app.core.models import RoleEnum, RoomMember, User
    rows = (db.query(RoomMember.user_id).join(User, User.id == RoomMember.user_id)
            .filter(RoomMember.room_id == room_id, User.role == RoleEnum.EXTERNAL).all())
    return [r[0] for r in rows]


def guests_total(db) -> int:
    """People from outside in any room, each counted once."""
    from sqlalchemy import func
    from app.core.models import RoleEnum, RoomMember, User
    return (db.query(func.count(func.distinct(RoomMember.user_id))).join(User, User.id == RoomMember.user_id)
            .filter(User.role == RoleEnum.EXTERNAL).scalar() or 0)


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


# --------------------------------------------------------------------------- finding a room

def _uuid(value):
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise RoomError(404, NOT_FOUND)


def membership(db, room_id, user_id):
    from app.core.models import RoomMember
    return db.get(RoomMember, (room_id, user_id))


def find(db, me, room_id):
    """``(room, my membership)`` for a room ``me`` is in. Not found otherwise, whether or not the room exists."""
    from app.core.models import Room
    require(me)
    rid = _uuid(room_id)
    mine = membership(db, rid, me.id)
    room = db.get(Room, rid) if mine is not None else None
    if room is None:
        raise RoomError(404, NOT_FOUND)
    return room, mine


def _writable(room) -> None:
    if room.state != ACTIVE:
        raise RoomError(409, READ_ONLY)


def _need_admin(mine) -> None:
    if mine.room_role != ADMIN:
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
    room, mine = find(db, me, room_id)
    _need_admin(mine)
    _writable(room)
    if kind == "domain":
        value = clean_domain(value)
        if value in PUBLIC_DOMAINS and not confirm_public:
            raise RoomError(409, f"Anyone can get an address at {value}. Letting it in lets anyone in who has one.")
    elif kind == "address":
        value = clean_address(value)
    else:
        raise RoomError(400, "An entry is a domain or an address.")
    _turn(db, room.id)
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
    room, mine = find(db, me, room_id)
    _need_admin(mine)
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
    db.commit()
    return room


def rename(db, me, room_id, name):
    room, mine = find(db, me, room_id)
    _need_admin(mine)
    _writable(room)
    name = clean_name(name)
    room.enc_name = _seal(room.id, name)
    db.commit()
    return room


def set_guest_maximum(db, me, room_id, maximum: Optional[int]):
    """The room's own guest maximum (its admins): None for the plan's, otherwise 0 up to PLAN_MAX_GUESTS_PER_ROOM.
    Lower than the guests already in it is allowed: nobody leaves, and nobody more comes in."""
    room, mine = find(db, me, room_id)
    _need_admin(mine)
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
    return [(r, m) for r, m in rows]


def view(db, room, mine) -> dict:
    """What a member sees of a room. Its admins and managers see the allow list (a manager invites within it)."""
    from app.core.models import RoomMember
    guests = len(guest_ids(db, room.id))
    out = {
        "id": str(room.id),
        "name": name_of(room),
        "state": room.state,
        "role": mine.room_role,
        "overseer": bool(mine.overseer),
        "created_at": room.created_at.isoformat() if room.created_at else None,
        "closes_at": room.closes_at.isoformat() if room.closes_at else None,
        "members": db.query(RoomMember).filter(RoomMember.room_id == room.id).count(),
        "guests": guests,
        "guest_maximum": guest_maximum(room),
    }
    if mine.room_role in (ADMIN, MANAGER):
        out["allow"] = [{"id": str(e.id), "kind": e.kind, "value": e.value} for e in allow_entries(db, room.id)]
    if mine.room_role == ADMIN:
        out["own_guest_maximum"] = room.max_guests
        out["plan_guest_maximum"] = _ceiling("plan_max_guests_per_room")
    return out


def members(db, me, room_id) -> list:
    """The room's people as a member sees them. A person from outside sees the deployment's people by name, and the
    people from outside of other sides too: everyone in a room knows who else is in it."""
    from app.core.models import RoomMember, User
    room, mine = find(db, me, room_id)
    rows = (db.query(RoomMember, User).join(User, User.id == RoomMember.user_id)
            .filter(RoomMember.room_id == room.id).order_by(User.username).all())
    out = []
    for member, user in rows:
        item = {
            "id": str(user.id),
            "username": user.username,
            "name": getattr(user, "full_name", None) or user.username,
            "role": member.room_role,
            "overseer": bool(member.overseer),
            "external": is_external(user),
            "side": member.side,
            "active": bool(user.is_active),
        }
        if mine.room_role in (ADMIN, MANAGER):
            item["email"] = user.email
        out.append(item)
    return out


# --------------------------------------------------------------------------- people

def add_member(db, me, room_id, user_id, *, role: str = MEMBER):
    """Add an account to a room. Admins add anyone the room lets in, as any role (people from outside never as
    admin); managers add members. A manager from outside adds only people from outside the allow list lets in.
    A person from outside counts against the room's guest maximum and PLAN_MAX_GUESTS_TOTAL."""
    from app.core.models import RoomMember, User
    room, mine = find(db, me, room_id)
    _need_manager(mine)
    _writable(room)
    if role not in ROLES:
        raise RoomError(400, "A role is admin, manager or member.")
    if role != MEMBER and mine.room_role != ADMIN:
        raise RoomError(403, "Only the room's admins may give a role.")
    target = db.get(User, _uuid_or_400(user_id))
    if target is None or not target.is_active:
        raise RoomError(404, "No such active account.")
    outside = is_external(target)
    if outside and role == ADMIN:
        raise RoomError(403, "A room's admins are people of this vault.")
    if is_external(me) and not outside:
        raise RoomError(403, "A manager from outside this vault adds only people from outside it.")
    if outside and not qualifies(db, room.id, target):
        raise RoomError(403, "This room's list does not let that person in. An address counts once it is confirmed.")
    _turn(db, *((GUESTS_KEY,) if outside else ()), room.id)
    db.refresh(room)
    _writable(room)
    if membership(db, room.id, target.id) is not None:
        raise RoomError(409, "That person is already in the room.")
    if outside:
        maximum = guest_maximum(room)
        if maximum is not None and len(guest_ids(db, room.id)) >= maximum:
            raise RoomError(409, "This room holds as many guests as it allows.")
        total = _ceiling("plan_max_guests_total")
        already_guest = db.query(RoomMember).filter(RoomMember.user_id == target.id).first() is not None
        if total is not None and not already_guest and guests_total(db) >= total:
            raise RoomError(409, "This vault holds as many guests as its plan allows.")
    member = RoomMember(room_id=room.id, user_id=target.id, room_role=role, invited_by=me.id,
                        side=domain_of(target.email) if outside else None)
    db.add(member)
    db.commit()
    return member


def _uuid_or_400(value):
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise RoomError(400, "That is not an account.")


def set_role(db, me, room_id, user_id, *, role: Optional[str] = None, overseer: Optional[bool] = None):
    """Change a member's role or overseer mark (the room's admins). People from outside are never admins; an
    overseer is a manager; the last active admin of the deployment's own keeps the role."""
    from app.core.models import User
    room, mine = find(db, me, room_id)
    _need_admin(mine)
    _writable(room)
    target_id = _uuid_or_400(user_id)
    _turn(db, room.id)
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
    db.commit()
    return member, before


def remove_member(db, me, room_id, user_id) -> tuple:
    """Take someone out of a room, or leave it (``user_id`` is ``me``). Admins remove anyone; a manager of the
    deployment's own removes members; a manager from outside removes members from outside of their own side. The
    last active admin of the deployment's own cannot leave or be removed."""
    from app.core.models import User
    room, mine = find(db, me, room_id)
    target_id = _uuid_or_400(user_id)
    leaving = str(target_id) == str(me.id)
    if not leaving:
        _need_manager(mine)
        _writable(room)
    _turn(db, room.id)
    member = membership(db, room.id, target_id)
    if member is None:
        raise RoomError(404, "That person is not in the room.")
    user = db.get(User, target_id)
    if not leaving and mine.room_role != ADMIN:
        if member.room_role != MEMBER:
            raise RoomError(403, "Only the room's admins may remove an admin or a manager.")
        if is_external(me):
            if user is None or not is_external(user) or member.side != mine.side:
                raise RoomError(403, "A manager from outside this vault removes only people from their own side.")
    if member.room_role == ADMIN and not (user is not None and is_external(user)):
        if [a for a in _active_internal_admins(db, room.id) if str(a) != str(target_id)] == []:
            raise RoomError(409, "A room keeps at least one admin. Make someone else admin first.")
    removed = {"role": member.room_role, "external": bool(user is not None and is_external(user))}
    db.delete(member)
    db.commit()
    return removed, leaving
