"""The secure rooms' routes (app/core/rooms.py): the rooms one is in, their people, roles and allow list.

Every route answers a room the caller is not in as not found. Every change writes an audit row naming the room and
who was changed, never the room's name.
"""
from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user, require_interactive_admin
from app.core import account_targets, fixed_step_up
from app.core import room_settings as rs
from app.core import rooms
from app.core.database import get_db
from app.core.endpoint_permissions import check_endpoint_permission, guarded_in_code
from app.core.models import RoleEnum, User

router = api_router(tags=["Rooms"])
# Handing a room over opens what its people wrote and keep in it to the person it goes to: confirmed every time.
_hand_over_step_up = fixed_step_up.guard("admin.room.hand_over")


def _raise(exc: rooms.RoomError):
    raise HTTPException(status_code=exc.status, detail=exc.detail)


def _ready(user) -> None:
    try:
        rooms.require(user)
    except rooms.RoomError as exc:
        _raise(exc)


def _charge(user, limits) -> None:
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    limit, window, prefix = limits
    try:
        allowed, _, reset = rate_limiter.check_rate_limit(identifier=str(user.id), limit=limit, window=window,
                                                          prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        raise HTTPException(status_code=503, detail="Secure rooms are temporarily unavailable.")
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many requests; please slow down.",
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})


def _audit(db, request, user, action: str, *, resource_id=None, details=None) -> None:
    try:
        from app.api.api_server import get_client_ip
        from app.services.audit_logger import AuditLogger
        AuditLogger(db).log_action(action=action, status="success", user=user, ip_address=get_client_ip(request),
                                   resource_type="room", resource_id=str(resource_id) if resource_id else None,
                                   details=details or {})
    except Exception:  # noqa: BLE001 -- what was done stands without its row, as a chat's change does
        pass


def _nudge_room(db, room_id, also=(), *, closing=False, actor=None, second_factor=None) -> None:
    """Tell everyone in the room (and ``also``: someone who just left it) that the room or its people changed, through
    its General channel, so open pages read the room again. People from outside are told of a room that is not open
    only as it closes (``closing``): their pages then let it go. ``actor``, the id of who did it, lets their own pages
    keep quiet about it; never given when someone was taken out. ``second_factor``: whether only sessions with one are
    told, when that is not the room's rule as it stands now. Best-effort."""
    from app.core import chat
    try:
        general = rooms._general(db, rooms._uuid(room_id))
        if general is None:
            return
        people = {str(i) for i in chat.member_ids(db, general.id)} | {str(i) for i in also}
        chat.nudge(sorted(people), general.id, "members", seq=general.last_seq, db=db, tell_outside=closing,
                   actor=actor, second_factor=second_factor)
    except Exception:  # noqa: BLE001 -- the pages catch up by themselves
        pass


def _nudge_channel(db, conv_id, actor, also=()) -> None:
    from app.core import chat
    try:
        from app.core.models import ChatConversation
        conv = db.get(ChatConversation, conv_id)
        people = {str(i) for i in chat.member_ids(db, conv_id)} | {str(i) for i in also}
        chat.nudge(sorted(people), conv_id, "members", seq=conv.last_seq if conv else None, actor=actor.id, db=db)
    except Exception:  # noqa: BLE001 -- the pages catch up by themselves
        pass


NEW_ROLE = "room_role"


def _tell_of_role(user_id, role: str, before: Optional[str], by) -> None:
    """Tell ``user_id``, in the app, that they are now an admin or a manager of a room: not when they were already
    (``before``) or made it so themselves (``by``). The room is not named: its name is sealed at rest, a notice is not.
    After the commit; best-effort."""
    words = {rooms.ADMIN: "an admin", rooms.MANAGER: "a manager"}.get(role)
    if words is None or role == before or str(user_id) == str(by.id):
        return
    try:
        from app.api.api_server import _notify_users
        _notify_users([str(user_id)], NEW_ROLE, title=f"You are now {words} of a secure room",
                      body="Open Rooms to see which.", target="#rooms")
    except Exception as exc:  # noqa: BLE001 -- the role stands; the room itself shows it
        print(f"Warning: a new role in a room was not told ({type(exc).__name__})")


def _view(db, user, room_id) -> dict:
    """What ``user`` sees of the room now. Also the answer to a change that is stored already: somebody removed from the
    room in that moment is told, as for any other request, that there is no such room."""
    try:
        room, mine = rooms.find(db, user, room_id)
        return rooms.view(db, room, mine)
    except rooms.RoomError as exc:
        _raise(exc)


# --------------------------------------------------------------------------- rooms

@router.get("/rooms/config")
def rooms_config(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """What the web app needs to offer rooms: whether this account may use them (``available``, ``reason``) and
    make one (``may_create``, ``create_reason``), and whether the vault sends mail (``mail``): a new guest confirms
    their address with a code sent to it, so without mail only an account with a confirmed address can join."""
    why = rooms.refusal(current_user)
    making = rooms.creation_refusal(db, current_user)
    mail = False
    if why is None:
        from app.core import email_send
        try:
            mail = bool(email_send.smtp_configured(db))
        except Exception:  # noqa: BLE001 -- the page's hint only
            mail = False
    from app.core.admin_power import acts_as_admin
    return {"available": why is None, "reason": why, "may_create": making is None, "create_reason": making,
            "external": rooms.is_external(current_user), "enabled": bool(rs.value(rs.ENABLED)), "mail": mail,
            "administers": why is None and not rooms.is_external(current_user) and acts_as_admin(current_user),
            # Only the Rooms page in the menu: someone from outside while the vault gives them nothing else.
            "guest_shell": rooms.refused_outside_rooms(current_user)}


@router.get("/rooms")
def list_rooms(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The rooms the caller is in, newest first."""
    _ready(current_user)
    try:
        found = rooms.my_rooms(db, current_user)
    except rooms.RoomError as exc:
        _raise(exc)
    return {"rooms": [rooms.listed(db, room, mine, current_user) for room, mine in found]}


@router.get("/rooms/unread")
def unread_in_rooms(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """How many messages the caller has not read, in all their rooms, each room and each channel, by id and without a
    name: what the page asks when it is told that something changed (rooms.unread)."""
    _ready(current_user)
    try:
        return rooms.unread(db, current_user)
    except rooms.RoomError as exc:
        _raise(exc)


class NewRoom(BaseModel):
    name: str = Field(..., max_length=2000)


# Asked in rooms.creation_refusal when the vault's choice of who makes rooms is "granted".
ROOM_CREATE = guarded_in_code("ROOM_CREATE")


@router.post("/rooms")
def create_room(body: NewRoom, request: Request, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Make a room; the caller is its first admin."""
    _ready(current_user)
    _charge(current_user, rooms.CREATE_LIMIT)
    try:
        room = rooms.create(db, current_user, body.name)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_created", resource_id=room.id)
    _nudge_room(db, room.id, actor=current_user.id)
    return _view(db, current_user, room.id)


@router.get("/admin/rooms")
def rooms_administration(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Every room, for the vault's administrators (a temporary administrator among them: the list opens no room):
    name, state, dates, admins, how many are in it, how many of them are from outside and what its files take;
    nothing that was written or kept in one."""
    try:
        return {"rooms": rooms.overview(db, current_user)}
    except rooms.RoomError as exc:
        _raise(exc)


@router.get("/admin/rooms/from-outside")
def only_in_rooms(current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """What an administrator is told before people from outside would find nothing in the vault: whether rooms are on
    (``rooms_on``), whether an account made External now would have rooms only (``only_rooms``), and how many people
    have rooms only (``people``). For whoever may list the accounts (GET /users), nobody else."""
    check_endpoint_permission(db, current_user, "USER_VIEW")
    return {"rooms_on": bool(rs.value(rs.ENABLED)), "only_rooms": rooms.externals_only_through_rooms(),
            "people": rooms.people_only_in_rooms(db)}


@router.get("/admin/rooms/{room_id}/hand-over")
def hand_over_people(room_id: str, q: str = Query("", max_length=255), current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """The people a vault administrator may hand the room over to: the vault's own active people, by the start of
    their username or address, whom the administrator could not sign in as. ``who`` and ``missing``: whom it lists and
    why someone may not be there, which the page always says; ``narrow``: what it says when reading stopped before the
    end (``cut_short``). Charged as a change is: each look-up reads several accounts."""
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        listed = rooms.hand_over_people(db, current_user, room_id, q)
    except rooms.RoomError as exc:
        _raise(exc)
    return {**listed, "who": rooms.HAND_OVER_WHO, "missing": list(rooms.HAND_OVER_MISSING),
            "narrow": rooms.HAND_OVER_NARROW}


class HandOver(BaseModel):
    user_id: str = Field(..., max_length=64)


@router.post("/admin/rooms/{room_id}/hand-over")
def hand_over_room(room_id: str, body: HandOver, request: Request, current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    """A vault administrator hands an open room over to one of the vault's own people, who becomes its admin (to
    recover one whose admins are gone). The administrator does not join it: reading a room is a compliance case that
    names it. Confirmed as a step of compliance access is (the password and a TOTP code, a recovery code or a
    passkey). Audited in the hand-over's own commit, and said in the room's General channel."""
    from app.api.api_server import get_client_ip
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        rooms.may_hand_over(db, current_user, room_id, body.user_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _hand_over_step_up(db, current_user, request)
    try:
        room, target, before = rooms.hand_over(db, current_user, room_id, body.user_id, ip=get_client_ip(request))
    except rooms.RoomError as exc:
        _raise(exc)
    _nudge_room(db, room.id)
    _tell_of_role(target.id, rooms.ADMIN, before, current_user)
    _tell_administrators_of_hand_over(db, current_user, target)
    return {"id": str(room.id), "admin": {"id": str(target.id), "username": target.username}}


HANDED_OVER = "room_handed_over"


def _tell_administrators_of_hand_over(db, by, target) -> None:
    """Tell the vault's other active administrators, in the app, that ``by`` handed a room over to ``target``: the
    hand-over's record is what the design names as the control for what its rules do not stop, and its audit row is
    read only by whoever looks. Not a temporary administrator: its account ends with its run, and nobody would be there
    to check. The room is not named: its name is sealed at rest, a notice is not; the list of every room shows each
    room's admins. After the commit; best-effort."""
    try:
        from app.api.api_server import _notify_users
        others = [str(i) for (i,) in db.query(User.id).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True),
                                                                User.admin_run_id.is_(None), User.id != by.id).all()]
        _notify_users(others, HANDED_OVER, title="A secure room was handed over",
                      body=(f"{by.username} handed a secure room over to {target.username}, who is now one of its "
                            "admins and reads everything in it. Rooms, Every room lists each room with its admins. "
                            "If you did not expect this, check it at once."))
    except Exception as exc:  # noqa: BLE001 -- the hand-over stands; its audit row and channel line say it
        print(f"Warning: the administrators were not told of a hand-over ({type(exc).__name__})")


@router.get("/rooms/{room_id}")
def get_room(room_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _ready(current_user)
    try:
        return _view(db, current_user, room_id)
    except rooms.RoomError as exc:
        _raise(exc)


class RoomChange(BaseModel):
    name: Optional[str] = Field(None, max_length=2000)
    # The room's own guest maximum: a number, or "plan" for the plan's.
    guest_maximum: Optional[int | str] = None


@router.patch("/rooms/{room_id}")
def change_room(room_id: str, body: RoomChange, request: Request, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Rename the room or set its guest maximum (its admins)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    maximum = body.guest_maximum
    changed = False
    try:
        if body.name is None and maximum is None:
            raise rooms.RoomError(400, "Nothing to change.")
        if isinstance(maximum, (bool, str)) and maximum != "plan":
            raise rooms.RoomError(400, "The guest maximum is a number, or \"plan\".")
        if body.name is not None:
            room = rooms.rename(db, current_user, room_id, body.name)
            changed = True
            _audit(db, request, current_user, "room_renamed", resource_id=room.id)
        if maximum is not None:
            maximum = None if maximum == "plan" else maximum
            room = rooms.set_guest_maximum(db, current_user, room_id, maximum)
            changed = True
            _audit(db, request, current_user, "room_guest_maximum_changed", resource_id=room.id,
                   details={"maximum": maximum})
        return _view(db, current_user, room_id)
    except rooms.RoomError as exc:
        _raise(exc)
    finally:
        if changed:                    # a new name too when the number sent with it was refused
            _nudge_room(db, room_id)


class RoomLife(BaseModel):
    # An ISO date and time (UTC when it names no zone), or null: closed only by an admin.
    closes_at: Optional[str] = Field(None, max_length=64)
    # Days kept after closing, or null: the vault's longest.
    retention_days: Optional[int] = None


@router.put("/rooms/{room_id}/life")
def change_life(room_id: str, body: RoomLife, request: Request, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Set when the room closes by itself and how long after closing it is kept (its admins). Only the fields sent
    change."""
    from datetime import datetime
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    sent = body.model_fields_set
    changes = {}
    try:
        if "closes_at" in sent:
            if body.closes_at is None:
                changes["closes_at"] = None
            else:
                try:
                    changes["closes_at"] = datetime.fromisoformat(body.closes_at.replace("Z", "+00:00"))
                except ValueError:
                    raise rooms.RoomError(400, "That is not a date and time.")
        if "retention_days" in sent:
            changes["retention_days"] = body.retention_days
        if not changes:
            raise rooms.RoomError(400, "Nothing to change.")
        room = rooms.set_life(db, current_user, room_id, **changes)
        details = {}
        if "closes_at" in changes:
            details["closes_at"] = room.closes_at.isoformat() if room.closes_at else None
        if "retention_days" in changes:
            details["retention_days"] = room.retention_days
        _audit(db, request, current_user, "room_life_changed", resource_id=room.id, details=details)
        _nudge_room(db, room.id)
        return _view(db, current_user, room_id)
    except rooms.RoomError as exc:
        _raise(exc)


@router.post("/rooms/{room_id}/close")
def close_room(room_id: str, request: Request, current_user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    """Close the room (its admins): read only from now on, and closed to people from outside it. It cannot be
    opened again."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        room = rooms.close(db, current_user, room_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_closed", resource_id=room.id)
    _nudge_room(db, room.id, closing=True)
    return _view(db, current_user, room_id)


@router.delete("/rooms/{room_id}")
def delete_room(room_id: str, request: Request, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Erase a closed room now (its admins): its channels, files, invitations and guests. Its name, dates and admins
    stay, for the record. A legal hold refuses."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        rid = rooms._uuid(room_id)
        gone = rooms.delete_room(db, current_user, rid)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_deleted", resource_id=rid)
    rooms.tell_erased(gone)
    return {"deleted": True}


# --------------------------------------------------------------------------- people

@router.get("/rooms/{room_id}/members")
def list_members(room_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _ready(current_user)
    try:
        return {"members": rooms.members(db, current_user, room_id)}
    except rooms.RoomError as exc:
        _raise(exc)


class NewMember(BaseModel):
    # One of the two: the account's id, or the exact username of one of the vault's own (as GET .../people lists them).
    user_id: Optional[str] = Field(None, max_length=64)
    username: Optional[str] = Field(None, max_length=255)
    role: str = Field(rooms.MEMBER, max_length=16)


@router.post("/rooms/{room_id}/members")
def add_member(room_id: str, body: NewMember, request: Request, current_user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    """Add an account to the room (its admins and managers, within the allow list and the guest maximums), by its id
    or by the exact username of one of the vault's own. A username is a lookup of a person: charged to the caller's
    address and account first, as the users lookup is, where it may find a stranger and once the caller's place in
    the room is known (rooms.charges_lookup); and answered no sooner than the lookup's least time, added or not."""
    from app.core import contacts
    started = contacts.clock() if body.username is not None else None
    try:
        _ready(current_user)
        _charge(current_user, rooms.CHANGE_LIMIT)
        try:
            if body.username is not None and rooms.charges_lookup(db, current_user, room_id, by_name=True):
                from app.api.api_server import _charge_lookup
                _charge_lookup(current_user, request)
            member = rooms.add_member(db, current_user, room_id, body.user_id, role=body.role,
                                      username=body.username)
        except rooms.RoomError as exc:
            _raise(exc)
    finally:
        if started is not None:
            contacts.held_no_sooner(started)
    _audit(db, request, current_user, "room_member_added", resource_id=member.room_id,
           details={"target_user_id": str(member.user_id), "role": member.room_role, "external": member.side is not None})
    _nudge_room(db, room_id, actor=current_user.id)
    _tell_of_role(member.user_id, member.room_role, None, current_user)
    return {"members": rooms.members(db, current_user, room_id)}


@router.get("/rooms/{room_id}/people")
async def people_to_add(room_id: str, request: Request, q: str = Query("", max_length=255),
                        current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The vault's own people the caller, an admin or manager of the room from the vault's own, may add to it, by what
    they typed, under the deployment's discovery rules, whether or not the chat is on: ``{"people": [{"id",
    "username"}], "discovery"}`` (app/core/rooms.py, people_to_add). Charged on the rooms' lookup limit, and a text
    looked up to the caller's address and account too, as the users lookup is, where it may find a stranger and once
    the caller's place in the room is known (rooms.charges_lookup); read off the event loop, and answered no sooner
    than the lookup's least time, found or not."""
    from starlette.concurrency import run_in_threadpool
    from app.core import contacts
    started = contacts.clock()
    try:
        _ready(current_user)
        _charge(current_user, rooms.PEOPLE_LIMIT)
        try:
            if await run_in_threadpool(rooms.charges_lookup, db, current_user, room_id, q):
                from app.api.api_server import _charge_lookup
                _charge_lookup(current_user, request)
            return await run_in_threadpool(rooms.people_to_add, db, current_user, room_id, q)
        except rooms.RoomError as exc:
            _raise(exc)
    finally:
        await contacts.answer_no_sooner(started)


class MemberChange(BaseModel):
    role: Optional[str] = Field(None, max_length=16)
    overseer: Optional[bool] = None


@router.patch("/rooms/{room_id}/members/{user_id}")
def change_member(room_id: str, user_id: str, body: MemberChange, request: Request,
                  current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Change a member's role or overseer mark (the room's admins)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        member, before = rooms.set_role(db, current_user, room_id, user_id, role=body.role, overseer=body.overseer)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_role_changed", resource_id=member.room_id,
           details={"target_user_id": str(member.user_id), "from_role": before[0], "to_role": member.room_role,
                    "overseer": bool(member.overseer),
                    "invitations_withdrawn": getattr(member, "invitations_withdrawn", 0)})
    _nudge_room(db, room_id)
    _tell_of_role(member.user_id, member.room_role, before[0], current_user)
    # A role that no longer opens a channel ends their place in its group call now, not at the next look.
    from app.api import chat_router
    chat_router.group_calls_member_gone(db, member.user_id, room_id=member.room_id, request=request)
    return {"members": rooms.members(db, current_user, room_id)}


@router.delete("/rooms/{room_id}/members/{user_id}")
def remove_member(room_id: str, user_id: str, request: Request, current_user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    """Take someone out of the room, or leave it (``user_id`` is the caller's own)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        removed, leaving = rooms.remove_member(db, current_user, room_id, user_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _nudge_room(db, room_id, also=[current_user.id if leaving else user_id])
    # Their places in the room's group calls end now, not at the next look (the others' pages drop them at once).
    from app.api import chat_router
    chat_router.group_calls_member_gone(db, current_user.id if leaving else rooms._uuid_or_400(user_id),
                                        room_id=rooms._uuid(room_id), request=request)
    if leaving:
        _audit(db, request, current_user, "room_left", resource_id=room_id,
               details={"invitations_withdrawn": removed["invitations_withdrawn"]})
        return {"left": True}
    _audit(db, request, current_user, "room_member_removed", resource_id=room_id,
           details={"target_user_id": str(user_id), "role": removed["role"], "external": removed["external"],
                    "invitations_withdrawn": removed["invitations_withdrawn"]})
    return {"members": rooms.members(db, current_user, room_id)}


# --------------------------------------------------------------------------- the allow list

class AllowEntry(BaseModel):
    kind: str = Field(..., max_length=16)
    value: str = Field(..., max_length=320)
    confirm_public: bool = False


@router.post("/rooms/{room_id}/allow")
def add_allow(room_id: str, body: AllowEntry, request: Request, current_user: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    """Let a domain or an address into the room (its admins). A public mail domain needs ``confirm_public``."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        entry, made = rooms.add_allow(db, current_user, room_id, body.kind, body.value,
                                      confirm_public=body.confirm_public)
    except rooms.RoomError as exc:
        _raise(exc)
    if made:
        _audit(db, request, current_user, "room_allow_added", resource_id=entry.room_id,
               details=rooms.entry_detail(entry.kind, entry.value))
        _nudge_room(db, entry.room_id, actor=current_user.id)
    return _view(db, current_user, room_id)


@router.delete("/rooms/{room_id}/allow/{entry_id}")
def remove_allow(room_id: str, entry_id: str, request: Request, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """Take an entry off the list (its admins). Nobody leaves by it: ``no_longer_allowed`` names the people from
    outside who no longer qualify, for the admin to remove if they choose."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        removed, stranded = rooms.remove_allow(db, current_user, room_id, entry_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_allow_removed", resource_id=room_id,
           details=rooms.entry_detail(removed["kind"], removed["value"]))
    _nudge_room(db, room_id, actor=current_user.id)
    out = _view(db, current_user, room_id)
    out["no_longer_allowed"] = [str(s) for s in stranded]
    return out


# --------------------------------------------------------------------------- channels

@router.get("/rooms/{room_id}/channels")
def list_channels(room_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The room's channels the caller is in, as the chat lists conversations. Their messages are read and written
    through the chat's routes (/chat/conversations/{id}/...), which only the channel's people reach."""
    _ready(current_user)
    try:
        return {"channels": rooms.channels(db, current_user, room_id)}
    except rooms.RoomError as exc:
        _raise(exc)


class NewChannel(BaseModel):
    name: str = Field(..., max_length=2000)
    people: list[str] = Field(default_factory=list, max_length=500)
    internal_only: bool = False


@router.post("/rooms/{room_id}/channels")
def create_channel(room_id: str, body: NewChannel, request: Request, current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    """A private channel (the room's admins and managers)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        conv = rooms.create_channel(db, current_user, room_id, body.name, people=body.people,
                                    internal_only=body.internal_only)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_channel_created", resource_id=room_id,
           details={"conversation_id": str(conv.id), "internal_only": bool(conv.internal_only),
                    "people": len(rooms.channel_member_ids(db, conv.id))})
    _nudge_channel(db, conv.id, current_user)
    # ``made``: the page opens the channel it made by its id. The channel missing from the list it drew could be
    # another manager's, made meanwhile, and the name typed is cleaned (spaces run together).
    return {"channels": rooms.channels(db, current_user, room_id), "made": str(conv.id)}


class ChannelChange(BaseModel):
    name: Optional[str] = Field(None, max_length=2000)
    internal_only: Optional[bool] = None


@router.patch("/rooms/{room_id}/channels/{channel_id}")
def change_channel(room_id: str, channel_id: str, body: ChannelChange, request: Request,
                   current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Rename a channel, or mark it internal-only or not."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        conv, before = rooms.change_channel(db, current_user, room_id, channel_id, name=body.name,
                                            internal_only=body.internal_only)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_channel_changed", resource_id=room_id,
           details={"conversation_id": str(conv.id), "renamed": body.name is not None,
                    "internal_only": bool(conv.internal_only), "was_internal_only": bool(before)})
    _nudge_channel(db, conv.id, current_user)
    return {"channels": rooms.channels(db, current_user, room_id)}


class ChannelPeople(BaseModel):
    people: list[str] = Field(..., max_length=500)


@router.post("/rooms/{room_id}/channels/{channel_id}/members")
def add_to_channel(room_id: str, channel_id: str, body: ChannelPeople, request: Request,
                   current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Add people of the room to a private channel."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        added = rooms.add_to_channel(db, current_user, room_id, channel_id, body.people)
        _room, _mine, conv = rooms.find_channel(db, current_user, room_id, channel_id)
    except rooms.RoomError as exc:
        _raise(exc)
    if added:
        _audit(db, request, current_user, "room_channel_people_added", resource_id=room_id,
               details={"conversation_id": str(conv.id), "added": len(added)})
        _nudge_channel(db, conv.id, current_user)
    return {"added": added}


@router.delete("/rooms/{room_id}/channels/{channel_id}/members/{user_id}")
def remove_from_channel(room_id: str, channel_id: str, user_id: str, request: Request,
                        current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Take someone out of a private channel, or leave it."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        _room, _mine, conv = rooms.find_channel(db, current_user, room_id, channel_id)
        conv_id = conv.id
        leaving = rooms.remove_from_channel(db, current_user, room_id, channel_id, user_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_channel_person_removed", resource_id=room_id,
           details={"conversation_id": str(conv_id), "target_user_id": str(user_id), "left": leaving})
    _nudge_channel(db, conv_id, current_user, also=[user_id])
    # Their place in the channel's group call ends now, not at the next look (the others' pages drop them at once).
    from app.api import chat_router
    chat_router.group_calls_member_gone(db, current_user.id if leaving else rooms._uuid_or_400(user_id),
                                        conversations=[conv_id], request=request)
    return {"left": leaving}


@router.delete("/rooms/{room_id}/channels/{channel_id}")
def delete_channel(room_id: str, channel_id: str, request: Request, current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    """Delete a private channel and what was written in it (the room's admins)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        _room, _mine, conv = rooms.find_channel(db, current_user, room_id, channel_id)
        conv_id, its_room = conv.id, _room.id
        # The room's rule, the channel's people and its group call, as they stood under the room's turn and the
        # channel's lock, never as read before the wait for them: a rule turned on meanwhile holds the frames below
        # from sessions without one, and someone added or a call started meanwhile is told too.
        gone = rooms.delete_channel(db, current_user, room_id, channel_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_channel_deleted", resource_id=room_id,
           details={"conversation_id": str(conv_id)})
    from app.core import chat
    chat.nudge([str(p) for p in gone.people], conv_id, "members", actor=current_user.id,
               second_factor=gone.second_factor, room_id=its_room)
    from app.api import chat_router
    chat_router.group_call_deleted(db, gone.call, request=request, second_factor=gone.second_factor)
    return {"deleted": True}


# --------------------------------------------------------------------------- the room's vaults

@router.get("/rooms/{room_id}/vaults")
def list_room_vaults(room_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The room's vaults the caller reaches: its room-wide vaults and the vaults of their channels. Their files are
    read and added through the vault routes (/vaults/{id}/files/...), which ask the room. ``may_make_channel_vault``:
    whether the caller may make a channel's vault the first time they ask for it (rooms.channel_vault: an open room,
    and a vault type the caller may make), so the page offers Add files only where it can work."""
    _ready(current_user)
    try:
        room, _mine = rooms.find(db, current_user, room_id)
        listed = rooms.vaults(db, current_user, room_id)
    except rooms.RoomError as exc:
        _raise(exc)
    may_make = room.state == rooms.ACTIVE and rooms.vault_type_refusal(db, current_user) is None
    return {"vaults": listed, "may_make_channel_vault": may_make}


class NewRoomVault(BaseModel):
    name: Optional[str] = Field(None, max_length=2000)


@router.post("/rooms/{room_id}/vaults")
def create_room_vault(room_id: str, body: NewRoomVault, request: Request,
                      current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """A vault for everyone in the room (the room's admins)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        vault = rooms.create_vault(db, current_user, room_id, body.name)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_vault_created", resource_id=room_id,
           details={"vault_id": str(vault.id)})
    _nudge_room(db, room_id, actor=current_user.id)
    return {"vaults": rooms.vaults(db, current_user, room_id)}


@router.post("/rooms/{room_id}/channels/{channel_id}/vault")
def channel_vault(room_id: str, channel_id: str, request: Request, current_user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    """The channel's vault, made the first time someone in the channel opens its files."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        vault, made = rooms.channel_vault(db, current_user, room_id, channel_id)
        vault_id = vault.id
        if made:
            _audit(db, request, current_user, "room_vault_created", resource_id=room_id,
                   details={"vault_id": str(vault_id), "conversation_id": str(channel_id)})
            _nudge_channel(db, vault.channel_id, current_user)
        _room, _mine, vault = rooms.find_vault(db, current_user, room_id, vault_id)
        return rooms._vault_dict(db, vault, rooms.vault_powers(db, current_user, vault))
    except rooms.RoomError as exc:
        _raise(exc)


class RoomVaultChange(BaseModel):
    name: Optional[str] = Field(None, max_length=2000)
    read_only: Optional[bool] = None


@router.patch("/rooms/{room_id}/vaults/{vault_id}")
def change_room_vault(room_id: str, vault_id: str, body: RoomVaultChange, request: Request,
                      current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Rename a room vault, or let people from outside view its files only (no download) or not."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        vault = rooms.change_vault(db, current_user, room_id, vault_id, name=body.name, read_only=body.read_only)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_vault_changed", resource_id=room_id,
           details={"vault_id": str(vault.id), "renamed": body.name is not None,
                    "read_only": bool(vault.room_read_only)})
    _nudge_room(db, room_id, actor=current_user.id)
    return {"vaults": rooms.vaults(db, current_user, room_id)}


@router.delete("/rooms/{room_id}/vaults/{vault_id}")
def delete_room_vault(room_id: str, vault_id: str, request: Request, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    """Delete a room-wide vault and its files (the room's admins)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        rooms.delete_vault(db, current_user, room_id, vault_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_vault_deleted", resource_id=room_id, details={"vault_id": str(vault_id)})
    _nudge_room(db, room_id, actor=current_user.id)
    return {"deleted": True}


# --------------------------------------------------------------------------- the second factor

class SecondFactorRule(BaseModel):
    required: bool


@router.put("/rooms/{room_id}/second-factor")
def set_second_factor(room_id: str, body: SecondFactorRule, request: Request,
                      current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Ask, or stop asking, for a sign-in with a second factor (the room's admins)."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        room, without = rooms.set_second_factor(db, current_user, room_id, body.required)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_second_factor_changed", resource_id=room.id,
           details={"required": bool(body.required), "without_factor": without})
    # Sessions without a second factor too: a new rule turns them away, and their pages must let the room go.
    _nudge_room(db, room.id, second_factor=False if body.required else None)
    return {"required": bool(room.require_second_factor), "without_factor": without}


# --------------------------------------------------------------------------- invitations

class NewInvitation(BaseModel):
    email: str = Field(..., max_length=320)
    role: str = Field(rooms.MEMBER, max_length=16)
    send: bool = False


def _invitation_link(token: str) -> str:
    from app.core import public_url
    return f"{public_url.public_base_url() or ''}/?room_invitation={token}"


@router.get("/rooms/{room_id}/invitations")
def list_invitations(room_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _ready(current_user)
    try:
        return {"invitations": [rooms.invitation_dict(i) for i in rooms.room_invitations(db, current_user, room_id)]}
    except rooms.RoomError as exc:
        _raise(exc)


@router.post("/rooms/{room_id}/invitations")
def create_invitation(room_id: str, body: NewInvitation, request: Request,
                      current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Invite an address the room's list lets in. ``send``: mail the link to it (the vault's mail settings);
    otherwise the link is answered once, for the inviter to pass on."""
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    if body.send:
        from app.core import email_send
        if not email_send.smtp_configured(db):
            raise HTTPException(status_code=409, detail="Email is not set up on this vault. Copy the link instead.")
    try:
        inv, token = rooms.invite(db, current_user, room_id, body.email, role=body.role)
    except rooms.RoomError as exc:
        _raise(exc)
    link = _invitation_link(token)
    sent = False
    if body.send:
        from app.api.api_server import _send_email
        try:
            _send_email(db, to_addr=inv.email, subject="You are invited to a secure room",
                        body=(f"{current_user.username} invited you to a secure room on this vault.\n\n"
                              f"Open this link to accept. It works once, for this address, until "
                              f"{inv.expires_at:%Y-%m-%d %H:%M} UTC:\n\n{link}\n"))
            sent = True
        except HTTPException:
            sent = False
    _audit(db, request, current_user, "room_invitation_created", resource_id=inv.room_id,
           details={"invitation_id": str(inv.id), "role": inv.room_role, "mailed": sent})
    _nudge_room(db, inv.room_id, actor=current_user.id)
    out = rooms.invitation_dict(inv)
    out["sent"] = sent
    if not sent:
        out["link"] = link
    return out


@router.delete("/rooms/{room_id}/invitations/{invitation_id}")
def revoke_invitation(room_id: str, invitation_id: str, request: Request,
                      current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _ready(current_user)
    _charge(current_user, rooms.CHANGE_LIMIT)
    try:
        inv = rooms.revoke_invitation(db, current_user, room_id, invitation_id)
    except rooms.RoomError as exc:
        _raise(exc)
    _audit(db, request, current_user, "room_invitation_revoked", resource_id=inv.room_id,
           details={"invitation_id": str(inv.id)})
    _nudge_room(db, inv.room_id, actor=current_user.id)
    return {"ok": True}


CODE_TRIES = rooms.CODE_ATTEMPTS * 2     # acceptances per token in five minutes


# The invitation's own page: anyone holding the link. The token travels in the body, never the address, so it stays
# out of access logs. Each answer is limited per address and per token, and closed when the limiter cannot count.

class InvitationToken(BaseModel):
    token: str = Field(..., min_length=8, max_length=128)


class InvitationCode(InvitationToken):
    code: Optional[str] = Field(None, max_length=16)


class InvitationAccount(InvitationToken):
    code: str = Field(..., max_length=16)
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=8, max_length=1024)
    # Take the address from a sign-up that holds it and never confirmed it: asked of the person after the answer 409
    # whose detail's code is rooms.UNCONFIRMED_SIGN_UP.
    take_address: bool = False


def _public_charge(request, token: str, *, per_token: int = 10) -> None:
    from app.api.api_server import get_client_ip, throttle_subject
    from app.core import invitations
    from app.core.config import settings
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    checks = ((throttle_subject(get_client_ip(request)), "room_invitation_ip", settings.rate_limit_api_auth, 60),
              (invitations.token_prefix(token), "room_invitation_token", per_token, 300))
    for ident, prefix, limit, window in checks:
        try:
            allowed, _, reset = rate_limiter.check_rate_limit(identifier=ident, limit=limit, window=window,
                                                              prefix=prefix, fail_open=False)
        except RateLimiterUnavailable:
            raise HTTPException(status_code=503, detail="Service temporarily unavailable.")
        if not allowed:
            raise HTTPException(status_code=429, detail="Too many requests.",
                                headers={"Retry-After": str(retry_after_seconds(reset, window))})


def _audit_public(db, request, action: str, inv_room_id, details: dict, *, user=None, status: str = "success"):
    try:
        from app.api.api_server import get_client_ip
        from app.services.audit_logger import AuditLogger
        AuditLogger(db).log_action(action=action, status=status, user=user, ip_address=get_client_ip(request),
                                   resource_type="room", resource_id=str(inv_room_id) if inv_room_id else None,
                                   details=details)
    except Exception:  # noqa: BLE001
        pass


@router.post("/room-invitations/look")
def look_at_invitation(body: InvitationToken, request: Request, db: Session = Depends(get_db)):
    """What the invitation's page shows before anything is proven (app/core/rooms.py describe)."""
    _public_charge(request, body.token)
    try:
        return rooms.describe(db, body.token)
    except rooms.RoomError as exc:
        _raise(exc)


@router.post("/room-invitations/code")
def send_invitation_code(body: InvitationToken, request: Request, db: Session = Depends(get_db)):
    """Mail a one-time code to the invitation's own address."""
    from app.core import email_send
    _public_charge(request, body.token, per_token=5)
    if not email_send.smtp_configured(db):
        raise HTTPException(status_code=409, detail="This vault cannot send codes by email. Ask whoever invited "
                                                    "you to add you once you have an account.")
    try:
        inv, code = rooms.send_code(db, body.token)
    except rooms.RoomError as exc:
        _raise(exc)
    from app.api.api_server import _send_email
    _send_email(db, to_addr=inv.email, subject="Your code for a secure room",
                body=(f"Your code is {code}"
                      f"\n\nIt works for {rooms.CODE_MINUTES} minutes. If you did not ask for it, ignore this "
                      "message.\n"))
    _audit_public(db, request, "room_invitation_code_sent", inv.room_id, {"invitation_id": str(inv.id)})
    return {"sent": True}


@router.post("/room-invitations/accept")
def accept_invitation(body: InvitationAccount, request: Request, db: Session = Depends(get_db)):
    """Make an account from outside the vault with the invitation (its address proven by the code) and put it in the
    room. The account is not signed in: the person signs in with the username and password."""
    from app.api.api_server import _username_kept, _validate_new_username, _validate_password_policy
    from app.core.security import hash_password
    _public_charge(request, body.token, per_token=CODE_TRIES)
    try:
        username = _validate_new_username(body.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if _username_kept(username):
        raise HTTPException(status_code=409, detail="That username is taken.")
    _validate_password_policy(db, body.password)
    try:
        user, room_id = rooms.accept_as_new(db, body.token, code=body.code, username=username,
                                            password_hash=hash_password(body.password),
                                            take_address=body.take_address)
    except rooms.RoomError as exc:
        if exc.code is not None:
            raise HTTPException(status_code=exc.status, detail={"code": exc.code, "message": exc.detail})
        _raise(exc)
    answer = {"ok": True, "username": user.username}
    taken_from = user.taken_from
    _audit_public(db, request, "room_invitation_accepted", room_id,
                  {"new_account": True, **({"address_taken_from": str(taken_from)} if taken_from else {})}, user=user)
    _nudge_room(db, room_id, actor=user.id)
    if taken_from:
        _tell_the_sign_up(db, taken_from)
    return answer


def _tell_the_sign_up(db, user_id) -> None:
    """In the app only: an email would go to the address the account no longer has."""
    try:
        from app.api.api_server import _notify_users
        _notify_users([str(user_id)], "account_changed", title="Your account's email address was removed",
                      body="Someone confirmed that the address is theirs, with a code sent to it, and your account had "
                           "never confirmed it. Everything else stays as it is. Set another address in your profile.",
                      target=account_targets.PROFILE)
    except Exception:  # noqa: BLE001
        pass


@router.post("/room-invitations/join")
def join_with_invitation(body: InvitationCode, request: Request, current_user: User = Depends(get_current_user),
                         db: Session = Depends(get_db)):
    """Use the invitation for the signed-in account that has its address (a code, unless it is confirmed)."""
    _ready(current_user)
    _public_charge(request, body.token, per_token=CODE_TRIES)
    try:
        room = rooms.accept_signed_in(db, current_user, body.token, code=body.code)
    except rooms.RoomError as exc:
        if exc.code == rooms.NOT_FROM_OUTSIDE:
            # An account of the vault's own tried an invitation meant for someone from outside: kept, as an account
            # invitation's refusal is. Nothing of the invitation was used.
            db.rollback()
            inv = rooms.resolve(db, body.token)
            _audit_public(db, request, "room_invitation_refused", inv.room_id if inv else None,
                          {"invitation_id": str(inv.id) if inv else None, "reason": exc.code}, user=current_user,
                          status="failure")
        _raise(exc)
    _audit(db, request, current_user, "room_invitation_accepted", resource_id=room.id,
           details={"new_account": False})
    _nudge_room(db, room.id, actor=current_user.id)
    return {"room_id": str(room.id)}

