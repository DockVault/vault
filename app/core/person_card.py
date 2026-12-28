"""The card with a person's details: what one person may see of another. One rule, here, and one route
(GET /people/{user_id}/card, app/api/person_card_router.py).

**Whose card there is.** Only of someone the viewer is shown by name somewhere already (``_shown_somewhere``): a
contact, somebody who asked to become one, the owner of a vault they are in and the people of a vault they manage, a
writer of a file in a vault they are in, the people of a chat or of a secure room with them, both ends of a share, the
sender of a file or a note, and whoever the search by the start of a name finds for them. Never someone they only hold
an account id of: a request they sent, or a name they put on a share, tells nothing. Everything else has one answer,
None: nobody by that id, a deleted, suspended or temporary administrator's account, a stranger.

- A temporary credential sees no card.
- Someone from outside sees one only while ``people_outside_see_details`` is on, and then only of the people of an open
  secure room or a live share with them.
- An administrator acting with administrator power sees everybody's, with every field, as on the Users page: a
  temporary one on a personal deployment without the full name and the phone number (app/core/run_admins.py,
  details_kept). A person sees all of their own.

**What is on it.** The username, the photo, and "from outside" where it is so, then only what is allowed. A field that
is not allowed is absent, never empty, and nothing says that something was left out.

- The switches (app/core/person_card_settings.py) say what the vault shows at all.
- The person's own choice of who may find them wins over the switches: ``nobody`` hides all three fields, from their
  contacts too, and ``contacts`` leaves them to their contacts.
- The email address and the phone number go no further than an address goes in the search and the member lists: to a
  contact, or to somebody the search by the start of an address would find them for. Those of a person from outside go
  to the admins and managers of a room with them (for a manager from outside, their own side's) and to who manages a
  vault they are in.
- On a deployment whose people may be strangers to each other (DEPLOYMENT_PROFILE=personal), the address and the
  number are off, and a full name is an accepted contact's only, whatever is set.

**The full name in a search.** A search says beside each person it found the full name their card shows the viewer, so
that two people with names alike can be told apart before one is chosen (``full_names``): never one the card would keep
back, and none of the other fields.

It never says when somebody signed in, whether they are online, what they hold in vaults the viewer does not see, or
anything about how their account is protected. An administrator is told an account's role; nobody else is.
"""
from __future__ import annotations

from typing import NamedTuple, Optional

from app.core import contacts, person_card_settings, person_details, profile_photos

# Cards a person may ask for: 60 a minute (a page asks once for each it opens, and keeps the answer for a while).
LIMIT = (60, 60, "person_card")

NOT_FOUND = "There is nothing to show about this person."


class _Terms(NamedTuple):
    """What is in force for one question: the switches, who may find whom, and the viewer's kind."""
    switches: person_card_settings.Switches
    policy: contacts.Policy
    scope: str
    outside: bool           # the viewer is from outside


def _terms(db, viewer) -> _Terms:
    from app.core import policy_settings, rooms
    blob = contacts.stored_settings(db)
    return _Terms(person_card_settings.in_force(), contacts.policy(blob=blob), policy_settings.search_scope(blob),
                  rooms.is_external(viewer))


# --------------------------------------------------------------------------- whose card

def card(db, viewer, person_id) -> Optional[dict]:
    """The card of the account ``person_id`` as ``viewer`` may see it, or None: one answer, whatever the reason."""
    from app.core import run_admins
    from app.core.admin_power import acts_as_interactive_admin
    from app.core.models import User
    if profile_photos.temporary(viewer):
        return None
    if str(person_id) == str(viewer.id):
        return _answer(db, viewer, viewer, person_details.one(db, viewer.id)._asdict() | {"email": viewer.email},
                       own=True)
    if acts_as_interactive_admin(viewer):
        person = db.get(User, person_id)
        if person is None:
            return None
        details = {} if run_admins.details_kept(viewer, person.id) else person_details.one(db, person.id)._asdict()
        return _answer(db, viewer, person, details | {"email": person.email},
                       role=getattr(person.role, "value", person.role))
    terms = _terms(db, viewer)
    if terms.outside and not terms.switches.outside:
        return None
    person = _shown_somewhere(db, viewer, person_id, terms)
    if person is None:
        return None
    return _answer(db, viewer, person, _fields(db, viewer, person, terms))


def _shown_somewhere(db, viewer, person_id, terms: _Terms):
    """The account ``person_id`` if it is a person's, active, and ``viewer`` is shown its name somewhere, else None.
    One statement asks every way at once. The files are asked after it, for every id alike that it did not find, so
    that an id nobody has costs what a stranger's does."""
    from sqlalchemy import and_, literal, or_
    from app.core.models import User
    if terms.outside:
        ways = [_in_a_room_with(viewer), _in_a_live_share_with(viewer.id)]
    else:
        # A person whom the viewer could add to their vault by the id alone and could not find: the member list keeps
        # the name back from them, and so does this.
        named = contacts.names_shown(db, viewer, [person_id], terms.policy, scope=terms.scope)
        named = named is None or str(person_id) in named
        ways = [contacts.contact_exists(viewer.id, User.id), _asked(viewer.id), _owns_a_vault_of(viewer.id),
                _in_a_chat_with(viewer), _in_a_room_with(viewer), _in_a_share_with(viewer.id), _sent_to(viewer.id),
                and_(literal(named), _in_a_vault_managed_by(viewer.id))]      # the same statement either way
        if _finds_strangers(viewer, terms):
            ways.append(_found_by_a_search(viewer, terms))
    standing = (User.id == person_id, *_standing())
    person = db.query(User).filter(*standing, or_(*[way for way in ways if way is not None])).first()
    if person is not None or terms.outside:
        return person
    wrote = _wrote_in_a_vault_of(db, viewer.id, person_id)
    return db.query(User).filter(*standing).first() if wrote and named else None


def _standing() -> tuple:
    """The conditions that an account is a person's and active, never a temporary administrator's."""
    from app.core.models import User
    return User.is_active.is_(True), User.admin_run_id.is_(None)


def _finds_strangers(viewer, terms: _Terms) -> bool:
    """Whether a search finds people for ``viewer`` by the start of a name."""
    return terms.policy.discovery == contacts.PREFIX and contacts.may_use(viewer) is None


def _found_by_a_search(viewer, terms: _Terms, **kw):
    """The condition that the search by the start of a name finds the account for ``viewer``."""
    strangers = contacts.same_department(viewer.id) if terms.scope == "same_department" else None
    return contacts.visible(viewer.id, terms.policy, strangers=strangers, **kw)


def _asked(me_id):
    """Somebody who asked ``me_id`` to become contacts, and waits. Never the other way round: a request sent says
    nothing about whoever it was sent to."""
    from sqlalchemy import exists
    from app.core.models import ContactRequest, User
    return exists().where(ContactRequest.from_user_id == User.id, ContactRequest.to_user_id == me_id,
                          ContactRequest.state == contacts.PENDING)


def _vaults(me_id, *, managed: bool):
    """The ids of the vaults ``me_id`` is in (``managed``: those whose member list they are shown), but a secure
    room's: its people are the room's."""
    from sqlalchemy import or_, select
    from app.core.models import Vault, VaultMemberKey, user_groups, vault_group_access, vault_members
    vault, member = Vault.__table__.alias(), vault_members.alias()
    ways = [vault.c.owner_id == me_id]
    if managed:
        ways.append(vault.c.id.in_(select(member.c.vault_id).where(
            member.c.user_id == me_id, member.c.manage_permission.is_(True))))
    else:
        key, grant, place = VaultMemberKey.__table__.alias(), vault_group_access.alias(), user_groups.alias()
        ways += [vault.c.id.in_(select(member.c.vault_id).where(member.c.user_id == me_id)),
                 vault.c.id.in_(select(key.c.vault_id).where(key.c.user_id == me_id, key.c.is_active.is_(True))),
                 vault.c.id.in_(select(grant.c.vault_id).where(grant.c.group_id == place.c.group_id,
                                                               place.c.user_id == me_id))]
    return select(vault.c.id).where(vault.c.is_active.is_(True), vault.c.room_id.is_(None), or_(*ways))


def _owns_a_vault_of(me_id):
    from sqlalchemy import exists
    from app.core.models import User, Vault
    return exists().where(Vault.owner_id == User.id, Vault.id.in_(_vaults(me_id, managed=False)))


def _in_a_vault_managed_by(me_id):
    from sqlalchemy import exists, or_
    from app.core.models import User, VaultMemberKey, vault_members
    mine = _vaults(me_id, managed=True)
    return or_(exists().where(vault_members.c.user_id == User.id, vault_members.c.vault_id.in_(mine)),
               exists().where(VaultMemberKey.user_id == User.id, VaultMemberKey.is_active.is_(True),
                              VaultMemberKey.vault_id.in_(mine)))


def _wrote_in_a_vault_of(db, me_id, person_id) -> bool:
    """Whether a file in a vault ``me_id`` is in names ``person_id`` as who added it or changed it last."""
    from sqlalchemy import or_
    from app.core import file_expiry
    from app.core.models import File
    return db.query(File.id).filter(
        File.vault_id.in_(_vaults(me_id, managed=False)), file_expiry.live_clause(),
        or_(File.uploaded_by == person_id, File.modified_by == person_id)).limit(1).first() is not None


def _in_a_chat_with(viewer):
    """Both in one conversation now, while the chat serves the viewer. A room's channels are the room's."""
    from sqlalchemy import exists
    from app.core import chat
    from app.core.models import ChatConversation, ChatMember, User
    if chat.refusal(viewer) is not None:
        return None
    mine, theirs = ChatMember.__table__.alias(), ChatMember.__table__.alias()
    return exists().where(mine.c.user_id == viewer.id, theirs.c.user_id == User.id,
                          mine.c.conversation_id == theirs.c.conversation_id,
                          ChatConversation.id == mine.c.conversation_id, ChatConversation.room_id.is_(None))


def _rooms_with(viewer, mine, theirs, person):
    """The conditions that ``mine`` and ``theirs`` (two rows of a room's people) are the viewer's and ``person``'s in
    a room that lets the viewer in now, or None where rooms do not serve them."""
    from app.core import rooms
    from app.core.models import Room
    if rooms.refusal(viewer) is not None:
        return None
    states = (rooms.ACTIVE,) if rooms.is_external(viewer) else (rooms.ACTIVE, rooms.CLOSED)
    conditions = [mine.user_id == viewer.id, theirs.user_id == person, mine.room_id == theirs.room_id,
                  Room.id == mine.room_id, Room.state.in_(states)]
    if not getattr(viewer, "_mfa_at", None):
        conditions.append(Room.require_second_factor.isnot(True))       # as rooms.second_factor_refusal
    return conditions


def _in_a_room_with(viewer):
    from sqlalchemy import exists
    from sqlalchemy.orm import aliased
    from app.core.models import RoomMember, User
    conditions = _rooms_with(viewer, aliased(RoomMember), aliased(RoomMember), User.id)
    return exists().where(*conditions) if conditions is not None else None


def _in_a_share_with(me_id, *live):
    """Who made a share ``me_id`` claimed, and who claimed one ``me_id`` made. Not whom a share is only addressed to:
    its maker wrote that id themselves."""
    from sqlalchemy import exists, or_
    from app.core.models import Share, ShareClaim, User
    return or_(exists().where(Share.creator_id == User.id, ShareClaim.share_id == Share.id,
                              ShareClaim.user_id == me_id, *live),
               exists().where(Share.creator_id == me_id, ShareClaim.share_id == Share.id,
                              ShareClaim.user_id == User.id, *live))


def _in_a_live_share_with(me_id):
    from datetime import datetime
    from app.core.models import Share, ShareClaim
    return _in_a_share_with(me_id, ShareClaim.revoked.is_(False), Share.status == "active",
                            Share.expires_at > datetime.utcnow())


def _sent_to(me_id):
    """Who sent ``me_id`` a file or a note they still hold."""
    from sqlalchemy import exists, or_
    from app.core.models import Note, SharedItem, User
    return or_(exists().where(SharedItem.sender_id == User.id, SharedItem.holder_id == me_id),
               exists().where(Note.sent_from_user_id == User.id, Note.owner_id == me_id))


def full_names(db, viewer, found: list) -> list:
    """``found``, the rows of a search ``viewer`` made (each with the person's ``id``), with ``full_name`` in those
    whose card shows it to them as somebody the viewer finds: a contact, or, where people are found by the start of a
    name, whoever lets anyone find them. A person the viewer knows only another way has it on the card and not here.
    Two statements, however many were found."""
    from sqlalchemy import or_
    from app.core import deployment_profile, run_admins
    from app.core.admin_power import acts_as_interactive_admin
    if not found or profile_photos.temporary(viewer):
        return found
    ids = [person["id"] for person in found]
    if acts_as_interactive_admin(viewer):
        names = person_details.full_names(db, [i for i in ids if not run_admins.details_kept(viewer, i)])
    else:
        terms = _terms(db, viewer)
        if terms.outside or not terms.switches.full_name:
            return found
        ways = [contacts.contact_not_hidden(viewer.id, terms.policy)]
        if _finds_strangers(viewer, terms) and not deployment_profile.is_personal():
            ways.append(_found_by_a_search(viewer, terms, through_contacts=False))
        names = person_details.full_names(db, ids, *_standing(), or_(*ways))
    for person in found:
        if person["id"] in names:
            person["full_name"] = names[person["id"]]
    return found


# --------------------------------------------------------------------------- what is on it

def _fields(db, viewer, person, terms: _Terms) -> dict:
    """The fields ``viewer`` may see of ``person``, whose card they may see: {field: value}, a value that is not set
    included."""
    from app.core import deployment_profile
    switches, policy = terms.switches, terms.policy
    choice = person.findable_by if person.findable_by is not None else policy.findable
    contact = not terms.outside and contacts.are_contacts(db, viewer.id, person.id)
    if choice != contacts.ANYONE and not (choice == contacts.CONTACTS and contact):
        return {}
    details = person_details.one(db, person.id)
    fields = {}
    if switches.full_name and (contact or not deployment_profile.is_personal()):
        fields["full_name"] = details.full_name
    if (switches.email or switches.phone) and (contact or _address_goes_to(db, viewer, person, terms)):
        if switches.email:
            fields["email"] = person.email
        if switches.phone:
            fields["phone"] = details.phone
    return fields


def _address_goes_to(db, viewer, person, terms: _Terms) -> bool:
    """Whether the address of ``person``, who lets anyone find them, goes to ``viewer``, who is not their contact."""
    from app.core import rooms
    from app.core.models import User
    outsider = rooms.is_external(person)
    if outsider and _manages_a_room_with(db, viewer, person):
        return True
    if terms.policy.discovery != contacts.PREFIX or terms.policy.contacts_only:
        return False
    # The search finds nobody from outside: their address goes to who manages a vault they are in.
    if outsider and (terms.outside or db.query(User.id).filter(
            User.id == person.id, _in_a_vault_managed_by(viewer.id)).first() is None):
        return False
    return terms.scope != "same_department" or db.query(User.id).filter(
        User.id == person.id, contacts.same_department(viewer.id)).first() is not None


def _manages_a_room_with(db, viewer, person) -> bool:
    """Whether ``viewer`` reads the address of ``person``, from outside, among the people of a room: its admins and
    managers do, a manager from outside only their own side's (rooms.members)."""
    from sqlalchemy.orm import aliased
    from app.core import rooms
    from app.core.models import Room, RoomMember
    mine, theirs = aliased(RoomMember), aliased(RoomMember)
    conditions = _rooms_with(viewer, mine, theirs, person.id)
    if conditions is None:
        return False
    conditions.append(mine.room_role.in_((rooms.ADMIN, rooms.MANAGER)))
    if rooms.is_external(viewer):
        conditions.append(mine.side == theirs.side)     # a side that is not known is NULL, and equals none
    return db.query(Room.id).filter(*conditions).first() is not None


def _answer(db, viewer, person, fields: dict, *, own: bool = False, role: Optional[str] = None) -> dict:
    """The card: who it is, then each of ``fields`` that holds something."""
    from app.core import rooms
    answer = profile_photos.add_to(db, viewer, [{"id": str(person.id), "username": person.username}])[0]
    answer.update({name: fields[name] for name in ("full_name", "email", "phone") if fields.get(name)})
    if rooms.is_external(person):
        answer["outside"] = True
    if role is not None:
        answer["role"] = role
    if own:
        answer["own"] = True
    else:
        answer["can"] = _offers(db, viewer, person)
    return answer


def _offers(db, viewer, person) -> list:
    """What the viewer may start with them now: ``message`` and ``call``, by the chat's own rules."""
    from app.core import calls, chat
    if chat.refusal(viewer) is not None:
        return []
    if str(person.id) not in chat.may_message(db, viewer, chat._given(db, viewer, [str(person.id)])):
        return []
    return ["message"] if calls.refusal(viewer) is not None else ["message", "call"]
