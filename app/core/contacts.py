"""Who may find a person, and the contacts people make with each other.

The deployment's policy is four settings of the general settings store, listed in the settings registry as the group
``discovery`` and locked as the rate limits are: SETTINGS_LOCKED_KEYS naming a key, the group or ``*`` holds each at
its .env value, whatever the store says, and PUT /settings refuses a change to it.

- ``directory_discovery`` (DIRECTORY_DISCOVERY): how one person finds another. ``prefix``, the default and what the
  vault always did: GET /users/search matches the start of a username or of an email address, two characters at
  least. ``exact_username``: only a username typed exactly as it is, byte for byte (a sign-in takes one in any case;
  finding a person does not), never an email address, one account or none, with the person's own contacts as the
  only suggestions. ``off``: nobody is found.
- ``share_with_contacts_only`` (SHARE_WITH_CONTACTS_ONLY): whether people may share only with their accepted
  contacts: every place one person reaches another asks it (may_reach), and a share to a department or to anyone
  inside by link, and a vault's access for a department, are refused (bound_to_contacts), as they are under
  ``default_reachable_by`` contacts.
- ``default_findable_by`` (DEFAULT_FINDABLE_BY) and ``default_reachable_by`` (DEFAULT_REACHABLE_BY): what a person who
  chose nothing has for "who may find me" (``anyone``, ``contacts``, ``nobody``) and for "who may share with me or
  invite me" (``anyone``, which is anyone who may find me, or ``contacts``).

A deployment that sets none of them behaves as before: prefix search, everyone findable by anyone, reachable by anyone.

Each person's own choices are two nullable columns of ``users``, ``findable_by`` and ``reachable_by`` (NULL: the
deployment's default), which the person sets through PUT /account/privacy, never kept with their display preferences.
The policy is their ceiling: under ``off`` nobody is findable, whatever they chose (the choice is kept for when the
policy changes); under ``exact_username`` "anyone" means anyone who types their exact username; with
share_with_contacts_only only contacts may share with them. A value that cannot be read counts as the most closed one.
The first choice also decides who is shown their email address in a member list, or finds them by it (emails_shown,
contact_not_hidden): with ``nobody`` administrators only, their contacts not either.

Who a person ``me`` may find (visible): an active account that is not external, and either one of ``me``'s contacts
that did not choose ``nobody``, or one findable by ``anyone`` (and, with directory_search_scope ``same_department``,
sharing a department with ``me``). "Anyone who found me" keeps no record of any search: it is anyone this rule lets
find me, now.

A lookup by username (GET /contacts/lookup, and GET /users/search under ``exact_username``) answers one account or
none, and an account that does not exist, hides from the asker, is suspended or is external is answered exactly
alike: the rule is the WHERE of the one statement that finds the account, so the same statements run whatever the
answer, and the answer comes no sooner than MIN_ANSWER_SECONDS after the request began (answer_no_sooner), as the
stand-in password check evens out a sign-in. The rate limits are charged before anything is looked up, failing closed.

Contacts (``contacts``): one row per accepted pair, the two ids in order (the smaller first), deleted with either
account. A suspended account keeps its contacts and is found by nobody, its contacts included, until it is active
again.

Requests (``contact_requests``): who asked whom, when, and the state: pending, declined (``decided_at``: the requester
still sees it as waiting, and cannot ask the same person again while it stands), or withdrawn (by its requester,
whether it waited or had been declined: listed to nobody; asking the same person again brings the same row back as it
was, its id and its time, waiting or declined, and tells nobody). So nothing the requester can see, their own records
included, tells a declined request from one still waiting. A request carries nothing else. Anyone who may find a
person may ask them; the answer is "sent" whatever came of it, the requester's own record of it says ``sent`` too,
and a request that was not delivered (nobody by that name, one hidden from the asker, or one who has too many
requests waiting) writes nothing that names its target: no row, no notice, and an audit row with no target. Only a
first delivery tells the target. Asking someone who asked you already makes you contacts, whatever became of your own
earlier request. Accepting deletes the request and makes the contact in one transaction; declining keeps it; removing
a contact stops what a contact may do from then on (new reach only: a membership, a key, an invitation, a share or a
note given before stays). A suspended account is answered as one that is gone.

Who a person ``me`` may reach (may_reach: share with by name, add to a vault, give a vault's key or an invitation to
one, look up the key of, send a note to): themselves; one of their contacts that is active, whatever that contact
chose (never through a temporary credential, which is nobody's contact); or, while share_with_contacts_only is off,
one whose "who may share with me" in force is anyone and whom anyone may find ("anyone who may find me", with no
record of any search: under prefix and exact_username one findable by anyone, under off nobody). The person must also
be active and not external: always where a place always asked it (a share, a note), and elsewhere once anything is
set, the policy or the person's own choice (ONCE_SET), so every mode answers a switched-off or external account as
nobody. Under directory_search_scope ``same_department`` a share pushed to named people also needs a shared
department, as it always did. An administrator acting with administrator power is bound by neither the rule nor the
department, as the department never bound them; but a temporary administrator on a personal deployment is, as any
person there (_reaches_everyone). Someone a place already relates the actor to is outside the rule
there, as nothing new reaches them: a vault's member for a change of their level, their pending key or an invitation
to set one up, and for the key lookup anyone who shares a vault with the actor (or the vault's next key could not be
given to its members). With nothing set everyone passes the rule, so each place reaches whom it always did. The rule
is the WHERE of the one statement that reads the person, so a person who does not exist and one out of reach are
answered alike, through the same statements.

A request, an acceptance, a withdrawal and a removal take the pair's turn (an advisory lock on PostgreSQL, PAIR_LOCK)
before they read or change what the pair has, so two at once between the same two people make one contact or one
request, and a request withdrawn while it is being accepted is either withdrawn or accepted, never both; the primary
key of ``contacts`` and the unique pair of ``contact_requests`` stand behind it.

The functions that read a database say so and import what they need when called.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime
from typing import NamedTuple, Optional

# --------------------------------------------------------------------------- the policy

GROUP = "discovery"
DISCOVERY_KEY = "directory_discovery"
CONTACTS_ONLY_KEY = "share_with_contacts_only"
FINDABLE_KEY = "default_findable_by"
REACHABLE_KEY = "default_reachable_by"
KEYS = (DISCOVERY_KEY, CONTACTS_ONLY_KEY, FINDABLE_KEY, REACHABLE_KEY)

PREFIX, EXACT, OFF = "prefix", "exact_username", "off"
MODES = (PREFIX, EXACT, OFF)
ANYONE, CONTACTS, NOBODY = "anyone", "contacts", "nobody"
FINDABLE = (ANYONE, CONTACTS, NOBODY)
REACHABLE = (ANYONE, CONTACTS)
CHOICES = {DISCOVERY_KEY: MODES, FINDABLE_KEY: FINDABLE, REACHABLE_KEY: REACHABLE}

# What each setting is when nothing sets it: what the vault always did.
SHIPPED = {DISCOVERY_KEY: PREFIX, CONTACTS_ONLY_KEY: False, FINDABLE_KEY: ANYONE, REACHABLE_KEY: ANYONE}

# The columns of users that hold a person's own choices, and the choices each takes.
FINDABLE_COLUMN = "findable_by"
REACHABLE_COLUMN = "reachable_by"
# Who may add the person to a group chat without asking them first: the chat's own (app/core/group_invites.py).
GROUP_ADD_COLUMN = "group_addable_by"
PERSON_CHOICES = {FINDABLE_COLUMN: FINDABLE, REACHABLE_COLUMN: REACHABLE, GROUP_ADD_COLUMN: (ANYONE, CONTACTS, NOBODY)}

# The shortest text a prefix search or a contact suggestion takes, as GET /users/search always required.
MIN_PREFIX = 2
# At most this many rows in a search's answer.
SEARCH_LIMIT = 10

# --------------------------------------------------------------------------- the limits

# Lookups by username: per account and per source address, each a minute, failing closed. GET /contacts/lookup and
# GET /users/search outside ``prefix`` share them.
LOOKUP_LIMIT = 60
LOOKUP_WINDOW = 60
# Contact requests: per account, an hour and a day, failing closed, charged before the target is looked up.
REQUEST_HOUR_LIMIT = 20
REQUEST_DAY_LIMIT = 100
HOUR = 3600
DAY = 86400
# The most requests one person may have waiting for an answer: refused in words (it is the asker's own state).
PENDING_CAP = 100
# The most requests one person may have waiting for them: past it a request to them is not delivered, and answered as
# one that was (a refusal would tell the asker something of the target).
INCOMING_CAP = 200
# The least time a lookup or a request takes to answer, in seconds: above what the one statement takes, so a lookup
# that finds nobody, one hidden and one suspended cannot be told apart by their time.
MIN_ANSWER_SECONDS = 0.12

# Advisory lock (app/core/one_at_a_time.py lists every class): a pair's turn at their contact and their requests,
# keyed by the two ids in order; a person's turn at asking; and one at being asked, the last a request takes.
PAIR_LOCK = 0x6374

# The states of a request.
PENDING, DECLINED, WITHDRAWN = "pending", "declined", "withdrawn"

# What a request came to (deliver): known to the server only.
DELIVERED = "delivered"
REVIVED = "revived"
NOT_DELIVERED = "not_delivered"
ALREADY_ASKED = "already_asked"
ALREADY_CONTACTS = "already_contacts"
BECAME_CONTACTS = "became_contacts"
# What the asker's own record of a request says, whatever came of it: the asker reads their own audit rows (the
# dashboard's feed), so any other word would tell them whether the other declined, hides or is full.
SENT = "sent"

# The audit log's actions (app/core/audit_catalog.py).
REQUEST_SENT = "contact_request_sent"
REQUEST_ACCEPTED = "contact_request_accepted"
REQUEST_DECLINED = "contact_request_declined"
REQUEST_WITHDRAWN = "contact_request_withdrawn"
CONTACT_REMOVED = "contact_removed"
PRIVACY_CHANGED = "privacy_changed"

# The in-app notices and the optional email (app/core/email_actions.py).
NOTICE_REQUEST = "contact_request"
NOTICE_ACCEPTED = "contact_accepted"
EMAIL_ACTION = "contact_request_received"
NOTICE_TARGET = "#contacts"

# What a person is told when they may not use contacts at all.
NOT_FOR_TEMPORARY = "A temporary credential cannot look people up or make contacts."
NOT_FOR_EXTERNAL = "This account cannot look people up or make contacts."
TOO_MANY_WAITING = ("You have {n} contact requests waiting for an answer, the most there may be. Withdraw some, or wait "
                    "for answers, before you send another.")
# What the contacts rule answers a share or a vault's access for people it does not name one by one
# (bound_to_contacts).
CONTACTS_ONLY_AUDIENCE = ("Here people are shared with one by one, through their contacts: choose the people to share "
                          "with, not a department or anyone who has the link.")
CONTACTS_ONLY_DEPARTMENT = ("Here people are given access one by one, through their contacts, so a department cannot "
                            "be given access.")


class Policy(NamedTuple):
    """The deployment's discovery policy in force."""
    discovery: str
    contacts_only: bool
    findable: str
    reachable: str


def _valid(key: str, value) -> bool:
    if key == CONTACTS_ONLY_KEY:
        return isinstance(value, bool)
    return isinstance(value, str) and value in CHOICES[key]


def _settings():
    from app.core.config import settings
    return settings


def _read_env(key: str, settings=None):
    """The .env value of ``key`` as config read it, a word in lower case; an empty line is no value."""
    settings = settings if settings is not None else _settings()
    raw = getattr(settings, key, SHIPPED[key])
    if isinstance(raw, str):
        raw = raw.strip().lower() or SHIPPED[key]
    return raw


def deployment_value(key: str, settings=None, *, own: bool = False):
    """The deployment's value of ``key``: its .env line, else the shipped value. An .env value that is not one is
    refused at the start (the registry's contract), never read as another. Under the personal profile, its value
    (app/core/deployment_profile.py: an .env line that sets another stops the start), unless ``own`` asks for the
    deployment's own value, the profile set aside."""
    from app.core import deployment_profile
    pinned = None if own else deployment_profile.discovery_value(key, settings)
    if pinned is not None:
        return pinned
    raw = _read_env(key, settings)
    return raw if _valid(key, raw) else SHIPPED[key]


def is_locked(key: str, settings=None, *, own: bool = False) -> bool:
    """Whether SETTINGS_LOCKED_KEYS holds ``key`` at its .env value (its key, the group, or ``*``), or the personal
    profile pins it (``own``: the profile set aside)."""
    from app.core import settings_registry
    return settings_registry.listed_locked(key, settings, profile=not own)


def in_force(key: str, blob, settings=None, *, own: bool = False):
    """The value of ``key`` in force: the one saved in the general settings ``blob`` when it is valid and the key is
    not locked, else the deployment's (deployment_value; ``own``: the profile set aside)."""
    if isinstance(blob, dict) and not is_locked(key, settings, own=own):
        saved = blob.get(key)
        if _valid(key, saved):
            return saved
    return deployment_value(key, settings, own=own)


def stored_settings(db) -> dict:
    """The general settings store, read from ``db``."""
    from app.core.account_limits import stored_settings as read
    return read(db)


def policy(db=None, *, blob=None, settings=None, own: bool = False) -> Policy:
    """The discovery policy in force, from the stored settings ``blob`` (read from ``db`` when not given); ``own``:
    the deployment's own, the personal profile's values set aside (app/core/rollback_markers.py)."""
    blob = blob if blob is not None else (stored_settings(db) if db is not None else {})
    return Policy(*(in_force(key, blob, settings, own=own) for key in KEYS))


def values_in_force(blob, settings=None) -> dict:
    """{key: value in force}: what GET /settings shows for the four settings."""
    return {key: in_force(key, blob, settings) for key in KEYS}


def locked_keys(settings=None) -> list:
    return [key for key in KEYS if is_locked(key, settings)]


def settings_refusal(key: str, value, settings=None) -> Optional[str]:
    """Why PUT /settings refuses ``value`` for ``key``, in plain words, or None. ``None`` clears a saved value (the
    deployment's applies). A locked key takes only the value it is held at, which a whole-page save sends back."""
    if value is not None and not _valid(key, value):
        if key == CONTACTS_ONLY_KEY:
            return f"{key} must be true or false"
        return f"{key} must be one of {', '.join(CHOICES[key])}"
    if is_locked(key, settings) and value is not None and value != deployment_value(key, settings):
        return f"{key} is locked by the deployment"
    return None


def contract_problems(settings) -> list:
    """The .env values of the discovery policy that are not values: the start refuses them (register_contract)."""
    problems = []
    for key in (DISCOVERY_KEY, FINDABLE_KEY, REACHABLE_KEY):
        raw = _read_env(key, settings)
        if not _valid(key, raw):
            problems.append(f"{key.upper()} is not valid ({key.upper()} must be one of {', '.join(CHOICES[key])})")
    if not isinstance(getattr(settings, CONTACTS_ONLY_KEY, SHIPPED[CONTACTS_ONLY_KEY]), bool):
        problems.append(f"{CONTACTS_ONLY_KEY.upper()} is not valid (it must be true or false)")
    return problems


# --------------------------------------------------------------------------- a person's privacy

def findable_in_force(own, pol: Policy) -> str:
    """Who may find a person whose own choice is ``own`` (None: the deployment's default), under ``pol``: nobody
    under ``off``; a value that cannot be read counts as nobody."""
    if pol.discovery == OFF:
        return NOBODY
    value = own if own is not None else pol.findable
    return value if value in FINDABLE else NOBODY


def reachable_in_force(own, pol: Policy) -> str:
    """Who may share with a person, or invite them, whose own choice is ``own`` (None: the deployment's default),
    under ``pol``: contacts only while share_with_contacts_only holds; a value that cannot be read counts as
    contacts."""
    if pol.contacts_only:
        return CONTACTS
    value = own if own is not None else pol.reachable
    return value if value in REACHABLE else CONTACTS


def read_choice(column: str, value) -> Optional[str]:
    """A person's choice for ``column`` (PERSON_CHOICES) as they send it -> what the column holds: one of the choices,
    or None (also "default") for the deployment's default. Raises ValueError, in words, for anything else."""
    if value is None or (isinstance(value, str) and value.strip().lower() == "default"):
        return None
    if isinstance(value, str) and value in PERSON_CHOICES[column]:
        return value
    raise ValueError(f"{column} must be one of {', '.join(PERSON_CHOICES[column])}, or null for the deployment's "
                     f"default")


def privacy_answer(user, pol: Policy) -> dict:
    """What GET /account/privacy answers: the person's own choices (null: the deployment's default), the
    deployment's defaults, what is in force under the policy, the policy itself, and the choices."""
    own_find, own_reach = getattr(user, FINDABLE_COLUMN, None), getattr(user, REACHABLE_COLUMN, None)
    return {
        FINDABLE_COLUMN: own_find, REACHABLE_COLUMN: own_reach,
        "default": {FINDABLE_COLUMN: pol.findable, REACHABLE_COLUMN: pol.reachable},
        "in_force": {FINDABLE_COLUMN: findable_in_force(own_find, pol),
                     REACHABLE_COLUMN: reachable_in_force(own_reach, pol)},
        DISCOVERY_KEY: pol.discovery, CONTACTS_ONLY_KEY: pol.contacts_only,
        "choices": {FINDABLE_COLUMN: list(FINDABLE), REACHABLE_COLUMN: list(REACHABLE)},
    }


def policy_answer(pol: Policy) -> dict:
    """What GET /discovery-policy answers: what the web app may offer a person."""
    return {DISCOVERY_KEY: pol.discovery, CONTACTS_ONLY_KEY: pol.contacts_only, "min_prefix": MIN_PREFIX}


def may_use(user) -> Optional[str]:
    """Why ``user`` may not look people up or make contacts, or None: a temporary credential never may (it must not
    act on its owner's contacts), nor an external account."""
    from app.core.models import RoleEnum
    if getattr(user, "_is_temp_session", False):
        return NOT_FOR_TEMPORARY
    if getattr(user, "role", None) == RoleEnum.EXTERNAL:
        return NOT_FOR_EXTERNAL
    return None


# --------------------------------------------------------------------------- who may be found

def ordered(a, b) -> tuple:
    """The two ids of a pair as ``contacts`` keeps them: the smaller first."""
    a, b = uuid.UUID(str(a)), uuid.UUID(str(b))
    return (a, b) if a < b else (b, a)


def contact_exists(me_id, other):
    """The condition that ``other`` (a column or an id) and ``me_id`` are contacts: one probe of the primary key, the
    pair in either order."""
    from sqlalchemy import and_, exists, or_
    from app.core.models import Contact
    return exists().where(or_(and_(Contact.user_a_id == other, Contact.user_b_id == me_id),
                              and_(Contact.user_a_id == me_id, Contact.user_b_id == other)))


def contact_not_hidden(me_id, pol: Policy):
    """The condition on ``users`` for a contact of ``me_id`` who did not hide from their contacts too: their choice of
    who may find them, or the deployment's default for one who chose nothing, is not nobody. Whom the searches find
    through a contact, and whose email address the contact is shown or may search by."""
    from sqlalchemy import and_, func
    from app.core.models import User
    return and_(func.coalesce(User.findable_by, pol.findable).in_((ANYONE, CONTACTS)), contact_exists(me_id, User.id))


def same_department(me_id):
    """The condition that a user shares at least one department with ``me_id`` (directory_search_scope
    ``same_department``)."""
    from sqlalchemy import exists, select
    from app.core.models import User, user_groups
    mine = select(user_groups.c.group_id).where(user_groups.c.user_id == me_id)
    return exists().where(user_groups.c.user_id == User.id, user_groups.c.group_id.in_(mine))


def visible(me_id, pol: Policy, *, strangers=None, through_contacts: bool = True):
    """The condition on ``users`` for the accounts ``me_id`` may find under ``pol``: active, not external, not a
    temporary administrator (made for a run of the administration on demand, app/core/run_admins.py: nobody finds,
    shares with or asks it), and a contact that did not choose nobody, or findable by anyone (and ``strangers``, the
    department scope, when given). ``through_contacts=False`` leaves the contacts out (a temporary credential's
    search). Under ``off``, none."""
    from sqlalchemy import and_, false, func, or_
    from app.core.models import RoleEnum, User
    if pol.discovery == OFF:
        return false()
    stranger = func.coalesce(User.findable_by, pol.findable) == ANYONE
    if strangers is not None:
        stranger = and_(stranger, strangers)
    ways = [stranger]
    if through_contacts:
        ways.append(contact_not_hidden(me_id, pol))
    return and_(User.is_active == True, User.role != RoleEnum.EXTERNAL, User.admin_run_id.is_(None),  # noqa: E712
                or_(*ways))


def in_my_department(me_id, group_id):
    """The condition that a user belongs to the department ``group_id`` and that ``me_id`` does too: a search's
    ``group_id``, which can never sweep a department the searcher is not in."""
    from sqlalchemy import exists, select
    from app.core.models import User, user_groups
    mine = select(user_groups.c.group_id).where(user_groups.c.user_id == me_id)
    return exists().where(user_groups.c.user_id == User.id, user_groups.c.group_id == group_id,
                          user_groups.c.group_id.in_(mine))


def find_exact(db, me_id, username, pol: Policy, *, strangers=None, narrow=()):
    """The account named exactly ``username`` (byte for byte, unlike a sign-in) that ``me_id`` may find, as
    (id, username), or None. One statement, the rule in its WHERE: nobody by that name, one hidden from ``me_id``,
    suspended or external are the same None, read the same way. ``narrow``: more conditions (a search's department).
    Under ``off`` nothing is read."""
    from app.core.models import User
    if pol.discovery == OFF or not isinstance(username, str) or not username:
        return None
    row = (db.query(User.id, User.username)
           .filter(User.username == username, User.id != me_id, visible(me_id, pol, strangers=strangers), *narrow)
           .limit(1).first())
    return (row[0], row[1]) if row is not None else None


def contact_suggestions(db, me_id, text: str, pol: Policy, *, limit: int = SEARCH_LIMIT, narrow=()) -> list:
    """The contacts of ``me_id`` whose username starts with ``text`` (as a prefix search compares it, wildcards
    escaped) and whom ``me_id`` may find (visible: active, not external, and not one who chose nobody): the only
    suggestions under ``exact_username``. ``narrow``: more conditions (a search's department). [(id, username)]"""
    from app.core.models import User
    if pol.discovery == OFF or len(text or "") < MIN_PREFIX:
        return []
    like = escape_like(text) + "%"
    rows = (db.query(User.id, User.username)
            .filter(User.username.ilike(like, escape="\\"), User.id != me_id, contact_exists(me_id, User.id),
                    visible(me_id, pol), *narrow)
            .order_by(User.username).limit(limit).all())
    return [(r[0], r[1]) for r in rows]


def escape_like(text: str) -> str:
    """``text`` with LIKE's wildcards escaped, so a query like "%" cannot sweep the directory."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def clock() -> float:
    """When a lookup or a request began, for answer_no_sooner."""
    return time.monotonic()


async def answer_no_sooner(started: float) -> None:
    """Wait until MIN_ANSWER_SECONDS have passed since ``started`` (clock()), on the loop."""
    left = MIN_ANSWER_SECONDS - (time.monotonic() - started)
    if left > 0:
        await asyncio.sleep(left)


def held_no_sooner(started: float) -> None:
    """answer_no_sooner for a route the thread pool runs (a plain ``def``): the thread waits, not the loop."""
    left = MIN_ANSWER_SECONDS - (time.monotonic() - started)
    if left > 0:
        time.sleep(left)


# --------------------------------------------------------------------------- who may be reached

def _acts_as_admin(actor) -> bool:
    from app.core.admin_power import acts_as_admin
    return acts_as_admin(actor)


def _reaches_everyone(actor) -> bool:
    """Whether ``actor`` reaches people past the rule and the department: an administrator acting with administrator
    power, but a temporary one on a personal deployment (app/core/run_admins.py rules_others_vaults), who has the
    reach of a person there. A note, a vault of its own or a share from it would come to people who chose to be
    reached by their contacts only, from an account nobody there knows. What it is shown of people's names and
    addresses is not reach (names_shown, emails_shown, address_matches): the Users page lists them to it."""
    from app.core import run_admins
    return run_admins.rules_others_vaults(actor)


def _acts_as_interactive_admin(actor) -> bool:
    from app.core.admin_power import acts_as_interactive_admin
    return acts_as_interactive_admin(actor)


def _is_temporary(actor) -> bool:
    return bool(getattr(actor, "_is_temp_session", False))


def reach_rule(me_id, pol: Policy, *, through_contacts: bool = True):
    """The condition on ``users`` for the accounts ``me_id`` may reach under ``pol`` (the module docstring):
    ``me_id`` themselves; a contact that is active (a suspended one is gone; ``through_contacts=False`` leaves the
    contacts out: a temporary credential); or, while share_with_contacts_only is off and discovery is not off, one
    whose "who may share with me" and "who may find me" in force are both anyone. A value of either that cannot be
    read is not anyone."""
    from sqlalchemy import and_, func, or_
    from app.core.models import User
    ways = [User.id == me_id]
    if not pol.contacts_only and pol.discovery != OFF:
        ways.append(and_(func.coalesce(User.reachable_by, pol.reachable) == ANYONE,
                         func.coalesce(User.findable_by, pol.findable) == ANYONE))
    if through_contacts:
        ways.append(and_(User.is_active == True, contact_exists(me_id, User.id)))  # noqa: E712
    return or_(*ways)


# What a deployment that sets nothing has in force (SHIPPED).
NOTHING_SET = Policy(SHIPPED[DISCOVERY_KEY], SHIPPED[CONTACTS_ONLY_KEY], SHIPPED[FINDABLE_KEY], SHIPPED[REACHABLE_KEY])
# ``standing`` for a place that never asked it: asked once anything is set, the policy or the person's own choice, so
# every mode answers a switched-off or external account as nobody, while a deployment that sets nothing reaches them
# as it always did.
ONCE_SET = "once_set"


def _standing(pol: Policy, standing):
    """The condition on ``users`` that ``standing`` asks under ``pol`` (reach_conditions), or None."""
    from sqlalchemy import and_, or_
    from app.core.models import RoleEnum, User
    stands = and_(User.is_active == True, User.role != RoleEnum.EXTERNAL)  # noqa: E712
    if standing is True or (standing == ONCE_SET and pol != NOTHING_SET):
        return stands
    if standing == ONCE_SET:
        return or_(and_(User.findable_by.is_(None), User.reachable_by.is_(None)), stands)
    return None


def reach_conditions(actor, pol: Policy, *, standing=False, scope: Optional[str] = None, exempt=None,
                     as_admin: Optional[bool] = None) -> list:
    """The conditions on ``users`` for the accounts ``actor`` may reach under ``pol``: ``standing``, active and not
    external (True where a place always asked it; ONCE_SET where it never did: once the policy or the person's own
    choice is set); ``scope``, the deployment's directory_search_scope where a place always applied it
    (``same_department``: sharing a department with ``actor``; None where it never applied); and the rule
    (reach_rule). An administrator acting with administrator power passes the scope and the rule (``as_admin``: whether
    ``actor`` does, where the place decides it itself, as the chat; None: read here, _reaches_everyone). ``exempt``: a
    condition on ``users`` for people the place already relates the actor to (a member of the vault in hand), who are
    outside all of it: the place reaches nobody new in them."""
    from sqlalchemy import and_, or_, true
    conditions = []
    stands = _standing(pol, standing)
    if stands is not None:
        conditions.append(stands)
    if not (_reaches_everyone(actor) if as_admin is None else as_admin):
        if scope == "same_department":
            conditions.append(same_department(actor.id))
        conditions.append(reach_rule(actor.id, pol, through_contacts=not _is_temporary(actor)))
    from sqlalchemy import not_
    from app.core import rooms
    # Nobody kept in the rooms (every account from outside while the rule is on; one a room's invitation made, always)
    # is given anything here, by an administrator either. Someone the place relates the actor to already
    # (``exempt``) keeps what they hold.
    conditions.append(not_(rooms.kept_in_rooms()))
    if exempt is not None:
        return [or_(exempt, and_(true(), *conditions))]
    return conditions


def member_of(vault_id):
    """The condition that a user holds a member row on the vault ``vault_id``: someone its owner and managers see in
    its member list already."""
    from sqlalchemy import exists
    from app.core.models import User, vault_members
    return exists().where(vault_members.c.vault_id == vault_id, vault_members.c.user_id == User.id)


def shares_a_vault_with(me_id, *, within=None):
    """The condition that a user owns, is a member of, or holds an active key of a vault that ``me_id`` owns, is a
    member of or holds an active key of (``within``: only those vaults among these ids): someone ``me_id`` sees
    already in that vault's owner, member list or key holders. The key lookup answers them whatever the rule says,
    or a vault's members could not be given its next key."""
    from sqlalchemy import and_, exists, or_, select, union
    from app.core.models import User, Vault, VaultMemberKey, vault_members
    # The vaults of ``me_id``, from tables of their own, so nothing in them is read as the other person's rows.
    owned, member, key = Vault.__table__.alias(), vault_members.alias(), VaultMemberKey.__table__.alias()
    ways = ((owned.c.id, owned.c.owner_id == me_id), (member.c.vault_id, member.c.user_id == me_id),
            (key.c.vault_id, and_(key.c.user_id == me_id, key.c.is_active == True)))  # noqa: E712
    mine = select(union(*(select(column.label("vid")).where(condition,
                                                             *(() if within is None else (column.in_(within),)))
                          for column, condition in ways)).subquery().c.vid)
    return or_(exists().where(Vault.owner_id == User.id, Vault.id.in_(mine)),
               exists().where(vault_members.c.user_id == User.id, vault_members.c.vault_id.in_(mine)),
               exists().where(VaultMemberKey.user_id == User.id, VaultMemberKey.is_active == True,  # noqa: E712
                              VaultMemberKey.vault_id.in_(mine)))


def _read_ids(target_ids) -> list:
    """``target_ids`` as UUIDs; one that does not read as one is nobody."""
    ids = []
    for raw in target_ids:
        try:
            ids.append(raw if isinstance(raw, uuid.UUID) else uuid.UUID(str(raw)))
        except (ValueError, TypeError, AttributeError):
            continue
    return ids


def may_reach(db, actor, target_ids, pol: Policy, *, standing=False, scope: Optional[str] = None,
              exempt=None) -> set:
    """The ids among ``target_ids`` that ``actor`` may reach under ``pol`` (reach_conditions), as strings, from one
    statement. One that does not exist, does not read as an id, or is out of reach is left out alike."""
    from app.core.models import User
    ids = _read_ids(target_ids)
    if not ids:
        return set()
    rows = db.query(User.id).filter(User.id.in_(ids), *reach_conditions(actor, pol, standing=standing,
                                                                      scope=scope, exempt=exempt)).all()
    return {str(r[0]) for r in rows}


def reachable_account(db, actor, target_id, pol: Policy, *, standing=False, scope: Optional[str] = None,
                      exempt=None):
    """The account ``target_id`` when ``actor`` may reach it under ``pol`` (reach_conditions), else None, from one
    statement: nobody by that id, an id that does not read as one, and one out of reach are the same None."""
    from app.core.models import User
    ids = _read_ids([target_id])
    if not ids:
        return None
    return db.query(User).filter(User.id == ids[0], *reach_conditions(actor, pol, standing=standing,
                                                                      scope=scope, exempt=exempt)).first()


def bound_to_contacts(actor, pol: Policy) -> bool:
    """Whether the contacts rule binds ``actor`` for what names nobody to check (a share to a department or to anyone
    inside by link, a vault's access for a department), which it then refuses (CONTACTS_ONLY_AUDIENCE,
    CONTACTS_ONLY_DEPARTMENT): when the deployment's own "who may share with a person" in force is contacts
    (share_with_contacts_only, or default_reachable_by contacts), and ``actor`` does not reach everyone as an
    administrator does (_reaches_everyone). A person's own reachable_by does not take them out of a department an
    administrator placed them in: a
    department's share and access reach every member, as they always did."""
    return reachable_in_force(None, pol) == CONTACTS and not _reaches_everyone(actor)


def addresses_shown() -> bool:
    """Whether the deployment shows email addresses to people who are no administrators at all (people_see_email). One
    that cannot be read counts as off."""
    from app.core import person_card_settings
    return person_card_settings.is_on(person_card_settings.EMAIL)


def address_matches(viewer, text: str):
    """The condition that an account's email address is what ``viewer`` typed: its beginning, or, while the deployment
    shows addresses to administrators only (addresses_shown), all of it, in any case. Else a search would spell a
    hidden address out, a letter at a time. An administrator acting with administrator power searches by the beginning
    always; a temporary credential they made does not, since whoever it was handed to is no administrator. Which
    accounts are searched is the caller's."""
    from app.core.models import User
    whole = not _acts_as_interactive_admin(viewer) and not addresses_shown()
    return User.email.ilike(escape_like(text) + ("" if whole else "%"), escape="\\")


def emails_shown(db, viewer, member_ids, pol: Policy, *, scope: Optional[str] = None):
    """Whose email addresses a member list (a vault's, or a secure room's own people) shows ``viewer`` (ids as
    strings), or None for everyone's: to an administrator acting with administrator power. Anybody else is shown their
    own, and, while the deployment shows addresses to people at all (addresses_shown):

    - their contacts', but of one who chose nobody (contact_not_hidden): that choice hides the address from everybody
      but administrators, as the card with a person's details has it (app/core/person_card.py);
    - under prefix with share_with_contacts_only off, every member's whom anyone may find (findable_by in force anyone)
      and, under the directory_search_scope ``scope`` same_department, who shares a department with ``viewer``, as the
      search finds them. The others are not found by an email address: under exact_username or off nobody is, with
      share_with_contacts_only a list must not hand a manager the addresses of people they never made contact with, and
      outside the viewer's departments the search finds nobody but their contacts.

    With nothing set, as always, everyone's. A temporary credential has no contacts; one an administrator made, which
    whoever it was handed to uses, is shown the addresses of every member whom anyone may find, however people find
    each other here."""
    from sqlalchemy import and_, func, or_
    from app.core.models import User
    if _acts_as_interactive_admin(viewer):
        return None
    shown = {str(viewer.id)}
    ids = _read_ids(member_ids)
    if not ids or not addresses_shown():
        return shown
    ways = []
    open_to_anyone = func.coalesce(User.findable_by, pol.findable) == ANYONE
    if _acts_as_admin(viewer):
        ways.append(open_to_anyone)
    elif pol.discovery == PREFIX and not pol.contacts_only:
        ways.append(and_(open_to_anyone, same_department(viewer.id)) if scope == "same_department" else open_to_anyone)
    if not _is_temporary(viewer):
        ways.append(contact_not_hidden(viewer.id, pol))
    if ways:
        shown |= {str(r[0]) for r in db.query(User.id).filter(User.id.in_(ids), or_(*ways)).all()}
    return shown


def _names_everyone(viewer, pol: Policy, scope: Optional[str]) -> bool:
    return (_acts_as_admin(viewer) or pol.contacts_only or pol.discovery == OFF
            or (pol.discovery == PREFIX and scope != "same_department"))


def names_shown_by(db, viewer, pol: Policy, *, scope: Optional[str] = None):
    """What names_shown goes by on the side of ``viewer``, to compare with another time: the policy, whom they have as
    a contact and their departments; None where it names everyone."""
    if _names_everyone(viewer, pol, scope):
        return None
    from sqlalchemy import case, or_
    from app.core.models import Contact, user_groups
    other = case((Contact.user_a_id == viewer.id, Contact.user_b_id), else_=Contact.user_a_id)
    return (pol, scope, str(viewer.role),
            sorted(str(r[0]) for r in db.query(other).filter(
                or_(Contact.user_a_id == viewer.id, Contact.user_b_id == viewer.id))),
            sorted(str(r[0]) for r in db.query(user_groups.c.group_id).filter(user_groups.c.user_id == viewer.id)))


def names_shown(db, viewer, member_ids, pol: Policy, *, scope: Optional[str] = None):
    """Whose usernames a vault's member list shows ``viewer`` (ids as strings), or None for everyone's. Every member's,
    as always, but one whom ``viewer`` could give a vault's access by their account id (reach_conditions, as a grant
    asks it) and could not find: under exact_username one who is not their contact, and under the
    directory_search_scope ``scope`` same_department one outside their departments who is not their contact. Else
    granting an id and reading the list would turn the id into the name the search keeps from them. Everyone's to an
    administrator acting with administrator power, and wherever nobody but a contact may be reached
    (share_with_contacts_only, or off) or whoever may be reached may be found (prefix over the whole deployment). A
    temporary credential has no contacts."""
    from sqlalchemy import and_, func, not_, or_
    from app.core.models import User
    if _names_everyone(viewer, pol, scope):
        return None
    ids = _read_ids(member_ids)
    if not ids:
        return set()
    found = [User.id == viewer.id]
    if not _is_temporary(viewer):
        found.append(contact_exists(viewer.id, User.id))
    if pol.discovery == PREFIX:
        found.append(and_(func.coalesce(User.findable_by, pol.findable) == ANYONE, same_department(viewer.id)))
    withheld = {str(r[0]) for r in db.query(User.id).filter(
        User.id.in_(ids), *reach_conditions(viewer, pol, standing=ONCE_SET), not_(or_(*found))).all()}
    return {str(i) for i in ids} - withheld


# Where the details of an audit row name an account beside its id: {the id's key: the username's}.
_NAMED_IN_ROWS = {"user_id": "username", "target_user_id": "target_username"}


def details_of_own_rows(db, viewer, details) -> list:
    """The ``details`` of audit rows that ``viewer`` reads as their own activity, in the same order, with no username
    for an account a row holds the id of and a member list would not name to them (names_shown): giving an account id
    access to a vault writes the name beside the id, and must not tell it. The id stays, and so does the row in the
    log, for the administrators. An account that is gone is not named either: nobody can say any more whether
    ``viewer`` could find it. Where a member list names everyone, every row as it is written."""
    def named(row):
        return [(str(row[key]), name) for key, name in _NAMED_IN_ROWS.items()
                if row.get(key) and row.get(name)] if isinstance(row, dict) else []
    accounts = {account for row in details for account, _name in named(row)}
    if not accounts:
        return list(details)
    from app.core import policy_settings
    from app.core.models import User
    blob, ids = stored_settings(db), _read_ids(accounts)
    shown = names_shown(db, viewer, ids, policy(blob=blob), scope=policy_settings.search_scope(blob))
    if shown is None:
        return list(details)
    shown &= {str(r[0]) for r in db.query(User.id).filter(User.id.in_(ids)).all()}
    out = []
    for row in details:
        held = {name: None for account, name in named(row) if account not in shown}
        out.append({**row, **held} if held else row)
    return out


# --------------------------------------------------------------------------- the pair's turn

def _on_postgres(db) -> bool:
    try:
        bind = db.get_bind()
    except Exception:  # noqa: BLE001 -- a stand-in session
        return False
    return bind is not None and getattr(getattr(bind, "dialect", None), "name", "") == "postgresql"


def take_pair_turn(db, a, b) -> None:
    """The pair's turn at their contact and their requests, held until ``db``'s transaction ends: a request, an
    acceptance, a decline, a withdrawal and a removal read or change what the pair has under it. PostgreSQL only
    (its wait bounded by the connection's lock_timeout); elsewhere nothing."""
    first, second = ordered(a, b)
    _take_turn(db, f"{first}:{second}")


def _keep_the_two(db, a, b) -> None:
    """The accounts of both stay until ``db``'s transaction ends, or their deletion, begun before, is waited for: then
    they are gone. Taken before their request is changed. A contact names both, so writing one waits for an account that
    is being deleted, and that deletion waits for the request it takes along: the two waited for each other."""
    from app.core.models import User
    for user_id in ordered(a, b):
        db.query(User.id).filter(User.id == user_id).with_for_update(read=True, key_share=True).first()


def take_asking_turn(db, user_id) -> None:
    """A person's turn at asking, before their waiting requests are counted against PENDING_CAP: two sent at once
    count each other. Taken before a pair's turn, never after one."""
    _take_turn(db, f"asks:{user_id}")


def _take_turn(db, key: str) -> None:
    if _on_postgres(db):
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": PAIR_LOCK, "k": key})
        from app.core import settings_store
        settings_store.forget(db)


def are_contacts(db, a, b) -> bool:
    from app.core.models import Contact
    first, second = ordered(a, b)
    return db.query(Contact.user_a_id).filter(Contact.user_a_id == first, Contact.user_b_id == second).first() \
        is not None


def waiting_from(db, user_id) -> int:
    """How many of ``user_id``'s requests wait for an answer (pending or declined: the requester sees both as
    waiting), counting only those the requester sees and can withdraw: to active accounts, as requests_of lists
    them. A suspended account's request holds no slot, as a deleted one's does not; reactivated, it counts again."""
    from app.core.models import ContactRequest, User
    return (db.query(ContactRequest.id)
            .join(User, User.id == ContactRequest.to_user_id)
            .filter(ContactRequest.from_user_id == user_id, ContactRequest.state.in_((PENDING, DECLINED)),
                    User.is_active == True)  # noqa: E712
            .count())


def waiting_for(db, user_id) -> int:
    """How many requests wait for ``user_id``'s answer (pending), counting only those they see and can answer: from
    active accounts, as requests_of lists them. A suspended sender's request holds none of the INCOMING_CAP places,
    as a deleted one's does not; reactivated, it counts again."""
    from app.core.models import ContactRequest, User
    return (db.query(ContactRequest.id)
            .join(User, User.id == ContactRequest.from_user_id)
            .filter(ContactRequest.to_user_id == user_id, ContactRequest.state == PENDING,
                    User.is_active == True)  # noqa: E712
            .count())


class Delivery(NamedTuple):
    """What a request did: ``outcome`` (DELIVERED, REVIVED, ALREADY_ASKED, ALREADY_CONTACTS, BECAME_CONTACTS or
    NOT_DELIVERED), the request it concerns (its id, or None), and for BECAME_CONTACTS the asker's own earlier request
    that went with it (``dropped``, or None). None of these reaches the asker: every request answers and is recorded
    for them in one word."""
    outcome: str
    request_id: Optional[uuid.UUID] = None
    dropped: Optional[uuid.UUID] = None


def deliver(db, me_id, target_id, *, now: Optional[datetime] = None) -> Delivery:
    """``me_id``'s request to ``target_id``, a person they may find, under the pair's turn, committed.

    Asked by the target already (their request waiting, or one ``me_id`` declined): the two become contacts, both
    directions' requests go, whatever became of ``me_id``'s own earlier request. Read first, so nothing of
    ``me_id``'s own request stands in its way. Already contacts: nothing. Asked already: nothing new. A request
    ``me_id`` withdrew comes back as it was (REVIVED): the same row, with its id and its time, waiting again, or
    declined again when it had been declined (``decided_at``), and nobody is told; so withdrawing and asking again
    looks the same to the asker whether or not the other had declined. The target with INCOMING_CAP requests waiting:
    not delivered. Otherwise the request is written (DELIVERED): the only outcome that tells the target."""
    from sqlalchemy.exc import IntegrityError
    from app.core.models import Contact, ContactRequest
    now = now or datetime.utcnow()
    take_pair_turn(db, me_id, target_id)
    if are_contacts(db, me_id, target_id):
        db.rollback()
        return Delivery(ALREADY_CONTACTS)
    theirs = (db.query(ContactRequest)
              .filter(ContactRequest.from_user_id == target_id, ContactRequest.to_user_id == me_id,
                      ContactRequest.state.in_((PENDING, DECLINED))).first())
    mine = (db.query(ContactRequest)
            .filter(ContactRequest.from_user_id == me_id, ContactRequest.to_user_id == target_id).first())
    try:
        if theirs is not None:
            request_id, dropped = theirs.id, (mine.id if mine is not None else None)
            db.delete(theirs)
            if mine is not None:
                db.delete(mine)
            first, second = ordered(me_id, target_id)
            db.add(Contact(user_a_id=first, user_b_id=second, created_at=now))
            db.commit()
            return Delivery(BECAME_CONTACTS, request_id, dropped)
        if mine is not None:
            if mine.state == WITHDRAWN:
                mine.state = DECLINED if mine.decided_at is not None else PENDING
                db.commit()
                return Delivery(REVIVED, mine.id)
            db.rollback()
            return Delivery(ALREADY_ASKED, mine.id)
        _take_turn(db, f"asked:{target_id}")            # requests of several people at once count each other
        if waiting_for(db, target_id) >= INCOMING_CAP:
            db.rollback()
            return Delivery(NOT_DELIVERED)
        request = ContactRequest(id=uuid.uuid4(), from_user_id=me_id, to_user_id=target_id, state=PENDING,
                                 created_at=now)
        db.add(request)
        db.commit()
        return Delivery(DELIVERED, request.id)
    except IntegrityError:
        # Only where nothing took the turn (not PostgreSQL): another request or contact of the pair came first.
        db.rollback()
        return Delivery(ALREADY_ASKED)


def accept(db, me_id, request_id, *, now: Optional[datetime] = None):
    """``me_id`` accepts the request ``request_id`` sent to them (pending, or one they declined), from an account that
    is active: the request goes, any request between the two the other way goes, and the contact is made, in one
    transaction under the pair's turn. The requester's id, or None when there is no such request."""
    from app.core.models import Contact, ContactRequest
    now = now or datetime.utcnow()
    found = _incoming(db, me_id, request_id, (PENDING, DECLINED))
    if found is None:
        return None
    requester = found.from_user_id
    db.rollback()
    take_pair_turn(db, me_id, requester)
    _keep_the_two(db, me_id, requester)
    found = _incoming(db, me_id, request_id, (PENDING, DECLINED))
    if found is None:
        db.rollback()
        return None
    (db.query(ContactRequest)
     .filter(((ContactRequest.from_user_id == requester) & (ContactRequest.to_user_id == me_id))
             | ((ContactRequest.from_user_id == me_id) & (ContactRequest.to_user_id == requester)))
     .delete(synchronize_session=False))
    if not are_contacts(db, me_id, requester):
        first, second = ordered(me_id, requester)
        db.add(Contact(user_a_id=first, user_b_id=second, created_at=now))
    db.commit()
    return requester


def _incoming(db, me_id, request_id, states):
    from app.core.models import ContactRequest, User
    return (db.query(ContactRequest).join(User, User.id == ContactRequest.from_user_id)
            .filter(ContactRequest.id == request_id, ContactRequest.to_user_id == me_id,
                    ContactRequest.state.in_(states), User.is_active == True)  # noqa: E712
            .populate_existing().first())


def still_waits(db, request_id) -> bool:
    """Whether the request waits for its target's answer now."""
    from app.core.models import ContactRequest
    return db.query(ContactRequest.id).filter(ContactRequest.id == request_id,
                                              ContactRequest.state == PENDING).first() is not None


def _active(user_id):
    """The condition that the account ``user_id`` is active: a suspended one answers as one that is gone."""
    from sqlalchemy import exists
    from app.core.models import User
    return exists().where(User.id == user_id, User.is_active == True)  # noqa: E712


def decline(db, me_id, request_id, *, now: Optional[datetime] = None):
    """``me_id`` declines the request ``request_id`` waiting for them, from an active account: it stays, declined
    (``decided_at``), and its requester still sees it as waiting. The requester's id, or None when the one conditional
    statement changed no row: no such request, one declined already, or one accepted or withdrawn meanwhile. Under
    the pair's turn, as a withdrawal is: an acceptance of the same request (the person's other tab) that read it as
    waiting holds the turn until it has made the contact, so the decline then changes no row and answers None, and
    the person is not told they declined a request that made the two contacts."""
    from app.core.models import ContactRequest
    found = _incoming(db, me_id, request_id, (PENDING,))
    if found is None:
        return None
    requester = found.from_user_id
    take_pair_turn(db, me_id, requester)
    changed = (db.query(ContactRequest)
               .filter(ContactRequest.id == request_id, ContactRequest.to_user_id == me_id,
                       ContactRequest.state == PENDING, _active(requester))
               .update({"state": DECLINED, "decided_at": now or datetime.utcnow()}, synchronize_session=False))
    db.commit()
    return requester if changed else None


def _outgoing(db, me_id, request_id):
    """The target of ``me_id``'s own request ``request_id`` that waits (pending or declined), or None."""
    from app.core.models import ContactRequest
    found = (db.query(ContactRequest.to_user_id)
             .filter(ContactRequest.id == request_id, ContactRequest.from_user_id == me_id,
                     ContactRequest.state.in_((PENDING, DECLINED))).first())
    return found[0] if found is not None else None


def withdraw(db, me_id, request_id):
    """``me_id`` withdraws the request ``request_id`` they sent, to an active account: kept, withdrawn, whether it
    waited or had been declined (``decided_at`` remembers which), and listed to nobody; asking the same person again
    brings that same row back as it was (deliver). So the asker sees the same whether or not they were declined, and
    a declined request still stands in the way of asking again. The target's id, or None when the one conditional
    statement changed no row: no such request, one withdrawn already, one accepted meanwhile, or a target that is
    not active. Under the pair's turn: an acceptance (or the target's own request) that read the request as waiting
    holds the turn until it has made the contact, so the withdrawal then changes no row and answers None, and nobody
    is told it was withdrawn while the two became contacts."""
    from app.core.models import ContactRequest
    target = _outgoing(db, me_id, request_id)
    if target is None:
        return None
    take_pair_turn(db, me_id, target)
    changed = (db.query(ContactRequest)
               .filter(ContactRequest.id == request_id, ContactRequest.from_user_id == me_id,
                       ContactRequest.to_user_id == target, ContactRequest.state.in_((PENDING, DECLINED)),
                       _active(target))
               .update({"state": WITHDRAWN}, synchronize_session=False))
    db.commit()
    return target if changed else None


def remove(db, me_id, other_id) -> bool:
    """``me_id`` removes ``other_id``, an active account, from their contacts, under the pair's turn. Whether the
    one conditional statement removed a contact (a suspended one answers as one that is gone)."""
    from app.core.models import Contact
    take_pair_turn(db, me_id, other_id)
    first, second = ordered(me_id, other_id)
    gone = (db.query(Contact).filter(Contact.user_a_id == first, Contact.user_b_id == second, _active(other_id))
            .delete(synchronize_session=False))
    db.commit()
    return bool(gone)


# --------------------------------------------------------------------------- the lists

def active_contacts(db, me_id):
    """The query of ``me_id``'s contacts that are active, by username: (id, username, since when). A suspended one is
    left out until it is active again."""
    from sqlalchemy import and_, or_
    from app.core.models import Contact, User
    return (db.query(User.id, User.username, Contact.created_at)
            .join(Contact, or_(and_(Contact.user_a_id == me_id, Contact.user_b_id == User.id),
                               and_(Contact.user_b_id == me_id, Contact.user_a_id == User.id)))
            .filter(User.is_active == True)  # noqa: E712
            .order_by(User.username, User.id))


def contacts_shown(db, me, rows) -> list:
    """What ``active_contacts`` gives, as the page of ``me`` reads it: [{"id", "username", "since", "photo"}]."""
    from app.core import profile_photos
    return profile_photos.add_to(db, me, [{"id": str(uid), "username": name, "since": _iso(since)}
                                          for uid, name, since in rows])


def requests_of(db, me) -> dict:
    """The requests of ``me``: ``incoming`` (pending, from active accounts, whose card and photo ``me`` may see) and
    ``outgoing`` (to active accounts, each shown as waiting, declined or not; nothing of the person but the name)."""
    from app.core import profile_photos
    from app.core.models import ContactRequest, User
    me_id = me.id
    incoming = (db.query(ContactRequest.id, User.id, User.username, ContactRequest.created_at)
                .join(User, User.id == ContactRequest.from_user_id)
                .filter(ContactRequest.to_user_id == me_id, ContactRequest.state == PENDING,
                        User.is_active == True)  # noqa: E712
                .order_by(ContactRequest.created_at.desc()).all())
    outgoing = (db.query(ContactRequest.id, User.id, User.username, ContactRequest.created_at)
                .join(User, User.id == ContactRequest.to_user_id)
                .filter(ContactRequest.from_user_id == me_id, ContactRequest.state.in_((PENDING, DECLINED)),
                        User.is_active == True)  # noqa: E712
                .order_by(ContactRequest.created_at.desc()).all())
    asking = profile_photos.add_to(db, me, [{"id": str(uid), "username": name} for _rid, uid, name, _at in incoming])
    return {"incoming": [{"id": str(rid), "from": person, "created_at": _iso(at)}
                         for (rid, _uid, _name, at), person in zip(incoming, asking)],
            "outgoing": [{"id": str(rid), "to": {"id": str(uid), "username": name}, "created_at": _iso(at),
                          "state": PENDING} for rid, uid, name, at in outgoing]}


def _iso(when) -> Optional[str]:
    return when.isoformat() if when is not None else None


# --------------------------------------------------------------------------- the settings registry

def _register() -> None:
    from app.core import settings_registry as registry
    entries = (
        (DISCOVERY_KEY, "How people find each other",
         "prefix (the default): people are found by the start of a username or an email address. With "
         "exact_username, people are found only by a username typed exactly, never an email address, with a "
         "person's own contacts as suggestions. With off, nobody is found."),
        (CONTACTS_ONLY_KEY, "Share only with contacts",
         "On: people share only with the contacts they accepted, and a share to a department or to anyone with the "
         "link, and a department's access to a vault, are refused. Off (the default): with anyone they may find."),
        (FINDABLE_KEY, "Who may find a person, unless they choose",
         "anyone (the default), contacts or nobody: what a person who chose nothing has for who may find them."),
        (REACHABLE_KEY, "Who may share with a person, unless they choose",
         "anyone who may find them (the default) or contacts: what a person who chose nothing has for who may share "
         "with them or invite them. With contacts, a share to a department or to anyone with the link, and a "
         "department's access to a vault, are refused too. A person's own choice of contacts does not take them out "
         "of a department an administrator placed them in: what is shared with that department reaches them."),
    )
    for key, label, help_ in entries:
        if key not in registry._LISTED:
            registry.register_listed(key, group=GROUP, level=registry.ADVANCED, since="0.37.0", page="sharing",
                                     label=label, help=help_ + " Locked by SETTINGS_LOCKED_KEYS (this key, discovery "
                                     "or *) at its .env value.", env=key.upper(),
                                     shown=lambda key=key: _in_words(key))
    registry.register_contract(contract_problems, beyond_chain_inputs=True)


def _in_words(key: str) -> str:
    value = deployment_value(key)
    if isinstance(value, bool):
        return "on" if value else "off"
    return str(value)


_register()
