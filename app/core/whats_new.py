"""What's new after an update: what one person is told about the versions since their last visit.

The texts are one file of the web app, ``static/whats-new.json``: for each version its highlights, each with who it is
for (everyone, or administrators), the features it needs and where the page can show it. The page draws them; which of
them a person is shown is decided here and nowhere else, and travels with an answer the page asks for anyway
(GET /users/me/preferences, ``whats_new``). Nothing here leaves the vault: the file is part of the release, and nothing
is fetched.

**Who is told.** A person signed in with their own account. Not a temporary credential, and not an account from
outside, which reaches its secure rooms alone (``refusal``).

**Which highlights.** The administrators' only while administrator power applies to the account in this request
(admin_power.acts_as_interactive_admin: with the administration on demand, only while it is open). One that needs a
feature this person cannot use here is left out, except that an administrator is shown what is only switched off, and
the page marks it "Off on this vault". On a personal deployment (app/core/deployment_profile.py) what is off does not
exist, so there it is left out for administrators too. A feature whose state cannot be read counts as not there.

**What is new.** The versions after the one the person last opened What's new at (``SEEN``), up to the running one. The
administrators' highlights go by a record of their own (``SEEN_AS_ADMINISTRATOR``), written only while administrator
power applies: whoever looked at the web app's address first, where the administration on demand has its own, is told of
them once it is open, and so is somebody made an administrator after they looked. Without that record:
- an account made at or after the first start of a version has seen everything up to it (``FIRST_STARTS``: when each
  version first started on this vault), so a new account, which gets the welcome tour, is told of nothing;
- nobody gets both: while the welcome tour is still to open for an account it is told of nothing, and one that closed
  the tour has seen everything up to the version it closed it on;
- everyone else was here before ``FIRST``, the first version that keeps the record: ``FIRST`` is new to them, and
  nothing older.

**The switch** ``tell_whats_new`` (general settings, on): off, nobody gets the dot in the menu or the card on the
dashboard. The menu's entry stays.

The record is three display preferences, ``SEEN``, ``SEEN_AS_ADMINISTRATOR`` and ``DISMISSED`` (the version whose card
was put away), written only by POST /users/me/whats-new (app/api/whats_new_router.py). An earlier release does not read
them, and drops them when the person changes a preference there.
"""
from __future__ import annotations

import functools
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app.core import settings_registry as registry

logger = logging.getLogger(__name__)

FILE = Path(__file__).resolve().parents[2] / "static" / "whats-new.json"

FIRST = "0.41.0"                            # the first version that keeps what a person has seen
SEEN = "whats_new_seen"                     # in the display preferences: the version What's new was last opened at
SEEN_AS_ADMINISTRATOR = "whats_new_seen_as_administrator"    # the same, with the administrators' highlights in it
DISMISSED = "whats_new_dismissed"           # and the one whose card was dismissed
TOUR_CLOSED = "welcome_tour_seen_at"        # beside them: when the welcome tour was first closed
VERSION_SHAPE = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")

FIRST_STARTS = "release_first_starts"       # the row of system_settings: {version: when it first started here}
_TIME = "%Y-%m-%dT%H:%M:%SZ"

SETTING = "tell_whats_new"

EVERYONE, ADMINISTRATORS = "everyone", "administrators"
ON, OFF, ABSENT = "on", "off", "absent"     # a feature for one person: theirs to use, switched off here, not there

CARD_WORDS = 3                              # highlights the dashboard's card names

NOT_FOR_TEMPORARY = "A temporary credential has no What's new."
NOT_FOR_OUTSIDE = "What's new is for the people of this vault."


# --------------------------------------------------------------------------- the file

@functools.lru_cache(maxsize=1)
def versions() -> tuple:
    """The file's versions, newest first, or none when it cannot be read: then nobody is told anything, and the page's
    entry leads to a page that says so."""
    try:
        listed = json.loads(FILE.read_text(encoding="utf-8"))["versions"]
        if not all(registry.parse_version(v["version"]) for v in listed):
            raise ValueError("a version that is none")
        return tuple(sorted(listed, key=lambda v: registry.parse_version(v["version"]), reverse=True))
    except Exception:  # noqa: BLE001 -- a broken file must not stop anything else
        logger.warning("What's new: static/whats-new.json could not be read", exc_info=True)
        return ()


def running() -> Optional[str]:
    """The running version, or None when it cannot be read as one."""
    from app.core.data_requirements import running_version
    current = running_version()
    return current if registry.parse_version(current) is not None else None


def writable(version) -> bool:
    """Whether ``version`` may be kept as seen or dismissed: one this vault knows (the running one, or one of the
    file), and none later than its own."""
    current = running()
    asked = registry.parse_version(version)
    if current is None or asked is None or asked > registry.parse_version(current):
        return False
    return version == current or any(v["version"] == version for v in versions())


def later(one: Optional[str], other: Optional[str]) -> Optional[str]:
    """The later of two versions; one that is not a version counts as none."""
    known = [v for v in (one, other) if registry.parse_version(v) is not None]
    return max(known, key=registry.parse_version, default=None)


# --------------------------------------------------------------------------- who, and which features

def refusal(user) -> Optional[str]:
    """Why ``user`` has no What's new, or None."""
    from app.core import rooms
    if getattr(user, "_is_temp_session", False):
        return NOT_FOR_TEMPORARY
    return NOT_FOR_OUTSIDE if rooms.is_external(user) else None


def _on(value) -> str:
    return ON if value else OFF


def _photos(db, user, blob):
    from app.core import profile_photo_settings
    return _on(profile_photo_settings.enabled())


def _directory(db, user, blob):
    """People who find each other and see each other's details: a vault whose people know each other."""
    from app.core import deployment_profile
    return ABSENT if deployment_profile.is_personal() else ON


def _chats(db, user, blob):
    from app.core import chat, chat_settings as cs
    if chat.refusal(user) is None:
        return ON
    return ABSENT if cs.value(cs.ENABLED) else OFF


def _calls(db, user, blob):
    from app.core import chat_settings as cs
    chats = _chats(db, user, blob)
    return _on(cs.value(cs.CALLS)) if chats == ON else chats


def _group_calls(db, user, blob):
    from app.core import chat_settings as cs, group_calls
    if group_calls.refusal(user) is None:
        return ON
    calls = _calls(db, user, blob)
    return calls if calls != ON else (ABSENT if cs.value(cs.GROUP_CALLS) else OFF)


def _rooms(db, user, blob):
    from app.core import room_settings as rs, rooms
    if rooms.refusal(user) is None:
        return ON
    return ABSENT if rs.value(rs.ENABLED) else OFF


def _push(db, user, blob):
    from app.core import push_settings
    return _on(push_settings.enabled())


def _links(db, user, blob):
    """Upload links or file links, answering a terminal, for somebody who may make one: their account includes public
    links, and a tag of that kind lets them (as GET /receiver-policy and GET /public-link-policy answer)."""
    from app.core import account_limits, note_link_policy, receiver_policy
    from app.core.models import NoteLinkTag, ReceiverTag
    uploads, files = receiver_policy.public_receivers_enabled(blob), note_link_policy.public_file_links_enabled(blob)
    if not ((uploads or files) and note_link_policy.link_terminal_enabled(blob)):
        return OFF
    if not account_limits.entitled(db, user, account_limits.PUBLIC_LINKS, blob=blob):
        return ABSENT
    if uploads and _may_use_one(db, user, ReceiverTag, lambda tag: (tag.kind_floor or "standard") == "standard"):
        return ON
    return ON if files and _may_use_one(db, user, NoteLinkTag, lambda tag: any(
        note_link_policy.tag_allows_target(tag, kind) for kind in ("file", "folder"))) else ABSENT


def _may_use_one(db, user, kind, fits: Callable) -> bool:
    """Whether a tag of ``kind`` that ``fits`` lets ``user`` make a link with it."""
    from app.core import sharing_policy
    from app.core.models import user_groups
    tags = [tag for tag in db.query(kind).filter(kind.is_active.is_(True)).all() if fits(tag)]
    if not tags:
        return False
    theirs = [str(row[0]) for row in db.query(user_groups.c.group_id).filter(user_groups.c.user_id == user.id)]
    rules = ("is_active", "blocked_user_ids", "allowed_user_ids", "allowed_department_ids", "auto_enroll_new_users")
    return any(sharing_policy.user_can_create_with_tag({rule: getattr(tag, rule) for rule in rules}, user.id, theirs)
               for tag in tags)


def _vault_groups(db, user, blob):
    """Groups of one's own vaults, for somebody who has, or may have, a vault besides their main one: the main vault
    stands in no group. On a personal deployment the main vault is most people's only one."""
    from app.core import account_limits
    from app.core.endpoint_permissions import endpoint_permission_denial
    most = account_limits.effective_limits(db, user, blob=blob).vaults
    besides = most is None or most > (1 if account_limits.main_vault_counted() else 0)
    if besides and endpoint_permission_denial(db, user, "VAULT_CREATE") is None:
        return ON
    return ON if _has_another_vault(db, user) else ABSENT


def _has_another_vault(db, user) -> bool:
    """Whether the Vaults page lists a vault for ``user`` beside their main one (an upload link's is not on it)."""
    from app.core import default_vault
    from app.core.models import Receiver, Vault
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    listed = {one for one, in VaultService(db, PermissionService(db)).listed_vaults(user).with_entities(Vault.id)}
    main = default_vault.find(db, user.id)
    listed -= {main.vault_id} if main else set()
    return bool(listed) and bool(
        listed - {row[0] for row in db.query(Receiver.vault_id).filter(Receiver.vault_id.in_(listed))})


def _sftp(db, user, blob):
    """SFTP, for somebody whose own is on: with it off their keys open nothing."""
    from app.core import deployment_profile, sftp_versions
    if deployment_profile.sftp_closed():
        return ABSENT
    if not sftp_versions.deployment_runs_sftp():
        return OFF
    return ON if user.sftp_enabled else ABSENT


def _post_quantum_key(db, user, blob):
    """A post-quantum key beside one's encryption key: only where the server makes one (CRYPTO_REWRAP)."""
    from app.services import hybrid_keys
    return _on(hybrid_keys.rewrap_setting() == hybrid_keys.FIRST_KEYS_SETTING)


def _zero_knowledge(db, user, blob):
    """Zero-knowledge vaults, for somebody whose account includes them."""
    from app.api import api_server as api
    from app.core import account_limits
    if not (api._zk_enabled(db) and "zero_knowledge" in api._allowed_vault_types()):
        return OFF
    return ON if account_limits.entitled(db, user, account_limits.ZERO_KNOWLEDGE, blob=blob) else ABSENT


def _passkey_offer(db, user, blob):
    """A passkey offered after a sign-in with the password, where one can be made (Settings, Sign-in methods)."""
    from app.core import webauthn_settings as ws
    return _on(ws.enabled() and ws.offers() and ws.passkeys_can_be_made())


def _calendar(db, user, blob):
    """The calendar, for somebody whose account has one."""
    from app.core import calendar, calendar_settings
    if calendar.refusal(user) is None:
        return ON
    return ABSENT if calendar_settings.enabled() else OFF


def _calendar_choice(db, user, blob):
    """Choosing for each event who can open it, for somebody with a calendar, where the vault leaves it to people."""
    from app.core import calendar_settings, readers
    if len(readers.for_page(calendar_settings.EVENT, user)["choices"]) < 2:
        return ABSENT
    return _calendar(db, user, blob)


def _calendar_readers(db, user, blob):
    """Saying who can open events, for the administrators of a vault whose deployment leaves that to them."""
    from app.core import calendar_settings
    if registry.is_locked(registry.spec_for(calendar_settings.READERS)):
        return ABSENT
    return _calendar(db, user, blob)


def _notes_encryption(db, user, blob):
    """Notes that only their owner can read, where people may choose them (Settings, Accounts & Access)."""
    from app.core import note_encryption_settings
    return _on(note_encryption_settings.offered())


def _left_to_administrators(*keys) -> str:
    """Nobody is told to choose what the deployment has fixed (SETTINGS_LOCKED_KEYS, or its profile)."""
    return ABSENT if any(registry.is_locked(registry.spec_for(key)) for key in keys) else ON


def _notes_encryption_choice(db, user, blob):
    from app.core import note_encryption_settings
    return _left_to_administrators(note_encryption_settings.KEY)


def _person_card_choice(db, user, blob):
    """What a person's card shows to others: the full name, the email address and the phone number."""
    from app.core import person_card_settings as card
    return _left_to_administrators(card.FULL_NAME, card.EMAIL, card.PHONE)


def _on_demand(db, user, blob):
    from app.core import surfaces
    return _on(surfaces.deployment_mode() == surfaces.ON_DEMAND)


# Every name a highlight's ``needs`` may hold.
FEATURES: dict[str, Callable] = {
    "photos": _photos, "directory": _directory, "chats": _chats, "calls": _calls, "group-calls": _group_calls,
    "rooms": _rooms, "push": _push, "links": _links, "vault-groups": _vault_groups, "sftp": _sftp,
    "administration-on-demand": _on_demand, "post-quantum-key": _post_quantum_key,
    "zero-knowledge": _zero_knowledge, "passkey-offer": _passkey_offer,
    "calendar": _calendar, "calendar-choice": _calendar_choice, "calendar-readers": _calendar_readers,
    "notes-encryption": _notes_encryption, "notes-encryption-choice": _notes_encryption_choice,
    "person-card-choice": _person_card_choice,
}


def feature_state(name: str, db, user, blob: dict) -> str:
    from app.core import deployment_profile
    try:
        state = FEATURES[name](db, user, blob)
        return ABSENT if state == OFF and deployment_profile.is_personal() else state
    except Exception:  # noqa: BLE001 -- not known to be there: nothing is said about it
        logger.warning("What's new: the state of %s could not be read", name, exc_info=True)
        return ABSENT


def _shown(highlight: dict, admin: bool, state: Callable[[str], str]) -> Optional[str]:
    """ON when this person is shown ``highlight``, OFF when as one that is off here, None when not at all."""
    if highlight.get("for") != EVERYONE and not admin:
        return None
    needed = [state(name) for name in highlight.get("needs", ())]
    if ABSENT in needed:
        return None
    if OFF in needed:
        return OFF if admin else None
    return ON


# --------------------------------------------------------------------------- since when

def record_first_start(db) -> None:
    """Keep when the running version first started on this vault. Called at the start, before the first administrator
    is made, by the one process that does the start's work. Commits.

    The time is what the host's clock said then, and is not corrected later. Where that clock was wrong, an account made
    around the update can be told of the version it began on, or not be told of one that came after it. Nothing else
    reads it."""
    from app.core import settings_store
    current = running()
    if current is None:
        return
    kept = first_starts(db)
    if current in kept:
        return
    settings_store.write(db, FIRST_STARTS, {**kept, current: datetime.now(timezone.utc).strftime(_TIME)})
    db.commit()


def first_starts(db) -> dict:
    from app.core.models import SystemSetting
    value = db.query(SystemSetting.value).filter(SystemSetting.key == FIRST_STARTS).scalar()
    return dict(value) if isinstance(value, dict) else {}


def _started(when) -> Optional[datetime]:
    """A time as the first starts and the closed tour are kept, or None."""
    try:
        return datetime.strptime(when, _TIME)
    except (TypeError, ValueError):
        return None


def _began_on(db, user, preferences: dict, current: str) -> Optional[str]:
    """The latest version that had started on this vault when ``user``'s account was made, or when they closed the
    welcome tour if that was later; None for somebody who was here before the first of them. With no start on record
    (it could not be written) nobody can be told apart: the running version, so that nothing is new to anyone."""
    starts = {v: _started(at) for v, at in first_starts(db).items() if registry.parse_version(v) is not None}
    made = getattr(user, "created_at", None)
    if made is None or not any(starts.values()):
        return current
    if made.tzinfo is not None:
        made = made.astimezone(timezone.utc).replace(tzinfo=None)
    began = max(made, _started(preferences.get(TOUR_CLOSED)) or made)
    return max((v for v, at in starts.items() if at is not None and began >= at),
               key=registry.parse_version, default=None)


def _tour_due(preferences: dict) -> bool:
    """Whether the welcome tour opens for this account: it has not been closed yet, and this is not the administration
    on demand, where it never opens (static/js/welcome-tour.js)."""
    from app.core import surfaces
    on_demand = surfaces.deployment_mode() == surfaces.ON_DEMAND and surfaces.current_surface() == surfaces.ADMIN
    return not preferences.get(TOUR_CLOSED) and not on_demand


def last_visit(db, user, preferences: dict, current: str, record: str = SEEN) -> Optional[str]:
    """The version ``user`` last opened What's new at, or counts as having seen; None for somebody who was here before
    the record began. ``record``: SEEN, or SEEN_AS_ADMINISTRATOR for the administrators' highlights."""
    seen = preferences.get(record)
    if registry.parse_version(seen) is not None:
        return seen
    return current if _tour_due(preferences) else _began_on(db, user, preferences, current)


def _new_after(version: str, since: Optional[str]) -> bool:
    """Whether ``version`` is new to somebody whose last visit was at ``since`` (None: before the record began)."""
    asked = registry.parse_version(version)
    return asked > registry.parse_version(since) if since else asked >= registry.parse_version(FIRST)


# --------------------------------------------------------------------------- the answer

def told(blob) -> bool:
    """Whether people are told what is new after an update (the switch)."""
    return (blob or {}).get(SETTING, True) is not False


def validate_settings(payload: dict) -> None:
    if SETTING in payload and not isinstance(payload[SETTING], bool):
        raise ValueError(f"{SETTING} must be true or false")


def for_person(db, user, preferences: dict) -> Optional[dict]:
    """What the page needs for ``user``, or None for somebody who has no What's new:

    ``version``  the running version
    ``since``    the version of their last visit, or null when they were here before that was kept
    ``items``    per version, newest first, the ids of the highlights they are shown; versions without any left out
    ``off``      those of the ids that are off on this vault (administrators only)
    ``new``      the versions that hold something new to them
    ``first``    null, or the highlight of the newest of those at which the new ones start, where some before it are not
                 new to them
    ``dot``      whether the menu says so
    ``card``     null, or what the dashboard's card names: {words, more}
    """
    from app.core import settings_store
    from app.core.admin_power import acts_as_interactive_admin
    current = running()
    if current is None or refusal(user) is not None:
        return None
    blob = settings_store.global_settings(db)
    admin = acts_as_interactive_admin(user)
    state = functools.lru_cache(maxsize=None)(lambda name: feature_state(name, db, user, blob))
    now = registry.parse_version(current)
    since = last_visit(db, user, preferences, current)
    theirs = last_visit(db, user, preferences, current, SEEN_AS_ADMINISTRATOR) if admin else None
    items, off, news = {}, [], {}
    for version in versions():
        number = version["version"]
        if registry.parse_version(number) > now:
            continue                        # the file may name a version that is still being prepared
        mine = [(h, how) for h, how in ((h, _shown(h, admin, state)) for h in version["highlights"]) if how]
        if mine:
            items[number] = [h["id"] for h, _how in mine]
            off += [h["id"] for h, how in mine if how == OFF]
            news[number] = [(h, how) for h, how in mine
                            if _new_after(number, since if h["for"] == EVERYONE else theirs)]
    new = [number for number, fresh in news.items() if fresh]
    tell = bool(new) and told(blob)
    card = first = None
    if new:
        # What is off here has no place on the card, which cannot mark it as off.
        words = [h["short"] for h, how in news[new[0]] if how == ON]
        start = news[new[0]][0][0]["id"]
        first = start if start != items[new[0]][0] else None
        put_away = registry.parse_version(preferences.get(DISMISSED))
        if tell and words and not (put_away and put_away >= registry.parse_version(new[0])):
            card = {"words": words[:CARD_WORDS], "more": len(words) > CARD_WORDS}
    if any(h["for"] != EVERYONE for number in new for h, _how in news[number]):
        # The administrators' highlights among them go by a visit of their own: the earlier of the two.
        since = min(since, theirs, key=registry.parse_version) if since and theirs else None
    return {"version": current, "since": since, "items": items, "off": off, "new": new, "first": first, "dot": tell,
            "card": card}


def beside_preferences(db, user, preferences: dict) -> dict:
    """``{"whats_new": ...}`` for GET /users/me/preferences, or nothing: also when it could not be worked out, since the
    look of the page must not wait for it."""
    try:
        block = for_person(db, user, preferences)
    except Exception:  # noqa: BLE001
        logger.warning("What's new could not be worked out for an account", exc_info=True)
        return {}
    return {"whats_new": block} if block is not None else {}
