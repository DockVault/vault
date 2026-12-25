"""The chat's settings (app/core/chat.py), managed settings an administrator changes on Settings, Chats and rooms
(GET /settings/managed, PUT /settings/managed/{key}), each with its audit row and the deployment's lock.

- ``chat_enabled``: whether people may use the chat at all. Off hides the page and refuses every chat route; what
  was written is kept.
- ``chat_reach``: who may find and message whom. ``directory`` (the default) follows the deployment's discovery
  settings and each person's own choice of who may find them and who may share with them or invite them
  (app/core/contacts.py). ``contacts``: only accepted contacts. ``everyone``: every active internal account may
  find and message every other, whatever they chose; the administrator overrides people's choices for the chat
  only. ``directory_search_scope`` ``same_department`` narrows every mode.
- ``chat_groups_enabled`` and ``chat_max_group_members``: group conversations and their size.
- ``chat_allow_edit`` / ``chat_edit_window_minutes`` and ``chat_allow_delete_for_everyone`` /
  ``chat_delete_window_minutes``: what a sender may do with their own messages, and for how long (0: always).
- ``chat_typing_indicators``, ``chat_read_receipts``, ``chat_presence``: the live signals (who is online:
  app/core/chat_presence.py; each person may hide their own, and then sees nobody's).
- ``chat_max_message_length``: the longest message, in characters.
- ``chat_attachments_enabled``, ``chat_max_files_per_message``: sending files from Standard vaults.
- ``chat_calls_enabled``, ``chat_call_video``, ``chat_call_screen_share``: audio and video calls between two people
  (app/core/calls.py), video in them, and showing one's screen. Calls are experimental: off until an administrator
  turns them on, on a new deployment and after an upgrade alike. ``chat_call_relay_only``: every call goes through
  the call relay, so neither side learns the other's network address (needs the relay, CALL_TURN_URLS).
- ``chat_retention_days``: messages (and the record of calls) are deleted this many days after they were written (0: kept). A shorter value
  deletes sooner, so it waits the deployment's reduction delay and the job acts on the audit chain's honoured value,
  as the notifications' retention does.
"""
from __future__ import annotations

from typing import Optional

from app.core import settings_registry as registry

GROUP = "chat"
PAGE = "chat"
SINCE = "0.40.0"
# The fixed step-up a change of any setting on the Chat page asks for (second_factor_actions.FIXED_STEP_UP_ACTIONS).
STEP_UP = "admin.chat.write"

ENABLED = "chat_enabled"
REACH = "chat_reach"
GROUPS = "chat_groups_enabled"
MAX_GROUP = "chat_max_group_members"
ALLOW_EDIT = "chat_allow_edit"
EDIT_WINDOW = "chat_edit_window_minutes"
ALLOW_DELETE_ALL = "chat_allow_delete_for_everyone"
DELETE_WINDOW = "chat_delete_window_minutes"
TYPING = "chat_typing_indicators"
RECEIPTS = "chat_read_receipts"
PRESENCE = "chat_presence"
MAX_LENGTH = "chat_max_message_length"
ATTACHMENTS = "chat_attachments_enabled"
MAX_FILES = "chat_max_files_per_message"
RETENTION_DAYS = "chat_retention_days"
CALLS = "chat_calls_enabled"
CALL_VIDEO = "chat_call_video"
CALL_SCREEN = "chat_call_screen_share"
CALL_RELAY_ONLY = "chat_call_relay_only"
CALL_SERVER_PEOPLE = "chat_call_server_people"
CALL_SMALL_DIRECT = "chat_call_small_direct"
GROUP_CALLS = "chat_group_calls_enabled"

REACH_DIRECTORY = "directory"
REACH_CONTACTS = "contacts"
REACH_EVERYONE = "everyone"
REACH_CHOICES = (REACH_DIRECTORY, REACH_CONTACTS, REACH_EVERYONE)

# The sets of call sounds the web app has (static/js/call-sounds/, one file each), the first being the default.
CALL_SOUNDS = "chat_call_sounds"
SOUND_SETS = ("motif", "chime", "bells", "piano")

KEYS = (ENABLED, REACH, GROUPS, MAX_GROUP, ALLOW_EDIT, EDIT_WINDOW, ALLOW_DELETE_ALL, DELETE_WINDOW, TYPING,
        RECEIPTS, PRESENCE, MAX_LENGTH, ATTACHMENTS, MAX_FILES, RETENTION_DAYS, CALLS, CALL_VIDEO, CALL_SCREEN, CALL_RELAY_ONLY,
        GROUP_CALLS, CALL_SERVER_PEOPLE, CALL_SMALL_DIRECT, CALL_SOUNDS)


def _spec(key, kind, default, label, help_, *, level=registry.ESSENTIAL, since=SINCE, **extra):
    registry.register(registry.SettingSpec(key=key, kind=kind, default=default, group=GROUP, page=PAGE,
                                           since=since, level=level, label=label, help=help_, step_up=STEP_UP,
                                           **extra))


_spec(ENABLED, "bool", True, "Chat",
      "Whether people may send each other messages. Off hides the Chats page and refuses every chat request; "
      "messages already written are kept.")
_spec(REACH, "enum", REACH_DIRECTORY, "Who may message whom",
      "Whom people may find and message in the chat. Directory (the default): whom the discovery settings let "
      "them find, each person's own choice of who may find them respected. Contacts: only accepted contacts. "
      "Everyone: every active account, whatever people chose (for the chat only; each person's privacy page says "
      "so, and files still go only to people who let others share with them). The people search's department "
      "scope applies to every mode. People can be invited to an event in the calendar by whoever may message them.",
      choices=REACH_CHOICES)
_spec(ATTACHMENTS, "bool", True, "Files in messages",
      "Whether people may send files with a message. In a person chat each recipient gets a copy in their main "
      "vault's Shared folder, refused while sharing is turned off. In a room's channel a file stays in the room's "
      "vault and the message points at it.")
_spec(MAX_FILES, "int", 10, "Most files in one message",
      "How many files one message may carry.", minimum=1, maximum=50, unit="files")
_spec(RETENTION_DAYS, "int", 0, "Delete messages after",
      "Messages are deleted this long after they were written. No limit keeps them. Files already delivered to "
      "someone's Shared folder are theirs and stay.", minimum=1, maximum=3650, unlimited=0,
      reduction=registry.LOWER, unit="days")
_spec(CALLS, "bool", False, "Calls (experimental)",
      "Whether people may call each other from a conversation between two people. Experimental, so off until an "
      "administrator turns it on. The sound and picture go straight between the two browsers and never through this "
      "server. The browsers encrypt them with keys that nobody else has, this server neither. Only who called whom, "
      "when and for how long is kept.")
_spec(CALL_VIDEO, "bool", True, "Video in calls",
      "Whether calls may carry the camera's picture. Off: the pages send no camera. The server refuses every "
      "picture only while showing a screen is off too; with it on, a call keeps a line for a screen shown, and the "
      "camera is left out by the people's own pages.")
_spec(CALL_SCREEN, "bool", True, "Showing a screen in calls",
      "Whether people may show their screen, a window or a browser tab during a call, between two people and in "
      "group calls. In a group call one person at a time shows a screen, sent once to each other person.")
_spec(CALL_RELAY_ONLY, "bool", False, "Hide network addresses in calls",
      "Every call goes through the call relay, so neither side learns the other's network address. Needs the call "
      "relay (CALL_TURN_URLS); while it is not set up, this changes nothing.", level=registry.ADVANCED)
_spec(GROUP_CALLS, "bool", False, "Group calls (preview)",
      "A preview: whether the people of a group conversation or a room's channel may call together. Needs calls "
      "turned on. Without a media server at most 6 at once, and each person sends their sound and picture to every "
      "other person in the call, so a phone on mobile data, or any slow connection, may struggle as the call grows. "
      "A media server (CALL_MEDIA in .env, or one entered below) carries more people, and cannot open what it "
      "passes on. Off until an administrator turns it on.")
_spec(CALL_SERVER_PEOPLE, "int", 10, "Most people in a group call through the media server",
      "Applies while the deployment runs a media server (CALL_MEDIA in .env). Every person more costs its host "
      "network traffic and memory, so raise it with care when it runs beside the vault. Above 25, a server with "
      "one processor core is busy while people join and leave. Without a media server a group call holds 6.", minimum=2, maximum=50, unit="people", level=registry.ADVANCED, since="0.42.0")
_spec(CALL_SMALL_DIRECT, "bool", False, "Keep group calls of up to six direct",
      "Applies while the deployment runs a media server (CALL_MEDIA in .env). On: a group call starts between the "
      "browsers and moves to the media server when a seventh person joins, once, and stays there. Up to six people "
      "then see each other's network addresses, unless those are hidden. Off: every group call goes "
      "through the media server from its start.",
      level=registry.ADVANCED, since="0.42.0")
_spec(CALL_SOUNDS, "enum", SOUND_SETS[0], "Sounds of calls",
      "What a call sounds like when it rings, loses its connection and has it back. Each person may pick another "
      "set, and hear them, under Your account.", choices=SOUND_SETS, level=registry.ADVANCED,
      since="0.41.0")
_spec(GROUPS, "bool", True, "Group chats",
      "Whether people may make group conversations and add people to the ones there are. Off: people already in a "
      "group keep reading and writing in it, and may leave it.", level=registry.ADVANCED)
_spec(MAX_GROUP, "int", 50, "Most people in a group",
      "How many people one group conversation may hold, its maker included.", minimum=3, maximum=500,
      unit="people", level=registry.ADVANCED)
_spec(ALLOW_EDIT, "bool", True, "Editing messages",
      "Whether people may edit what they sent. An edited message says so.", level=registry.ADVANCED)
_spec(EDIT_WINDOW, "int", 0, "Edit within",
      "How long after sending a message may be edited. No limit: always.", minimum=1, maximum=10080,
      unlimited=0, unit="minutes", level=registry.ADVANCED)
_spec(ALLOW_DELETE_ALL, "bool", True, "Deleting for everyone",
      "Whether people may delete what they sent for everyone. The others see that a message was deleted, and its "
      "text is removed from the server. Deleting for oneself is always possible.", level=registry.ADVANCED)
_spec(DELETE_WINDOW, "int", 0, "Delete for everyone within",
      "How long after sending a message may be deleted for everyone. No limit: always.", minimum=1, maximum=10080,
      unlimited=0, unit="minutes", level=registry.ADVANCED)
_spec(TYPING, "bool", True, "Typing indicator",
      "Whether the others in a conversation see that someone is typing. Only people who may message each other see "
      "it of each other, and nobody sees it of a person who hides when they are online.", level=registry.ADVANCED)
_spec(RECEIPTS, "bool", True, "Read receipts",
      "Whether a sender sees that their message was read. Only people who may message each other see it of each "
      "other, and nobody sees it of a person who hides when they are online.", level=registry.ADVANCED)
_spec(PRESENCE, "bool", True, "Show who is online",
      "Whether people see which of the people they talk with are online now. Each person may hide their own, and "
      "then sees nobody's. Nothing about it is stored.", level=registry.ADVANCED)
_spec(MAX_LENGTH, "int", 4000, "Longest message",
      "The most characters one message may hold.", minimum=100, maximum=20000, unit="characters",
      level=registry.ADVANCED)


def value(key: str):
    return registry.resolve(key)


def _chain_days(key: str = RETENTION_DAYS) -> Optional[int]:
    """``key`` as the audit chain's honoured state gives it, or None while the chain cannot give it."""
    from app.core import audit_chain_policy_seals as ps
    values = ps.numbers()
    if values is None:
        return None
    try:
        return int(values[key])
    except (KeyError, TypeError, ValueError):
        return None


def retention_days() -> Optional[int]:
    """The days after which the retention job deletes a message: 0 keeps them, None waits. A setting an
    administrator may lower, so the job acts on the audit chain's honoured value and on whichever of the two keeps
    longer: a value written into the database without the server's key cannot make it delete sooner. While the
    chain cannot give the value, nothing is deleted."""
    days = value(RETENTION_DAYS)
    if not days:
        return 0
    chain = _chain_days()
    if chain is None:
        return None
    if not chain:
        return 0
    return max(days, chain)


def config() -> dict:
    """The settings a signed-in person's web app needs, by their short names."""
    return {
        "enabled": bool(value(ENABLED)),
        "reach": value(REACH),
        "groups": bool(value(GROUPS)),
        "max_group_members": int(value(MAX_GROUP)),
        "allow_edit": bool(value(ALLOW_EDIT)),
        "edit_window_minutes": int(value(EDIT_WINDOW) or 0),
        "allow_delete_for_everyone": bool(value(ALLOW_DELETE_ALL)),
        "delete_window_minutes": int(value(DELETE_WINDOW) or 0),
        "typing_indicators": bool(value(TYPING)),
        "read_receipts": bool(value(RECEIPTS)),
        "presence": bool(value(PRESENCE)),
        "max_message_length": int(value(MAX_LENGTH)),
        "attachments": bool(value(ATTACHMENTS)),
        "max_files_per_message": int(value(MAX_FILES)),
        "retention_days": int(value(RETENTION_DAYS) or 0),
        "calls": bool(value(CALLS)),
        "group_calls": bool(value(CALLS)) and bool(value(GROUP_CALLS)),
    }
