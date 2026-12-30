"""What each person may hold: the storage, the vaults and the size of one file. Each is the person's own value, or
else the deployment's default for everyone, and never above the deployment's ceilings.

Three nullable columns of ``users``, each NULL for "the deployment's default" (an account nobody set a value for
follows the default as it moves; ``default`` in the host command, or "inherit" for an administrator, sets NULL
again):

- ``storage_quota_bytes`` (since 0.10.0): NULL follows ``default_user_quota`` (GB), -1 no limit, N bytes. The limit
  bounds what the person ALLOCATES to vaults (app/core/storage_quota.py: asked when a vault is made, resized or
  funded), as it always has. With ``storage_counts_stored_bytes`` on (off by default: STORED_KEY) it bounds what the
  vaults the person OWNS STORE too: a file stored into one of them (an upload, a copy, a move, from the owner, a
  member with write access, an upload link's sender, SFTP or the desktop app) is refused when those vaults would
  then store more than the owner's limit and the storage other people gave those vaults. While what the person
  allocated is within the limit the vaults' own size limits bound what they store first, and this never refuses; it
  bites when the limit is lowered below what is allocated: what is stored stays, readable, and nothing more is added
  until the person is back within it. Off, a lowered limit stops only new allocation, as before, and a person whose
  vaults already store more than their limit (a lowered default, a demoted administrator) uploads as before.
- ``vault_limit``: NULL follows ``max_vaults_per_user`` (0 there: no limit), -1 no limit, N >= 0 vaults the person
  owns. Asked at every create of a vault the person will own (POST /vaults, an upload link's drop vault) and asked
  again in the insert's transaction, under the person's turn (take_vault_turn), so that two creates at once cannot
  pass it together. Under the personal profile the drop vault of an upload link does not count toward it, live or
  ended (drop_vaults_counted): what the link receives counts toward the storage limit there, as everything stored in
  the person's vaults does, and an ended link's vault is deleted once nothing is left in it
  (app/core/emptied_link_vaults.py). A link's create there is refused only to a person already past the count (more
  vaults counted than it), early and again under the turn. The person's main vault (app/core/default_vault.py)
  does not count, being the one vault the system gives everybody; under the personal profile it is the person's
  one vault and counts (main_vault_counted).
- Where the storage limit counts what is stored (STORED_KEY; the personal profile pins it on) neither the main vault
  nor an upload link's vault sets anything aside from the person's storage (unreserved): what they store counts
  toward it, as everything stored in the person's vaults does, so a main vault the size of the whole storage leaves
  room for links, and a link leaves room for the person's files. The main vault's size limit is the person's
  storage limit, and a link's vault's the link's total, never above it. What the person gives other people's vaults
  counts toward what they allocate, as before.
- ``file_size_limit_bytes``: NULL follows the deployment's file size (MAX_FILE_SIZE_MB, lowered by
  ``max_file_size``, MB), N bytes, never above MAX_FILE_SIZE_MB. The vault owner's applies to every file stored in
  their vaults, whoever sends it.

Lowering any of them keeps what exists, readable: only what is new is refused, in a sentence that says which limit
and how much is used.

Two more nullable columns are the extras a person may have or not, each NULL for the deployment's per-person
default (ENTITLEMENT_KEYS: on unless saved off, so a deployment that sets nothing behaves as before):

- ``zero_knowledge_entitled``: whether the person may make zero-knowledge vaults. Asked wherever one is made (POST
  /vaults and the key-proof challenge for a create, both through api_server._resolve_vault_type_for_create), of the
  vault's creator, and asked again under the creator's turn in the insert's transaction (recheck_entitled), which a
  change of it takes too; the deployment's "must use zero-knowledge" applies only to a person entitled, so a person
  who is not makes standard vaults. The zero-knowledge vaults they have stay as they are, readable and usable.
- ``public_links_entitled``: whether the person may publish anonymous links: note links, file and folder links and
  upload links (an identity-checked share is no public link). Asked of the link's owner (its maker) wherever one is
  made, its address replaced or its expiry moved, and at every anonymous request through the one hook
  (app/core/link_owner.py, may_publish): off, the person's links answer as a link that does not exist, are not
  reminded, and show to the owner as paused (``paused_by_plan``); on again, those not expired answer again.

A person has either extra in force when the deployment offers it (its plan, its switches and its allowed vault
types, as before) and the person is entitled (entitlements, below): the deployment's switches are asked first where
each is checked, with their own words, then the person's entitlement (entitled).

The deployment's defaults are the three settings of the general settings store named above, listed in the settings
registry as the group ``person_limits`` (register_listed, below) with the switch ``storage_counts_stored_bytes`` and
the two defaults of the extras.
SETTINGS_LOCKED_KEYS locks them only when it names the group or one of its keys; ``*`` does not cover them. A locked
key keeps the value in force (the one saved, else the shipped default: 50 GB, 50 vaults, MAX_FILE_SIZE_MB, the switch
off) and refuses a change to it (PUT /settings, in_force_unchanged), so a profile saves its values and then locks
them; a save that sends back the value in force, as the Settings pages do, is taken.

Every create of a vault, resize and funding takes the person's turn at what they own and allocate (take_vault_turn),
and asks the vault count and the allocation budget again under it, with the grant written in the same transaction,
so two of them at once cannot together pass either.

Full administrators keep the exemption they have from the storage limit and the vault count where the
administration is served (app/core/admin_power.py, acts_as_interactive_admin: at a vault's create, resize and
funding). For the bytes stored in the vaults an administrator owns, and in the host command's answers, the
exemption is the account's where it signs in (exempt_where_they_sign_in): an administrator's on a combined
deployment, never on demand. A check of the request would not do there: the host process serves the admin surface,
so every administrator would be exempt in its answers. A person's own plan (GET /account/plan) tells the request's,
the exemption that person's creates and resizes are held to, and, where that is not the account's, the limit what
the vaults store is held to as well (answer). Nobody is exempt from the file size, as before.

The arithmetic here reads no database. The functions that read one say so, and import what they need when called,
so the web paths, SFTP, the vault service and the host command share them.
"""
from __future__ import annotations

import math
from typing import NamedTuple, Optional

from app.core import storage_quota, upload_policy

MIB = 1024 ** 2
GIB = storage_quota.GIB
INT64_MAX = storage_quota.INT64_MAX
UNLIMITED = storage_quota.UNLIMITED_QUOTA      # -1: no limit (storage and vaults)

# The deployment's defaults: keys of the general settings store, listed in the settings registry as one group.
GROUP = "person_limits"
STORAGE_KEY = "default_user_quota"             # GB; 0 or absent there mean as storage_quota.quota_setting_bytes
VAULTS_KEY = "max_vaults_per_user"             # 0 there: no limit
FILE_SIZE_KEY = "max_file_size"                # MB; lowers MAX_FILE_SIZE_MB, never raises it
KEYS = (STORAGE_KEY, VAULTS_KEY, FILE_SIZE_KEY)
# The switch that makes a person's storage limit bound what the vaults they own store, beside what they allocate:
# the setting that makes a lowered limit stop new uploads. Off by default, which is how the vault always behaved (the
# allocation budget only); true only when stored true (a switch). A profile that sells storage pins it on and locks it.
STORED_KEY = "storage_counts_stored_bytes"
# Whether a person whose account has no value of its own may make zero-knowledge vaults, and publish public links:
# on unless saved as false (a deployment that sets nothing behaves as before). Apart from the deployment's own switches
# (zero_knowledge_enabled, public_*_enabled), which say whether the deployment offers each at all.
ZK_DEFAULT_KEY = "default_zero_knowledge_entitled"
LINKS_DEFAULT_KEY = "default_public_links_entitled"
ENTITLEMENT_KEYS = (ZK_DEFAULT_KEY, LINKS_DEFAULT_KEY)
GROUP_KEYS = KEYS + (STORED_KEY,) + ENTITLEMENT_KEYS

# The columns of users that hold a person's own entitlement (NULL: the deployment's default), and the default each
# follows.
ZERO_KNOWLEDGE = "zero_knowledge_entitled"
PUBLIC_LINKS = "public_links_entitled"
ENTITLEMENT_COLUMNS = (ZERO_KNOWLEDGE, PUBLIC_LINKS)
ENTITLEMENT_DEFAULTS = {ZERO_KNOWLEDGE: ZK_DEFAULT_KEY, PUBLIC_LINKS: LINKS_DEFAULT_KEY}
# What the host command's set-entitlements calls each, and what the answers call each.
ENTITLEMENT_OPTIONS = {ZERO_KNOWLEDGE: "--zero-knowledge", PUBLIC_LINKS: "--public-links"}
ENTITLEMENT_ANSWER_KEYS = {ZERO_KNOWLEDGE: "zero_knowledge", PUBLIC_LINKS: "public_links"}
# The vault types the deployment's allowed types are read against (api_server.VAULT_TYPES).
VAULT_TYPES = ("standard", "zero_knowledge")

# The shipped defaults, when nothing was saved.
DEFAULT_STORAGE_GB = 50
DEFAULT_VAULTS = 50

# The range of a person's own value.
MAX_VAULTS = 100_000
MIN_FILE_SIZE_MB = 1

# Advisory locks (app/core/one_at_a_time.py lists every class): a person's turn at the vaults they own and the storage
# they allocate, and at the bytes the vaults they own store. Each keyed by the person's id.
VAULTS_LOCK = 0x7663
STORED_LOCK = 0x6f73
# The turn at the uploads open for one person, or through one upload link; keyed by the person's or the link's id.
OPEN_UPLOADS_LOCK = 0x6f75
# The same for the public links a person has, and the devices they registered: each is counted, then one more written.
PUBLIC_LINKS_LOCK = 0x706c
DEVICES_LOCK = 0x6b64
# And the deployment's turn at its zero-knowledge vaults (PLAN_MAX_ZK_VAULTS), one for the whole deployment.
ZERO_KNOWLEDGE_LOCK = (0x7a6b, 1)

# What the host command's options are called, by column.
OPTIONS = {"storage_quota_bytes": "--storage-gb", "vault_limit": "--vaults", "file_size_limit_bytes": "--file-size-mb"}
COLUMNS = tuple(OPTIONS)
# What ``invite --entitlements`` names each limit and each extra, by column (NAME=N or NAME=on|off, comma-separated).
ENTITLEMENTS = {"storage-gb": "storage_quota_bytes", "vaults": "vault_limit", "file-size-mb": "file_size_limit_bytes",
                "zero-knowledge": ZERO_KNOWLEDGE, "public-links": PUBLIC_LINKS}
# What the host command's answers call each limit, by column (limits, set-limits, invite).
ANSWER_KEYS = {"storage_quota_bytes": "storage_bytes", "vault_limit": "vaults",
               "file_size_limit_bytes": "file_size_bytes"}


class Limits(NamedTuple):
    """A person's limits in force. ``storage_bytes`` and ``vaults``: None for no limit. ``exempt``: a full
    administrator's exemption from those two applies. ``stored_counted``: the storage limit bounds what the vaults
    the person owns store too (STORED_KEY), not only what they allocate."""
    storage_bytes: Optional[int]
    vaults: Optional[int]
    file_size_bytes: int
    exempt: bool
    stored_counted: bool = False

    @property
    def stored_limit(self) -> Optional[int]:
        """The bound on what the vaults the person owns store, or None when nothing bounds it: no storage limit, or
        the deployment does not count stored bytes."""
        return self.storage_bytes if self.stored_counted else None


class Refused(ValueError):
    """A value that is not one: the message says why, in plain words."""


# --------------------------------------------------------------------------- the arithmetic

def default_vaults(raw) -> Optional[int]:
    """The deployment's vault count for a person from the stored ``max_vaults_per_user``: absent, a switch, negative or
    unreadable is the shipped DEFAULT_VAULTS (a value that cannot be read never lifts the limit); 0 is no limit
    (None)."""
    if raw is None or isinstance(raw, bool):
        return DEFAULT_VAULTS
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_VAULTS
    if n < 0:
        return DEFAULT_VAULTS
    return None if n == 0 else n


def vaults_limit(override, default_raw) -> Optional[int]:
    """A person's vault count in force: their own value (-1: no limit), else the deployment's (default_vaults)."""
    if override is not None:
        n = int(override)
        return None if n < 0 else n
    return default_vaults(default_raw)


def storage_limit(override, default_raw) -> Optional[int]:
    """A person's storage limit in bytes in force (None: no limit): their own value (-1: no limit), else the
    deployment's ``default_user_quota`` (storage_quota.account_quota_bytes)."""
    return storage_quota.account_quota_bytes(override, default_raw)


def default_file_size(ceiling_bytes: int, stored_mb) -> int:
    """The deployment's file size for a person: MAX_FILE_SIZE_MB (``ceiling_bytes``) lowered, never raised, by the
    stored ``max_file_size`` (upload_policy.effective_max_file_bytes)."""
    return upload_policy.effective_max_file_bytes(ceiling_bytes, stored_mb)


def file_size_limit(override, ceiling: int, deployment: int) -> int:
    """A person's file size in force, in bytes: their own value (never above ``ceiling``, MAX_FILE_SIZE_MB), else
    the deployment's (``deployment``, default_file_size)."""
    if override is not None:
        return min(int(override), int(ceiling))
    return int(deployment)


def headroom(stored: int, given_by_others: int, limit: Optional[int]) -> Optional[int]:
    """How many more bytes the vaults a person owns may store under their limit (None: no limit): the limit and
    what other people gave those vaults, less what they store. Never below 0."""
    if limit is None:
        return None
    return max(0, int(limit) + int(given_by_others or 0) - int(stored or 0))


# --------------------------------------------------------------------------- the words

def size_words(n) -> str:
    return storage_quota.format_bytes(n)


# What a temporary credential is told where its owner would be told their numbers (told_as_owner): no limit, no
# count, nothing used or left, and no word of what the owner's account includes.
NO_MORE_VAULTS_HERE = "No more vaults can be made."
VAULT_TOO_LARGE_HERE = "A vault that large cannot be made."
ZERO_KNOWLEDGE_NOT_HERE = "Zero-knowledge vaults cannot be made in this session. Choose the Standard type."
PUBLIC_LINKS_NOT_HERE = "Public links cannot be made or changed in this session."


def temporary(actor) -> bool:
    """Whether ``actor`` is a temporary credential's session (it acts as its owner, and reads none of their
    numbers)."""
    return bool(getattr(actor, "_is_temp_session", False))


def vaults_refusal(cap: int, owned: int, *, own_value: bool, actor=None) -> str:
    """The refusal of a vault past the vault count. The deployment's default keeps the words it always had. A
    temporary credential (``actor``) is told no number (NO_MORE_VAULTS_HERE). Every vault it counts is one the Vaults
    page lists: under the personal profile no upload link's vault is counted (owned_vaults), and elsewhere a link's
    vault counts as any vault does. Under that profile the limits are set by whoever runs the vault, so it names
    them, as My plan does."""
    if temporary(actor):
        return NO_MORE_VAULTS_HERE
    if not own_value:
        from app.core import deployment_profile
        who = "whoever runs this vault" if deployment_profile.is_personal() else "an administrator"
        return (f"You have reached the maximum of {cap} vault(s) per account. "
                f"Delete a vault or ask {who} to raise the limit.")
    return f"You have reached your limit of {cap} vault(s): you own {owned}. Delete a vault to make another."


# What anyone but a vault's owner (a member, an upload link's sender) is told of a file larger than the owner's file
# size: no number of the owner's, and the same words whether or not the owner has a file size of their own.
FILE_TOO_LARGE_FOR_VAULT = "This file is larger than this vault takes."


def told_as_owner(actor, owner) -> bool:
    """Whether ``actor`` is told a refusal in the owner's terms (their limits, their numbers): the owner themself,
    signed in as themself. A temporary credential acts as its owner but reads none of their numbers: it is told what
    a member is told."""
    return (actor is not None and owner is not None and getattr(actor, "id", None) == getattr(owner, "id", None)
            and not getattr(actor, "_is_temp_session", False))


def file_size_refusal(size: int, cap: int, *, own: bool) -> str:
    """The refusal of a file larger than the vault owner's file size: ``own`` when the sender owns the vault (their
    limit, in their terms); anyone else is told no number (FILE_TOO_LARGE_FOR_VAULT)."""
    if own:
        return f"This file ({size_words(size)}) is larger than your limit of {size_words(cap)} per file."
    return FILE_TOO_LARGE_FOR_VAULT


def storage_refusal(stored: int, room: int, size: int, *, own: bool) -> str:
    """The refusal of a file the vaults of its vault's owner have no room for under the owner's storage limit
    (``room``: the limit and what others gave those vaults). The files stored stay. The owner's numbers are said to
    the owner only: anyone else is told none. They are not hidden from measuring: a sender who tries files of one size
    after another can learn the room left, up to the largest file the vault takes."""
    if own:
        return (f"Your storage limit leaves room for {size_words(room)} in your vaults, and they store "
                f"{size_words(stored)} already, so this file ({size_words(size)}) does not fit. Everything stored "
                f"stays as it is; delete files to make room.")
    return ("The owner of this vault has used the storage their limit allows, so nothing more can be added to it. "
            "Everything stored stays as it is.")


# The extras: what the person asking is told (a plain string, as the older web app shows a refusal's detail). Never
# said to an anonymous link's visitor, who is answered as for a link that does not exist.
ZERO_KNOWLEDGE_NOT_INCLUDED = ("Your account does not include zero-knowledge vaults. Choose the Standard type; the "
                               "zero-knowledge vaults you have stay as they are.")
PUBLIC_LINKS_NOT_INCLUDED = "Your account does not include public links (note, file and upload links)."
# The reason the link policy answers give a person whose account does not include public links, and what they add for
# somebody who has links that would work otherwise.
PUBLIC_LINKS_REASON = "Your account does not include public links."
PUBLIC_LINKS_PAUSED = PUBLIC_LINKS_REASON + " The links you made stay paused, and work again if it does."


def public_links_refusal(what: str, *, own: bool) -> str:
    """The refusal of ``what`` (e.g. "this note link cannot be extended") for a link whose maker's account does not
    include public links: ``own`` when the person asking is that maker."""
    if own:
        return f"Your account does not include public links, so {what}."
    return f"The account that made this link does not include public links, so {what}."


# --------------------------------------------------------------------------- what an operator or administrator types

def _is_default(text) -> bool:
    """An administrator's "back to the deployment's" (PUT /users/{id}): default, inherit, or an empty field."""
    return isinstance(text, str) and text.strip().lower() in ("default", "inherit", "")


def _host_default(text, what: str) -> bool:
    """Whether a host option's value is ``default`` (back to the deployment's). Only that word resets: an empty or
    blank value is refused (Refused), never read as a reset."""
    if isinstance(text, str) and not text.strip():
        raise Refused(f"{what} needs a number or default: it was given empty.")
    return isinstance(text, str) and text.strip().lower() == "default"


def _number(text, what: str, *, whole: bool):
    if isinstance(text, bool):
        raise Refused(f"{what} must be a number or default.")
    try:
        value = float(text) if not whole else int(str(text).strip())
    except (TypeError, ValueError):
        raise Refused(f"{what} must be {'a whole number' if whole else 'a number'} or default: "
                      f"{str(text)[:40]!r} is not.")
    if not whole and not math.isfinite(value):
        raise Refused(f"{what} must be a number or default: {str(text)[:40]!r} is not.")
    return value


def host_storage(text, *, max_storage_gb) -> Optional[int]:
    """``--storage-gb N|default`` -> what users.storage_quota_bytes holds: None for default (NULL), else bytes. N is
    a number of GB, at least 0 and at most MAX_STORAGE_GB when the deployment sets one; an empty value is refused."""
    if _host_default(text, "--storage-gb"):
        return None
    gb = _number(text, "--storage-gb", whole=False)
    if gb < 0:
        raise Refused(f"--storage-gb cannot be negative: {text} is not a limit.")
    ceiling = storage_quota.env_ceiling_bytes(max_storage_gb)
    value = storage_quota.gb_to_bytes(gb)
    if ceiling is not None and value > ceiling:
        raise Refused(f"--storage-gb cannot be above this deployment's {storage_quota.format_gb(ceiling)} "
                      f"(MAX_STORAGE_GB): {text} is.")
    if value > INT64_MAX:
        raise Refused(f"--storage-gb cannot be above {INT64_MAX // GIB} GB.")
    return value


def host_vaults(text) -> Optional[int]:
    """``--vaults N|default`` -> what users.vault_limit holds: None for default (NULL), else N, from 0 to
    MAX_VAULTS; an empty value is refused."""
    if _host_default(text, "--vaults"):
        return None
    n = _number(text, "--vaults", whole=True)
    if not 0 <= n <= MAX_VAULTS:
        raise Refused(f"--vaults must be from 0 to {MAX_VAULTS}: {n} is not.")
    return n


def host_file_size(text, *, ceiling_mb) -> Optional[int]:
    """``--file-size-mb N|default`` -> what users.file_size_limit_bytes holds: None for default (NULL), else bytes.
    N is a whole number of MB, from MIN_FILE_SIZE_MB to MAX_FILE_SIZE_MB; an empty value is refused."""
    if _host_default(text, "--file-size-mb"):
        return None
    n = _number(text, "--file-size-mb", whole=True)
    ceiling = max(0, int(ceiling_mb or 0))
    if n < MIN_FILE_SIZE_MB:
        raise Refused(f"--file-size-mb must be at least {MIN_FILE_SIZE_MB}: {n} is not.")
    if n > ceiling:
        raise Refused(f"--file-size-mb cannot be above this deployment's {ceiling} MB per file "
                      f"(MAX_FILE_SIZE_MB): {n} is.")
    return n * MIB


def host_entitlement(text, option: str) -> Optional[bool]:
    """``--zero-knowledge on|off|default`` (or ``--public-links``) -> what the person's column holds: True, False, or
    None for default (NULL: the deployment's per-person default). Only the word default resets: an empty or blank
    value is refused (Refused), never read as a reset, and so is any word but on, off and default."""
    if not isinstance(text, str) or not text.strip():
        raise Refused(f"{option} needs on, off or default: it was given empty.")
    word = text.strip().lower()
    if word == "default":
        return None
    if word in ("on", "off"):
        return word == "on"
    raise Refused(f"{option} must be on, off or default: {text[:40]!r} is not.")


ENTITLEMENTS_USAGE = ("--entitlements storage-gb=N,vaults=N,file-size-mb=N,zero-knowledge=on|off,public-links=on|off "
                      "(any of them)")


def _option_of(column: str) -> str:
    return OPTIONS.get(column) or ENTITLEMENT_OPTIONS[column]


def parse_entitlements(values, *, max_storage_gb, ceiling_mb) -> dict:
    """``invite --entitlements`` -> what the invitation grants, {column: value}: NAME=VALUE items, comma- or
    space-separated, each name at most once: the limits storage-gb (GB), vaults and file-size-mb (MB), read as
    set-limits reads them, and the extras zero-knowledge and public-links, each on or off, read as set-entitlements
    reads them. A name this release does not grant, a value that is not one, or no item at all is refused (Refused) in
    a sentence."""
    items = [part.strip() for value in (values or []) for part in str(value).replace(",", " ").split() if part.strip()]
    if not items:
        raise Refused(f"Name what the invitation grants: {ENTITLEMENTS_USAGE}.")
    granted = {}
    for item in items:
        name, sep, value = item.partition("=")
        name = name.strip().lower()
        if name not in ENTITLEMENTS:
            raise Refused(f"--entitlements does not grant {name!r}: this release grants storage-gb, vaults, "
                          f"file-size-mb, zero-knowledge and public-links, written {ENTITLEMENTS_USAGE}.")
        column = ENTITLEMENTS[name]
        shape = "on|off" if column in ENTITLEMENT_COLUMNS else "N"
        if not sep or not value.strip():
            raise Refused(f"--entitlements {name} needs a value: {name}={shape}.")
        if column in granted:
            raise Refused(f"--entitlements names {name} twice.")
        if _is_default(value):
            raise Refused(f"--entitlements {name}=default grants nothing: leave {name} out, and the account gets the "
                          f"deployment's default.")
        try:
            if column == "storage_quota_bytes":
                granted[column] = host_storage(value, max_storage_gb=max_storage_gb)
            elif column == "vault_limit":
                granted[column] = host_vaults(value)
            elif column == "file_size_limit_bytes":
                granted[column] = host_file_size(value, ceiling_mb=ceiling_mb)
            else:
                granted[column] = host_entitlement(value, ENTITLEMENT_OPTIONS[column])
        except Refused as refused:
            raise Refused(str(refused).replace(_option_of(column), f"--entitlements {name}"))
    return granted


def granted_columns(granted) -> dict:
    """What an invitation granted (``granted``: {column: value}, AccountInvitation.limits) as the columns of the
    account its acceptance makes, given to that account's constructor (User(..., **granted_columns(inv.limits))): set
    as the account is made, never written onto an account that exists. Only the three limits, each a whole number, and
    the two extras, each true or false; anything else it holds is left out."""
    if not isinstance(granted, dict):
        return {}
    limits = {column: granted[column] for column in COLUMNS
              if isinstance(granted.get(column), int) and not isinstance(granted.get(column), bool)}
    extras = {column: granted[column] for column in ENTITLEMENT_COLUMNS if isinstance(granted.get(column), bool)}
    return {**limits, **extras}


def admin_entitlement(value, name: str) -> Optional[bool]:
    """An administrator's ``zero_knowledge_entitled`` or ``public_links_entitled`` (PATCH /users/{id}) -> what the
    column holds: true or false, or null (also "", "inherit" or "default") for the deployment's default (NULL)."""
    if value is None or _is_default(value):
        return None
    if isinstance(value, bool):
        return value
    raise Refused(f"{name} must be true, false or null (the deployment's default).")


def admin_vaults(value) -> Optional[int]:
    """An administrator's ``vault_limit`` (PATCH /users/{id}) -> what users.vault_limit holds: null, "", "inherit" or
    "default" for the deployment's (NULL); "unlimited" for no limit (-1); a whole number from 0 to MAX_VAULTS."""
    if value is None or _is_default(value):
        return None
    if isinstance(value, str) and value.strip().lower() in ("unlimited", "none"):
        return UNLIMITED
    if isinstance(value, bool) or isinstance(value, float) and not value.is_integer():
        raise Refused("vault_limit must be a whole number, 'inherit' or 'unlimited'.")
    try:
        n = int(value if not isinstance(value, str) else value.strip())
    except (TypeError, ValueError):
        raise Refused("vault_limit must be a whole number, 'inherit' or 'unlimited'.")
    if not 0 <= n <= MAX_VAULTS:
        raise Refused(f"vault_limit must be from 0 to {MAX_VAULTS}, 'inherit' or 'unlimited'.")
    return n


def admin_file_size(value, *, ceiling_mb) -> Optional[int]:
    """An administrator's ``file_size_limit_mb`` (PATCH /users/{id}) -> what users.file_size_limit_bytes holds: null,
    "", "inherit" or "default" for the deployment's (NULL); a whole number of MB from MIN_FILE_SIZE_MB to
    MAX_FILE_SIZE_MB, in bytes. There is no "unlimited": MAX_FILE_SIZE_MB is the most any file may be."""
    if value is None or _is_default(value):
        return None
    ceiling = max(0, int(ceiling_mb or 0))
    words = (f"file_size_limit_mb must be a whole number of MB from {MIN_FILE_SIZE_MB} to {ceiling} "
             f"(MAX_FILE_SIZE_MB), or 'inherit'.")
    if isinstance(value, bool) or isinstance(value, float) and not value.is_integer():
        raise Refused(words)
    try:
        n = int(value if not isinstance(value, str) else value.strip())
    except (TypeError, ValueError):
        raise Refused(words)
    if not MIN_FILE_SIZE_MB <= n <= ceiling:
        raise Refused(words)
    return n * MIB


# --------------------------------------------------------------------------- the deployment's defaults

def _settings():
    from app.core.config import settings
    return settings


def ceiling_bytes(settings=None) -> int:
    """MAX_FILE_SIZE_MB, in bytes: no file is ever larger."""
    settings = settings if settings is not None else _settings()
    return max(0, int(getattr(settings, "max_file_size_mb", 0) or 0)) * MIB


def stored_settings(db) -> dict:
    """The general settings store (``system_settings`` 'global'), read from ``db``; empty when never saved. Read once
    per transaction (app/core/settings_store.py)."""
    from app.core import settings_store
    return settings_store.global_settings(db)


def key_locked(key: str) -> bool:
    """Whether the deployment locked the default ``key``: SETTINGS_LOCKED_KEYS names it or the group (``*`` does
    not cover them: they are listed with by_star=False)."""
    from app.core import settings_registry
    return settings_registry.listed_locked(key)


def default_entitled(raw) -> bool:
    """A per-person default of an extra (ENTITLEMENT_KEYS) as stored: on unless saved as false, so a deployment that
    never saved one behaves as before."""
    return raw is not False


def defaults(blob) -> dict:
    """The deployment's defaults, raw, from the stored settings ``blob``: ``storage`` (GB, as storage_limit reads
    it), ``vaults`` (as default_vaults reads it), ``file_size_bytes``, ``stored_counted`` (STORED_KEY: True only
    when stored as true), and by column the two extras' (``zero_knowledge_entitled``, ``public_links_entitled``: True
    unless stored as false). Each is the value saved, else the shipped default, locked or not: a lock refuses a change
    (in_force_unchanged), it never sets a saved value aside."""
    from app.core import deployment_profile
    blob = deployment_profile.overlay(blob if isinstance(blob, dict) else {})   # the personal profile's, under it
    return {"storage": blob.get(STORAGE_KEY, DEFAULT_STORAGE_GB), "vaults": blob.get(VAULTS_KEY, DEFAULT_VAULTS),
            "file_size_bytes": default_file_size(ceiling_bytes(), blob.get(FILE_SIZE_KEY)),
            "stored_counted": blob.get(STORED_KEY) is True,
            **{column: default_entitled(blob.get(key)) for column, key in ENTITLEMENT_DEFAULTS.items()}}


def in_force(key: str, value):
    """What ``value`` of the default ``key`` means in force, so that two spellings of one value compare equal: the
    storage in bytes (None: no limit), the vault count (None: no limit), the file size in bytes, the switch. None for
    ``value`` (absent, or cleared) is the shipped default."""
    if key == STORAGE_KEY:
        return storage_quota.quota_setting_bytes(DEFAULT_STORAGE_GB if value is None else value)
    if key == VAULTS_KEY:
        return default_vaults(value)
    if key == FILE_SIZE_KEY:
        return default_file_size(ceiling_bytes(), value)
    if key == STORED_KEY:
        return value is True
    if key in ENTITLEMENT_KEYS:
        return default_entitled(value)
    raise KeyError(key)


def in_force_unchanged(key: str, value, blob) -> bool:
    """Whether saving ``value`` for the default ``key`` leaves the value in force (from the stored settings ``blob``)
    as it is: what a locked key takes (the Settings pages send each field back as they show it: an empty file size is
    0, an unset quota its default), and refuses otherwise."""
    from app.core import deployment_profile
    blob = deployment_profile.overlay(blob if isinstance(blob, dict) else {})   # under the personal profile, its value
    return in_force(key, value) == in_force(key, blob.get(key))


def deployment_file_size(db=None, blob=None) -> int:
    """The deployment's file size for everyone, in bytes (from ``blob``, or read from ``db``)."""
    return defaults(blob if blob is not None else stored_settings(db))["file_size_bytes"]


def largest_own_file_size(db) -> int:
    """The largest file size a person was given of their own, within MAX_FILE_SIZE_MB, in bytes (0: nobody has one):
    what the multipart body limit must let through beside the deployment's (app/core/body_limit.py)."""
    from sqlalchemy import func
    from app.core.models import User
    top = db.query(func.max(User.file_size_limit_bytes)).scalar()
    return min(int(top or 0), ceiling_bytes())


# --------------------------------------------------------------------------- a person's limits

def exempt_where_they_sign_in(user) -> bool:
    """Whether a full administrator's exemption from the storage limit and the vault count applies to ``user`` where
    the account signs in: it holds the administrator role and the deployment serves the administration at its web
    address (ADMIN_SURFACE=combined). Decided by the deployment, never by the process asking (the host command serves
    the admin surface)."""
    from app.core import surfaces
    from app.core.admin_power import holds_admin_role
    return holds_admin_role(user) and surfaces.deployment_mode() == surfaces.COMBINED


def _request_exempt(user) -> bool:
    from app.core.admin_power import acts_as_interactive_admin
    return acts_as_interactive_admin(user)


def effective_limits(db, user, *, exempt: Optional[bool] = None, blob: Optional[dict] = None) -> Limits:
    """``user``'s limits in force: their own value, else the deployment's default, the file size never above
    MAX_FILE_SIZE_MB. ``exempt`` (a full administrator's exemption from storage and the vault count): by default the
    request's (acts_as_interactive_admin), as at a vault's create. Reads the stored settings from ``db`` unless
    ``blob`` is given."""
    d = defaults(blob if blob is not None else stored_settings(db))
    exempt = _request_exempt(user) if exempt is None else bool(exempt)
    file_size = file_size_limit(getattr(user, "file_size_limit_bytes", None), ceiling_bytes(), d["file_size_bytes"])
    if exempt:
        return Limits(None, None, file_size, True, d["stored_counted"])
    return Limits(storage_limit(getattr(user, "storage_quota_bytes", None), d["storage"]),
                  vaults_limit(getattr(user, "vault_limit", None), d["vaults"]), file_size, False,
                  d["stored_counted"])


# --------------------------------------------------------------------------- a person's extras

def entitled(db, user, column: str, *, blob: Optional[dict] = None) -> bool:
    """Whether ``user`` is entitled to the extra kept in ``column`` (ZERO_KNOWLEDGE, PUBLIC_LINKS): their own value,
    else the deployment's per-person default (from ``blob``, else read from ``db`` only then). The one answer every
    check asks, after the deployment's own switches; it says nothing of whether the deployment offers the extra."""
    if column not in ENTITLEMENT_COLUMNS:
        raise KeyError(column)
    own = getattr(user, column, None)
    if own is not None:
        return bool(own)
    return defaults(blob if blob is not None else stored_settings(db))[column]


def zero_knowledge_offered(blob) -> bool:
    """Whether the deployment lets zero-knowledge vaults be made at all, for everyone (the cap aside): its plan, the
    administrators' switch and the allowed vault types, from the stored settings ``blob``, as GET /zk-enabled's
    deployment-wide answer and the host's zk-status read them (app/core/zero_knowledge_rules.py)."""
    from app.core import zero_knowledge_rules as zk_rules
    from app.core.config import settings
    allowed = zk_rules.allowed_types(settings.plan_allowed_vault_types, VAULT_TYPES)
    return zk_rules.in_effect(blob if isinstance(blob, dict) else {}, allowed)


def public_links_offered(blob) -> bool:
    """Whether the deployment offers any kind of public link: note links, file and folder links, or upload links
    (each its own switch, app/core/note_link_policy.py and receiver_policy.py)."""
    from app.core import note_link_policy, receiver_policy
    blob = blob if isinstance(blob, dict) else {}
    return (note_link_policy.public_note_links_enabled(blob) or note_link_policy.public_file_links_enabled(blob)
            or receiver_policy.public_receivers_enabled(blob))


def entitlements(db, user, *, blob: Optional[dict] = None) -> dict:
    """``user``'s extras as the answers give them: ``entitlements`` in force (the deployment offers it and the person
    is entitled), ``entitled`` (the person's own value, else the deployment's default, whether or not the deployment
    offers it), each {zero_knowledge, public_links}."""
    blob = blob if blob is not None else stored_settings(db)
    mine = {ENTITLEMENT_ANSWER_KEYS[c]: entitled(db, user, c, blob=blob) for c in ENTITLEMENT_COLUMNS}
    offered = {"zero_knowledge": zero_knowledge_offered(blob), "public_links": public_links_offered(blob)}
    return {"entitlements": {k: bool(mine[k] and offered[k]) for k in mine}, "entitled": mine}


def drop_vaults_counted() -> bool:
    """Whether an upload link's drop vault (the vault a ``receivers`` row wraps, one to one, for its life) counts
    toward its owner's vault count, and its create asks the count as any vault's does. Under the personal profile it
    does not, while its link is live or after it ends: what the link receives counts toward the storage limit, which
    stored bytes count there (deployment_profile, STORED pinned on), and its size sets nothing aside from it
    (unreserved); once the link has ended and nothing is left in its vault, the vault is deleted with the link
    (app/core/emptied_link_vaults.py). The link's create there is refused only to a person already past the count.
    Elsewhere it counts, as any vault the person owns."""
    from app.core import deployment_profile
    return not deployment_profile.is_personal()


def live_link(now=None) -> tuple:
    """The conditions on ``receivers`` of an upload link that is live: not revoked, not expired, not used up. A paused
    link is live: it keeps its vault and its size. The links the cap on active links counts
    (api_server._receiver_active_count); a link that is not live has ended, and its vault is deleted once nothing is
    left in it, where what links receive is kept after they end (app/core/emptied_link_vaults.py). ``now``: naive
    UTC, as the rows keep it (default the current time)."""
    from datetime import datetime
    from sqlalchemy import or_
    from app.core.models import Receiver
    now = now or datetime.utcnow()
    return (Receiver.revoked.is_(False), or_(Receiver.expires_at.is_(None), Receiver.expires_at > now),
            or_(Receiver.max_uploads.is_(None), Receiver.upload_count < Receiver.max_uploads))


def main_vault_counted() -> bool:
    """Whether a person's main vault (app/core/default_vault.py) counts toward their vault count. Under the personal
    profile it does: there the main vault is the person's one vault (made for them, or the one vault they had, taken
    as it: default_vault.ensure), so they never hold a main vault beside a vault of their own unless their limit
    allows two. Elsewhere it does not: it is the one vault the system gives everybody, beside what they may own."""
    return not drop_vaults_counted()


def owned_vaults(db, owner_id) -> int:
    """How many active vaults ``owner_id`` owns that count toward their vault count: every one but their main
    vault (app/core/default_vault.py), the one the system gives everybody; under the personal profile, where the main
    vault is the person's one vault and counts (main_vault_counted), every one but the drop vaults of their upload
    links (drop_vaults_counted), whether the link is live or has ended. So every vault counted is one the Vaults page
    lists (it leaves out a link's vault: Upload links opens it), and a refusal of the count never asks the person to
    delete a vault they cannot see there. The cap on active links bounds the live links, and an ended link's vault
    goes once nothing is left in it (app/core/emptied_link_vaults.py). A link's vault and its row are written in one
    transaction, so no drop vault stands without the row that leaves it out."""
    from sqlalchemy import exists, select
    from app.core.models import DefaultVault, Receiver, Vault
    query = db.query(Vault).filter(Vault.owner_id == owner_id, Vault.is_active == True)  # noqa: E712
    if main_vault_counted():
        query = query.filter(~exists().where(Receiver.vault_id == Vault.id))
    else:
        query = query.filter(~Vault.id.in_(select(DefaultVault.vault_id)))
    return query.count()


def unreserved(db) -> bool:
    """Whether a person's main vault (app/core/default_vault.py) and the vaults of their upload links set nothing
    aside from the person's storage. Where the storage limit counts what the vaults a person owns store (STORED_KEY,
    read from ``db``; the personal profile pins it on) they do not: what those vaults hold is what they spend, and
    setting their size aside as well would spend it twice (a main vault sized to the whole 1 GB left no room for any
    link). Their size limit is the person's storage limit (a link's vault: the link's own total, never above it). The
    owner's grant on them stays in the ledger, since a vault's size limit is the sum of its grants everywhere, and
    allocated leaves it out of what the person allocated. What the person gives other people's vaults counts as
    before. Elsewhere every grant counts, as it always did: with stored bytes not counted, what a person allocates is
    the only bound on what they store."""
    return defaults(stored_settings(db))["stored_counted"]


def unreserved_clause(owner_id):
    """The grants of ``owner_id`` that allocated leaves out when unreserved: theirs on a vault they own that is their
    main vault or an upload link's vault. A condition on Vault and VaultStorageGrant, joined."""
    from sqlalchemy import and_, exists, or_, select
    from app.core.models import DefaultVault, Receiver, Vault, VaultStorageGrant
    return and_(Vault.owner_id == owner_id, VaultStorageGrant.user_id == owner_id,
                or_(Vault.id.in_(select(DefaultVault.vault_id)), exists().where(Receiver.vault_id == Vault.id)))


def allocated(db, user_id, exclude_vault_id=None) -> int:
    """What ``user_id`` allocated: their storage grants across active vaults, other people's included, but for
    their own on a vault that sets nothing aside (unreserved). ``exclude_vault_id``: one vault left out, so resizing
    it does not count its own allocation against the person changing it."""
    from sqlalchemy import func
    from app.core.models import Vault, VaultStorageGrant
    query = (db.query(func.coalesce(func.sum(VaultStorageGrant.granted_bytes), 0))
             .join(Vault, Vault.id == VaultStorageGrant.vault_id)
             .filter(VaultStorageGrant.user_id == user_id, Vault.is_active == True))  # noqa: E712
    if exclude_vault_id is not None:
        query = query.filter(VaultStorageGrant.vault_id != exclude_vault_id)
    if unreserved(db):
        query = query.filter(~unreserved_clause(user_id))
    return int(query.scalar() or 0)


def owned_room(db, owner_id) -> tuple:
    """(what the active vaults ``owner_id`` owns store, what other people gave those vaults), in two indexed sums
    over the owner's vaults (vaults.owner_id, vault_storage_grants.vault_id). Under the personal profile the owner's
    calendar counts as stored too (app/core/calendar.py, space_used): their account has one space for all it keeps."""
    from sqlalchemy import func
    from app.core import calendar, deployment_profile
    from app.core.models import Vault, VaultStorageGrant
    stored = db.query(func.coalesce(func.sum(Vault.total_size_bytes), 0)).filter(
        Vault.owner_id == owner_id, Vault.is_active == True).scalar()  # noqa: E712
    given = (db.query(func.coalesce(func.sum(VaultStorageGrant.granted_bytes), 0))
             .join(Vault, Vault.id == VaultStorageGrant.vault_id)
             .filter(Vault.owner_id == owner_id, Vault.is_active == True,  # noqa: E712
                     VaultStorageGrant.user_id != owner_id).scalar())
    keeps = calendar.space_used(db, owner_id) if deployment_profile.is_personal() else 0
    return int(stored or 0) + keeps, int(given or 0)


def use(db, user) -> dict:
    """What ``user`` uses: ``storage_bytes`` (what they allocated, what the storage limit spends), ``vaults`` (the
    active vaults they own that count toward the vault count: owned_vaults) and ``stored_bytes`` (what the active
    vaults they own store, drop vaults included)."""
    stored, _given = owned_room(db, user.id)
    return {"storage_bytes": allocated(db, user.id), "vaults": owned_vaults(db, user.id), "stored_bytes": stored}


def own_values(user) -> dict:
    """``user``'s own values as the host command answers them: null for the deployment's default; for a limit
    "unlimited" or the number (bytes, vaults), for an extra true or false."""
    def said(value):
        if value is None:
            return None
        return "unlimited" if int(value) < 0 else int(value)

    def extra(value):
        return None if value is None else bool(value)
    return {"storage_bytes": said(getattr(user, "storage_quota_bytes", None)),
            "vaults": said(getattr(user, "vault_limit", None)),
            "file_size_bytes": said(getattr(user, "file_size_limit_bytes", None)),
            **{ENTITLEMENT_ANSWER_KEYS[c]: extra(getattr(user, c, None)) for c in ENTITLEMENT_COLUMNS}}


def answer(db, user, *, exempt: Optional[bool] = None) -> dict:
    """The answer for ``user``'s limits and extras, the host command's (limits, set-limits, set-entitlements) and the
    account's plan (GET /account/plan, GET /users/{id}/plan): ``limits`` in force where the account signs in,
    ``use``, ``own`` (the person's own values; null follows the deployment's default), ``stored_bytes_counted``:
    whether the storage limit bounds ``use.stored_bytes`` too (STORED_KEY), so whether a limit below it stops new
    uploads, and the extras (entitlements): ``entitlements`` in force and ``entitled``. One read of the settings.

    ``exempt``: the administrator's exemption from the storage limit and the vault count to answer with, when not the
    account's where it signs in (exempt_where_they_sign_in). The person's own plan passes the request's
    (acts_as_interactive_admin), the one a vault's create and resize hold them to: on a combined deployment an
    administrator signed in from outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS is held to the limits, and on
    the admin surface of an on-demand deployment one is not. What the vaults store is held by the account's exemption
    whatever the request (api_server._refuse_over_owner_storage), so ``stored_bytes_counted`` is false where the
    limits answered are in force and the account's exemption leaves what its vaults store unbounded.

    Where ``exempt`` is not the account's own, the limits answered are not the one what the vaults store is held to,
    so the answer says that one too, after ``stored_bytes_counted``: ``stored_bytes_limit``, the bytes the vaults the
    account owns may store (null: nothing bounds it), the bound api_server._refuse_over_owner_storage applies. On the
    admin surface of an on-demand deployment, with stored bytes counted, an administrator makes vaults there with no
    storage limit, yet their uploads stop at their storage limit. Elsewhere the answer is as it was, without it."""
    blob = stored_settings(db)
    signs_in = exempt_where_they_sign_in(user)
    told = signs_in if exempt is None else bool(exempt)
    limits = effective_limits(db, user, exempt=told, blob=blob)
    counted = limits.stored_counted and (limits.exempt or not signs_in)
    out = {"limits": {"storage_bytes": limits.storage_bytes, "vaults": limits.vaults,
                      "file_size_bytes": limits.file_size_bytes},
           "exempt": limits.exempt, "use": use(db, user), "own": own_values(user),
           "stored_bytes_counted": counted}
    if told != signs_in:
        out["stored_bytes_limit"] = effective_limits(db, user, exempt=signs_in, blob=blob).stored_limit
    out.update(entitlements(db, user, blob=blob))
    return out


def plan_of(db, user, *, exempt: Optional[bool] = None) -> dict:
    """The account's plan: who (``account``) and answer's fields. What the host command's limits answers, and the
    administrators' GET /users/{id}/plan, so the two never disagree. The person's own GET /account/plan passes
    ``exempt``, the request's exemption (answer): for anyone but an administrator it is the same answer."""
    return {"account": user.username, **answer(db, user, exempt=exempt)}


# --------------------------------------------------------------------------- the turns

def _on_postgres(db) -> bool:
    try:
        bind = db.get_bind()
    except Exception:  # noqa: BLE001 -- a stand-in session
        return False
    return bind is not None and getattr(getattr(bind, "dialect", None), "name", "") == "postgresql"


def take_vault_turn(db, owner_id) -> None:
    """``owner_id``'s turn at the vaults they own and the storage they allocate, held until ``db``'s transaction ends:
    a vault's create counts the vaults and asks the allocation budget, then inserts the vault and its grant, under it;
    a resize or a funding asks the budget and writes the grant under it. So a second one meanwhile counts the first.
    Taken before any vault's row is locked. PostgreSQL only (an advisory lock, its wait bounded by the connection's
    lock_timeout); elsewhere nothing."""
    if _on_postgres(db):
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": VAULTS_LOCK, "k": str(owner_id)})
        from app.core import settings_store
        settings_store.forget(db)


def take_zero_knowledge_turn(db) -> None:
    """The deployment's turn at its zero-knowledge vaults, held until ``db``'s transaction ends: a zero-knowledge
    vault's create counts them again under it, last before the vault is added (app/api/api_server.py,
    _create_in_turn), so a second one meanwhile, by anyone, counts the first. Taken after the owner's turn at the
    vaults they own. PostgreSQL only (an advisory lock, its wait bounded by the connection's lock_timeout, or by the
    shorter wait the create route sets: app/api/api_server.py _recheck_zk_vault_cap, where a wait that ran out is
    answered busy); elsewhere nothing."""
    if _on_postgres(db):
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"),
                   {"c": ZERO_KNOWLEDGE_LOCK[0], "k": ZERO_KNOWLEDGE_LOCK[1]})
        from app.core import settings_store
        settings_store.forget(db)


def take_stored_turn(db, owner_id) -> None:
    """``owner_id``'s turn at what the vaults they own store, held until ``db``'s transaction ends: a file's row is
    written under it, after the owner's stored bytes are read (app/services/vault_service.py, take_storage_turn).
    PostgreSQL only; elsewhere nothing."""
    if _on_postgres(db):
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": STORED_LOCK, "k": str(owner_id)})
        from app.core import settings_store
        settings_store.forget(db)


def take_open_uploads_turn(db, whose_id) -> None:
    """The turn at the uploads that are open for ``whose_id`` (a person, or an upload link): see _take_count_turn."""
    _take_count_turn(db, OPEN_UPLOADS_LOCK, whose_id)


def take_public_links_turn(db, owner_id) -> None:
    """The turn at the public links of ``owner_id``, note and file links together: see _take_count_turn."""
    _take_count_turn(db, PUBLIC_LINKS_LOCK, owner_id)


def take_devices_turn(db, owner_id) -> None:
    """The turn at the devices ``owner_id`` registered: see _take_count_turn."""
    _take_count_turn(db, DEVICES_LOCK, owner_id)


def _take_count_turn(db, lock, whose_id) -> None:
    """A turn held until ``db``'s transaction ends: what ``whose_id`` has is counted under it before one more is
    written, so a second one meanwhile counts the first. Taken before any row is locked. PostgreSQL only; elsewhere
    nothing."""
    if _on_postgres(db):
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": lock, "k": str(whose_id)})
        from app.core import settings_store
        settings_store.forget(db)


def recheck_vault_count(db, owner, limits, *, past: bool = False) -> Optional[str]:
    """In a create's transaction, just before its vault is added: take the owner's turn (always: the allocation
    budget is asked under it next) and count again. The refusal when the owner is at their vault count (``db`` rolled
    back, the turn let go), else None. ``limits``: the owner's Limits, or a callable that works them out, called
    once the turn is taken, so a default saved while the create waited for it is the one that holds. ``past``: refused
    only when the owner is past the count (more vaults counted than it), not at it: an upload link's drop vault under
    the personal profile, which does not count (drop_vaults_counted)."""
    take_vault_turn(db, owner.id)
    if callable(limits):
        limits = limits()
    if limits.vaults is None:
        return None
    owned = owned_vaults(db, owner.id)
    if (owned > limits.vaults) if past else (owned >= limits.vaults):
        db.rollback()
        return vaults_refusal(limits.vaults, owned, own_value=getattr(owner, "vault_limit", None) is not None,
                              actor=owner)
    return None


def recheck_entitled(db, owner, column: str) -> bool:
    """In a create's transaction, under the owner's turn (taken before, by recheck_vault_count): whether ``owner`` is
    still entitled to the extra kept in ``column``, read from the database now, not from the row the request loaded
    (as ``entitled`` reads it). A change of a person's extras takes the same turn before it is written
    (take_vault_turn: host_accounts.set_entitlements, PATCH /users/{id}), so one answered before this read is seen
    here, and one after it waits for this create's commit."""
    from app.core.models import User
    if column not in ENTITLEMENT_COLUMNS:
        raise KeyError(column)
    from app.core import settings_store
    own = db.query(getattr(User, column)).filter(User.id == owner.id).scalar()
    if own is not None:
        return bool(own)
    return defaults(settings_store.fresh_global_settings(db))[column]


# --------------------------------------------------------------------------- the settings registry

def _register() -> None:
    from app.core import settings_registry as registry
    # No .env line sets any of them, and * does not lock them (by_star=False): SETTINGS_LOCKED_KEYS locks them only by
    # the group's name or a key's, and a locked one keeps the value it holds (saved, else shipped) and refuses a change.
    entries = (
        (STORAGE_KEY, registry.ESSENTIAL, "0.6.0", "storage", "Default per-account storage quota",
         "How much storage one account may allocate to vaults, unless it is given its own."),
        (VAULTS_KEY, registry.ADVANCED, "0.24.0", "storage", "Maximum vaults per user",
         "The most vaults one account may own, unless it is given its own number."),
        (FILE_SIZE_KEY, registry.ESSENTIAL, "0.6.0", "general", "Max file size",
         "The largest file one account's vaults take, unless the account is given its own, never above "
         "MAX_FILE_SIZE_MB."),
        # The setting that makes a lowered storage quota stop new uploads, not only new allocation. Saved through
        # PUT /settings as true or false; the Settings pages do not draw it yet (they list it when it is locked).
        (STORED_KEY, registry.ADVANCED, "0.37.0", "storage", "Storage quota counts what is stored",
         "On: an account's storage quota bounds what the vaults it owns store too, whoever adds the files, so a quota "
         "lowered below what it allocated stops new uploads into its vaults; everything stored stays readable. Off "
         "(the default): the quota bounds what it allocates to vaults only."),
        # The extras each account gets unless it is given its own (users.zero_knowledge_entitled and
        # public_links_entitled). Saved through PUT /settings as true or false; the pages do not draw them yet.
        (ZK_DEFAULT_KEY, registry.ADVANCED, "0.37.0", "sftp", "Accounts may make zero-knowledge vaults",
         "On (the default): an account may make zero-knowledge vaults, where the deployment offers them, unless it "
         "is given its own answer. Off: only the accounts given it may; the others make standard vaults, and keep "
         "the zero-knowledge vaults they have."),
        (LINKS_DEFAULT_KEY, registry.ADVANCED, "0.37.0", "notelinks", "Accounts may publish public links",
         "On (the default): an account may make note, file and upload links, where the deployment offers them, "
         "unless it is given its own answer. Off: only the accounts given it may; the links of the others stop "
         "answering, and answer again when they are given it."),
    )
    for key, level, since, page, label, help_ in entries:
        if key not in registry._LISTED:
            registry.register_listed(key, group=GROUP, level=level, since=since, page=page, label=label,
                                     help=help_ + " Locked only by naming person_limits or this key in "
                                     "SETTINGS_LOCKED_KEYS (not by *), and then kept as it is.", by_star=False)


_register()
