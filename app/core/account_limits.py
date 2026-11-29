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
  pass it together.
- ``file_size_limit_bytes``: NULL follows the deployment's file size (MAX_FILE_SIZE_MB, lowered by
  ``max_file_size``, MB), N bytes, never above MAX_FILE_SIZE_MB. The vault owner's applies to every file stored in
  their vaults, whoever sends it.

Lowering any of them keeps what exists, readable: only what is new is refused, in a sentence that says which limit
and how much is used.

The deployment's defaults are the three settings of the general settings store named above, listed in the settings
registry as the group ``person_limits`` (register_listed, below) with the switch ``storage_counts_stored_bytes``.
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
so every administrator would be exempt in its answers. Nobody is exempt from the file size, as before.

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
GROUP_KEYS = KEYS + (STORED_KEY,)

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

# What the host command's options are called, by column.
OPTIONS = {"storage_quota_bytes": "--storage-gb", "vault_limit": "--vaults", "file_size_limit_bytes": "--file-size-mb"}
COLUMNS = tuple(OPTIONS)
# What ``invite --entitlements`` names each limit, by column (NAME=N, comma-separated).
ENTITLEMENTS = {"storage-gb": "storage_quota_bytes", "vaults": "vault_limit", "file-size-mb": "file_size_limit_bytes"}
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


def vaults_refusal(cap: int, owned: int, *, own_value: bool) -> str:
    """The refusal of a vault past the vault count. The deployment's default keeps the words it always had."""
    if not own_value:
        return (f"You have reached the maximum of {cap} vault(s) per account. "
                f"Delete a vault or ask an administrator to raise the limit.")
    return f"You have reached your limit of {cap} vault(s): you own {owned}. Delete a vault to make another."


def file_size_refusal(size: int, cap: int, *, own: bool) -> str:
    """The refusal of a file larger than the vault owner's file size: ``own`` when the sender owns the vault."""
    if own:
        return f"This file ({size_words(size)}) is larger than your limit of {size_words(cap)} per file."
    return (f"This file ({size_words(size)}) is larger than the {size_words(cap)} per file the owner of this vault "
            f"may store.")


def storage_refusal(stored: int, room: int, size: int, *, own: bool) -> str:
    """The refusal of a file the vaults of its vault's owner have no room for under the owner's storage limit
    (``room``: the limit and what others gave those vaults). The files stored stay; nothing is said of the owner's
    numbers to anyone but the owner."""
    if own:
        return (f"Your storage limit leaves room for {size_words(room)} in your vaults, and they store "
                f"{size_words(stored)} already, so this file ({size_words(size)}) does not fit. Everything stored "
                f"stays as it is; delete files to make room.")
    return ("The owner of this vault has used the storage their limit allows, so nothing more can be added to it. "
            "Everything stored stays as it is.")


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


ENTITLEMENTS_USAGE = "--entitlements storage-gb=N,vaults=N,file-size-mb=N (any of them)"


def parse_entitlements(values, *, max_storage_gb, ceiling_mb) -> dict:
    """``invite --entitlements`` -> the limits the invitation grants, {column: value}: NAME=N items, comma- or
    space-separated, each name at most once, from storage-gb (GB), vaults and file-size-mb (MB), read as set-limits
    reads them. A name this release does not grant, a value that is not one, or no item at all is refused (Refused)
    in a sentence."""
    items = [part.strip() for value in (values or []) for part in str(value).replace(",", " ").split() if part.strip()]
    if not items:
        raise Refused(f"Name what the invitation grants: {ENTITLEMENTS_USAGE}.")
    granted = {}
    for item in items:
        name, sep, value = item.partition("=")
        name = name.strip().lower()
        if name not in ENTITLEMENTS:
            raise Refused(f"--entitlements does not grant {name!r}: this release grants storage-gb, vaults and "
                          f"file-size-mb, written {ENTITLEMENTS_USAGE}.")
        if not sep or not value.strip():
            raise Refused(f"--entitlements {name} needs a value: {name}=N.")
        column = ENTITLEMENTS[name]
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
            else:
                granted[column] = host_file_size(value, ceiling_mb=ceiling_mb)
        except Refused as refused:
            raise Refused(str(refused).replace(OPTIONS[column], f"--entitlements {name}"))
    return granted


def granted_columns(granted) -> dict:
    """The limits an invitation granted (``granted``: {column: value}, AccountInvitation.limits) as the columns of the
    account its acceptance makes, given to that account's constructor (User(..., **granted_columns(inv.limits))): set
    as the account is made, never written onto an account that exists. Only the three limits, each a whole number;
    anything else it holds is left out."""
    if not isinstance(granted, dict):
        return {}
    return {column: granted[column] for column in COLUMNS
            if isinstance(granted.get(column), int) and not isinstance(granted.get(column), bool)}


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
    """The general settings store (``system_settings`` 'global'), read from ``db``; empty when never saved."""
    from app.core.models import SystemSetting
    row = db.query(SystemSetting.value).filter(SystemSetting.key == "global").first()
    return dict(row[0]) if row is not None and isinstance(row[0], dict) else {}


def key_locked(key: str) -> bool:
    """Whether the deployment locked the default ``key``: SETTINGS_LOCKED_KEYS names it or the group (``*`` does
    not cover them: they are listed with by_star=False)."""
    from app.core import settings_registry
    return settings_registry.listed_locked(key)


def defaults(blob) -> dict:
    """The deployment's defaults, raw, from the stored settings ``blob``: ``storage`` (GB, as storage_limit reads
    it), ``vaults`` (as default_vaults reads it), ``file_size_bytes``, and ``stored_counted`` (STORED_KEY: True only
    when stored as true). Each is the value saved, else the shipped default, locked or not: a lock refuses a change
    (in_force_unchanged), it never sets a saved value aside."""
    blob = blob if isinstance(blob, dict) else {}
    return {"storage": blob.get(STORAGE_KEY, DEFAULT_STORAGE_GB), "vaults": blob.get(VAULTS_KEY, DEFAULT_VAULTS),
            "file_size_bytes": default_file_size(ceiling_bytes(), blob.get(FILE_SIZE_KEY)),
            "stored_counted": blob.get(STORED_KEY) is True}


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
    raise KeyError(key)


def in_force_unchanged(key: str, value, blob) -> bool:
    """Whether saving ``value`` for the default ``key`` leaves the value in force (from the stored settings ``blob``)
    as it is: what a locked key takes (the Settings pages send each field back as they show it: an empty file size is
    0, an unset quota its default), and refuses otherwise."""
    blob = blob if isinstance(blob, dict) else {}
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


def owned_vaults(db, owner_id) -> int:
    """How many active vaults ``owner_id`` owns."""
    from app.core.models import Vault
    return db.query(Vault).filter(Vault.owner_id == owner_id, Vault.is_active == True).count()  # noqa: E712


def allocated(db, user_id) -> int:
    """What ``user_id`` allocated: their storage grants across active vaults, other people's included."""
    from sqlalchemy import func
    from app.core.models import Vault, VaultStorageGrant
    return int(db.query(func.coalesce(func.sum(VaultStorageGrant.granted_bytes), 0))
               .join(Vault, Vault.id == VaultStorageGrant.vault_id)
               .filter(VaultStorageGrant.user_id == user_id, Vault.is_active == True).scalar() or 0)  # noqa: E712


def owned_room(db, owner_id) -> tuple:
    """(what the active vaults ``owner_id`` owns store, what other people gave those vaults), in two indexed sums
    over the owner's vaults (vaults.owner_id, vault_storage_grants.vault_id)."""
    from sqlalchemy import func
    from app.core.models import Vault, VaultStorageGrant
    stored = db.query(func.coalesce(func.sum(Vault.total_size_bytes), 0)).filter(
        Vault.owner_id == owner_id, Vault.is_active == True).scalar()  # noqa: E712
    given = (db.query(func.coalesce(func.sum(VaultStorageGrant.granted_bytes), 0))
             .join(Vault, Vault.id == VaultStorageGrant.vault_id)
             .filter(Vault.owner_id == owner_id, Vault.is_active == True,  # noqa: E712
                     VaultStorageGrant.user_id != owner_id).scalar())
    return int(stored or 0), int(given or 0)


def use(db, user) -> dict:
    """What ``user`` uses: ``storage_bytes`` (what they allocated, what the storage limit spends), ``vaults`` (the
    active vaults they own) and ``stored_bytes`` (what those vaults store)."""
    stored, _given = owned_room(db, user.id)
    return {"storage_bytes": allocated(db, user.id), "vaults": owned_vaults(db, user.id), "stored_bytes": stored}


def own_values(user) -> dict:
    """``user``'s own values as the host command answers them: null for the deployment's default, "unlimited", or
    the number (bytes, vaults)."""
    def said(value):
        if value is None:
            return None
        return "unlimited" if int(value) < 0 else int(value)
    return {"storage_bytes": said(getattr(user, "storage_quota_bytes", None)),
            "vaults": said(getattr(user, "vault_limit", None)),
            "file_size_bytes": said(getattr(user, "file_size_limit_bytes", None))}


def answer(db, user) -> dict:
    """The host command's answer for ``user``'s limits (limits, set-limits): ``limits`` in force where the account
    signs in, ``use``, ``own`` (the person's own values; null follows the deployment's default), and
    ``stored_bytes_counted``: whether the storage limit bounds ``use.stored_bytes`` too (STORED_KEY), so whether a
    limit below it stops new uploads."""
    limits = effective_limits(db, user, exempt=exempt_where_they_sign_in(user))
    return {"limits": {"storage_bytes": limits.storage_bytes, "vaults": limits.vaults,
                       "file_size_bytes": limits.file_size_bytes},
            "exempt": limits.exempt, "use": use(db, user), "own": own_values(user),
            "stored_bytes_counted": limits.stored_counted}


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


def take_stored_turn(db, owner_id) -> None:
    """``owner_id``'s turn at what the vaults they own store, held until ``db``'s transaction ends: a file's row is
    written under it, after the owner's stored bytes are read (app/services/vault_service.py, take_storage_turn).
    PostgreSQL only; elsewhere nothing."""
    if _on_postgres(db):
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": STORED_LOCK, "k": str(owner_id)})


def recheck_vault_count(db, owner, limits: Limits) -> Optional[str]:
    """In a create's transaction, just before its vault is added: take the owner's turn (always: the allocation
    budget is asked under it next) and count again. The refusal when the owner is at their vault count (``db`` rolled
    back, the turn let go), else None."""
    take_vault_turn(db, owner.id)
    if limits.vaults is None:
        return None
    owned = owned_vaults(db, owner.id)
    if owned >= limits.vaults:
        db.rollback()
        return vaults_refusal(limits.vaults, owned, own_value=getattr(owner, "vault_limit", None) is not None)
    return None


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
    )
    for key, level, since, page, label, help_ in entries:
        if key not in registry._LISTED:
            registry.register_listed(key, group=GROUP, level=level, since=since, page=page, label=label,
                                     help=help_ + " Locked only by naming person_limits or this key in "
                                     "SETTINGS_LOCKED_KEYS (not by *), and then kept as it is.", by_star=False)


_register()
