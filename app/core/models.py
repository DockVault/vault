"""
Database models for the secure SFTP server.
Implements a comprehensive schema for users, credentials, vaults, files, permissions, and audit logs.
"""
from datetime import datetime, timedelta
from typing import Optional, List
from enum import Enum as PyEnum
import secrets
import sys
import uuid

from sqlalchemy import (
    Column, String, Integer, SmallInteger, Boolean, Date, DateTime, ForeignKey,
    Text, BigInteger, LargeBinary, Enum, Table, JSON, Index, CheckConstraint, UniqueConstraint, text, DDL,
    ForeignKeyConstraint, Computed
)
from sqlalchemy.orm import relationship, declarative_base, backref, deferred
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.engine import Engine as _SaEngine
from sqlalchemy.ext.compiler import compiles

from app.core import key_wrap_algorithms as _kwa
from app.core.addresses import ClientAddress

Base = declarative_base()


@compiles(UUID, "sqlite")
def _uuid_on_sqlite(type_, compiler, **kw):
    """How a UUID column is declared on SQLite, which the tests that run without a stack use.

    SQLite gives a column declared ``UUID`` numeric affinity, so an id whose hex reads as a number
    (only digits, or digits and a single 'e', such as 1e999...) is stored as that number and read
    back as one -- 1e999 is the float inf. CHAR gives the column text affinity, which keeps what was
    written. PostgreSQL, the database a deployment runs on, has a UUID type of its own and is not
    affected."""
    return "CHAR(32)"


class RoleEnum(PyEnum):
    """User role enumeration."""
    ADMIN = "admin"
    USER = "user"
    EXTERNAL = "external"


class PermissionEnum(PyEnum):
    """Permission types enumeration."""
    # User Management
    USER_CREATE = "user.create"
    USER_READ = "user.read"
    USER_UPDATE = "user.update"
    USER_DELETE = "user.delete"
    USER_LIST = "user.list"
    
    # Vault Management
    VAULT_CREATE = "vault.create"
    VAULT_READ = "vault.read"
    VAULT_UPDATE = "vault.update"
    VAULT_DELETE = "vault.delete"
    VAULT_LIST = "vault.list"
    
    # File Operations
    FILE_UPLOAD = "file.upload"
    FILE_DOWNLOAD = "file.download"
    FILE_DELETE = "file.delete"
    FILE_LIST = "file.list"
    
    # Folder Operations
    FOLDER_CREATE = "folder.create"
    FOLDER_DELETE = "folder.delete"
    FOLDER_LIST = "folder.list"
    
    # Temporary Credentials
    TEMP_CRED_CREATE = "temp_cred.create"
    TEMP_CRED_LIST = "temp_cred.list"
    TEMP_CRED_REVOKE = "temp_cred.revoke"
    
    # Dashboard
    DASHBOARD_VIEW = "dashboard.view"
    DASHBOARD_ADMIN = "dashboard.admin"
    
    # Audit Logs
    AUDIT_VIEW = "audit.view"


class VaultPermissionEnum(PyEnum):
    """Vault-specific permissions."""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"


# Association table for user permissions
user_permissions = Table(
    'user_permissions',
    Base.metadata,
    Column('user_id', UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE')),
    Column('permission', String(50), nullable=False),
    Column('granted_at', DateTime, default=datetime.utcnow),
    Column('granted_by', UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
)


# Association table for user <-> organizational group membership.
# Carries a lightweight per-membership role + provenance. Writes are done via
# direct inserts/deletes (see the /groups endpoints) so the User.groups /
# Group.members relationships are declared viewonly.
user_groups = Table(
    'user_groups',
    Base.metadata,
    Column('user_id', UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
    Column('group_id', UUID(as_uuid=True), ForeignKey('groups.id', ondelete='CASCADE'), primary_key=True),
    Column('group_role', String(20), nullable=False, default='member'),  # 'member' | 'manager'
    Column('added_at', DateTime, default=datetime.utcnow),
    Column('added_by', UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
)


# Association table for vault members
vault_members = Table(
    'vault_members',
    Base.metadata,
    Column('vault_id', UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE')),
    Column('user_id', UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE')),
    Column('read_permission', Boolean, default=True),
    Column('write_permission', Boolean, default=False),
    Column('delete_permission', Boolean, default=False),
    # Delegated administration: a member with manage_permission is a vault "Manager"
    # — they can add/remove members and grant/revoke access (the owner keeps
    # destructive/ownership actions: delete vault, rotate keys, change password).
    Column('manage_permission', Boolean, default=False),
    Column('added_at', DateTime, default=datetime.utcnow),
    Column('added_by', UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
    # A member has at most one row per vault: stops a concurrent double-grant from creating divergent
    # duplicate rows (the permission read would otherwise resolve an arbitrary one). Mirrors the
    # composite keys on the sibling association tables (user_groups, vault_group_access, temp-cred access).
    UniqueConstraint('vault_id', 'user_id', name='uq_vault_members_vault_user'),
)


# Association table granting an organizational group access to a vault.
# A user gains the group's permission level on a vault if they belong to any
# group listed here for that vault (in addition to direct vault_members).
vault_group_access = Table(
    'vault_group_access',
    Base.metadata,
    Column('vault_id', UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), primary_key=True),
    Column('group_id', UUID(as_uuid=True), ForeignKey('groups.id', ondelete='CASCADE'), primary_key=True),
    Column('permission', String(10), nullable=False, default='read'),  # 'read' | 'write'
    Column('added_at', DateTime, default=datetime.utcnow),
    Column('added_by', UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
)


# Per-user "starred" vaults — purely a personal view preference.
vault_favorites = Table(
    'vault_favorites',
    Base.metadata,
    Column('user_id', UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
    Column('vault_id', UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), primary_key=True),
    Column('created_at', DateTime, default=datetime.utcnow),
)


# When each user last OPENED each vault, so the list can be ordered by "last viewed by me".
#
# Each person's own. When a vault was last opened by ANYONE is not recorded: nothing needs it, and it told a vault's
# members about each other.
#
# A whole new TABLE rather than a column on vaults, because init_db() only runs create_all(), which
# creates missing tables but never ALTERs existing ones — so a new table migrates onto an
# already-deployed vault for free, whereas a new column would need a hand-written ALTER.
#
# Rows are personal data about one user's activity: every read is filtered to the requesting user,
# and both foreign keys cascade so deleting either the user or the vault takes the history with it.
vault_views = Table(
    'vault_views',
    Base.metadata,
    Column('user_id', UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
    Column('vault_id', UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), primary_key=True),
    Column('viewed_at', DateTime, nullable=False, default=datetime.utcnow),
)


# The word each person put a vault under on their Vaults page ("Finance"); at most one for each person and vault
# (app/core/vault_groups.py). Personal data, read for nobody but the person: both foreign keys cascade, as above.
personal_vault_groups = Table(
    'personal_vault_groups',
    Base.metadata,
    Column('user_id', UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
    Column('vault_id', UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), primary_key=True),
    Column('name', String(40), nullable=False),
)


class User(Base):
    """User model for authentication and authorization."""
    __tablename__ = 'users'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(255), unique=True, nullable=False, index=True)
    # Optional: an account may have no email at all. Uniqueness stays case-insensitive via the
    # lower(email) index built at boot; NULLs are distinct under UNIQUE, so any number of
    # email-less accounts coexist. See app/core/email_identity.py.
    email = Column(String(255), unique=True, nullable=True, index=True)
    password_hash = Column(String(255), nullable=False)
    # The version of the recording levels (app/core/audit_privacy.py) whose notice this account last said it
    # had read; NULL is version 1, what the vault recorded before the levels existed. A newer version shows a
    # banner after sign-in until it is read (app/core/recording_notice.py). Nullable: an older release ignores it.
    privacy_seen_version = Column(Integer, nullable=True)
    role = Column(Enum(RoleEnum), nullable=False, default=RoleEnum.USER)
    # An account made by accepting a secure room's invitation (app/core/rooms.py): it takes no PLAN_MAX_USERS place
    # (the rooms' guest ceilings count it instead) while it stays an account from outside. Nullable: NULL is False.
    room_guest = Column(Boolean, nullable=True, default=False)

    is_active = Column(Boolean, default=True)
    is_locked = Column(Boolean, default=False)
    # When a FAILED-LOGIN auto-lock expires (naive UTC). is_locked True + locked_until in the
    # future = time-boxed lockout (auto-unlocks); is_locked True + locked_until NULL = a
    # permanent ADMIN lock. Bounds the "5 wrong passwords permanently DoS a known account" hole.
    locked_until = Column(DateTime, nullable=True)
    failed_login_attempts = Column(Integer, default=0)
    last_login = Column(DateTime, nullable=True)
    # Set when an administrator (or the host operator) reset this account's second factor while it
    # had one. The next sign-in then takes the user through setting it up again, with their own
    # password, whatever the deployment's second-factor policy; enrolling clears it. Nullable and
    # added by the boot DDL, so an earlier release reads the table without it.
    second_factor_reset_at = Column(DateTime, nullable=True)
    # Passkeys required of this account's role (app/core/webauthn_settings.py): when the requirement first applied
    # to the account (the grace runs from here), and when the server's operator cleared it for this account.
    # Nullable and added by the boot DDL, so an earlier release reads the table without them.
    passkey_required_since = Column(DateTime, nullable=True)
    passkey_requirement_cleared_at = Column(DateTime, nullable=True)
    # When the vault itself confirmed that the address in ``email`` belongs to this account: an administrator or an
    # invitation set it, or the person typed the code sent there (app/core/email_confirmation.py). Cleared by every
    # change of the address (the listener below the models). NULL = never confirmed. Nullable and added by the
    # boot DDL, so an earlier release reads the table without it.
    email_confirmed_at = Column(DateTime, nullable=True)
    # The address that mark was given for, as a digest of it in lower case: the mark counts only while the account
    # holds that address, so an address changed where the listener does not run leaves no confirmation behind.
    email_confirmed_for = Column(String(64), nullable=True)
    # Who gave the account the address it holds now, for the links to choose a password that are mailed there
    # (app/core/unproven_address.py): a digest of the address somebody else gave it; the day the account changed to it
    # itself, and that day again where somebody else may have known its password then; and the address before the first
    # such change (NULL: none, or not known). All NULL: the vault has no record of it.
    email_given_for = Column(String(64), nullable=True)
    email_by_account_at = Column(DateTime, nullable=True)
    email_unproven_at = Column(DateTime, nullable=True)
    email_unproven_before = Column(String(255), nullable=True)
    # An administrator's address that is still to be shown to be theirs: from when no such link is mailed there, and
    # when the page asked them. All but the digest are cleared by every change of the address, as the mark above.
    # Nullable and added at the start, so an earlier release reads the table without them.
    email_waits_from = Column(DateTime, nullable=True)
    email_waits_told_at = Column(DateTime, nullable=True)
    # The account signs in only through its linked identity provider: it has no usable password (the
    # stored hash is of random bytes, never given out) and the password form, SFTP password sign-in and
    # self-service reset refuse it. Set for an account created at its first provider sign-in, or when
    # an administrator or the person chooses it; cleared by a reset the account gets a password with.
    # NULL = false. Nullable and added by the boot DDL, so an earlier release reads the table without it.
    sso_only = Column(Boolean, nullable=True)
    # The revision of the role defaults this account has been given (app/core/api_catalog.py,
    # FunctionalityGroup.default_since). At each start an account that is not an administrator is given
    # the defaults of its role that are newer than this, once, and it is then set to the current
    # revision; creating the account and changing its role set it too. So a default an administrator
    # revoked stays revoked. NULL is what every earlier release left: the defaults of revision 1, which
    # those releases granted again at every start. Nullable and added by the boot DDL, so an earlier
    # release reads the table without it.
    permission_defaults_revision = Column(Integer, nullable=True)
    # When the current password was set by someone other than the person (an administrator, a user who
    # manages users, the server's operator on the host, or the maker of a reset link someone else made),
    # and by which account (NULL for the host operator, or once that account is deleted). The time is NULL when
    # it is the person's own; the account that set the one before stays, and counts for 14 days more
    # (credential_changes.could_sign_in_as). Read when the account is made an administrator and when it approves a
    # held change (app/core/password_origin.py). Nullable and added by the boot DDL, which fills them from the audit
    # log once; an earlier release reads the table without them.
    password_set_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    password_set_by_other_at = Column(DateTime, nullable=True)
    # A digest of the password hash, written when that hash was made from random bytes: nobody, the person
    # included, knows a password for it (app/core/password_origin.py, mark_nobody_knows). It counts only while the
    # hash is that very hash, so whatever sets a password later ends it without knowing of it. Nullable.
    password_nobody_knows = Column(String(64), nullable=True)
    # When a password somebody could type was first replaced on the account by one nobody knows
    # (app/core/password_origin.py, note_it_was_known): the account has had a password, which the rule for
    # accounts made at a first sign-in through a provider asks (app/core/sso_only.py). Nullable.
    had_a_password_at = Column(DateTime, nullable=True)
    # When a password someone else set last stopped being the account's: the person replaced it with their own
    # (app/core/password_origin.py). For 14 days after it a secure room is not handed to the account
    # (app/core/rooms.py), and making it an administrator resets its password. Nullable, no default, added by the boot
    # DDL, which fills it once for the accounts there already; an earlier release reads and writes the table without it.
    password_set_by_other_ended_at = Column(DateTime, nullable=True)
    # Since when somebody else may have known a password of the account, without 14 days of the person's own between
    # (app/core/password_origin.py, known_since): what was added to the account from then on may be somebody else's,
    # and is taken away when it is made an administrator's. It counts only while the columns above say that such a time
    # runs. Nullable and added by the boot DDL, so an earlier release reads the table without it.
    password_known_since = Column(DateTime, nullable=True)

    # How many times the account's sessions were ended as a whole (a new password, a second-factor reset, a
    # sign-out everywhere, a lock or a deactivation). A sign-in notes the count it read with the account, and is
    # written, as a session or as a sign-in held for a further step, only while that count still stands
    # (app/services/sign_in.py, in_the_accounts_turn). Added by the boot DDL with its default, so an earlier
    # release writes its rows without naming it.
    sessions_ended = Column(Integer, nullable=False, default=0, server_default=text('0'))

    # SFTP access controls (per account). sftp_enabled gates ALL direct SFTP login
    # for this user; sftp_password_auth allows password-based SFTP (key auth via
    # user_ssh_keys is allowed whenever sftp_enabled and a key matches). Both default
    # ON to preserve today's behaviour. (Temporary credentials are a separate
    # mechanism and are not gated by these flags.)
    sftp_enabled = Column(Boolean, nullable=False, default=True, server_default='true')
    sftp_password_auth = Column(Boolean, nullable=False, default=True, server_default='true')
    # Whether somebody else turned the switch off, so that the person cannot turn it on (app/core/sftp_switches.py).
    # Added by the boot DDL with their default, so an earlier release writes its rows without naming them.
    sftp_off_by_admin = Column(Boolean, nullable=False, default=False, server_default='false')
    sftp_password_off_by_admin = Column(Boolean, nullable=False, default=False, server_default='false')

    # Per-account storage budget, in bytes, spent by ALLOCATING storage to vaults (see
    # VaultStorageGrant) rather than by storing files. Tri-state: NULL inherits the deployment
    # default (the 'default_user_quota' setting), -1 exempts the account, and any other value
    # >= 0 is an exact budget. Admin-settable per account so one user can be given more (or
    # less) room than the deployment default without moving the default for everyone.
    storage_quota_bytes = Column(BigInteger, nullable=True)
    # Per-account limits beside the storage budget (app/core/account_limits.py). vault_limit: how many vaults the
    # account may own; NULL follows the deployment's 'max_vaults_per_user', -1 no limit, N >= 0 exactly N.
    # file_size_limit_bytes: the largest file the account's vaults take, whoever sends it; NULL follows the
    # deployment's file size, N bytes, never above MAX_FILE_SIZE_MB. Added to existing deployments by the
    # lightweight migrations; a release that does not know them ignores them (the deployment's values apply).
    vault_limit = Column(Integer, nullable=True)
    file_size_limit_bytes = Column(BigInteger, nullable=True)
    # The extras the account may have (app/core/account_limits.py): zero_knowledge_entitled, whether it may make
    # zero-knowledge vaults (those it has stay usable either way); public_links_entitled, whether it may publish
    # note, file and upload links (off, its links stop answering until it is on again). NULL follows the deployment's
    # per-person default (on unless saved off), true or false is the account's own. Added to existing deployments by
    # the lightweight migrations; a release that does not know them ignores them (everyone has both, where the
    # deployment offers them).
    zero_knowledge_entitled = Column(Boolean, nullable=True)
    public_links_entitled = Column(Boolean, nullable=True)
    # The person's own privacy (app/core/contacts.py), set by the person (PUT /account/privacy), never by an
    # administrator and never kept with their display preferences: findable_by, who may find them (anyone, contacts,
    # nobody); reachable_by, who may share with them or invite them (anyone who may find them, or contacts only).
    # NULL follows the deployment's default (default_findable_by, default_reachable_by), and the deployment's policy
    # is their ceiling. Added to existing deployments by the lightweight migrations; a release that does not know them
    # ignores them (anyone finds anyone, as before).
    findable_by = Column(String(16), nullable=True)
    reachable_by = Column(String(16), nullable=True)
    # The run of the administration on demand this account was made for (app/core/admin_run.py): a temporary
    # administrator (app/core/run_admins.py). Set once, when the account is made, and never changed; NULL for every
    # other account. Added to existing deployments by the lightweight migrations, with its index; a release that does
    # not know it ignores it.
    admin_run_id = Column(String(32), nullable=True)
    # Whether others in the chat see when this person is online (app/core/chat_presence.py). NULL: yes.
    chat_show_online = Column(Boolean, nullable=True)
    # Who may add this person to a group chat without asking them first (app/core/group_invites.py): anyone who may
    # message them, contacts, or nobody. NULL: the deployment's default. Set by the person (PUT /account/privacy).
    # Added to existing deployments by the lightweight migrations; a release that does not know it adds them as before.
    group_addable_by = Column(String(16), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    # Who made or invited the account, and who could have signed in as them then: {"requester", "asked_as"}, ids as
    # text (app/core/credential_changes.py, made_as), read for 14 days. NULL: nobody did (it signed up, or the host
    # made it), or an account from before 0.42.0. Nullable and added by the boot DDL, so an earlier release reads and
    # writes the table without it.
    made_as = Column(JSON(none_as_null=True), nullable=True)

    # Relationships
    temporary_credentials = relationship('TemporaryCredential', back_populates='user', cascade='all, delete-orphan')
    active_sessions = relationship('ActiveSession', back_populates='user', cascade='all, delete-orphan')
    ssh_keys = relationship('UserSSHKey', back_populates='user', cascade='all, delete-orphan',
                            foreign_keys='UserSSHKey.user_id')
    vaults_owned = relationship('Vault', back_populates='owner', foreign_keys='Vault.owner_id')
    vaults_accessible = relationship(
        'Vault',
        secondary=vault_members,
        primaryjoin='User.id == vault_members.c.user_id',
        secondaryjoin='Vault.id == vault_members.c.vault_id',
        back_populates='members'
    )
    # Deleting an account leaves its audit rows to the database's ON DELETE SET NULL (passive_deletes): the ORM
    # neither loads every row of the account nor writes them one by one. audit_logs.user_id is neither a stable
    # nor a committed column of the integrity chain, so clearing it changes no seal.
    audit_logs = relationship('AuditLog', back_populates='user', foreign_keys='AuditLog.user_id',
                              passive_deletes=True)
    key_pair = relationship('UserKeyPair', back_populates='user', uselist=False, cascade='all, delete-orphan')
    # Organizational group memberships (read-only view; writes via /groups endpoints)
    groups = relationship(
        'Group',
        secondary=user_groups,
        primaryjoin='User.id == user_groups.c.user_id',
        secondaryjoin='Group.id == user_groups.c.group_id',
        viewonly=True,
        order_by='Group.name',
    )

    __table_args__ = (
        Index('idx_user_username', 'username'),
        # A username in any case, as a sign-in finds one and every new name is judged (app/core/username_identity.py).
        # Not unique: two accounts an earlier release let differ only in case keep their names.
        Index('ix_users_username_lower', text('lower(username)')),
        Index('idx_user_email', 'email'),
        # The active accounts, which the plan's places count (app/core/host_accounts.py, PLACES_INDEXES).
        Index('idx_user_active', 'id', postgresql_where=text('is_active = true'),
              sqlite_where=text('is_active = true')),
        # The temporary administrators, which the close of a run and the sweeper look for (app/core/run_admins.py).
        Index('ix_users_admin_run_id', 'admin_run_id', postgresql_where=text('admin_run_id IS NOT NULL'),
              sqlite_where=text('admin_run_id IS NOT NULL')),
        # The accounts a secure room's invitation made, which the count of the user places takes off
        # (app/core/host_accounts.py places_taken).
        Index('ix_users_room_guest', 'id', postgresql_where=text('room_guest IS true'),
              sqlite_where=text('room_guest IS true')),
    )


class UserSSHKey(Base):
    """An SSH public key authorized for a user's SFTP access.

    Keys attach to the ACCOUNT (not a vault): a key authenticates the user, who
    then sees exactly the vaults their membership/scope already grants — same
    authorization path as password auth. For least-privilege machine access, use a
    dedicated service-account user scoped to the right vaults and put the key there.

    NOTE: this is the SSH *authorized key* store, distinct from UserKeyPair (the ECC
    keypair used for the team-key / zero-knowledge feature).
    """
    __tablename__ = 'user_ssh_keys'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)

    name = Column(String(120), nullable=False)        # human label, e.g. "backup-bot laptop"
    key_type = Column(String(32), nullable=True)       # 'ssh-ed25519', 'ssh-rsa', ...
    public_key = Column(Text, nullable=False)          # full OpenSSH public key line
    fingerprint = Column(String(128), nullable=False)  # SHA256:... (for display + dedup)

    created_at = Column(DateTime, default=datetime.utcnow)
    last_used = Column(DateTime, nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    # Who added the key, by name, as it was when they added it: the person, an administrator, or the
    # server's operator ("operator@host"). Kept when the account that added it is deleted (created_by is
    # then NULL), so the key's owner and the administrators can still see who put it there. Nullable and
    # added by the boot DDL, which fills it for older keys from created_by and the audit log; an earlier
    # release reads the table without it.
    created_by_name = Column(String(255), nullable=True)

    user = relationship('User', back_populates='ssh_keys', foreign_keys=[user_id])

    __table_args__ = (
        Index('idx_ssh_key_user', 'user_id'),
        # A given key may be registered once per user.
        UniqueConstraint('user_id', 'fingerprint', name='uq_user_ssh_fingerprint'),
    )


class Group(Base):
    """Organizational group / department.

    Hierarchical via a self-referential parent (e.g. Engineering -> Backend).
    Purely organizational for now: membership + nesting + filtering/overview.
    Deliberately decoupled from roles and vault access so those can be layered
    on later without reworking the data model.
    """
    __tablename__ = 'groups'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    color = Column(String(20), nullable=True)  # optional accent tag, e.g. 'indigo'
    parent_id = Column(UUID(as_uuid=True), ForeignKey('groups.id', ondelete='SET NULL'), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    # Self-referential hierarchy. Deleting a parent SET NULLs children (they
    # become roots); the API reparents to the grandparent for a cleaner tree.
    parent = relationship('Group', remote_side=[id], backref='children')
    members = relationship(
        'User',
        secondary=user_groups,
        primaryjoin='Group.id == user_groups.c.group_id',
        secondaryjoin='User.id == user_groups.c.user_id',
        viewonly=True,
    )

    __table_args__ = (
        Index('idx_group_parent', 'parent_id'),
        Index('idx_group_name', 'name'),
    )


class TemporaryCredential(Base):
    """Temporary one-time credentials for untrusted environments."""
    __tablename__ = 'temporary_credentials'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    
    temp_username = Column(String(255), unique=True, nullable=False, index=True)
    credential_hash = Column(String(255), nullable=False)  # Bcrypt hash for SFTP authentication
    # NOTE: the removed `encrypted_password` column stored a retrievable copy of the temp password.
    # It has been unused (always NULL) since the password became show-once-at-creation; the boot DDL
    # drops it (ALTER TABLE ... DROP COLUMN IF EXISTS encrypted_password). See docs/upgrade-matrix.json.
    password_shown = Column(Boolean, default=True)  # Tracks if user viewed password at creation
    
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    deactivate_at = Column(DateTime, nullable=False)  # 20 minutes after creation
    
    is_used = Column(Boolean, default=False)
    used_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    # Set by the SFTP connection-close hook (and the reaper backstop) when this credential's
    # connection has FINISHED: the state-derived signal that frees its cap slot. NULL = still holds
    # its slot (active, or in use with a live connection). Never un-set, never flips is_used or
    # is_active -- a spent credential stays spent, and 'used/expired' is distinct from 'deleted'.
    # See app/core/temp_cred_slot.py for the one shared slot predicate both caps use.
    slot_released_at = Column(DateTime, nullable=True)

    # Whether administrator power applied to the session that made this credential (app/core/admin_power.py).
    # False: made where it did not (on the user surface, or by a credential that had none), so a session of
    # this credential has none, on any surface. NULL: made by an earlier release, as before. Nullable and
    # added by the boot DDL.
    minted_with_admin_power = Column(Boolean, nullable=True)

    # Optional creator note explaining why the credential was issued.
    note = Column(String(500), nullable=True)
    # Whether THIS temp credential may itself create further temp credentials.
    can_create_temp_credentials = Column(Boolean, default=False, nullable=False)

    # Least-privilege scope. NULL = legacy credential = unrestricted (inherits the
    # creating user's full access). See app/core/temp_scope.py for the document shape.
    scope = Column(JSON, nullable=True)
    # 'all' -> every vault the creator can reach; 'selected' -> only the vaults in
    # temp_credential_vault_access. Only consulted when scope is non-NULL.
    vault_access_mode = Column(String(10), nullable=False, default='selected')
    # Provenance: which temp credential minted this one (if a temp session did).
    # Powers "a temp account may invalidate only the creds it created".
    created_by_temp_credential_id = Column(
        UUID(as_uuid=True), ForeignKey('temporary_credentials.id', ondelete='SET NULL'), nullable=True)
    # The device that minted this credential (NULL = not a device mint). The primary join key
    # for the device-revocation cascade: revoking a device deactivates every cred with its id.
    # SET NULL keeps the audit row — a device DELETE runs the cascade FIRST (same txn), so SET
    # NULL only ever applies to an already-deactivated cred, never orphaning a live one.
    device_id = Column(
        UUID(as_uuid=True), ForeignKey('devices.id', ondelete='SET NULL'), nullable=True)

    # Relationships
    user = relationship('User', back_populates='temporary_credentials')
    sessions = relationship('ActiveSession', back_populates='temporary_credential')
    
    __table_args__ = (
        Index('idx_temp_cred_username', 'temp_username'),
        Index('idx_temp_cred_expires', 'expires_at'),
        # An account's credentials, and the ones a temporary session made (GET /temp-creds/list), read by index
        # (TEMP_CREDENTIAL_INDEXES below).
        Index('idx_temp_cred_user', 'user_id'),
        Index('idx_temp_cred_made_by', 'created_by_temp_credential_id'),
    )


class TempCredentialVaultAccess(Base):
    """Per-(temp credential, vault) access grant. Mirrors vault_members so the
    creation modal and the (future) in-vault Permissions tab write the same rows.
    Only meaningful when the owning credential's vault_access_mode == 'selected'."""
    __tablename__ = 'temp_credential_vault_access'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    temp_credential_id = Column(
        UUID(as_uuid=True), ForeignKey('temporary_credentials.id', ondelete='CASCADE'), nullable=False)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    # Capability strings this credential holds on THIS vault (subset of the vocab
    # in app/core/temp_scope.py, e.g. ["vault.see_files", "file.download"]).
    vault_caps = Column(JSON, nullable=False, default=list)
    # Optional per-file/folder restriction WITHIN this vault (ID-based). NULL/absent = the WHOLE
    # vault (default, backward compatible). A dict {"files": [file_id, ...], "folders": [folder_id,
    # ...]}: a folders entry means that folder AND its whole subtree, a files entry means exactly
    # that one file. A PROVIDED dict with both lists empty means "no files" (fail closed). IDs are
    # used (not names/paths) so this enforces even for zero-knowledge vaults whose names the server
    # never holds. Matching/normalization live in app/core/id_scope.py; folder ancestry via
    # app/services/vault_service.folder_ancestry.
    scope_ids = Column(JSON, nullable=True)
    # Fingerprint of the vault's password hash captured when this grant was minted (only
    # for password-protected vaults; NULL otherwise). Re-checked on every SFTP access so a
    # later password add/change/rotation voids this credential's standing SFTP proof —
    # keeping SFTP at the web's live two-factor bar rather than a proof frozen at mint.
    vault_password_fingerprint = Column(String(64), nullable=True)
    # --- Temporary passcode: a second server-side access gate on a password-protected STANDARD vault
    # (never on a zero-knowledge vault). An Argon2 verifier that opens the vault in place of the real
    # password for the holder of this credential — scoped, expiring, revocable, rate-limited. NULL =
    # no passcode (today's behavior: the holder must know the real password). Content is NOT
    # re-encrypted (it is keyed off the deployment secret, not the password); this is authorization
    # only. Redemption (at the vault-access chokepoint) enforces expiry + max_uses and rate-limits like the password.
    passcode_hash = Column(String(255), nullable=True)
    passcode_kind = Column(String(16), nullable=True)              # 'generated' | 'custom'
    passcode_max_uses = Column(Integer, nullable=True)            # NULL = multi-use within TTL; 1 = one-time
    passcode_use_count = Column(Integer, nullable=False, default=0)
    passcode_expires_at = Column(DateTime, nullable=True)         # <= the credential's deactivate_at
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        UniqueConstraint('temp_credential_id', 'vault_id', name='uq_temp_cred_vault'),
        Index('idx_temp_cred_vault_cred', 'temp_credential_id'),
        Index('idx_temp_cred_vault_vault', 'vault_id'),
    )


class Device(Base):
    """A registered end-user device authorized to mint single-use SFTP sync credentials.

    The device proves the vault password ONCE at grant time (recorded per-vault on
    DeviceGrant, never here) and thereafter holds only this opaque, per-device, revocable
    server secret — NOT a JWT and NOT any vault password. Because the secret is not a JWT,
    `verify_access_token` raises on it, so every `get_current_user` route 401s it by
    construction; only the device routes (via `get_current_device_principal`) accept it.

    The secret is 32 CSPRNG bytes shown to the client once and stored here ONLY as its
    sha256 (`secret_hash`, unique); it is compared constant-time on every device request.
    On rotation the outgoing hash moves to `prev_secret_hash` for a bounded TIME grace; a
    secret presented after that grace is treated as reuse and triggers a full device
    revocation (fail-closed). (v1 uses the time window only. Closing the grace early once the
    NEW secret is first used — a tighter replay bound — is a tracked enhancement that needs a
    successor-use marker; it is deliberately not implemented yet.) Deleting the owning user
    takes the device with it."""
    __tablename__ = 'devices'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)

    # User-chosen, deliberately non-identifying label (no hostname/username/path/IP/version —
    # the registration endpoint enforces that). Purely for the owner to tell their devices apart.
    label = Column(String(100), nullable=True)

    # sha256 of the 32-byte CSPRNG secret. Only the hash is ever stored; the raw secret is
    # returned once at register/rotate and never again. Unique so a hashed-value lookup finds
    # at most one row; the resolve still does a constant-time compare (hmac.compare_digest).
    secret_hash = Column(String(64), nullable=False)
    # The immediately-previous secret's hash, kept valid for a short TIME grace after a rotation so a
    # refresh that crosses the rotation is not falsely rejected. A token hashing to this AFTER the
    # grace is reuse -> device revocation (fail-closed). Only ONE generation is retained (a new
    # rotation overwrites it), so a two-generations-old secret degrades to a plain invalid-credential
    # 401, not a revoke. (Closing the grace early on first use of the new secret is a tracked
    # enhancement — see the class docstring — not yet implemented.)
    prev_secret_hash = Column(String(64), nullable=True)
    prev_secret_retired_at = Column(DateTime, nullable=True)
    # Bumped on every rotation. Lets a refresh response tell the client which epoch it now holds.
    epoch = Column(Integer, nullable=False, default=1)

    # Set on device sync ACTIVITY — a successful mint or refresh (the meaningful device-principal
    # operations) — and never at registration, so a registered-but-never-synced device stays NULL and
    # the devices list can honestly show "not synced yet" rather than a fabricated timestamp.
    last_seen = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    # A REVERSIBLE, distinct-from-revoked state ('device-suspended' / needs-attention). is_active is
    # the REVOKED flag (permanent, cascades); `suspended` is the softened response to a retired-secret
    # replay: the current secret + grants are preserved, but the resolver refuses the device on every
    # route (freezing mint + refresh) until an owner account-session restore flips it back. Never
    # overload is_active for this — the two states are semantically different (revoked vs frozen).
    suspended = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    # Optional device lifetime. NULL = no expiry; a mint requires (expires_at IS NULL OR future).
    expires_at = Column(DateTime, nullable=True)

    user = relationship('User')
    # DB-level ON DELETE CASCADE removes the grants; passive_deletes lets the database do it
    # without the ORM loading every child first.
    grants = relationship(
        'DeviceGrant', back_populates='device',
        cascade='all, delete-orphan', passive_deletes=True)

    __table_args__ = (
        Index('idx_device_user', 'user_id'),
        Index('idx_device_secret_hash', 'secret_hash', unique=True),
        Index('idx_device_prev_secret_hash', 'prev_secret_hash'),
    )


class DeviceGrant(Base):
    """A per-(device, vault) authorization to mint sync credentials for that vault.

    Written only under a live account session (never by the device principal itself), which is
    where the vault password is proven ONCE. For a password-protected vault that proof is frozen
    here as `vault_password_fingerprint` (the fingerprint of the vault's password hash at grant
    time). The device mint never re-proves the password: it matches this fingerprint against the
    vault's CURRENT one — a server-side add/change/rotation of the vault password changes the
    fingerprint, voids the grant, and yields a distinct `grant-needs-reproof` (one re-proof fixes
    it), all without ever touching the vault-password rate limiter. NULL = a no-password vault."""
    __tablename__ = 'device_grants'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    device_id = Column(UUID(as_uuid=True), ForeignKey('devices.id', ondelete='CASCADE'), nullable=False)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    # Fingerprint of the vault's password hash proven when this grant was written (only for a
    # password-protected vault; NULL otherwise). Same value/shape as
    # TempCredentialVaultAccess.vault_password_fingerprint — the mint copies it straight onto the
    # issued credential so the transfer-time proof (_vault_password_proven) passes, without a fresh
    # password test. Re-matched against the live fingerprint on every mint (the 5th predicate).
    vault_password_fingerprint = Column(String(64), nullable=True)
    is_active = Column(Boolean, default=True)
    granted_at = Column(DateTime, default=datetime.utcnow)
    # The account session (user) that wrote this grant, for audit. SET NULL keeps the grant's
    # history if that user is later deleted.
    granted_by_user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    device = relationship('Device', back_populates='grants')
    vault = relationship('Vault')

    __table_args__ = (
        UniqueConstraint('device_id', 'vault_id', name='uq_device_grant_device_vault'),
        Index('idx_device_grant_device', 'device_id'),
        Index('idx_device_grant_vault', 'vault_id'),
    )


class ShareTag(Base):
    """Admin-owned share classification + policy — the spine of the Sharing feature.

    One row per tag (e.g. Confidential / Internal / Temporary). Carries the POLICY a share minted under
    it inherits (lifetime ceiling/default, recipient/download caps + defaults, allowed audiences,
    view-only, whether a creator may customize within caps) AND a CREATE-ALLOWLIST governing who may
    create shares with it. Soft-deactivated (is_active=False), never hard-deleted while shares reference
    it — deactivating stops NEW creates; existing shares run out their snapshot. A WHOLE NEW TABLE (not
    columns on an existing one) so init_db()'s create_all() migrates it cleanly onto already-deployed
    vaults (create_all never ALTERs). The create-allowlist is evaluated LIVE (never snapshotted); the
    limit/policy fields are snapshotted onto each Share at creation (see app/core/sharing_policy.py).
    """
    __tablename__ = 'share_tags'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    color = Column(String(20), nullable=True)  # optional accent tag, e.g. 'indigo'
    is_active = Column(Boolean, nullable=False, default=True)

    # --- Policy (snapshotted onto a Share at creation; editing a tag does NOT change existing shares) ---
    # Lifetime is admin-bounded with NO app cap (may be years); hard floor 1 minute (sharing_policy.MIN_LIFETIME_MINUTES).
    max_lifetime_minutes = Column(Integer, nullable=False, default=10080)     # ceiling (default 7 days)
    default_lifetime_minutes = Column(Integer, nullable=False, default=1440)  # default (1 day)
    # NULL cap / NULL default = unlimited on that axis (within the tag). A default may not exceed its cap.
    max_recipients_cap = Column(Integer, nullable=True)
    max_recipients_default = Column(Integer, nullable=True)
    max_downloads_cap = Column(Integer, nullable=True)
    max_downloads_default = Column(Integer, nullable=True)
    allow_view_only = Column(Boolean, nullable=False, default=True)   # may a creator CHOOSE view-only?
    default_view_only = Column(Boolean, nullable=False, default=False)  # is view-only the default (overridable)?
    # force_view_only MANDATES view-only on every share minted under this tag, regardless of the creator's
    # request or allow_custom — so an admin can require non-download while still letting creators customize
    # the other limits (lifetime/recipients/downloads). Distinct from default_view_only (a mere default).
    force_view_only = Column(Boolean, nullable=False, default=False)
    # Whether a view-only recipient of a share made under this tag may view its files in the browser (never through
    # the download route; a preview still sends the file to their browser). Copied into each share when it is made, like the limits, unless its maker was told names and
    # sizes: switching it later changes no existing share. A tag made through the API or the editor has it on unless the request says otherwise;
    # the column's own default (off) is for the tags that existed before it, made under "cannot open".
    view_only_preview = Column(Boolean, nullable=False, default=False, server_default='false')
    allow_custom = Column(Boolean, nullable=False, default=True)  # may a creator override defaults within caps?
    # Subset of sharing_policy.AUDIENCES the creator may pick for a share's claim-audience.
    allowed_audiences = Column(JSON, nullable=False, default=list)

    # --- Create-allowlist (evaluated LIVE, never snapshotted): who may create a share with this tag ---
    allowed_department_ids = Column(JSON, nullable=False, default=list)  # group ids (str)
    allowed_user_ids = Column(JSON, nullable=False, default=list)        # user ids (str)
    blocked_user_ids = Column(JSON, nullable=False, default=list)        # user ids (str) — the blocklist wins
    auto_enroll_new_users = Column(Boolean, nullable=False, default=False)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        Index('idx_share_tag_active', 'is_active'),
    )


class Share(Base):
    """One shared item — a file, a folder (recursively), or a whole Standard vault — granted to
    authorized, logged-in internal users and classified by a ShareTag. The tag's LIMIT policy is
    SNAPSHOTTED here at creation (editing the tag later never changes an existing share); the tag's
    create-allowlist and any revoke stay LIVE. New table (created by create_all). Standard vaults only
    (never zero-knowledge); a password-protected vault is refused at create. The link token is stored
    HASHED (a bearer secret) and the plaintext is shown once at create."""
    __tablename__ = 'shares'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    creator_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    # RESTRICT: a tag can't be hard-deleted while shares reference it (tags soft-deactivate instead).
    tag_id = Column(UUID(as_uuid=True), ForeignKey('share_tags.id', ondelete='RESTRICT'), nullable=False)

    target_type = Column(String(10), nullable=False)  # 'vault' | 'folder' | 'file'
    target_folder_id = Column(UUID(as_uuid=True), ForeignKey('folders.id', ondelete='CASCADE'), nullable=True)
    target_file_id = Column(UUID(as_uuid=True), ForeignKey('files.id', ondelete='CASCADE'), nullable=True)

    # --- Distribution ---
    link_token_hash = Column(String(64), nullable=True)  # sha256 hex of the bearer link token; NULL = direct-only
    claim_audience = Column(String(20), nullable=False)  # 'users' | 'departments' | 'anyone_internal'
    # JSONB (not JSON) so the "shared with me" scan can filter server-side with @> containment and be
    # GIN-indexed (below), instead of fetching every active named-audience share and filtering in Python.
    audience_user_ids = Column(JSONB, nullable=False, default=list)       # only for claim_audience 'users'
    audience_department_ids = Column(JSONB, nullable=False, default=list)  # only for claim_audience 'departments'

    # --- Limits (SNAPSHOT at creation) ---
    expires_at = Column(DateTime, nullable=False)
    max_recipients = Column(Integer, nullable=True)  # NULL = unlimited (within the tag cap at create)
    max_downloads = Column(Integer, nullable=True)   # NULL = unlimited (within the tag cap at create)
    view_only = Column(Boolean, nullable=False, default=False)  # capability: view-only vs read+download
    # Whether a view-only claim may view the files in the browser: the tag's switch when the share was made, off when its maker was told names and sizes.
    # Off for every share made before the switch existed (their makers were told "cannot open").
    view_only_preview = Column(Boolean, nullable=False, default=False, server_default='false')
    tag_policy_snapshot = Column(JSON, nullable=True)  # the tag's limit fields at creation (provenance)

    # --- State ---
    status = Column(String(10), nullable=False, default='active')  # 'active' | 'revoked' | 'expired'
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_share_creator', 'creator_id'),
        Index('idx_share_vault', 'vault_id'),
        Index('idx_share_token', 'link_token_hash'),
        # What a deleted file or folder is looked up by: without them each file deleted read the whole table. An older
        # database gets them, and a public link's two, from app/core/background_maintenance.py.
        Index('idx_share_target_file', 'target_file_id', postgresql_where=text('target_file_id IS NOT NULL'),
              sqlite_where=text('target_file_id IS NOT NULL')),
        Index('idx_share_target_folder', 'target_folder_id', postgresql_where=text('target_folder_id IS NOT NULL'),
              sqlite_where=text('target_folder_id IS NOT NULL')),
        # GIN indexes for the JSONB @> containment used by the direct-push "shared with me" scan.
        Index('idx_share_aud_users', 'audience_user_ids', postgresql_using='gin'),
        Index('idx_share_aud_depts', 'audience_department_ids', postgresql_using='gin'),
    )


class ShareClaim(Base):
    """One claimant of a Share (one row per distinct claiming user, created at claim time). Enforces
    max_recipients (# active rows) and carries the per-recipient download counter + the single-recipient
    kick. Unique per (share, user)."""
    __tablename__ = 'share_claims'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    share_id = Column(UUID(as_uuid=True), ForeignKey('shares.id', ondelete='CASCADE'), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    claimed_at = Column(DateTime, default=datetime.utcnow)
    last_access_at = Column(DateTime, nullable=True)
    download_count = Column(Integer, nullable=False, default=0)
    # Previews in the browser, counted apart from downloads against the same per-recipient cap: a
    # view-only share's recipient may preview, never through the download route (a preview still sends the file).
    preview_count = Column(Integer, nullable=False, default=0, server_default='0')
    revoked = Column(Boolean, nullable=False, default=False)  # single-recipient kick

    __table_args__ = (
        UniqueConstraint('share_id', 'user_id', name='uq_share_claim_user'),
        Index('idx_share_claim_share', 'share_id'),
        # Asked for whenever somebody opens a vault that is not theirs: what was shared with them there.
        Index('idx_share_claim_user', 'user_id'),
    )


class ActiveSession(Base):
    """Track active SFTP sessions."""
    __tablename__ = 'active_sessions'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    session_token = Column(String(255), unique=True, nullable=False, index=True)
    
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    temp_credential_id = Column(UUID(as_uuid=True), ForeignKey('temporary_credentials.id', ondelete='CASCADE'), nullable=True)
    
    # Empty in a vault that keeps no addresses (app/core/addresses.py).
    ip_address = Column(ClientAddress(45, empty=""), nullable=False)  # IPv6 compatible
    started_at = Column(DateTime, default=datetime.utcnow)
    last_activity = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)

    is_active = Column(Boolean, default=True)
    # Explicit revocation (logout / lock / deactivate), DISTINCT from is_active=False which a
    # new login also sets on superseded sessions. Regular-user JWTs are rejected per request
    # when their session is `revoked` — a DURABLE (DB) revocation that survives a Redis outage,
    # unlike the best-effort Redis logout denylist. A new login does NOT set this, so concurrent
    # sessions keep working (no single-session side effect).
    revoked = Column(Boolean, nullable=False, default=False, server_default='false')
    # Where the session was signed in: 'web' or 'sftp'. A web sign-in with a password marks the account's
    # earlier web sessions inactive; it leaves SFTP sessions alone, and an SFTP sign-in (password or key)
    # leaves every other session alone, since SFTP checks is_active on every operation and a client
    # opens several connections at once. Revoking, locking and deactivating still end every session.
    # NULL: written by an earlier release, and treated as a web session. Nullable and added by the boot
    # DDL, so an earlier release reads the table without it.
    channel = Column(String(8), nullable=True)
    # The surface the session was signed in on: 'user', 'admin' or 'combined' (app/core/surfaces.py). Its
    # tokens are taken only there. NULL: written by an earlier release. Nullable and added by the boot DDL.
    surface = Column(String(8), nullable=True)
    # When this session entered the emailed code that releases the account's zero-knowledge key envelope
    # during the hold after an administrator changed the account's sign-in details (app/core/envelope_hold.py).
    # It releases this session only, and only for changes made before it. NULL: never released.
    zk_envelope_released_at = Column(DateTime, nullable=True)
    # The session that took this one's place when the person pressed "Stay signed in" (app/services/sign_in.py renew):
    # its session_token, as stored. A renewal ends this session, and what runs since before it, a large download, goes
    # on with that one (app/core/live_session.py stands_as). NULL: never renewed, or renewed by an earlier release.
    # It signs nobody in. Nullable and added by the boot DDL.
    renewed_as = Column(String(255), nullable=True)
    # The passkey this session was signed in with (webauthn_credentials.id, no foreign key: the row of a passkey its
    # owner removed is gone), or 'none' for a sign-in without one (app/core/passkey_sessions.py). Removing the passkey
    # ends the session. NULL: written by an earlier release, so not known. Nullable and added by the boot DDL.
    passkey_id = Column(String(64), nullable=True)
    
    # Relationships
    user = relationship('User', back_populates='active_sessions')
    temporary_credential = relationship('TemporaryCredential', back_populates='sessions')
    
    __table_args__ = (
        Index('idx_session_token', 'session_token'),
        Index('idx_session_user', 'user_id'),
        # A temporary credential's sessions (GET /temp-creds/list), read by index (TEMP_CREDENTIAL_INDEXES below).
        Index('idx_session_temp_cred', 'temp_credential_id'),
    )


# The indexes of the temporary credentials' lookups, made at the start when missing on a database an earlier
# release built (app/api/api_server.py _run_lightweight_migrations); create_all makes them from the models above on
# a new one. An earlier release does not know them: PostgreSQL keeps them up to date, and nothing of that release
# reads or minds them.
TEMP_CREDENTIAL_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_temp_cred_user ON temporary_credentials (user_id)",
    "CREATE INDEX IF NOT EXISTS idx_temp_cred_made_by ON temporary_credentials (created_by_temp_credential_id)",
    "CREATE INDEX IF NOT EXISTS idx_session_temp_cred ON active_sessions (temp_credential_id)",
)


class Vault(Base):
    """Vault for organizing and securing files."""
    __tablename__ = 'vaults'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Nullable: STANDARD vaults store the name encrypted at rest (enc_name) with this column NULL;
    # the load/refresh event decrypts it back into `name` so every read site is unchanged. Legacy
    # (not-yet-backfilled) and zero-knowledge vaults still carry the plaintext here.
    name = Column(String(255), nullable=True)
    # Sealed vault name at rest. Standard: an AES-GCM blob the server seals/decrypts (per-vault key),
    # with `name` NULL. Zero-knowledge: a browser-sealed blob (zk2: marker) the server stores but
    # cannot read -- for a ZK vault, `name` instead holds the user's chosen NON-SECRET label (shown
    # while locked), and the browser decrypts enc_name to the real name once unlocked.
    enc_name = Column(Text, nullable=True)
    # Zero-knowledge only: the browser-sealed vault DESCRIPTION (zk2: marker). The server stores it
    # and never reads it; `description` stays NULL for a ZK vault. Standard vaults keep the plaintext
    # in `description` and leave this NULL.
    enc_description = Column(Text, nullable=True)
    # Zero-knowledge only: the DEK epoch the browser sealed enc_name/enc_description under (mirrors
    # Folder.name_key_version -- a vault name, like a folder name, has no CONTENT epoch of its own).
    # retire-version counts this so the name's epoch is never dropped out from under it. NULL/absent
    # means epoch 1 (how the first sealed build wrote it, and what a fresh read defaults to).
    name_key_version = Column(Integer, nullable=True)
    description = Column(Text, nullable=True)

    # The owner. Empty only for a secure room's vault (room_id), whose people and powers come from the room
    # (app/core/rooms.py, vault_powers); the check constraint below keeps every other vault owned.
    owner_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=True)
    # A secure room's vault: the room, and the channel when the vault is a channel's (its people only). RESTRICT, so
    # a room or a channel is never deleted from under its vault: the room deletes the vault first.
    room_id = Column(UUID(as_uuid=True), ForeignKey('rooms.id', ondelete='RESTRICT'), nullable=True, index=True)
    channel_id = Column(UUID(as_uuid=True), ForeignKey('chat_conversations.id', ondelete='RESTRICT'), nullable=True)
    # A room vault's people from outside view its files but do not download or add any (NULL: they may).
    room_read_only = Column(Boolean, nullable=True)
    
    # Password protection (hashed)
    password_hash = Column(String(255), nullable=True)
    
    # Per-vault encryption keys (for isolating vault breaches)
    encrypted_vault_key = Column(Text, nullable=True)  # Base64-encoded encrypted vault key
    key_salt = Column(String(32), nullable=True)  # Salt for PBKDF2 key derivation
    key_version = Column(Integer, default=1)  # For future key rotation
    key_encryption_metadata = Column(JSON, nullable=True)  # Algorithm, iterations, etc.
    key_created_at = Column(DateTime, default=datetime.utcnow)  # When current key was created
    
    # ECC team key management
    key_wrapping_mode = Column(String(20), default='direct')  # 'direct' or 'hierarchical'
    member_keys = Column(JSON, nullable=True)  # UNUSED placeholder; VaultMemberKey is the source of truth
    # Hierarchical mode (large ZK vaults): the vault DEK is wrapped ONCE per DEK epoch to the
    # per-vault TEAM public key (team_public_key); team_key is a JSON-text map keyed by DEK epoch:
    #   {"<dek_version>": {"wrapped_dek": <b64>, "ephemeral_public_key": <b64>, "team_key_version": <T>}}
    # The team PRIVATE key is wrapped per-member in VaultMemberKey rows tagged
    # wrapping_algorithm='ECDH-P384-AES-GCM-TEAMPRIV', keyed by team_key_version. The server holds
    # only public keys + opaque wraps and can never reconstruct the team private key.
    team_key = Column(Text, nullable=True)            # JSON map: DEK epoch -> {wrapped_dek, eph, team_key_version}
    team_public_key = Column(Text, nullable=True)     # the CURRENT team public key (PEM/SPKI)
    # The team-KEYPAIR epoch, SEPARATE from dek_version. Bumps ONLY on a team-keypair rotation
    # (a team-member revoke / forward-secrecy path), NEVER on a routine O(1) DEK rotation — so a
    # routine rotation that bumps dek_version does not require re-wrapping the team privkey for
    # every member. TEAMPRIV VaultMemberKey rows are keyed by this. Always 1 for direct vaults.
    team_key_version = Column(Integer, nullable=False, default=1, server_default='1')

    # Zero-knowledge DEK epoch (forward-only rotation on member revoke). Bumped by
    # POST /ecc/vaults/{id}/rekey when a ZK member is revoked: a fresh DEK is minted
    # + re-wrapped for the remaining members IN THE BROWSER, old files keep their
    # original DEK epoch (read-old/write-new), and the revoked member never receives
    # the new epoch. DISTINCT from key_version above, which is the STANDARD-vault
    # Stamped at creation and never incremented: the rotate-key route refuses, and no content codec reads this;
    # conflating the two would regress Standard vaults. Always 1 for never-rotated /
    # non-ZK vaults.
    dek_version = Column(Integer, nullable=False, default=1, server_default='1')

    # A rotation this vault owes because an account that held its CURRENT key was deleted: the epoch on
    # the vault's own axis (the DEK epoch of a direct vault, the team epoch of a hierarchical one) at which
    # that happened. Deleting an account takes its key rows with it, so the removal leaves no deactivated
    # row for the "rotation owed" check to find; this records it instead. A rotation moves the epoch past
    # it, which ends it. NULL when nothing is owed this way; an older release ignores the column.
    rotation_owed_epoch = Column(Integer, nullable=True)

    # Post-quantum key wraps (docs/design/vault-zk-hybrid-wrap-v3.md, sections 3.3 and 16.2). v3_only_epoch: the
    # data-key epoch made by the latest version-3-only rotation, creation or owner reset. Each of those writes it, so
    # a second such rotation moves it to its own epoch; a classical rotation (an older release's) leaves it and moves
    # dek_version past it. The current epoch has no version-2 wrap while it equals dek_version. retirement_epoch:
    # the epoch the retirement of the version-2 wraps rotated to, left as it is by a later rotation. v2_removed_at:
    # when the retirement's second transaction removed the vault's version-2 forms (condition (2) of `protected`,
    # section 16.2), kept in the row because the audit event of that transaction may be archived or pruned. That
    # transaction (the retirement step, not in this release) is its only writer. pq_state: what the vault's rows say
    # of it, recomputed at every start and after every key write, and never trusted over the rows. All four NULL on
    # a vault none of this has touched; an older release ignores them.
    pq_state = Column(String(64), nullable=True)
    v3_only_epoch = Column(Integer, nullable=True)
    retirement_epoch = Column(Integer, nullable=True)
    v2_removed_at = Column(DateTime, nullable=True)

    # Expiration policy
    expire_files_after_days = Column(Integer, nullable=True)  # null means never expire
    expire_files_unit = Column(String(20), default='days')  # 'minutes', 'hours', or 'days'

    # How long (minutes) the client may remember this vault's password before
    # re-prompting. null = default (15), 0 = always ask. Lower for sensitive vaults.
    unlock_remember_minutes = Column(Integer, nullable=True)
    
    # Size limit
    # Applied by SQLAlchemy at INSERT, so it governs NEW vaults only — an existing row keeps
    # whatever it holds and an upgrade never rewrites it. Kept in step with
    # DEFAULT_VAULT_SIZE_BYTES in the API, which is what a create actually goes through;
    # this is the fallback for a direct insert that names no size.
    size_limit = Column(BigInteger, default=10 * 1024 ** 3)  # 10 GiB
    
    # Storage statistics
    total_size_bytes = Column(BigInteger, default=0)
    file_count = Column(Integer, default=0)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    # Unused, and always empty: when a vault was last opened is not recorded (app/core/last_opened_migration.py clears
    # what an older release wrote). Kept so that going back to such a release needs no change of the table.
    last_accessed = Column(DateTime, nullable=True)

    is_active = Column(Boolean, default=True)

    # Confidentiality tier (per-vault, effectively immutable). 'standard' =
    # server-side encryption, SFTP-capable (the only behaviour built today).
    # 'zero_knowledge' (browser-side crypto, web-only because SFTP has no browser-held
    # decryption keys) slots in later. Defaulting every vault to
    # 'standard' keeps today's behaviour unchanged.
    type = Column(String(20), nullable=False, default='standard', server_default='standard')

    # Relationships
    owner = relationship('User', back_populates='vaults_owned', foreign_keys=[owner_id])
    members = relationship(
        'User',
        secondary=vault_members,
        primaryjoin='Vault.id == vault_members.c.vault_id',
        secondaryjoin='User.id == vault_members.c.user_id',
        back_populates='vaults_accessible'
    )
    folders = relationship('Folder', back_populates='vault', cascade='all, delete-orphan')
    files = relationship('File', back_populates='vault', cascade='all, delete-orphan')
    
    __table_args__ = (
        Index('idx_vault_owner', 'owner_id'),
        Index('idx_vault_name', 'name'),
        CheckConstraint('owner_id IS NOT NULL OR room_id IS NOT NULL', name='ck_vault_owner_or_room'),
        CheckConstraint('channel_id IS NULL OR room_id IS NOT NULL', name='ck_vault_channel_in_room'),
        UniqueConstraint('channel_id', name='uq_vault_channel'),
    )


class VaultStorageGrant(Base):
    """One person's storage allocation to one vault — the ledger behind Vault.size_limit.

    A vault's size limit is not a number somebody typed; it is the SUM of the allocations its
    owner and managers have made out of their own account budgets. Keeping the contributions
    itemised is what makes a SHARED vault work: if two managers each add 5 GB to a 1 GB vault,
    the vault holds 11 GB and each of them can later reclaim exactly the 5 GB they put in —
    never the other's, and never more than they gave.

    INVARIANT: for every active vault, SUM(granted_bytes) == vaults.size_limit. Writes go
    through the storage-allocation helpers in the API so the two can never drift; an existing
    deployment is backfilled with a single owner-held grant for each vault it already has.
    """
    __tablename__ = 'vault_storage_grants'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    # CASCADE on the user too: deleting an account removes its rows. The vault's size_limit is
    # NOT lowered to match — the next read repairs the ledger by attributing the now-unexplained
    # difference to the owner, so a departing contributor never shrinks a vault out from under
    # files already stored in it.
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)

    granted_bytes = Column(BigInteger, nullable=False, default=0)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    vault = relationship('Vault', foreign_keys=[vault_id])
    user = relationship('User', foreign_keys=[user_id])

    __table_args__ = (
        # One row per (vault, contributor): the allocation is absolute, so a concurrent
        # double-write updates the same row instead of creating divergent duplicates that the
        # SUM would then count twice.
        UniqueConstraint('vault_id', 'user_id', name='uq_vault_storage_grant_vault_user'),
        Index('idx_vault_storage_grant_vault', 'vault_id'),
        Index('idx_vault_storage_grant_user', 'user_id'),
        # No negative contributions: a would-be reclaim past zero must be rejected by the API,
        # and the database refuses to store the result if that check is ever bypassed.
        CheckConstraint('granted_bytes >= 0', name='ck_vault_storage_grant_non_negative'),
    )


class VaultKeyHistory(Base):
    """
    Historical vault encryption keys for key rotation support.
    
    When a vault's encryption key is rotated, the old key is archived here
    to allow decryption of files encrypted with previous key versions.
    This enables secure key rotation without requiring re-encryption of all files.
    """
    __tablename__ = 'vault_key_history'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    key_version = Column(Integer, nullable=False)  # 1, 2, 3, etc.
    encrypted_key = Column(Text, nullable=False)  # Encrypted vault key (same format as Vault.encrypted_vault_key)
    key_salt = Column(String(32), nullable=True)  # Salt used for this key version
    key_encryption_metadata = Column(JSON, nullable=True)  # Algorithm, iterations, etc.
    
    # Lifecycle timestamps
    created_at = Column(DateTime, nullable=False)  # When this key version was created
    retired_at = Column(DateTime, default=datetime.utcnow, nullable=False)  # When it was rotated out
    
    # Relationships
    vault = relationship('Vault', foreign_keys=[vault_id])
    
    __table_args__ = (
        # Efficient lookup by vault and version
        Index('idx_vault_key_history_vault_version', 'vault_id', 'key_version'),
        # Ensure no duplicate key versions for same vault
        UniqueConstraint('vault_id', 'key_version', name='uq_vault_key_version'),
        # Track rotation timeline
        Index('idx_vault_key_history_retired', 'retired_at'),
    )


class Folder(Base):
    """Folder within a vault for organizing files."""
    __tablename__ = 'folders'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Nullable: Standard-vault folders store the name encrypted at rest (enc_name) and
    # NULL this plaintext column; legacy/ZK rows keep the plaintext here.
    name = Column(String(255), nullable=True)
    # Filename encryption at rest. Standard vaults: AES-GCM blob (server key) + per-vault
    # HMAC index. Zero-knowledge vaults: the blob is encrypted IN THE BROWSER under the
    # vault DEK (marked with security.ZK_NAME_PREFIX) and name_bi is a CLIENT-computed
    # blind index — the server stores both verbatim and can read neither.
    enc_name = Column(Text, nullable=True)
    name_bi = Column(String(64), nullable=True, index=True)
    # Zero-knowledge only: the DEK epoch the browser encrypted enc_name under (folders have
    # no content epoch of their own). NULL => epoch 1. Lets a reader pick the right wrapped
    # DEK to decrypt the folder name after a forward-only rotation. Unused by Standard vaults.
    name_key_version = Column(Integer, nullable=True)

    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    parent_folder_id = Column(UUID(as_uuid=True), ForeignKey('folders.id', ondelete='CASCADE'), nullable=True)
    
    # Password protection (hashed)
    password_hash = Column(String(255), nullable=True)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    
    # Relationships
    vault = relationship('Vault', back_populates='folders')
    parent_folder = relationship('Folder', remote_side=[id], backref='subfolders')
    files = relationship('File', back_populates='folder', cascade='all, delete-orphan')
    
    __table_args__ = (
        Index('idx_folder_vault', 'vault_id'),
        Index('idx_folder_parent', 'parent_folder_id'),
        # DB-level dedup backstop: one folder name per (vault, parent). name_bi is the
        # per-vault HMAC blind index (Standard) or the client blind index (ZK). NULL
        # parent_folder_id (vault-root folders) is folded to a fixed sentinel so two
        # root folders with the same name DO collide (Postgres treats NULLs as distinct
        # in a plain unique index). Partial (WHERE name_bi IS NOT NULL) so legacy
        # plaintext rows that predate name encryption — name_bi NULL — are exempt until
        # they are backfilled. Mirrored as a raw idempotent migration for existing DBs.
        Index(
            'uq_folders_vault_parent_name_bi',
            'vault_id',
            text("COALESCE(parent_folder_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            'name_bi',
            unique=True,
            postgresql_where=text('name_bi IS NOT NULL'),
        ),
    )


class File(Base):
    """File stored in the system."""
    __tablename__ = 'files'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Nullable: Standard-vault files store name/MIME encrypted at rest (enc_name/enc_mime)
    # and NULL these plaintext columns; legacy/ZK rows keep the plaintext.
    name = Column(String(255), nullable=True)
    original_name = Column(String(255), nullable=True)

    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    folder_id = Column(UUID(as_uuid=True), ForeignKey('folders.id', ondelete='CASCADE'), nullable=True)

    # File metadata
    size_bytes = Column(BigInteger, nullable=False)
    mime_type = Column(String(255), nullable=True)
    # For integrity verification (internal, never exposed). Nullable because it is sealed at rest into
    # enc_checksum (the plaintext column is NULLed; the load event restores it in-memory), so a fresh
    # sealed row stores NULL here.
    checksum_sha256 = Column(String(64), nullable=True)
    # AES-GCM seal of the content checksum (per-file key). The plaintext checksum is a SHA-256 of the
    # content -- a weak confirmation oracle for a DB/backup reader -- so it is sealed at rest like the
    # file name. Server-computed for EVERY file (ZK + Standard), so unlike enc_name it is never a
    # browser blob and the load event always decrypts it.
    enc_checksum = Column(Text, nullable=True)
    # Keyed MAC over the content (HMAC of checksum_sha256 under a per-file key) used as the ETag,
    # so the plaintext checksum is never handed to a client. NULL on rows written before this
    # column: the value is deterministic from (id, checksum_sha256), so it is derived on read.
    content_mac = Column(String(64), nullable=True)

    # Storage information
    # Cleartext at rest: the on-disk blob is named purely by the file UUID (no name, no
    # extension). The human name/extension live only in the sealed enc_name/enc_mime below.
    storage_path = Column(String(512), nullable=False)
    is_encrypted = Column(Boolean, default=True)
    encryption_metadata = Column(JSON, nullable=True)  # Store encryption details

    # Filename / MIME encryption at rest (Standard vaults). enc_* hold AES-GCM blobs;
    # name_bi is a per-vault HMAC blind index for server-side exact-match lookup.
    enc_name = Column(Text, nullable=True)
    enc_mime = Column(Text, nullable=True)
    name_bi = Column(String(64), nullable=True, index=True)
    
    # Password protection (hashed)
    password_hash = Column(String(255), nullable=True)
    
    # Expiration
    expires_at = Column(DateTime, nullable=True)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    uploaded_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    # The last principal to change this file in place (a rename). A same-name overwrite replaces
    # the row with a fresh uploaded_by, so this is meaningful mainly for renames; NULL means the
    # file has not been renamed since upload, in which case its last modifier is the uploader.
    modified_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    # Relationships
    vault = relationship('Vault', back_populates='files')
    folder = relationship('Folder', back_populates='files')
    
    __table_args__ = (
        Index('idx_file_vault', 'vault_id'),
        Index('idx_file_folder', 'folder_id'),
        # What an open folder is listed by. A file at the top of its vault has no folder, as every other vault's there:
        # by idx_file_folder they are all gone through. An older database gets it as it gets the two below.
        Index('idx_file_vault_folder', 'vault_id', 'folder_id'),
        Index('idx_file_expires', 'expires_at'),
        # What a deleted account's files are found by: without them, deleting one read this table through twice. An
        # older database gets them from app/core/background_maintenance.py.
        Index('idx_file_uploaded_by', 'uploaded_by', postgresql_where=text('uploaded_by IS NOT NULL'),
              sqlite_where=text('uploaded_by IS NOT NULL')),
        Index('idx_file_modified_by', 'modified_by', postgresql_where=text('modified_by IS NOT NULL'),
              sqlite_where=text('modified_by IS NOT NULL')),
        # DB-level dedup backstop: one file name per (vault, folder). name_bi is the
        # per-vault HMAC blind index (Standard) or the client blind index (ZK). NULL
        # folder_id (vault-root files) is folded to a fixed sentinel so two root files
        # with the same name DO collide (Postgres treats NULLs as distinct otherwise).
        # Partial (WHERE name_bi IS NOT NULL) so legacy plaintext rows (name_bi NULL,
        # pre-encryption) are exempt until backfilled. The replace-on-clash upload path
        # deletes the prior same-name row in the SAME transaction as the new insert
        # (see app/services/vault_service.py finalize_streaming_upload) so a legitimate overwrite never
        # trips this; a lost race surfaces as a clean 409. Mirrored as a raw migration.
        Index(
            'uq_files_vault_folder_name_bi',
            'vault_id',
            text("COALESCE(folder_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            'name_bi',
            unique=True,
            postgresql_where=text('name_bi IS NOT NULL'),
        ),
    )


# --- Transparent filename/MIME decryption (Standard vaults) -----------------
# Standard-vault files/folders store name/MIME encrypted at rest (enc_*) with the
# plaintext columns NULL. Decrypt on load/refresh into the plaintext attributes via
# set_committed_value (sets without marking dirty -> no write-back), so every read site
# keeps using file.original_name / file.mime_type / folder.name unchanged. Rows without
# enc_* (zero-knowledge, or not-yet-backfilled legacy) are left exactly as-is — this is
# safe and fully backward-compatible. The 'refresh' event reuses the same handler (its
# extra (context, attrs) args are absorbed by *_args).
from sqlalchemy import case, inspect
from sqlalchemy import event as _sa_event
from sqlalchemy.orm import attributes as _sa_attributes


def _decrypt_file_names(target, *_args):
    from app.core.security import is_zk_sealed_name, object_fields_opener
    opened = object_fields_opener()                         # one key for the row's three fields
    # The content checksum is sealed at rest for EVERY file (server-computed, never a ZK browser blob),
    # so decrypt it FIRST -- before the name/MIME logic and its ZK early-return, and independently of
    # whether this file has a sealed name. The ETag/MAC derivation and the integrity read the plaintext.
    enc_checksum = getattr(target, 'enc_checksum', None)
    if enc_checksum:
        try:
            _sa_attributes.set_committed_value(
                target, 'checksum_sha256',
                opened(target.vault_id, target.id, enc_checksum, 'checksum'))
        except Exception:  # noqa: BLE001 — never let a decrypt error break a load
            # checksum_sha256 is left None, so the download integrity verifier fails CLOSED (it cannot
            # confirm the streamed bytes). Intentional: the startup key canary already refuses to boot
            # on a wrong ENCRYPTION_KEY, so this only bites isolated enc_checksum corruption.
            print(f"⚠ file checksum decrypt failed for {getattr(target, 'id', None)}")
    enc_name = getattr(target, 'enc_name', None)
    enc_mime = getattr(target, 'enc_mime', None)
    if not enc_name and not enc_mime:
        return
    # Zero-knowledge names are encrypted client-side under the vault DEK; the server has
    # no key and MUST leave them opaque (plaintext columns stay NULL — the browser
    # decrypts). Detect by the ZK marker so we never spam decrypt failures or, worse,
    # surface a placeholder as if it were the name.
    if is_zk_sealed_name(enc_name) or is_zk_sealed_name(enc_mime):
        return
    if enc_name:
        try:
            plain = opened(target.vault_id, target.id, enc_name, 'name')
            # Sealed rows store only the original name (enc_name); the sanitized `name`
            # column is intentionally collapsed to the same value on read. Nothing relies
            # on `name` holding the distinct sanitized form (storage keys off the UUID,
            # path-traversal defense uses the UUID, matching uses the blind index).
            _sa_attributes.set_committed_value(target, 'original_name', plain)
            _sa_attributes.set_committed_value(target, 'name', plain)
        except Exception:  # noqa: BLE001 — never let a decrypt error break a load
            # enc_name present but undecryptable usually means a wrong/rotated
            # ENCRYPTION_KEY; log the id (never the plaintext) so it's diagnosable.
            print(f"⚠ file name decrypt failed for {getattr(target, 'id', None)}")
    if enc_mime:
        try:
            _sa_attributes.set_committed_value(
                target, 'mime_type',
                opened(target.vault_id, target.id, enc_mime, 'mime'))
        except Exception:  # noqa: BLE001
            print(f"⚠ file mime decrypt failed for {getattr(target, 'id', None)}")


def _decrypt_folder_name(target, *_args):
    enc_name = getattr(target, 'enc_name', None)
    if not enc_name:
        return
    from app.core.security import decrypt_object_field, is_zk_sealed_name
    # Zero-knowledge folder names are browser-encrypted under the vault DEK — leave opaque.
    if is_zk_sealed_name(enc_name):
        return
    try:
        _sa_attributes.set_committed_value(
            target, 'name',
            decrypt_object_field(target.vault_id, target.id, enc_name, 'name'))
    except Exception:  # noqa: BLE001
        print(f"⚠ folder name decrypt failed for {getattr(target, 'id', None)}")


def _decrypt_vault_fields(target, *_args):
    from app.core.security import is_zk_sealed_name, object_fields_opener
    opened = object_fields_opener()
    # Standard vaults seal both name and description at rest server-side; a ZK vault's enc_name /
    # enc_description are browser-encrypted under the vault DEK (zk2:) and MUST be left opaque — the
    # plaintext `name`/`description` columns stay whatever they held (a label / NULL), and the browser
    # decrypts. A decrypt error (wrong/rotated ENCRYPTION_KEY) leaves the column as-is, never blanked.
    for _field, _col in (('name', 'enc_name'), ('description', 'enc_description')):
        _blob = getattr(target, _col, None)
        if not _blob or is_zk_sealed_name(_blob):
            continue
        try:
            # Keyed per-vault: a vault is its own scope, so (vault_id, obj_id) is (id, id).
            _sa_attributes.set_committed_value(
                target, _field,
                opened(target.id, target.id, _blob, _field))
        except Exception:  # noqa: BLE001 — never let a decrypt error break a load (SFTP dir name guard)
            # Log the id (never the plaintext); the value is left as-is rather than blanked.
            print(f"⚠ vault {_field} decrypt failed for {getattr(target, 'id', None)}")


_sa_event.listen(File, 'load', _decrypt_file_names)
_sa_event.listen(File, 'refresh', _decrypt_file_names)
_sa_event.listen(Folder, 'load', _decrypt_folder_name)
_sa_event.listen(Folder, 'refresh', _decrypt_folder_name)
_sa_event.listen(Vault, 'load', _decrypt_vault_fields)
_sa_event.listen(Vault, 'refresh', _decrypt_vault_fields)


def names_alone(db, table, *where) -> dict:
    """{id: name} of the vaults, folders or files (``table``) that ``where`` finds, for a list that shows nothing else
    of them. Each is named as its whole row would be, by the events above: the name sealed at rest is opened, and one
    that was sealed in the browser or does not open leaves what the plain column holds. But only the name is read and
    opened, and the key that the keys of all of them come from is derived once."""
    from app.core.security import is_zk_sealed_name, object_fields_opener
    if table is File:
        found = db.query(File.id, File.vault_id, File.original_name, File.enc_name, File.enc_mime)
    elif table is Folder:
        found = db.query(Folder.id, Folder.vault_id, Folder.name, Folder.enc_name)
    else:                                                   # a vault is its own scope
        found = db.query(Vault.id, Vault.id.label('vault_id'), Vault.name, Vault.enc_name)
    opened, names = object_fields_opener(), {}
    for one, vault_id, name, *sealed in found.filter(*where):
        if sealed[0] and not any(map(is_zk_sealed_name, sealed)):
            try:
                name = opened(vault_id, one, sealed[0], 'name')
            except Exception:  # noqa: BLE001 -- as when the whole row is loaded: the id is logged, never the name
                print(f"⚠ {table.__name__.lower()} name decrypt failed for {one}")
        names[one] = name
    return names


# --- Cross-vault-move guard (at-rest AAD integrity) -------------------------
# Every at-rest blob is bound by AAD to (vault_id, id): the file CONTENT stream
# (GcmChunkStreamCodec) and the encrypted name/MIME (encrypt_object_field) both
# mix vault_id + the row id into their AAD. Re-pointing a row's vault_id to a
# different vault WITHOUT re-encrypting would therefore make every blob silently
# undecryptable. No code moves rows across vaults today (vault_id is written only
# at creation; SFTP/web rename are in-place, same vault), so this is a fail-closed
# defensive invariant against a future move that forgets to re-encrypt.
#
# A genuine re-encrypting migration can opt out by setting target._allow_vault_reencrypt
# = True before flushing. The guard fires only on a real committed-value change, so it
# is invisible to:
#   * INSERT  — SQLAlchemy fires before_insert, not before_update, on creation;
#   * the load/refresh decrypt events above — set_committed_value leaves attribute
#     history empty, so get_history reports no change;
#   * in-place rename — it never touches vault_id / folder_id / parent_folder_id.
def _guard_no_cross_vault_move(mapper, connection, target):
    # NOTE: this is an ORM before_update event — it CANNOT see bulk Session.execute(update())
    # or raw-SQL UPDATEs. A future re-encrypting migration must go through the ORM and set
    # _allow_vault_reencrypt (or be back-stopped by a DB trigger); a raw UPDATE that re-points
    # vault_id would bypass this guard entirely.
    if getattr(target, '_allow_vault_reencrypt', False):
        return
    vh = _sa_attributes.get_history(target, 'vault_id')
    # Fire when vault_id changed to a value different from a KNOWN old value, OR when the old
    # value is simply UNKNOWN (expired after a prior commit with expire_on_commit=True and not
    # re-read before the reassignment — SQLAlchemy won't fetch it mid-flush, so vh.deleted is
    # empty). Gating on has_changes() (not on vh.deleted being populated) keeps this fail-closed
    # for that case; an unchanged vault_id yields has_changes()==False so ordinary updates/renames
    # don't trip it.
    if (vh.has_changes() and vh.added and vh.added[0] is not None
            and (not vh.deleted or str(vh.deleted[0]) != str(vh.added[0]))):
        raise ValueError(
            f"Refusing to move {type(target).__name__} {getattr(target, 'id', None)} to a "
            f"different vault without re-encryption: at-rest AAD is bound to vault_id+id."
        )
    # Cross-vault REPARENT: changing the (parent) folder reference to a folder in another
    # vault is just as corrupting (the row would live under a foreign vault's tree while its
    # blobs stay bound to the old vault_id). A SAME-vault reparent is AAD-safe and allowed.
    # This only ever queries when the reference actually changes — no code reparents today,
    # so it costs nothing on the normal rename/update paths.
    ref = 'folder_id' if isinstance(target, File) else 'parent_folder_id'
    fh = _sa_attributes.get_history(target, ref)
    if fh.has_changes() and fh.added and fh.added[0] is not None:
        row = connection.execute(
            text("SELECT vault_id FROM folders WHERE id = :fid"), {"fid": str(fh.added[0])}
        ).first()
        if row is not None and str(row[0]) != str(target.vault_id):
            raise ValueError(
                f"Refusing to reparent {type(target).__name__} {getattr(target, 'id', None)} "
                f"into a folder in a different vault without re-encryption."
            )


_sa_event.listen(File, 'before_update', _guard_no_cross_vault_move)
_sa_event.listen(Folder, 'before_update', _guard_no_cross_vault_move)


class AuditLog(Base):
    """Comprehensive audit logging for security and compliance."""
    __tablename__ = 'audit_logs'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    # Who
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    username = Column(String(255), nullable=True)  # Denormalized for deleted users
    
    # What
    action = Column(String(100), nullable=False)
    # Which temporary credential performed this, when one did. `username` is the ACCOUNT's,
    # because a temp session is the account -- so without this column the audit trail cannot
    # answer "what did the credential I handed that contractor actually do?", and anything it
    # did wrong is recorded under the account owner's name.
    temp_credential_id = Column(UUID(as_uuid=True), nullable=True)
    # That credential's name (temp_...), kept with the row so the row still says which credential it
    # was after the credential is deleted. NULL on rows written before 0.33.0 and on rows no
    # credential wrote.
    temp_credential_name = Column(String(255), nullable=True)
    resource_type = Column(String(50), nullable=True)
    resource_id = Column(String(255), nullable=True)
    
    # When. Indexed once, by idx_audit_timestamp below (an install made before 0.34.0 also has a second,
    # identical ix_audit_logs_timestamp, which background maintenance drops).
    timestamp = Column(DateTime, default=datetime.utcnow)
    
    # Where
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(512), nullable=True)
    
    # How
    method = Column(String(10), nullable=True)  # HTTP method for API calls
    endpoint = Column(String(255), nullable=True)
    # The way in: web, sftp, public_link, upload_link or device_sync. NULL on rows written before it
    # existed and on rows written outside any request.
    channel = Column(String(20), nullable=True)
    
    # Result
    status = Column(String(20), nullable=False)  # success, failure, error
    details = Column(JSON, nullable=True)  # Additional context
    error_message = Column(Text, nullable=True)

    # Set through AuditLogger.build_row's hooks (app/services/audit_row_hooks.py). Nullable with no
    # default: adding them to an existing table rewrites no row, and a release that does not know them
    # writes NULL and never reads them.
    #   seal_nonce      -- a random value per row, under which the log's integrity chain commits to the
    #                      row's personal values;
    #   privacy_version -- the recording policy the row was written under (app/core/audit_privacy.py;
    #                      -1: recorded without its personal values because deciding failed);
    #   recorded        -- what that policy kept of the row's personal values in another form than the
    #                      value itself, and the detail keys it dropped as unclassified;
    #   ip_via          -- how the recorded address was learned;
    #   case_id         -- the compliance case the row was written under.
    seal_nonce = Column(LargeBinary, nullable=True)
    privacy_version = Column(Integer, nullable=True)
    recorded = Column(JSON().with_variant(JSONB(), 'postgresql'), nullable=True)
    ip_via = Column(String(24), nullable=True)
    case_id = Column(UUID(as_uuid=True), nullable=True)

    # Relationships
    user = relationship('User', back_populates='audit_logs', foreign_keys=[user_id])
    
    __table_args__ = (
        Index('idx_audit_timestamp', 'timestamp'),
        Index('idx_audit_user', 'user_id'),
        Index('idx_audit_action', 'action'),
    )


class SystemSetting(Base):
    """Key-value store for global application settings (admin Settings page).

    A single row keyed 'global' holds the whole settings dict as JSON. Created
    automatically by init_db()/create_all() — no manual migration needed.

    Every row is written through app/core/settings_store.py, which moves ``version`` on by one with each write;
    with ``updated_at`` it is the stamp a process compares to its copy of the general settings. Nullable: an
    earlier release writes its rows without it (its write still changes ``updated_at``).
    """
    __tablename__ = 'system_settings'

    key = Column(String(100), primary_key=True)
    value = Column(JSON, nullable=False, default=dict)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    version = Column(BigInteger, nullable=True)


class AuditPrivacyPolicy(Base):
    """One version of the recording levels: what the audit log records of each kind of personal data
    (app/core/audit_privacy.py), within the limits the deployment's .env sets.

    The table only grows: a change adds the next version, and nothing updates or deletes a row (on Postgres
    a trigger refuses it). Version 1 is what earlier releases recorded. Each audit row stamps the version it
    was recorded under in ``audit_logs.privacy_version``. ``created_by_name`` is the account's username, or
    "server configuration" for a version the server wrote itself to bring a level within a lowered limit.
    Created by create_all; an older release ignores it.
    """
    __tablename__ = 'audit_privacy_policies'

    version = Column(Integer, primary_key=True, autoincrement=False)
    names = Column(String(16), nullable=False)
    signin_names = Column(String(16), nullable=False)
    emails = Column(String(16), nullable=False)
    ip = Column(String(16), nullable=False)
    user_agent = Column(String(16), nullable=False)
    # initial, admin, limit (brought within a lowered .env limit), locked (set to the limit while locked), or what a
    # change of KEEP_NO_ADDRESSES wrote: "no addresses", and "addresses kept" once it is off again
    reason = Column(String(16), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_by_name = Column(String(255), nullable=True)


class ManagedSetting(Base):
    """An administrator's value for one setting of the settings registry (app/core/settings_registry.py),
    which resolves it against the deployment's .env, floor, ceiling and lock.

    One row per key, never deleted: clearing a value stores NULL. ``version`` is one sequence across the
    table (each change takes the highest plus one), so the highest version moves on every change and each
    process can tell from it alone whether its copy is current. Created by create_all.
    """
    __tablename__ = 'managed_settings'

    key = Column(String(64), primary_key=True)
    value = Column(JSON, nullable=True)
    version = Column(BigInteger, nullable=False)
    # Who stored it: the account (NULL once it is deleted, or for the host operator) and its name.
    updated_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    updated_by_name = Column(String(255), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class ManagedSettingChange(Base):
    """A change of a managed setting that deletes data sooner, waiting before it applies
    (app/core/setting_changes.py), and how it ended.

    ``setting`` is what the administrator asked for (NULL: back to the deployment's value); ``old_value`` and
    ``new_value`` the values in force before it and once it applies, as they stood when it was asked for.
    ``status`` is pending, applied, cancelled or superseded; ``reason`` says why one that did not apply ended.
    Any administrator may cancel a pending change. Rows are kept: they are the record of every such change,
    alongside the audit log. Created by create_all; an older release ignores it, and a pending change then
    waits until the next upgrade.
    """
    __tablename__ = 'managed_setting_changes'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    key = Column(String(64), nullable=False, index=True)
    setting = Column(JSON, nullable=True)
    old_value = Column(JSON, nullable=True)
    new_value = Column(JSON, nullable=True)
    status = Column(String(16), nullable=False, index=True)
    requested_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    requested_by_name = Column(String(255), nullable=True)
    requested_at = Column(DateTime, nullable=False)
    effective_at = Column(DateTime, nullable=False, index=True)
    decided_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    decided_by_name = Column(String(255), nullable=True)
    decided_at = Column(DateTime, nullable=True)
    reason = Column(String(255), nullable=True)


class EraseRequest(Base):
    """A per-person erase (app/core/person_erase.py, app/core/audit_chain_erase.py): a deleted account's username,
    or a name typed at sign-in, removed from the audit log and the other records once the delay has passed.

    The name waits in ``name_token`` only, sealed (AES-256-GCM under a key derived from ENCRYPTION_KEY, bound to
    the request's id), and is deleted with the run's last seal or the cancel. The audit log's integrity chain
    holds the request: its ``request`` seal carries a commitment to the name and the placeholder the erase
    writes, and the pruner acts on that seal, never on this row alone; ``placeholder``, ``request_seq``,
    ``effective_at`` and ``through`` are copies for the page. ``status`` is pending, running, completed or
    cancelled; ``waiting`` says why a due erase has not run yet. ``counts`` says what it changed in each store,
    never the name. Created by create_all; an older release ignores the table.
    """
    __tablename__ = 'erase_requests'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    status = Column(String(16), nullable=False, index=True)
    name_token = Column(Text, nullable=True)
    placeholder = Column(String(16), nullable=False, unique=True)
    request_seq = Column(BigInteger, nullable=True)
    requested_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    requested_by_name = Column(String(255), nullable=True)
    requested_at = Column(DateTime, nullable=False)
    effective_at = Column(DateTime, nullable=True)
    started_at = Column(DateTime, nullable=True)
    through = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    decided_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    decided_by_name = Column(String(255), nullable=True)
    decided_at = Column(DateTime, nullable=True)
    waiting = Column(String(255), nullable=True)
    counts = Column(JSON, nullable=True)


class AuditValueRemoval(Base):
    """A removal of personal values recorded under earlier recording levels (app/core/audit_value_removal.py): the
    audit rows written before ``before`` are brought down to ``levels``, the levels in force when it was asked for,
    once the delay has passed.

    The audit log's integrity chain holds the request: its ``request`` seal carries the levels and ``before``, and the
    pruner acts on that seal, never on this row alone; ``levels``, ``before``, ``request_seq`` and ``effective_at``
    are copies for the page, and a copy that differs from the seal is not acted on. ``status`` is pending, running,
    completed or cancelled; ``waiting`` says why a due removal has not run yet; ``counts`` says how many rows it
    changed. Created by create_all; an older release ignores the table.
    """
    __tablename__ = 'audit_value_removals'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    status = Column(String(16), nullable=False, index=True)
    levels = Column(JSON, nullable=False)
    before = Column(DateTime, nullable=False)
    request_seq = Column(BigInteger, nullable=True)
    requested_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    requested_by_name = Column(String(255), nullable=True)
    requested_at = Column(DateTime, nullable=False)
    effective_at = Column(DateTime, nullable=True)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    decided_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    decided_by_name = Column(String(255), nullable=True)
    decided_at = Column(DateTime, nullable=True)
    waiting = Column(String(255), nullable=True)
    counts = Column(JSON, nullable=True)


class AuditSeal(Base):
    """One seal of the audit log's integrity chain (app/core/audit_integrity.py; the encoding is
    app/core/audit_chain_format.py).

    Seals are numbered 1, 2, 3 ... with no gap. Each seal's link hashes the previous link and the seal's body
    (every column up to ``sealed_at``), and ``mac`` authenticates the link under the chain's key, which the
    database never holds: only ``key_id`` names it. ``link`` is stored for tools that print one seal; every
    check recomputes it. ``row_ids`` (an hour's 16-byte ids in (timestamp, id) order) and ``legacy_salt`` (the
    salt of the nonces of an hour's rows written without one) are working data, not bound: a wrong value
    changes a recomputed digest or root. Seals are never deleted. Created by create_all; an older release
    ignores the table.
    """
    __tablename__ = 'audit_seals'

    seq = Column(BigInteger, primary_key=True, autoincrement=False)
    kind = Column(String(16), nullable=False)
    period_start = Column(DateTime, nullable=True)
    period_end = Column(DateTime, nullable=True)
    format = Column(SmallInteger, nullable=False)
    row_count = Column(BigInteger, nullable=False)
    row_bytes = Column(BigInteger, nullable=False)
    root_s = Column(LargeBinary, nullable=True)
    root_c = Column(LargeBinary, nullable=True)
    ids_digest = Column(LargeBinary, nullable=True)
    detail = Column(JSON().with_variant(JSONB(), 'postgresql'), nullable=False)
    key_id = Column(String(32), nullable=False)
    sealed_at = Column(DateTime, nullable=False)
    mac = Column(LargeBinary, nullable=False)
    link = Column(LargeBinary, nullable=False)
    row_ids = Column(LargeBinary, nullable=True)
    legacy_salt = Column(LargeBinary, nullable=True)

    __table_args__ = (
        # One hour seal per period start: hours are sealed once, in order.
        Index('uq_audit_seals_hour', 'period_start', unique=True,
              postgresql_where=text("kind = 'hour'"), sqlite_where=text("kind = 'hour'")),
    )


class AuditArchiveBlock(Base):
    """One part of a UTC day of audit rows, compressed (app/core/audit_archive.py; the format is
    app/core/audit_archive_format.py).

    A day older than ``audit_hot_days`` leaves ``audit_logs`` for blocks once every hour of it is sealed: each
    part holds whole hours and every column of each row, and is verified against the hours' seals before the
    rows are deleted, in the same transaction. The ``archive`` seal of that transaction binds each part's hours,
    row count, length and digest, so nothing here is trusted on its own: ``aggregates`` (rows and bytes by
    action, status and channel, by hour, and rows by all four) are checked against the payload whenever it is read.
    ``payload`` is stored without Postgres's own compression (STORAGE EXTERNAL, set by a background step), so its
    length is read without reading it. A NEW table, which create_all builds; a release before it ignores it, and the data
    marker (data_requirements) keeps releases from 0.33.1 on from starting while a block exists.
    """
    __tablename__ = 'audit_archive_blocks'

    day = Column(Date, primary_key=True)
    part = Column(Integer, primary_key=True, autoincrement=False)
    first_hour = Column(DateTime, nullable=False)
    last_hour = Column(DateTime, nullable=False)
    row_count = Column(BigInteger, nullable=False)
    codec = Column(String(16), nullable=False)
    format = Column(SmallInteger, nullable=False)
    payload = Column(LargeBinary, nullable=False)
    raw_bytes = Column(BigInteger, nullable=False)
    aggregates = Column(JSON, nullable=False)
    created_at = Column(DateTime, nullable=False)
    rewritten_at = Column(DateTime, nullable=True)


class SftpProcess(Base):
    """An SFTP server process and the version it runs (app/core/sftp_versions.py): recorded when it starts
    and refreshed while it runs, so the web app can tell whether every live SFTP process runs its own
    version. ``host`` is the container's host name. Created by create_all; an older release ignores it."""
    __tablename__ = 'sftp_processes'

    id = Column(String(36), primary_key=True)
    version = Column(String(32), nullable=False)
    host = Column(String(255), nullable=True)
    started_at = Column(DateTime, nullable=False)
    seen_at = Column(DateTime, nullable=False, index=True)


class UserPreference(Base):
    """Per-user UI preferences (light/dark theme, accent, background, skin) so a
    user's look-and-feel follows their ACCOUNT across browsers and devices instead
    of living only in one browser's localStorage.

    One row per user holds the whole prefs dict as JSON. A WHOLE NEW TABLE (not a
    users column) is used deliberately: init_db() only runs create_all(), which
    creates missing tables but never ALTERs existing ones — so a new table migrates
    cleanly on already-deployed vaults, whereas a new column would not. Created
    lazily on the first PUT; a user with no row simply has no stored preferences.
    """
    __tablename__ = 'user_preferences'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    preferences = Column(JSON, nullable=False, default=dict)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class PushSubscription(Base):
    """One browser's permission to be sent notices (web push) for one person, given on that device
    (app/core/push_notices.py, app/core/web_push.py).

    Tied to the sign-in it was given in: deleted with that session (a sign-out the person asked for, any
    revocation of the account's sessions, the session pruner), with the account, when the person turns notices
    off there, when the push service answers 404 or 410, and while the administrator's switch is off.

    Two times: ``until``, the end of the sign-in's token, moved to the new token's end at each renewal ("Stay
    signed in"); and ``kept_until``, the sign-in's renewal limit (when the person signed in, plus the limit the
    administrator set), which a renewal keeps. Until ``until`` the notices follow the person's choice of names;
    after it, the sign-in has ended and they name nobody, until ``kept_until``, after which nothing is sent but
    reminders of events, which name nobody ever (``reminders_until``), and then the pruner deletes the row. ``ended_unasked``: the sign-in was ended by a sign-out nobody asked for (the page
    found its session run out or refused), which revokes the session but keeps its devices on those terms.

    A whole new table, so create_all builds it on fresh and upgraded databases alike. Both foreign keys
    delete in the database (ON DELETE CASCADE), so an earlier release that knows nothing of the table still
    deletes an account or a session with its rows."""
    __tablename__ = 'push_subscriptions'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    session_id = Column(UUID(as_uuid=True), ForeignKey('active_sessions.id', ondelete='CASCADE'), nullable=False,
                        index=True)
    # The push service's address for this browser: a capability, never logged or shown in full.
    endpoint = Column(String(2048), nullable=False, unique=True)
    p256dh = Column(String(128), nullable=False)
    auth = Column(String(64), nullable=False)
    # Whether the session that subscribed signed in with a second factor: a secure room that asks for one sends
    # its notices only to such a browser, as its live frames.
    second_factor = Column(Boolean, nullable=False, default=False)
    until = Column(DateTime, nullable=False)
    kept_until = Column(DateTime, nullable=False)
    ended_unasked = Column(Boolean, nullable=False, default=False, server_default='false')
    # Until when this device is reminded of events of the calendar (push_notices.reminded_until). Empty: it is not, as
    # for a device whose person has not signed in on it since the column came.
    reminders_until = Column(DateTime, nullable=True)
    # When notices were turned on there (or given again at a sign-in). When a notice was last sent is not kept.
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class PersonPhoto(Base):
    """The photo a person gave themselves (app/core/profile_photos.py): at most one each.

    ``png`` is the file this vault wrote from the pixels it was sent (app/core/photo_png.py), never the file sent.
    ``version`` is random, new with every change, and part of the picture's address: it is given out only beside the
    person's name.

    A whole new table, so create_all builds it on fresh and upgraded databases alike. The foreign key deletes in the
    database (ON DELETE CASCADE), so an earlier release that knows nothing of the table still deletes an account with
    its photo."""
    __tablename__ = 'person_photos'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    version = Column(String(32), nullable=False)
    png = Column(LargeBinary, nullable=False)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class PersonDetails(Base):
    """A person's full name and phone number, both optional, with where each came from: the person, an administrator or
    a sign-in provider, and which provider (app/core/person_details.py). Read by the person, by administrators, and by
    the one rule that decides what others see (app/core/person_card.py). When a provider is deleted the value stays and
    the database empties which one it was.

    A whole new table, so create_all builds it on fresh and upgraded databases alike, and no query of accounts carries
    the fields. The foreign key deletes in the database (ON DELETE CASCADE), so an earlier release that knows nothing of
    the table still deletes an account with its details."""
    __tablename__ = 'person_details'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    full_name = Column(String(100), nullable=True)
    full_name_from = Column(String(16), nullable=True)         # who set or removed it: person_details.SOURCES
    full_name_provider_id = Column(UUID(as_uuid=True), ForeignKey('sso_providers.id', ondelete='SET NULL'),
                                   nullable=True)
    phone = Column(String(32), nullable=True)
    phone_from = Column(String(16), nullable=True)
    phone_provider_id = Column(UUID(as_uuid=True), ForeignKey('sso_providers.id', ondelete='SET NULL'), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class ActivitySavedSearch(Base):
    """A named set of Events filters an administrator saved on the Activity page, to load again in one
    click. Kept on the server so it follows the person across browsers and sign-ins; only its owner
    reads or changes it. At most one per person is the default, which the page opens with.

    A whole new table, so create_all builds it on fresh and upgraded databases alike, and a rollback to
    an older release leaves it unused.
    """
    __tablename__ = 'activity_saved_searches'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    name = Column(String(80), nullable=False)
    # The filters, as validated by app/services/activity_saved_searches.py: only the keys it lists.
    filters = Column(JSON, nullable=False, default=dict)
    is_default = Column(Boolean, nullable=False, default=False, server_default='false')
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (
        Index('idx_activity_saved_search_user', 'user_id'),
        UniqueConstraint('user_id', 'name', name='uq_activity_saved_search_name'),
        # At most one default per person; the write path clears the old default in the same
        # transaction, and this is the backstop against two concurrent writers.
        Index('uq_activity_saved_search_default', 'user_id', unique=True,
              postgresql_where=text('is_default'), sqlite_where=text('is_default')),
    )


class LogPullToken(Base):
    """A named bearer token that may PULL the container logs via GET /logs.

    Multiple tokens can coexist (zero-gap rotation = mint a new one, then disable the old).
    Only the peppered HMAC-SHA256 hash is stored — the plaintext is shown ONCE at mint time and
    never again. `token_prefix` (the first chars of the plaintext) is a public, indexed handle
    so verification scans only same-prefix rows before the constant-time hash compare. `scope` is
    a validated LIST of components the token may read (e.g. ['web','sftp']); it must be a list so
    a scope check is exact membership, never a substring match. Created by create_all() — a whole
    new table needs no lightweight migration entry.
    """
    __tablename__ = 'log_pull_tokens'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(100), nullable=False)
    token_prefix = Column(String(16), nullable=False, index=True)          # public lookup handle
    token_hash = Column(String(64), unique=True, nullable=False, index=True)  # HMAC-SHA256 hex
    scope = Column(JSON, nullable=False, default=list)                     # ['web','sftp',...]
    disabled = Column(Boolean, nullable=False, default=False, server_default='false')
    last_used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        Index('idx_logpulltoken_prefix', 'token_prefix'),
    )


class EmailChangeCode(Base):
    """Single-use, short-lived proof that a user controls a NEW email address.

    Only a peppered HMAC-SHA256 hash of the emailed code is stored; the plaintext reaches only the
    new address, by email. The account's email is not touched until the code is confirmed. A whole
    new table — created by create_all(), so it needs no lightweight-migration entry.
    """
    __tablename__ = 'email_change_codes'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'),
                     nullable=False, index=True)
    new_email = Column(String(255), nullable=False)                        # the pending address
    code_hash = Column(String(64), unique=True, nullable=False, index=True)  # HMAC-SHA256 hex
    expires_at = Column(DateTime, nullable=False)                          # short-lived
    consumed_at = Column(DateTime, nullable=True)                          # single-use: set on redeem
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_emailchangecode_user', 'user_id'),
    )


class OtpCode(Base):
    """Durable fallback store for the generalized one-time-code (OTP) service.

    OTPs live in Redis first (fast, auto-expiring); a row is written here only when Redis is
    unavailable at issue time, and verify consults both stores. A row is bound to one (purpose,
    user_id) — a new issue for that pair invalidates any prior row — and carries the action's
    destination (e.g. a pending new email) so a code can't be redeemed for a different target. Only a
    peppered HMAC-SHA256 hash of the code is stored, never the plaintext. Single-use (consumed_at) with
    a 3-strike attempt counter. A WHOLE NEW TABLE — created by create_all(), so it needs no
    lightweight-migration entry (create_all builds it on already-deployed vaults). This supersedes
    email_change_codes (kept for now, but no longer written)."""
    __tablename__ = 'otp_codes'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    purpose = Column(String(64), nullable=False)                           # e.g. 'email_change'
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'),
                     nullable=False, index=True)
    destination = Column(String(255), nullable=True)                       # e.g. the pending new email
    code_hash = Column(String(64), nullable=False)                         # peppered HMAC-SHA256 hex
    attempts = Column(Integer, nullable=False, default=0)                  # wrong-guess counter
    max_attempts = Column(Integer, nullable=False, default=3)             # invalidate after this many
    expires_at = Column(DateTime, nullable=False)
    consumed_at = Column(DateTime, nullable=True)                          # single-use: set on redeem
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_otpcode_purpose_user', 'purpose', 'user_id'),
    )


class AccountInvitation(Base):
    """Admin-minted account invitation.

    An admin invites someone by username (email optional per org policy); the plaintext invite link
    is shown ONCE at mint and only its peppered HMAC-SHA256 hash is stored — the log-pull token
    discipline. A whole new table — created by create_all(), so it needs no lightweight-migration
    entry. Status is DERIVED from the three lifecycle timestamps (revoked / accepted / expired /
    pending), so there is no redundant status column to keep in sync. Acceptance (stamping
    accepted_at / accepted_user_id) is a later phase; the columns exist here so it needs no schema
    change.
    """
    __tablename__ = 'account_invitations'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(50), nullable=False)                        # pre-assigned; schema validates 3..50
    email = Column(String(255), nullable=True)                           # required only when policy demands it
    role = Column(String(20), nullable=False, default='user')            # a validated RoleEnum value

    token_prefix = Column(String(16), nullable=False, index=True)        # public lookup handle (plaintext[:12])
    token_hash = Column(String(64), unique=True, nullable=False, index=True)  # HMAC-SHA256 hex

    expires_at = Column(DateTime, nullable=False)                        # naive UTC
    accepted_at = Column(DateTime, nullable=True)                        # set at acceptance (later phase)
    accepted_user_id = Column(UUID(as_uuid=True),
                              ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    revoked_at = Column(DateTime, nullable=True)                         # soft revoke

    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True),
                        ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    # An administrator's invitation: the lineage the account that accepts it gets, kept from the moment
    # it was made (the inviter's id, then the administrators the inviter descends from), so demoting or
    # deleting the inviter before it is accepted cannot shorten it (app/core/admin_grants.py). NULL for
    # any other invitation, and for one made before this column existed. Added to existing deployments
    # by the lightweight migrations; a release that does not know it ignores it.
    inviter_lineage = Column(JSON(none_as_null=True), nullable=True)   # None is stored as SQL NULL
    # Who made it, and who could have signed in as them then, as users.made_as: given to the account that accepts it,
    # which may be weeks later, when the maker's own records are gone. NULL: the host operator made it, or it was made
    # before this column existed. Added by the lightweight migrations; a release that does not know it ignores it.
    made_as = Column(JSON(none_as_null=True), nullable=True)
    # True for an invitation the server's operator made from the host (python -m app.core.host_operator invite):
    # the way a person enters a deployment that has no administrator, so it stands whether or not the
    # administrators' invitation switch (``invite_enabled``) is on (app/core/host_accounts.py). NULL for an
    # administrator's invitation and for one made before this column existed. Added to existing deployments by
    # the lightweight migrations; a release that does not know it holds such an invitation to the switch.
    made_by_host = Column(Boolean, nullable=True)
    # The limits and extras an invitation from the host grants the account it makes (``invite --entitlements``): the
    # account's own values of the columns of users they name, {"storage_quota_bytes": N, "vault_limit": N,
    # "file_size_limit_bytes": N, "zero_knowledge_entitled": true|false, "public_links_entitled": true|false},
    # written onto the account in the acceptance's transaction (app/core/account_limits.py). NULL: the account follows
    # the deployment's defaults. Added to existing deployments by the lightweight migrations; a release that does not
    # know it makes the account with the defaults.
    limits = Column(JSON(none_as_null=True), nullable=True)
    # True when the server's operator named no username and the host drew ``username`` (``user-`` and eight hex
    # digits, app/core/host_accounts.py): the person may then choose their own username when they accept (the same
    # rules as sign-up), and the drawn one stays if they choose none. NULL for every other invitation, whose username
    # is fixed. Added to existing deployments by the lightweight migrations; a release that does not know it keeps
    # the drawn username.
    username_drawn = Column(Boolean, nullable=True)
    # How many usernames the person chose for such an invitation were counted: refused as taken, or tried at a
    # provider's start, free or taken. At CHOSEN_USERNAME_REFUSALS_MAX (app/api/api_server.py) the choice closes: no
    # newly chosen name is judged any more, and the invitation is accepted with the drawn one. Added to existing
    # deployments by the lightweight migrations, 0 for every invitation; a release that does not know it offers no
    # choice and leaves it at 0.
    username_refusals = Column(Integer, nullable=False, default=0, server_default=text('0'))
    # The full name and phone number the administrator wrote for the person, put on the account when it is accepted
    # (app/core/person_details.py) and taken off here then, and when the invitation is revoked. Never shown to who
    # holds the link. Added to existing deployments by the lightweight migrations, nullable; a release that does not
    # know them makes the account without.
    full_name = Column(String(100), nullable=True)
    phone = Column(String(32), nullable=True)

    __table_args__ = (
        Index('idx_account_invitation_prefix', 'token_prefix'),
        Index('idx_account_invitation_username', 'username'),
        # The invitations not yet used, which the plan's places count, and the lookup of the address one holds
        # (app/core/host_accounts.py, PLACES_INDEXES).
        Index('idx_account_invitation_unused', 'expires_at',
              postgresql_where=text('accepted_at IS NULL AND revoked_at IS NULL'),
              sqlite_where=text('accepted_at IS NULL AND revoked_at IS NULL')),
        Index('idx_account_invitation_unused_email', text('lower(email)'),
              postgresql_where=text('accepted_at IS NULL AND revoked_at IS NULL'),
              sqlite_where=text('accepted_at IS NULL AND revoked_at IS NULL')),
    )


class PasswordResetToken(Base):
    """Single-use, short-lived proof used to reset a forgotten password via a link.

    Same token discipline as AccountInvitation: secrets.token_urlsafe(32) plaintext shown/emailed once,
    a short indexed prefix for lookup, and only a peppered HMAC-SHA256 stored at rest. Minting a new
    token invalidates any prior unconsumed one for the user (one active link at a time). A WHOLE NEW
    TABLE — created by create_all(), so it needs no lightweight-migration entry. ``created_by`` records
    who triggered it (an administrator, or a user given the permission to manage users; NULL for a
    self-service 'forgot password' request and for the server's operator on the host).
    ``made_by_other`` (added by the lightweight migrations, so nullable) is True when another account
    made the link for this one: its maker's authority is judged again when it is used. It is kept apart
    from ``created_by`` because deleting the maker sets that to NULL, and such a link must not then pass
    for one the person asked for themselves. NULL on a row from before the column: read from
    ``created_by``.
    ``removes_factors`` (added the same way in 0.42.0) is True when the administrator who made the link asked for
    the account's passkeys and other second factors to go with the password: they go when the link is made, and
    once more when it is used, since the old password still sets one up in between."""
    __tablename__ = 'password_reset_tokens'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # No column-level index=True on user_id/token_prefix: the explicit named indexes below cover them
    # (a column index=True would create a redundant second index).
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    token_prefix = Column(String(16), nullable=False)                        # public lookup handle
    token_hash = Column(String(64), unique=True, nullable=False, index=True)  # HMAC-SHA256 hex
    expires_at = Column(DateTime, nullable=False)                             # short-lived (<= a few min)
    consumed_at = Column(DateTime, nullable=True)                             # single-use: set on redeem
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True),
                        ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    made_by_other = Column(Boolean, nullable=True)
    removes_factors = Column(Boolean, nullable=True)

    __table_args__ = (
        Index('idx_pwreset_prefix', 'token_prefix'),
        Index('idx_pwreset_user', 'user_id'),
    )


class Notification(Base):
    """Per-user in-app notification (the bell + the Dashboard "What's waiting for you" lane).

    A WHOLE NEW TABLE (not columns on an existing one) so init_db()'s create_all() builds it cleanly
    on already-deployed vaults (create_all never ALTERs) — needs no lightweight-migration entry. Rows
    are personal data about ONE user; every read/write MUST be filtered to the requesting user, and
    the user_id FK cascades so deleting a user takes their notifications with it.

    `dedup_key` is an optional idempotency handle: Postgres treats NULLs as DISTINCT under a UNIQUE
    constraint, so un-keyed notifications (e.g. each temp-credential login) coexist freely while keyed
    ones (e.g. one 'share_received' per share per recipient) are deduplicated — a retry can't double
    a notification. `target` is an optional in-app deep link the bell/lane row navigates to.
    """
    __tablename__ = 'notifications'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # No standalone index=True here: the composite idx_notification_user_created below leads with
    # user_id, so a separate single-column index would be redundant write overhead.
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    type = Column(String(50), nullable=False)          # e.g. 'share_received', 'temp_login'
    title = Column(String(255), nullable=False)
    body = Column(Text, nullable=True)
    target = Column(String(500), nullable=True)         # optional in-app deep link (NULL = none)
    is_read = Column(Boolean, nullable=False, default=False)
    dedup_key = Column(String(255), nullable=True)      # optional idempotency handle (NULLs distinct)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    read_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint('user_id', 'dedup_key', name='uq_notification_user_dedup'),
        Index('idx_notification_user_created', 'user_id', 'created_at'),
        Index('idx_notification_user_unread', 'user_id', 'is_read'),
    )


class NoticeLedger(Base):
    """What a person has already been told once, kept apart from the notification itself.

    A notice meant to be given once per thing (the reminder before a share or a link expires, the word
    that a file arrived on an upload link within the hour) used to be deduplicated by the notification
    row's UNIQUE(user_id, dedup_key) alone; dismissing the notification deletes that row, so the next
    sweep or upload wrote the notice, and sent its email, again. A row here is written in the same
    savepoint as the notification and outlives its dismissal; a collision on it means "already told".
    A reminder of an event has a second row until a page of the person has shown it or it goes to their devices, which
    is deleted then (app/core/calendar_reminders.py).
    Rows hold no name or text, only the recipient and the key (the kind and id of the thing and the
    date, or the link and the hour), and the reminder sweep deletes them after 30 days. A whole new
    table, created by create_all(), so it needs no lightweight-migration entry; the user_id FK cascades
    so deleting a user takes their rows with it.
    """
    __tablename__ = 'notice_ledger'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    dedup_key = Column(String(255), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint('user_id', 'dedup_key', name='uq_notice_ledger_user_dedup'),
        Index('idx_notice_ledger_created', 'created_at'),
    )


class Contact(Base):
    """Two people who accepted each other as contacts (app/core/contacts.py): one row per pair, the two ids in a fixed
    order (the smaller first, as PostgreSQL compares uuids and Python compares uuid.UUID), so a pair is stored once
    and "are A and B contacts" is one probe of the primary key. Holds nothing but the two ids and when the pair was
    made. No relationship: the database deletes the row with either account (ON DELETE CASCADE), as it deletes
    notifications. A whole new table, created by create_all(), so it needs no lightweight-migration entry."""
    __tablename__ = 'contacts'

    user_a_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    user_b_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        CheckConstraint('user_a_id < user_b_id', name='ck_contact_order'),
        Index('idx_contact_b', 'user_b_id'),
    )


class ContactRequest(Base):
    """One person's request to another to become contacts (app/core/contacts.py). It carries nothing but who asked
    whom and when: no message, no text of any kind, by construction. ``state``: ``pending``; ``declined`` (the
    requester still sees it as waiting, and cannot ask the same person again while it stands); ``withdrawn``, by its
    requester, listed to nobody, whether it waited or had been declined (``decided_at``, set by a decline, says
    which): asking again brings the same row back as it was, so a requester cannot tell a decline by withdrawing and
    asking again. An accepted request is deleted as its contact is made. Written only for a request that was
    delivered: a request to
    someone who does not exist or who hides from the requester writes no row. The database deletes it with either
    account. A whole new table, created by create_all(), so it needs no lightweight-migration entry."""
    __tablename__ = 'contact_requests'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    from_user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    to_user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    state = Column(String(16), nullable=False, default='pending')
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    decided_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint('from_user_id', 'to_user_id', name='uq_contact_request_pair'),
        Index('idx_contact_request_to', 'to_user_id', 'state'),
    )


class ChatConversation(Base):
    """A conversation of the chat (app/core/chat.py): ``direct`` between two people, or a named ``group``. A direct
    conversation has its pair in ``direct_key`` (the two ids in order, the smaller first), unique, so two people
    have one direct conversation however both start it. A group's name is sealed at rest in ``enc_title``
    (security.encrypt_chat_field, bound to this row). ``last_seq`` is the sequence number of its newest message,
    which the list and the unread counts compare with each member's own marks. A whole new table, created by
    create_all(), so it needs no lightweight-migration entry."""
    __tablename__ = 'chat_conversations'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind = Column(String(16), nullable=False, default='direct')
    enc_title = Column(Text, nullable=True)
    direct_key = Column(String(80), nullable=True, unique=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_message_at = Column(DateTime, nullable=True)
    last_seq = Column(BigInteger, nullable=False, default=0, server_default='0')
    # A secure room's channel (app/core/rooms.py): a group of the room ``room_id``, ``channel`` ``general`` (every
    # member of the room) or ``private`` (chosen members), and ``internal_only`` when nobody from outside the vault may
    # be in it. None for a chat of the Chats page. Nullable and added by the boot DDL as well, so a database made by
    # an earlier build of the chat reads the table without them.
    room_id = Column(UUID(as_uuid=True), ForeignKey('rooms.id', ondelete='CASCADE'), nullable=True, index=True)
    channel = Column(String(16), nullable=True)
    internal_only = Column(Boolean, nullable=True)

    __table_args__ = (
        CheckConstraint("kind IN ('direct', 'group')", name='ck_chat_conversation_kind'),
        Index('idx_chat_conversation_last', 'last_message_at'),
    )


class ChatMember(Base):
    """One person in one conversation, with their own marks: the newest message they read (``last_read_seq``),
    where they cleared the conversation for themselves (``cleared_seq``, set by "delete chat for me": they see only
    what came after it, and the conversation leaves their list until something new arrives), the message that was
    newest when they joined (``joined_seq``: a person added to a group sees what is said from then on), and whether
    they muted it. Leaving a group deletes the row. Deleted with the account or the conversation."""
    __tablename__ = 'chat_members'

    conversation_id = Column(UUID(as_uuid=True), ForeignKey('chat_conversations.id', ondelete='CASCADE'),
                             primary_key=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    place = Column(String(16), nullable=False, default='member')
    joined_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    joined_seq = Column(BigInteger, nullable=False, default=0, server_default='0')
    last_read_seq = Column(BigInteger, nullable=False, default=0, server_default='0')
    cleared_seq = Column(BigInteger, nullable=False, default=0, server_default='0')
    cleared_at = Column(DateTime, nullable=True)
    muted = Column(Boolean, nullable=False, default=False, server_default='false')
    # In a secure room's channel: the person is in it because of their room role (a room's admins are in every
    # channel, its overseers in every one not internal-only), not because someone added them. Such a membership
    # follows the role and sees the channel from its start (an overseer from outside seated after the channel was
    # made: from the newest message then, app/core/rooms.py _sync). NULL: false. Nullable and added by the boot DDL.
    by_role = Column(Boolean, nullable=True)

    __table_args__ = (
        CheckConstraint("place IN ('owner', 'member')", name='ck_chat_member_place'),
        Index('idx_chat_member_user', 'user_id'),
    )


class ChatGroupInvite(Base):
    """An invitation to a group chat waiting for its answer (app/core/group_invites.py): the person ``user_id`` may
    join the group, and ``invited_by`` asked them. Deleted once it is accepted, declined or withdrawn, and with the
    group or either account. A whole new table, created by create_all(), so it needs no lightweight-migration
    entry; an earlier release does not read it."""
    __tablename__ = 'chat_group_invites'

    conversation_id = Column(UUID(as_uuid=True), ForeignKey('chat_conversations.id', ondelete='CASCADE'),
                             primary_key=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    invited_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_chat_group_invite_user', 'user_id'),
        Index('idx_chat_group_invite_by', 'invited_by'),
    )


class ChatMessage(Base):
    """One message. ``seq`` orders every message of the deployment (a conversation's messages in the order they were
    written) and is what pages of history, the unread counts and the socket's nudges name; ``id`` is the message's
    name in the routes. The text is sealed at rest in ``enc_body`` (security.encrypt_chat_field, bound to ``id``);
    deleting a message for everyone empties it and sets ``deleted_at``, so the others see that a message was deleted
    and nothing of it. ``client_id``: the sender's own name for the message, so a send retried after a lost answer
    finds the message already written instead of writing a second; on the line of a call that somebody missed, its mark
    (app/core/chat.py MISSED_CALL). ``kind`` ``system`` is a line the server writes (someone joined, left, renamed the
    group, a call), its body a sealed JSON object naming the accounts by id. Deleted with
    the conversation, with its sender's account, and by the retention job (chat_retention_days)."""
    __tablename__ = 'chat_messages'

    seq = Column(BigInteger().with_variant(Integer, 'sqlite'), primary_key=True, autoincrement=True)
    id = Column(UUID(as_uuid=True), nullable=False, unique=True, default=uuid.uuid4)
    conversation_id = Column(UUID(as_uuid=True), ForeignKey('chat_conversations.id', ondelete='CASCADE'),
                             nullable=False)
    sender_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=True)
    kind = Column(String(16), nullable=False, default='text')
    enc_body = Column(Text, nullable=True)
    client_id = Column(String(64), nullable=True)
    reply_to_id = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    edited_at = Column(DateTime, nullable=True)
    deleted_at = Column(DateTime, nullable=True)

    __table_args__ = (
        CheckConstraint("kind IN ('text', 'system')", name='ck_chat_message_kind'),
        UniqueConstraint('conversation_id', 'sender_id', 'client_id', name='uq_chat_message_client'),
        Index('idx_chat_message_conversation', 'conversation_id', 'seq'),
        Index('idx_chat_message_created', 'created_at'),
        # What a deleted account's messages are found by, as its files are (idx_file_uploaded_by).
        Index('idx_chat_message_sender', 'sender_id', postgresql_where=text('sender_id IS NOT NULL'),
              sqlite_where=text('sender_id IS NOT NULL')),
    )


class ChatMessageHide(Base):
    """A message one person deleted for themselves: hidden from them, unchanged for everyone else."""
    __tablename__ = 'chat_message_hides'

    message_id = Column(UUID(as_uuid=True), ForeignKey('chat_messages.id', ondelete='CASCADE'), primary_key=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)

    __table_args__ = (Index('idx_chat_message_hide_user', 'user_id'),)


class ChatAttachment(Base):
    """A file sent with a message, as one person holds it: the sender's row points at the file they sent (``state``
    ``source``), and each recipient's at their own copy in their default vault's Shared folder (``delivered``), or
    says why they have none (``failed``, ``reason``), or waits for it (``pending``). Each person sees only the rows they
    hold. In a room's channel a file is not copied: one row per file (``ref``, held by the sender) points at the file in
    the room's vault, and every reader of the channel sees it. The file's name and type are sealed at rest in
    ``enc_meta`` (a JSON object, security.encrypt_chat_field, bound to ``id``), so the attachment still reads when the
    file has gone. ``file_id`` is emptied when the file is deleted or moved to another vault (a move between vaults
    makes a new file); ``sent_file_id`` keeps the id it had when the row was written, so a case can still open a file
    a legal hold kept after it was deleted."""
    __tablename__ = 'chat_attachments'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    message_id = Column(UUID(as_uuid=True), ForeignKey('chat_messages.id', ondelete='CASCADE'), nullable=False)
    holder_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='SET NULL'), nullable=True)
    file_id = Column(UUID(as_uuid=True), ForeignKey('files.id', ondelete='SET NULL'), nullable=True)
    enc_meta = Column(Text, nullable=True)
    size_bytes = Column(BigInteger, nullable=False, default=0)
    state = Column(String(16), nullable=False, default='source')
    reason = Column(String(64), nullable=True)
    position = Column(Integer, nullable=False, default=0)
    # While a recipient's copy waits (``pending``): the file it is copied from. Emptied once it is made or failed.
    source_file_id = Column(UUID(as_uuid=True), nullable=True)
    # The file the row pointed at when it was written (the file sent, the copy made, the file referenced). No foreign
    # key and never emptied: a file deleted under a legal hold is kept under the same id, and a case opens it by this.
    sent_file_id = Column(UUID(as_uuid=True), nullable=True)
    # A copy's row and its file are written in one transaction, the file first.
    file = relationship('File', foreign_keys=[file_id])

    __table_args__ = (
        CheckConstraint("state IN ('source', 'pending', 'delivered', 'failed', 'ref')",
                        name='ck_chat_attachment_state'),
        Index('idx_chat_attachment_message', 'message_id', 'holder_id'),
        Index('idx_chat_attachment_file', 'file_id'),
        Index('idx_chat_attachment_holder', 'holder_id'),
        Index('idx_chat_attachment_sent_file', 'sent_file_id'),
    )


class ChatCall(Base):
    """An audio or video call between the two people of a direct conversation (app/core/calls.py). The call itself
    runs between their browsers; the server keeps only who called whom, when, the kind, how it ended, and the
    browser tab of each side (``caller_device``, ``callee_device``: random names a tab picks for itself, so the
    call's setup messages reach the tab that answered and not the person's other tabs). ``caller_seen_at``,
    ``callee_seen_at``: each side's last sign of life, so a call one browser left ends by itself. ``media``: the version
    of the calls' encryption its pages speak (none: pages from before it); ``callee_key``: the public key of the tab
    that answered, for the caller's page, only while the call goes on; ``round``, ``round_at``: the last check that
    nobody is in the middle and, while the call goes on, when it began. Deleted with the conversation, with either
    account, and by the chat's retention job (chat_retention_days)."""
    __tablename__ = 'chat_calls'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conversation_id = Column(UUID(as_uuid=True), ForeignKey('chat_conversations.id', ondelete='CASCADE'),
                             nullable=False)
    caller_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    callee_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    kind = Column(String(8), nullable=False)
    state = Column(String(8), nullable=False, default='ringing')
    outcome = Column(String(12), nullable=True)
    caller_device = Column(String(32), nullable=False)
    callee_device = Column(String(32), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    answered_at = Column(DateTime, nullable=True)
    ended_at = Column(DateTime, nullable=True)
    caller_seen_at = Column(DateTime, nullable=True)
    callee_seen_at = Column(DateTime, nullable=True)
    media = Column(Integer, nullable=True)
    callee_key = Column(Text, nullable=True)
    round = Column(Integer, nullable=True)
    round_at = Column(DateTime, nullable=True)

    __table_args__ = (
        CheckConstraint("kind IN ('audio', 'video')", name='ck_chat_call_kind'),
        CheckConstraint("state IN ('ringing', 'active', 'ended')", name='ck_chat_call_state'),
        CheckConstraint("outcome IS NULL OR outcome IN ('answered', 'missed', 'declined', 'cancelled', 'busy', "
                        "'failed')", name='ck_chat_call_outcome'),
        Index('idx_chat_call_conversation', 'conversation_id', 'state'),
        Index('idx_chat_call_caller', 'caller_id', 'state'),
        Index('idx_chat_call_callee', 'callee_id', 'state'),
        Index('idx_chat_call_created', 'created_at'),
    )


class ChatGroupCall(Base):
    """A call among the people of a group conversation or a room's channel (app/core/group_calls.py), up to
    group_calls.MAX_PEOPLE at once, each browser connected to each other one (a mesh). The server keeps only that the
    call goes on, its kind, who started it, and when it started and ended; who is in it is in
    ChatGroupCallParticipant. ``media``: the version of the calls' encryption its pages speak (none: pages from before
    it). ``room``: the name of its room at the media server, random, kept until that room is closed.
    ``fell_at``: when that server was found gone and the call went on between the browsers, where it then stays. The
    rest is the numbered list of an encrypted call (app/core/call_list.py): its number, which way the call
    goes, and only while it goes on the names of the keys last told, the keeper and the next in line (names of keys),
    what the keeper sent and owes, and when and how often it was last changed for an ask. Never a secret. Deleted with
    the conversation and by the chat's retention job."""
    __tablename__ = 'chat_group_calls'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conversation_id = Column(UUID(as_uuid=True), ForeignKey('chat_conversations.id', ondelete='CASCADE'),
                             nullable=False)
    started_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    kind = Column(String(8), nullable=False)
    state = Column(String(8), nullable=False, default='active')
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    ended_at = Column(DateTime, nullable=True)
    media = Column(Integer, nullable=True)
    number = Column(Integer, nullable=True)
    path = Column(String(8), nullable=True)
    room = Column(String(32), nullable=True)
    fell_at = Column(DateTime, nullable=True)
    told_names = Column(Text, nullable=True)
    keeper = Column(String(64), nullable=True)
    next_keeper = Column(String(64), nullable=True)
    keeper_since = Column(Integer, nullable=True)
    keeper_sent = Column(Integer, nullable=True)
    owed_at = Column(DateTime, nullable=True)
    keeper_paired_at = Column(DateTime, nullable=True)
    confirmed = Column(Integer, nullable=True)
    secret_at = Column(DateTime, nullable=True)
    took_over_at = Column(DateTime, nullable=True)
    turns = Column(Integer, nullable=True)
    lone_ask_at = Column(DateTime, nullable=True)
    round = Column(Integer, nullable=True)
    round_at = Column(DateTime, nullable=True)

    __table_args__ = (
        CheckConstraint("kind IN ('audio', 'video')", name='ck_chat_group_call_kind'),
        CheckConstraint("state IN ('active', 'ended')", name='ck_chat_group_call_state'),
        Index('idx_chat_group_call_conversation', 'conversation_id', 'state'),
        Index('idx_chat_group_call_created', 'created_at'),
    )


class ChatGroupCallParticipant(Base):
    """One person's place in a group call: the browser tab they are in it from (``device``, a random name the tab
    picked, so setup messages reach that tab only), when they joined, their tab's last sign of life (``seen_at``:
    a tab silent for group_calls.STALE_SECONDS has left), when they came in (``inside_at``: empty while they wait
    outside, app/core/group_calls.py enter), since when that tab shows its screen (``sharing_at``: one
    person at a time in a call; the share ends with the place) and when they left. In an encrypted call also, only while
    they are in it: the tab's public key, the key's name and when it came, the name shown on their tile, and what the
    vault needs to choose who makes the call's secret (app/core/call_list.py: when passed over, the mark of the last
    secret and its number, the last number confirmed and the last asked for, how many keepers its asks changed, whether
    it has stopped, under whom it was out of step); and until the call ends how many checks they began. Deleted with
    the call and with the account."""
    __tablename__ = 'chat_group_call_participants'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    call_id = Column(UUID(as_uuid=True), ForeignKey('chat_group_calls.id', ondelete='CASCADE'), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    device = Column(String(32), nullable=False)
    joined_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # Empty only while the person waits outside, which is written on purpose (null(): a plain None takes the default).
    # Whoever writes nothing here is in: a page that does not wait, and a release that does not know the column.
    inside_at = Column(DateTime, nullable=True, default=datetime.utcnow, server_default=text("CURRENT_TIMESTAMP"))
    seen_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    sharing_at = Column(DateTime, nullable=True)
    left_at = Column(DateTime, nullable=True)
    key = Column(Text, nullable=True)
    key_name = Column(String(64), nullable=True)
    key_at = Column(DateTime, nullable=True)
    shown = Column(String(100), nullable=True)
    passed_at = Column(DateTime, nullable=True)
    tag_n = Column(Integer, nullable=True)
    tag = Column(String(22), nullable=True)
    confirmed = Column(Integer, nullable=True)
    asked = Column(Integer, nullable=True)
    asks_spent = Column(Integer, nullable=True)
    stopped = Column(Boolean, nullable=True)
    out_under = Column(String(64), nullable=True)
    out_cause = Column(Boolean, nullable=True)
    rounds_begun = Column(Integer, nullable=True)

    __table_args__ = (
        Index('idx_chat_group_call_part_call', 'call_id', 'left_at'),
        Index('idx_chat_group_call_part_user', 'user_id', 'left_at'),
    )


class DefaultVault(Base):
    """The one vault each person has as their main vault (app/core/default_vault.py), made the first time it is
    needed. It cannot be deleted while it is the default. Deleted with the account or the vault."""
    __tablename__ = 'default_vaults'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False, unique=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class SystemFolder(Base):
    """A fixed folder of a default vault (``shared``): it cannot be renamed, moved or deleted,
    from the web or over SFTP. Deleted with the folder or the vault."""
    __tablename__ = 'system_folders'

    folder_id = Column(UUID(as_uuid=True), ForeignKey('folders.id', ondelete='CASCADE'), primary_key=True)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    role = Column(String(16), nullable=False)

    __table_args__ = (
        CheckConstraint("role IN ('shared')", name='ck_system_folder_role'),
        UniqueConstraint('vault_id', 'role', name='uq_system_folder_vault_role'),
    )


class Room(Base):
    """A secure room (app/core/rooms.py): a closed space where the deployment's people work with people from
    outside it. Its name is sealed at rest in ``enc_name`` (security.encrypt_chat_field, bound to this row).
    ``state``: ``active``, ``closed`` (read-only, and closed to people from outside) or ``erased`` (what it held
    deleted: the row stays, with its name, dates and admins). ``closes_at``: when it closes by itself (None: when an
    admin closes it). ``retention_days``: how long after closing it is erased (None: the deployment's longest, or
    never while that has no limit). ``max_guests``: the most external members (and open invitations to externals) it takes, set by its
    admins within PLAN_MAX_GUESTS_PER_ROOM (None: the ceiling). A whole new table, created by create_all(); the
    columns and the state added after its first build have lightweight-migration entries, for a database an earlier
    build made."""
    __tablename__ = 'rooms'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    enc_name = Column(Text, nullable=False)
    state = Column(String(16), nullable=False, default='active')
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    closes_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)
    retention_days = Column(Integer, nullable=True)
    erased_at = Column(DateTime, nullable=True)
    max_guests = Column(Integer, nullable=True)
    # Set by its admins: only a sign-in that used a second factor reaches the room. Nullable: NULL is off.
    require_second_factor = Column(Boolean, nullable=True, default=False)

    __table_args__ = (
        CheckConstraint("state IN ('active', 'closed', 'erased')", name='ck_room_state'),
    )


class RoomMember(Base):
    """One person in one room. ``room_role``: ``admin`` (only the deployment's own people: the allow list, the guest
    maximum, the room's life), ``manager`` (channels and their people; an external manager only within the allow
    list) or ``member``. ``overseer``: a manager who reads every channel but those marked internal-only. ``side``:
    for an external, the domain of the address they were let in with (their company in this room); None for the
    deployment's own people. Deleted with the account or the room."""
    __tablename__ = 'room_members'

    room_id = Column(UUID(as_uuid=True), ForeignKey('rooms.id', ondelete='CASCADE'), primary_key=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    room_role = Column(String(16), nullable=False, default='member')
    overseer = Column(Boolean, nullable=False, default=False, server_default='false')
    side = Column(String(255), nullable=True)
    invited_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    joined_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        CheckConstraint("room_role IN ('admin', 'manager', 'member')", name='ck_room_member_role'),
        Index('idx_room_member_user', 'user_id'),
    )


class RoomInvitation(Base):
    """An invitation into a secure room, bound to one ``email`` (lower case) the room's allow list lets in. The link's
    token is shown once; only its peppered hash is kept (``token_prefix`` finds the row). Accepting it takes a
    one-time code sent to the address (its peppered hash in ``code_hash``), unless the account accepting has that
    address confirmed already. Single-use, expiring, revocable; while open it holds a guest place in the room. Its
    state follows from the timestamps. Deleted with the room. A whole new table, created by create_all()."""
    __tablename__ = 'room_invitations'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    room_id = Column(UUID(as_uuid=True), ForeignKey('rooms.id', ondelete='CASCADE'), nullable=False, index=True)
    email = Column(String(320), nullable=False)
    room_role = Column(String(16), nullable=False, default='member')
    token_prefix = Column(String(16), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, unique=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    accepted_at = Column(DateTime, nullable=True)
    accepted_user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    # Who made it, and who could have signed in as them then, as users.made_as: given to the account a guest makes
    # with it, after its maker may have been deleted. NULL: made before this column existed. Added by the lightweight
    # migrations; a release that does not know it ignores it.
    made_as = Column(JSON(none_as_null=True), nullable=True)
    code_hash = Column(String(64), nullable=True)
    code_expires_at = Column(DateTime, nullable=True)
    code_sent_at = Column(DateTime, nullable=True)
    codes_sent = Column(Integer, nullable=False, default=0)
    code_attempts = Column(Integer, nullable=False, default=0)

    __table_args__ = (
        CheckConstraint("room_role IN ('member', 'manager')", name='ck_room_invitation_role'),
    )


class RoomAllowEntry(Base):
    """Who from outside the deployment a room lets in: a whole ``domain`` (any confirmed address at it) or one
    ``address``. A room starts with none, so nobody from outside can join it. ``value`` is lower case. Deleted with
    the room."""
    __tablename__ = 'room_allow_entries'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    room_id = Column(UUID(as_uuid=True), ForeignKey('rooms.id', ondelete='CASCADE'), nullable=False)
    kind = Column(String(16), nullable=False)
    value = Column(String(320), nullable=False)
    added_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    added_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        CheckConstraint("kind IN ('domain', 'address')", name='ck_room_allow_kind'),
        UniqueConstraint('room_id', 'kind', 'value', name='uq_room_allow_entry'),
    )


class SharedItem(Base):
    """A file somebody sent to the person who holds it (``holder_id``), copied into their Shared folder: who sent
    it, when, and from which conversation, for the file browser to show beside the file. The row follows the file
    within its vault (a move to another folder keeps it); a move to another vault makes a new file without it.
    Deleted with the file or the holder's account; the sender's id is emptied when their account is deleted."""
    __tablename__ = 'shared_items'

    file_id = Column(UUID(as_uuid=True), ForeignKey('files.id', ondelete='CASCADE'), primary_key=True)
    holder_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    sender_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    conversation_id = Column(UUID(as_uuid=True), ForeignKey('chat_conversations.id', ondelete='SET NULL'),
                             nullable=True)
    via = Column(String(16), nullable=False, default='chat')
    shared_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    file = relationship('File', foreign_keys=[file_id])     # written with its file, the file first

    __table_args__ = (Index('idx_shared_item_holder', 'holder_id'),)


class Note(Base):
    """A personal note (title + free text), owned by ONE account.

    A WHOLE NEW TABLE, so init_db()'s create_all() builds it on already-deployed vaults without a
    lightweight-migration entry (create_all never ALTERs). The server can read a note unless its owner had it
    encrypted in the browser (the ``sealed_`` columns); "hidden" is a UI privacy mask, not encryption. Every
    read/write MUST be filtered to the requesting account (owner_id), and the FK cascades so deleting a user takes
    their notes with it.

    "Send note" is a SNAPSHOT COPY, never a live share (Q2b): sending note N to user B inserts a NEW
    row owned by B with sent_from_user_id/-_name set and adopted=False — it appears in B's "sent to
    me" list. B may edit their copy freely (it is theirs) and "add to my notes" flips adopted=True so
    it joins B's own notes. No cascade, no revoke: the sender's later edits never touch B's copy.
    """
    __tablename__ = 'notes'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    # Text, not String(255): sealed at rest (marker + ciphertext), which no longer fits 255. The boot
    # DDL widens the same column on an already-deployed DB; here it makes create_all build it as TEXT.
    title = Column(Text, nullable=False, default='')
    body = Column(Text, nullable=False, default='')
    # Goes up by one with every change of the title or the text (PATCH /notes/{id}), and with nothing else: a save that
    # says which one it began from is refused when another came first. A sent copy begins at 1.
    revision = Column(Integer, nullable=False, default=1, server_default='1')
    is_favorite = Column(Boolean, nullable=False, default=False)
    # A received copy carries who sent it; a self-authored note leaves these NULL. sent_from_user_id
    # SET NULL on the sender's deletion keeps the recipient's copy (only the attribution is lost).
    sent_from_user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'),
                               nullable=True)
    sent_from_name = Column(String(255), nullable=True)
    # False on a freshly-received copy (shows under "sent to me"); True once the recipient adopts it
    # (or always True for a self-authored note). "My notes" = adopted rows; "sent to me" = the rest.
    adopted = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    # The note as its owner's browser encrypted it (app/core/note_encryption.py): its key, wrapped, as base64, and its
    # text, both as they came; which key of the owner it was wrapped for, the SHA-384 of the public one; and the
    # revision they were made for, without which they do not open: the note's current one, unless an older release
    # changed the note (app/core/note_migrations.py). The server opens neither. Three states:
    # - readable: all five NULL, title and body are the note;
    # - beside: key and text are there and sealed_at is NULL: title and body are still the note, and the encrypted one
    #   waits for its browser to have read it back;
    # - encrypted: sealed_at is set, and title and body hold the words of PLACEHOLDER_TITLE and PLACEHOLDER_BODY.
    # Read only where they are asked for: a text can be megabytes long.
    sealed_key = deferred(Column(Text, nullable=True), group='sealed')
    sealed_text = deferred(Column(LargeBinary, nullable=True), group='sealed')
    sealed_key_sha384 = Column(String(96), nullable=True)
    sealed_revision = Column(Integer, nullable=True)
    sealed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index('idx_note_owner_adopted', 'owner_id', 'adopted'),
        Index('idx_note_sealed', 'owner_id', postgresql_where=text('sealed_key IS NOT NULL')),
        CheckConstraint('(sealed_key IS NULL) = (sealed_text IS NULL) AND (sealed_key IS NULL) = '
                        '(sealed_revision IS NULL) AND (sealed_key IS NULL) = (sealed_key_sha384 IS NULL)',
                        name='ck_note_sealed_pair'),
        CheckConstraint('sealed_at IS NULL OR sealed_key IS NOT NULL', name='ck_note_sealed_at'),
    )


class NoteLinkTag(Base):
    """Admin-owned policy template for a PUBLIC note link ("Links" feature).

    A tag is a security FLOOR: a user creating a public link with it may only TIGHTEN each axis
    (longer token, sooner expiry, fewer uses, add a secret) — never loosen it (a tag that requires a
    password can't have it removed). Public note links are anonymous, so the tag governs how hard the
    link is to reach. A WHOLE NEW TABLE, created by create_all (additive; no migration). The
    create-allowlist mirrors ShareTag and is evaluated LIVE via sharing_policy.user_can_create_with_tag.
    """
    __tablename__ = 'note_link_tags'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    # Presentation for the "Shared (by me)" tiles.
    border_color = Column(String(20), nullable=True)   # e.g. 'indigo' / a hex
    icon = Column(String(40), nullable=True)           # an i-* icon name

    # --- Link policy (the FLOOR) ---
    # Token length: floor on the URL id. 6 is the "easy" minimum; the default tier uses 10-12.
    min_token_len = Column(Integer, nullable=False, default=10)
    # Expiry ceiling/default in hours. NULL default_ttl = no default expiry; NULL max_ttl = no ceiling.
    default_ttl_hours = Column(Integer, nullable=True)
    max_ttl_hours = Column(Integer, nullable=True)
    # Secret requirement: 'none' (user MAY add one), 'pin', or 'password' (mandated — user can't remove).
    require_secret = Column(String(16), nullable=False, default='none')
    min_pin_len = Column(Integer, nullable=False, default=4)          # 4 | 6 | 8
    password_min_len = Column(Integer, nullable=False, default=8)
    password_require_alnum = Column(Boolean, nullable=False, default=False)
    # Max redemptions cap. NULL = unlimited (within the tag).
    max_uses_cap = Column(Integer, nullable=True)
    # The target kinds a link under this tag may expose: any subset of ('note','file','folder').
    # Default ['note'] so a tag NEVER silently permits file/folder exposure — an admin opts a tag
    # into files explicitly. On upgrade every existing tag is backfilled to ['note'] (boot DDL).
    allowed_targets = Column(JSON, nullable=False, default=lambda: ["note"])

    # --- Create-allowlist (LIVE; who may create a public link with this tag) — mirrors ShareTag ---
    allowed_department_ids = Column(JSON, nullable=False, default=list)
    allowed_user_ids = Column(JSON, nullable=False, default=list)
    blocked_user_ids = Column(JSON, nullable=False, default=list)
    auto_enroll_new_users = Column(Boolean, nullable=False, default=False)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)


class NoteLink(Base):
    """A PUBLIC, anonymous, tokenized SNAPSHOT of one note ("Links" feature).

    The platform's first anonymous read path. Reachable by anyone holding the token (no login),
    optionally behind a PIN/password, so the title/body are FROZEN at creation (title_snapshot/
    body_snapshot) — the link never reflects later edits to the source note, and revoking/deleting
    the note leaves the snapshot intact. The server reads a snapshot and hands its words to whoever opens the link,
    unless its owner's browser encrypted it (``encrypted``, the ``sealed_`` columns): then only the page that opens
    the link can, with the key in the address after the '#', which never reaches the server. The effective policy is
    resolved at creation from the NoteLinkTag floor + the owner's tightening (note_link_policy.resolve_link_policy)
    and PERSISTED here, so a later tag edit/delete never changes an existing link. A whole new table, created by
    create_all (additive; no migration).
    """
    __tablename__ = 'note_public_links'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    # The tag it was created under (for the "Shared (by me)" tile colour/icon). SET NULL so an admin
    # can delete a tag without destroying links — the frozen policy below still governs the link.
    tag_id = Column(UUID(as_uuid=True), ForeignKey('note_link_tags.id', ondelete='SET NULL'), nullable=True)

    # Legacy plaintext URL token. As of the token-hash release the token is stored HASHED
    # (token_hash below), like PublicLink; this column is NULLED at creation and back-filled to NULL
    # for existing rows by the boot migration, and dropped in a later release once the hash is
    # populated and verified. Kept nullable (and no longer NOT NULL) for that migration window.
    token = Column(String(64), nullable=True, index=True)
    # sha256 of the opaque base62 URL token (never the token itself). The unique lookup key; a
    # partial-unique index (WHERE token_hash IS NOT NULL) is added by the boot DDL.
    token_hash = Column(String(64), nullable=True, index=True)
    token_len = Column(Integer, nullable=False)
    # OPTIONAL owner-encrypted re-copy of the URL token, wrapped CLIENT-side to the owner's ECC
    # public key so only the owner's client can decrypt it ("Show link again"). The server stores it
    # OPAQUE and never decrypts it; NULL when the creating client stored none (one-time-show only).
    token_enc = Column(Text, nullable=True)
    # A short plain-text message from the owner, shown on the public page (capped server-side).
    message = Column(Text, nullable=True)

    # Frozen content snapshot. Text (not String(255)): sealed at rest like the note it copies; the
    # boot DDL widens the same column on an already-deployed DB.
    title_snapshot = Column(Text, nullable=False, default='')
    body_snapshot = Column(Text, nullable=False, default='')
    # A copy encrypted in the owner's browser (docs/design/vault-note-encryption-v1.md): title, text and message under a
    # key that stands in the link's address and never comes here, and that key wrapped to the owner. Both or neither.
    # With them the two snapshots hold words that stand in, and ``message`` is NULL. Read only where asked for.
    sealed_key = deferred(Column(Text, nullable=True), group='sealed')
    sealed_text = deferred(Column(LargeBinary, nullable=True), group='sealed')
    # Said beside them, so that a list tells an encrypted link without reading them.
    encrypted = Column(Boolean, nullable=False, default=False, server_default=text('false'))

    # Frozen effective policy (resolved from the tag floor + owner tightening at creation).
    secret_kind = Column(String(16), nullable=False, default='none')   # none | pin | password
    password_hash = Column(String(255), nullable=True)                 # Argon2 of the PIN/password
    expires_at = Column(DateTime, nullable=True)                       # NULL = no expiry
    max_uses = Column(Integer, nullable=True)                          # NULL = unlimited

    use_count = Column(Integer, nullable=False, default=0)             # counts toward max_uses
    view_count = Column(Integer, nullable=False, default=0)            # total successful views
    last_viewed_at = Column(DateTime, nullable=True)
    revoked = Column(Boolean, nullable=False, default=False)

    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_note_link_owner', 'owner_id'),
        CheckConstraint('encrypted = (sealed_key IS NOT NULL) AND encrypted = (sealed_text IS NOT NULL)',
                        name='ck_note_link_sealed'),
    )


class PublicLink(Base):
    """A PUBLIC, anonymous, tokenized grant to download one FILE or one FOLDER (one level) of a
    Standard vault -- the file/folder counterpart of NoteLink ("secure send"). Reachable by anyone
    holding the token (no login), optionally behind a PIN/password. Unlike NoteLink it does NOT snapshot
    content: it points at the LIVE file/folder and streams it on demand, and its FKs cascade from the
    target (vault/file/folder), so a link can never outlive what it points at. The effective policy is
    frozen at creation from the NoteLinkTag floor + the owner's tightening (note_link_policy.
    resolve_link_policy, reused unchanged) and PERSISTED here, so a later tag edit never changes an
    existing link. A whole new table, created by create_all (additive; no migration).

    The URL token is stored HASHED (sha256), NEVER in plaintext: the token IS the credential and lives
    only in the shared URL, so a database leak must not hand an attacker working links. Lookups hash the
    presented token; the plaintext is shown to the owner exactly once, at creation.
    """
    __tablename__ = 'public_links'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    # The tag it was created under (colour/icon on the owner's card). SET NULL so an admin can delete a
    # tag without destroying links -- the frozen policy below still governs the link.
    tag_id = Column(UUID(as_uuid=True), ForeignKey('note_link_tags.id', ondelete='SET NULL'), nullable=True)

    # sha256 of the opaque base62 URL token (never the token itself). Unique + indexed for O(1) lookup.
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    token_len = Column(Integer, nullable=False)   # length of the plaintext token (for the policy display)
    # Owner-encrypted re-copy of the URL token (see NoteLink.token_enc). Opaque, client-wrapped,
    # server never decrypts; NULL when none was stored.
    token_enc = Column(Text, nullable=True)
    # A short plain-text message from the owner, shown on the public page (capped server-side).
    message = Column(Text, nullable=True)

    # The LIVE target. Cascades from vault/file/folder, so the link dies with what it points at.
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    target_type = Column(String(8), nullable=False)   # 'file' | 'folder'
    target_file_id = Column(UUID(as_uuid=True), ForeignKey('files.id', ondelete='CASCADE'), nullable=True)
    target_folder_id = Column(UUID(as_uuid=True), ForeignKey('folders.id', ondelete='CASCADE'), nullable=True)

    # Frozen effective policy (resolved from the tag floor + owner tightening at creation).
    secret_kind = Column(String(16), nullable=False, default='none')   # none | pin | password
    password_hash = Column(String(255), nullable=True)                 # Argon2 of the PIN/password
    expires_at = Column(DateTime, nullable=True)                       # NULL = no expiry
    max_uses = Column(Integer, nullable=True)                          # NULL = unlimited

    use_count = Column(Integer, nullable=False, default=0)             # successful redemptions (caps at max_uses)
    download_count = Column(Integer, nullable=False, default=0)        # files streamed (owner card / admin oversight)
    bytes_served = Column(BigInteger, nullable=False, default=0)
    revoked = Column(Boolean, nullable=False, default=False)

    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_used_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index('idx_public_link_owner', 'owner_id'),
        Index('idx_public_link_vault', 'vault_id'),
        # As a share's (above).
        Index('idx_public_link_target_file', 'target_file_id', postgresql_where=text('target_file_id IS NOT NULL'),
              sqlite_where=text('target_file_id IS NOT NULL')),
        Index('idx_public_link_target_folder', 'target_folder_id',
              postgresql_where=text('target_folder_id IS NOT NULL'),
              sqlite_where=text('target_folder_id IS NOT NULL')),
    )


class ReceiverTag(Base):
    """Admin-owned policy template for a RECEIVER ("Upload links" — anonymous INBOUND uploads).

    The receiver twin of NoteLinkTag: a security FLOOR that a user creating a receiver may only
    TIGHTEN (stronger link secret, shorter TTL, smaller per-file / total caps, shorter retention,
    fewer uploads). `kind_floor='confidential'` FORCES the browser password-envelope on every receiver
    minted under the tag. A WHOLE NEW TABLE, created by create_all (additive; no migration). The
    create-allowlist mirrors ShareTag / NoteLinkTag and is evaluated LIVE via
    sharing_policy.user_can_create_with_tag.
    """
    __tablename__ = 'receiver_tags'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    # Presentation for the "Upload links" tiles.
    border_color = Column(String(20), nullable=True)
    icon = Column(String(40), nullable=True)

    # --- Link-reachability floor (how hard the UPLOAD page is to reach) — mirrors NoteLinkTag ---
    min_token_len = Column(Integer, nullable=False, default=10)
    default_ttl_hours = Column(Integer, nullable=True)
    max_ttl_hours = Column(Integer, nullable=True)
    require_secret = Column(String(16), nullable=False, default='none')   # 'none' | 'pin' | 'password'
    min_pin_len = Column(Integer, nullable=False, default=4)
    password_min_len = Column(Integer, nullable=False, default=8)
    password_require_alnum = Column(Boolean, nullable=False, default=False)

    # --- Receiver-specific floor ---
    # 'confidential' forces the client-side password envelope; 'standard' leaves it optional-off.
    kind_floor = Column(String(16), nullable=False, default='standard')
    # Upload/size/retention ceilings. NULL = unlimited (within the tag).
    max_uploads_cap = Column(Integer, nullable=True)
    max_file_bytes_cap = Column(BigInteger, nullable=True)
    max_total_bytes_cap = Column(BigInteger, nullable=True)
    retention_max_days = Column(Integer, nullable=True)
    retention_default_days = Column(Integer, nullable=True)

    # --- Create-allowlist (LIVE; who may create a receiver with this tag) — mirrors ShareTag ---
    allowed_department_ids = Column(JSON, nullable=False, default=list)
    allowed_user_ids = Column(JSON, nullable=False, default=list)
    blocked_user_ids = Column(JSON, nullable=False, default=list)
    auto_enroll_new_users = Column(Boolean, nullable=False, default=False)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)


class Receiver(Base):
    """A RECEIVER ("Upload link"): an anonymous INBOUND drop that lets anyone with the URL upload files
    into a dedicated Standard vault the owner pays for.

    A receiver WRAPS a Standard vault (one-to-one, `vault_id` UNIQUE): the vault holds the arrived
    files and the owner browses/downloads them in the ordinary vault view, while this row freezes the
    policy the wrapper enforces (per-file + total caps, retention, upload count, link secret). The URL
    token is a bearer credential and is stored HASHED (sha256 `token_hash`), shown once at creation —
    like PublicLink and the internal share link. A `kind='confidential'` receiver additionally carries
    a client-side password `envelope`. A WHOLE NEW TABLE (create_all; additive).
    """
    __tablename__ = 'receivers'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    # The dedicated vault this receiver drops into (deleting the vault deletes the receiver).
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'),
                      nullable=False, unique=True)
    tag_id = Column(UUID(as_uuid=True), ForeignKey('receiver_tags.id', ondelete='SET NULL'), nullable=True)
    label = Column(String(120), nullable=True)                 # owner-facing name (the vault name is random)
    kind = Column(String(16), nullable=False, default='standard')   # 'standard' | 'confidential'

    # The URL token: stored HASHED, shown once at creation.
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    token_len = Column(Integer, nullable=False)
    # Optional LINK secret (a PIN/password to reach the upload page — distinct from the file envelope).
    secret_kind = Column(String(16), nullable=False, default='none')
    password_hash = Column(String(255), nullable=True)
    # Confidential only: the client-side password-envelope descriptor {v, kdf, iterations, salt, verifier}.
    envelope = Column(JSON, nullable=True)

    expires_at = Column(DateTime, nullable=True)               # NULL = never
    max_uploads = Column(Integer, nullable=True)               # NULL = unlimited
    upload_count = Column(Integer, nullable=False, default=0)
    # Frozen policy the wrapper enforces on the vault.
    max_file_bytes = Column(BigInteger, nullable=True)         # per-file cap; NULL = the vault/deployment cap
    max_total_bytes = Column(BigInteger, nullable=True)        # the receiver vault's size_limit
    # In-flight bytes reserved by open anonymous upload sessions (reserve-at-open; refunded on
    # finalize / abort / expiry). The invariant is stored_bytes + reserved_bytes <= max_total_bytes,
    # so N concurrent anonymous uploads can't race past the cap.
    reserved_bytes = Column(BigInteger, nullable=False, default=0)
    retention_days = Column(Integer, nullable=True)            # uploads expire after this many days
    # Whether the link was given the days what it received is kept after it ends (receiver_keep_days_after_close):
    # set when it is made, receives a file, is extended or ends while they are set (app/core/upload_link_deadlines.py,
    # _expiry_on), and never cleared. Only such a link's vault goes, with the link, once the link has ended and nothing
    # is left in it (app/core/emptied_link_vaults.py). NULL on a link never given them, every link made before this
    # column among them, whose vault never goes so. Nullable, no default; an older release ignores it.
    keep_days_applied = Column(Boolean, nullable=True)

    paused = Column(Boolean, nullable=False, default=False)    # temporarily stop accepting uploads
    revoked = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_upload_at = Column(DateTime, nullable=True)
    # A short plain-text message from the owner, shown on the upload page (capped server-side).
    message = Column(Text, nullable=True)
    # Owner-encrypted re-copy of the URL token (see NoteLink.token_enc). Opaque, client-wrapped.
    token_enc = Column(Text, nullable=True)
    # The first 16 characters of the hash of the address the copy is of. An upload link's address can be
    # replaced; a copy whose mark is not the link's own is of an address that no longer works, and counts
    # as no copy at all.
    token_enc_for = Column(String(16), nullable=True)

    __table_args__ = (
        Index('idx_receiver_owner', 'owner_id'),
        Index('idx_receiver_vault', 'vault_id'),
    )


class ReceiverUploadSession(Base):
    """Binds one anonymous chunked-upload session to the receiver it belongs to, so a session minted
    against receiver A can never be finalized against another vault. Carries the IP and (for a
    secret-gated receiver) the proven link-secret hash the anonymous uploader presented. Deleting the
    chunked session (or the receiver) deletes this row. A WHOLE NEW TABLE (create_all; additive)."""
    __tablename__ = 'receiver_upload_sessions'

    session_id = Column(UUID(as_uuid=True),
                        ForeignKey('chunked_upload_sessions.id', ondelete='CASCADE'), primary_key=True)
    receiver_id = Column(UUID(as_uuid=True), ForeignKey('receivers.id', ondelete='CASCADE'), nullable=False)
    secret_hash = Column(String(64), nullable=True)            # proof the link secret was satisfied (if any)
    client_ip = Column(ClientAddress(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_receiver_upload_session_receiver', 'receiver_id'),
    )


# --- Transparent note-content sealing (personal notes + public-link snapshots) ---------------
# Notes store title/body sealed at rest (a self-describing 'nenc1:' marker + AES-GCM keyed per row);
# the public note LINK stores a frozen title_snapshot/body_snapshot the same way. Decrypt on
# load/refresh into the same attribute via set_committed_value (no write-back), so every reader keeps
# using note.title / note.body / link.*_snapshot unchanged. A legacy plaintext value (unmarked) is
# left as-is; a marked value that does not decrypt (e.g. a user who literally typed the marker text,
# before the boot backfill sealed it) is also left as-is -- never surfacing a placeholder as content.
from sqlalchemy.orm import object_session as _object_session  # noqa: E402


def _decrypt_note_fields(target, *_args):
    from app.core.database import carries
    from app.core.security import is_note_sealed, note_fields_opener
    opened = note_fields_opener()
    for _field in ('title', 'body'):
        _v = getattr(target, _field, None)
        if is_note_sealed(_v):
            carries(_object_session(target), _v)
            try:
                _sa_attributes.set_committed_value(
                    target, _field, opened(target.id, _v, _field))
            except Exception:  # noqa: BLE001 — marker-prefixed non-seal / wrong key: read as-is
                pass


def _decrypt_notelink_snapshot(target, *_args):
    from app.core.database import carries
    from app.core.security import is_note_sealed, note_fields_opener
    opened = note_fields_opener()
    for _field in ('title_snapshot', 'body_snapshot'):
        # Only what was read: a list that leaves the long text out (defer) must not fetch it here, a row at a time.
        # Asked for later, it comes with a 'refresh', which decrypts it then.
        _v = target.__dict__.get(_field)
        if is_note_sealed(_v):
            carries(_object_session(target), _v)
            try:
                _sa_attributes.set_committed_value(
                    target, _field, opened(target.id, _v, _field))
            except Exception:  # noqa: BLE001
                pass


def _seal_note_content_before_flush(session, _flush_context, _instances):
    """Seal note/link content at flush, so no write site can miss it (the in-place marker diverges the
    ORM's committed value from the DB, so a plaintext write-back would silently unseal). Seals only
    content that is NEW or was MODIFIED this flush -- keyed off the attribute HISTORY, not the marker,
    so an unrelated update never re-encrypts unchanged content and a value whose plaintext starts with
    the marker is still sealed. Assigns the row id first, since the per-row key needs it."""
    from sqlalchemy import inspect as _sa_inspect
    from app.core.security import encrypt_note_field
    _specs = ((Note, ('title', 'body')), (NoteLink, ('title_snapshot', 'body_snapshot')))
    for _obj in list(session.new) + list(session.dirty):
        for _model, _fields in _specs:
            if not isinstance(_obj, _model):
                continue
            _is_new = _obj in session.new
            if _is_new and getattr(_obj, 'id', None) is None:
                _obj.id = uuid.uuid4()
            _insp = _sa_inspect(_obj)
            for _field in _fields:
                if _is_new or _insp.attrs[_field].history.has_changes():
                    _val = getattr(_obj, _field, None)
                    if _val:                       # empty '' stays '' (read-old returns '')
                        setattr(_obj, _field, encrypt_note_field(_obj.id, _val, _field))
            break


from sqlalchemy.orm import Session as _SaSessionForNoteSeal
_sa_event.listen(Note, 'load', _decrypt_note_fields)
_sa_event.listen(Note, 'refresh', _decrypt_note_fields)
# An account's address that changes is no longer confirmed, whatever path changed it (app/core/email_confirmation.py).
from app.core.email_confirmation import address_changed as _address_changed  # noqa: E402
_sa_event.listen(User.email, 'set', _address_changed, active_history=True)
_sa_event.listen(NoteLink, 'load', _decrypt_notelink_snapshot)
_sa_event.listen(NoteLink, 'refresh', _decrypt_notelink_snapshot)
_sa_event.listen(_SaSessionForNoteSeal, 'before_flush', _seal_note_content_before_flush)
# The one after-commit dispatcher, installed with the models: before any session exists (see its docstring).
from app.core import after_commit as _after_commit  # noqa: E402,F401
# The rows that stop an earlier release on state it would open again, kept in step before each commit: installed with
# the models, so in every process (app/core/rollback_markers.py).
from app.core import rollback_markers as _rollback_markers  # noqa: E402
_rollback_markers.install()


class RateLimitRecord(Base):
    """Track rate limiting for login attempts."""
    __tablename__ = 'rate_limit_records'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    identifier = Column(String(255), nullable=False, index=True)  # IP or username
    action = Column(String(50), nullable=False)
    attempt_count = Column(Integer, default=1)
    window_start = Column(DateTime, default=datetime.utcnow)
    last_attempt = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_rate_limit_identifier', 'identifier', 'action'),
        # One canonical row per (identifier, action) so the DB-backed login
        # throttle can do an atomic INSERT ... ON CONFLICT upsert (no duplicate
        # rows splitting the count under concurrent attempts during a Redis
        # outage). On an existing DB the constraint is added by the lightweight
        # migration in api_server._run_lightweight_migrations.
        UniqueConstraint('identifier', 'action', name='uq_rate_limit_identifier_action'),
    )


class UserEndpointPermission(Base):
    """Track which endpoint permissions each user has."""
    __tablename__ = 'user_endpoint_permissions'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    endpoint_group = Column(String(100), nullable=False)  # e.g., "users.list", "vaults.create"
    granted_at = Column(DateTime, default=datetime.utcnow)
    granted_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    
    # Relationships
    # Cascade-delete a user's endpoint permissions when the user is deleted.
    # passive_deletes defers to the DB-level ON DELETE CASCADE on user_id and
    # stops the ORM from trying to NULL the (NOT NULL) FK first.
    user = relationship(
        "User",
        foreign_keys=[user_id],
        backref=backref("endpoint_permissions", cascade="all, delete-orphan", passive_deletes=True),
    )
    granter = relationship("User", foreign_keys=[granted_by])
    
    __table_args__ = (
        Index('idx_user_endpoint', 'user_id', 'endpoint_group'),
        # Unique constraint: user can't have same permission twice
        UniqueConstraint('user_id', 'endpoint_group', name='uq_user_endpoint'),
    )


class SecurityRecord(Base):
    """A failed sign-in, kept in full for the security record's window (app/core/security_records.py): when,
    what failed (``kind``), the account the name matched, the name exactly as typed, the address, how the
    address was learned (``ip_via``, NULL for now), the way in, the reason, and the alert it raised. Written
    in the transaction of the failure's audit row. Created by create_all; an older release ignores it."""
    __tablename__ = 'security_records'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    at = Column(DateTime, nullable=False, index=True)
    kind = Column(String(32), nullable=False)
    account_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    name = Column(String(255), nullable=True)
    address = Column(ClientAddress(45), nullable=True, index=True)
    ip_via = Column(String(24), nullable=True)
    channel = Column(String(20), nullable=True)
    reason = Column(String(255), nullable=True)
    # Indexed: deleting an alert sets this to NULL, which would otherwise scan the table once per alert.
    alert_id = Column(UUID(as_uuid=True), ForeignKey('security_alerts.id', ondelete='SET NULL'), nullable=True,
                      index=True)


class SecurityAlert(Base):
    """
    Security alert model for monitoring and threat detection.
    
    Records security events that require attention:
    - Multiple failed login attempts
    - Rate limit violations
    - Suspicious activity patterns
    - Bulk file operations
    - Unauthorized access attempts
    """
    __tablename__ = 'security_alerts'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_type = Column(String(100), nullable=False)  # Type of security event
    severity = Column(String(20), nullable=False)  # info, warning, critical
    message = Column(Text, nullable=False)  # Human-readable description
    
    # Context information
    username = Column(String(255), nullable=True)  # Username involved
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    ip_address = Column(ClientAddress(45), nullable=True)  # IPv4 or IPv6
    # How ip_address was learned, as audit_logs.ip_via. NULL for now; nullable with no default.
    ip_via = Column(String(24), nullable=True)
    details = Column(JSON, nullable=True)  # Additional structured details

    # Timestamps
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    resolved = Column(Boolean, default=False, nullable=False)
    resolved_at = Column(DateTime, nullable=True)
    resolved_by = Column(String(255), nullable=True)
    resolution_notes = Column(Text, nullable=True)
    
    # Relationships
    user = relationship("User", foreign_keys=[user_id])
    
    __table_args__ = (
        Index('idx_security_alert_timestamp', 'timestamp'),
        Index('idx_security_alert_severity', 'severity'),
        Index('idx_security_alert_resolved', 'resolved'),
        Index('idx_security_alert_username', 'username'),
        Index('idx_security_alert_ip', 'ip_address'),
        # Composite index for dashboard queries
        Index('idx_security_alert_unresolved', 'resolved', 'severity', 'timestamp'),
    )


# ============================================================================
# ECC Zero-Trust Encryption Models
# ============================================================================

class UserKeyPair(Base):
    """
    Stores user's ECC public keys for Zero-Trust encryption.
    Private keys are NEVER stored on the server - only on client side.
    """
    __tablename__ = 'user_keypairs'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False, unique=True)
    
    # Public key for ECDH (PEM format, Base64 encoded)
    public_key = Column(Text, nullable=False)
    
    # Encrypted private key (for recovery via password)
    # Client encrypts with password-derived key before uploading
    encrypted_private_key = Column(Text, nullable=True)
    
    # Key metadata
    curve = Column(String(50), default='SECP384R1')  # ECC curve type
    fingerprint = Column(String(64), nullable=False)  # SHA256 hash of public key
    
    # Key rotation support
    version = Column(Integer, default=1)
    previous_public_key = Column(Text, nullable=True)  # For key rotation transition
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_used = Column(DateTime, nullable=True)

    # Whether the key was set up within 14 days after an administrator (or the server's operator) changed
    # the account's sign-in details, or while the account's password was one someone else chose
    # (users.password_set_by_other_at). Whoever sets up an account's key first owns it, so a key set up then
    # may be someone else's; the share dialog says so beside it. Decided at registration, from the
    # credential-change records, which are kept only for those 14 days. NULL for a key set up before this
    # was recorded; an older release ignores the column.
    registered_after_admin_change = Column(Boolean, nullable=True)
    
    # Relationships
    user = relationship('User', foreign_keys=[user_id])
    
    __table_args__ = (
        Index('idx_user_keypair_user', 'user_id'),
        Index('idx_user_keypair_fingerprint', 'fingerprint'),
    )


class ZKShareInvite(Base):
    """A pending zero-knowledge share invite (team-onboarding for keyless recipients).

    When a vault manager tries to share a zero-knowledge vault with a user who has no
    encryption key yet, the DEK can't be wrapped for them, so we record the intent here
    and prompt the recipient to set up a key ("invite-then-share"). The server holds NO
    key material — this row is only a "please set up your encryption key so a vault can be
    shared with you" nudge (the vault name stays client-sealed, so it is not stored here).
    Cleared when the recipient registers a keypair, or when the share actually lands.
    """
    __tablename__ = 'zk_share_invites'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    target_user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    invited_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint('vault_id', 'target_user_id', name='uq_zk_invite_vault_target'),
        Index('idx_zk_invite_target', 'target_user_id'),
    )


class ECCRegistrationChallenge(Base):
    """A one-time proof-of-possession challenge for ECC public-key registration (app/services/ecc_pop.py).

    Holds the server's EPHEMERAL private key, SEALED with the deployment key (encrypt_secret; read back
    only through the strict decrypt), + nonce so the register endpoint can verify the client's ECDH
    key-confirmation MAC. NOT a user key and never a DEK — a transient, single-use, short-TTL server
    challenge (deleted on verify; expired rows deleted by the pruner). This is what stops a
    caller registering a public key whose private key they don't hold.
    """
    __tablename__ = 'ecc_registration_challenges'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    server_private_key = Column(Text, nullable=False)  # server ephemeral PKCS8 PEM, sealed (transient)
    nonce = Column(Text, nullable=False)               # base64
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_ecc_challenge_user', 'user_id'),
    )


class ECCKeyUpdateChallenge(Base):
    """A one-time proof-of-possession challenge for REPLACING the stored private-key envelope.

    Deliberately a SEPARATE table from ECCRegistrationChallenge rather than one table with a
    purpose column: a discriminator makes cross-use one query-filter bug away, whereas two tables
    make a registration challenge simply unreachable from the update verifier. The key-derivation
    domain differs too, so even a misrouted row could not yield a valid MAC.

    Holds the server's EPHEMERAL private key, sealed with the deployment key as a registration
    challenge's is, and nonce so the update endpoint can verify the client's proof. Never a user key,
    never a DEK: transient, single-use and short-lived; expired rows are deleted by the pruner.
    See app/services/ecc_update_pop.py and docs/design/vault-private-key-update-pop-v1.md.
    """
    __tablename__ = 'ecc_key_update_challenges'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    server_private_key = Column(Text, nullable=False)  # server ephemeral PKCS8 PEM, sealed (transient)
    nonce = Column(Text, nullable=False)               # base64
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_ecc_update_challenge_user', 'user_id'),
    )


class ZkKeyProofChallenge(Base):
    """A one-time challenge for the key proof that changes to a zero-knowledge vault's keys carry
    (app/services/zk_key_proof.py).

    A separate table from the two other challenge tables, for the reason ECCKeyUpdateChallenge gives:
    a challenge issued for one protocol is then unreachable from another's verifier, not merely
    filtered out.

    Holds the server's one-time private key SEALED with the deployment key (encrypt_secret), read back
    only through the strict decrypt: ECDH is symmetric, so anyone who read a live plaintext key could
    compute the MAC the server expects. It also records the vault's state when the challenge was
    issued (mode, epochs and the SHA-256 of the verifier's point), which the guarded request must still
    match. Never a user key, never a DEK: transient, single-use and short-lived; expired rows are
    deleted by the pruner (app/core/retention.py).

    `vault_id` has no foreign key on purpose: a challenge to create a vault names an id that does not
    exist yet.
    """
    __tablename__ = 'zk_key_proof_challenges'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    vault_id = Column(UUID(as_uuid=True), nullable=False)
    op = Column(String(16), nullable=False)
    server_private_key_sealed = Column(Text, nullable=False)
    nonce = Column(Text, nullable=False)               # base64 of 32 bytes
    mode = Column(String(16), nullable=False)          # 'direct' | 'hierarchical'
    dek_epoch = Column(Integer, nullable=False)
    team_epoch = Column(Integer, nullable=False)
    verifier_sha256 = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index('idx_zk_key_proof_challenge_user', 'user_id', 'created_at'),
        Index('idx_zk_key_proof_challenge_created', 'created_at'),
    )


class VaultKeyProof(Base):
    """The key-proof material of one DEK epoch of a zero-knowledge vault.

    DIRECT vaults: the epoch's proof public key (the verifier), its private key sealed under the
    epoch's DEK (opened only by the DEK's holders), and the epoch's key check. HIERARCHICAL vaults: the
    team public key on the vault is the verifier, so a row carries only provenance and the lineage tag.
    `lineage_tag` is a MAC by the previous epoch's DEK over what the rotation installed; it is NULL at
    epoch 1, after a bootstrap, and on an owner reset whose owner could not open the previous epoch.

    Rows are immutable: no route updates one, and repair goes through a new epoch. They are deleted only
    with their vault and by retiring old epochs. The server stores the material without parsing it;
    `format` names the format of the stored material. No read path consults this table, so a missing,
    damaged or unknown row can block a key change, never a read.
    """
    __tablename__ = 'vault_key_proofs'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    dek_epoch = Column(Integer, nullable=False)
    format = Column(SmallInteger, nullable=False, default=1, server_default='1')
    proof_public_key = Column(Text, nullable=True)     # direct: SPKI PEM; NULL for hierarchical
    sealed_private_key = Column(Text, nullable=True)   # direct: base64 of the sealed proof key
    dek_check = Column(Text, nullable=True)            # direct: base64 of 32 bytes
    lineage_tag = Column(Text, nullable=True)          # base64 of 32 bytes, when there is one
    source = Column(String(16), nullable=False)        # create | rotate | bootstrap | owner_reset
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint('vault_id', 'dek_epoch', name='uq_vault_key_proof_epoch'),
        CheckConstraint("source IN ('create', 'rotate', 'bootstrap', 'owner_reset')",
                        name='ck_vault_key_proof_source'),
        # A direct row has all three direct columns, or none of them (a hierarchical row).
        CheckConstraint(
            "(proof_public_key IS NULL AND sealed_private_key IS NULL AND dek_check IS NULL) OR "
            "(proof_public_key IS NOT NULL AND sealed_private_key IS NOT NULL AND dek_check IS NOT NULL)",
            name='ck_vault_key_proof_direct_complete'),
    )


# A member row or a name-index row whose version-2 wrap is NULL (retired, or the row written with only a version-3
# wrap in key_wraps) carries the label of its kind that says it holds none, and a row with a version-2 wrap never
# carries one (docs/design/vault-zk-hybrid-wrap-v3.md, section 3.3). Holding an epoch or a team generation is read
# from these rows and their label, never from key_wraps, so the label keeps the row's kind; a version-2 label would
# say a wrap is there that is not. COALESCE: a row with no label at all is a version-2 direct row written before
# labels, so it must hold its wrap.
VAULT_MEMBER_KEY_V2_LABEL = (
    "(encrypted_dek IS NULL) = (COALESCE(wrapping_algorithm, '') IN ('{}', '{}'))".format(
        _kwa.DIRECT_DEK_ALGO_NONE, _kwa.TEAMPRIV_ALGO_NONE))
VAULT_MEMBER_INDEX_KEY_V2_LABEL = (
    "(encrypted_index_key IS NULL) = (COALESCE(wrapping_algorithm, '') = '{}')".format(_kwa.NAME_INDEX_ALGO_NONE))


class VaultMemberKey(Base):
    """
    Stores per-member wrapped vault Data Encryption Keys (DEKs).
    Each member has their own copy of the vault DEK, wrapped with their public key via ECDH.
    """
    __tablename__ = 'vault_member_keys'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    
    # Wrapped DEK (encrypted with ECDH-derived key). NULL together with ephemeral_public_key on a row that holds no
    # version-2 wrap: its version-2 wrap was retired (retired_at says when), or the row was written with only a
    # version-3 wrap in key_wraps. Every query of it must take NULL as "no classical wrap" and leave such a row out; the
    # key and name-index key reads do not yet, and the release that first writes such rows changes them.
    encrypted_dek = Column(Text, nullable=True)
    
    # Alias for compatibility with ecc_crypto_service
    @property
    def wrapped_dek(self):
        return self.encrypted_dek
    
    @wrapped_dek.setter
    def wrapped_dek(self, value):
        self.encrypted_dek = value
    
    # ECDH ephemeral public key (for deriving shared secret); NULL exactly when encrypted_dek is
    ephemeral_public_key = Column(Text, nullable=True)

    # Key metadata. The label names the row's kind and the generation of its version-2 wrap; a row without one
    # (encrypted_dek NULL) carries the label of its kind that says so, never a version-2 label
    # (ck_vault_member_key_v2_label, app/core/key_wrap_algorithms.py).
    wrapping_algorithm = Column(String(50), default='ECDH-AES-256-GCM')
    # Which DEK epoch (Vault.dek_version) this wrapped copy belongs to. On a forward-only
    # rekey the remaining members KEEP their old-epoch rows (to read old files) AND gain a
    # new row at the new epoch — so a member can hold several active rows, one per epoch they
    # still need. The unique constraint below is therefore on (vault, user, key_version).
    # NOT NULL with a server default: the version-aware get_vault_keys read-path matches on
    # key_version == requested epoch, so a NULL here would silently make a row unfetchable.
    key_version = Column(Integer, nullable=False, default=1, server_default='1')
    
    # Access control
    granted_at = Column(DateTime, default=datetime.utcnow)
    granted_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    is_active = Column(Boolean, default=True)
    # How many times this row was switched on: 1 when it is made active, one more each time an inactive row is
    # activated again (0 for a row made inactive). Kept by _count_member_key_activation below for every ORM write,
    # so a record made under one activation can tell that the row was switched off and on since. A row written
    # before the column existed counts as activated once. Only this release's ORM writes count: a query's update(),
    # a Core statement, raw SQL or an older release switching a row on does not.
    activation_count = Column(Integer, nullable=False, default=1, server_default='1')
    # When this row's version-2 wrap was set to NULL by the retirement of the vault's version-2 wraps. The row
    # stays: membership, and who holds which epoch or team generation, are read from it. Cleared when a version-2
    # wrap is written into the row again (_clear_retired_on_classical_write below).
    retired_at = Column(DateTime, nullable=True)

    # Relationships
    vault = relationship('Vault', foreign_keys=[vault_id])
    user = relationship('User', foreign_keys=[user_id])
    granter = relationship('User', foreign_keys=[granted_by])
    revoker = relationship('User', foreign_keys=[revoked_by])

    __table_args__ = (
        # One wrapped copy per (vault, user, DEK epoch). Widened from (vault, user) so a
        # member can hold a row per epoch they still need after a forward-only rekey.
        UniqueConstraint('vault_id', 'user_id', 'key_version', name='uq_vault_member_key_version'),
        # A version-2 wrap is whole or absent: never a wrap without its ephemeral key, nor the other way round.
        CheckConstraint('(encrypted_dek IS NULL) = (ephemeral_public_key IS NULL)',
                        name='ck_vault_member_key_v2_pair'),
        # A row holds a version-2 wrap exactly when its label is not one of the labels that say it holds none.
        CheckConstraint(VAULT_MEMBER_KEY_V2_LABEL, name='ck_vault_member_key_v2_label'),
        Index('idx_vault_member_key_vault', 'vault_id'),
        Index('idx_vault_member_key_user', 'user_id'),
        Index('idx_vault_member_key_active', 'vault_id', 'user_id', 'key_version', 'is_active'),
        # The vaults with a retired row, which the second post-quantum marker asks about (app/core/pq_retire_marker.py)
        # without reading every row.
        Index('idx_vault_member_key_retired', 'vault_id', postgresql_where=text('retired_at IS NOT NULL'),
              sqlite_where=text('retired_at IS NOT NULL')),
    )



def _count_member_key_activation(mapper, connection, target) -> None:
    """A new row starts at 1 when active (is_active left unset takes its default, True) and at 0 when not."""
    target.activation_count = 0 if target.is_active is False else 1


def _count_member_key_reactivation(mapper, connection, target) -> None:
    """An update that writes is_active = True adds one in the UPDATE itself, and only when the row was not already
    on: exact when the value before was not loaded, and when two such updates race. Writing the value the row
    already had is no change and adds nothing."""
    added = inspect(target).attrs.is_active.history.added
    if added and added[-1] is True:
        table = VaultMemberKey.__table__
        target.activation_count = table.c.activation_count + case((table.c.is_active.is_(True), 0), else_=1)


_sa_event.listen(VaultMemberKey, 'before_insert', _count_member_key_activation)
_sa_event.listen(VaultMemberKey, 'before_update', _count_member_key_reactivation)


def _clear_retired_on_classical_write(mapper, connection, target) -> None:
    """A version-2 wrap written into a member or name-index row (a share that switches the row on again, a member
    replacing their own copy) makes the row hold one again: it is no longer retired."""
    wrap = 'encrypted_dek' if target.__tablename__ == 'vault_member_keys' else 'encrypted_index_key'
    added = inspect(target).attrs[wrap].history.added
    if added and added[-1] is not None:
        target.retired_at = None


_sa_event.listen(VaultMemberKey, 'before_update', _clear_retired_on_classical_write)

class ChunkedUploadSession(Base):
    """
    Manages chunked file uploads for large files.
    Tracks upload progress and allows resumption on failure.
    """
    __tablename__ = 'chunked_upload_sessions'
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    
    # File metadata. filename/mime_type are the PLAINTEXT name (Standard vaults + the
    # transient working state of a normal upload). For ZERO-KNOWLEDGE uploads they are
    # NULL — the server must never see the plaintext name; the client sends the encrypted
    # name in enc_name/enc_mime (+ the client blind index name_bi) instead.
    filename = Column(String(255), nullable=True)
    total_size = Column(BigInteger, nullable=False)
    mime_type = Column(String(255), nullable=True)

    # Zero-knowledge only: the browser-encrypted name/MIME (security.ZK_NAME_PREFIX +
    # base64) and the client-computed blind index, carried from init through to finalize
    # where they are stamped onto the File. NULL for Standard vaults / legacy clients.
    enc_name = Column(Text, nullable=True)
    enc_mime = Column(Text, nullable=True)
    name_bi = Column(String(64), nullable=True)
    # Extra blind-index values to MATCH against for same-name detection, beyond the single
    # `name_bi` that is stored on the finished row. A zero-knowledge name index is keyed per
    # (DEK, epoch), so after a rotation an existing file's index sits at an OLD epoch that a
    # new upload's single current-epoch index cannot equal -- the clash goes unseen and the
    # replace/​reject guard silently stops firing. The client sends every epoch's candidate here
    # (and, once the vault has one, the rotation-independent index-key value); the server matches
    # the union. NULL/empty falls back to matching the single `name_bi`, so an old client is
    # unaffected. Write value vs match set are deliberately separate: this never changes what is
    # stored, only what a new upload is compared against.
    name_bi_candidates = Column(JSON, nullable=True)
    
    # Upload progress
    chunks_received = Column(Integer, default=0)
    total_chunks = Column(Integer, nullable=False)
    bytes_received = Column(BigInteger, default=0)
    
    # Temporary storage
    temp_file_path = Column(Text, nullable=True)  # Path to temporary file during upload

    # Destination folder (persisted so a resumed session targets the right place)
    folder_id = Column(UUID(as_uuid=True), nullable=True)

    # The object id the client says it encrypted against, declared when the upload starts.
    # Deliberately NOT the file_id column below: that one holds the finished File's id and
    # has a foreign key to it, so it cannot carry an id whose row does not exist yet.
    #
    # Declared at the start because the end is too late to judge. At completion the server
    # cannot distinguish a client that lost its id from an older one that never sent any, so
    # it can refuse neither without breaking the other. Recorded here, the two are different
    # sessions and only one of them is wrong.
    client_object_id = Column(UUID(as_uuid=True), nullable=True)

    # Zero-knowledge upload only: the DEK epoch the client encrypted this file under
    # (declared at init). At finalize we reject (409) if it no longer matches the vault's
    # current dek_version — i.e. the vault was re-keyed mid-upload — so a stale-epoch file
    # (readable by a just-revoked member who kept the old DEK) can never be committed. NULL
    # for Standard vaults and legacy clients.
    zk_key_version = Column(Integer, nullable=True)

    # Zero-knowledge upload only: 32 lowercase hex characters naming ONE ENCRYPTION ATTEMPT at
    # this object -- 16 random bytes the client mints when it starts encrypting, declared when
    # the session opens and compared on every resume.
    #
    # The object id above cannot do this job. It is deliberately STABLE across a resumed upload,
    # because the file's name is sealed against it, so two attempts at the same object can
    # legitimately carry the same one. Only a per-attempt value separates them -- and they have
    # to be separated, because two encryptions of one file are not interchangeable: splicing a
    # chunk of one onto a chunk of the other produces bytes that will never decrypt.
    #
    # Held as opaque text, never a UUID column. A UUID column round-trips as hyphenated ASCII,
    # which is the wrong width for a value that also has to sit in a fixed-width binary header.
    # The server never interprets it; it only ever compares it for equality.
    blob_id = Column(String(32), nullable=True)

    # WHICH principal opened this session. NULL means a person signed in directly.
    #
    # `user_id` above cannot answer that question: a temporary credential acts AS the account
    # that minted it and carries the same `user_id`, so a session was identified only by the
    # account it belonged to. Any credential holding `file.upload` on the vault could
    # therefore write into, read, or destroy an upload somebody else had started -- including
    # replacing chunks of it, after which the owner's own completion succeeds and stores a
    # file made partly of the credential's bytes.
    #
    # A credential must never match a NULL: an interactive session is not "any credential's",
    # it is nobody's but the person's.
    temp_credential_id = Column(UUID(as_uuid=True), nullable=True)

    # Session management
    created_at = Column(DateTime, default=datetime.utcnow)
    last_chunk_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)  # Auto-cleanup after 24 hours
    completed_at = Column(DateTime, nullable=True)
    
    # Status
    status = Column(String(20), default='active')  # active, completed, failed, expired
    error_message = Column(Text, nullable=True)
    
    # The finished upload's File, so that its finish asked again is answered with it. Its foreign key
    # is why it cannot serve as the declared-id column above: it only holds an id that has a row.
    file_id = Column(UUID(as_uuid=True), ForeignKey('files.id', ondelete='SET NULL'), nullable=True)
    
    # Relationships
    vault = relationship('Vault', foreign_keys=[vault_id])
    user = relationship('User', foreign_keys=[user_id])
    file = relationship('File', foreign_keys=[file_id])
    
    __table_args__ = (
        Index('idx_chunked_upload_vault', 'vault_id'),
        Index('idx_chunked_upload_user', 'user_id'),
        Index('idx_chunked_upload_status', 'status', 'expires_at'),
        # A file's deletion looks for the upload that stored it.
        Index('idx_chunked_upload_file', 'file_id', postgresql_where=text('file_id IS NOT NULL')),
    )


def _decrypt_chunked_session_name(target, *_args):
    """Transparently restore a Standard-vault upload session's sealed filename/mime at read time.

    enc_name/enc_mime on this table are dual-use: a ZERO-KNOWLEDGE upload carries the browser blob
    (leave opaque — the server has no key), a Standard upload carries a SERVER seal (AES-GCM keyed
    per (vault_id, session-id), like a File name). For the server seal, decrypt into the plaintext
    filename/mime_type columns (stored NULL at rest) so every in-memory read — listing, resume,
    completion — sees the real name unchanged. A decrypt error leaves the column NULL, never breaks
    the load. Registered on BOTH load and refresh: expire_on_commit re-reads the attribute after the
    session's TTL-push commit, so refresh must restore it too or completion would store a wrong name.
    """
    from app.core.security import is_zk_sealed_name, object_fields_opener
    opened = object_fields_opener()
    enc_name = getattr(target, 'enc_name', None)
    enc_mime = getattr(target, 'enc_mime', None)
    if not enc_name and not enc_mime:
        return
    if is_zk_sealed_name(enc_name) or is_zk_sealed_name(enc_mime):
        return   # zero-knowledge: opaque browser blob, decrypted client-side
    if enc_name:
        try:
            _sa_attributes.set_committed_value(
                target, 'filename',
                opened(target.vault_id, target.id, enc_name, 'name'))
        except Exception:  # noqa: BLE001 — never let a decrypt error break a load
            print(f"⚠ upload-session name decrypt failed for {getattr(target, 'id', None)}")
    if enc_mime:
        try:
            _sa_attributes.set_committed_value(
                target, 'mime_type',
                opened(target.vault_id, target.id, enc_mime, 'mime'))
        except Exception:  # noqa: BLE001
            print(f"⚠ upload-session mime decrypt failed for {getattr(target, 'id', None)}")


_sa_event.listen(ChunkedUploadSession, 'load', _decrypt_chunked_session_name)
_sa_event.listen(ChunkedUploadSession, 'refresh', _decrypt_chunked_session_name)


class VaultMemberIndexKey(Base):
    """Per-member wrapped copy of a vault's NAME INDEX key.

    Same-name matching in a zero-knowledge vault runs on a blind index -- an HMAC of the filename
    that the server compares but cannot invert. That HMAC needs a key, and where the key comes from
    decides whether the guard survives a rekey.

    It used to be derived per rotation, from the DEK and the epoch. A rekey therefore changed the
    index for every name, so an upload of an existing name could no longer match the stored row:
    replace-on-clash silently stopped applying, and the check that stops an upload-only credential
    creating a hidden duplicate silently stopped rejecting. A rotation switched off a guard.

    So the index key lives here instead: minted once per vault, wrapped to each member exactly as
    the DEK is, and NOT rotated by a rekey. One equality on the server, computable by every member
    including one who joined after a rotation, and nothing to re-index when membership changes.

    Separate from VaultMemberKey on purpose. That table is keyed per DEK epoch because a member
    holds one wrapped DEK per epoch they still need; this key has no epoch, so sharing that table
    would store an identical copy against every epoch row and invite someone to rotate it in step
    with the DEK -- which is the behaviour being removed.

    `index_key_version` exists for the deliberate, opt-in "rotate name index" operation, which an
    owner runs when they want filenames created after a removal out of an ex-member's reach. It
    must never be driven by rekey: rekey is the revocation path, and coupling it to a re-index lets
    one unreadable filename block an urgent removal.

    What this gives up: a removed member keeps the key, so with database read they can CONFIRM a
    guessed filename. Not read one -- the name stays sealed under the DEK and the index is one-way.
    A held index key plus stored index values (which need database access) is a confirmation
    oracle over filenames, nothing more.
    """
    __tablename__ = 'vault_member_index_keys'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)

    # The index key, wrapped to this member's public key. Opaque to the server, like the DEK wrap. Both NULL
    # once the vault's version-2 wraps are retired (retired_at says when); the version-3 wrap is in key_wraps.
    encrypted_index_key = Column(Text, nullable=True)
    ephemeral_public_key = Column(Text, nullable=True)
    wrapping_algorithm = Column(String(50), default='ECDH-AES-256-GCM')

    # Bumped only by an explicit re-index, never by a DEK rekey. Defaults mirror VaultMemberKey's
    # key_version: NOT NULL with a server default, so a read path matching on it cannot be
    # silently defeated by a NULL.
    index_key_version = Column(Integer, nullable=False, default=1, server_default='1')

    granted_at = Column(DateTime, default=datetime.utcnow)
    granted_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    is_active = Column(Boolean, default=True)
    # When this row's version-2 wrap was set to NULL by the retirement of the vault's version-2 wraps; cleared when
    # a version-2 wrap is written into the row again.
    retired_at = Column(DateTime, nullable=True)

    vault = relationship('Vault', foreign_keys=[vault_id])
    user = relationship('User', foreign_keys=[user_id])
    granter = relationship('User', foreign_keys=[granted_by])
    revoker = relationship('User', foreign_keys=[revoked_by])

    __table_args__ = (
        UniqueConstraint('vault_id', 'user_id', 'index_key_version',
                         name='uq_vault_member_index_key_version'),
        Index('idx_vault_member_index_key_lookup', 'vault_id', 'user_id'),
        CheckConstraint('(encrypted_index_key IS NULL) = (ephemeral_public_key IS NULL)',
                        name='ck_vault_member_index_key_v2_pair'),
        CheckConstraint(VAULT_MEMBER_INDEX_KEY_V2_LABEL, name='ck_vault_member_index_key_v2_label'),
    )


_sa_event.listen(VaultMemberIndexKey, 'before_update', _clear_retired_on_classical_write)


# --------------------------------------------------------------------------- post-quantum key wraps
# The records of docs/design/vault-zk-hybrid-wrap-v3.md, section 3, and the account-scoped records the hybrid
# key's registration and the envelope's conversion keep. Nothing in this release writes a version-3 wrap yet:
# the tables exist so that what reads them ships before what writes them. Suite ids are the registry's
# (docs/crypto-suites.json): two bytes in a wrap's header, so a column holds 1 to 65534 (0x0000 and 0xffff are never
# ids), an integer, since a smallint stops at 0x7fff.
SUITE_ID_RANGE = "{} BETWEEN 1 AND 65534"

class UserKeyComponent(Base):
    """One key a person holds beside the account's P-384 key: today the hybrid key (key suite 0x0102).

    `status` is `pending-pop` from its registration until the proof of possession passes, then `active`, and
    `retired` once the person's own envelope write leaves its seed out (`retired_at` says when; set exactly when the
    status is `retired`). A retired component is never deleted: the rows kept when the person gave it up are sealed
    to it, and deleting it would take them; it goes with the account. A person has at
    most one `active` and at most one `pending-pop` component of a key type (the two partial unique indexes); a
    waiting one is deleted 30 days after `created_at`, by one statement conditional on its status still being
    `pending-pop` or under the account row lock, so a proof of possession in between keeps it; its generation is
    never given again
    (user_key_generations). The unique key on the fingerprint lets a second registration of the same key find
    its row, and a retired key be found and refused. The server works the fingerprint out from the key type and
    the key it received (design section 3.4) and never takes it from the page. The key itself is not in a unique
    key: a btree entry holds at most 2,704 bytes, less than the public key of some reserved key types. Nothing is
    ever sealed to a component that is not `active`, and the table says so: a wrap names its component with the
    status `active` (fk_key_wrap_user_component_state), so a row sealed to a waiting or retired component is refused,
    and so is the retirement of a component while a row that is not kept is sealed to it. A retirement therefore
    deletes or keeps its rows first, in its own transaction.
    """
    __tablename__ = 'user_key_components'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    key_suite_id = Column(Integer, nullable=False)
    generation = Column(Integer, nullable=False)
    public_key = Column(Text, nullable=False)
    # SHA-384 of the key type and the key (design section 3.4), 96 lowercase hex characters: worked out by the server
    # from the key it received, never taken from the page.
    fingerprint = Column(String(96), nullable=False)
    status = Column(String(16), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    pop_verified_at = Column(DateTime, nullable=True)
    # When the person's browser reported a recovery kit with this key's seed saved and read back.
    kit_acknowledged_at = Column(DateTime, nullable=True)
    # When it was retired: the time a newer recovery kit's acknowledgement and a kept row are compared with.
    retired_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint('user_id', 'key_suite_id', 'generation', name='uq_user_key_component_generation'),
        UniqueConstraint('user_id', 'key_suite_id', 'fingerprint', name='uq_user_key_component_fingerprint'),
        # What a wrap's foreign key to its component and recipient names (fk_key_wrap_user_component_owner), and the
        # same with the status, which a wrap that is not kept names too (fk_key_wrap_user_component_state).
        UniqueConstraint('id', 'user_id', name='uq_user_key_component_owner'),
        UniqueConstraint('id', 'user_id', 'status', name='uq_user_key_component_state'),
        Index('uq_user_key_component_active', 'user_id', 'key_suite_id', unique=True,
              postgresql_where=text("status = 'active'"), sqlite_where=text("status = 'active'")),
        Index('uq_user_key_component_pending', 'user_id', 'key_suite_id', unique=True,
              postgresql_where=text("status = 'pending-pop'"), sqlite_where=text("status = 'pending-pop'")),
        CheckConstraint("status IN ('pending-pop', 'active', 'retired')", name='ck_user_key_component_status'),
        CheckConstraint("(status = 'retired') = (retired_at IS NOT NULL)", name='ck_user_key_component_retired'),
        CheckConstraint(SUITE_ID_RANGE.format('key_suite_id'), name='ck_user_key_component_suite_range'),
        CheckConstraint('generation > 0', name='ck_user_key_component_generation'),
    )


class UserKeyGeneration(Base):
    """The highest generation ever given to a person for a key type. It outlives the removal of a waiting key and
    the retirement of an active one, so a generation is never given twice. Written under the account row lock:
    the next registration takes `last_generation` + 1, or 1 when there is no row."""
    __tablename__ = 'user_key_generations'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    key_suite_id = Column(Integer, primary_key=True, autoincrement=False)
    last_generation = Column(Integer, nullable=False)

    __table_args__ = (
        CheckConstraint(SUITE_ID_RANGE.format('key_suite_id'), name='ck_user_key_generation_suite_range'),
        CheckConstraint('last_generation >= 0', name='ck_user_key_generation_value'),
    )


class VaultTeamKeyComponent(Base):
    """One team key of a hierarchical vault, for every team generation: `wrap` (data keys are wrapped to it) or
    `proof` (it verifies key proofs). A team rotation that adds the hybrid key makes two `wrap` components of the
    new generation, the hybrid key and a new P-384 key. Rows are kept for every generation, so the public key of
    an earlier generation can be found. `retired_at` is set exactly when the status is `retired`. A team row is
    sealed only to an `active` component of its own vault (fk_key_wrap_team_component_state), and never kept: the
    table refuses to retire or delete a component while a row is sealed to it, so what replaces or removes the
    components deletes their rows first, in the same transaction. A component goes with its vault, its rows
    with it."""
    __tablename__ = 'vault_team_key_components'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    team_generation = Column(Integer, nullable=False)
    role = Column(String(8), nullable=False)
    key_suite_id = Column(Integer, nullable=False)
    public_key = Column(Text, nullable=False)
    fingerprint = Column(String(96), nullable=False)
    status = Column(String(16), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    retired_at = Column(DateTime, nullable=True)
    # The account that wrote the components; NULL once that account is deleted, the components staying.
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        UniqueConstraint('vault_id', 'team_generation', 'role', 'key_suite_id',
                         name='uq_vault_team_key_component'),
        # What a team wrap's foreign key to its component, its vault and the status `active` names
        # (fk_key_wrap_team_component_state). It also ties the component to the vault: a team row is never kept, so
        # its status column is always set, and one key says both.
        UniqueConstraint('id', 'vault_id', 'status', name='uq_vault_team_key_component_state'),
        Index('idx_vault_team_key_component_created_by', 'created_by'),
        CheckConstraint("role IN ('wrap', 'proof')", name='ck_vault_team_key_component_role'),
        CheckConstraint("status IN ('active', 'retired')", name='ck_vault_team_key_component_status'),
        CheckConstraint("(status = 'retired') = (retired_at IS NOT NULL)", name='ck_vault_team_key_component_retired'),
        CheckConstraint(SUITE_ID_RANGE.format('key_suite_id'), name='ck_vault_team_key_component_suite_range'),
        CheckConstraint('team_generation > 0', name='ck_vault_team_key_component_generation'),
    )


# The SHA-256 of a wrap, in lowercase hex, worked out by the database from the stored blob: PostgreSQL decodes the
# base64 and hashes the bytes in a stored generated column (decode, sha256 and encode are immutable; convert_to is
# not, and the hash is of the wrap's bytes, not of their text). The offline tests' SQLite has neither function: the
# same column is computed there by dv_wrap_sha256, which the connection is given below.
KEY_WRAP_BLOB_SHA256 = "encode(sha256(decode(blob, 'base64')), 'hex')"


def _wrap_sha256(blob):
    """dv_wrap_sha256 on SQLite: what KEY_WRAP_BLOB_SHA256 gives on PostgreSQL. Text that is not base64 is refused."""
    import base64
    import binascii
    import hashlib
    if blob is None:
        return None
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise ValueError("a wrap's blob is base64") from exc
    return hashlib.sha256(raw).hexdigest()


@compiles(Computed, "sqlite")
def _computed_on_sqlite(element, compiler, **kw):
    """The blob's hash on SQLite through dv_wrap_sha256; any other computed column as SQLAlchemy writes it."""
    if str(element.sqltext) == KEY_WRAP_BLOB_SHA256:
        return "GENERATED ALWAYS AS (dv_wrap_sha256(blob)) STORED"
    return compiler.visit_computed_column(element, **kw)


def _sqlite_wrap_sha256(dbapi_connection, _record) -> None:
    """Give a SQLite connection dv_wrap_sha256; any other connection is left as it is.

    The image has no sqlite3 (the Dockerfile removes _sqlite3), so this never imports it: it listens to every
    engine's connections, and an import here failed the first PostgreSQL connection and the start with it. A
    SQLite engine has already imported sqlite3 (its dialect loads the module when the engine is made), so a
    SQLite connection always finds it in sys.modules."""
    sqlite3 = sys.modules.get("sqlite3")
    if sqlite3 is not None and isinstance(dbapi_connection, sqlite3.Connection):
        dbapi_connection.create_function("dv_wrap_sha256", 1, _wrap_sha256, deterministic=True)


_sa_event.listen(_SaEngine, 'connect', _sqlite_wrap_sha256)


# The status a wrap names its component with, a stored generated column per side: `active` where that side's
# component is set and the row is not kept, else NULL. The composite foreign key over the component, the recipient
# and this column then reaches only an active component; a kept row (NULL here) is checked by its owner key alone.
KEY_WRAP_USER_COMPONENT_STATE = ("CASE WHEN recipient_user_component_id IS NOT NULL AND kept_at IS NULL "
                                 "THEN 'active' END")
KEY_WRAP_TEAM_COMPONENT_STATE = ("CASE WHEN recipient_team_component_id IS NOT NULL AND kept_at IS NULL "
                                 "THEN 'active' END")


class KeyWrap(Base):
    """One version-3 wrap: a key of a vault or a link, sealed to one component of a person or of a vault's team.

    The wrap names its suite by `wrap_suite_id`, never by a label; a later suite of the same kind is one more row.
    Exactly one of the two component columns is set: the team's for a `team` row, whose recipient is the team (the
    vault), the person's for every other kind. The component belongs to the recipient: a person's component to
    `recipient_id`, a team component to the vault `recipient_id` names (the two composite foreign keys), and that
    vault is the row's own. A row of every kind but `linktoken` belongs to its vault, which it names twice, as
    `vault_id` and as its subject, at epoch 1 or more; a `linktoken` row, and only it, is at epoch 0 and has a link
    as its subject. Membership is never read from this table: a row is served only to its
    recipient, and only while the records an older release also keeps say the recipient is a member. A
    `linktoken` row carries the SHA-256 (lowercase hex) of the link's token it was written for; a row whose hash
    differs from the link's present one is read as no wrap. `kept_at` is set on a direct or team private-key row
    kept when its person gave up the component it is sealed to and no version-2 form stands in for it: such a row
    is served to nobody, counts toward nothing, is offered to its own recipient alone, and goes once they report
    that they opened their new row there, with its generation's components when they are replaced, with its epoch,
    when their key rows are switched off and with their account. `blob_sha256` is
    the SHA-256 of the wrap's bytes (the blob is their canonical base64), which the database works out from the blob:
    it is never written, and can never disagree with the blob.

    A row's place is unique: one unique key for each side, each over the present columns and its own side's
    component column, so the other side's empty column takes no part (no NULLS NOT DISTINCT, which PostgreSQL has
    only from 15 on). The two `*_component_state` columns name the component with the status `active` wherever the
    row is not kept: a row sealed to a waiting or retired component is refused, and so is a component's retirement
    while such a row is sealed to it. A person's component cascades to its rows; a team component does not (NO
    ACTION): its rows are deleted first, or go with the vault.
    """
    __tablename__ = 'key_wraps'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind = Column(String(16), nullable=False)
    subject_type = Column(String(16), nullable=False)
    subject_id = Column(UUID(as_uuid=True), nullable=False)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=True)
    recipient_type = Column(String(8), nullable=False)
    recipient_id = Column(UUID(as_uuid=True), nullable=False)
    recipient_user_component_id = Column(UUID(as_uuid=True),
                                         ForeignKey('user_key_components.id', ondelete='CASCADE'), nullable=True)
    # Its vault and status are named with it in fk_key_wrap_team_component_state, which does not cascade.
    recipient_team_component_id = Column(UUID(as_uuid=True), nullable=True)
    epoch = Column(Integer, nullable=False)
    wrap_suite_id = Column(Integer, nullable=False)
    blob = Column(Text, nullable=False)
    blob_sha256 = Column(String(64), Computed(KEY_WRAP_BLOB_SHA256, persisted=True), nullable=False)
    link_token_sha256 = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    verified_at = Column(DateTime, nullable=True)
    verified_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    failed_at = Column(DateTime, nullable=True)
    kept_at = Column(DateTime, nullable=True)
    recipient_user_component_state = Column(String(16), Computed(KEY_WRAP_USER_COMPONENT_STATE, persisted=True))
    recipient_team_component_state = Column(String(16), Computed(KEY_WRAP_TEAM_COMPONENT_STATE, persisted=True))

    __table_args__ = (
        # A row's place, one key per side: the other side's component column, always empty there, is left out.
        UniqueConstraint('kind', 'subject_type', 'subject_id', 'recipient_type', 'recipient_id',
                         'recipient_user_component_id', 'epoch', 'wrap_suite_id', name='uq_key_wrap_place_user'),
        UniqueConstraint('kind', 'subject_type', 'subject_id', 'recipient_type', 'recipient_id',
                         'recipient_team_component_id', 'epoch', 'wrap_suite_id', name='uq_key_wrap_place_team'),
        # What a report's foreign key to its wrap and the wrap's vault names (fk_key_wrap_report_wrap_vault).
        UniqueConstraint('id', 'vault_id', name='uq_key_wrap_vault'),
        CheckConstraint('(recipient_user_component_id IS NULL) <> (recipient_team_component_id IS NULL)',
                        name='ck_key_wrap_one_component'),
        CheckConstraint("kind IN ('direct', 'team', 'teampriv', 'index', 'linktoken')", name='ck_key_wrap_kind'),
        # Field 3 of a wrap's context (design section 5.2): a vault, or one of the three kinds of link.
        CheckConstraint("subject_type IN ('vault', 'note-link', 'file-link', 'upload-link')",
                        name='ck_key_wrap_subject_type'),
        CheckConstraint(SUITE_ID_RANGE.format('wrap_suite_id'), name='ck_key_wrap_suite_range'),
        CheckConstraint("recipient_type IN ('user', 'team')", name='ck_key_wrap_recipient_type'),
        CheckConstraint("(kind = 'linktoken') = (link_token_sha256 IS NOT NULL)", name='ck_key_wrap_link_token'),
        CheckConstraint('epoch >= 0', name='ck_key_wrap_epoch'),
        # The row kinds of design section 3.3: every kind but a link token's wraps a key of the vault it names.
        CheckConstraint("kind = 'linktoken' OR (subject_type = 'vault' AND vault_id IS NOT NULL "
                        "AND vault_id = subject_id)", name='ck_key_wrap_subject'),
        # Epoch 0 is a link token's alone; every other row's epoch or generation is 1 or more (design section 5.2).
        CheckConstraint("(kind = 'linktoken') = (epoch = 0)", name='ck_key_wrap_epoch_zero'),
        # A link token wraps a link's token, never a vault's key: its subject is one of the three kinds of link (the
        # other half, that every other row's subject is its vault, is ck_key_wrap_subject).
        CheckConstraint("kind <> 'linktoken' OR subject_type <> 'vault'", name='ck_key_wrap_link_subject'),
        CheckConstraint("(kind = 'team') = (recipient_type = 'team')", name='ck_key_wrap_team_kind'),
        # The team a team row is sealed to is the row's own vault, so another vault's deletion never takes it.
        CheckConstraint("recipient_type <> 'team' OR (vault_id IS NOT NULL AND recipient_id = vault_id)",
                        name='ck_key_wrap_team_vault'),
        CheckConstraint("(recipient_type = 'team') = (recipient_team_component_id IS NOT NULL)",
                        name='ck_key_wrap_team_component'),
        ForeignKeyConstraint(['recipient_user_component_id', 'recipient_id'],
                             ['user_key_components.id', 'user_key_components.user_id'], ondelete='CASCADE',
                             name='fk_key_wrap_user_component_owner'),
        # The component is active where the row is not kept (a kept row's status column is NULL, so this key passes
        # it and the owner key above checks it). Retiring a component under such a row is refused (ON UPDATE NO
        # ACTION); deleting it takes the row.
        ForeignKeyConstraint(['recipient_user_component_id', 'recipient_id', 'recipient_user_component_state'],
                             ['user_key_components.id', 'user_key_components.user_id', 'user_key_components.status'],
                             ondelete='CASCADE', name='fk_key_wrap_user_component_state'),
        # A team row: its component, of its own vault, active. Neither its deletion nor its retirement takes or
        # leaves the row (NO ACTION); the vault's deletion takes both.
        ForeignKeyConstraint(['recipient_team_component_id', 'recipient_id', 'recipient_team_component_state'],
                             ['vault_team_key_components.id', 'vault_team_key_components.vault_id',
                              'vault_team_key_components.status'], name='fk_key_wrap_team_component_state'),
        CheckConstraint("kept_at IS NULL OR kind IN ('direct', 'teampriv')", name='ck_key_wrap_kept_kind'),
        Index('idx_key_wrap_vault', 'vault_id'),
        # A person's kept rows in a vault, which the read of their own kept rows asks for.
        Index('idx_key_wrap_kept', 'recipient_id', 'vault_id', postgresql_where=text('kept_at IS NOT NULL'),
              sqlite_where=text('kept_at IS NOT NULL')),
        Index('idx_key_wrap_subject', 'subject_type', 'subject_id'),
        Index('idx_key_wrap_user_component', 'recipient_user_component_id'),
        Index('idx_key_wrap_team_component', 'recipient_team_component_id'),
        Index('idx_key_wrap_created_by', 'created_by'),
        Index('idx_key_wrap_verified_by', 'verified_by'),
    )


# The address hash is 64 lowercase hex characters. PostgreSQL alone checks it (a regular expression); the check is
# added with the table, so it is there wherever create_all makes it.
KEY_WRAP_LINK_TOKEN_HEX = ("ALTER TABLE key_wraps ADD CONSTRAINT ck_key_wrap_link_token_hex "
                           "CHECK (link_token_sha256 ~ '^[0-9a-f]{64}$')")
_sa_event.listen(KeyWrap.__table__, 'after_create', DDL(KEY_WRAP_LINK_TOKEN_HEX).execute_if(dialect='postgresql'))


# The reports the limits of design section 10.1 count; a lapsed one among them is told from the rows when read.
KEY_WRAP_REPORT_COUNTED = "state IN ('open', 'recorded')"


class KeyWrapReport(Base):
    """A report that a key_wraps row did not open to the right key: at most one `open` or `recorded` row per wrap
    and reporter, beside any number of `closed` ones. It names the
    SHA-256 of the wrap the reporter checked and how they held the row's key then: their key row, that row's
    activation_count at the time of the report, and their component. Adding a removed member again switches the
    same key row on again and adds one to its count, so the count, not the row's id, tells the holding a report was
    made under from a later one: the report stands only while the row is active with the same count. NULL for a
    report made through a name-index row, which keeps no count: membership ends such a report, and adding the
    member again does too, since a removal deletes their vault_members row and adding them again inserts one with a
    later added_at. Every report stands only while its reporter is the vault's owner, or a member whose added_at is
    not later than reported_at (app/core/key_wrap_reports.py). `open`: it took effect; `recorded`: kept with no
    effect; `closed`: a manager closed it, with who and when. A new write of the wrap deletes its `open` and
    `recorded` reports and keeps its `closed` ones.

    `vault_id` is the wrap's own vault: one foreign key names the wrap and its vault together, so the two cannot
    disagree, and a wrap of no vault (a link's of no vault) takes no report. A report goes with its vault, with its
    wrap and with its reporter's account; the account that closed it is cleared. The limits count the `open` and
    `recorded` reports per vault, per person and overall through two partial indexes, one of them the unique index
    on (reporter, wrap); whether one has lapsed is read from the rows at the time."""
    __tablename__ = 'key_wrap_reports'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    wrap_id = Column(UUID(as_uuid=True), nullable=False)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    reporter_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    reported_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    wrap_sha256 = Column(String(64), nullable=False)
    reporter_key_row_id = Column(UUID(as_uuid=True), nullable=True)
    # The key row's activation_count when the report was made; NULL through a name-index row, whose report then
    # stands only while its reporter is the owner or a member added no later than reported_at.
    reporter_key_row_activation = Column(Integer, nullable=True)
    reporter_component_id = Column(UUID(as_uuid=True), nullable=True)
    state = Column(String(16), nullable=False)
    closed_at = Column(DateTime, nullable=True)
    closed_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        CheckConstraint("state IN ('open', 'recorded', 'closed')", name='ck_key_wrap_report_state'),
        ForeignKeyConstraint(['wrap_id', 'vault_id'], ['key_wraps.id', 'key_wraps.vault_id'], ondelete='CASCADE',
                             name='fk_key_wrap_report_wrap_vault'),
        Index('idx_key_wrap_report_reporter', 'reporter_id'),
        Index('idx_key_wrap_report_closed_by', 'closed_by'),
        Index('idx_key_wrap_report_vault', 'vault_id'),
        Index('idx_key_wrap_report_wrap', 'wrap_id'),
        # The reports a limit counts: open or recorded, per vault, per person and overall. One open or recorded
        # report per reporter and wrap (a closed one stays beside a new one); led by the reporter, the same index
        # answers the count per person.
        Index('idx_key_wrap_report_vault_counted', 'vault_id', postgresql_where=text(KEY_WRAP_REPORT_COUNTED),
              sqlite_where=text(KEY_WRAP_REPORT_COUNTED)),
        Index('uq_key_wrap_report_standing', 'reporter_id', 'wrap_id', unique=True,
              postgresql_where=text(KEY_WRAP_REPORT_COUNTED), sqlite_where=text(KEY_WRAP_REPORT_COUNTED)),
    )


class ZkAccountChallenge(Base):
    """A one-time challenge scoped to an account, not to a vault: for the proof of possession of a new hybrid
    key (operation 0x07 of docs/design/vault-zk-key-proof-v1.md, with `component_id` and the sealed `challenge`)
    and for the identity proof of account statements and envelope retirements (0x08, 0x0A). As in
    zk_key_proof_challenges, the server's one-time private key and the challenge are kept only sealed with the
    deployment key, the nonce in clear; a row is consumed once and expires at `expires_at`."""
    __tablename__ = 'zk_account_challenges'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    op = Column(SmallInteger, nullable=False)
    component_id = Column(UUID(as_uuid=True), ForeignKey('user_key_components.id', ondelete='CASCADE'),
                          nullable=True)
    challenge_sealed = Column(Text, nullable=True)
    server_private_key_sealed = Column(Text, nullable=False)
    nonce = Column(Text, nullable=False)               # base64 of 32 bytes
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint('op IN (7, 8, 10)', name='ck_zk_account_challenge_op'),
        # The proof of possession names its component and carries a sealed challenge; the others have neither.
        CheckConstraint('(op = 7) = (component_id IS NOT NULL) AND (op = 7) = (challenge_sealed IS NOT NULL)',
                        name='ck_zk_account_challenge_pop'),
        Index('idx_zk_account_challenge_user', 'user_id', 'created_at'),
        Index('idx_zk_account_challenge_expires', 'expires_at'),
        Index('idx_zk_account_challenge_component', 'component_id'),
    )


class ZkEnvelopeFetch(Base):
    """A client that fetched a person's private-key envelope: a web session or a token, by its own id, with the
    name its requests give (their client header, cut to 256 characters), its last fetch, whether the last one
    listed the version-2 envelope in X-DV-Crypto, and when a fetch last came without it. Recorded under every
    CRYPTO_REWRAP setting; a person's envelope moves to version 2 only once their first recorded fetch
    (zk_web_only_choices) is 30 days old and none of these shows a fetch without the header in the last 30 days.
    The person's first fetch is kept in that row of its own, not here, so dropping a record never starts the wait
    again: a record whose last fetch is over 30 days old is deleted at the person's next fetch."""
    __tablename__ = 'zk_envelope_fetches'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    client_kind = Column(String(16), nullable=False)
    client_ref = Column(String(64), nullable=False)
    client_name = Column(String(256), nullable=True)
    last_fetch_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_listed_v2 = Column(Boolean, nullable=False, default=False)
    last_without_header_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint('user_id', 'client_kind', 'client_ref', name='uq_zk_envelope_fetch_client'),
        CheckConstraint("client_kind IN ('web-session', 'token')", name='ck_zk_envelope_fetch_kind'),
    )


class ZkWebOnlyChoice(Base):
    """The 30-day wait before a person's envelope moves to version 2, one row per person: written at their first
    recorded fetch of the envelope, which `first_fetch_at` keeps and nothing moves, whatever fetch records are dropped
    later; and when they said that they use only the web app, which lets the envelope move before the 30 days
    (`web_only_chosen_at`, NULL until then)."""
    __tablename__ = 'zk_web_only_choices'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    first_fetch_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    web_only_chosen_at = Column(DateTime, nullable=True)


class RetiredObjectId(Base):
    """Every object id that has been taken out of circulation, so it can never be re-claimed.

    A client may choose the UUID of the object it is creating. That exists for a real reason: in a
    zero-knowledge vault the browser seals the name, the MIME type and now the file content bound
    to that id BEFORE any row exists, so the id has to be known client-side first. The guard on it
    was a liveness check -- is a row holding this id right now -- and a deleted row leaves nothing
    behind, so every id a deleted object used to hold was free again.

    What that costs is rollback resistance. Deleting an object does not reliably erase its bytes:
    `secure_delete` ends in a best-effort fallback chain, and a deleted FOLDER never has its
    directory removed at all -- only `delete_vault` calls `rmtree`. So a blob can outlive its row,
    and re-claiming the id it was stored under puts an old version back where a reader will find
    it, authenticating correctly, because the transcript binds the id and not the generation.

    Three properties of this table are load-bearing, and each is a decision rather than a detail:

    **The primary key is the id alone.** Not `(vault_id, id)`. A vault-scoped key invites
    vault-scoped cleanup, and freeing a deleted vault's ids is exactly the hole this closes: the
    server never generates a zero-knowledge vault's key, it accepts a browser-supplied wrap, so
    somebody who kept the old key can recreate a vault under the same id, re-supply the same
    wrapped key, re-claim a file id and read the retained blob. `vault_id` is here for provenance
    and nothing reads it in a decision.

    **There is deliberately no foreign key.** An `ON DELETE CASCADE` back to `vaults` would erase
    precisely the records this exists to keep, and it would look like tidiness in review. The
    column is expected to go dangling; that is the point.

    **Rows arrive from database triggers, not application code.** Object rows disappear through
    many paths -- explicit deletes, same-name replacement, the expiry sweep, folder deletion, the
    startup duplicate collapse, SFTP -- and, more importantly, through `ON DELETE CASCADE`
    constraints that have no Python site to patch at all. One `AFTER DELETE` trigger per table
    catches every one of them, including the ones nobody has written yet. They are `ENABLE ALWAYS`
    so that a logical-replication apply worker or a `pg_restore --disable-triggers` cannot skip
    them.

    **What this does NOT cover, stated because the guarantee above reads as unconditional.** Ids
    retired BEFORE this shipped are not in the ledger and cannot be put there -- their rows are
    gone. Those are exactly the ids whose blobs may still be sitting at the old paths, so the
    oldest deletions are the least protected. The same is true of a database restored from a
    backup taken before this shipped, which is a realistic pairing: backups here are volume-level,
    so an old database can arrive beside a storage volume that still holds the blobs.
    """
    __tablename__ = 'retired_object_ids'

    # Kinds. Small integers rather than an enum: this table is written by SQL triggers, and a
    # trigger that has to know an enum's type name is one migration-ordering problem away from
    # failing silently.
    KIND_FILE = 1
    KIND_FOLDER = 2
    KIND_VAULT = 3
    KIND_CALENDAR_EVENT = 4
    KIND_NOTE = 5

    id = Column(UUID(as_uuid=True), primary_key=True)
    kind = Column(Integer, nullable=False)
    # Provenance only, and intentionally not a foreign key -- see the class docstring. NULL for a
    # retired vault, whose own id is the primary key.
    vault_id = Column(UUID(as_uuid=True), nullable=True)
    # server_default, not just default: these rows are inserted by a database trigger, which
    # never runs Python. A column with only the SQLAlchemy-side default is NOT NULL with no
    # database default, so every trigger insert fails and -- because the insert happens inside the
    # DELETE -- takes the delete down with it. create_all builds this table from the model on a
    # fresh database, so the model is where the default has to be.
    spent_at = Column(DateTime, nullable=False,
                      server_default=text("(now() AT TIME ZONE 'utc')"),
                      default=datetime.utcnow)

    __table_args__ = (
        # Not on `id`: that is the primary key already. This one is for the operator question
        # "what did this vault retire", which is the only non-lookup use.
        Index('idx_retired_object_vault', 'vault_id'),
    )


class SchemaStep(Base):
    """The outcome of every boot-time DDL statement, so an incomplete schema can be reported.

    There is no migration framework here, and that is a deliberate choice: a list of idempotent DDL
    statements is replayed on every boot, each wrapped so one failure cannot stop the rest. A step
    that does not apply is usually one that already applied, and refusing to boot over it would
    strand a self-hosted vault in the middle of an unattended update.

    What was missing is any trace of a failure that was NOT benign. The step printed and the boot
    carried on, so `/health` had nothing to consult, the container healthcheck reported well, and
    the tool that waits on it agreed -- while the first real sign of trouble was a 500 from
    whichever endpoint needed the column that never arrived. This table is that trace.

    **Keyed by a hash of the statement, not by its position.** An index would shift whenever a
    statement was inserted above, silently reattributing one step's outcome to another. Hashing the
    text means an edited statement is a NEW step, which is the right reading: a statement that was
    changed after failing is not the statement that failed.

    **Rows for statements no longer in the list are deleted on each boot.** Otherwise a step that
    failed, and was then fixed by editing its SQL, would leave its old row behind reporting failure
    forever, and health would never recover. The table describes the CURRENT list and nothing else.

    `detail` holds the database's error message for an operator reading this table directly. It is
    deliberately not surfaced by `/health`, which is unauthenticated and says only that the schema
    is incomplete.
    """
    __tablename__ = 'schema_steps'

    # Applied cleanly, or already in place -- both indistinguishable and both fine.
    OUTCOME_APPLIED = 'applied'
    # Raised, and nothing else is known. This is what makes a deployment unhealthy.
    OUTCOME_FAILED = 'failed'
    # Deliberately not applied, because a precondition in the data says it cannot be. Visible in
    # health, but not a failure: the code chose this over refusing to boot.
    OUTCOME_SKIPPED = 'skipped'

    step_id = Column(String(32), primary_key=True)
    # First line of the statement, for an operator scanning the table. Truncated: some statements
    # are whole DO blocks.
    summary = Column(String(200), nullable=False)
    outcome = Column(String(16), nullable=False)
    detail = Column(Text, nullable=True)
    # The version that last ran this step, so "when did this deployment last get this right" is
    # answerable without correlating logs.
    app_version = Column(String(32), nullable=True)
    recorded_at = Column(DateTime, nullable=False,
                         server_default=text("(now() AT TIME ZONE 'utc')"),
                         default=datetime.utcnow)

    __table_args__ = (
        # The only question health asks: is anything currently failed.
        Index('idx_schema_steps_outcome', 'outcome'),
    )


# ============================================================================
# Email Studio (admin-authored SMTP profiles, HTML templates, image resources)
# ============================================================================
#
# Three WHOLE NEW tables, deliberately (mirrors UserPreference's reasoning): init_db() only runs
# create_all(), which creates missing tables but never ALTERs existing ones, so new tables migrate
# cleanly onto already-deployed vaults.
#
# NOTE: as of this change the vault's own system mail (email-change verification) still reads the
# legacy single SMTP config in SystemSetting('global'); it is NOT yet repointed at EmailProfile.
# The follow-up that adds the profiles API also seeds a default EmailProfile from that legacy
# config and switches the system-mail path over — until then there is intentionally no default
# profile row, and nothing here depends on one.

class EmailProfile(Base):
    """One SMTP sender identity: server/credentials + a From address the admin can name.

    ``smtp_password`` is write-only at the API boundary (never returned by any GET; an update that
    omits it keeps the stored value), matching the existing settings behavior. Exactly one profile
    may be ``is_default`` — the one the vault's own system mail (email-change verification) uses.
    """
    __tablename__ = 'email_profiles'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(120), nullable=False)
    description = Column(String(255), nullable=True)
    smtp_server = Column(String(255), nullable=False, default='')
    smtp_port = Column(Integer, nullable=False, default=587)
    smtp_username = Column(String(255), nullable=True)
    # Write-only at the API boundary (never emitted to a client) AND encrypted at rest with the
    # deployment Fernet key (security.encrypt_secret/decrypt_secret); a legacy plaintext value is read
    # transparently and re-encrypted on the next save.
    smtp_password = Column(Text, nullable=True)
    # Opt out of SMTP TLS certificate verification for THIS profile only (e.g. an internal relay with
    # a self-signed cert). Default False = verify. When True, SMTP_SSL/STARTTLS accept any server cert.
    smtp_allow_insecure_tls = Column(Boolean, nullable=False, default=False)
    from_email = Column(String(255), nullable=False, default='')
    from_name = Column(String(120), nullable=True)
    is_default = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"),
                        default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"),
                        default=datetime.utcnow, onupdate=datetime.utcnow)

    templates = relationship("EmailTemplate", back_populates="profile", passive_deletes=True)

    __table_args__ = (
        # At most one default profile, enforced at the schema level by a PARTIAL unique index over
        # the rows where is_default is true (the same create_all-portable pattern this file already
        # uses for the case-insensitive name/email uniqueness above). The application write path
        # still clear-then-sets within one transaction, but the DB is the backstop against a concurrent
        # or buggy writer creating two defaults — so "the default profile" is always well-defined.
        Index('idx_email_profile_default', 'is_default',
              unique=True, postgresql_where=text('is_default')),
    )


class EmailTemplate(Base):
    """An admin-authored HTML email: a subject + a sanitized body, sent through a chosen profile.

    ``body_html`` is ALWAYS the output of email_sanitize.sanitize_email_html — nothing else is ever
    persisted here. Images inside it are referenced only by ``<img data-resource-id="UUID">``.
    """
    __tablename__ = 'email_templates'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(120), nullable=False)
    description = Column(String(255), nullable=True)
    profile_id = Column(UUID(as_uuid=True),
                        ForeignKey('email_profiles.id', ondelete='SET NULL'), nullable=True)
    subject = Column(String(255), nullable=False, default='')
    body_html = Column(Text, nullable=False, default='')
    # NULL for a user-authored template; set to the action key (e.g. 'password_reset') for a built-in
    # default template seeded at boot. A seeded default is protected from deletion and badged "Default";
    # editing it customizes it, and "Load From" restores the code default. Additive column: create_all
    # builds it on a fresh DB, the boot DDL list ADDs it on an existing one. At most one row per key,
    # enforced by the partial unique index below (Postgres treats NULLs as distinct, so user templates
    # are unconstrained) — a hard backstop against a concurrent first-boot seeding two defaults for a key.
    default_key = Column(String(64), nullable=True)
    created_by = Column(UUID(as_uuid=True),
                        ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    updated_by = Column(UUID(as_uuid=True),
                        ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"),
                        default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"),
                        default=datetime.utcnow, onupdate=datetime.utcnow)

    profile = relationship("EmailProfile", back_populates="templates")

    __table_args__ = (
        Index('idx_email_template_profile', 'profile_id'),
        # One default template per action key. Partial (NULLs excluded) so user templates — the vast
        # majority — carry no uniqueness constraint. Same create_all-portable pattern as the
        # email_profiles single-default index above.
        Index('idx_email_template_default_key', 'default_key',
              unique=True, postgresql_where=text('default_key IS NOT NULL')),
    )


class EmailResource(Base):
    """A private image/GIF an admin uploads once and embeds in templates by its UUID.

    The bytes live IN THE DATABASE (not on disk) so there is no filesystem path to leak; the UUID
    primary key IS the only reference used anywhere. Served solely through an admin-gated endpoint,
    and embedded in outgoing mail as an inline ``cid:`` part — never as a URL back to the vault.
    """
    __tablename__ = 'email_resources'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    filename = Column(String(255), nullable=False, default='')
    content_type = Column(String(100), nullable=False)
    byte_size = Column(Integer, nullable=False, default=0)
    sha256 = Column(String(64), nullable=True)
    data = Column(LargeBinary, nullable=False)
    uploaded_by = Column(UUID(as_uuid=True),
                         ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"),
                        default=datetime.utcnow)

    __table_args__ = (
        Index('idx_email_resource_created', 'created_at'),
    )


class EmailAction(Base):
    """A cataloged case where the vault sends an email (e.g. a password reset, an account invitation,
    or an optional "notify on share" event), associated with the template used for it.

    The catalog is SEEDED (never created/deleted through the API): ``key`` is a stable identifier the
    application code references. A ``system`` action is one the vault must be able to send (its bound
    template can't be removed and it's always on); an ``optional`` action is opt-in per admin via
    ``enabled`` (the "notify by email" switch a future trigger consults). Delivery and dynamic-token
    injection stay central — a trigger only calls the shared send helper with the action key.

    This is a NEW table, so create_all() adds it cleanly on an existing deployment.
    """
    __tablename__ = 'email_actions'

    key = Column(String(64), primary_key=True)          # stable code identifier, e.g. 'password_reset'
    name = Column(String(120), nullable=False)
    description = Column(String(500), nullable=False, default='')
    category = Column(String(16), nullable=False, default='optional')   # 'system' | 'optional'
    template_id = Column(UUID(as_uuid=True),
                         ForeignKey('email_templates.id', ondelete='SET NULL'), nullable=True)
    enabled = Column(Boolean, nullable=False, default=False)             # optional actions: the notify switch
    updated_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"),
                        default=datetime.utcnow, onupdate=datetime.utcnow)

    template = relationship("EmailTemplate")

    __table_args__ = (
        Index('idx_email_action_template', 'template_id'),
    )


# --- Second factor (MFA / step-up OTP) ------------------------------------------------------------
# All four tables are NEW and additive: create_all() builds them cleanly on an existing deployment,
# no ALTER. Reversible (dropping them loses enrollments, nothing else); declared in the upgrade matrix.

class SecondFactorEnrollment(Base):
    """A user's enrolled second factor. One active method per user for now (UNIQUE user_id); a later
    WebAuthn phase relaxes this to UNIQUE(user_id, method). The reversible TOTP seed is sealed with
    encrypt_secret (Fernet under ENCRYPTION_KEY) — no new key material in .env."""
    __tablename__ = 'second_factor_enrollments'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'),
                     nullable=False, unique=True)
    method = Column(String(16), nullable=False)                     # 'totp' | 'email'
    secret_enc = Column(Text, nullable=True)                        # encrypt_secret(base32 seed); NULL for 'email'
    status = Column(String(16), nullable=False, default='unconfirmed')   # 'unconfirmed' | 'active'
    # Replay counter: the highest TOTP time-step already claimed. A verify wins only by advancing this
    # in one conditional UPDATE (WHERE last_used_step < :step), so the same 30s code cannot be spent twice.
    last_used_step = Column(BigInteger, nullable=False, default=0, server_default=text('0'))
    created_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"), default=datetime.utcnow)
    confirmed_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)

    user = relationship("User")


class SecondFactorRecoveryCode(Base):
    """One single-use recovery code for a user's second factor. The code is 80 bits; a NON-SECRET
    8-hex lookup prefix is stored plaintext so verify selects at most one candidate and runs a single
    argon2 per attempt (no CPU-DoS), while the remaining 48 bits stay argon2-protected if the DB leaks."""
    __tablename__ = 'second_factor_recovery_codes'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    code_prefix = Column(String(8), nullable=False)                 # non-secret lookup key (see second_factor.py)
    code_hash = Column(String(255), nullable=False)                 # argon2 of the FULL code
    consumed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"), default=datetime.utcnow)

    __table_args__ = (
        Index('idx_sf_recovery_user', 'user_id'),
        Index('idx_sf_recovery_lookup', 'user_id', 'code_prefix'),
    )


class SecondFactorAction(Base):
    """The admin policy matrix, one row per cataloged action: whether it requires the OTP second
    factor. Action keys are SEEDED from SECOND_FACTOR_ACTIONS in code (never created via the API)."""
    __tablename__ = 'second_factor_actions'

    key = Column(String(64), primary_key=True)
    require_otp = Column(Boolean, nullable=False, default=False)
    # Owner's model: a second, independent admin toggle per action — re-enter the account password.
    require_password = Column(Boolean, nullable=False, default=False, server_default=text('false'))
    updated_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"),
                        default=datetime.utcnow, onupdate=datetime.utcnow)


class PendingLogin(Base):
    """A login past the password step but not yet the second factor — NO session exists until the
    second step completes. Carries the durable attempt counter for the second-factor step (a
    fail-closed brute-force cap that survives a Redis outage). Rows are swept after expiry."""
    __tablename__ = 'pending_logins'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    client_ip = Column(ClientAddress(45), nullable=True)
    enrollment_required = Column(Boolean, nullable=False, default=False)
    attempts = Column(Integer, nullable=False, default=0, server_default=text('0'))
    expires_at = Column(DateTime, nullable=True)
    consumed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False,
                        server_default=text("(now() AT TIME ZONE 'utc')"), default=datetime.utcnow)

    __table_args__ = (
        Index('idx_pending_login_user', 'user_id'),
    )


class CredentialChange(Base):
    """One change an administrator made, or asked to make, to someone else's sign-in credentials.

    Four kinds count: a password set by the administrator, a password reset link (copied or
    emailed), a second-factor reset, an email address change, and an SSH key added to the account.
    One such change may be made to an account within 14 days; a second one in that window is held
    here as a request another administrator must approve (see app/core/credential_changes.py).

    A NEW table, so create_all builds it on an existing deployment and a release that does not know
    it simply ignores it. Rows cascade with the account they describe; the audit log keeps the
    history of a deleted account.

    ``payload`` holds what approving a held request applies (a password hash, an address, a key). It
    is cleared once the request is decided or expires, so nothing waits here longer than needed; an
    applied email change keeps only the address before and after, which a self-service reset link reads
    for the 14 days after the change (it goes to the address before). A row
    applied, denied, withdrawn or expired more than 14 days ago is deleted by the pruner
    (credential_changes.prune_done, run by app/core/retention.py)."""
    __tablename__ = 'credential_changes'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    kind = Column(String(32), nullable=False)        # password | reset_link | second_factor | email | ssh_key
    # made (applied at once) | held (waiting for approval) | approved | denied | withdrawn | expired
    status = Column(String(16), nullable=False)
    # Who asked. NULL with requested_by_name set is the host operator, or an account since deleted.
    requested_by_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    requested_by_name = Column(String(255), nullable=False)
    requested_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # When the change took effect: at once for a made change, at approval for a held one.
    applied_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)     # a held request's deadline
    decided_by_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    decided_by_name = Column(String(255), nullable=True)
    decided_at = Column(DateTime, nullable=True)
    summary = Column(String(500), nullable=True)     # what the change is, as the approver reads it
    payload = Column(JSON(none_as_null=True), nullable=True)   # None is stored as SQL NULL
    # A held request's approval rule, as it stood when the request was held: who asked, who made them
    # an administrator (their lineage), and who had changed the account in the 14 days before. An
    # approval is checked against this AND the records as they stand, so demoting or deleting whoever
    # asked cannot clear the way for their maker (credential_changes.snapshot). A change made at
    # once keeps who made it and who could have signed in as them then (credential_changes.made_as); NULL
    # for one made by the host operator, or before 0.42.0.
    approval_snapshot = Column(JSON(none_as_null=True), nullable=True)
    # When the host operator released the hold this change put on the account's zero-knowledge key envelope
    # (`dockvault.py accounts`, for an account with no email to send the code to). NULL: not released.
    envelope_released_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index('idx_credential_change_target', 'target_user_id', 'applied_at'),
        Index('idx_credential_change_status', 'status'),
    )


class AdminGrant(Base):
    """Who made an account an administrator, and when: what the two-administrator rule reads to refuse
    an approver the requester made (see app/core/admin_grants.py).

    One row per administrator, written in the transaction that makes the account one: created as an
    administrator, promoted to one, or an administrator's invitation accepted. ``lineage`` lists the
    administrators the grant descends from, nearest first (who granted it, who granted theirs, ...), so
    an administrator made through another one still leads back to the requester. An administrator from
    before this record existed, or the first one the server set up, has no row. A demotion deletes the
    row; a later promotion writes a new one.

    A NEW table, so create_all builds it on an existing deployment and a release that does not know it
    simply ignores it. Rows go with the account."""
    __tablename__ = 'admin_grants'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    # NULL with granted_by_name set: the host operator, or an administrator since deleted.
    granted_by_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    granted_by_name = Column(String(255), nullable=False)
    granted_at = Column(DateTime, nullable=False)
    lineage = Column(JSON, nullable=False, default=list)   # administrator ids (strings), nearest first
    # Who made them one, and who could have signed in as that administrator then, as users.made_as. NULL: the host
    # operator, or a record from before 0.42.0.
    made_as = Column(JSON(none_as_null=True), nullable=True)
    # When whoever made them one was shown the link that chooses their new password, because no email could carry it
    # (api_server._hand_over_promotion_reset): they may be shown it again until it is used. Nullable, boot DDL.
    link_shown_at = Column(DateTime, nullable=True)


class SignInLockout(Base):
    """Failed sign-ins to one account, counted per source address and across all addresses, and the
    automatic lock they arm (see app/core/sign_in_lockout.py).

    ``source`` is the client address the failures came from (its stand-in in a vault that keeps no
    addresses, app/core/addresses.py), or '*' for the account-wide count. A
    lock here refuses NEW sign-ins only: sessions already signed in, devices and temporary credentials
    keep working, unlike an administrator's lock (users.is_locked with no end), which this never sets.

    A NEW table, so create_all builds it on an existing deployment, and a release that does not know
    it ignores it (its automatic locks simply stop applying there). Rows cascade with the account."""
    __tablename__ = 'sign_in_lockouts'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    source = Column(String(64), nullable=False)
    failed_attempts = Column(Integer, nullable=False, default=0)
    window_start = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_failure_at = Column(DateTime, nullable=True)
    # When the lock was armed; NULL while the failures are only being counted.
    locked_at = Column(DateTime, nullable=True)
    # When it ends (naive UTC). NULL with locked_at set: no end, for a deployment whose lockout
    # duration is 0; an administrator clears it. An administrator's own lock is always given an end
    # (app/core/sign_in_lockout.py, end_administrators_open_locks).
    locked_until = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint('user_id', 'source', name='uq_sign_in_lockout_user_source'),
        Index('idx_sign_in_lockout_locked_until', 'locked_until'),
    )


class SignInPhantom(Base):
    """Failed sign-ins counted for a name that is no account while the cache cannot be reached (see
    app/core/sign_in_lockout.py): the same small value the cache keeps for it, under the same key, kept as
    long. ``key`` names the source address (an IPv6 address as its /64, or the stand-in of a vault that keeps
    no addresses) or '*', and the name as its keyed
    stand-in, never as typed (app/core/name_keys.py).

    A NEW table, so create_all builds it on an existing deployment, and a release that does not know it
    ignores it (names that are no account are then counted only in the cache, as before)."""
    __tablename__ = 'sign_in_phantoms'

    key = Column(String(128), primary_key=True)
    state = Column(Text, nullable=False)
    # When the value is no longer read, and the periodic cleanup deletes it (naive UTC).
    expires_at = Column(DateTime, nullable=False)

    __table_args__ = (
        Index('idx_sign_in_phantom_expires_at', 'expires_at'),
    )


class DataRequirement(Base):
    """A mark a release leaves on the data when it stores something an older release cannot read.

    One row per kind of change (``key``), written by the release that makes it and removed by that
    release once the change is undone: ``requires_at_least`` is the oldest version that can read the
    data, ``reason`` says what changed and ``undo`` how to undo it with the newer release. Every
    release that has this table reads it before touching the database and refuses to start when a row
    names a version above its own (app/core/data_requirements.py). An older release reads these five
    columns by name, so a later one may add columns but keeps them.

    A NEW table, so create_all builds it on an existing deployment. A release older than the reader
    ignores it, so a rollback to one of those is not protected.
    """
    __tablename__ = 'data_requirements'

    key = Column(String(64), primary_key=True)
    requires_at_least = Column(String(32), nullable=False)
    reason = Column(Text, nullable=False)
    undo = Column(Text, nullable=True)
    since = Column(DateTime, nullable=False,
                   server_default=text("(now() AT TIME ZONE 'utc')"),
                   default=datetime.utcnow)


# --------------------------------------------------------------------------- compliance access
# An auditor's investigation of vaults, in a case a second administrator approves and the vault's owner is
# told of at once, and legal holds that keep a vault's files (app/core/compliance_settings.py has the
# deployment's limits). NEW tables, so create_all builds them on an existing deployment, and a release that
# does not know them ignores them. Free text (a justification, a note to the owner, an objection, a reason)
# is sealed at rest with security.seal_case_field, bound to its row and field; rows carry ids, never names.

# The states of an auditor grant. A grant waiting for its second administrator, one in force and one
# suspended are open: an account has at most one open grant. The others are final: expired (its time ran
# out), revoked (an administrator or the server's operator took it back, or its proposer left), rejected
# (turned down), lapsed (not approved in time), ended (the second factor it is bound to was reset or removed,
# or the account was deleted: only a new grant, by two people, gives the right again).
AUDITOR_GRANT_OPEN = ('proposed', 'active', 'suspended')
AUDITOR_GRANT_STATES = AUDITOR_GRANT_OPEN + ('expired', 'revoked', 'rejected', 'lapsed', 'ended')


class AuditorGrant(Base):
    """The auditor right of one account: one row per grant, kept after it ends.

    The right is held in addition to the account's role (an ordinary user or an administrator), never as a
    role or a permission: authorization never reads this table. One administrator proposes a grant and an
    independent one approves it (or the server's operator on the host, when there is none). It is bound
    to the TOTP enrollment the account had when it was approved (``second_factor_enrollment_id``; no
    foreign key, so the binding outlives a reset that deletes the enrollment) and to the passkeys it held
    then (``approved_credential_ids``, their ids as text, read again at each reconfirmation: a passkey
    registered later counts for the compliance step-ups only once the right is confirmed again), and lists
    everyone who
    changed the account's sign-in details while it stood (``credential_changers``: [{id, name, at}], the
    host operator with no id), which the independence rule reads long after the records of those changes
    are pruned."""
    __tablename__ = 'auditor_grants'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    username_at_grant = Column(String(255), nullable=False)
    status = Column(String(16), nullable=False, default='proposed')
    note_enc = Column(Text, nullable=True)
    proposed_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    proposed_by_username = Column(String(255), nullable=False)
    proposed_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # NULL with approved_by_operator: the server's operator on the host.
    approved_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    approved_by_username = Column(String(255), nullable=True)
    approved_by_operator = Column(Boolean, nullable=False, default=False, server_default='false')
    approved_at = Column(DateTime, nullable=True)
    rejected_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    rejected_by_username = Column(String(255), nullable=True)
    rejected_at = Column(DateTime, nullable=True)
    reject_reason_enc = Column(Text, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    second_factor_enrollment_id = Column(UUID(as_uuid=True), nullable=True)
    # The passkeys (webauthn_credentials ids, as text) the account held when the grant was approved or last
    # reconfirmed. NULL on grants from before passkeys existed: none of the account's passkeys counts then.
    approved_credential_ids = Column(JSON, nullable=True)
    # The account's role when the grant was approved or last reconfirmed: a holder demoted since is suspended.
    confirmed_role = Column(String(16), nullable=True)
    # What the independence rule read about the proposal when it was made: the proposer, their lineage (who
    # made them an administrator, and so on), who could have signed in as them, and who changed the account's
    # sign-in details in the 14 days before ({"requester", "lineage", "asked_as", "changed"}, ids as text), with the
    # account's creator and their lineage and who could have signed in as the account ({"creator", "creator_lineage",
    # "subject_as"}). Demoting or deleting the proposer deletes their lineage, which the approval must still read.
    proposal_snapshot = Column(JSON, nullable=True)
    credential_changers = Column(JSON, nullable=False, default=list)
    suspended_at = Column(DateTime, nullable=True)
    suspend_reason = Column(String(64), nullable=True)
    reconfirmed_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    revoked_by_username = Column(String(255), nullable=True)
    revoke_reason_enc = Column(Text, nullable=True)
    # When it ended, whichever way (expired, revoked, rejected, lapsed).
    ended_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (
        # One open grant per account.
        Index('uq_auditor_grant_open', 'user_id', unique=True,
              postgresql_where=text("status IN ('proposed', 'active', 'suspended')"),
              sqlite_where=text("status IN ('proposed', 'active', 'suspended')")),
        Index('idx_auditor_grant_status', 'status'),
    )


# The states of a case. Pending waits for its approval; active gives access; hold_only keeps a hold after
# the access ended; suspended is a suspension the holder caused (the deployment switching compliance access
# off is computed on each request, never stored).
CASE_STATES = ('pending', 'active', 'hold_only', 'suspended', 'closed', 'rejected', 'withdrawn',
               'expired_unapproved')


class ComplianceCase(Base):
    """One investigation: who asked, why (sealed), what for, which vaults, for how long, and who approved it.

    ``number`` (C-YYYY-NNNN) is given in the approving transaction from compliance_case_counters, so numbers
    are never reused and have no gaps; NULL until then. ``settings_at_approval`` keeps the compliance
    settings in force at the approval: a case uses the stricter of those and the current ones.
    ``closed_at`` is when the case reached a final state (closed, rejected, withdrawn, expired before its
    approval); ``records_kept_until`` is set then: its records and their audit rows are kept until then at
    least (app/core/compliance_retention.py). ``version`` is the optimistic lock an approval checks. The auditor's account cannot be
    deleted while it has a case (RESTRICT). ``files_opened_count`` and ``exports_count`` are the counts of its
    audit rows of each kind, written once the case has been closed COUNTS_SETTLE_DAYS (``counts_kept_at``): its
    rows are kept until then (compliance_retention.case_rows_kept), and its counts read from here after, so they
    stay right once its rows are archived or pruned."""
    __tablename__ = 'compliance_cases'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    number = Column(String(20), unique=True, nullable=True)
    status = Column(String(24), nullable=False, default='pending')
    purpose = Column(String(32), nullable=False)
    # Wide enough for every basis app/core/case_rules.py accepts ('legitimate_interests' is 20); a database a release
    # before 0.37.0 made has it at 16 until the start widens it (app/api/api_server.py, _run_lightweight_migrations).
    legal_basis = Column(String(32), nullable=False)
    lia_reference = Column(String(255), nullable=True)
    special_category = Column(Boolean, nullable=False, default=False, server_default='false')
    art9_condition = Column(String(32), nullable=True)
    criminal_offence = Column(Boolean, nullable=False, default=False, server_default='false')
    justification_enc = Column(Text, nullable=False)
    owner_note_enc = Column(Text, nullable=False)
    objection_enc = Column(Text, nullable=True)
    auditor_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='RESTRICT'), nullable=False)
    auditor_username = Column(String(255), nullable=False)
    grant_id = Column(UUID(as_uuid=True), ForeignKey('auditor_grants.id', ondelete='SET NULL'), nullable=True)
    requested_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # Who could have started it in that account's name (credential_changes.could_sign_in_as): ids, as text. NULL on a
    # case from before 0.42.0.
    asked_as = Column(JSON(none_as_null=True), nullable=True)
    # When someone else first changed the sign-in details of the account that started the case, after it started,
    # and how (legal_holds.after_starter_change): kept with the case, so it outlives the change's own record
    # (deleted 14 days after it applied) and the account's flags (cleared when it sets its own password again).
    starter_changed_at = Column(DateTime, nullable=True)
    starter_changed_kind = Column(String(16), nullable=True)
    # What was asked for, before an approval decides it.
    access_days = Column(Integer, nullable=True)
    hold_requested = Column(Boolean, nullable=False, default=False, server_default='false')
    approved_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    approved_by_username = Column(String(255), nullable=True)
    approved_by_operator = Column(Boolean, nullable=False, default=False, server_default='false')
    approved_at = Column(DateTime, nullable=True)
    rejected_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    rejected_by_username = Column(String(255), nullable=True)
    reject_reason_enc = Column(Text, nullable=True)
    can_export = Column(Boolean, nullable=False, default=False, server_default='false')
    password_policy = Column(String(16), nullable=True)
    password_override = Column(Boolean, nullable=False, default=False, server_default='false')
    settings_at_approval = Column(JSON, nullable=True)
    access_starts_at = Column(DateTime, nullable=True)
    access_ends_at = Column(DateTime, nullable=True)
    total_access_days = Column(Integer, nullable=False, default=0, server_default='0')
    files_from = Column(DateTime, nullable=True)
    files_to = Column(DateTime, nullable=True)
    notice_email_status = Column(String(16), nullable=True)
    notice_written_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)
    closed_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    closed_by_username = Column(String(255), nullable=True)
    close_reason_enc = Column(Text, nullable=True)
    records_kept_until = Column(DateTime, nullable=True)
    files_opened_count = Column(Integer, nullable=True)
    exports_count = Column(Integer, nullable=True)
    counts_kept_at = Column(DateTime, nullable=True)
    version = Column(Integer, nullable=False, default=1, server_default='1')
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (
        Index('idx_compliance_case_auditor', 'auditor_id', 'status'),
        Index('idx_compliance_case_status', 'status'),
    )


class ComplianceCaseScope(Base):
    """What a case asked for: a vault, a folder (and its subtree), or a custodian (a person, whose vaults
    an approval resolves)."""
    __tablename__ = 'compliance_case_scopes'

    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), primary_key=True)
    kind = Column(String(16), primary_key=True)          # app/core/case_rules.py SCOPE_KINDS
    target_id = Column(UUID(as_uuid=True), primary_key=True)


class ComplianceCaseVault(Base):
    """A vault an approval gave a case: its type and owner as they were then, and the folders it covers
    (NULL: the whole vault). No foreign key to the vault: the record outlives it."""
    __tablename__ = 'compliance_case_vaults'

    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), primary_key=True)
    vault_id = Column(UUID(as_uuid=True), primary_key=True)
    vault_type_at_approval = Column(String(16), nullable=False)
    folder_ids = Column(JSON, nullable=True)
    owner_id_at_approval = Column(UUID(as_uuid=True), nullable=True)
    notice_written_at = Column(DateTime, nullable=True)

    __table_args__ = (Index('idx_compliance_case_vault_vault', 'vault_id'),)


class ComplianceCasePerson(Base):
    """A person a case concerns: the owner of a vault in it, a custodian, whoever's calendar alone it asks for, or
    someone the auditor named (app/core/case_rules.py WHY_ORDER). A person concerned cannot approve, extend or
    release anything of the case."""
    __tablename__ = 'compliance_case_people'

    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), primary_key=True)
    user_id = Column(UUID(as_uuid=True), primary_key=True)
    why = Column(String(16), nullable=False)             # 'custodian' | 'calendar' | 'owner' | 'named'

    __table_args__ = (Index('idx_compliance_case_person_user', 'user_id'),)


class ComplianceCaseCounter(Base):
    """The last case number given in a year. The approving transaction takes the year's row (locked until
    it commits), so two approvals never get the same number and a rolled-back one leaves no gap."""
    __tablename__ = 'compliance_case_counters'

    year = Column(Integer, primary_key=True)
    last_number = Column(Integer, nullable=False, default=0)


class ComplianceExport(Base):
    """An export of a case's files: made once, fetched once by the account that made it. No token is kept."""
    __tablename__ = 'compliance_exports'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    fetched_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    status = Column(String(16), nullable=False, default='ready')
    file_ids = Column(JSON, nullable=True)                # NULL: every file in the case's scope
    chat_ids = Column(JSON, nullable=True)                # the conversations it carries; NULL: none
    calendar_ids = Column(JSON, nullable=True)            # the people whose calendars it carries; NULL: none
    file_count = Column(Integer, nullable=True)
    total_bytes = Column(BigInteger, nullable=True)
    manifest_sha256 = Column(String(64), nullable=True)

    __table_args__ = (Index('idx_compliance_export_case', 'case_id'),)


class ComplianceReveal(Base):
    """An auditor revealing a name an audit row recorded in full, outside a case, with a sealed reason."""
    __tablename__ = 'compliance_reveals'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_id = Column(UUID(as_uuid=True), nullable=False)
    auditor_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    auditor_username = Column(String(255), nullable=False)
    vault_id = Column(UUID(as_uuid=True), nullable=True)
    reason_category = Column(String(32), nullable=False)
    reason_text_enc = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (Index('idx_compliance_reveal_auditor', 'auditor_id', 'created_at'),
                      Index('idx_compliance_reveal_vault', 'vault_id'))


class ComplianceNoticeOutbox(Base):
    """An email notice to a vault's owner, written in the transaction that grants the access it tells of and
    sent afterwards, with retries (app/core/owner_notices.py). The address is sealed as it was when the row was
    written, with the one before when an administrator changed it recently, so a later change cannot reroute it.
    ``dedup_key`` is unique per event and owner. ``details`` holds the counts and dates the notice says (never a
    name); ``sent_to`` which of the two addresses it has reached, so a retry sends only to the other. One row per
    notice and owner, so it is also what the owner's banner counts until ``seen_at``."""
    __tablename__ = 'compliance_notice_outbox'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), nullable=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    kind = Column(String(32), nullable=False)
    dedup_key = Column(String(255), nullable=False, unique=True)
    details = Column(JSON, nullable=True)
    address_enc = Column(Text, nullable=True)
    previous_address_enc = Column(Text, nullable=True)
    sent_to = Column(JSON, nullable=True)
    status = Column(String(16), nullable=False, default='pending')
    attempts = Column(Integer, nullable=False, default=0, server_default='0')
    next_attempt_at = Column(DateTime, nullable=True)
    last_error_class = Column(String(64), nullable=True)
    sent_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # When the owner said, on the banner after sign-in, that they have read it (app/core/owner_access.py).
    seen_at = Column(DateTime, nullable=True)

    __table_args__ = (Index('idx_compliance_outbox_due', 'status', 'next_attempt_at'),
                      Index('idx_compliance_outbox_owner', 'user_id', 'seen_at'))


class LegalHoldVault(Base):
    """A legal hold a case keeps on one vault: placed, confirmed by a second administrator (or lapsed),
    reviewed, released. While it stands (``released_at`` NULL: a lapse sets it too), what is deleted from the
    vault is kept (app/core/kept_tables.py), until ``purge_after`` once it is released. No foreign key to the
    vault: the record outlives it."""
    __tablename__ = 'legal_hold_vaults'

    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), primary_key=True)
    vault_id = Column(UUID(as_uuid=True), primary_key=True)
    placed_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    placed_by_username = Column(String(255), nullable=False)
    placed_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    confirm_by_deadline = Column(DateTime, nullable=True)
    confirmed_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    confirmed_by_username = Column(String(255), nullable=True)
    confirmed_at = Column(DateTime, nullable=True)
    lapsed_at = Column(DateTime, nullable=True)
    last_reviewed_at = Column(DateTime, nullable=True)
    released_at = Column(DateTime, nullable=True)
    released_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    released_by_username = Column(String(255), nullable=True)
    release_reason_enc = Column(Text, nullable=True)
    purge_after = Column(DateTime, nullable=True)
    # When the auditor and the administrators were last asked whether the hold is still needed (every
    # COMPLIANCE_HOLD_REVIEW_DAYS); answering sets last_reviewed_at.
    review_prompted_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index('idx_legal_hold_vault_open', 'vault_id',
              postgresql_where=text('released_at IS NULL'), sqlite_where=text('released_at IS NULL')),
    )


class ComplianceCaseChat(Base):
    """A conversation a case covers, and the part of it: the messages after ``from_seq`` up to ``to_seq`` (NULL: no
    end yet). ``through`` says why: ``person`` (``through_id``: someone whose chats the case covers; a row for each
    time they were in the conversation) or ``room`` (a secure room, whose channels it covers). While a hold of the
    case stands, what is deleted or changed in the conversation is kept (app/core/kept_chats.py). No foreign key to
    the conversation: the record outlives it."""
    __tablename__ = 'compliance_case_chats'

    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), primary_key=True)
    conversation_id = Column(UUID(as_uuid=True), primary_key=True)
    through_id = Column(UUID(as_uuid=True), primary_key=True)
    from_seq = Column(BigInteger, primary_key=True, autoincrement=False, default=0)
    through = Column(String(8), nullable=False)          # 'person' | 'room'
    to_seq = Column(BigInteger, nullable=True)

    __table_args__ = (Index('idx_compliance_case_chat_conversation', 'conversation_id'),)


class ComplianceCaseEvent(Base):
    """A calendar event a case covers, through somebody whose calendar it asks for (``through_id``): a row for each time
    they were in it, its organiser among its people, from ``since`` until ``until`` (NULL: they still are).
    ``first_revision``: the event's revision when they came into it, where the database saw it; ``last_revision``: the
    last one that stood while they were in it, 0 where it is not known, NULL for an event deleted with them in it.
    Somebody who had left before the case has a row whose two times are the same, when they left: when they came is not
    known. ``times_kept_at``: when a version they were in last went, a new one saved or the event deleted, and its times
    were kept (ComplianceCaseEventTime). ``closed_at``: when the event, with them in it, was last closed to
    administrators, who could open it until then. Written by the approval and by the triggers of
    app/core/kept_calendar.py. No foreign key to the event or the person: the record outlives both.

    A NEW table: created by create_all(), no lightweight-migration entry; an earlier release does not know it."""
    __tablename__ = 'compliance_case_events'

    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), primary_key=True)
    event_id = Column(UUID(as_uuid=True), primary_key=True)
    through_id = Column(UUID(as_uuid=True), primary_key=True)
    since = Column(DateTime, primary_key=True)
    until = Column(DateTime, nullable=True)
    first_revision = Column(Integer, nullable=True)
    last_revision = Column(Integer, nullable=True)
    times_kept_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)

    __table_args__ = (Index('idx_compliance_case_event_event', 'event_id'),
                      Index('idx_compliance_case_event_through', 'through_id'))


class ComplianceCaseEventTime(Base):
    """When an event of a case took place before it was changed or deleted, as far as that lay within the case's dates
    then: the times of each version that somebody the case is about (``through_id``) was in, each once. ``told``:
    whether the vault was told the time itself, or only the months, which this is then; ``all_day``: whether it was of
    whole days. ``gone_at``: when the last version with it went. So an event moved out of the case's dates does not
    leave the case unseen. Never what the event says. Written by a trigger of app/core/kept_calendar.py.

    A NEW table: created by create_all(), no lightweight-migration entry; an earlier release does not know it."""
    __tablename__ = 'compliance_case_event_times'

    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), primary_key=True)
    through_id = Column(UUID(as_uuid=True), primary_key=True)
    event_id = Column(UUID(as_uuid=True), primary_key=True)
    starts_at = Column(DateTime, primary_key=True)
    ends_at = Column(DateTime, primary_key=True)
    told = Column(Boolean, nullable=False, default=True)
    all_day = Column(Boolean, nullable=False, default=False)
    gone_at = Column(DateTime, nullable=False)


class ComplianceCaseRoom(Base):
    """A secure room tied to a case whose hold keeps it (legal_holds.tie_room): a room the case names (``user_id``
    None), written when its hold is placed; or a room someone the case is about (a case about the person, or about
    their chats) was in while its hold kept them, written when the hold is placed or they join, with ``left_at`` once
    they leave or are removed. The tie lasts while the case does, whatever a narrowing leaves of its scope, or
    someone's going: the room stays kept for the case (hold_refusals.room_keeping), and its vaults are held with the
    case's other vaults. No foreign key to the room or the person: the record outlives both."""
    __tablename__ = 'compliance_case_rooms'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey('compliance_cases.id', ondelete='CASCADE'), nullable=False)
    room_id = Column(UUID(as_uuid=True), nullable=False)
    user_id = Column(UUID(as_uuid=True), nullable=True)
    tied_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    left_at = Column(DateTime, nullable=True)

    __table_args__ = (Index('idx_compliance_case_rooms_room', 'room_id'),
                      Index('idx_compliance_case_rooms_case', 'case_id', 'room_id', 'user_id'))


class HeldChatText(Base):
    """What a chat message said before it was edited, or before it was deleted for everyone (``wiped``), while a
    legal hold kept its conversation: sealed as it was, under the message's own id."""
    __tablename__ = 'held_chat_texts'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    message_id = Column(UUID(as_uuid=True), nullable=False)
    conversation_id = Column(UUID(as_uuid=True), nullable=False)
    enc_body = Column(Text, nullable=False)
    wiped = Column(Boolean, nullable=False, default=False)
    replaced_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (Index('idx_held_chat_texts_message', 'conversation_id', 'message_id'),)


class HeldNameHistory(Base):
    """The name a file or folder had before it was renamed in a vault under a legal hold, sealed as it was
    (it opens with the object's own id), so a rename cannot erase what the hold keeps."""
    __tablename__ = 'held_name_history'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    object_id = Column(UUID(as_uuid=True), nullable=False)
    vault_id = Column(UUID(as_uuid=True), nullable=False)
    kind = Column(String(8), nullable=False)             # 'file' | 'folder'
    name = Column(String(255), nullable=True)
    enc_name = Column(Text, nullable=True)
    name_key_version = Column(Integer, nullable=True)
    renamed_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (Index('idx_held_name_history_object', 'vault_id', 'object_id'),)


# The kept tables: what was deleted from a vault under a legal hold, every column of the row as it was plus
# when, why and by whom it was kept, and when it may be purged. The database builds them from the live
# tables (CREATE TABLE ... (LIKE files), then their columns aligned at every start) and fills them from its
# own triggers (app/core/kept_tables.py), so they have a declarative base of their own, which create_all
# never builds: a table built from these models would lack the columns the start adds to files and folders
# outside the models. They map the columns the app reads; the ids are the original ones, so a kept row's
# name, checksum and content open with the keys they were sealed under.
KeptBase = declarative_base()


class HeldFile(KeptBase):
    """A file deleted from a vault under a legal hold, as it was (the row the trigger keeps)."""
    __tablename__ = 'held_files'

    id = Column(UUID(as_uuid=True), primary_key=True)
    name = Column(String(255), nullable=True)
    original_name = Column(String(255), nullable=True)
    vault_id = Column(UUID(as_uuid=True), nullable=True)
    folder_id = Column(UUID(as_uuid=True), nullable=True)
    size_bytes = Column(BigInteger, nullable=True)
    mime_type = Column(String(255), nullable=True)
    checksum_sha256 = Column(String(64), nullable=True)
    enc_checksum = Column(Text, nullable=True)
    content_mac = Column(String(64), nullable=True)
    storage_path = Column(String(512), nullable=True)
    is_encrypted = Column(Boolean, nullable=True)
    encryption_metadata = Column(JSON, nullable=True)
    enc_name = Column(Text, nullable=True)
    enc_mime = Column(Text, nullable=True)
    name_bi = Column(String(64), nullable=True)
    password_hash = Column(String(255), nullable=True)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, nullable=True)
    uploaded_by = Column(UUID(as_uuid=True), nullable=True)
    modified_by = Column(UUID(as_uuid=True), nullable=True)
    kept_at = Column(DateTime, nullable=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


class HeldFolder(KeptBase):
    """A folder deleted from a vault under a legal hold, as it was (the row the trigger keeps)."""
    __tablename__ = 'held_folders'

    id = Column(UUID(as_uuid=True), primary_key=True)
    name = Column(String(255), nullable=True)
    enc_name = Column(Text, nullable=True)
    name_bi = Column(String(64), nullable=True)
    name_key_version = Column(Integer, nullable=True)
    vault_id = Column(UUID(as_uuid=True), nullable=True)
    parent_folder_id = Column(UUID(as_uuid=True), nullable=True)
    password_hash = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, nullable=True)
    created_by = Column(UUID(as_uuid=True), nullable=True)
    kept_at = Column(DateTime, nullable=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


# What a legal hold keeps of the chats (app/core/kept_chats.py builds and fills them, as kept_tables the two
# above). When they may be purged is read from the holds over their conversation (kept_chats.purgeable).
class HeldChatMessage(KeptBase):
    __tablename__ = 'held_chat_messages'

    id = Column(UUID(as_uuid=True), primary_key=True)
    seq = Column(BigInteger, nullable=True)
    conversation_id = Column(UUID(as_uuid=True), nullable=True)
    sender_id = Column(UUID(as_uuid=True), nullable=True)
    kind = Column(String(16), nullable=True)
    enc_body = Column(Text, nullable=True)
    client_id = Column(String(64), nullable=True)
    reply_to_id = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime, nullable=True)
    edited_at = Column(DateTime, nullable=True)
    deleted_at = Column(DateTime, nullable=True)
    kept_at = Column(DateTime, nullable=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)


class HeldChatAttachment(KeptBase):
    __tablename__ = 'held_chat_attachments'

    id = Column(UUID(as_uuid=True), primary_key=True)
    message_id = Column(UUID(as_uuid=True), nullable=True)
    conversation_id = Column(UUID(as_uuid=True), nullable=True)
    holder_id = Column(UUID(as_uuid=True), nullable=True)
    vault_id = Column(UUID(as_uuid=True), nullable=True)
    file_id = Column(UUID(as_uuid=True), nullable=True)
    enc_meta = Column(Text, nullable=True)
    size_bytes = Column(BigInteger, nullable=True)
    state = Column(String(16), nullable=True)
    reason = Column(String(64), nullable=True)
    position = Column(Integer, nullable=True)
    source_file_id = Column(UUID(as_uuid=True), nullable=True)
    sent_file_id = Column(UUID(as_uuid=True), nullable=True)
    kept_at = Column(DateTime, nullable=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)


class HeldChatConversation(KeptBase):
    __tablename__ = 'held_chat_conversations'

    id = Column(UUID(as_uuid=True), primary_key=True)
    kind = Column(String(16), nullable=True)
    enc_title = Column(Text, nullable=True)
    created_by = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime, nullable=True)
    last_message_at = Column(DateTime, nullable=True)
    last_seq = Column(BigInteger, nullable=True)
    room_id = Column(UUID(as_uuid=True), nullable=True)
    channel = Column(String(16), nullable=True)
    kept_at = Column(DateTime, nullable=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)


class HeldChatMember(KeptBase):
    """A person's place in a conversation, kept as they left it. The table has no key (a person may leave more than
    once); these three columns tell its rows apart here."""
    __tablename__ = 'held_chat_members'

    conversation_id = Column(UUID(as_uuid=True), primary_key=True)
    user_id = Column(UUID(as_uuid=True), primary_key=True)
    kept_at = Column(DateTime, primary_key=True)
    place = Column(String(16), nullable=True)
    joined_at = Column(DateTime, nullable=True)
    joined_seq = Column(BigInteger, nullable=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)


# What a legal hold keeps of the calendar (app/core/kept_calendar.py builds and fills them). An event as it was at each
# revision: its row, its times and its people with the keys wrapped to them then, who had left it, the answers as they
# stood and the vault's copies of the keys. Only a key copy is kept once; the others have no key in the database (an
# event stands once for every revision, and a revision may come twice), so these columns tell their rows apart here.
# When they may be purged is read from the holds over their event (kept_calendar.purgeable).
class HeldCalendarEvent(KeptBase):
    __tablename__ = 'held_calendar_events'

    id = Column(UUID(as_uuid=True), primary_key=True)
    revision = Column(Integer, primary_key=True)
    organiser_id = Column(UUID(as_uuid=True), nullable=True)
    made_by = Column(UUID(as_uuid=True), nullable=True)
    series_id = Column(UUID(as_uuid=True), nullable=True)
    replaces = Column(DateTime, nullable=True)
    asked_revision = Column(Integer, nullable=True)
    open_since = Column(Integer, nullable=True)
    readers = Column(String(16), nullable=True)
    sealed_text = Column(LargeBinary, nullable=True)
    text_sha384 = Column(String(96), nullable=True)
    state = Column(String(16), nullable=True)
    vote_ends = Column(DateTime, nullable=True)
    cancelled_from = Column(DateTime, nullable=True)
    all_day = Column(Boolean, nullable=True)
    people_visible = Column(Boolean, nullable=True)
    month_from = Column(Integer, nullable=True)
    month_to = Column(Integer, nullable=True)
    list_text = Column(LargeBinary, nullable=True)
    list_sha384 = Column(String(96), nullable=True)
    list_key = Column(Text, nullable=True)
    list_key_sha384 = Column(String(96), nullable=True)
    list_sender_key = Column(String(132), nullable=True)
    list_number = Column(Integer, nullable=True)
    bytes = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=True)
    changed_at = Column(DateTime, nullable=True)
    was_at = Column(DateTime, nullable=True)
    mark = Column(String(8), nullable=True)
    organiser_mark = Column(String(8), nullable=True)
    kept_at = Column(DateTime, primary_key=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


class HeldCalendarTime(KeptBase):
    __tablename__ = 'held_calendar_times'

    event_id = Column(UUID(as_uuid=True), primary_key=True)
    revision = Column(Integer, primary_key=True)
    starts_at = Column(DateTime, primary_key=True)
    ends_at = Column(DateTime, nullable=True)
    what = Column(SmallInteger, nullable=True)
    kept_at = Column(DateTime, primary_key=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


class HeldCalendarPerson(KeptBase):
    __tablename__ = 'held_calendar_people'

    event_id = Column(UUID(as_uuid=True), primary_key=True)
    user_id = Column(UUID(as_uuid=True), primary_key=True)
    revision = Column(Integer, primary_key=True)
    sealed_key = Column(Text, nullable=True)
    key_sha384 = Column(String(96), nullable=True)
    key_revision = Column(Integer, nullable=True)
    sender_key = Column(String(132), nullable=True)
    shows_as = Column(String(8), nullable=True)
    reminder_minutes = Column(Integer, nullable=True)
    answer_no = Column(Integer, nullable=True)
    added_at = Column(DateTime, nullable=True)
    mark = Column(String(8), nullable=True)
    kept_at = Column(DateTime, primary_key=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


class HeldCalendarPastPerson(KeptBase):
    __tablename__ = 'held_calendar_past_people'

    event_id = Column(UUID(as_uuid=True), primary_key=True)
    user_id = Column(UUID(as_uuid=True), primary_key=True)
    answer_no = Column(Integer, nullable=True)
    left_with = Column(UUID(as_uuid=True), nullable=True)
    closed = Column(Boolean, nullable=True)
    sealed_key = Column(Text, nullable=True)
    key_sha384 = Column(String(96), nullable=True)
    key_revision = Column(Integer, nullable=True)
    sender_key = Column(String(132), nullable=True)
    first_at = Column(DateTime, nullable=True)
    first_month = Column(Integer, nullable=True)
    since = Column(DateTime, nullable=True)
    kept_at = Column(DateTime, primary_key=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


class HeldCalendarAnswer(KeptBase):
    __tablename__ = 'held_calendar_answers'

    id = Column(UUID(as_uuid=True), primary_key=True)
    event_id = Column(UUID(as_uuid=True), nullable=True)
    user_id = Column(UUID(as_uuid=True), nullable=True)
    time_at = Column(DateTime, nullable=True)
    answer = Column(String(8), nullable=True)
    revision = Column(Integer, nullable=True)
    number = Column(Integer, nullable=True)
    readers = Column(String(16), nullable=True)
    sealed_note = Column(LargeBinary, nullable=True)
    sealed_organiser_key = Column(Text, nullable=True)
    organiser_key_sha384 = Column(String(96), nullable=True)
    sealed_own_key = Column(Text, nullable=True)
    own_key_sha384 = Column(String(96), nullable=True)
    sender_key = Column(String(132), nullable=True)
    suggestion = Column(String(8), nullable=True)
    answered_at = Column(DateTime, nullable=True)
    kept_at = Column(DateTime, primary_key=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


class HeldItemKeyCopy(KeptBase):
    """The vault's copy of the key to a kept event's text or to a note, as it was. Opened only by
    app/core/readers.py, as the live copy is."""
    __tablename__ = 'held_item_key_copies'

    id = Column(UUID(as_uuid=True), primary_key=True)
    kind = Column(String(16), nullable=True)
    item_id = Column(UUID(as_uuid=True), nullable=True)
    number = Column(Integer, nullable=True)
    holder = Column(String(16), nullable=True)
    sealed_key = Column(Text, nullable=True)
    created_by = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime, nullable=True)
    event_id = Column(UUID(as_uuid=True), nullable=True)
    kept_at = Column(DateTime, nullable=True)
    kept_reason = Column(String(16), nullable=True)
    kept_by = Column(String(64), nullable=True)
    purge_after = Column(DateTime, nullable=True)


class WebAuthnCredential(Base):
    """A passkey registered to an account: the public key the authenticator made, and what the vault must
    remember to accept its assertions (app/services/webauthn_service.py).

    A passkey is a second factor like the authenticator app (``second_factor_enrollments``, one per account,
    TOTP only), and for a user the policy allows it can be the whole sign-in when the authenticator verified
    the person. Several per account; ``credential_id`` is the authenticator's own id, unique across accounts.
    The public key and the id are stored as the authenticator sent them, never a private part. ``label`` is
    the person's own text. ``provisional_until`` is set when the key was registered within 14 days after an
    administrator changed the account's sign-in details, and cleared when the owner confirms it with a
    pre-existing factor; a provisional key signs in but does not meet the compliance step-ups.
    ``retired_at`` is set by an administrator's second-factor reset: a retired key is never accepted and the
    pruner deletes it after 30 days.

    A NEW table, so create_all builds it on an existing deployment and a release that does not know it
    simply ignores it. Rows cascade with the account."""
    __tablename__ = 'webauthn_credentials'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    credential_id = Column(LargeBinary, nullable=False, unique=True)
    public_key_cose = Column(LargeBinary, nullable=False)
    cose_alg = Column(Integer, nullable=False)              # -7 ES256, -257 RS256, -8 EdDSA
    # The relying party the key was made for: the host name of the vault's address then. A browser offers the key
    # at that address alone, so a key made at another address than the vault has now is no factor here
    # (app/core/webauthn_settings.py, at_this_address). Empty only on a row written before the address was
    # recorded: such a key is taken as made here, and gets the address at its first use here.
    rp_id = Column(String(253), nullable=True)
    sign_count = Column(BigInteger, nullable=False, default=0, server_default='0')   # 0: the authenticator does not count
    transports = Column(JSON(none_as_null=True), nullable=True)   # internal, hybrid, usb, nfc, ble, as reported
    aaguid = Column(UUID(as_uuid=True), nullable=True)      # as received; unverified under attestation 'none'
    # Registered under direct attestation: the make (aaguid) and the device-bound flag were proved by the
    # authenticator's own certificate chain. False for a key added while the vault did not ask.
    attested = Column(Boolean, nullable=False, default=False, server_default='false')
    backup_eligible = Column(Boolean, nullable=False, default=False, server_default='false')   # BE at registration, pinned
    backup_state = Column(Boolean, nullable=False, default=False, server_default='false')      # BS as last seen
    uv_initialized = Column(Boolean, nullable=False, default=False, server_default='false')    # UV at registration
    discoverable = Column(Boolean, nullable=True)           # credProps.rk when the browser reports it
    label = Column(String(100), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_used_at = Column(DateTime, nullable=True)
    created_by_session = Column(String(64), nullable=True)  # hash of the session that registered it
    provisional_until = Column(DateTime, nullable=True)
    retired_at = Column(DateTime, nullable=True)
    prf_slot_id = Column(UUID(as_uuid=True), nullable=True)  # always NULL in this release
    # Whether a sign-in with the password asks for this key as well. Empty means yes: every key made before the
    # vault offered passkeys, and every key added under Your account. False on a key the person took from the offer
    # after a sign-in: it may be used, and the password goes on working without it
    # (app/core/webauthn_settings.py, asked_after_the_password).
    asked_after_password = Column(Boolean, nullable=True)
    # When the owner of such a key was told that a rule asks for it all the same (its role's, or the one for
    # administrators and auditors), so that it is told once (api_server._tell_of_a_passkey_a_rule_asks_for). NULL: not
    # told. Nullable and added by the boot DDL.
    asked_told_at = Column(DateTime, nullable=True)

    user = relationship('User', backref=backref('webauthn_credentials', cascade='all, delete-orphan',
                                                passive_deletes=True))

    __table_args__ = (
        Index('idx_webauthn_credential_user', 'user_id'),
    )


# --- Single sign-on -------------------------------------------------------------------------------

class SsoProvider(Base):
    """An identity provider an administrator configured: an OpenID Connect provider, or a SAML 2.0 one.

    The row is made when the wizard opens (state ``draft``), so the addresses the provider asks for
    (the redirect URI, the back-channel logout URL; the SAML entity id and ACS) exist before anything
    is filled in; it becomes ``tested`` after a test sign-in, ``enabled`` when the administrator turns
    it on, ``disabled`` when turned off (its identities and mappings stay). The client secret is stored
    encrypted and never returned by any route. ``claims`` maps the vault's names (username, email, name,
    groups, tenant, email_verified) to the provider's claim names; ``policy`` holds the per-provider
    settings (restrictions, account creation, linking, groups, MFA trust, sessions), validated by a
    schema at save. The ``saml_*`` columns are NULL for an OpenID Connect provider. ``last_test`` is the
    summary of the last test sign-in: the outcome, the claim names seen, whether ``auth_time`` was
    present, the ``amr``/``acr`` values, ``email_verified``, the group names, and what the vault would
    do. Of people it names the tester's username, and the account a sign-in would link or create; an erase
    replaces either name with its placeholder (in the sentence of what the vault would do, as a whole word).

    A NEW table, so create_all builds it on an existing deployment and a release that does not know it
    simply ignores it."""
    __tablename__ = 'sso_providers'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    state = Column(String(8), nullable=False, default='draft', server_default='draft')
    kind = Column(String(8), nullable=False)                         # oidc | saml
    name = Column(String(60), nullable=False, unique=True)
    label = Column(String(60), nullable=True)                        # the button text
    icon = Column(String(20), nullable=True)                         # one of a fixed set shipped with the app
    sort_order = Column(Integer, nullable=False, default=0, server_default='0')
    show_on_sign_in = Column(Boolean, nullable=False, default=False, server_default='false')
    issuer = Column(String(255), nullable=True)                      # what the tokens say; exact string
    discovery_url = Column(String(255), nullable=True)               # default: <issuer>/.well-known/openid-configuration
    private_network = Column(Boolean, nullable=False, default=False, server_default='false')
    client_id = Column(String(255), nullable=True)
    client_secret_enc = Column(Text, nullable=True)                  # encrypt_secret; never returned
    token_auth = Column(String(24), nullable=False, default='client_secret_basic',
                        server_default='client_secret_basic')
    scopes = Column(String(255), nullable=False, default='openid profile email',
                    server_default='openid profile email')
    claims = Column(JSON(none_as_null=True), nullable=True)
    policy = Column(JSON(none_as_null=True), nullable=True)
    # SAML 2.0 (NULL for an OpenID Connect provider)
    saml_idp_entity_id = Column(String(255), nullable=True)
    saml_sso_url = Column(String(255), nullable=True)
    saml_idp_certs = Column(JSON(none_as_null=True), nullable=True)  # the provider's signing certificates, PEM
    saml_name_id_format = Column(String(120), nullable=True)
    saml_identity_source = Column(String(120), nullable=True)
    saml_attr_username = Column(String(120), nullable=True)
    saml_attr_email = Column(String(120), nullable=True)
    saml_attr_name = Column(String(120), nullable=True)
    saml_attr_groups = Column(String(120), nullable=True)
    saml_sign_authn_request = Column(Boolean, nullable=True)
    saml_want_assertions_encrypted = Column(Boolean, nullable=True)
    saml_require_signed_response = Column(Boolean, nullable=True)
    saml_idp_initiated = Column(String(16), nullable=True)           # bounce | refuse
    saml_clock_skew_seconds = Column(Integer, nullable=True)
    saml_metadata_url = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    # Who made it: the account while it exists, and its username after.
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    created_by_name = Column(String(255), nullable=True)
    last_test = Column(JSON(none_as_null=True), nullable=True)

    __table_args__ = (
        Index('idx_sso_provider_state', 'state'),
    )


class ExternalIdentity(Base):
    """A link between an account and who a provider says the person is: the provider, the issuer and the
    subject (an OpenID Connect ``sub``, or a SAML name identifier or attribute: ``subject_source`` says
    which). One account per subject at a provider, one subject per account at a provider. The email
    address and display name are those the provider sent when the link was made; ``linked_by`` says how
    the link came to be (the person, an invitation, account creation at first sign-in, an
    administrator). ``last_sign_in_at`` and ``refused_at`` (when the provider's verified token last excluded the
    person) are what the freshness rule reads (app/services/sso_freshness.py).

    A NEW table; rows cascade with the account and with the provider."""
    __tablename__ = 'external_identities'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    provider_id = Column(UUID(as_uuid=True), ForeignKey('sso_providers.id', ondelete='CASCADE'), nullable=False)
    issuer = Column(String(255), nullable=False)
    subject = Column(Text, nullable=False)                           # a SAML identity may be 256 characters
    subject_source = Column(String(120), nullable=False)             # oidc:sub | saml:name_id:<format> | saml:attr:<name>
    tenant_id = Column(String(255), nullable=True)
    email_at_link = Column(String(320), nullable=True)
    display_name = Column(String(255), nullable=True)
    linked_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    linked_by = Column(String(16), nullable=False)                   # self | email | invitation | jit | admin
    last_sign_in_at = Column(DateTime, nullable=True)
    refused_at = Column(DateTime, nullable=True)
    # The freshness deadline the person was last warned about, and the one they were last told had paused their keys:
    # each is told once, in the same transaction as its audit row.
    freshness_warned_for = Column(DateTime, nullable=True)
    freshness_paused_for = Column(DateTime, nullable=True)
    # The deadline an administrator's lift of a hold answered (the day the provider's days ran out for this
    # identity, as it stood at the lift). A removal of the provider holds an identity past its days first, and
    # does not hold again one whose lift answered the deadline it still has. NULL: no lift, or none that a
    # deadline stood behind.
    hold_lifted_for = Column(DateTime, nullable=True)
    # Set, to the hold's own moment, when the hold on record (``refused_at``) is one the vault wrote while the
    # provider's days only paused keys: at a turn-off or before a removal, for days that had run out. The person
    # was told then that their password signs them in as before. While the provider is off such a hold closes
    # no password, whatever the provider's settings become. NULL, or another moment than ``refused_at``: the
    # hold on record is the provider's own refusal, or one written while its days ended sign-in.
    keys_only_hold_at = Column(DateTime, nullable=True)

    user = relationship('User', backref=backref('external_identities', cascade='all, delete-orphan',
                                                passive_deletes=True))
    provider = relationship('SsoProvider', backref=backref('identities', cascade='all, delete-orphan',
                                                           passive_deletes=True))

    __table_args__ = (
        UniqueConstraint('provider_id', 'subject', name='uq_external_identity_subject'),
        UniqueConstraint('provider_id', 'user_id', name='uq_external_identity_user'),
        Index('idx_external_identity_user', 'user_id'),
    )


class SsoSession(Base):
    """What a session signed in through a provider remembers of that sign-in: the provider, the provider's
    session id (what a back-channel logout names) and subject, the provider's ``auth_time``, and the ID
    token, encrypted, only when the provider logout option is on (it is the ``id_token_hint``); NULL
    otherwise. Goes with the session.

    A NEW table."""
    __tablename__ = 'sso_sessions'

    session_id = Column(UUID(as_uuid=True), ForeignKey('active_sessions.id', ondelete='CASCADE'), primary_key=True)
    provider_id = Column(UUID(as_uuid=True), ForeignKey('sso_providers.id', ondelete='CASCADE'), nullable=False)
    idp_sid = Column(String(255), nullable=True)
    idp_sub = Column(Text, nullable=True)
    auth_time = Column(DateTime, nullable=True)
    id_token_enc = Column(Text, nullable=True)

    __table_args__ = (
        Index('idx_sso_session_sid', 'provider_id', 'idp_sid'),
        Index('idx_sso_session_sub', 'provider_id', 'idp_sub'),
    )


class SsoGroupMapping(Base):
    """A provider's group, as the provider sends it (an id or a name), mapped to a department and/or a
    role. The administrator role is allowed only when the provider's policy says so, and is then applied
    through a held request (SsoAdminRequest), never at sign-in.

    A NEW table; rows cascade with the provider and with the department."""
    __tablename__ = 'sso_group_mappings'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    provider_id = Column(UUID(as_uuid=True), ForeignKey('sso_providers.id', ondelete='CASCADE'), nullable=False)
    provider_group = Column(String(255), nullable=False)
    department_id = Column(UUID(as_uuid=True), ForeignKey('groups.id', ondelete='CASCADE'), nullable=True)
    role = Column(String(16), nullable=True)                         # user | external | admin

    __table_args__ = (
        UniqueConstraint('provider_id', 'provider_group', name='uq_sso_group_mapping'),
    )


class SsoAdminRequest(Base):
    """A sign-in found the person in a provider group mapped to the administrator role: the promotion
    waits here for another administrator's approval (the two-administrator rule), for 7 days. Applied
    through the same path as a promotion an administrator makes, so the grant records who approved it.

    A NEW table; rows cascade with the account and with the provider; the deciding administrator's
    username stays after their account is deleted."""
    __tablename__ = 'sso_admin_requests'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    provider_id = Column(UUID(as_uuid=True), ForeignKey('sso_providers.id', ondelete='CASCADE'), nullable=False)
    provider_group = Column(String(255), nullable=False)
    requested_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    state = Column(String(8), nullable=False, default='held', server_default='held')   # held | approved | denied | expired | demoted
    decided_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    decided_by_name = Column(String(255), nullable=True)
    decided_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index('idx_sso_admin_request_user', 'user_id', 'state'),
    )


def _decrypt_held_name(target, *_args):
    """An old name kept in held_name_history opens with the vault and the renamed object's id, as the
    object's own name did (a zero-knowledge name stays opaque)."""
    enc_name = getattr(target, 'enc_name', None)
    if not enc_name:
        return
    from app.core.security import decrypt_object_field, is_zk_sealed_name
    if is_zk_sealed_name(enc_name):
        return
    try:
        _sa_attributes.set_committed_value(
            target, 'name', decrypt_object_field(target.vault_id, target.object_id, enc_name, 'name'))
    except Exception:  # noqa: BLE001 -- never let a decrypt error break a load
        print(f"⚠ kept name decrypt failed for {getattr(target, 'id', None)}")


# Kept rows open their names, MIME type and checksum exactly as the live rows do.
_sa_event.listen(HeldFile, 'load', _decrypt_file_names)
_sa_event.listen(HeldFile, 'refresh', _decrypt_file_names)
_sa_event.listen(HeldFolder, 'load', _decrypt_folder_name)
_sa_event.listen(HeldFolder, 'refresh', _decrypt_folder_name)
_sa_event.listen(HeldNameHistory, 'load', _decrypt_held_name)
_sa_event.listen(HeldNameHistory, 'refresh', _decrypt_held_name)


class ClientTaskProgress(Base):
    """How far one unit has come through a client task (app/core/client_tasks.py): a change to stored data that only
    the person's own browser or desktop app can make. One row per task and unit: a person (``user`` scope: the task,
    the person), a person in a vault (``user-in-vault``: the task, the person, the vault) or a vault (``vault``: the
    task, the vault, with no person; ``lease_holder`` says which member's app runs it).

    Display and resume data only: ``state``, ``items_done`` and ``cursor`` are written by the client, so none of them
    decides access; the server decides whether a unit is done from the rows it stores. ``cursor`` is opaque JSON the
    client's handler reads back (which item it reached), never a secret, and read as untrusted input: whoever last held
    the unit's turn wrote it; ``last_error_code`` is a code, never a
    message. ``lease_until`` and ``lease_holder`` let one runner at a time work on a unit, and a lease runs out, so a
    closed tab never holds the next sign-in up. ``lease_holder`` is the id of the lease the server gave the app that
    runs it: random, no name. ``trigger_actor_id`` is the administrator who started the task, when one did. ``mode``
    is the mode in force for the unit when it is not the task's own (a blocking task moved to the background after
    failing three times in a row, or an administrator's choice); empty: the task's own.

    A NEW table, so create_all builds it on an existing deployment and a release that does not know it ignores it.
    Rows go with the person and with the vault (ON DELETE CASCADE); the administrator's id is cleared when that
    account is deleted."""
    __tablename__ = 'client_task_progress'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    task_key = Column(String(64), nullable=False)
    task_version = Column(Integer, nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=True)
    vault_id = Column(UUID(as_uuid=True), ForeignKey('vaults.id', ondelete='CASCADE'), nullable=True)
    state = Column(String(16), nullable=False, default='pending', server_default='pending')
    cursor = Column(JSON(none_as_null=True), nullable=True)
    items_done = Column(Integer, nullable=False, default=0, server_default='0')
    items_total = Column(Integer, nullable=True)
    attempts = Column(Integer, nullable=False, default=0, server_default='0')
    last_error_code = Column(String(64), nullable=True)
    lease_until = Column(DateTime, nullable=True)
    lease_holder = Column(String(64), nullable=True)
    trigger_actor_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    consented_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    client_version = Column(String(32), nullable=True)
    mode = Column(String(16), nullable=True)

    __table_args__ = (
        CheckConstraint("state IN ('pending', 'waiting', 'running', 'done', 'failed', 'skipped', 'cancelled')",
                        name='ck_client_task_progress_state'),
        CheckConstraint('user_id IS NOT NULL OR vault_id IS NOT NULL', name='ck_client_task_progress_unit'),
        CheckConstraint('items_done >= 0 AND attempts >= 0', name='ck_client_task_progress_counts'),
        CheckConstraint("mode IS NULL OR mode IN ('blocking', 'background')", name='ck_client_task_progress_mode'),
        # One row per unit of each scope.
        Index('uq_client_task_progress_user', 'task_key', 'task_version', 'user_id', unique=True,
              postgresql_where=text('vault_id IS NULL'), sqlite_where=text('vault_id IS NULL')),
        Index('uq_client_task_progress_vault', 'task_key', 'task_version', 'vault_id', unique=True,
              postgresql_where=text('user_id IS NULL'), sqlite_where=text('user_id IS NULL')),
        Index('uq_client_task_progress_user_in_vault', 'task_key', 'task_version', 'user_id', 'vault_id', unique=True,
              postgresql_where=text('user_id IS NOT NULL AND vault_id IS NOT NULL'),
              sqlite_where=text('user_id IS NOT NULL AND vault_id IS NOT NULL')),
        Index('idx_client_task_progress_user', 'user_id'),
        Index('idx_client_task_progress_vault', 'vault_id'),
        Index('idx_client_task_progress_actor', 'trigger_actor_id'),
    )


class TripwireExpected(Base):
    """A detection an administrator marked expected (app/core/tripwire_expected.py): while it lasts, a detection of
    ``detector`` whose evidence holds every field of ``match`` with the same value is recorded as expected, not
    raised as an alert or emailed. ``match`` holds only fields a detection may keep, each checked as a detection's
    are (ids, a route template, a method, a status, a client address, an event's name and the like), never a decoy's
    value; ``reason`` is the administrator's own words.

    A NEW table, created by create_all(), so it needs no lightweight-migration entry. Rows go with the account of
    the administrator who made them (ON DELETE CASCADE); an expired row no longer counts, and the pruner deletes it
    some days later."""
    __tablename__ = 'tripwire_expected'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    detector = Column(String(40), nullable=False)
    match = Column(JSON, nullable=False)
    reason = Column(String(300), nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)

    __table_args__ = (
        Index('idx_tripwire_expected_detector', 'detector', 'expires_at'),
        Index('idx_tripwire_expected_expires', 'expires_at'),
    )


class BackupCredentialDecoy(Base):
    """A decoy (app/core/tripwire_decoys.py): one row of made-up backup credentials, whose ``secret`` is a value
    derived from ENCRYPTION_KEY (app/core/tripwire_canary.py) that no response of the vault ever holds. Only
    app/core/tripwire_decoys.py reads or writes the table: the start's plant_table puts the row in place, and puts it
    back when it was changed; an administrator's rotation puts it in place at a new epoch (``key_version``); the
    administrators' page compares it and says only whether it is in place. A response that holds the secret shows
    that something read the table and printed it.

    A NEW table, created by create_all(), so it needs no lightweight-migration entry. It holds no personal data; an
    earlier release does not know it and leaves it alone."""
    __tablename__ = 'backup_credentials'

    id = Column(Integer, primary_key=True, autoincrement=True)
    label = Column(String(64), nullable=False, unique=True)
    secret = Column(String(64), nullable=False)
    key_version = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class ItemKeyCopy(Base):
    """The server's copy of the key of one item that a browser sealed, where the vault may read the item too
    (app/core/readers.py, the only module that reads or writes the table).

    ``kind`` and ``item_id`` name the item (an event of the calendar), ``number`` the revision whose text the key
    opens, ``holder`` who the copy is for: ``server`` is the only one there is. ``sealed_key`` is the key under a key
    derived from ENCRYPTION_KEY, bound to all of these and to the sealed text (app/core/security.py, seal_item_key).
    An item has one copy at most: a new revision replaces it, and it goes when only the people may open the item.
    No foreign key names the item, since its kind says which table it is in: that table's rows take their copies with
    them (item_copies_go_with).

    A NEW table, created by create_all(), so it needs no lightweight-migration entry; an earlier release does not know
    it and leaves it alone."""
    __tablename__ = 'item_key_copies'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind = Column(String(16), nullable=False)
    item_id = Column(UUID(as_uuid=True), nullable=False)
    number = Column(Integer, nullable=False)
    holder = Column(String(16), nullable=False)
    sealed_key = Column(Text, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint('kind', 'item_id', 'number', 'holder', name='uq_item_key_copy'),
        CheckConstraint("holder IN ('server')", name='ck_item_key_copy_holder'),
        CheckConstraint('number >= 1', name='ck_item_key_copy_number'),
    )


def item_copies_go_with(table, kind: str) -> None:
    """Whoever deletes a row of ``table`` (its ``id`` is an item of ``kind``) deletes its copies, in the same statement:
    a delete here, a cascade from an account, an earlier release that knows nothing of the copies. Called once, where
    the table is declared: the trigger is made with it."""
    if not (kind.isascii() and kind.isidentifier() and len(kind) <= 16):
        raise ValueError(f"not a kind of item: {kind!r}")
    name = f"{table.name}_key_copies"
    gone = f"DELETE FROM item_key_copies WHERE kind = '{kind}' AND item_id = OLD.id;"
    _sa_event.listen(table, "after_create", DDL(
        f"CREATE OR REPLACE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {gone} RETURN NULL; END $$; "
        f"CREATE TRIGGER {name} AFTER DELETE ON {table.name} FOR EACH ROW EXECUTE FUNCTION {name}()"
    ).execute_if(dialect="postgresql"))
    _sa_event.listen(table, "after_create", DDL(
        f"CREATE TRIGGER {name} AFTER DELETE ON {table.name} BEGIN {gone} END").execute_if(dialect="sqlite"))


# ============================================================================
# The calendar (app/core/calendar.py)
# ============================================================================

def calendar_mark() -> str:
    """A word that says only that something changed. Drawn, not counted: it does not say how often."""
    return secrets.token_hex(4)


class CalendarEvent(Base):
    """One event, as its organiser's browser sealed it: what it is called, what is said about it, where it is and how
    it repeats are in ``sealed_text``, which the server stores as it came (``text_sha384``: its hash, which a page names
    beside the revision to say what it saw). Beside it stands what the server works with: who is invited
    (CalendarPerson), when it takes place (CalendarTime), and what follows.

    ``id`` is the browser's choice, since the text is bound to it; that of a deleted event is spent for ever
    (RetiredObjectId). ``revision`` goes up by one with every change of the event, which is sealed under a new key each
    time; ``asked_revision`` is the one that last gave it a time it did not have, so an answer to an earlier one is
    shown and asked for again, and ``was_at`` is when it began before that, where that was one time: told to whoever
    answered it, and kept until they all answered again, or it is over or cancelled. ``mark`` is another random word after whatever else
    changes in it for everybody (somebody added, an answer, a cancellation), ``organiser_mark`` after what only its organiser is shown (an answer
    where the list of people is hidden).

    ``readers``: who can open it, ``server`` (the people and the server) or ``nobody`` (only the people), never empty.
    The sealed text says it too, and a page does not write where the two differ (app/core/readers.py).
    ``people_visible``: whether everybody in it sees who else is, and what they answered, but for answers from before
    ``open_since``, the revision from which that holds. ``vote_ends``: until when a vote is open; nothing happens then
    by itself.
    ``month_from`` and ``month_to``: the first and the last month it takes place in, as year times 100 plus month. They
    are what a calendar is asked by, and all there is where an event has no times here.
    ``series_id`` and ``replaces``: this event stands for the time of that series that begins at that moment, with
    people and a key of its own; the series' row of that time says so too (CalendarTime.what).
    ``list_text``: the organiser's own list of whom each key was wrapped for, which only they can open (``list_key``);
    ``list_number`` counts its changes. It goes with the organiser's account.
    ``bytes``: what the event takes, about, with its people and times (app/core/calendar.py, space_used).
    ``organiser_id`` is empty once the organiser's account is deleted; ``made_by`` is the same id and stays, because the
    text is bound to it. From then on nobody changes the event. What was still to come is cancelled: all of it
    (``state``), or, of an event some of whose times have passed, those that begin after ``cancelled_from``.

    A NEW table, as the five after it: created by create_all(), no lightweight-migration entry; an earlier release does
    not know them and leaves them alone."""
    __tablename__ = 'calendar_events'

    id = Column(UUID(as_uuid=True), primary_key=True)
    organiser_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    made_by = Column(UUID(as_uuid=True), nullable=False)
    series_id = Column(UUID(as_uuid=True), ForeignKey('calendar_events.id', ondelete='CASCADE'), nullable=True)
    replaces = Column(DateTime, nullable=True)
    revision = Column(Integer, nullable=False, default=1)
    asked_revision = Column(Integer, nullable=False, default=1)
    was_at = Column(DateTime, nullable=True)
    open_since = Column(Integer, nullable=False, default=1)
    mark = Column(String(8), nullable=False, default=calendar_mark)
    organiser_mark = Column(String(8), nullable=False, default=calendar_mark)
    readers = Column(String(16), nullable=False)
    sealed_text = Column(LargeBinary, nullable=False)
    text_sha384 = Column(String(96), nullable=False)
    state = Column(String(16), nullable=False, default='planned')
    vote_ends = Column(DateTime, nullable=True)
    cancelled_from = Column(DateTime, nullable=True)
    all_day = Column(Boolean, nullable=False, default=False)
    people_visible = Column(Boolean, nullable=False, default=True)
    month_from = Column(Integer, nullable=False)
    month_to = Column(Integer, nullable=False)
    list_text = Column(LargeBinary, nullable=True)
    list_sha384 = Column(String(96), nullable=True)
    list_key = Column(Text, nullable=True)
    list_key_sha384 = Column(String(96), nullable=True)
    list_sender_key = Column(String(132), nullable=True)
    list_number = Column(Integer, nullable=False, default=0)
    bytes = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    changed_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        # With it, and that of CalendarPerson, the question when twenty people are busy (calendar_busy) reads no row of
        # this table for the months: the rows are wide, as the sealed texts stand in them.
        Index('idx_calendar_event_months', 'month_to', 'month_from', postgresql_include=[
            'id', 'state', 'made_by', 'asked_revision', 'organiser_id', 'all_day']),
        Index('idx_calendar_event_vote_ends', 'vote_ends', postgresql_where=text('vote_ends IS NOT NULL')),
        UniqueConstraint('series_id', 'replaces', name='uq_calendar_event_replaces'),
        CheckConstraint("readers IN ('server', 'nobody')", name='ck_calendar_event_readers'),
        CheckConstraint("state IN ('planned', 'vote', 'cancelled')", name='ck_calendar_event_state'),
        CheckConstraint("vote_ends IS NULL OR state = 'vote'", name='ck_calendar_event_vote_ends'),
        CheckConstraint('(series_id IS NULL) = (replaces IS NULL)', name='ck_calendar_event_replaces'),
        CheckConstraint('month_from <= month_to', name='ck_calendar_event_months'),
        CheckConstraint('revision >= 1 AND asked_revision >= 0 AND asked_revision <= revision '
                        'AND open_since >= 1 AND open_since <= revision', name='ck_calendar_event_revision'),
        CheckConstraint(' AND '.join(f'(list_text IS NULL) = ({column} IS NULL)' for column in (
            'list_sha384', 'list_key', 'list_key_sha384', 'list_sender_key')), name='ck_calendar_event_list'),
    )


class CalendarTime(Base):
    """When an event takes place: one row for each time, in UTC, as the organiser's browser worked them out. The server
    does not know the rule of a series or the event's time zone, only these moments, by which it reminds people and
    says when they are busy. A time is named by the moment it begins, so no two of one event begin together. ``what``:
    0, it takes place; 1, it is left out; 2, an event of its own stands for it. For an event of whole days the moments
    are midnight UTC of its dates. An event may have none: then the server knows only its months."""
    __tablename__ = 'calendar_times'

    event_id = Column(UUID(as_uuid=True), ForeignKey('calendar_events.id', ondelete='CASCADE'), primary_key=True)
    starts_at = Column(DateTime, primary_key=True)
    ends_at = Column(DateTime, nullable=False)
    what = Column(SmallInteger, nullable=False, default=0)

    __table_args__ = (
        Index('idx_calendar_time_start', 'starts_at'),
        CheckConstraint('ends_at >= starts_at', name='ck_calendar_time_order'),
        CheckConstraint('what BETWEEN 0 AND 2', name='ck_calendar_time_what'),
    )


class CalendarPerson(Base):
    """One person of one event, the organiser among them. ``sealed_key``: the event's key, wrapped for this person by
    the organiser's browser (base64), with the revision it opens, which key of the person it was wrapped for (the
    SHA-384 of the public one) and which public key of the organiser it was sealed with (``sender_key``, base64 of the
    point: it is needed to open it, also when the organiser has another key by now or no account); all four empty for
    somebody who has no encryption key yet. ``shows_as`` and ``reminder_minutes`` are the person's own: busy or free to
    others, and how long before they are reminded (NULL: as their calendar says; -1: not at all). ``mark`` is another
    random word after a change of these. ``answer_no`` counts what they answered."""
    __tablename__ = 'calendar_people'

    event_id = Column(UUID(as_uuid=True), ForeignKey('calendar_events.id', ondelete='CASCADE'), primary_key=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    sealed_key = Column(Text, nullable=True)
    key_sha384 = Column(String(96), nullable=True)
    key_revision = Column(Integer, nullable=True)
    sender_key = Column(String(132), nullable=True)
    shows_as = Column(String(8), nullable=False, default='busy')
    reminder_minutes = Column(Integer, nullable=True)
    answer_no = Column(Integer, nullable=False, default=0)
    mark = Column(String(8), nullable=False, default=calendar_mark)
    added_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        Index('idx_calendar_person_user', 'user_id', postgresql_include=['event_id', 'shows_as']),
        CheckConstraint(' AND '.join(f'(sealed_key IS NULL) = ({column} IS NULL)' for column in (
            'key_sha384', 'key_revision', 'sender_key')), name='ck_calendar_person_key'),
        CheckConstraint("shows_as IN ('busy', 'free')", name='ck_calendar_person_shows_as'),
        CheckConstraint('reminder_minutes >= -1', name='ck_calendar_person_reminder'),
    )


class CalendarPastPerson(Base):
    """Somebody who was in an event and is not any more, kept as long as the event is. ``answer_no``: how many answers
    they had given, so the number of an answer never comes twice. ``left_with``: they left by themselves, and this is
    the event they left (a series, for one that stands for a time of it); then only they can come back, with the key
    they had, while the organiser has not closed the way (``closed``). Empty: the organiser took them out, and may
    invite them again; then no key is kept. ``first_at`` and ``first_month``: when the event began, as it was when they
    left: what they are shown of it from then on."""
    __tablename__ = 'calendar_past_people'

    event_id = Column(UUID(as_uuid=True), ForeignKey('calendar_events.id', ondelete='CASCADE'), primary_key=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    answer_no = Column(Integer, nullable=False)
    left_with = Column(UUID(as_uuid=True), nullable=True)
    closed = Column(Boolean, nullable=False, default=False)
    sealed_key = Column(Text, nullable=True)
    key_sha384 = Column(String(96), nullable=True)
    key_revision = Column(Integer, nullable=True)
    sender_key = Column(String(132), nullable=True)
    first_at = Column(DateTime, nullable=True)
    first_month = Column(Integer, nullable=True)
    since = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (Index('idx_calendar_past_person_user', 'user_id'),)


class CalendarAnswer(Base):
    """What one invited person answered: ``yes``, ``no`` or ``maybe``, to the time that begins at ``time_at`` or to all
    of an event (one second before 1970, the -1 of the sealed text), and to which ``revision``. Whoever has an
    encryption key seals a note with every answer, also with empty words, so the answer is their own and not only the
    server's word. The note is sealed in their browser (``sealed_note``) under a key wrapped for the organiser and for
    themselves (``sender_key``: with which of their public keys, as for an event); ``number`` counts this person's
    answers to this event, and the note is bound to it. ``readers`` says who can open the note, as for an event, and is
    empty where there is none. An answer to one time of a series goes along to the event that this time gets of its own
    (app/core/calendar.py _take_along): a row there with the same note, still bound to the series, and the revision 0
    where the others in it could not see it. ``suggestion``: the note suggests another time ('made'; which one, the note
    alone says), and the organiser keeps the time as it is ('kept'; the answer stays) or took it ('taken'): then the
    answer is a yes to the revision that has that time, and the note is still the one it was suggested with. Goes with
    the person's place in the event."""
    __tablename__ = 'calendar_answers'

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_id = Column(UUID(as_uuid=True), nullable=False)
    user_id = Column(UUID(as_uuid=True), nullable=False)
    time_at = Column(DateTime, nullable=False)
    answer = Column(String(8), nullable=False)
    revision = Column(Integer, nullable=False)
    number = Column(Integer, nullable=False)
    readers = Column(String(16), nullable=True)
    sealed_note = Column(LargeBinary, nullable=True)
    sealed_organiser_key = Column(Text, nullable=True)
    organiser_key_sha384 = Column(String(96), nullable=True)
    sealed_own_key = Column(Text, nullable=True)
    own_key_sha384 = Column(String(96), nullable=True)
    sender_key = Column(String(132), nullable=True)
    suggestion = Column(String(8), nullable=True)
    answered_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        ForeignKeyConstraint(['event_id', 'user_id'], ['calendar_people.event_id', 'calendar_people.user_id'],
                             ondelete='CASCADE', name='fk_calendar_answer_person'),
        UniqueConstraint('event_id', 'user_id', 'time_at', name='uq_calendar_answer'),
        Index('idx_calendar_answer_user', 'user_id'),
        CheckConstraint("answer IN ('yes', 'no', 'maybe')", name='ck_calendar_answer'),
        CheckConstraint('number >= 1 AND revision >= 0', name='ck_calendar_answer_numbers'),
        CheckConstraint("readers IS NULL OR readers IN ('server', 'nobody')", name='ck_calendar_answer_readers'),
        CheckConstraint("suggestion IS NULL OR (sealed_note IS NOT NULL AND (suggestion IN ('made', 'kept') "
                        "OR (suggestion = 'taken' AND answer = 'yes')))", name='ck_calendar_answer_suggestion'),
        CheckConstraint(' AND '.join(f'(sealed_note IS NULL) = ({column} IS NULL)' for column in (
            'readers', 'sealed_organiser_key', 'organiser_key_sha384', 'sealed_own_key', 'own_key_sha384',
            'sender_key')),
            name='ck_calendar_answer_note'),
    )


class CalendarBook(Base):
    """One person's own calendar beside the events. Sealed in their browser: the names of their kinds of event, and
    which event has which (``sealed_text``, ``text_sha384`` and ``sealed_key``, empty until they make one; ``revision``
    counts its changes). For the server to work with, and shown to whoever looks for a time with them: their working
    days (bit 0 is Monday) and hours (minutes of the day), their time zone, and whether others see when they are busy.
    ``pause_minutes``: how much earlier their own events end, 0 for not at all. ``invited_on`` and ``invited``: the last
    day (UTC) they invited somebody, and how many they invited that day, whatever became of the events."""
    __tablename__ = 'calendar_books'

    user_id = Column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    revision = Column(Integer, nullable=False, default=0)
    sealed_text = Column(LargeBinary, nullable=True)
    text_sha384 = Column(String(96), nullable=True)
    sealed_key = Column(Text, nullable=True)
    key_sha384 = Column(String(96), nullable=True)
    sender_key = Column(String(132), nullable=True)
    working_days = Column(Integer, nullable=False, default=31)
    work_from = Column(Integer, nullable=False, default=540)
    work_to = Column(Integer, nullable=False, default=1020)
    zone = Column(String(64), nullable=True)
    pause_minutes = Column(Integer, nullable=False, default=0)
    reminder_minutes = Column(Integer, nullable=False, default=10)
    busy_shown = Column(Boolean, nullable=False, default=True)
    invited_on = Column(Date, nullable=True)
    invited = Column(Integer, nullable=False, default=0)
    changed_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        CheckConstraint(' AND '.join(f'(sealed_text IS NULL) = ({column} IS NULL)' for column in (
            'text_sha384', 'sealed_key', 'key_sha384', 'sender_key')), name='ck_calendar_book_sealed'),
        CheckConstraint('working_days BETWEEN 0 AND 127', name='ck_calendar_book_days'),
        CheckConstraint('work_from >= 0 AND work_from < work_to AND work_to <= 1440', name='ck_calendar_book_hours'),
        CheckConstraint('pause_minutes BETWEEN 0 AND 30', name='ck_calendar_book_pause'),
        CheckConstraint('reminder_minutes BETWEEN -1 AND 40320', name='ck_calendar_book_reminder'),
    )


item_copies_go_with(CalendarEvent.__table__, "event")
item_copies_go_with(CalendarAnswer.__table__, "answer")
