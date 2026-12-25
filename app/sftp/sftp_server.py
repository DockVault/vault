"""
Custom SFTP server implementation using Paramiko.

Implements secure SFTP with vault support and hierarchical access control.

Standard-vault SFTP security model:
  * The SFTP client IS the UI; we expose a *virtual* tree — the principal's
    accessible vaults as top-level folders, their folders/files inside
    (``/Finance-Vault/report.pdf``). There is no real on-disk directory the
    client sees; every path is resolved against the database for THIS principal.
  * The authenticated principal is ``self.server.user`` (set by
    ``check_auth_password``). Every authorization decision uses it.
  * All file I/O is routed through ``VaultService`` so each path is re-authorized
    exactly like the web handlers: ``get_vault`` re-checks membership + the
    temp-credential vault scope (``enforce_vault``), and the data layer re-checks
    the file's REAL vault (blocks file-ID IDOR). Temp-credential per-vault
    capabilities (``vault.see_files`` / ``file.download`` / ``file.upload`` / …)
    are enforced here before the operation runs.
  * At-rest format is the SAME canonical format the web path uses: SFTP uploads
    go through ``VaultService.upload_file_streaming`` / ``finalize_streaming_upload``
    (the live chunked-Fernet writer) and downloads through
    ``VaultService.download_file`` (which auto-detects format). Web↔SFTP files are
    therefore byte-format identical and mutually decryptable. The per-vault
    AES-256-GCM upgrade is tracked separately as part of the zero-knowledge work
    (assessment #5/#6) and is intentionally NOT changed here.

NOTE on the per-vault *password*: in DockVault the vault password is a web-only
second factor (an access gate; file content is encrypted with the server key, not
the password — see security assessment). SFTP has no prompt channel for it, and
the documented SFTP auth model is {account password, SSH key, temp credential}.
So SFTP access is gated by account/temp-cred auth + vault membership + temp-cred
scope; the per-vault password is not (and cannot be) re-prompted over SFTP. This
matches the design doc, which lists Standard (incl. password-protected) vaults as
SFTP-capable.
"""
import functools
import os
import signal
import socket
import threading
import weakref
import posixpath
import re
import tempfile
import mimetypes
import time
import paramiko
from paramiko.sftp import CMD_VERSION
from pathlib import Path
from typing import Optional, Dict, List
import uuid
import redis
import json

if __name__ == "__main__":
    from app.core.config import bootstrap_entrypoint
    bootstrap_entrypoint("SFTP")

from app.core.database import cache_tls_args, get_db_context
from app.core.models import User, ActiveSession, Vault, Folder, File
from app.services.auth_service import SFTP_CHANNEL, AuthService, InvalidCredentialsError, SignInThroughProviderError
from app.core.authorization import PermissionService, PermissionDeniedError
from app.services.vault_service import (
    VaultService,
    VaultNotFoundError,
    DuplicateNameError,
    FolderNotFoundError,
    PasswordRequiredError,
    InvalidPasswordError,
    RateLimitExceededError,
    require_file_scope,
    require_folder_scope,
    require_item_scope,
    filter_listing_for_scope,
    folder_is_navigable,
    made_way,
    name_as_kept,
    StorageLimitExceeded,
)
from app.services.vault_service import FileNotFoundError as VaultFileNotFoundError
from app.services.audit_logger import AuditLogger
from app.core.config import initialize_runtime, settings
from app.sftp.host_key import ensure_host_key, load_whole_host_key
from app.sftp import heartbeat
from app.sftp.upload_assembler import UploadAssembler, AssemblerError
from app.core.session_hash_utils import hash_session_token
from app.core.safe_log import safe_event
from app.core.temp_scope import is_scoped, effective_vault_caps, scope_ids
from app.core.security import name_blind_index
from app.core import durable_write
from app.core import upload_marker
from app.core import file_expiry
from app.core import item_names
from app.core import live_session
from app.core import admin_access
from app.core import run_admins
from app.core import hash_slots
from app.core import tripwire_heartbeat
from sqlalchemy import or_

# Global registry of active transports: the session token's stored hash -> transport
active_transports: Dict[str, paramiko.Transport] = {}
transport_lock = threading.Lock()


def _session_ref(token):
    """What a log line names a session by: the first 8 characters of the token's stored hash, as the database
    and a revocation signal hold it, never of the token itself."""
    return hash_session_token(token)[:8] if token else None


# Pre-auth connection admission (the SSH MaxStartups equivalent; see settings.sftp_max_connections*).
# The accept loop builds a worker thread + a paramiko Transport per accepted TCP connection, and the
# auth throttles only fire once a credential is OFFERED -- so a flood of connections that complete the
# handshake but never authenticate would otherwise tie up threads and Transports through the grace
# window with nothing metering raw connections. These gate at accept() time, before a thread or
# Transport is created, and drop the connection when a limit is hit.
class _ConnectionAdmission:
    """Non-blocking admission for SFTP connections, in two stages.

    ``max_total`` caps live connections overall, authenticated or not. Per source address there are
    TWO caps, because one number could not serve both purposes: ``max_per_ip`` caps the connections
    from one address that have NOT YET authenticated (the SSH MaxStartups equivalent -- a flood of
    connections that never send credentials must not hold threads and transports through the
    handshake window, so this is small); ``max_authenticated_per_ip`` caps the SESSIONS from one
    address that have. A fleet of devices behind one NAT authenticates from one address, and with a
    single per-address cap sized against a flood, the tenth device's sync found the door shut by the
    first nine -- while the flood the cap was for had never needed the authenticated slots at all.
    Any cap <= 0 disables that limit.

    A source address is counted under its throttle subject (sign_in_lockout.source_of: an IPv6 address
    grouped to its /64, an IPv4 address written as IPv6 as the IPv4 one), as every other per-address
    budget is, so one client cannot spread its connections across the addresses of its /64.

    :meth:`admit` reserves a pre-auth slot (False when a ceiling is reached); :meth:`authenticated`
    moves a connection to the authenticated bucket once its credentials have been accepted (False
    when THAT ceiling is reached: the caller closes the connection, and the slot is still the
    pre-auth one). Every True from admit() MUST be paired with exactly one :meth:`release`, telling
    it which bucket the connection was in, so callers release in a ``finally``. Thread-safe: the
    accept loop and every worker thread share one instance.
    """

    def __init__(self, max_total: int, max_per_ip: int, max_authenticated_per_ip: int = 0):
        self._max_per_ip = max_per_ip
        self._max_authenticated_per_ip = max_authenticated_per_ip
        self._sem = (threading.BoundedSemaphore(max_total)
                     if max_total and max_total > 0 else None)
        self._per_ip: Dict[str, int] = {}              # pre-auth, per address
        self._authenticated: Dict[str, int] = {}       # authenticated sessions, per address
        self._lock = threading.Lock()

    @staticmethod
    def _bump(table: Dict[str, int], ip: str, by: int) -> None:
        remaining = table.get(ip, 0) + by
        if remaining <= 0:
            table.pop(ip, None)
        else:
            table[ip] = remaining

    def admit(self, ip: str) -> bool:
        from app.core.sign_in_lockout import source_of
        ip = source_of(ip)
        if self._sem is not None and not self._sem.acquire(blocking=False):
            return False
        if self._max_per_ip and self._max_per_ip > 0:
            with self._lock:
                if self._per_ip.get(ip, 0) >= self._max_per_ip:
                    if self._sem is not None:
                        self._sem.release()  # give back the total slot we just took
                    return False
                self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
        return True

    def authenticated(self, ip: str) -> bool:
        """The connection has authenticated: it leaves the pre-auth count (freeing that slot for
        the next handshake from this address) and joins the authenticated count -- unless THAT cap
        is reached, in which case it stays where it was and the caller must close it."""
        from app.core.sign_in_lockout import source_of
        ip = source_of(ip)
        with self._lock:
            if self._max_authenticated_per_ip and self._max_authenticated_per_ip > 0 \
                    and self._authenticated.get(ip, 0) >= self._max_authenticated_per_ip:
                return False
            if self._max_per_ip and self._max_per_ip > 0:
                self._bump(self._per_ip, ip, -1)
            self._bump(self._authenticated, ip, +1)
        return True

    def release(self, ip: str, authenticated: bool = False) -> None:
        from app.core.sign_in_lockout import source_of
        ip = source_of(ip)
        with self._lock:
            if authenticated:
                self._bump(self._authenticated, ip, -1)
            elif self._max_per_ip and self._max_per_ip > 0:
                self._bump(self._per_ip, ip, -1)
        if self._sem is not None:
            self._sem.release()


_connection_admission = _ConnectionAdmission(
    settings.sftp_max_connections, settings.sftp_max_connections_per_ip,
    settings.sftp_max_authenticated_per_ip)

# Where incoming uploads are buffered (plaintext) before being pushed through the
# encryption pipeline at handle close. The path sits inside the storage volume, but the compose
# files mount a size-capped tmpfs (RAM) over this subdirectory, so the plaintext buffer never
# reaches persistent disk. A deployment whose compose does not mount that tmpfs keeps buffering on
# the volume as before (and should set SFTP_STAGING_TMPFS_MB=0 so uploads are not size-clamped).
_SFTP_TMP_DIR = Path(settings.file_storage_path) / ".sftp_tmp"


class _StagingShort(Exception):
    """A buffered upload staged on the storage volume reached the free space the volume keeps."""

    def __init__(self, room):
        from app.core import free_space
        super().__init__("the storage volume is down to the free space it keeps")
        self.room = room
        self.text = free_space.refusal_text(room)


def _staging_floor_guard(staged_at):
    """The free-space guard (app/core/free_space.py, WriteGuard) of a buffered upload staged at ``staged_at``, when
    the buffer is on the storage volume itself; False when it is on another filesystem (the tmpfs the composes mount
    over .sftp_tmp: RAM, bounded by its own size) or when that cannot be told."""
    from app.core import free_space
    try:
        here = os.stat(os.path.dirname(str(staged_at))).st_dev
        volume = os.stat(str(free_space.storage_path())).st_dev
    except (OSError, TypeError, ValueError):
        return False
    if here != volume:
        return False

    def _refuse(room):
        raise _StagingShort(room)
    return free_space.WriteGuard(free_space.storage_path(), _refuse)


def _owner_file_size(db, vault, user, blob):
    """(the largest file ``vault``'s owner's vaults take, in bytes; the refusal's words, or None for the deployment's
    words): the owner's own value, else the deployment's (MAX_FILE_SIZE_MB lowered by the administrators' value in
    ``blob``), never above MAX_FILE_SIZE_MB (app/core/account_limits.py). The owner is told their own limit when they
    have one (else the deployment's words, as always); anyone else no number of the owner's, in the same words
    whether or not the owner has a file size of their own."""
    from app.core import account_limits
    deployment = account_limits.deployment_file_size(blob=blob)
    owner = db.query(User).filter(User.id == vault.owner_id).first() if getattr(vault, "owner_id", None) else None
    if owner is None:
        return deployment, None
    own_value = getattr(owner, "file_size_limit_bytes", None)
    cap = deployment if own_value is None else account_limits.file_size_limit(
        own_value, account_limits.ceiling_bytes(), deployment)
    if not account_limits.told_as_owner(user, owner):
        return cap, "file is larger than this vault takes"
    if own_value is None:
        return cap, None
    return cap, "file exceeds your limit of %s per file" % account_limits.size_words(cap)


def _owner_limit_refusal(db, vault, user, size, vault_service, *, persisting):
    """Why a file of ``size`` bytes may not land in ``vault`` under its owner's limits (app/core/account_limits.py),
    as a status line, or None: over the owner's file size, or more than their storage limit leaves the vaults they own
    room for. ``persisting``: read under the owner's turn, which the caller took with the deployment's before it
    locked the vault's row (take_storage_turn); otherwise read without a turn (the early answer)."""
    from app.core import account_limits
    if persisting:
        owner, limits = vault_service.owner_limits(vault)
    else:
        owner = (db.query(User).filter(User.id == vault.owner_id).first()
                 if getattr(vault, "owner_id", None) else None)
        limits = (account_limits.effective_limits(db, owner, exempt=account_limits.exempt_where_they_sign_in(owner))
                  if owner is not None else None)
    if owner is None or limits is None:
        return None
    own = account_limits.told_as_owner(user, owner)
    if size > limits.file_size_bytes:
        return account_limits.file_size_refusal(size, limits.file_size_bytes, own=own)
    if limits.stored_limit is not None and size > 0:
        stored, given = account_limits.owned_room(db, owner.id)
        room = int(limits.stored_limit) + given
        if stored + size > room:
            return account_limits.storage_refusal(stored, room, size, own=own)
    return None


def _staging_capped_max(eff_max_bytes: int, tmpfs_mb: int) -> int:
    """The per-upload byte cap, clamped to the SFTP staging tmpfs budget.

    A buffered SFTP upload cannot be larger than the tmpfs it is staged in, so the per-file limit
    is capped there and an oversized upload is refused in-stream -- a clean failure -- rather than
    filling the tmpfs mid-write. ``tmpfs_mb <= 0`` disables the clamp (staging is on the volume, not
    a tmpfs); an ``eff_max_bytes`` of 0 means "no configured per-file limit", so the budget itself
    becomes the limit.
    """
    if tmpfs_mb and tmpfs_mb > 0:
        budget = tmpfs_mb * 1024 * 1024
        return budget if eff_max_bytes <= 0 else min(eff_max_bytes, budget)
    return eff_max_bytes

# POSIX open-flag access mode mask (app/sftp/sftp_server.py only runs inside the Linux
# container, but be defensive if os lacks the constant).
_O_ACCMODE = getattr(os, "O_ACCMODE", 0o3)
_O_CREAT = getattr(os, "O_CREAT", 0o100)


class _PolicyUnreadable(Exception):
    """A temporary-credential policy could not be evaluated for a sign-in (see _policy_unreadable)."""


def _policy_unreadable(db, user, exc, fail_closed: bool) -> bool:
    """What a temporary-credential policy check does when it cannot be evaluated.

    At sign-in (``fail_closed=True``) it raises _PolicyUnreadable, and the password and key sign-ins
    turn that into a refusal: a check that cannot run must not let anyone past the policy it enforces.
    A caller that does not catch it refuses too, through its own catch-all. The session is rolled back
    first, because a failed statement leaves the transaction aborted and the password sign-in still
    has to revoke the session it opened and record the refusal.

    On a live session's per-operation re-check (``fail_closed=False``) it answers "not required", so a
    brief database problem does not cut every open connection. That session passed the same check,
    failing closed, when it signed in; the re-check only picks up a policy change made since.

    Either way the exception class is logged, never its text (see app/core/safe_log.py)."""
    safe_event('auth.policy-check.failed', exc, user=getattr(user, "id", None))
    if not fail_closed:
        return False
    try:
        db.rollback()
    except Exception:  # noqa: BLE001 — the refusal stands whether or not the rollback works
        pass
    raise _PolicyUnreadable() from exc


def _group_requires_temp_cred_for_sftp(db, user, *, fail_closed: bool = False) -> bool:
    """Org SFTP-auth policy: a user in any group listed under the global setting
    ``sftp_require_temp_cred_groups`` may ONLY use a temporary credential for SFTP — direct password and
    SSH-key auth are refused. Per-group by design (a global force would break SSH-key automation). Reads
    the admin Settings store (SystemSetting 'global'). If it cannot be read, _policy_unreadable decides:
    the sign-in is refused, a live session's re-check answers "not required"."""
    try:
        from app.core import settings_store
        from app.core.models import user_groups
        from sqlalchemy import select
        groups = settings_store.global_settings(db).get("sftp_require_temp_cred_groups")
        if not groups:
            return False
        required = {str(g) for g in groups}
        user_gids = {
            str(r[0]) for r in db.execute(
                select(user_groups.c.group_id).where(user_groups.c.user_id == user.id)
            ).fetchall()
        }
        return bool(required & user_gids)
    except Exception as e:  # noqa: BLE001
        return _policy_unreadable(db, user, e, fail_closed)


def _mfa_sftp_requires_temp_cred(db, user, *, fail_closed: bool = False) -> bool:
    """MFA SFTP-auth policy: when the org sets ``mfa_sftp_policy=temp_credential_only``, a user whose
    second factor is IN EFFECT (enrolled, or required by mode / department / user) may reach SFTP ONLY
    through a temporary credential — direct password / SSH-key auth is refused, so SFTP cannot become a
    single-factor back door around MFA. Reuses the exact per-group temp-cred mechanism. Reads the admin
    Settings store. If it cannot be evaluated, _policy_unreadable decides: the sign-in is refused, a
    live session's re-check answers "not required".

    Enrolled means an authenticator that is active, or a passkey a sign-in with the password asks for: the web asks
    for it at the second step, so the password or an SSH key alone must not open SFTP. A passkey the person took from
    the vault's offer is not asked for there, and changes nothing here. Every other passkey that is not retired
    counts, whatever the passkey switch and the vault's address say (the web judges those; this process cannot, and
    refuses rather than guess). An account whose factor an administrator reset, and
    that has not set the next one up, is held to the rule as the web holds it to setting one up."""
    try:
        from app.core.models import SecondFactorEnrollment, WebAuthnCredential, user_groups
        from app.core import second_factor_policy as pol
        from app.core import settings_store
        from sqlalchemy import select
        blob = settings_store.global_settings(db)
        p = pol.effective_policy(blob)
        if p.get("mfa_sftp_policy") != "temp_credential_only":
            return False
        has_active = db.query(SecondFactorEnrollment.id).filter(
            SecondFactorEnrollment.user_id == user.id,
            SecondFactorEnrollment.status == "active").first() is not None
        if not has_active:
            from app.core import webauthn_settings
            has_active = bool(webauthn_settings.asked_after_the_password(db, db.query(WebAuthnCredential).filter(
                WebAuthnCredential.user_id == user.id,
                WebAuthnCredential.retired_at.is_(None)).all()))
        reset = not has_active and getattr(user, "second_factor_reset_at", None) is not None
        user_gids = [
            str(r[0]) for r in db.execute(
                select(user_groups.c.group_id).where(user_groups.c.user_id == user.id)
            ).fetchall()
        ]
        eff = pol.effective_second_factor(
            mode=p["mfa_mode"], required_group_ids=p["mfa_required_group_ids"],
            required_user_ids=p["mfa_required_user_ids"], user_group_ids=user_gids,
            user_id=user.id, has_active_enrollment=has_active, reset_by_admin=reset)
        return bool(eff["in_effect"])
    except Exception as e:  # noqa: BLE001
        return _policy_unreadable(db, user, e, fail_closed)


def _user_requires_temp_cred_for_sftp(db, user, *, fail_closed: bool = False) -> bool:
    """A non-temp session must use a temporary credential for SFTP when EITHER the per-group rule
    (``sftp_require_temp_cred_groups``) OR the MFA SFTP policy (``mfa_sftp_policy=temp_credential_only``,
    for a user whose second factor is in effect) applies. The password and key sign-ins pass
    ``fail_closed=True``: a check that cannot be evaluated then raises _PolicyUnreadable and the
    sign-in is refused. The per-operation re-check keeps the default and lets a live session carry on
    (see _policy_unreadable)."""
    return (_group_requires_temp_cred_for_sftp(db, user, fail_closed=fail_closed)
            or _mfa_sftp_requires_temp_cred(db, user, fail_closed=fail_closed))


class _PathNotFound(Exception):
    """Internal: a path segment did not resolve to a real vault/folder/file."""
    pass


# A live upload's same-name marker is refreshed by its writes, at most once per TTL divided by
# this. So the marker is guaranteed to outlive the LAST WRITE by TTL - TTL/divisor, and that has to
# cover the longest the write-progress watchdog can take to fail a stalled upload: a window that
# had already cleared, then a whole empty one, then one sweep interval. Otherwise there are
# seconds in which an upload that is stalled but not yet failed has lost its name, and a second
# upload of that name is let in to lose at commit instead of being refused at open. At the
# defaults: 300 - 300/10 = 270 s, against 2 x 120 + 5 = 245 s (241.8 s measured on a live
# stack). The margin is there for a loaded server whose sweep arrives late; it costs one Redis
# refresh every 30 s per active upload. (A test holds the relation.)
_MARKER_REFRESH_DIVISOR = 10


def _gone_when_it_returns(close):
    """However a handle's close() ends -- committed, discarded, or with an error on the way -- the
    handle no longer holds its thread once it has returned. See _Liveness."""
    @functools.wraps(close)
    def closing(self):
        try:
            return close(self)
        finally:
            _liveness.stopped(self)
    return closing


class VaultSFTPHandle(paramiko.SFTPHandle):
    """
    A single open-file handle.

    Read mode: ``reader`` answers ranges from the stored file, decrypting only the records a
    request touches. It used to hold the entire decrypted file instead -- for the life of the
    handle, not the length of a transfer, so a client that opened a large file and walked away
    held all of it until it closed.

    Write mode: incoming bytes are buffered to a temp file; on ``close`` the
    assembled plaintext is pushed through the real encryption pipeline via the
    ``finalizer`` callback. Authorization already happened in ``open()`` (so
    permission errors are reported to the client there); ``close`` only performs
    the encrypt-and-persist, which the SFTP protocol cannot fail cleanly anyway.
    """

    def __init__(self, flags: int = 0):
        super().__init__(flags)
        # Read mode. `reader` answers ranges without holding the file; the whole plaintext used to
        # sit here instead, for as long as the client left the handle open.
        self.reader = None
        self.file_id = None
        # write mode
        self.writepath: Optional[str] = None
        self.writefile = None
        self._write_out = None          # the buffer's WriteOut, where it is on a disk
        self.finalizer = None  # callable(temp_path) -> None
        # Streaming write mode (SFTP_STREAMING_UPLOAD): a _StreamingUpload that encrypts + persists
        # records as they arrive instead of buffering to `writefile`. Mutually exclusive with the
        # buffered path — exactly one of `stream` / `writefile` is set on an upload handle.
        self.stream = None
        # In-stream upload bound: cap the plaintext buffered to the shared volume so a
        # client can't fill it before the close-time size check. 0 = no bound. overlimit
        # marks the upload for discard at close (an SFTP close can't signal failure).
        self.max_bytes = 0
        self.overlimit = False
        # The free space the storage volume keeps, for a buffer staged on that volume itself (no tmpfs mounted over
        # .sftp_tmp): a free_space.WriteGuard, False when the buffer is elsewhere (the tmpfs the composes mount),
        # None until the first write asks (_staging_floor_guard).
        self._floor_guard = None
        # A write raised (e.g. the staging tmpfs ran out of space under concurrent uploads). Like
        # overlimit, this marks the upload for discard at close so a truncated buffer is never
        # finalized -- an SFTP close cannot report failure, so the discard is the only signal.
        self.write_failed = False
        # The upload was INTERRUPTED: this handle is being closed by the connection's cleanup, not
        # by the client. SFTP carries no total size, so "the client never sent CLOSE" is the ONLY
        # sign of an incomplete upload there is -- and an interrupted one is discarded, exactly like
        # an over-limit or a failed one. See close().
        self.interrupted = False
        # Write progress, for the watchdog: bytes accepted since the current window began.
        self._progress_bytes = 0
        self._progress_window_start = 0.0
        # Everything accepted on this handle, for the operator rather than for the decision. The
        # window count alone is misleading in the exact case an operator most wants to understand:
        # a client that sends a megabyte and then stops is reaped on an EMPTY window, so the event
        # says nothing was accepted, and it reads as a client that never sent anything.
        self._progress_total = 0
        # close() and the watchdog can reach this handle at the same moment: the sweep decides a
        # handle is stalled, and the client's CLOSE arrives before the sweep acts on its decision.
        # Whoever takes this lock first wins, and a handle that has BEGUN CLOSING is never failed.
        # The upload it is committing is one the client finished, and failing it would discard a
        # complete file while paramiko answers that same CLOSE with SFTP_OK regardless.
        self._close_lock = threading.Lock()
        self._closing = False
        # The SFTP interface of the session this handle belongs to (set in open()); it is what
        # knows that the session has ended.
        self._interface = None
        # When an open download last asked whether its session still stands (_session_stands). The open
        # itself just asked.
        self._session_checked_at = time.monotonic()
        # Back-reference to the paramiko SFTP protocol handler, set on an upload handle in open().
        # A raw int status return (e.g. SFTP_FAILURE) carries only paramiko's default word "Failure";
        # setting a pending description here lets _send_status attach a message that names the actual
        # cause (over the size limit / staging buffer full) so the SFTP client is not left guessing.
        self._sftp_server = None
        # In-flight upload marker (Redis) key, set at open() when this handle claimed the
        # same-name lock; removed at close(), which paramiko calls on a graceful CLOSE AND on
        # the subsystem-finish that runs on every disconnect/abort. The TTL is only a crash
        # backstop. None when Redis was down at open (fail-open, no marker to remove).
        self.upload_marker_ref = None   # (vault_id, folder_id, final_name) while this handle
        self._marker_last_refresh = 0.0  # holds the same-name lock; None if none/Redis-down
        # shared
        self.attrs: Optional[paramiko.SFTPAttributes] = None

    # A single read is answered in at most this much. The protocol allows a server to return fewer
    # bytes than asked for, and clients loop; real ones ask for 32 KB at a time and never reach
    # this. What it stops is a client asking for the whole file in one request, which would
    # assemble all of it in memory -- about five times over, once the response is framed -- and
    # hold the session for the duration. Without it the per-handle bound is only a convention the
    # client is trusted to keep.
    MAX_READ = 1024 * 1024

    # How long an open download goes on before it asks again whether its session still stands. Every other operation
    # asks each time, but for the writes of an upload under way: it is asked at its start and at its end, where one
    # whose session is over is dropped and stores nothing (_authorize_upload_persist). A read comes thousands of times
    # in one transfer, so it asks at most this often. An ended session's connection is closed at once by the
    # termination signal; this is what stops a download under way when that signal did not arrive.
    SESSION_RECHECK_SECONDS = 15.0

    def _session_stands(self, now=None) -> bool:
        """Whether the session this download belongs to still stands, and its account and what made the
        connection with it: asked at most once in SESSION_RECHECK_SECONDS, as every other operation asks
        (_check_session_valid, _load_principal). A refusal is not remembered, so the next read asks again;
        a check that could not run refuses, as it does for those operations."""
        interface = self._interface
        if interface is None:
            return True
        now = time.monotonic() if now is None else now
        if now - self._session_checked_at < self.SESSION_RECHECK_SECONDS:
            return True
        try:
            stands = interface._check_session_valid()
            if stands:
                with get_db_context() as db:
                    stands = interface._load_principal(db) is not None
        except Exception as e:  # noqa: BLE001
            safe_event('read.session-check.failed', e, file=self.file_id)
            return False
        if not stands:
            safe_event('read.stopped.session-ended', file=self.file_id)
            return False
        self._session_checked_at = now
        return True

    def read(self, offset: int, length: int):
        if self.reader is None:
            return paramiko.SFTP_OP_UNSUPPORTED
        if not self._session_stands():
            return paramiko.SFTP_PERMISSION_DENIED
        if offset >= self.reader.size:
            return paramiko.SFTP_EOF
        try:
            return self.reader.read(offset, min(length, self.MAX_READ))
        except Exception as e:  # noqa: BLE001 - a read failure must not drop the connection
            # Reaching here means a record would not authenticate, or the blob moved underneath
            # the handle. Either way the client gets a failure for this read rather than bytes
            # that were not verified.
            safe_event('read.failed', e, file=self.file_id)
            return paramiko.SFTP_FAILURE

    def write(self, offset: int, data: bytes):
        # Heartbeat the in-flight marker so a slow-but-live transfer's marker (and its
        # same-name lock) does not lapse to the TTL mid-upload. Throttled to at most once per
        # TTL/10 (_MARKER_REFRESH_DIVISOR), so a hot write loop is not one Redis op per write; best-effort, never affects
        # the write result.
        self._refresh_marker()
        # An upload asks for its session at its start and at its end only: one that takes longer than a session may be
        # idle would find itself ended, and store nothing.
        if self._interface is not None:
            self._interface.note_use()
        if self.stream is not None:
            result = self.stream.write(offset, data)
            if result == paramiko.SFTP_OK:
                self._progress_bytes += len(data)      # accepted: this is what progress means
                self._progress_total += len(data)
            return result
        if self.writefile is None:
            return paramiko.SFTP_OP_UNSUPPORTED
        # In-stream size bound: reject any write that would push the buffered file past the
        # per-file max, BEFORE it lands on the shared storage volume — so an SFTP client can't
        # stream unbounded plaintext into .sftp_tmp (filling the volume shared by every vault)
        # before the close-time size check runs. Mark the handle so close() discards the upload.
        if self.max_bytes and (offset + len(data)) > self.max_bytes:
            self.overlimit = True
            words = getattr(self, "size_words", None)
            self._set_status_desc(
                "upload rejected: " + words if words else
                "upload rejected: file exceeds the %d MB SFTP limit (raise SFTP_STAGING_TMPFS_MB, "
                "which uses that much RAM, or lower MAX_FILE_SIZE_MB to match)"
                % (self.max_bytes // (1024 * 1024)))
            return paramiko.SFTP_FAILURE
        # A buffer staged on the storage volume itself is held to the free space the volume keeps as its bytes
        # arrive, as a streaming upload is (app/core/free_space.py). Staged on the tmpfs the composes mount, it is RAM
        # and bounded by that tmpfs instead.
        if self._floor_guard is None:
            self._floor_guard = _staging_floor_guard(self.writepath)
        if self._floor_guard:
            try:
                self._floor_guard.wrote(len(data))
            except _StagingShort as short:
                self.write_failed = True
                self._set_status_desc("upload rejected: " + short.text)
                safe_event('upload.rejected.disk-floor', bytes=short.room.free, limit=short.room.floor)
                return paramiko.SFTP_FAILURE
        try:
            self.writefile.seek(offset)
            self.writefile.write(data)
            if self._write_out is not None:
                self._write_out.wrote(len(data))
            self._progress_bytes += len(data)          # accepted: this is what progress means
            self._progress_total += len(data)
            return paramiko.SFTP_OK
        except Exception as e:  # noqa: BLE001
            # The buffer write failed (a full staging tmpfs is the expected cause). Mark the
            # upload for discard so close() does not finalize the partial bytes already written.
            self.write_failed = True
            self._set_status_desc(
                "upload failed: the SFTP staging buffer is full (raise SFTP_STAGING_TMPFS_MB)")
            safe_event('write.failed', e)
            return paramiko.SFTP_FAILURE

    def _set_status_desc(self, desc: str):
        """Attach a human description to the status paramiko is about to send for THIS request.
        Consumed and cleared by _MessageSFTPServer._send_status, which runs synchronously right after
        this write() returns (paramiko processes one request at a time per connection)."""
        srv = self._sftp_server
        if srv is not None:
            srv._pending_status_desc = desc

    def stat(self):
        if self.attrs is not None:
            return self.attrs
        return paramiko.SFTP_OP_UNSUPPORTED

    def _refresh_marker(self):
        if not self.upload_marker_ref:
            return
        now = time.monotonic()
        if now - self._marker_last_refresh < max(1, upload_marker.marker_ttl_seconds() // _MARKER_REFRESH_DIVISOR):
            return
        self._marker_last_refresh = now
        upload_marker.refresh(*self.upload_marker_ref)

    def mark_interrupted(self):
        """This upload will not be completed: whatever closes the handle next must DISCARD it.

        Set BEFORE anything is closed. close() is the only place an upload is committed, and it
        commits unless it is told not to -- so a caller that ends a transfer by closing the
        connection, without saying this first, commits the partial bytes as a complete file."""
        self.interrupted = True
        if self.stream is not None:
            # One that had ALREADY failed for a reason of its own keeps that reason -- it was
            # logged when it happened -- and its discard is not then reported as an interruption.
            if not self.stream._failed:
                self.stream._cut_short = True
            self.stream._failed = True
        _liveness.stopping(self)

    @_gone_when_it_returns
    def close(self):
        # Claimed BEFORE anything else: from here on the watchdog leaves this handle alone. A
        # sweep that has already decided this handle is stalled must not act on that decision
        # while the client's own CLOSE is committing the upload.
        with self._close_lock:
            self._closing = True
        # Remove the in-flight upload marker FIRST, on every close path -- a graceful client
        # CLOSE and the paramiko subsystem-finish that closes open handles on any
        # disconnect/abort both land here. Best-effort (never raises); a skip leaves the TTL.
        if self.upload_marker_ref:
            upload_marker.remove(*self.upload_marker_ref)
            self.upload_marker_ref = None
        _write_progress.forget(self)
        # A CLOSE FROM THE CLIENT, OR THE CLEANUP OF A CONNECTION THAT HAS GONE? They arrive here
        # alike, and they must not be treated alike. A client's CLOSE takes the handle out of
        # paramiko's table, so the only handles the cleanup ever reaches are the ones the client
        # never closed -- the incomplete uploads. Finalizing those committed a TRUNCATED file as
        # if it were whole, and where overwriting is allowed it replaced the good file of that
        # name with the truncated one. paramiko announces the end of the session (session_ended)
        # before it closes what is left, which is what tells the two apart.
        if (self.writefile is not None or self.stream is not None) \
                and self._interface is not None and getattr(self._interface, "_session_over", False):
            self.mark_interrupted()
        # Read mode: release the blob. Held for the life of the handle, so a client that opens a
        # file and leaves is the case this matters for.
        if self.reader is not None:
            try:
                self.reader.close()
            except Exception:  # noqa: BLE001 - closing is best effort
                pass
            self.reader = None

        # Streaming write mode: the encryptor was fed records as they arrived; finalize (re-authorize
        # + insert the File row) or discard the uncommitted blob.
        if self.stream is not None:
            self.stream.close()
            self.stream = None
            return

        # Write mode: assemble + encrypt + persist.
        if self.writefile is not None:
            # Flush and close are SEPARATE: the buffer is a BufferedWriter, so the final
            # sub-buffer-size tail of the upload only reaches the staging file here, at flush().
            # If the tmpfs filled between the last write() and this flush (concurrent uploads),
            # flush() raises and the buffer is TRUNCATED -- mark it for discard so close() below
            # does not finalize partial bytes. close() itself is best-effort.
            try:
                self.writefile.flush()
            except Exception as e:  # noqa: BLE001
                self.write_failed = True
                safe_event('upload.flush.failed', e)
            try:
                self.writefile.close()
            except Exception:  # noqa: BLE001
                pass
            if self._write_out is not None:
                self._write_out.close()
            self.writefile = None
            if self.overlimit:
                # The upload exceeded the per-file max mid-stream: discard it (don't persist),
                # leaving any existing same-name file intact. The temp buffer is removed below.
                safe_event('upload.discarded.too-large', limit=self.max_bytes)
            elif self.interrupted:
                # The connection went before the client closed the file: what is here is a
                # truncated upload. Discard it; any existing file of that name is left intact.
                safe_event('upload.discarded.interrupted')
            elif self.write_failed:
                # A buffer write failed mid-stream (e.g. the staging tmpfs filled): the buffer is
                # truncated, so discard it rather than finalize partial bytes. Any existing
                # same-name file is left intact.
                safe_event('upload.discarded.write-failed')
            elif self.finalizer is not None and self.writepath:
                try:
                    self.finalizer(self.writepath)
                except Exception as e:  # noqa: BLE001
                    safe_event('upload.finalize.failed', e)
            # Always clean up the plaintext temp buffer.
            try:
                if self.writepath and os.path.exists(self.writepath):
                    os.remove(self.writepath)
            except Exception:  # noqa: BLE001
                pass


class _WriteProgressWatchdog:
    """Fails an upload that has stopped making progress, so it cannot hold its resources for ever.

    After authentication nothing else bounds a connection: a client that opens a file for writing
    and then sends nothing keeps its thread, its SSH transport and its connection slot until it
    chooses to leave; one that sends a byte now and then also keeps the same-name lock alive, since
    every write refreshes it. So each open write handle is watched, in windows of
    ``sftp_write_progress_timeout_seconds``: a window in which FEWER than
    ``sftp_write_progress_min_bytes`` were accepted fails the handle. One rule covers both cases --
    nothing at all, and a trickle.

    What is measured is BYTES THE SERVER ACCEPTED in ``write()``, never how long the transfer has
    taken and never records flushed to storage (a record is 1 MiB: a genuinely slow link would go
    minutes without completing one while making steady progress). A slow upload is never failed
    for being slow; only one that falls below the floor for a whole window.

    Failing a handle is: mark it interrupted FIRST (close() commits an upload unless it has been
    told not to), release its same-name lock, then close the transport, which the client sees as a
    failure. The session's own teardown then closes the handle -- discarding the upload -- and
    releases the connection slot, as it does for any connection that ends.

    THE LIMIT: a write that is blocked inside the storage layer cannot be interrupted from here.
    The handle is marked and the connection is closed at once, but the thread stays in that write
    until the filesystem answers; it unwinds, and the upload is discarded, only then.
    """

    # The longest the loop sleeps between sweeps. The marker's refresh interval is sized against
    # it: see _MARKER_REFRESH_DIVISOR.
    MAX_SWEEP_SECONDS = 5

    def __init__(self):
        self._lock = threading.Lock()
        self._handles = weakref.WeakSet()

    def watch(self, handle, now=None):
        # UPLOADS ONLY, enforced here rather than trusted of the callers. A download handle never
        # accrues progress -- there is nothing for the client to send -- so a watched one is
        # stalled by definition once its first window closes: marked for discard, announced to the
        # operator as a stalled UPLOAD, and its connection closed. Every download slower than a
        # window would die. Both call sites are uploads today, but "watch every handle at open()"
        # is a plausible edit and nothing else in this file would notice it.
        if handle.writefile is None and handle.stream is None:
            return
        handle._progress_window_start = time.monotonic() if now is None else now
        handle._progress_bytes = 0
        with self._lock:
            self._handles.add(handle)

    def forget(self, handle):
        with self._lock:
            self._handles.discard(handle)

    @staticmethod
    def verdict(handle, now, window, floor):
        """'ok' while the window is still open or was cleared; 'stalled' for a window that closed
        below the floor. A cleared window starts the next one. floor 0 = any byte at all counts."""
        if now - handle._progress_window_start < window:
            return 'ok'
        if handle._progress_bytes >= max(1, floor):
            handle._progress_window_start = now
            handle._progress_bytes = 0
            return 'ok'
        return 'stalled'

    def sweep(self, now=None, window=None, floor=None):
        window = settings.sftp_write_progress_timeout_seconds if window is None else window
        floor = settings.sftp_write_progress_min_bytes if floor is None else floor
        if not window or window <= 0:
            return []
        now = time.monotonic() if now is None else now
        with self._lock:
            watched = list(self._handles)
        failed = []
        for handle in watched:
            if handle.interrupted or self.verdict(handle, now, window, floor) == 'ok':
                continue
            if self._fail(handle, window, floor):
                failed.append(handle)
        return failed

    def _fail(self, handle, window, floor):
        accepted = handle._progress_bytes
        total = handle._progress_total
        # WHICH upload, and whose. Without it the operator is told that AN upload stalled and has
        # no way to reach the one it was: the whole point of the event is to be acted on. The
        # session is named as every other line in this server names it (_session_ref: the first 8
        # characters of its token's stored hash, never of the token), which is what ties this line to
        # the session lines around it and to the session the database holds.
        try:
            token = handle._interface.server.session_token or ''
        except Exception:  # noqa: BLE001 -- an event must never be the thing that raises
            token = ''
        # The snapshot above was taken under the set's lock, but the decision was made outside it,
        # so the client's own CLOSE can land in that gap. A handle that has BEGUN CLOSING is left
        # alone: it is committing an upload the client finished, paramiko answers that CLOSE with
        # SFTP_OK whatever we do here, and marking it now would discard a complete file silently.
        with handle._close_lock:
            if handle._closing:
                return False
            # FIRST, before anything is closed: from here on, whatever closes this handle discards
            # it. Set under the same lock close() takes, so exactly one of the two paths wins.
            handle.mark_interrupted()
        self.forget(handle)
        # The same-name lock goes now rather than when close() gets round to it: if the handler
        # thread is stuck in a storage write, that could be a long time, and the upload holding
        # the name is already dead. (Token-guarded and idempotent; close() finding it gone is fine.)
        ref, handle.upload_marker_ref = handle.upload_marker_ref, None
        if ref:
            upload_marker.remove(*ref)
        # `bytes` is everything this upload ever sent; `accepted_bytes` is what arrived in the
        # window that failed it. They are usually different and the difference is the diagnosis:
        # 0 and 0 is a client that opened a file and went away, while 1048576 and 0 is one that
        # sent a megabyte and then stopped. Reporting only the second reads as the first.
        safe_event('upload.stalled', session=_session_ref(token), bytes=total,
                   window_seconds=window, floor_bytes=floor, accepted_bytes=accepted)
        try:
            transport = handle._sftp_server.sock.get_transport()
        except Exception:  # noqa: BLE001 -- no protocol handler wired (or it has already gone)
            transport = None
        if transport is not None:
            try:
                transport.close()
            except Exception as e:  # noqa: BLE001
                safe_event('upload.stalled.close-failed', e)
        return True

    def run(self, stop=None):
        """The watchdog thread, sweeping a few times per window.

        DETECTION LATENCY, because the obvious estimate is wrong by a factor of two. A window is
        judged only when it CLOSES, so a stall that begins just after a window cleared the floor
        costs a whole FURTHER window: up to 2 * window + MAX_SWEEP_SECONDS, about 245 s at the
        defaults -- not the ~150 s that "a sweep every quarter-window" suggests. A client that
        sends 1 MiB and then stops is exactly that case. Anything that must outlive detection --
        the same-name upload marker's TTL above all -- has to be sized against that sum, which is
        why the TTL and its refresh divisor are pinned against it and not against one window."""
        while stop is None or not stop.is_set():
            window = settings.sftp_write_progress_timeout_seconds
            time.sleep(max(1, min(self.MAX_SWEEP_SECONDS, (window or 20) // 4)))
            _liveness.turning('write-progress')
            try:
                self.sweep()
            except Exception as e:  # noqa: BLE001 -- the watchdog must outlive any one bad handle
                safe_event('upload.watchdog.sweep-failed', e)


_write_progress = _WriteProgressWatchdog()


class _Liveness:
    """What the heartbeat file (app/sftp/heartbeat.py) stands for. The container healthcheck reads
    that file's age, so the file is touched only while ALL of this holds:

      * every loop that must keep turning has turned recently -- the accept loop, which wakes on a
        timeout precisely so that it can say so, and the write-progress watchdog when it runs. A
        loop that is blocked (a full stdout pipe, a lock nobody releases) is a server that holds
        its port and serves nobody, which a check of the bound port reports as healthy for ever;
      * no upload that was told to stop is still holding its thread long afterwards. Ending an
        upload takes moments, unless the thread is inside a storage write that does not return --
        the limit the watchdog documents. That is a storage fault, nothing outside the process can
        see it, and it clears by itself: when the storage answers, close() runs and the beats
        resume.

    The heartbeat has a thread of its own; if that thread dies the file goes stale, which is the
    right answer. Nothing here touches storage, the database or Redis, so the heartbeat cannot be
    wedged by the faults it exists to report.
    """

    # A loop that has not turned for this long is not turning. The accept loop wakes every
    # heartbeat.BEAT_SECONDS and the watchdog sweeps at least that often.
    SILENT_AFTER_SECONDS = 30
    # An upload told to stop is gone in moments. This long afterwards, its thread is stuck.
    UNWIND_GRACE_SECONDS = 30

    def __init__(self):
        self._lock = threading.Lock()
        self._turned = {}
        self._stopping = weakref.WeakKeyDictionary()
        self._reported = None

    def turning(self, loop, now=None):
        """A loop says it has come round again. Its first call is what enrols it: from then on
        its silence is a fault."""
        now = time.monotonic() if now is None else now
        with self._lock:
            self._turned[loop] = now

    def stopping(self, handle, now=None):
        """An upload has been told to stop. Only the FIRST telling counts: a handle the watchdog
        failed is marked again by its own close(), and that must not restart the clock."""
        now = time.monotonic() if now is None else now
        with self._lock:
            self._stopping.setdefault(handle, now)

    def stopped(self, handle):
        with self._lock:
            self._stopping.pop(handle, None)

    def fault(self, now=None):
        """None while the server is alive; otherwise a short token saying why it is not."""
        now = time.monotonic() if now is None else now
        with self._lock:
            turned = dict(self._turned)
            stopping = list(self._stopping.values())
        for loop in sorted(turned):
            if now - turned[loop] >= self.SILENT_AFTER_SECONDS:
                return loop + '-silent'
        if any(now - since >= self.UNWIND_GRACE_SECONDS for since in stopping):
            return 'upload-not-unwinding'
        return None

    def pulse(self, now=None, path=None):
        """One turn of the heartbeat thread: touch the file if, and only if, the server is alive.
        Returns the fault (None = beat written). A change of state is logged once, not per turn."""
        fault = self.fault(now)
        if fault is None:
            try:
                heartbeat.beat(path)
            except OSError:
                fault = 'heartbeat-unwritable'
        if fault != self._reported:
            self._reported = fault
            # One literal per reason: an event code is never assembled at run time.
            if fault is None:
                safe_event('liveness.restored')
            elif fault == 'accept-loop-silent':
                safe_event('liveness.lost.accept-loop-silent')
            elif fault == 'write-progress-silent':
                safe_event('liveness.lost.write-progress-silent')
            elif fault == 'upload-not-unwinding':
                safe_event('liveness.lost.upload-not-unwinding')
            else:
                safe_event('liveness.lost.heartbeat-unwritable')
        return fault

    def run(self, stop=None):
        stop = threading.Event() if stop is None else stop
        while not stop.is_set():
            try:
                self.pulse()
            except Exception as e:  # noqa: BLE001 -- a beat that cannot be decided is a missed beat
                try:
                    safe_event('liveness.pulse-failed', e)
                except Exception:  # noqa: BLE001
                    pass
            stop.wait(heartbeat.BEAT_SECONDS)


_liveness = _Liveness()


class _StreamingUpload:
    """Memory-bounded SFTP upload driver (used only when SFTP_STREAMING_UPLOAD is on).

    Re-chunks the client's ``write(offset, data)`` calls into ordered 1 MiB records via an
    :class:`UploadAssembler` and feeds them to the live chunked-encryption pipeline AS THEY ARRIVE, so
    the plaintext is never staged whole (RAM/tmpfs use is bounded to one record plus the reorder
    window regardless of file size; the at-rest format is byte-identical to the buffered path).

    Holds no DB transaction during the byte stream: the encryptor is opened in a BRIEF session on the
    first record (``upload_file_streaming`` is read-only and re-checks write permission there), and a
    FRESH session runs the close-time re-authorization + File-row insert via the SAME
    ``_authorize_upload_persist`` gate the buffered path uses. On any failure — over the size limit, an
    out-of-order/rewrite the streaming path cannot honour, a lost authorization at close, or a persist
    error — the UNCOMMITTED encrypted blob is unlinked and no terminal is written, so a rejected upload
    leaves no orphan blob and never destroys the existing same-name file (the File row is the commit
    point, exactly as in the buffered path)."""

    RECORD_SIZE = 1024 * 1024
    # From this size on, what was streamed is synced to the disk before the vault row is locked at
    # close (see close()). Below it the sync under the lock is as quick as a sync of its own would be,
    # and a second one would only add a wait to every small upload.
    PRESYNC_BYTES = 8 * 1024 * 1024

    def __init__(self, handle, interface, vault_id, folder_id, filename,
                 can_overwrite, max_bytes, reorder_bytes, size_words=None):
        self._handle = handle
        self._interface = interface
        self._vault_id = vault_id
        self._folder_id = folder_id
        self._filename = filename
        self._can_overwrite = can_overwrite
        self._max_bytes = max_bytes
        # The refusal's words when the limit is the vault owner's own file size (None: the deployment's, as before).
        self._size_words = size_words
        self._assembler = UploadAssembler(self._emit, record_size=self.RECORD_SIZE,
                                          reorder_window=max(0, reorder_bytes))
        self._ctx = None          # StreamingUploadContext (a file handle), entered on the first record
        self._file_info = None
        self._started = False
        self._failed = False      # over-limit / bad-order / write error -> discard at close
        self._cut_short = False   # failed from OUTSIDE (the handle's mark_interrupted), not by itself

    # -- write path ---------------------------------------------------------
    def _ensure_started(self):
        """Open the encryptor on the first record (or an empty upload at close). Brief read-only
        session; the returned context is a file handle held open across the transfer."""
        if self._started:
            return
        with get_db_context() as db:
            user = self._interface._load_principal(db)
            if user is None or not self._interface._check_session_valid():
                raise PermissionError("principal invalid at stream start")
            vs = VaultService(db, PermissionService(db))
            mime_type, _ = mimetypes.guess_type(self._filename)
            # upload_file_streaming re-checks write permission and is read-only (no reservation), so it
            # is safe to run in a session that closes before the bytes stream.
            self._file_info, self._ctx = vs.upload_file_streaming(
                vault_id=self._vault_id, file_name=self._filename, user=user,
                folder_id=self._folder_id, mime_type=mime_type)
        self._ctx.__enter__()     # opens the blob + writes the codec header (no DB)
        self._started = True

    def _emit(self, record):
        self._ensure_started()
        self._ctx.write_chunk(record)

    def write(self, offset, data):
        if self._failed:
            return paramiko.SFTP_FAILURE
        # In-stream size bound on the highest byte position written, before any record is sealed.
        if self._max_bytes and (offset + len(data)) > self._max_bytes:
            self._failed = True
            self._set_status("upload rejected: " + self._size_words if self._size_words else
                             "upload rejected: file exceeds the %d MB SFTP limit "
                             "(raise MAX_FILE_SIZE_MB)" % (self._max_bytes // (1024 * 1024)))
            return paramiko.SFTP_FAILURE
        try:
            self._assembler.feed(offset, data)
            return paramiko.SFTP_OK
        except StorageLimitExceeded as e:
            # The storage volume is down to the free space it keeps (app/core/free_space.py): the upload stops,
            # and its file is removed at the close.
            self._failed = True
            self._set_status("upload rejected: %s" % str(e))
            safe_event('upload.rejected.disk-floor', bytes=e.used, limit=e.cap)
            return paramiko.SFTP_FAILURE
        except AssemblerError as e:
            # A rewrite of an already-sealed region, or out-of-order data past the reorder window: the
            # streaming path cannot honour it (records are sealed in order). Fail the upload.
            self._failed = True
            self._set_status("upload rejected: %s" % str(e))
            safe_event('upload.stream.bad-order', e)
            return paramiko.SFTP_FAILURE
        except Exception as e:  # noqa: BLE001
            self._failed = True
            safe_event('upload.stream.write-failed', e)
            return paramiko.SFTP_FAILURE

    def _set_status(self, desc):
        try:
            self._handle._set_status_desc(desc)
        except Exception:  # noqa: BLE001
            pass

    # -- close path ---------------------------------------------------------
    def close(self):
        if self._failed:
            if self._cut_short:
                safe_event('upload.discarded.interrupted')
            self._abort()
            return
        try:
            self._assembler.finish()   # flush the final short record
        except Exception as e:  # noqa: BLE001
            # finish() emits the tail record, which for a sub-record upload is the FIRST emit -- so it
            # can trigger _ensure_started (opening the encryptor, which re-checks write permission via
            # upload_file_streaming) and the encrypt. Any failure here (an out-of-order hole =
            # AssemblerError, a write-permission denial for a read-only member, or an encryption error)
            # means the upload cannot complete: discard it and return cleanly (an SFTP close cannot
            # signal failure to the client). _abort is a no-op when the encryptor never opened.
            safe_event('upload.stream.incomplete', e)
            self._abort()
            return
        # Ensure the encryptor is open even for a 0-byte upload (opened, never written), so an empty
        # file is persisted like the buffered path.
        try:
            self._ensure_started()
        except Exception as e:  # noqa: BLE001
            safe_event('upload.stream.start-failed', e)
            self._abort()
            return
        try:
            checksum = self._ctx.get_checksum()
            total_size = self._ctx.get_total_size()
            # The bytes so far go to the disk now, before the persist below locks the vault row: the
            # clean exit under that lock then has only the terminal left to sync, so the lock is not
            # held while a large upload is written out. A failure here discards the upload.
            if total_size >= self.PRESYNC_BYTES:
                self._ctx.sync_written()
            with get_db_context() as db:
                authz = self._interface._authorize_upload_persist(
                    db, self._vault_id, self._folder_id, total_size, persisting=True)
                if authz is None:
                    self._abort()
                    return
                user, vault, vault_service = authz
                # file_info's vault ORM came from the (now-closed) first-write session; re-bind it to
                # this session for finalize's same-name replacement + ZK check.
                self._file_info['vault'] = vault
                # Clean-exit the encryptor: writes the terminal that marks the blob complete. Do this
                # only after re-authz passes, and null the ctx so _abort below never double-exits it.
                self._ctx.__exit__(None, None, None)
                self._ctx = None
                try:
                    new_file = vault_service.finalize_streaming_upload(
                        file_info=self._file_info, total_size=total_size, checksum=checksum,
                        replace_same_name=self._can_overwrite and self._interface._may_replace_files(
                            vault_service, user, self._vault_id))
                except Exception as refused:
                    # finalize failed AFTER the terminal was written -> remove the blob, unless the row was
                    # stored all the same, so a failed put leaves no encrypted file with no File row.
                    vault_service.remove_unrecorded(self._file_info)
                    if isinstance(refused, DuplicateNameError):
                        self._interface._audit_kept_the_old_file(db, user, self._vault_id, self._filename)
                    raise
                self._interface._audit(user, "file_upload", str(new_file.id),
                                       {"vault_id": str(self._vault_id), "file_name": self._filename,
                                        "via": "sftp", **made_way(new_file.replaced)})
                safe_event('upload.stored', file=new_file.id, vault=self._vault_id, bytes=total_size)
        except Exception as e:  # noqa: BLE001
            safe_event('upload.stream.finalize-failed', e)
            self._abort()

    def _abort(self):
        """Discard the uncommitted upload: exit the encryptor with an error so it unlinks the blob and
        writes NO terminal (a partial blob is thus never mistaken for a complete file)."""
        if self._ctx is not None:
            try:
                self._ctx.__exit__(RuntimeError, RuntimeError("sftp streaming upload discarded"), None)
            except Exception:  # noqa: BLE001
                pass
            self._ctx = None


class SFTPServerInterface(paramiko.SFTPServerInterface):
    """
    Custom SFTP server interface that integrates with our vault system.

    The authenticated principal is ``self.server.user`` — it MUST be used for
    every authorization decision (never a stale ``self.user``).
    """

    def __init__(self, server: 'SFTPServer', *args, **kwargs):
        super().__init__(server, *args, **kwargs)
        self.server = server
        # Set by session_ended(): from then on, a handle being closed is being cleaned up after a
        # connection that has gone, not closed by its client. See VaultSFTPHandle.close().
        self._session_over = False

    # -- principal / scope helpers ------------------------------------------
    # Temp-credential scope attributes (plain, non-ORM-mapped) attached at auth.
    _SCOPE_ATTRS = (
        "_is_temp_session", "_temp_cred_id", "_temp_cred_username", "_temp_scope",
        "_temp_vault_mode", "_temp_can_create", "_temp_vault_caps",
        "_temp_vault_pw_fp",
        # Made where administrator power did not apply: none over SFTP either (app/core/admin_power.py).
        "_admin_power_withheld",
        # Per-vault ID-based file/folder restriction ({files, folders} | None). Without re-applying
        # this to the freshly-loaded principal, scope_ids() reads None (whole vault) and every SFTP
        # per-file/folder scope check silently degrades to no-op.
        "_temp_vault_scope",
    )

    def _set_pending_status(self, desc: str):
        """Attach a human description to the status paramiko sends for the CURRENT request, so an
        open-time refusal (the same-name upload lock) reaches the client as a message, not a bare
        'Permission denied'. Consumed by _MessageSFTPServer._send_status right after open()."""
        srv = getattr(self, "_sftp_server", None)
        if srv is not None:
            srv._pending_status_desc = desc

    @staticmethod
    def _resolve_member_name(db, member_id, viewer, vault_id=None):
        """Display name for the marker holder in a same-name refusal: the one rule both doors use
        (upload_marker.holder_display_name) -- the username only to a demonstrably member-grade
        viewer, a neutral "another member" to everyone else and on any lookup miss."""
        return upload_marker.holder_display_name(db, member_id, viewer, vault_id)

    def _load_principal(self, db) -> Optional[User]:
        """Load the authenticated principal FRESH in the given session.

        The object produced at auth time is detached AND expired (auth commits,
        then its session closes), so its mapped columns can't be read later
        (DetachedInstanceError). We therefore re-fetch the user by id in the
        caller's live session and re-apply the temp-credential scope, which lives
        on plain (non-mapped) attributes that survive the auth session closing."""
        uid = getattr(self.server, "user_id", None)
        if uid is None:
            return None
        user = db.query(User).filter(User.id == uid).first()
        # Parity with the web get_current_user: a deactivated account, or one an administrator
        # locked, is rejected on EVERY operation, so an admin lock/disable revokes an already-open
        # SFTP connection at its next op (not just at the next login). Also honour sftp_enabled here
        # so turning SFTP off cuts a live session next op. An automatic lock armed by wrong
        # passwords refuses new sign-ins only: it never cuts a session already open.
        from app.services.auth_service import admin_locked
        from app.core import rooms
        if user is None or not user.is_active or admin_locked(user) or not rooms.sftp_open_to(user):
            return None
        src = getattr(self.server, "user", None)
        if src is not None and getattr(src, "_is_temp_session", False):
            for attr in self._SCOPE_ATTRS:
                if hasattr(src, attr):
                    setattr(user, attr, getattr(src, attr))
        else:
            user._is_temp_session = False
        # Over SFTP: a secure room's vaults are never reached here (app/core/authorization.py).
        user._via_sftp = True
        # Org policy (require temp cred for SFTP) re-evaluated per op, not just at auth entry:
        # if the user's group(s) now mandate a temp credential and this is a DIRECT (non-temp)
        # session, cut it on the next op — so adding a user to a require-temp-cred group takes
        # effect on an already-live direct session (parity with lock/deactivate/sftp_enabled).
        # Left failing OPEN here on purpose (no fail_closed): a policy that cannot be read for a
        # moment must not sever every open session, and this one passed the fail-closed check at
        # sign-in. See _policy_unreadable.
        if not getattr(user, "_is_temp_session", False) and _user_requires_temp_cred_for_sftp(db, user):
            return None
        # A key's connection goes no further once its key is removed from the account. The key is what made
        # the connection, so removing it ends what it opened at the next operation, as locking the account
        # or turning its SFTP off does. One read by primary key.
        key_id = getattr(self.server, "_key_id", None)
        if key_id is not None and not getattr(user, "_is_temp_session", False):
            from app.core.models import UserSSHKey
            if db.query(UserSSHKey.id).filter(
                    UserSSHKey.id == key_id, UserSSHKey.user_id == user.id).first() is None:
                return None
        # Single sign-on: a connection goes no further once what made it would be refused. A key's and a
        # temporary credential's stop when the account's sign-in through its provider has lapsed (their own
        # sign-in is refused then), a password's when that provider closes the other ways in as well
        # (app/services/sso_freshness.py). Checked here on every operation, as the account's state above is,
        # so an open connection does not outlive the rule.
        from app.services import sso_freshness
        by_password = (not getattr(user, "_is_temp_session", False)
                       and getattr(self.server, "_key_id", None) is None)
        # Signing in to SFTP with the password switched off, by the person or an administrator, ends what the password
        # opened, as removing a key ends what the key opened. A temporary credential's password is its own.
        if by_password and not user.sftp_password_auth:
            return None
        if sso_freshness.closes_a_connection(db, user, by_password=by_password):
            return None
        # Carry the connection's client address on the principal so a scope-denial audit (which fires
        # deep in the data layer, with no ASGI request and thus no ClientIPMiddleware contextvar) can
        # still record WHERE an out-of-scope SFTP act came from -- matching the IP the success-path
        # _audit already logs from self.server.client_address.
        user._client_ip = getattr(self.server, "client_address", None)
        live = getattr(self.server, "live_address", user._client_ip)
        # From outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS no administrator power applies, judged by the
        # rule in force now, as at the web address: the account carries it as get_current_user's does, so it holds
        # wherever the account goes (app/core/admin_access.py). Each operation is judged as a whole too
        # (_MessageSFTPServer._process).
        if admin_access.peer_refusal(live) is not None:
            user._admin_power_withheld = True
        return user

    def _has_cap(self, user, vault_id, cap: str) -> bool:
        """Per-vault temp-credential capability check (non-raising).

        Mirrors temp_scope.require_cap but returns a bool so SFTP can map it to a
        protocol status. No-op (True) for normal users / legacy creds."""
        if not is_scoped(user):
            return True
        scope = getattr(user, "_temp_scope", None) or {}
        allowed = set(effective_vault_caps(user, vault_id)) | set(scope.get("caps", []))
        return cap in allowed

    # -- per-file/folder scope (non-raising; a scoped credential sees a virtual filesystem
    #    containing ONLY its in-scope subtree, so anything outside it reads as "not found") ------
    def _scope_ok_file(self, db, user, vault_id, file_id) -> bool:
        """True if the credential may act on this FILE (in scope). No-op True for non-scoped."""
        try:
            require_file_scope(db, user, vault_id, file_id)
            return True
        except PermissionDeniedError:
            return False

    def _scope_ok_folder(self, db, user, vault_id, folder_id) -> bool:
        """True if the credential may write INTO / delete this FOLDER (strictly in scope). Root
        (None) is denied for a scoped credential. No-op True for non-scoped."""
        try:
            require_folder_scope(db, user, vault_id, folder_id)
            return True
        except PermissionDeniedError:
            return False

    def _scope_ok_item(self, db, user, vault_id, item_id) -> bool:
        """True if the credential may act on this FILE-or-FOLDER (in-place rename). No-op True for
        non-scoped."""
        try:
            require_item_scope(db, user, vault_id, item_id)
            return True
        except PermissionDeniedError:
            return False

    def note_use(self, db=None) -> None:
        """Write that the connection's session is in use (app/core/live_session.py note_use), at most once in
        USE_NOTED_SECONDS. A connection used for longer than a session may be idle was switched off by the cleanup, in
        the middle of whatever it was sending or reading; one that is left alone still is. ``db``: the caller's
        session, with nothing written on it."""
        now = time.monotonic()
        noted = getattr(self, "_use_noted_at", None)
        token = getattr(self.server, "session_token", None)
        if not token or (noted is not None and now - noted < live_session.USE_NOTED_SECONDS):
            return
        self._use_noted_at = now
        try:
            if db is not None:
                live_session.note_use(db, hash_session_token(token))
                return
            with get_db_context() as own:
                live_session.note_use(own, hash_session_token(token))
        except Exception as e:  # noqa: BLE001 -- no connection to the database: written the next time
            safe_event('session.use-not-noted', e)

    def _check_session_valid(self) -> bool:
        """Check the connection's session is still active (immediate revocation)."""
        token = getattr(self.server, "session_token", None)
        if not token:
            return False
        try:
            with get_db_context() as db:
                session = db.query(ActiveSession).filter(
                    ActiveSession.session_token == hash_session_token(token),
                    ActiveSession.is_active == True  # noqa: E712
                ).first()
                if not session:
                    safe_event('session.terminated', session=_session_ref(token))
                    return False
                # Enforce the session's HARD expiry on every op, not just at login. An account's own
                # session carries an absolute 31-day expires_at, whether a password or a key opened it
                # (authenticate_user, create_sftp_key_session); one without (written by an earlier release)
                # is skipped; a temp-credential session carries the credential's expires_at, so a cred
                # with a short total lifetime can't keep operating over SFTP past it (the web path
                # rejects per request; nothing on the SFTP path did). Stored naive (UTC).
                from datetime import datetime, timezone
                if session.expires_at is not None:
                    _exp = session.expires_at
                    if _exp.tzinfo is None:
                        _exp = _exp.replace(tzinfo=timezone.utc)
                    if datetime.now(timezone.utc) > _exp:
                        safe_event('session.expired', session=_session_ref(token))
                        return False
                # A deactivated temporary credential must not keep a live SFTP
                # session alive (deactivate revokes access immediately, like the
                # web path). Covers the case where deactivation flips only the
                # credential, not the session row.
                if session.temp_credential_id is not None:
                    from app.core.models import TemporaryCredential
                    tc = db.query(TemporaryCredential).filter(
                        TemporaryCredential.id == session.temp_credential_id
                    ).first()
                    if tc is None or not tc.is_active:
                        safe_event('session.credential-deactivated', session=_session_ref(token))
                        return False
                    # The credential's VALIDITY WINDOW (deactivate_at) is tighter than the hard
                    # expiry enforced at the session level above; enforce it too so a
                    # short-validity cred stops on the next SFTP op (else it stayed usable ~65m
                    # until the inactivity reaper). deactivate_at is stored naive (UTC).
                    _da = tc.deactivate_at
                    if _da is not None:
                        if _da.tzinfo is None:
                            _da = _da.replace(tzinfo=timezone.utc)
                        if datetime.now(timezone.utc) > _da:
                            safe_event('session.credential-expired', session=_session_ref(token))
                            return False
                    # A credential whose connection has FINISHED (slot released on close) is
                    # done: refuse any further SFTP op even within its validity window.
                    if getattr(tc, "slot_released_at", None) is not None:
                        safe_event('session.credential-finished', session=_session_ref(token))
                        return False
                self.note_use(db)
                return True
        except Exception as e:  # noqa: BLE001
            safe_event('session.check.failed', e)
            return False

    # -- path helpers -------------------------------------------------------
    def _normalize_path(self, path: str) -> str:
        """Canonicalize to an absolute, ``..``/``.``-collapsed path confined to
        the virtual root. posixpath.normpath cannot climb above '/'."""
        if not path or not path.startswith('/'):
            path = '/' + (path or '')
        return posixpath.normpath(path)

    @staticmethod
    def _segments(path: str) -> List[str]:
        return [s for s in path.split('/') if s]

    @staticmethod
    def _vault_display_name(vault: Vault) -> str:
        return vault.name or f"vault_{vault.id}"

    def _vault_password_proven(self, user, vault) -> bool:
        """Whether THIS principal has proven the vault's CURRENT password.

        SFTP has no per-vault prompt channel, so the only carrier of that proof is a
        'selected'-scope temporary credential that explicitly includes the vault — minting
        such a credential verifies the vault password (see auth_service) and records a
        fingerprint of the password hash it proved. Here we require that the vault is in the
        credential's selected set AND that the recorded fingerprint still matches the
        vault's live password hash: if the password was later added, changed, or rotated,
        the hash (and fingerprint) differ and the standing proof is void — so SFTP tracks
        the live password exactly as the web's per-request check does. Direct account/
        SSH-key principals, and 'all'-scope or legacy temp credentials, carry no per-vault
        proof, so password-protected vaults stay hidden from them (parity with the
        zero-knowledge exclusion)."""
        from app.core.security import vault_password_fingerprint
        if not getattr(user, "_is_temp_session", False):
            return False
        if getattr(user, "_temp_vault_mode", None) != "selected":
            return False
        if str(vault.id) not in (getattr(user, "_temp_vault_caps", {}) or {}):
            return False
        stored = (getattr(user, "_temp_vault_pw_fp", {}) or {}).get(str(vault.id))
        return bool(stored) and stored == vault_password_fingerprint(vault.password_hash)

    def _resolve_vault(self, vault_service: VaultService, user, segment: str) -> Optional[Vault]:
        """Resolve a top-level path segment to a vault the principal may reach.

        Matches by display name (the friendly tree the design doc wants), and also
        accepts the unambiguous ``vault_<uuid>`` / raw-uuid machine forms. Returns
        None if it doesn't resolve or access is denied. Re-authorizes via
        ``get_vault`` (membership + temp-cred vault scope)."""
        try:
            vaults = vault_service.list_vaults(user)  # already scope-filtered
        except Exception:  # noqa: BLE001
            return None

        candidates = [v for v in vaults if self._vault_display_name(v) == segment]
        if not candidates:
            # machine forms
            raw = segment[len("vault_"):] if segment.startswith("vault_") else segment
            try:
                wanted = uuid.UUID(raw)
                candidates = [v for v in vaults if v.id == wanted]
            except (ValueError, AttributeError):
                candidates = []
        if not candidates:
            return None
        # Deterministic on the (rare) duplicate-name case (names aren't unique in
        # the data model). Sort by id so resolution is stable across calls.
        candidates.sort(key=lambda v: str(v.id))
        vault = candidates[0]
        try:
            # Re-authorize for THIS principal (membership + temp-cred scope).
            resolved = vault_service.get_vault(vault.id, user, require_password=False)
        except (PermissionDeniedError, VaultNotFoundError):
            return None
        # SFTP serves ONLY Standard vaults. Zero-knowledge vaults have no
        # server-side key — the server can neither decrypt downloads nor encrypt
        # uploads for them — so they are not exposed over SFTP (web app only).
        if getattr(resolved, 'type', 'standard') != 'standard':
            return None
        # Password-protected vaults are reachable over SFTP only with proof of the vault
        # password, which only a vault-scoped temp credential carries (see
        # _vault_password_proven). Otherwise they are hidden, same as on the web where the
        # password is a hard gate — SFTP must not let account auth alone bypass it.
        if resolved.password_hash is not None and not self._vault_password_proven(user, resolved):
            return None
        return resolved

    def _resolve_folder(self, db, vault_id, segments: List[str]) -> Optional[uuid.UUID]:
        """Walk folder names from the vault root. '' / [] => vault root (None).
        Raises _PathNotFound if any segment doesn't name a real sub-folder."""
        parent: Optional[uuid.UUID] = None
        for seg in segments:
            seg = name_as_kept(db, vault_id, parent, seg)
            folder = db.query(Folder).filter(
                Folder.vault_id == vault_id,
                Folder.parent_folder_id == parent,
                # Names are encrypted at rest (Standard vaults); match the per-vault
                # blind index, OR plaintext for any not-yet-backfilled legacy row.
                or_(Folder.name_bi == name_blind_index(vault_id, seg), Folder.name == seg),
            ).first()
            if not folder:
                raise _PathNotFound(seg)
            parent = folder.id
        return parent

    def _resolve_file(self, db, vault_id, folder_id, name: str) -> Optional[File]:
        """Find a file by its display name within a vault+folder. Matches the
        human ``original_name`` first, then the sanitized stored ``name``. An expired file is
        not found: stat, open, remove and rename all resolve through here. A name is looked for as it is
        kept (name_as_kept): a program that put ``Icon\\r``, which a Mac does, asks for it by that name at
        once, and took the answer for a failed upload."""
        name = name_as_kept(db, vault_id, folder_id, name)
        q = db.query(File).filter(
            File.vault_id == vault_id,
            File.folder_id == folder_id,
            file_expiry.live_clause(),
        )
        # Newest-first: if a name somehow has duplicate rows (the data model
        # doesn't enforce per-folder name uniqueness), SFTP reads/removes should
        # act on the MOST RECENT upload, never silently serve a stale copy.
        # Names are encrypted at rest (Standard vaults): match the per-vault blind index,
        # OR the plaintext columns for any not-yet-backfilled legacy row.
        bi = name_blind_index(vault_id, name)
        f = q.filter(
            or_(File.name_bi == bi, File.original_name == name, File.name == name)
        ).order_by(File.created_at.desc()).first()
        return f

    @staticmethod
    def _dir_attr(name: Optional[str] = None, mtime: int = 0, size: int = 0) -> paramiko.SFTPAttributes:
        attr = paramiko.SFTPAttributes()
        if name is not None:
            attr.filename = name
        attr.st_mode = 0o40755
        attr.st_size = size
        attr.st_uid = 0
        attr.st_gid = 0
        attr.st_atime = mtime
        attr.st_mtime = mtime
        return attr

    @staticmethod
    def _file_attr(name: str, size: int, mtime: int) -> paramiko.SFTPAttributes:
        attr = paramiko.SFTPAttributes()
        attr.filename = name
        attr.st_mode = 0o100644
        attr.st_size = size
        attr.st_uid = 0
        attr.st_gid = 0
        attr.st_atime = mtime
        attr.st_mtime = mtime
        return attr

    @staticmethod
    def _ts(dt) -> int:
        try:
            return int(dt.timestamp()) if dt else 0
        except Exception:  # noqa: BLE001
            return 0

    # -- session lifecycle --------------------------------------------------
    def session_started(self):
        pass

    def session_ended(self):
        # paramiko calls this FIRST when the SFTP subsystem finishes -- a disconnect, an abort, a
        # transport torn down -- and only then closes the handles still open. Those are uploads
        # whose client never sent CLOSE: recorded here so their close() discards them.
        self._session_over = True

    # -- directory listing --------------------------------------------------
    def list_folder(self, path: str):
        if not self._check_session_valid():
            return paramiko.SFTP_PERMISSION_DENIED

        path = self._normalize_path(path)
        segments = self._segments(path)

        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))

            # Root: the principal's accessible vaults as top-level folders.
            if not segments:
                result = []
                try:
                    vaults = vault_service.list_vaults(user)
                except Exception as e:  # noqa: BLE001
                    safe_event('list-vaults.failed', e)
                    return paramiko.SFTP_FAILURE
                for vault in vaults:
                    # SFTP exposes only Standard vaults; zero-knowledge vaults have
                    # no server-side key and are web-app only.
                    if getattr(vault, 'type', 'standard') != 'standard':
                        continue
                    # Password-protected vaults are hidden unless this principal proved the
                    # vault password (only a vault-scoped temp credential can) — same gate
                    # as the web; account auth alone must not list/reach them.
                    if vault.password_hash is not None and not self._vault_password_proven(user, vault):
                        continue
                    # A scoped temp credential only sees a vault it may "see_info".
                    if not self._has_cap(user, vault.id, "vault.see_info"):
                        continue
                    # A per-file/folder-scoped credential must not learn the whole-vault size OR
                    # mtime from the vault directory entry: the size covers files outside its scope,
                    # and vault.updated_at is bumped by any file activity anywhere in the vault, so it
                    # would be a coarse "something changed" oracle over out-of-scope files. Report 0/0.
                    _scoped_here = scope_ids(user, vault.id) is not None
                    _sz = 0 if _scoped_here else (vault.total_size_bytes or 0)
                    _mt = 0 if _scoped_here else self._ts(vault.updated_at)
                    result.append(self._dir_attr(
                        self._vault_display_name(vault),
                        mtime=_mt,
                        size=_sz,
                    ))
                return result

            # /<vault>[/<folder>...] : list a vault or one of its folders.
            vault = self._resolve_vault(vault_service, user, segments[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE

            # Listing file contents requires the see_files capability.
            if not self._has_cap(user, vault.id, "vault.see_files"):
                return paramiko.SFTP_PERMISSION_DENIED

            try:
                folder_id = self._resolve_folder(db, vault.id, segments[1:])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE

            # A scoped credential can only list a folder it may navigate (in scope, or an ancestor
            # of its scope). A folder outside its scope reads as non-existent — never an empty dir,
            # which would confirm the folder exists.
            if not folder_is_navigable(db, user, vault.id, folder_id):
                return paramiko.SFTP_NO_SUCH_FILE

            folders = db.query(Folder).filter(
                Folder.vault_id == vault.id,
                Folder.parent_folder_id == folder_id,
            ).all()
            files = db.query(File).filter(
                File.vault_id == vault.id,
                File.folder_id == folder_id,
                file_expiry.live_clause(),
            ).all()
            # Filter to in-scope children + the ancestor folders needed to reach the scope.
            folders, files = filter_listing_for_scope(db, user, vault.id, folder_id, folders, files)

            result = []
            for folder in folders:
                result.append(self._dir_attr(folder.name, mtime=self._ts(folder.updated_at)))
            for f in files:
                result.append(self._file_attr(
                    f.original_name or f.name,
                    size=f.size_bytes or 0,
                    mtime=self._ts(f.created_at),
                ))
            return result

    # -- stat ---------------------------------------------------------------
    def stat(self, path: str):
        if not self._check_session_valid():
            return paramiko.SFTP_PERMISSION_DENIED

        path = self._normalize_path(path)
        segments = self._segments(path)

        if not segments:
            return self._dir_attr()

        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))
            vault = self._resolve_vault(vault_service, user, segments[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE

            # The vault root directory itself. Confirming its existence/mtime requires
            # visibility into the vault — see_info (the gate the root LISTING enforces) OR
            # see_files (which already lets the cred list the vault's contents, so it
            # inherently reveals existence; gating on both keeps `stat`/`cd` working for a
            # see_files cred without opening an oracle to one with neither). Return
            # NO_SUCH_FILE (not PERMISSION_DENIED) so absence is indistinguishable from
            # non-existence for a credential granted no visibility at all.
            if len(segments) == 1:
                if not (self._has_cap(user, vault.id, "vault.see_info")
                        or self._has_cap(user, vault.id, "vault.see_files")):
                    return paramiko.SFTP_NO_SUCH_FILE
                # Suppress the vault mtime for a scoped credential (see the root listing) — it is a
                # whole-vault activity oracle otherwise.
                _mt = 0 if scope_ids(user, vault.id) is not None else self._ts(vault.updated_at)
                return self._dir_attr(self._vault_display_name(vault), mtime=_mt)

            # Metadata for a KNOWN path inside the vault. Directory ENUMERATION stays gated on
            # vault.see_files (see list_folder / the web list path), but confirming ONE
            # already-known path reveals no more than the per-file capability already does — a
            # download/rename/delete credential can already open/act on that exact path, so
            # stat/lstat of it is not extra disclosure. Any of those caps (or see_files) therefore
            # satisfies stat: this lets `sftp get <known-file>` work for a download-only credential
            # (paramiko stats a file before opening it) without letting a credential holding NONE of
            # these confirm a file/folder's existence, size or mtime. Return NO_SUCH_FILE (not
            # PERMISSION_DENIED) so such a credential can't use stat as an existence oracle.
            if not any(self._has_cap(user, vault.id, c) for c in (
                    "vault.see_files", "file.download", "file.rename", "file.delete", "folder.delete")):
                return paramiko.SFTP_NO_SUCH_FILE

            # Try the full path as a folder first.
            try:
                folder_id = self._resolve_folder(db, vault.id, segments[1:])
                # A scoped credential may stat a folder it can navigate to (in scope or an ancestor
                # of its scope); anything else reads as non-existent (no existence oracle).
                if not folder_is_navigable(db, user, vault.id, folder_id):
                    return paramiko.SFTP_NO_SUCH_FILE
                folder = db.query(Folder).filter(Folder.id == folder_id).first()
                return self._dir_attr(segments[-1], mtime=self._ts(folder.updated_at) if folder else 0)
            except _PathNotFound:
                pass

            # Otherwise the last segment is a file inside the parent folder path.
            try:
                folder_id = self._resolve_folder(db, vault.id, segments[1:-1])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE
            f = self._resolve_file(db, vault.id, folder_id, segments[-1])
            if f is None:
                return paramiko.SFTP_NO_SUCH_FILE
            # A scoped credential may stat only an in-scope file; else it reads as non-existent.
            if not self._scope_ok_file(db, user, vault.id, f.id):
                return paramiko.SFTP_NO_SUCH_FILE
            return self._file_attr(f.original_name or f.name,
                                   size=f.size_bytes or 0, mtime=self._ts(f.created_at))

    def lstat(self, path: str):
        return self.stat(path)

    # -- open (download / upload) ------------------------------------------
    def open(self, path: str, flags: int, attr: Optional[paramiko.SFTPAttributes] = None):
        if not self._check_session_valid():
            return paramiko.SFTP_PERMISSION_DENIED

        path = self._normalize_path(path)
        segments = self._segments(path)
        # A file must live under a vault: at least /<vault>/<file>.
        if len(segments) < 2:
            return paramiko.SFTP_PERMISSION_DENIED

        is_write = bool(flags & (os.O_WRONLY | os.O_RDWR)) or bool(flags & _O_CREAT)
        if is_write:
            return self._open_write(segments)
        return self._open_read(segments)

    def _open_read(self, segments: List[str]):
        filename = segments[-1]
        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))
            vault = self._resolve_vault(vault_service, user, segments[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE
            if not self._has_cap(user, vault.id, "file.download"):
                return paramiko.SFTP_PERMISSION_DENIED
            try:
                folder_id = self._resolve_folder(db, vault.id, segments[1:-1])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE
            f = self._resolve_file(db, vault.id, folder_id, filename)
            if f is None:
                return paramiko.SFTP_NO_SUCH_FILE
            # A scoped credential may download only an in-scope file; else it reads as non-existent.
            if not self._scope_ok_file(db, user, vault.id, f.id):
                return paramiko.SFTP_NO_SUCH_FILE
            try:
                # Re-resolves the file's REAL vault and re-checks READ permission + any per-file
                # password, through the same function the web path uses. Opens the blob and reads
                # its framing; it does not read the file.
                reader = vault_service.open_random_reader(f.id, user)
            except (PermissionDeniedError, PasswordRequiredError, InvalidPasswordError, RateLimitExceededError):
                # A file at its password limit (from web guesses; SFTP never passes a file password) is denied
                # as a missing password is, not logged as a failed download.
                return paramiko.SFTP_PERMISSION_DENIED
            except VaultFileNotFoundError:
                return paramiko.SFTP_NO_SUCH_FILE
            except Exception as e:  # noqa: BLE001
                safe_event('download.failed', e, file=f.id)
                return paramiko.SFTP_FAILURE

            name = reader.name
            self._audit(user, "file_download", str(f.id),
                        {"vault_id": str(vault.id), "file_name": name, "via": "sftp"})

            handle = VaultSFTPHandle(flags=os.O_RDONLY)
            handle.reader = reader
            handle.file_id = str(f.id)
            handle._interface = self      # a read asks it, now and then, whether the session still stands
            # The size the format itself reports, which for the current format is authenticated by
            # its terminal -- unlike the directory listing's, which comes from the database row.
            handle.attrs = self._file_attr(name, size=reader.size, mtime=self._ts(f.created_at))
            return handle

    def _may_replace_files(self, vault_service, user, vault_id) -> bool:
        """Whether what ``user`` puts under a name may take the place of the file that has it.

        Replacing an existing file deletes it, so it requires real DELETE authority: the file.delete
        temp-cred capability AND vault DELETE permission (RBAC). _has_cap alone is True for every
        non-scoped user (scope layer only), so without the RBAC check a write-but-no-delete member
        could destroy files via an SFTP put or rename — mirror the web _principal_can_replace_file gate."""
        from app.core.models import VaultPermissionEnum
        return (self._has_cap(user, vault_id, "file.delete")
                and vault_service.permission_service.can_access_vault(user, vault_id, VaultPermissionEnum.DELETE))

    def _audit_kept_the_old_file(self, db, user, vault_id, filename) -> None:
        """An upload that ended with nothing stored, because its name is another file's and may not be replaced: the
        right to was taken away since the open, or the file came meanwhile. The close of a file cannot tell the client
        that it was refused, so the record says it."""
        db.rollback()                       # no lock of the upload is held while the record is written
        self._audit(user, "file_upload", None,
                    {"vault_id": str(vault_id), "file_name": filename, "via": "sftp", "reason": "name_taken"},
                    status="failure")

    def _open_write(self, segments: List[str]):
        # The rule every way a name comes in follows (app/core/item_names.py): without control characters,
        # otherwise as given. What is left of one may be ".." or nothing: refused, as a rename to it is.
        filename = item_names.as_given(segments[-1])
        refused = item_names.refusal(filename)
        if refused is not None:
            self._set_pending_status(refused)
            return paramiko.SFTP_FAILURE
        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))
            vault = self._resolve_vault(vault_service, user, segments[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE
            if not self._has_cap(user, vault.id, "file.upload"):
                return paramiko.SFTP_PERMISSION_DENIED
            # Admin file-type allowlist + effective max size. SFTP serves only standard vaults, so
            # the plaintext extension is always visible and the allowlist always applies.
            from app.core import settings_store
            from app.core import upload_policy as _up
            _sblob = settings_store.global_settings(db)
            if not _up.file_type_allowed(filename, _up.parse_allowed_exts(_sblob.get("allowed_file_types"))):
                return paramiko.SFTP_PERMISSION_DENIED
            # The largest file is the vault owner's (their own, else the deployment's; app/core/account_limits.py),
            # whoever writes it: the desktop app's sync and a member's put alike.
            _eff_max, _size_words = _owner_file_size(db, vault, user, _sblob)
            # A BUFFERED upload can't exceed the staging tmpfs; refuse an oversized one in-stream rather
            # than filling the tmpfs mid-write. The STREAMING path never stages to .sftp_tmp, so the
            # tmpfs budget is irrelevant to it -- clamping it there would wrongly cap streaming uploads
            # to a RAM budget they don't consume (and the .env.example ships a non-zero tmpfs value).
            _owner_max = _eff_max
            if not settings.sftp_streaming_upload:
                _eff_max = _staging_capped_max(_eff_max, settings.sftp_staging_tmpfs_mb)
            if _eff_max != _owner_max:
                _size_words = None              # the staging tmpfs is the limit, which its own words name
            try:
                folder_id = self._resolve_folder(db, vault.id, segments[1:-1])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE
            # A scoped credential may upload only INTO an in-scope folder (the vault root is denied);
            # an out-of-scope destination reads as non-existent.
            if not self._scope_ok_folder(db, user, vault.id, folder_id):
                return paramiko.SFTP_NO_SUCH_FILE
            vault_id = vault.id
            # A file from before that has control characters in its name is written over under that name.
            filename = name_as_kept(db, vault_id, folder_id, segments[-1])
            can_overwrite = self._may_replace_files(vault_service, user, vault_id)
            # No-clobber: a principal lacking DELETE may CREATE files but may not replace an
            # existing one. Reject at open() (a visible error) rather than silently inserting
            # a hidden duplicate that shadows the original. (Normal members with DELETE
            # overwrite as before.)
            if not can_overwrite:
                clash = db.query(File).filter(
                    File.vault_id == vault_id,
                    File.folder_id == folder_id,
                    or_(File.name_bi == name_blind_index(vault_id, filename),
                        File.original_name == filename),
                    file_expiry.live_clause(),
                ).first()
                if clash is not None:
                    return paramiko.SFTP_PERMISSION_DENIED

            # The free space the storage volume keeps (MIN_FREE_SPACE_GB, app/core/free_space.py): a write is refused
            # at its open while the volume has no more than that, before anything is staged or stored. One that runs
            # it down while its bytes arrive is stopped then (the streaming writer's guard), and at its finish.
            from app.core import free_space
            _short = free_space.short_of(0)
            if _short is not None:
                safe_event('upload.rejected.disk-floor', bytes=_short.free, limit=_short.floor)
                self._set_pending_status("upload rejected: " + free_space.refusal_text(_short))
                return paramiko.SFTP_FAILURE

            # Same-name lock + in-flight marker, for EVERYONE (the no-clobber check above runs only
            # for a principal lacking DELETE; a concurrent upload of the SAME final name must be
            # refused whether or not the caller may overwrite). place() claims a Redis SET-NX lock
            # keyed by (vault, folder, name) and publishes the marker; a live second upload of that
            # name is refused, naming the holder. SFTP serves only Standard vaults, so this is
            # always the standard filename-key path. Best-effort: with Redis down it SKIPs (returns
            # no marker key) and the upload proceeds (fail open) -- an outage never blocks uploads.
            _marker_outcome, _marker_token = upload_marker.place(vault_id, folder_id, filename, user.id)
            if isinstance(_marker_outcome, str):
                self._set_pending_status(
                    "'%s' is currently being uploaded by %s"
                    % (filename, self._resolve_member_name(db, _marker_outcome, user, vault_id)))
                return paramiko.SFTP_PERMISSION_DENIED
            _upload_marker_ref = ((vault_id, folder_id, filename, _marker_token)
                                  if _marker_outcome is None else None)

        # Streaming upload (the default; SFTP_STREAMING_UPLOAD=false turns it off): encrypt + persist
        # records as they
        # arrive, so the plaintext is never staged whole to the .sftp_tmp tmpfs. All the open()-time
        # authorization above (no-clobber + write permission) already ran and applies unchanged; the
        # close-time re-authorization is the SAME _authorize_upload_persist the buffered path uses.
        if settings.sftp_streaming_upload:
            handle = VaultSFTPHandle(flags=os.O_WRONLY)
            handle.max_bytes = _eff_max
            handle.size_words = _size_words
            handle._interface = self
            handle._sftp_server = getattr(self, "_sftp_server", None)
            handle.upload_marker_ref = _upload_marker_ref
            # Clamp the reorder window to the in-process memory ceiling, so no client write pattern
            # can grow the writer's buffer past the documented bound (full records flush to storage
            # synchronously, so the contiguous path is already back-pressured; this bounds the
            # out-of-order gap buffer). The ceiling covers the reorder window + one record + framing.
            _ceiling_bytes = max(1, settings.sftp_transfer_buffer_mb) * 1024 * 1024
            _reorder_bytes = min(max(0, settings.sftp_streaming_reorder_mb) * 1024 * 1024,
                                 max(0, _ceiling_bytes - _StreamingUpload.RECORD_SIZE))
            try:
                handle.stream = _StreamingUpload(
                    handle=handle, interface=self, vault_id=vault_id, folder_id=folder_id,
                    filename=filename, can_overwrite=can_overwrite, max_bytes=_eff_max,
                    reorder_bytes=_reorder_bytes, size_words=_size_words,
                )
            except Exception as e:  # noqa: BLE001 -- no handle will close, so free the lock now
                safe_event('upload.stream-open.failed', e)
                if _upload_marker_ref:
                    upload_marker.remove(*_upload_marker_ref)
                return paramiko.SFTP_FAILURE
            _write_progress.watch(handle)
            return handle

        # Buffer the plaintext to a temp file; encrypt + persist at close().
        try:
            _SFTP_TMP_DIR.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix="up_", dir=str(_SFTP_TMP_DIR))
            os.close(fd)
            wf = open(tmp_path, "wb")
        except Exception as e:  # noqa: BLE001
            safe_event('upload.buffer-open.failed', e)
            if _upload_marker_ref:
                upload_marker.remove(*_upload_marker_ref)  # no handle to close -> free the lock now
            return paramiko.SFTP_FAILURE

        handle = VaultSFTPHandle(flags=os.O_WRONLY)
        handle.writepath = tmp_path
        handle.writefile = wf
        handle._write_out = durable_write.WriteOut(wf)
        # Bound the buffered plaintext in-stream at the configured per-file max, so the write
        # can't fill the shared .sftp_tmp volume before the close-time size check runs.
        handle.max_bytes = _eff_max
        handle.size_words = _size_words
        # Let an in-stream refusal (over-limit / staging-full) carry a descriptive status instead of
        # paramiko's bare "Failure". _sftp_server is the protocol handler, wired by _MessageSFTPServer.
        handle._interface = self
        handle._sftp_server = getattr(self, "_sftp_server", None)
        handle.upload_marker_ref = _upload_marker_ref
        handle.finalizer = self._make_upload_finalizer(
            vault_id, folder_id, filename, can_overwrite
        )
        _write_progress.watch(handle)
        return handle

    def _authorize_upload_persist(self, db, vault_id, folder_id, size, *, persisting=False):
        """Persist-time re-authorization shared by the buffered and streaming SFTP upload paths.

        Runs EVERY TOCTOU gate that must still hold at close — an account locked/deactivated or a
        session revoked mid-transfer, a temp-credential scope narrowed off the destination folder, a
        vault password added/rotated, the vault size limit, and the deployment plan ceiling — against a
        FRESH session. Returns ``(user, vault, vault_service)`` when the write may land, or ``None``
        (having logged the specific reason) when it must be dropped. `get_vault` can itself raise on a
        membership/scope loss; that is caught and mapped to a drop so both callers see one contract
        (a None means "do not persist").

        ``persisting``: this transaction goes on to write the file's row (finalize_streaming_upload),
        so the deployment's storage turn is taken before the vault's row is locked, the order every
        finish takes them in (VaultService.take_storage_turn)."""
        user = self._load_principal(db)
        if user is None or not self._check_session_valid():
            safe_event('upload.aborted.principal-invalid')
            return None
        vault_service = VaultService(db, PermissionService(db))
        try:
            vault = vault_service.get_vault(vault_id, user, require_password=False)
        except Exception as e:  # noqa: BLE001 - a membership/scope loss between open() and close()
            safe_event('upload.aborted.reauthz-failed', e)
            return None
        # Re-check WRITE at persist time, not just membership/READ (get_vault above): a member
        # downgraded write->read between stream-start and close must drop the upload. Shared, so this
        # hardens the buffered path AND the large-streaming case, where the stream-start WRITE check
        # (upload_file_streaming's require_vault_permission) fires at the FIRST record, early.
        from app.core.models import VaultPermissionEnum
        if not vault_service.permission_service.can_access_vault(user, vault_id, VaultPermissionEnum.WRITE):
            safe_event('upload.aborted.write-denied')
            return None
        if not self._scope_ok_folder(db, user, vault_id, folder_id):
            safe_event('upload.aborted.folder-out-of-scope')
            return None
        if vault.password_hash is not None and not self._vault_password_proven(user, vault):
            safe_event('upload.aborted.password-proof-invalid')
            return None
        # Lock the vault row for the quota check + the File-row insert that follows in this SAME
        # persist transaction (finalize_streaming_upload runs on this db). The web upload path locks
        # the row before its per-vault size check; the SFTP persist read it UNLOCKED, so two
        # concurrent streamed uploads could both pass the check and jointly overshoot size_limit --
        # and with the tmpfs clamp gone on the streaming path the overshoot per upload is now the
        # per-file ceiling, not ~512 MB. FOR NO KEY UPDATE (with_for_update(key_share=True)), never
        # FOR UPDATE: it is mutually exclusive between two persists yet COMPATIBLE with the KEY SHARE
        # the audit insert's users-row FK takes, so it cannot deadlock that insert (the per-user-cap
        # lesson). populate_existing() refreshes the get_vault instance with the locked committed
        # total. The engine lock_timeout bounds the wait: a timeout raises OperationalError -> a clean
        # drop (the caller discards the blob and removes the marker), never an unbounded hold. No DB
        # transaction spans the byte stream -- this lock lives only in the close-time persist txn.
        from sqlalchemy.exc import OperationalError as _OperationalError
        from app.core.models import Vault as _Vault
        try:
            if persisting:
                vault_service.take_storage_turn(owner_of=vault)
            locked_vault = (db.query(_Vault).filter(_Vault.id == vault_id)
                            .populate_existing().with_for_update(key_share=True).first())
        except _OperationalError:
            db.rollback()
            safe_event('upload.rejected.vault-lock-timeout', vault=vault_id, bytes=size)
            return None
        if locked_vault is None:
            safe_event('upload.aborted.reauthz-failed', 'vault vanished before persist')
            return None
        vault = locked_vault
        if vault.size_limit and (vault.total_size_bytes or 0) + size > vault.size_limit:
            safe_event('upload.rejected.vault-limit', vault=vault.id, bytes=size, limit=vault.size_limit)
            return None
        # The vault owner's file size and storage limit (app/core/account_limits.py), whoever writes: asked again here
        # as the file lands, so a limit lowered while it was written holds; finalize asks them once more.
        owner_refusal = _owner_limit_refusal(db, vault, user, size, vault_service, persisting=persisting)
        if owner_refusal is not None:
            safe_event('upload.rejected.owner-limit', vault=vault.id, bytes=size)
            self._set_pending_status("upload rejected: " + owner_refusal)
            return None
        from app.services.vault_service import would_exceed_deployment_storage
        exceeds, _used, _cap = would_exceed_deployment_storage(db, size)
        if exceeds:
            safe_event('upload.rejected.plan-limit', bytes=size)
            return None
        return user, vault, vault_service

    def _make_upload_finalizer(self, vault_id, folder_id, filename, can_overwrite):
        """Build the close-time callback that pushes a buffered plaintext file
        through the canonical (web-identical) encryption pipeline and creates the
        File row + vault stats."""
        interface = self

        def _finalize(tmp_path: str):
            # The plaintext is fully buffered, so validate size UP FRONT — before
            # writing any encrypted blob or deleting the existing file. An SFTP
            # close can't report failure to the client, so the contract here is:
            # a rejected upload must leave NO orphan blob AND must NOT destroy the
            # file it was meant to replace (no silent data loss).
            try:
                buffered_size = os.path.getsize(tmp_path)
            except OSError:
                buffered_size = 0
            max_bytes = settings.max_file_size_mb * 1024 * 1024
            if max_bytes and buffered_size > max_bytes:
                safe_event('upload.rejected.too-large',
                            bytes=buffered_size, limit=max_bytes)
                return

            # Refused up front, before any blob is written, by the same checks the insert must
            # pass. The vault row this takes is unlocked when the session ends: the file is then
            # encrypted, written and synced to the disk with no lock held, and authorized again,
            # under the lock, for the insert -- the streaming path's order. Writing a large file
            # out to the disk under the lock would hold every other upload to this vault.
            with get_db_context() as db:
                authz = interface._authorize_upload_persist(db, vault_id, folder_id, buffered_size)
                if authz is None:
                    return
                user, _vault, vault_service = authz

                mime_type, _ = mimetypes.guess_type(filename)
                file_info, stream_ctx = vault_service.upload_file_streaming(
                    vault_id=vault_id,
                    file_name=filename,
                    user=user,
                    folder_id=folder_id,
                    mime_type=mime_type,
                )

            # Until the row commits, the blob is this function's to remove: the streaming context
            # unlinks it only on an error inside its block, and a refusal or a failure after the
            # block would otherwise strand an encrypted blob with no File row.
            committed = False
            try:
                with stream_ctx as ctx:
                    with open(tmp_path, "rb") as tf:
                        while True:
                            buf = tf.read(1024 * 1024)
                            if not buf:
                                break
                            ctx.write_chunk(buf)
                    checksum = ctx.get_checksum()
                    total_size = ctx.get_total_size()

                with get_db_context() as db:
                    authz = interface._authorize_upload_persist(db, vault_id, folder_id, total_size,
                                                                 persisting=True)
                    if authz is None:
                        return
                    user, vault, vault_service = authz
                    # file_info's vault ORM came from the closed session above; re-bind it to this
                    # one for finalize's same-name replacement + ZK check.
                    file_info['vault'] = vault
                    # ATOMIC OVERWRITE: replace-on-clash is done inside finalize, in the
                    # SAME transaction as the new insert (old same-name row deleted before
                    # the new one commits) — so a failed/oversize upload never destroys the
                    # existing file, and the two never coexist under the name unique index.
                    # Still gated by file.delete (no silent capability bypass), as it is now: the
                    # right may have been taken away since the open. When the principal can't
                    # overwrite, replace_same_name=False and a clash that slipped past the open()
                    # no-clobber check fails the put (DuplicateName).
                    try:
                        new_file = vault_service.finalize_streaming_upload(
                            file_info=file_info, total_size=total_size, checksum=checksum,
                            replace_same_name=can_overwrite and interface._may_replace_files(
                                vault_service, user, vault_id))
                    except DuplicateNameError:
                        interface._audit_kept_the_old_file(db, user, vault_id, filename)
                        raise
                    committed = True
                    interface._audit(user, "file_upload", str(new_file.id),
                                     {"vault_id": str(vault_id), "file_name": filename, "via": "sftp",
                                      **made_way(new_file.replaced)})
                    safe_event('upload.stored',
                                file=new_file.id, vault=vault_id, bytes=total_size)
            finally:
                if not committed:
                    try:
                        with get_db_context() as db:
                            VaultService(db, PermissionService(db)).remove_unrecorded(file_info)
                    except Exception as e:  # noqa: BLE001
                        safe_event('upload.leftover.kept', e)

        return _finalize

    # -- remove / rename ----------------------------------------------------
    def remove(self, path: str):
        if not self._check_session_valid():
            return paramiko.SFTP_PERMISSION_DENIED
        segments = self._segments(self._normalize_path(path))
        if len(segments) < 2:
            return paramiko.SFTP_PERMISSION_DENIED

        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))
            vault = self._resolve_vault(vault_service, user, segments[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE
            if not self._has_cap(user, vault.id, "file.delete"):
                return paramiko.SFTP_PERMISSION_DENIED
            try:
                folder_id = self._resolve_folder(db, vault.id, segments[1:-1])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE
            f = self._resolve_file(db, vault.id, folder_id, segments[-1])
            if f is None:
                return paramiko.SFTP_NO_SUCH_FILE
            # A scoped credential may delete only an in-scope file; else it reads as non-existent.
            if not self._scope_ok_file(db, user, vault.id, f.id):
                return paramiko.SFTP_NO_SUCH_FILE
            fid = f.id
            try:
                vault_service.delete_file(fid, user, still_in=lambda now: now == folder_id)
            except PermissionDeniedError:
                return paramiko.SFTP_PERMISSION_DENIED
            except VaultFileNotFoundError:
                return paramiko.SFTP_NO_SUCH_FILE
            except Exception as e:  # noqa: BLE001
                safe_event('remove.failed', e, file=fid, vault=vault.id)
                return paramiko.SFTP_FAILURE
            self._audit(user, "file_delete", str(fid),
                        {"vault_id": str(vault.id), "via": "sftp"})
            self._count_deleted(db, user, vault.id)
            return paramiko.SFTP_OK

    @staticmethod
    def _count_deleted(db, user, vault_id, files: int = 1) -> None:
        """Feed the bulk-deletion warning. Best-effort: it must never fail what was done."""
        try:
            from app.services.security_monitor import get_security_monitor
            get_security_monitor(db).record_file_deletion(str(user.id), str(vault_id), file_count=files)
        except Exception:  # noqa: BLE001
            pass

    def posix_rename(self, oldpath: str, newpath: str):
        """posix-rename@openssh.com: a file takes the place of the one that has the new name, in one
        transaction, so the name always has a file behind it. A client that is not offered this removes
        the old file first and then renames, and loses it when the rename does not come to an end."""
        return self.rename(oldpath, newpath, replacing=True)

    def rename(self, oldpath: str, newpath: str, replacing: bool = False):
        if not self._check_session_valid():
            return paramiko.SFTP_PERMISSION_DENIED
        old_seg = self._segments(self._normalize_path(oldpath))
        new_seg = self._segments(self._normalize_path(newpath))
        if len(old_seg) < 2 or len(new_seg) < 2:
            return paramiko.SFTP_PERMISSION_DENIED
        # Only in-place rename is supported (same vault + same parent folder);
        # moving across folders/vaults is not a VaultService.rename operation.
        if old_seg[0] != new_seg[0] or old_seg[:-1] != new_seg[:-1]:
            return paramiko.SFTP_OP_UNSUPPORTED

        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))
            vault = self._resolve_vault(vault_service, user, old_seg[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE
            if not self._has_cap(user, vault.id, "file.rename"):
                return paramiko.SFTP_PERMISSION_DENIED
            try:
                folder_id = self._resolve_folder(db, vault.id, old_seg[1:-1])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE
            f = self._resolve_file(db, vault.id, folder_id, old_seg[-1])
            target_id = f.id if f is not None else None
            if target_id is None:
                # Maybe it's a folder being renamed.
                folder_name = name_as_kept(db, vault.id, folder_id, old_seg[-1])
                folder = db.query(Folder).filter(
                    Folder.vault_id == vault.id,
                    Folder.parent_folder_id == folder_id,
                    or_(Folder.name_bi == name_blind_index(vault.id, folder_name),
                        Folder.name == folder_name),
                ).first()
                if folder is None:
                    return paramiko.SFTP_NO_SUCH_FILE
                target_id = folder.id
            # A scoped credential may rename only an in-scope file/folder (rename is in-place — same
            # parent — so the item's own scope covers both source and destination); else non-existent.
            if not self._scope_ok_item(db, user, vault.id, target_id):
                return paramiko.SFTP_NO_SUCH_FILE
            new_name = name_as_kept(db, vault.id, folder_id, new_seg[-1])
            replaced_id = None
            if replacing and f is not None:
                # The file that has the name is deleted: as at a write over it, that needs the authority to
                # delete, and for a scoped credential the file must be within its scope.
                there = self._resolve_file(db, vault.id, folder_id, new_name)
                if there is not None and there.id == target_id:
                    return paramiko.SFTP_OK            # onto itself: nothing to do
                if there is not None:
                    if not (self._may_replace_files(vault_service, user, vault.id)
                            and self._scope_ok_file(db, user, vault.id, there.id)):
                        return paramiko.SFTP_PERMISSION_DENIED
                    replaced_id = there.id
            # Renaming a FILE enforces the admin file-type allowlist on the new name (SFTP serves
            # only standard vaults, so the extension is visible); folders have no file-type. Parity
            # with the web rename + the upload sinks.
            if f is not None:
                from app.core import settings_store
                from app.core import upload_policy as _up
                _sblob2 = settings_store.global_settings(db)
                if not _up.file_type_allowed(new_name, _up.parse_allowed_exts(_sblob2.get("allowed_file_types"))):
                    return paramiko.SFTP_PERMISSION_DENIED
            try:
                # vault_id pins the rename to the resolved vault (cross-vault guard).
                went = vault_service.rename_file(
                    target_id, new_name, user, vault_id=vault.id, replace_same_name=replaced_id is not None,
                    may_replace=frozenset({replaced_id})).get('replaced', ())
            except PermissionDeniedError:
                return paramiko.SFTP_PERMISSION_DENIED
            except (VaultFileNotFoundError, FileNotFoundError):
                return paramiko.SFTP_NO_SUCH_FILE
            except ValueError as refused:
                # A name the vault does not take, or one a file has already: said, not a bare "Failure".
                self._set_pending_status(str(refused))
                return paramiko.SFTP_FAILURE
            except Exception as e:  # noqa: BLE001
                safe_event('rename.failed', e, vault=vault.id)
                return paramiko.SFTP_FAILURE
            # Attribute the rename like every other SFTP mutation (download/upload/delete/mkdir/
            # rmdir) and the REST rename twin. Without it a temp credential holding file.rename
            # could rename in-scope items untracked over SFTP -- the contractor-facing surface the
            # audit trail exists to cover. Names are omitted, matching the sibling SFTP audits (the
            # logger redacts old_name/new_name from stored details anyway).
            self._audit(user, "file_rename" if f is not None else "folder_rename",
                        str(target_id), {"vault_id": str(vault.id), "via": "sftp", **made_way(went)})
            if went:
                # A file went, as it does when a program removes it and renames another onto its name: a program that
                # encrypts files in place does one or the other. A write over a file is not counted, here or on the web
                # where nobody named the file to replace: that is how a file is saved, and a folder kept in step would
                # warn at every run.
                self._count_deleted(db, user, vault.id)
            return paramiko.SFTP_OK

    # -- mkdir / rmdir ------------------------------------------------------
    def mkdir(self, path: str, attr: Optional[paramiko.SFTPAttributes] = None):
        if not self._check_session_valid():
            return paramiko.SFTP_PERMISSION_DENIED
        segments = self._segments(self._normalize_path(path))
        # Need a vault + at least one folder name; you can't mkdir a vault.
        if len(segments) < 2:
            return paramiko.SFTP_PERMISSION_DENIED

        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))
            vault = self._resolve_vault(vault_service, user, segments[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE
            if not self._has_cap(user, vault.id, "folder.create"):
                return paramiko.SFTP_PERMISSION_DENIED
            try:
                parent_id = self._resolve_folder(db, vault.id, segments[1:-1])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE
            # A scoped credential may create a folder only INSIDE an in-scope folder (not at the
            # vault root); an out-of-scope parent reads as non-existent.
            if not self._scope_ok_folder(db, user, vault.id, parent_id):
                return paramiko.SFTP_NO_SUCH_FILE
            try:
                new_folder = vault_service.create_folder(
                    vault_id=vault.id, name=segments[-1], user=user, parent_folder_id=parent_id
                )
            except PermissionDeniedError:
                return paramiko.SFTP_PERMISSION_DENIED
            except Exception as e:  # noqa: BLE001
                safe_event('mkdir.failed', e, vault=vault.id)
                return paramiko.SFTP_FAILURE
            # Audit by folder id, not the (now at-rest-encrypted) plaintext name.
            self._audit(user, "folder_create", str(getattr(new_folder, "id", "")),
                        {"vault_id": str(vault.id), "via": "sftp"})
            return paramiko.SFTP_OK

    def rmdir(self, path: str):
        if not self._check_session_valid():
            return paramiko.SFTP_PERMISSION_DENIED
        segments = self._segments(self._normalize_path(path))
        if len(segments) < 2:  # can't remove a vault over SFTP
            return paramiko.SFTP_PERMISSION_DENIED

        with get_db_context() as db:
            user = self._load_principal(db)
            if user is None:
                return paramiko.SFTP_PERMISSION_DENIED
            vault_service = VaultService(db, PermissionService(db))
            vault = self._resolve_vault(vault_service, user, segments[0])
            if vault is None:
                return paramiko.SFTP_NO_SUCH_FILE
            # rmdir recursively wipes every file in the subtree, so it needs DELETE authority
            # for FILES, not merely WRITE. The old gate (folder.delete cap + WRITE RBAC) let a
            # write-but-no-delete member — or a folder.delete-only temp cred WITHOUT file.delete
            # — destroy the owner's DELETE-protected files, because the per-file delete_file
            # check below was swallowed. Mirror the web delete_folder handler: require DELETE
            # RBAC + the file.delete cap UP FRONT, and never swallow a per-file PermissionDenied.
            if not (self._has_cap(user, vault.id, "folder.delete")
                    and self._has_cap(user, vault.id, "file.delete")):
                return paramiko.SFTP_PERMISSION_DENIED
            try:
                from app.core.models import VaultPermissionEnum
                vault_service.permission_service.require_vault_permission(
                    user, vault.id, VaultPermissionEnum.DELETE
                )
            except PermissionDeniedError:
                return paramiko.SFTP_PERMISSION_DENIED
            try:
                folder_id = self._resolve_folder(db, vault.id, segments[1:])
            except _PathNotFound:
                return paramiko.SFTP_NO_SUCH_FILE
            if folder_id is None:
                return paramiko.SFTP_PERMISSION_DENIED
            # A scoped credential may remove only an in-scope folder (its own subtree); an
            # out-of-scope folder reads as non-existent.
            if not self._scope_ok_folder(db, user, vault.id, folder_id):
                return paramiko.SFTP_NO_SUCH_FILE

            # Every file first, each deleted as a file delete is (bytes, row and the vault's
            # counters); the folders only when none is left -- mirrors the web delete_folder
            # handler. A file that cannot be deleted stops it and the folder is kept: removing it
            # anyway would take that file's row with it, and leave its bytes on disk and its size
            # in the vault's counters. Before each file it is asked again whether this connection still
            # stands: the session, device or credential may be ended, or the account locked, meanwhile.
            vault_id, person_id, username = vault.id, user.id, user.username
            try:
                outcome = vault_service.delete_folder_tree(
                    vault_id, folder_id, user,
                    still_allowed=lambda: self._check_session_valid() and self._load_principal(db) is not None)
            except PermissionDeniedError:
                db.rollback()
                return paramiko.SFTP_PERMISSION_DENIED
            except FolderNotFoundError:
                db.rollback()
                return paramiko.SFTP_NO_SUCH_FILE
            except Exception as e:  # noqa: BLE001
                db.rollback()
                safe_event('rmdir.failed', e, vault=vault_id)
                return paramiko.SFTP_FAILURE
            # Feed the whole subtree to the bulk-deletion detector as ONE record (SFTP rmdir is a
            # high-throughput deletion vector), also when it stopped part way. Best-effort:
            # monitoring must never fail the rmdir.
            if outcome.deleted:
                try:
                    from app.services.security_monitor import get_security_monitor
                    get_security_monitor(db).record_file_deletion(
                        str(person_id), str(vault_id), file_count=outcome.deleted)
                except Exception:
                    pass
            if not outcome.folder_deleted:
                safe_event('rmdir.incomplete', vault=vault_id, removed=outcome.deleted)
                self._audit(user, "folder_delete", str(folder_id),
                            {"vault_id": str(vault_id), "via": "sftp",
                             "files_deleted": outcome.deleted, "files_left": outcome.left},
                            status="failure", began_as=(person_id, username))
                return paramiko.SFTP_PERMISSION_DENIED if outcome.refused else paramiko.SFTP_FAILURE
            self._audit(user, "folder_delete", str(folder_id),
                        {"vault_id": str(vault_id), "via": "sftp"}, began_as=(person_id, username))
            return paramiko.SFTP_OK

    def chattr(self, path: str, attr: paramiko.SFTPAttributes):
        # No mutable POSIX attributes in the vault model.
        return paramiko.SFTP_OP_UNSUPPORTED

    # -- audit --------------------------------------------------------------
    def _audit(self, user, action: str, resource_id: str, details: dict, status: str = "success", began_as=None):
        """``began_as``: the account's id and name as work that may take long began. When the account was deleted
        meanwhile, the record names it by that name; one that named the account itself would be lost."""
        try:
            with get_db_context() as db:
                who = {"user": user}
                if began_as is not None and db.query(User.id).filter(User.id == began_as[0]).first() is None:
                    who = {"username": began_as[1], "names_account": True}
                AuditLogger(db).log_action(
                    action=action,
                    status=status,
                    **who,
                    resource_type=("folder" if "folder" in action else "file"),
                    resource_id=resource_id,
                    details=details,
                    ip_address=getattr(self.server, "client_address", None),
                )
        except Exception:  # noqa: BLE001
            pass  # auditing must never break the operation


# --- SSH-key auth throttle (per source IP + username) ----------------------
# SSH public-key auth is not password-guessable (you can't brute-force a private key), so
# unlike check_auth_password it had NO throttle. The real risks it leaves open are a flood of
# key offers (CPU/connection exhaustion) and authorized-key / username enumeration. We bound
# both with a sliding window over key OFFERS keyed by (source IP, username), cleared on a
# successful auth so a healthy (frequently reconnecting) client never accumulates. Keying on
# (ip, username) — not ip alone — means many users behind one NAT/bastion/CGNAT egress IP don't
# share a single counter (which would false-positive-lock unrelated clients), and a success
# only clears that principal's budget. It rides the rate-limiter's circuit breaker and fails
# CLOSED to a durable DB fallback on a Redis outage (a successful auth clears both counters), so
# the bound survives an outage without locking out a healthy client — the account lockout +
# is_active/is_locked checks stay the primary controls; this is a DoS/enumeration bound, not a
# credential control.
def _sftp_key_subject(ip: str, username: str) -> str:
    """The key-offer budget's subject: the address's throttle subject (an IPv6 address grouped to its
    /64) and the keyed stand-in for the name (app/core/name_keys.py), never the name as typed. The durable
    fallback's row carries it as is; the cache key adds a prefix."""
    from app.core.addresses import throttle_subject
    from app.core.name_keys import name_key
    return f"{throttle_subject(ip)}:{name_key(username)}"


def _sftp_key_id(ip: str, username: str) -> str:
    return f"sftp_pk:{_sftp_key_subject(ip, username)}"


def _sftp_key_throttled(ip: str, username: str) -> bool:
    """True if (ip, username) has exceeded its SSH-key offer budget in the current window.

    Fails CLOSED to a durable DB fallback on a Redis outage (mirroring the password login throttle
    in AuthService): a Redis outage must not silently lift the flood / username-enumeration bound on
    key offers, which is exactly what returning "not throttled" here used to do."""
    from app.core.rate_limiter import rate_limiter, RateLimiterUnavailable
    from app.core import rate_limit_settings
    # Resolved through the rate-limit registry so an admin override applies (bounded + fail-safe to the
    # deployment default); the SFTP key throttle shares the login window.
    limit = rate_limit_settings.effective("rate_limit_sftp_key_attempts")
    window = rate_limit_settings.effective("rate_limit_login_window_seconds")
    try:
        allowed, _, _ = rate_limiter.check_rate_limit(
            _sftp_key_id(ip, username), limit, window, fail_open=False,
        )
        return not allowed
    except RateLimiterUnavailable:
        # Redis down / breaker open -> the same durable DB throttle the password path uses.
        allowed, _ = AuthService._db_throttle_hit(_sftp_key_subject(ip, username), "sftp_pk", limit, window)
        return not allowed
    except Exception:
        # Any other unexpected error: fail CLOSED (treat as throttled) rather than lift the bound.
        return True


class _MessageSFTPServer(paramiko.SFTPServer):
    """paramiko SFTP protocol handler that can attach a human-readable description to a status.

    A handle method (e.g. VaultSFTPHandle.write) returns a bare int status code, which paramiko
    turns into its default word for that code ("Failure"). When an upload is refused in-stream for a
    reason the operator can act on (over the SFTP size limit, or a full staging buffer), the handle
    records a description via _set_status_desc; this override sends it in place of the default. Only
    small methods are overridden (_send_status and _send_packet, and _process and finish_subsystem,
    which each wrap paramiko's own whole), so it is robust across paramiko point releases.

    Paramiko processes one request at a time per connection, so a description set inside a handle
    method is consumed by exactly the status that method's return produces; it is cleared on every
    send so it can never attach to an unrelated status.

    Each request, and the cleanup when the session ends, runs judged by ADMIN_ALLOWED_NETWORKS /
    ADMIN_ALLOWED_HOSTS as in force then, by the address the connection came from, as the web address
    judges each request: from outside no administrator power applies to it, to any account it reads
    (app/core/admin_access.py, judged_as).
    """

    def __init__(self, channel, name, server, sftp_si=SFTPServerInterface, *largs, **kwargs):
        super().__init__(channel, name, server, sftp_si, *largs, **kwargs)
        self._pending_status_desc = None
        # Give the request handler (self.server is the SFTPServerInterface) a back-reference so
        # open() can wire each upload handle to this protocol handler.
        try:
            self.server._sftp_server = self
        except Exception:  # noqa: BLE001 - never let wiring break a connection
            pass

    def _send_status(self, request_number, code, desc=None):
        pending = self._pending_status_desc
        self._pending_status_desc = None
        if desc is None and pending:
            desc = pending
        return super()._send_status(request_number, code, desc)

    def _send_packet(self, t, packet):
        """Paramiko answers posix-rename@openssh.com but does not say so when the session opens, and a client
        that is not told removes the old file before it renames the new one onto its name (see posix_rename)."""
        if t == CMD_VERSION:
            packet.add_string("posix-rename@openssh.com")
            packet.add_string("1")
        return super()._send_packet(t, packet)

    def _peer(self):
        """The address the connection came from (SFTPServer.live_address), or None."""
        server = getattr(self.server, "server", None)
        return getattr(server, "live_address", getattr(server, "client_address", None))

    def _process(self, *args, **kwargs):
        with admin_access.judged_as(self._peer()):
            return super()._process(*args, **kwargs)

    def finish_subsystem(self, *args, **kwargs):
        with admin_access.judged_as(self._peer()):
            return super().finish_subsystem(*args, **kwargs)


def _sftp_key_clear(ip: str, username: str) -> None:
    """Reset this principal's key-offer counter after a successful key auth -- BOTH the Redis counter
    and the durable DB-fallback row -- so a healthy (frequently reconnecting, multi-key) client never
    trips the throttle, including while Redis is down and the DB fallback is doing the counting."""
    try:
        from app.core.database import redis_client
        from app.core import redis_guard
        # Behind the read-through guard: while Redis looks down the delete is skipped rather than
        # stalling the loop. Skipping is fail-closed here -- the counter is simply not cleared, so a
        # client keeps its offer count (the DB fallback below still clears the durable row).
        redis_guard.best_effort(
            "_sftp_key_clear",
            lambda: redis_client.delete(f"rate_limit:{_sftp_key_id(ip, username)}"))
    except Exception:
        pass
    # The Redis-outage fallback (_sftp_key_throttled) counts offers in a durable RateLimitRecord row;
    # clear it on success too, or a legitimate client that keeps authenticating would accumulate offers
    # it never resets and eventually lock itself out mid-window. Best-effort, own short-lived session.
    try:
        from app.core.database import get_db_context
        from app.core.models import RateLimitRecord
        with get_db_context() as db:
            db.query(RateLimitRecord).filter(
                RateLimitRecord.identifier == _sftp_key_subject(ip, username),
                RateLimitRecord.action == "sftp_pk",
            ).delete(synchronize_session=False)
    except Exception:
        pass


# How many channels one connection may have open: as many as OpenSSH's own server allows (MaxSessions). A program that
# shares one connection (OpenSSH's ControlMaster) opens another one for more.
CHANNELS_MAX = 10


class SFTPServer(paramiko.ServerInterface):
    """
    Custom SSH server interface for authentication.
    """

    # How many the connection has open now; handle_sftp_client says, once there is a connection.
    open_channels = staticmethod(lambda: 0)

    def __init__(self, client_address: str):
        # The address itself, for the rule on where the administration may be used from, and what of it may be
        # written down: nothing in a vault that keeps no addresses (app/core/addresses.py), where a count by place
        # reads the address from this connection's threads (_Transport.run).
        from app.core.addresses import address_for_record
        self.live_address = client_address
        self.client_address = address_for_record(client_address)
        self.user: Optional[User] = None
        self.user_id: Optional[uuid.UUID] = None
        self.session_token: Optional[str] = None
        self._key_id: Optional[uuid.UUID] = None  # matched UserSSHKey id (key auth)

    def check_auth_password(self, username: str, password: str) -> int:
        """
        Authenticate user with username and password.
        Supports both regular users and temporary credentials. Nobody, on a personal deployment, which offers no
        SFTP (app/core/deployment_profile.py; its server does not start there either).
        """
        from app.core import deployment_profile
        if deployment_profile.sftp_closed():
            return paramiko.AUTH_FAILED
        # The password's check takes 64 MiB: its turn (app/core/hash_slots.py, shared with the web server) is taken
        # before a database connection, so a sign-in waiting for one holds none. One that gets no turn within the
        # wait is refused, uncounted: nothing was checked.
        try:
            held = hash_slots.turn()
            held.__enter__()
        except hash_slots.Busy:
            # No turn for its password hash came within the wait.
            safe_event('auth.password.busy')
            return paramiko.AUTH_FAILED
        try:
            with get_db_context() as db:
                auth_service = AuthService(db)
                audit_logger = AuditLogger(db)

                try:
                    # A temporary administrator's drawn name signs in at the administration on demand only, which
                    # SFTP never is (app/core/run_admins.py): refused as a wrong password is, in any case of its
                    # letters, before any account is looked up or its password checked.
                    if run_admins.drawn_in_any_case(username):
                        raise InvalidCredentialsError(run_admins.NAME_REFUSED_HERE)
                    # Check if this is a temporary credential (starts with "temp_")
                    if username.startswith("temp_"):
                        # Authenticate as temporary credential
                        user, session_token = auth_service.authenticate_temporary_credential(
                            temp_username=username,
                            credential=password,
                            ip_address=self.client_address
                        )

                        self.user = user

                        self.user._via_sftp = True  # a secure room's vaults: never over SFTP
                        self.user_id = user.id  # capture while the session is open
                        self.session_token = session_token
                        self._key_id = None

                        audit_logger.log_login_success(
                            user, self.client_address, is_temporary=True
                        )

                        return paramiko.AUTH_SUCCESSFUL
                    else:
                        # Regular user authentication
                        user, session_token = auth_service.authenticate_user(
                            username, password, self.client_address, channel=SFTP_CHANNEL
                        )

                        # Per-account SFTP gate: the user may disable SFTP entirely,
                        # or disable password SFTP (key-only); and the org may require
                        # a temp credential for SFTP for this user's group(s).
                        # authenticate_user already created a session, so revoke it.
                        # A policy that cannot be checked refuses the sign-in too.
                        deny = None
                        from app.core import rooms
                        if not rooms.sftp_open_to(user):
                            deny = "SFTP disabled for this account"
                        elif not user.sftp_password_auth:
                            deny = "SFTP password auth disabled (use an SSH key)"
                        else:
                            try:
                                if _user_requires_temp_cred_for_sftp(db, user, fail_closed=True):
                                    deny = "SFTP requires a temporary credential for this account"
                            except _PolicyUnreadable:
                                deny = "SFTP sign-in policy could not be checked"
                        if deny is not None:
                            db.query(ActiveSession).filter(
                                ActiveSession.session_token == hash_session_token(session_token)
                            ).update({"is_active": False})
                            db.commit()
                            audit_logger.log_login_failure(username, self.client_address, deny,
                                                           account=user)
                            return paramiko.AUTH_FAILED

                        self.user = user

                        self.user._via_sftp = True  # a secure room's vaults: never over SFTP
                        self.user_id = user.id  # capture while the session is open
                        self.session_token = session_token
                        # A key the client offered before this made nothing (the library asks about a key
                        # before any signature, and that sets _key_id): the connection is the password's,
                        # and is judged as one at every operation.
                        self._key_id = None

                        audit_logger.log_login_success(
                            user, self.client_address, is_temporary=False
                        )

                        return paramiko.AUTH_SUCCESSFUL

                except SignInThroughProviderError as due:
                    # The password was right; the account signs in through its identity provider only until it
                    # has signed in there again. No session was made. The protocol carries no sentence to the
                    # person here: the record says why, in the vault's own fixed words, and the vault told
                    # them when the rule took hold.
                    from app.services.sign_in import PROVIDER_DUE_REASON
                    audit_logger.log_login_failure(username, self.client_address, PROVIDER_DUE_REASON,
                                                   account=due.account)
                    return paramiko.AUTH_FAILED

                except Exception as e:
                    # The exception CLASS, not its text. This lands in the audit row's reason and
                    # error_message, so a driver message carrying a query fragment or a value from
                    # the row it choked on would persist in the database -- the same hazard the
                    # operational log rule addresses, one table over. The class is what an
                    # investigator can act on.
                    audit_logger.log_login_failure(
                        username, self.client_address, type(e).__name__
                    )
                    return paramiko.AUTH_FAILED

        except Exception:
            return paramiko.AUTH_FAILED
        finally:
            held.__exit__(None, None, None)

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        """SSH public-key authentication.

        The key authenticates the USER; vault access then flows from the user's
        membership/scope, exactly like password auth. We only VALIDATE here and
        remember the principal — the ActiveSession is created post-auth in
        handle_sftp_client, because paramiko also calls this in a no-signature
        'query' phase, and a session must not exist until the signature is verified
        (a real channel opens). Temp credentials do not use keys. Nobody, on a personal deployment. No temporary
        administrator (app/core/run_admins.py): its drawn name, in any case of its letters, is refused before anything
        is looked up or counted, and an account of a run whatever its name, since this sign-in asks no may_sign_in.
        """
        from app.core import deployment_profile
        if deployment_profile.sftp_closed() or username.startswith("temp_") or run_admins.drawn_in_any_case(username):
            return paramiko.AUTH_FAILED
        # Per-(IP, username) throttle: bound a flood of key offers / key-and-username
        # enumeration. Each offer counts; a successful auth clears this principal's counter
        # (below) so a healthy client never trips it. Fails CLOSED to a durable DB fallback on a
        # Redis outage. The name folded as the lookup below folds it (its letters A to Z made small): a key signs
        # in by a username in any case, as a password does, and the cases of one name are one budget.
        from app.core.username_identity import folded
        offered_as = folded(username)
        if _sftp_key_throttled(self.client_address, offered_as):
            return paramiko.AUTH_FAILED
        try:
            offered_b64 = key.get_base64()
            with get_db_context() as db:
                from app.services.auth_service import account_locked
                from app.core import sign_in_lockout
                from app.core.username_identity import find_user_by_username
                # The account the password sign-in would find (app/core/username_identity.py): the username in
                # any case, the exact one first; two that differ only in case and neither typed exactly, none.
                user = find_user_by_username(db, username)
                from app.core import rooms
                if (user is None or not user.is_active or account_locked(user) or not rooms.sftp_open_to(user)
                        or run_admins.is_one(user)):
                    return paramiko.AUTH_FAILED
                # A key sign-in follows the same automatic locks as a password: refused from an
                # address its failures paused, and from everywhere when the account-wide lock holds.
                # A rejected key is not counted, since a key cannot be guessed.
                if sign_in_lockout.lock_in_force(db, user.id, self.client_address) is not None:
                    return paramiko.AUTH_FAILED
                # Org policy: this user's group(s) may require a temp credential for
                # SFTP, which refuses SSH-key (and password) auth. A policy that cannot be
                # checked refuses the key too.
                try:
                    if _user_requires_temp_cred_for_sftp(db, user, fail_closed=True):
                        return paramiko.AUTH_FAILED
                except _PolicyUnreadable:
                    return paramiko.AUTH_FAILED
                # Single sign-on freshness: the keys of an account whose sign-in through its provider has lapsed,
                # or that the provider refused, wait for the next sign-in there.
                from app.services import sso_freshness
                if sso_freshness.lapsed(db, user.id) is not None:
                    return paramiko.AUTH_FAILED
                from app.core.models import UserSSHKey
                matched = None
                for k in db.query(UserSSHKey).filter(UserSSHKey.user_id == user.id).all():
                    parts = (k.public_key or "").split()
                    stored_b64 = parts[1] if len(parts) >= 2 else (parts[0] if parts else "")
                    if stored_b64 and stored_b64 == offered_b64:  # public blobs; plain compare
                        matched = k
                        break
                if matched is None:
                    return paramiko.AUTH_FAILED
                # Validated. Defer session creation + audit to post-auth.
                self.user = user
                self.user._via_sftp = True  # a secure room's vaults: never over SFTP
                self.user_id = user.id
                self._key_id = matched.id
                _sftp_key_clear(self.client_address, offered_as)  # healthy client — reset its counter
                return paramiko.AUTH_SUCCESSFUL
        except Exception:
            return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        """
        Check if a channel request is allowed.

        Key-authenticated logins create their ActiveSession HERE: this fires AFTER
        authentication (signature verified) and BEFORE the SFTP subsystem can issue
        any operation, which avoids both paramiko's no-signature publickey 'query'
        phase and a race with the subsystem handler reading session_token.
        """
        if kind != 'session':
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        if self.open_channels() >= CHANNELS_MAX:
            return paramiko.OPEN_FAILED_RESOURCE_SHORTAGE

        if self.session_token is None and self.user_id is not None:
            try:
                from datetime import datetime as _dt, timezone as _tz
                from app.services.auth_service import account_locked
                from app.core import sign_in_lockout
                with get_db_context() as db:
                    u = db.query(User).filter(User.id == self.user_id).first()
                    from app.core import rooms
                    if u is None or not u.is_active or account_locked(u) or not rooms.sftp_open_to(u):
                        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
                    if sign_in_lockout.lock_in_force(db, u.id, self.client_address) is not None:
                        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
                    from app.services import sso_freshness
                    if sso_freshness.lapsed(db, u.id) is not None:
                        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
                    self.session_token = AuthService(db).create_sftp_key_session(
                        u, self.client_address)
                    if self._key_id is not None:
                        from app.core.models import UserSSHKey
                        k = db.query(UserSSHKey).filter(UserSSHKey.id == self._key_id).first()
                        if k is not None:
                            k.last_used = _dt.now(_tz.utc)
                    AuditLogger(db).log_login_success(u, self.client_address, is_temporary=False)
                safe_event('session.key-auth.created', user=self.user_id)
            except Exception as e:  # noqa: BLE001
                safe_event('session.key-auth.failed', e)
                return paramiko.OPEN_FAILED_CONNECT_FAILED

        return paramiko.OPEN_SUCCEEDED

    def get_allowed_auths(self, username: str) -> str:
        """
        Return allowed authentication methods. Both are offered; the per-account
        sftp_enabled / sftp_password_auth flags and key matching are enforced in the
        check_auth_* methods. None on a personal deployment, which offers no SFTP.
        """
        from app.core import deployment_profile
        if deployment_profile.sftp_closed():
            return 'none'
        return 'password,publickey'


def listen_for_terminations():
    """
    Listen for session termination signals from Redis and close transports.

    Force-closing a live SFTP transport on lock/deactivate is a SECURITY control
    (immediate session revocation). Redis pub/sub connections die on a Redis
    restart/blip, and pubsub.listen() then raises and never resubscribes — which
    would silently disable revocation until the SFTP process is restarted. So we
    run the subscribe+listen inside a reconnect loop with a short backoff: a Redis
    outage degrades revocation only for the duration of the outage, then it
    self-heals.
    """
    while True:
        try:
            r = redis.Redis(
                host=settings.redis_host,
                port=settings.redis_port,
                db=settings.redis_db,
                password=settings.redis_password if settings.redis_password else None,
                decode_responses=True,
                # Match the shared client settings (app/core/database.py) so a HALF-OPEN socket — a Redis blip
                # that drops the TCP connection WITHOUT a clean close — is detected instead of blocking
                # forever, which would silently disable live SFTP revocation until the process restarts.
                # socket_keepalive + health_check_interval actively probe an idle pub/sub connection;
                # socket_timeout bounds every read (incl. the health-check PONG) and socket_connect_timeout
                # bounds reconnects.
                socket_connect_timeout=settings.redis_connect_timeout,
                socket_timeout=settings.redis_socket_timeout,
                socket_keepalive=True,
                health_check_interval=30,
                # With INTERNAL_TLS on, TLS with the server's certificate and name checked, as every other client.
                **cache_tls_args(),
            )
            pubsub = r.pubsub()
            pubsub.subscribe('session_terminations')

            safe_event('termination-listener.listening')

            while True:
                # Bounded poll, never an unbounded listen(): returns None on an idle tick, so
                # health_check_interval can fire a PING and surface a dead/half-open socket promptly
                # (raising into the reconnect loop below) instead of hanging.
                message = pubsub.get_message(timeout=1.0)
                if message is None:
                    continue
                if message.get('type') == 'message':
                    try:
                        data = json.loads(message['data'])
                        # The signal carries the token's stored hash, which the transports are keyed by.
                        session_hash = data.get('session_token')

                        if session_hash:
                            with transport_lock:
                                transport = active_transports.get(session_hash)
                                if transport:
                                    safe_event('session.terminating', session=session_hash[:8])
                                    transport.close()
                                    active_transports.pop(session_hash, None)
                                    safe_event('session.terminated.ok', session=session_hash[:8])
                                else:
                                    safe_event('session.terminate.not-found', session=session_hash[:8])
                    except Exception as e:
                        safe_event('termination-signal.failed', e)

        except Exception as e:
            # Connection lost / health-check failed (Redis restarted, or a half-open socket surfaced
            # by health_check_interval) — back off briefly, then reconnect + resubscribe so revocation
            # self-heals after the outage.
            safe_event('termination-listener.reconnecting', e)
            time.sleep(5)


def _sweep_sftp_tmp():
    """Delete orphaned plaintext upload buffers from a previous run.

    A BUFFERED SFTP upload (streaming off) stages the client's plaintext to .sftp_tmp/up_* before
    encrypting at close.
    A crash, kill, or dropped connection mid-transfer skips the finalizer's cleanup and
    leaves that plaintext on the persisted volume indefinitely. A freshly-started server has
    no in-flight uploads, so every up_* file here is an orphan — safe to remove. (The
    finalizer also cleans its own buffer on the normal/failure paths; this catches the rest.)"""
    try:
        if not _SFTP_TMP_DIR.exists():
            return
        removed = 0
        for f in _SFTP_TMP_DIR.glob("up_*"):
            try:
                f.unlink()
                removed += 1
            except OSError:
                pass
        if removed:
            # The directory is a deployment path; the COUNT is the operational fact.
            safe_event('tmp-sweep.completed', removed=removed)
    except Exception as e:  # noqa: BLE001 — best-effort housekeeping, never block startup
        safe_event('tmp-sweep.failed', e)


def server_host_key(host_key_path: Path):
    """The key this SFTP server serves: the one at ``host_key_path``, written first when there is none."""
    if not host_key_path.exists():
        # New install: generate a modern Ed25519 key, as the web server's start does (ensure_host_key: never over
        # a key another start put there first, and never at its path before it is synced). Where it is written is
        # a host path and stays out of the log. An existing deployment already has its key here and skips this
        # branch, so its fingerprint never changes on upgrade.
        safe_event('host-key.generating')
        ensure_host_key(host_key_path)
        if not host_key_path.exists():
            safe_event('host-key.unwritable')
            raise RuntimeError("no SFTP host key: none was there and none could be written")
    # Load whatever is present -- Ed25519 on new installs, RSA on ones that predate this -- as it is on the disk.
    return load_whole_host_key(str(host_key_path))


def start_sftp_server():
    """
    Start the SFTP server.
    """
    # The runtime first, before a setting is read or a thread started. Starting it installs the settings from the
    # environment, once per process, and the first code to open the database starts it: in a process whose runtime
    # was not started yet, that was one of the background threads below (the sign-in stand-ins, the panel's
    # settings, the recording levels, the version recorder), and the settings were put back under this function
    # while it read them, so whether the watchdog ran depended on which thread was quicker. Started here, it is
    # done before anything reads them; where the entry point already started it (bootstrap_entrypoint, in a
    # deployment), this returns at once.
    initialize_runtime(interactive=False)

    # This process serves SFTP only, so every audit row it writes, sign-ins included, is on the
    # SFTP channel.
    from app.core.request_context import set_process_default_channel
    set_process_default_channel("sftp")

    # Generate or load host key
    host_key = server_host_key(Path(settings.sftp_host_key_path))

    # Remove any plaintext upload buffers orphaned by a previous crash/kill (no uploads can
    # be in flight at startup, so all are stale).
    _sweep_sftp_tmp()

    # Start Redis termination listener in background
    termination_thread = threading.Thread(target=listen_for_terminations, daemon=True)
    termination_thread.start()
    safe_event('termination-listener.started')

    # The settings the panel manages, as the web process holds them: checked against .env here, then loaded
    # and kept fresh in the background, so the server never waits on the database to start listening
    # (app/core/settings_registry.py).
    from app.core import settings_registry
    settings_registry.start(load_now=False)
    # The recording levels the same way: brought within .env and read on a thread of their own; an audit
    # row written before that reads the policy itself (app/core/audit_privacy.py).
    from app.core import audit_privacy
    audit_privacy.start(load_now=False)
    # In a vault that keeps no addresses: the keys of the stand-ins its counts by place use, which the web process
    # makes (app/core/addresses.py).
    from app.core import addresses
    addresses.follow()
    # The stand-in hashes a sign-in checks for a name that is no account, one for each parameter set the stored
    # hashes hold, counted and made on a thread of their own; until then the hasher's own stand-in is used
    # (app/core/stand_in_hashes.py).
    from app.core import stand_in_hashes
    stand_in_hashes.prepare_in_background()

    # Which version this process runs, recorded in the database now and while it runs, on a thread of its
    # own, so the web app can tell whether every SFTP process runs its version (app/core/sftp_versions.py).
    from app.core.sftp_versions import Recorder
    version_recorder = Recorder()
    version_recorder.start()

    # This process's detection heartbeat, written to Redis hourly on a thread of its own. In one container with the
    # web server, that server's /health reads it (app/core/tripwire_heartbeat.py, imported with this module, so
    # starting it costs only its thread's start).
    heartbeat_beater = tripwire_heartbeat.start_sftp()

    # The write-progress watchdog (0 disables it). See _WriteProgressWatchdog.
    if settings.sftp_write_progress_timeout_seconds and settings.sftp_write_progress_timeout_seconds > 0:
        threading.Thread(target=_write_progress.run, daemon=True, name="sftp-write-progress").start()
        # Enrolled HERE, by whoever started it, and not by the thread's own first turn: a
        # watchdog that never gets going is then missed like one that stopped.
        _liveness.turning('write-progress')
        safe_event('write-progress-watchdog.started',
                   window_seconds=settings.sftp_write_progress_timeout_seconds,
                   floor_bytes=settings.sftp_write_progress_min_bytes)

    # How connections agree their session keys (app/sftp/kex_policy.py). Checked before the port is opened:
    # under pq-required a server that cannot offer the hybrid exchange would refuse every client with no
    # word why, so it does not start, and says what to set.
    from app.sftp import kex_policy
    try:
        only_hybrid = bool(kex_policy.disabled_kex(settings.sftp_kex_policy, _Transport))
    except kex_policy.HybridUnavailable as unavailable:
        safe_event('kex.policy.hybrid-required-unavailable')
        raise SystemExit(str(unavailable))
    if not kex_policy.hybrid_available(_Transport):
        safe_event('kex.policy.hybrid-unavailable')
    elif only_hybrid:
        safe_event('kex.policy.hybrid-only')
    else:
        safe_event('kex.policy.hybrid-first')

    # Create server socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((settings.sftp_host, settings.sftp_port))
    server_socket.listen(10)
    # accept() wakes this often with nothing to accept, so that the loop can say it is still
    # turning (see _Liveness). Only the LISTENING socket has the timeout: an accepted connection
    # does not inherit it.
    server_socket.settimeout(heartbeat.BEAT_SECONDS)

    safe_event('server.listening', port=settings.sftp_port)

    # Graceful shutdown: SIGTERM (docker stop / run_combined forwarding it) and SIGINT both
    # close the listening socket so accept() unblocks and the loop exits cleanly, instead of
    # the process being hard-killed. Handlers run only in the main thread, which is where
    # start_sftp_server() runs.
    _stop = threading.Event()

    def _shutdown(signum, _frame):
        safe_event('server.signal', signal=signum)
        _stop.set()
        try:
            server_socket.close()
        except Exception:  # noqa: BLE001
            pass

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    _liveness.turning('accept-loop')
    # It stops with the server: a process on its way out is not one to call healthy.
    threading.Thread(target=_liveness.run, args=(_stop,), daemon=True, name="sftp-heartbeat").start()

    while not _stop.is_set():
        _liveness.turning('accept-loop')
        try:
            client_socket, client_address = server_socket.accept()

            # Pre-auth admission: refuse the connection here -- before a thread or Transport exists --
            # when the total or per-IP ceiling is reached, so a no-credential flood cannot exhaust
            # threads/Transports through the handshake window.
            if not _connection_admission.admit(client_address[0]):
                safe_event('connection.rejected.overcap', peer=client_address)
                try:
                    client_socket.close()
                except Exception:  # noqa: BLE001
                    pass
                continue

            # Handle client in a new thread (the handler releases the admission slot in its finally).
            # Everything after a successful admit() lives in this try, so ANY failure before the
            # handler thread owns the slot still releases the slot and closes the socket instead of
            # leaking them. The connection is logged as accepted once it says it speaks SSH (see
            # _Transport): one that never does is logged as one line, saying so.
            try:
                client_thread = threading.Thread(
                    target=handle_sftp_client,
                    args=(client_socket, client_address, host_key)
                )
                client_thread.daemon = True
                client_thread.start()
            except Exception as e:  # noqa: BLE001
                # Failed after admission -- release the slot and close, so neither the slot nor the
                # socket FD is leaked.
                _connection_admission.release(client_address[0])
                try:
                    client_socket.close()
                except Exception:  # noqa: BLE001
                    pass
                safe_event('connection.thread.spawn.failed', e, peer=client_address)
                continue

        except socket.timeout:
            # Nobody connected in this interval; round again. (It is an OSError too, so it has
            # to come before the branch below, which is for a socket closed under us.)
            continue
        except KeyboardInterrupt:
            safe_event('server.shutting-down')
            break
        except OSError:
            # accept() on a socket closed by the signal handler — exit if we're stopping.
            if _stop.is_set():
                break
            continue
        except Exception as e:
            safe_event('connection.accept.failed', e)
            continue

    try:
        server_socket.close()
    except Exception:  # noqa: BLE001
        pass
    version_recorder.stop()
    heartbeat_beater.stop()
    safe_event('server.stopped')


# An HTTP request line: "GET / HTTP/1.1", "CONNECT host:443 HTTP/1.1", the HTTP/2 preface "PRI * HTTP/2.0".
_HTTP_REQUEST_LINE = re.compile(r"^[A-Z]{3,16} \S+ HTTP/\d")


class _Transport(paramiko.Transport):
    """paramiko's Transport, which keeps a peer that never says it speaks SSH out of the log.

    Scanners on the internet connect to a public SFTP port all day without speaking SSH: they send
    nothing, an HTTP request, a TLS greeting, bytes that are not text, or close at once. paramiko
    refuses each correctly, and logged each refusal as an error with its traceback, which reads like a
    fault in the server. So until the peer has sent an SSH identification line ("SSH-..."), paramiko's
    warnings and errors are held back, and handle_sftp_client decides whose failure they describe. The
    peer's: the refusal is one line (see _report_not_ssh) and they are dropped. The server's own: they
    are logged as paramiko wrote them (release_held_records), with the failure's event after them. From
    that line on, and so for every real SSH session, paramiko logs exactly as before, a failed key
    exchange or sign-in included.

    The two methods it overrides are paramiko's own: ``_log``, through which the transport logs, and
    ``_check_banner``, which reads the peer's identification line. tests/test_sftp_probe_log.py runs
    them against paramiko's real transport, so a paramiko that renames either fails there.
    """

    # Before the banner, paramiko writes a warning or an error only as its thread ends: a few records.
    # The bound only keeps one connection from holding more than that.
    HELD_RECORDS_MAX = 32

    def _parse_kex_init(self, m):
        """paramiko's own, which chooses the key exchange both sides offer: what it chose is kept, and said
        once for the connection. tests/test_sftp_kex_policy.py runs it against paramiko's real transport."""
        super()._parse_kex_init(m)
        from app.sftp import kex_policy
        name = kex_policy.name_of(getattr(self, "kex_engine", None), getattr(self, "_kex_info", None))
        if name and self.agreed_kex is None:
            self.agreed_kex = name
            # One line for the connection: whether its keys were agreed with the hybrid exchange, or with a
            # classical one (which a recording decrypted later is not safe against).
            try:
                if kex_policy.is_hybrid(name):
                    safe_event('kex.agreed.hybrid', peer=self._peer)
                else:
                    safe_event('kex.agreed.classical', peer=self._peer)
            except Exception:  # noqa: BLE001 -- a log write must not end the session
                pass

    def __init__(self, sock, *args, peer=None, **kwargs):
        # Set before paramiko's own set-up, in case it logs.
        self._held_records = []
        self._held_lock = threading.Lock()
        self._holding = True
        # The key exchange agreed with the peer (app/sftp/kex_policy.py), kept for the connection's log line:
        # paramiko holds it only while the exchange runs.
        self.agreed_kex = None
        # A packet and the first line have bounds (app/sftp/packet_guard.py).
        from app.sftp.packet_guard import PacketGuard
        super().__init__(sock, *args, packetizer_class=PacketGuard, **kwargs)
        self.packetizer.signed_in = self.is_authenticated
        self._peer = peer
        # The first line the peer sent that was not an SSH identification line. Read only to say what
        # kind of probe it was; never logged, since it is whatever a stranger chose to send.
        self.first_line = None

    def run(self):
        """The connection's own thread: every sign-in on it is checked here. In a vault that keeps no addresses the
        address is on it as the web server's middleware puts a request's (app/core/net_utils.py), so that a sign-in
        is counted by place while what is recorded of it names none (app/core/addresses.py)."""
        from app.core import addresses, net_utils
        if self._peer and not addresses.keeps_addresses():
            net_utils.set_client_ip(self._peer[0])
        super().run()

    def _speaks_ssh(self) -> bool:
        return bool(getattr(self, "remote_version", ""))

    def _log(self, level, msg, *args):
        if not self._speaks_ssh():
            if (level == paramiko.common.DEBUG and getattr(self, "first_line", "") is None
                    and isinstance(msg, str) and msg.startswith("Banner: ")):
                self.first_line = msg[len("Banner: "):][:64]
            if level >= paramiko.common.WARNING:
                with self._held_lock:
                    if self._holding:
                        if len(self._held_records) < self.HELD_RECORDS_MAX:
                            self._held_records.append((level, msg, args))
                        return
        super()._log(level, msg, *args)

    def release_held_records(self) -> None:
        """Log what was held back, as paramiko wrote it, and hold nothing more: the failure was not
        that of a peer that never spoke SSH, so its detail is the server's to keep."""
        with self._held_lock:
            held, self._held_records, self._holding = self._held_records, [], False
        for level, msg, args in held:
            super()._log(level, msg, *args)

    def _check_banner(self):
        try:
            super()._check_banner()
        finally:
            # Set as soon as the peer sends an "SSH-" line, before its version is checked: an SSH
            # client of the wrong version is a connection, logged as one, with paramiko's own detail.
            if self._speaks_ssh():
                try:
                    safe_event('connection.accepted', peer=self._peer)
                except Exception:  # noqa: BLE001 -- a log write must not end the session
                    pass


# What a peer that never speaks SSH makes the start of a connection raise: paramiko's refusal of what
# it read, a read that timed out, a connection closed or reset, bytes that are not text.
# (socket.timeout is an OSError; it is named for the reader.)
_PEER_FAILURES = (paramiko.SSHException, EOFError, socket.timeout, OSError, UnicodeDecodeError)
_CHAIN_MAX = 8


def _peer_failure_chain(exc):
    """``exc`` and the exceptions it was raised from or during, when every one of them is a failure a
    peer causes; None when one is not. That is a failure on the server's own side -- a thread that
    could not be started, an error paramiko did not expect -- even when paramiko raised an SSHException
    in its place."""
    chain, seen = [], exc
    while seen is not None:
        if len(chain) >= _CHAIN_MAX or not isinstance(seen, _PEER_FAILURES):
            return None
        chain.append(seen)
        seen = seen.__cause__ or seen.__context__
    return chain


def _report_not_ssh(transport, exc, peer) -> bool:
    """Log a connection whose peer never sent an SSH identification line as one line, naming what it
    sent instead, and return True. Return False, logging nothing, when the peer did speak SSH, or when
    what failed was not the peer (see _peer_failure_chain): such a failure keeps its detail.

    - ``connection.not-ssh.http``: an HTTP request;
    - ``connection.not-ssh.text``: some other text that is not an SSH identification line;
    - ``connection.not-ssh.binary``: bytes that are not text (a TLS greeting, for one);
    - ``connection.not-ssh.silent``: nothing, until the sign-in grace period ran out;
    - ``connection.not-ssh.closed``: the connection closed, or was reset, before anything else.
    """
    if transport._speaks_ssh():
        return False
    # What paramiko's read raised, beneath the SSHException it raised in its place.
    causes = _peer_failure_chain(exc)
    if causes is None:
        return False
    if transport.first_line is not None:
        if _HTTP_REQUEST_LINE.match(transport.first_line):
            safe_event('connection.not-ssh.http', peer=peer)
        else:
            safe_event('connection.not-ssh.text', peer=peer)
        return True
    if any(isinstance(c, UnicodeDecodeError) for c in causes):
        safe_event('connection.not-ssh.binary', peer=peer)
    elif any(isinstance(c, socket.timeout) for c in causes):
        safe_event('connection.not-ssh.silent', peer=peer)
    else:
        safe_event('connection.not-ssh.closed', peer=peer)
    return True


def handle_sftp_client(
    client_socket: socket.socket,
    client_address: tuple,
    host_key: paramiko.PKey
):
    """
    Handle an SFTP client connection.
    """
    transport = None
    server = None

    _slot_authenticated = False   # which admission bucket the finally releases
    try:
        # Create SSH transport. Refuse SWEET32-vulnerable 3DES-CBC, all CBC ciphers, and
        # MD5/SHA1 (incl. truncated -96) MACs so an active downgrade or a hostile/misconfigured
        # client can't weaken the file-transfer channel; the strong defaults (aes-ctr/gcm +
        # hmac-sha2) are untouched, so conformant clients are unaffected.
        # The key exchange: the hybrid post-quantum one is offered first by the library; under pq-required
        # every other one is taken away (app/sftp/kex_policy.py). The server checked at start that it can
        # offer it then.
        from app.sftp import kex_policy
        transport = _Transport(
            client_socket,
            disabled_algorithms={
                'ciphers': ['3des-cbc', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc',
                            'blowfish-cbc', 'cast128-cbc'],
                'macs': ['hmac-md5', 'hmac-md5-96', 'hmac-sha1', 'hmac-sha1-96'],
                'kex': kex_policy.disabled_kex(settings.sftp_kex_policy, _Transport),
            },
            peer=client_address,
        )
        # Neutral version banner — don't leak the exact paramiko library + version pre-auth.
        transport.local_version = "SSH-2.0-DockVault"
        # Bound how long a connection is held before it authenticates (the SSH LoginGraceTime
        # equivalent), so a stalled or silent pre-auth connection is dropped instead of occupying a
        # thread + Transport for paramiko's longer defaults.
        grace = settings.sftp_auth_grace_seconds
        if grace and grace > 0:
            transport.banner_timeout = grace
            transport.auth_timeout = grace
        transport.add_server_key(host_key)
        transport.set_subsystem_handler(
            'sftp',
            _MessageSFTPServer,
            SFTPServerInterface
        )

        # Create server instance
        server = SFTPServer(client_address[0])
        # paramiko's own list: a channel is in it from its opening until it is closed.
        server.open_channels = lambda: len(transport._channels)

        # Start SSH server. A peer that never says it speaks SSH -- a scanner, almost always -- fails
        # here, and is one line naming what it sent instead. An SSH peer's failure, and a failure on
        # the server's own side, go on to the event below, with paramiko's own lines before it.
        try:
            transport.start_server(server=server)
        except Exception as e:  # noqa: BLE001 -- re-raised unless it is reported here
            if _report_not_ssh(transport, e, client_address):
                return
            transport.release_held_records()
            raise

        # Wait for authentication
        channel = transport.accept(20)

        if channel is None:
            safe_event('channel.open.failed', peer=client_address)
            return

        # Authenticated: this connection leaves the pre-auth count for its address and takes an
        # authenticated slot -- refused when that address already holds its share of sessions.
        if not _connection_admission.authenticated(client_address[0]):
            safe_event('connection.rejected.overcap-authenticated', peer=client_address)
            return
        _slot_authenticated = True

        # Register transport in global registry if authenticated (key-auth sessions
        # are created in check_channel_request, so session_token is set by now). Keyed by the
        # token's hash — the same value the DB stores and the termination signal carries — so a
        # revocation published by the API (which sends the stored hash) finds this transport.
        if server.session_token:
            with transport_lock:
                active_transports[hash_session_token(server.session_token)] = transport
            safe_event('transport.registered', session=_session_ref(server.session_token))

        # Keep connection alive, and its channels: paramiko holds one only weakly until a request for SFTP has come on
        # it, and one that nobody holds is closed at once. A program may open several and be slow to say what each is
        # for (rclone asks for a shell on its first and for SFTP on its second).
        held = [channel]
        del channel
        while transport.is_active():
            came = transport.accept(1)
            held = [c for c in (*held, came) if c is not None and not c.closed]

    except Exception as e:
        safe_event('client.handling.failed', e, peer=client_address)

    finally:
        # Unregister transport (same hashed key it was registered under).
        if transport and server and server.session_token:
            with transport_lock:
                active_transports.pop(hash_session_token(server.session_token), None)
            safe_event('transport.unregistered', session=_session_ref(server.session_token))

        # The connection has FINISHED: release this credential's cap slot and end its session, so the
        # slot frees on close rather than lingering to the validity window. State-derived from the
        # server's own close -- never a holder-claimable "I'm done" call. Best-effort: a DB hiccup
        # here must not break the teardown, and the validity bound + the reaper backstop still free
        # the slot. Single-use is untouched -- a spent credential stays spent.
        if server and getattr(server, "session_token", None):
            try:
                from app.core.models import ActiveSession as _AS, TemporaryCredential as _TC
                from app.core.temp_cred_slot import release_for_session
                with get_db_context() as _slot_db:
                    if release_for_session(_slot_db, _TC, _AS, server.session_token):
                        safe_event('session.slot-released', session=_session_ref(server.session_token))
            except Exception as _slot_exc:  # noqa: BLE001 -- best-effort; never break teardown
                safe_event('session.slot-release.failed', _slot_exc)

        if transport:
            transport.close()

        # Release the admission slot reserved for this connection in the accept loop -- the
        # authenticated one if it got that far, else the pre-auth one. In the finally so it frees
        # on every path: normal close, exception, or an early return.
        _connection_admission.release(client_address[0], authenticated=_slot_authenticated)


if __name__ == '__main__':
    # Before serving anyone: a newer release may have changed the database in a way this one cannot
    # read, and this process deletes stored files. Raises unless ALLOW_START_ON_NEWER_DATA is set.
    from app.core.data_requirements import check_at_startup as _check_data_requirements
    _check_data_requirements("sftp")
    # Beside the web server, at most one password hash at once unless this container's own limit counts more: the
    # web server's turns already count what the host had free (app/core/hash_slots.py).
    hash_slots.at_most_one_unless_its_own_limit()
    start_sftp_server()
