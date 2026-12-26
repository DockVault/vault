"""
Configuration management for the secure SFTP server.
Handles loading and validating environment variables.
"""
import os
import sys
import threading
from pathlib import Path
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import AliasChoices, Field, ValidationError, validator
from dotenv import load_dotenv
from cryptography.fernet import Fernet

from app.core.startup_security import CredentialUnlockError, credential_manager


class RuntimeBootstrapError(RuntimeError):
    """Typed startup failure whose text is always safe for operator logs."""

    def __init__(self, code: str, safe_message: str):
        self.code = code
        self.safe_message = safe_message
        super().__init__(safe_message)


class RuntimeNotReady(RuntimeError):
    """A session was asked for before this process initialized its runtime, by a caller that must never
    be the one to initialize it (app.core.database.started_session)."""


def _credential_default(name: str, default=None):
    """Read an unlocked credential without making Settings import-time active."""
    if not credential_manager.is_unlocked:
        return default
    return credential_manager.get(name) or default


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    model_config = SettingsConfigDict(
        # Host entrypoints load one explicit cwd .env before constructing runtime
        # settings. Model construction itself never searches or reads the filesystem.
        env_file=None,
        case_sensitive=False,
        extra='ignore'  # Ignore encrypted_ fields and other extras
    )
    
    # Database Configuration (loaded from credential_manager)
    database_url: str = Field(
        default_factory=lambda: _credential_default('DATABASE_URL', ""),
        description="PostgreSQL connection URL (encrypted)"
    )
    
    # Redis Configuration
    redis_host: str = Field(default="localhost")
    redis_port: int = Field(default=6379)
    redis_db: int = Field(default=0)
    redis_password: Optional[str] = Field(
        default_factory=lambda: _credential_default('REDIS_PASSWORD'),
        description="Redis password (encrypted)"
    )
    # Keep Redis failures FAST so the fail-closed login throttle's DB fallback kicks in
    # quickly during a Redis outage instead of every request blocking on the connect
    # timeout. Paired with the rate-limiter circuit breaker (a few failures => skip Redis
    # entirely for a short cooldown). Low single-digit seconds is plenty on a LAN.
    redis_connect_timeout: float = Field(default=1.0)
    redis_socket_timeout: float = Field(default=2.0)
    # Encrypted, verified connections to the database and the cache (docs/design/database-and-cache-encryption.md).
    # On: the database connection runs with sslmode=verify-full and the cache's over TLS with its certificate and
    # name checked, both against INTERNAL_TLS_CA_FILE; a server that does not prove itself is refused. Off (the
    # default with no line, which an older .env or a deployment provisioned by other means has): as the URL and the
    # host say, the way it was before 0.40.0. dockvault.py setup writes on, and makes the certificates. A deployment
    # with its own database and cache passes the authority that issued their certificates here; the certificates
    # must name the hosts in DATABASE_URL and REDIS_HOST.
    internal_tls: bool = Field(default=False)
    internal_tls_ca_file: str = Field(default="/app/tls/ca.pem")

    # SFTP Server Configuration
    sftp_host: str = Field(default="0.0.0.0")  # the address the SFTP server BINDS (not client-reachable)
    sftp_port: int = Field(default=2222)
    # Where SFTP clients are told to connect -- the device-sync mint response and the temporary-
    # credential dialog both read it through advertised_sftp_endpoint(). The host is the externally
    # reachable SFTP hostname (distinct from sftp_host, which is the bind address); empty = not
    # advertised, and the client uses the address it already reached this server on. The host KEY is
    # what a client pins; the host and port only say where to dial.
    sftp_public_host: str = Field(default="")
    # The port. The server binds sftp_port INSIDE the container, but clients reach whatever port the
    # host publishes -- 2322 on a standard install, mapped to 2222 -- so advertising sftp_port sent them
    # to a port nothing answered on. The compose files pass the published port in by default; set it
    # yourself when clients arrive through NAT or port forwarding. 0 = not set: see
    # advertised_sftp_endpoint().
    sftp_public_port: int = Field(default=0, ge=0, le=65535)
    # SFTP_HOST_PORT is the compose variable for the host side of the SFTP port mapping; env_file also
    # hands it to the container. advertised_sftp_endpoint() derives the published port from it when
    # SFTP_PUBLIC_PORT is unset -- the case for a deployment whose compose file predates
    # SFTP_PUBLIC_PORT, since updating by pulling the image never touches the checkout. 0 = not set.
    sftp_host_port: int = Field(default=0, ge=0, le=65535)
    # Keeps its historical filename so an existing deployment's key is found unchanged on upgrade;
    # new installs write an Ed25519 key at this path (the loader accepts either kind).
    sftp_host_key_path: str = Field(default="./keys/ssh_host_rsa_key")
    # The size, in MiB, of the RAM tmpfs the compose files back SFTP upload staging with, so the
    # buffered plaintext never touches the persistent disk. Only BUFFERED uploads stage there
    # (sftp_streaming_upload=False); a streaming upload, the default, never does. Because a buffered
    # upload cannot exceed that tmpfs, this caps the buffered SFTP upload size. The compose passes
    # the tmpfs size into the SFTP container's environment so this clamp always matches the real
    # tmpfs. The DEFAULT here is 0 (unclamped) ON PURPOSE: a deployment whose compose does NOT mount
    # the tmpfs -- e.g. one upgraded in place from before this existed -- must not be silently
    # size-capped while its staging is still on the volume. .env.example ships the recommended 512.
    sftp_staging_tmpfs_mb: int = Field(default=0)
    # Pre-auth connection admission (the SSH MaxStartups equivalent). The accept loop spawns a
    # worker thread + a paramiko Transport per accepted TCP connection; without a ceiling a flood of
    # connections that never authenticate ties up threads and Transports through the handshake window.
    # sftp_max_connections caps total live handler threads; sftp_max_connections_per_ip caps one
    # source IP's PRE-AUTH share -- connections that have not yet authenticated, which is what a
    # flood is made of, so it is small and a connection leaves it the moment it authenticates;
    # sftp_auth_grace_seconds bounds how long a pre-auth connection is held (paramiko banner + auth
    # timeout) before it is dropped. 0 on any of these disables that particular limit. Blast radius
    # of the gap is one tenant container's SFTP availability only.
    sftp_max_connections: int = Field(default=100)
    sftp_max_connections_per_ip: int = Field(default=10)
    sftp_auth_grace_seconds: int = Field(default=30)
    # How an SFTP connection agrees its session keys. File bytes of a Standard vault travel inside SSH, and
    # what is recorded today can be decrypted later by whoever breaks the classical key exchange: the hybrid
    # exchange mlkem768x25519-sha256 (ML-KEM-768 with X25519; OpenSSH's default since 10.0) is not broken by
    # that. "default": nothing is taken away. In SSH the client's order decides, so the hybrid exchange is agreed
    # with every client that lists it before any classical exchange this server supports (OpenSSH 9.9 and
    # later do by default), and a client that does not still connects with a classical one. "pq-required":
    # the classical exchanges are taken away, so a client older than OpenSSH 9.9 (or another without the
    # hybrid exchange) can no longer connect. Host and user keys are not part of this: they prove who is
    # speaking, and are not what a recording decrypts. Any other value is refused at start (the validator
    # below): a value that only looks like pq-required must not leave the classical exchanges on offer
    # unseen. default is the recommended value: under pq-required a server that cannot offer the hybrid
    # exchange does not start SFTP, and where the web side and SFTP run in one container (the default shape,
    # run_combined.py stops the container when either half ends) the whole vault stops with it until the
    # setting is changed. See app/sftp/kex_policy.py.
    sftp_kex_policy: str = Field(default="default")
    # The per-address cap on AUTHENTICATED sessions, separate from the pre-auth one above: a fleet
    # of devices behind one NAT all authenticate from one address, and with a single per-address cap
    # sized against a flood (10), the tenth device found the door shut by the first nine. The
    # arithmetic this is sized against, from the device caps below: max_devices_per_user (10) x
    # max_device_sync_creds_per_device (10) = 100 credentials PER ACCOUNT -- so 50 is below one
    # account's whole fleet, and holds only because a sync connection is short-lived (the desktop
    # releases each credential at run-end) and not every credential holds a connection at once. An
    # office fronting several accounts through one address, or one that does, raises this; it can
    # never exceed sftp_max_connections, which caps everything. 0 disables it.
    sftp_max_authenticated_per_ip: int = Field(default=50)
    # Write-progress watchdog. AFTER authentication nothing else bounds a connection: a client that
    # opens a file for writing and then sends nothing holds its thread, its SSH transport and its
    # connection slot for as long as it likes, and one that sends a byte now and then also keeps the
    # same-name lock alive. Each open upload is watched in windows of
    # sftp_write_progress_timeout_seconds; a window in which fewer than
    # sftp_write_progress_min_bytes were ACCEPTED fails that upload (it is discarded and the
    # connection is closed). What is measured is bytes accepted, never elapsed time: the default
    # floor, 65536 bytes per 120 s, is about 0.5 KiB/s, which a genuinely slow link clears by orders
    # of magnitude, and a client pacing itself just above it is still bounded by the per-file size
    # limit. timeout 0 disables the watchdog; min_bytes 0 means any byte at all counts (a pure
    # no-progress timer, which a trickle defeats). LIMIT: a write blocked inside the storage layer
    # cannot be interrupted -- the upload is marked and the connection closed at once, but that
    # thread is only freed when the filesystem answers. SCOPE: the unit that is closed is the
    # CONNECTION, not the one upload -- so a second upload running on the same connection is
    # discarded along with the stalled one rather than committed half-written, and measured live,
    # THAT client is told nothing at all: the stalled handle's client sees a closed socket, but a
    # healthy sibling's transport simply goes inactive with no error. "My upload vanished without
    # a message" is a real report, and it comes from the user whose upload was fine.
    sftp_write_progress_timeout_seconds: int = Field(default=120)
    sftp_write_progress_min_bytes: int = Field(default=65536)
    # Memory-bounded streaming upload. When on, an SFTP upload is encrypted and persisted
    # record-by-record as it arrives instead of being buffered whole to the .sftp_tmp staging tmpfs,
    # so in-process memory is bounded to one 1 MiB record plus the reorder window regardless of file
    # size (the at-rest format is byte-identical to the buffered/web path), and there is no >512 MB
    # tmpfs refusal. Ships ON: a multi-GB upload lands with flat RSS. Set it False to fall back to the
    # buffered path (staged whole to the tmpfs, capped at SFTP_STAGING_TMPFS_MB) -- the pre-streaming
    # behaviour, kept as a rollback with no at-rest format change.
    sftp_streaming_upload: bool = Field(default=True)
    # sftp_streaming_reorder_mb caps how much out-of-order data is held to bridge a client that writes
    # records slightly out of order; a write beyond it (or a rewrite of an already-sealed region)
    # fails the upload with a descriptive error -- sftp put / scp write sequentially, so only an
    # exotic random-access client hits it.
    sftp_streaming_reorder_mb: int = Field(default=16)
    # The streaming writer's in-process memory CEILING (MiB): it bounds the writer's own anonymous
    # memory -- the pending record plus the reorder window plus AES-GCM framing staging (Linux
    # RssAnon / smaps Private_*). The kernel page cache produced by writing the blob to storage is
    # NOT counted (it is reclaimable and not owned by the process). The reorder window is clamped to
    # the ceiling MINUS one record; the per-record AES-GCM framing (a few dozen bytes) is not reserved
    # separately. So no client write pattern can grow the buffer past the ceiling; each full record is
    # written to storage synchronously, which back-pressures a fast client against a slow disk rather
    # than growing. Default 64: comfortably covers the 16 MiB reorder window plus a 1 MiB record.
    sftp_transfer_buffer_mb: int = Field(default=64)

    # In-flight upload markers: the backstop TTL (seconds) on the ephemeral Redis marker an
    # SFTP write-open publishes. The marker is removed explicitly on close/abort, and the
    # write-progress watchdog removes a stalled upload's marker itself, so this only reaps a marker
    # nothing was left alive to remove (the server process killed mid-upload). It was 900 when the
    # TTL was the ONLY thing that ever reclaimed a stalled upload's name. Every write refreshes it
    # (at most once per TTL/10), so a live transfer never loses it. It must outlast the watchdog:
    # nine tenths of it has to cover TWO of sftp_write_progress_timeout_seconds plus 5 s, or a
    # stalled upload loses its name before the watchdog has failed it. At the defaults that is
    # 270 s against 245 s -- so RAISE THIS WHEN YOU RAISE THE WINDOW (a test holds the defaults). Readable so a kill
    # test can refuse to judge when the TTL is shorter than its observation window.
    upload_marker_ttl_seconds: int = Field(default=300)

    # API Server Configuration
    api_host: str = Field(default="0.0.0.0")  # Bind to all interfaces for network access
    api_port: int = Field(default=8000)
    api_use_https: bool = Field(default=False)  # Enable HTTPS
    api_ssl_certfile: str = Field(default="./certs/cert.pem")
    api_ssl_keyfile: str = Field(default="./certs/key.pem")

    # Where administration is served (app/core/surfaces.py). combined (the default): the web address serves every
    # route, administration included, as every release before this one did. on_demand: the web address serves
    # people's own work and the sign-in, never the administration (every administration route answers 404 there,
    # and an administrator signed in there works as a user); a managing operator runs the administration from the
    # host, on ADMIN_API_PORT, for at most ADMIN_ON_DEMAND_MAX_MINUTES at a time. Any other value stops the start.
    # Changing it ends every session at the next start: the sign-in tokens are made for one way of serving.
    admin_surface: str = Field(default="combined")
    # The port the administration listens on while it runs on demand (never the web port or the SFTP port).
    admin_api_port: int = Field(default=8001)
    # The longest the administration may run on demand, in minutes (1 to 120).
    admin_on_demand_max_minutes: int = Field(default=120)
    # The address of the administration (for example https://admin.example.com), for the web app to show
    # administrators a link to it, and where a provider's test sign-in started at the administration on demand comes
    # back to. Empty (the default): no link, and no such test. A full http or https address, with no user name,
    # password, query or fragment; anything else stops the start.
    admin_surface_url: str = Field(default="")
    # Where the administration may be reached from, on every surface that serves it (combined too;
    # app/core/admin_access.py). ADMIN_ALLOWED_NETWORKS: addresses and ranges (IPv4, IPv6) the client address (as
    # TRUSTED_PROXIES decides it) must be in, and the token `gateway` for the container's default gateway(s) alone.
    # ADMIN_ALLOWED_HOSTS: host names (or *.patterns) the Host header must name. Comma-separated; empty (the default)
    # allows any, except that the administration on demand is never started with no ADMIN_ALLOWED_NETWORKS (it
    # listens on the container's network address). Outside, every administration route answers as a path that does
    # not exist, and Activity records the attempt. An entry that does not read stops the start.
    # Administrators may narrow both lists in Settings, Security, never widen them (app/core/admin_access_settings.py).
    # A narrowing is undone from the host, inside the web container, with
    # `python -m app.core.host_operator clear-admin-access --confirm clear-admin-access`, or set aside while
    # SETTINGS_LOCKED_KEYS holds admin_access (added to what it holds, comma-separated; it applies after
    # `python dockvault.py restart`).
    admin_allowed_networks: str = Field(default="")
    admin_allowed_hosts: str = Field(default="")
    # What kind of deployment this is (app/core/deployment_profile.py). standard (the default) is right for every
    # deployment that is not a managing operator's: nothing changes. personal is for a managing operator's
    # deployments that serve each person their own vaults: it sets their policies (sign-up off and invitations only
    # from the host command, discovery by exact username, a stranger finding only a person who turned it on, sharing
    # only between contacts, public links and zero-knowledge only for a person given them, no secure rooms, no calls,
    # no SFTP, each person's default limits) and locks them, so nothing inside the app changes them. personal needs
    # ADMIN_SURFACE=on_demand; a line here that sets one of its values to another, and any value that is not standard
    # or personal, stop the start.
    deployment_profile: str = Field(default="standard")

    # Environment Configuration
    environment: str = Field(default="production")  # Options: development, production

    # Opt-in self-update check (default OFF). When on, the app checks GitHub Releases for a newer
    # version at most once per update_check_interval_minutes (below; six hours by default) and shows
    # an admin-only banner. Fail-closed-silent (never
    # blocks a request, never errors to the user) and NO telemetry / instance identifier — only
    # the outbound request's egress IP reaches GitHub. See app/services/update_check.py.
    update_check_enabled: bool = Field(default=False)
    # A centrally managed deployment upgrades via operator promote, not self-service, so the
    # update banner is SUPPRESSED when this is set (whatever provisions the deployment sets it).
    managed_deployment: bool = Field(default=False)
    # How often (minutes) an ENABLED update check may make a real outbound request to GitHub. This
    # is the env default; an admin can override it live in Settings. Both are clamped to a
    # rate-limit-safe floor (see app/services/update_check.py: MIN/MAX_INTERVAL_MINUTES).
    update_check_interval_minutes: int = Field(default=360)

    # Plan-imposed feature ceiling. A managing operator injects these as PLAN_* env
    # vars at provision time so a deployment can't use features its plan excludes —
    # a HARD ceiling (a pushed admin /settings value could be toggled back by the
    # deployment's own admin; an env ceiling cannot). Defaults are PERMISSIVE so an
    # un-gated / local-dev vault (no PLAN_* env) behaves exactly as before.
    plan_zero_knowledge: bool = Field(default=True)         # may zero-knowledge vaults be created at all
    # New vaults must be zero-knowledge, but for the exempt departments and accounts without zero-knowledge vaults;
    # whom it binds gets no main vault and makes no secure room or upload link (their vaults are standard ones).
    plan_force_zero_knowledge: bool = Field(default=False)
    plan_max_zk_vaults: int = Field(default=-1)             # cap on ZK vaults (-1 unlimited, 0 none, N capped)
    plan_max_users: int = Field(default=-1)                 # active accounts + unused invitations (-1 unlimited, 0 none)
    # Secure rooms (app/core/rooms.py): how many rooms the deployment may hold, how many people from outside one room
    # may take (its admins set a lower number per room), and how many people from outside all rooms together may
    # take; open invitations count. External accounts take no PLAN_MAX_USERS place. -1 unlimited, 0 none.
    plan_max_rooms: int = Field(default=-1)
    plan_max_guests_per_room: int = Field(default=-1)
    plan_max_guests_total: int = Field(default=-1)
    # The most an administrator may let the files of one room take (Settings, Chats and rooms: rooms_storage_gb), in GB,
    # at least 1; -1: as they choose.
    plan_room_storage_gb: int = Field(default=-1)
    # Operator-set allowlist of the vault TYPES this deployment may create (comma-separated,
    # e.g. "standard" to forbid zero-knowledge org-wide, or "zero_knowledge" for ZK-only).
    # Like the other PLAN_* ceilings it is injected by a managing operator and is HARD: the
    # deployment's own admin cannot widen it (there is no local /settings override), so it is
    # the admin-irreversible "allowed vault types" policy. EMPTY (the default) means NO
    # restriction — every recognised type is creatable, so an un-gated / local-dev vault
    # behaves exactly as before. Unrecognised entries are ignored; an all-invalid value is
    # treated as empty (permissive) so a typo can never brick all vault creation.
    plan_allowed_vault_types: str = Field(default="")
    # May this deployment expose the authenticated log-PULL endpoint (GET /logs)?
    # DELIBERATELY default FALSE — unlike the other PLAN_* ceilings (which default permissive so
    # an un-gated vault behaves as before), exposing the log stream is the UNSAFE direction, and
    # "as before" here means "no log endpoint at all". So the endpoint 404s everywhere until
    # a managing operator injects PLAN_LOG_PULL=1 (plan-tiering) AND an admin enables a
    # component. Even then it is a HARD ceiling the deployment's own admin cannot widen.
    plan_log_pull: bool = Field(default=False)
    # Settings the panel manages that the deployment locks at their .env value (or default): keys of the
    # settings registry, their groups, or * for every one that can be locked; comma-separated. The panel
    # shows a locked setting as set by the deployment and cannot change it. See
    # app/core/settings_registry.py. Empty (the default) locks nothing. * does not cover the group person_limits
    # (each person's default storage, vault count and file size, whether storage counts what is stored, and
    # whether a person may make zero-knowledge vaults and publish public links by default:
    # app/core/account_limits.py): it is locked only when the group or one of its keys is named, and a locked key
    # keeps the value in force (the one saved, else the shipped default).
    settings_locked_keys: str = Field(default="")
    # How people find each other and who may share with whom (app/core/contacts.py): the deployment's values, which
    # an administrator's saved value replaces unless SETTINGS_LOCKED_KEYS names the key, the group discovery or *
    # (then the value here holds). Unset, each is what the vault always did. A value that is not one stops the start.
    directory_discovery: str = Field(default="prefix")          # prefix, exact_username or off
    share_with_contacts_only: bool = Field(default=False)       # share only between accepted contacts
    default_findable_by: str = Field(default="anyone")          # anyone, contacts or nobody, for a person who chose none
    default_reachable_by: str = Field(default="anyone")         # anyone (who may find them) or contacts
    # What people see about each other on the card with a person's details (app/core/person_card_settings.py): the
    # deployment's values, which an administrator's saved value replaces unless SETTINGS_LOCKED_KEYS names the key, the
    # group person_card or *.
    people_see_full_name: bool = Field(default=True)
    people_see_email: bool = Field(default=True)
    people_see_phone: bool = Field(default=False)
    people_outside_see_details: bool = Field(default=False)     # also people from outside, of those they work with
    # Whether people may give themselves a photo and see each other's (app/core/profile_photo_settings.py), the same
    # way; its group is people.
    profile_photos_enabled: bool = Field(default=True)
    # Whether files may be copied and moved from zero-knowledge vaults to ordinary ones
    # (app/core/zero_knowledge_leaving_settings.py), the same way; its group is zero_knowledge_files.
    zero_knowledge_files_may_leave: bool = Field(default=True)
    # Whether people with an encryption key are offered to have their notes encrypted in the browser: off or offer
    # (app/core/note_encryption_settings.py), the same way; its group is notes. Another word stops the start.
    notes_encryption: str = Field(default="off")
    # Whether there is a calendar, who can open what people write in it, and how many days past events are kept
    # (30-3650; 0 keeps them until whoever made them deletes them): app/core/calendar_settings.py, the same way; the
    # group is calendar. A word that is not one stops the start.
    calendar_enabled: bool = Field(default=True)
    calendar_readers: str = Field(default="choose_server")      # choose_server, choose_nobody, server or nobody
    calendar_retention_days: int = Field(default=0)

    # Security Configuration (loaded from credential_manager)
    encryption_key: str = Field(
        default_factory=lambda: _credential_default('ENCRYPTION_KEY', ""),
        description="Fernet encryption key for file encryption (encrypted)"
    )
    jwt_secret_key: str = Field(
        default_factory=lambda: _credential_default('JWT_SECRET_KEY', ""),
        description="Secret key for JWT token generation (encrypted)"
    )
    jwt_algorithm: str = Field(default="HS256")
    jwt_access_token_expire_minutes: int = Field(default=30)

    # Dedicated HMAC pepper for hashing log-pull tokens at rest (NOT derived from
    # ENCRYPTION_KEY/JWT_SECRET_KEY — a distinct secret so a leak of one does not compromise
    # stored token hashes). Plain env (not credential_manager) — it is only needed when the
    # log-pull ceiling is on, and its weakness is caught by a startup refusal below.
    log_token_pepper: str = Field(default="")

    # Dedicated HMAC pepper for hashing account-invitation tokens at rest (same rationale as
    # log_token_pepper — a distinct secret). Plain env (reads INVITE_TOKEN_PEPPER). When left unset
    # the code falls back to jwt_secret_key so invitations work out of the box; set this to decouple
    # invitation hashes from the JWT secret.
    invite_token_pepper: str = Field(default="")

    # Calls (app/core/calls.py): the call relay (TURN) the browsers use when they cannot reach each other directly,
    # e.g. "turn:vault.example.com:3478?transport=udp,turn:vault.example.com:3478?transport=tcp", and the secret it
    # shares with this server (coturn's static-auth-secret), from which a credential is made for each person and call,
    # valid CALL_TURN_TTL_SECONDS. Both empty: no relay, so calls connect only where the two browsers reach each other
    # directly (one network). CALL_STUN_URLS: STUN servers to offer besides (none by default, so no outside server
    # learns who calls).
    call_turn_urls: str = Field(default="")
    call_turn_secret: str = Field(default="")
    call_turn_ttl_seconds: int = Field(default=7200, ge=300, le=86400)
    call_stun_urls: str = Field(default="")
    # The media server for group calls (app/core/media_server.py): "on" while deploy/docker-compose.media-server.yml
    # runs beside this server, and the secret the two share. Off: group calls go between the browsers. Or one elsewhere:
    # CALL_MEDIA_URL (wss://media.example.com), with its API key and secret. Named here it may be inside the own network,
    # and the settings page only shows it; without either, an administrator may enter one there.
    call_media: str = Field(default="")
    call_media_url: str = Field(default="")
    call_media_key: str = Field(default="")
    call_media_secret: str = Field(default="")
    # The media server's address inside the own network, given to browsers beside its public one (IPv4).
    call_media_inner_address: str = Field(default="")

    # Temporary Credentials Configuration
    temp_cred_validity_minutes: int = Field(default=65)
    temp_cred_session_grace_minutes: int = Field(default=65)
    temp_cred_total_lifetime_minutes: int = Field(default=65)
    # Per-DEVICE cap on active device-sync credentials — a SEPARATE bound from the per-user
    # interactive cap (max_temp_creds_per_user), so a compromised device is bounded on its own and
    # neither minting path starves or exhausts the other. 0 = unlimited. Mirrors the interactive
    # default of 10 as a starting point; a deployment tunes it, and the exact number is a security
    # decision. The desktop also releases each sync cred at run-end, so the live count stays low.
    max_device_sync_creds_per_device: int = Field(default=10)
    # Grace window (minutes) during which a device's PREVIOUS sync secret is still accepted after a
    # rotation, so an in-flight request or a client that just rotated is not falsely rejected. Kept
    # short: past this window a retired secret is treated as a reuse/replay signal (fail-closed): the
    # device is suspended, or revoked outright with device_secret_reuse_hard_revoke (below). Rotation
    # is a proactive online action — an offline client does not rotate
    # — so a few minutes covers the legitimate catch-up without leaving a long replay window.
    # Bounded [0, 1440]: 0 = NO catch-up window (any retired-secret presentation is immediately
    # treated as reuse); the upper bound stops a value so large it defeats
    # rotation by keeping a retired secret acceptable indefinitely.
    device_secret_rotation_grace_minutes: int = Field(default=5, ge=0, le=1440)
    # Per-ACCOUNT cap on registered devices (counts is_active devices; an admin account is exempt,
    # mirroring max_temp_creds_per_user). 0 = unlimited. Bounds total active device sync credentials
    # per account together with max_device_sync_creds_per_device (e.g. 10 devices x 10 creds = 100).
    max_devices_per_user: int = Field(default=10, ge=0)
    # Response posture when a device's RETIRED secret is replayed past its grace (a reuse/replay
    # signal). Default False = the SOFTENED response: kill the retired secret + SUSPEND the device
    # (reversible; grants + current secret preserved) + deactivate its in-flight creds + alert +
    # audit. True = the hard fail-closed response: fully revoke the device and every credential it
    # minted (the old auto-revoke-all). A deployment opts into the hard response deliberately.
    device_secret_reuse_hard_revoke: bool = Field(default=False)
    
    # File Storage Configuration
    file_storage_path: str = Field(default="./storage")
    # Deployment ceiling on a single file, in MB. New deployments default to 10 GB; an
    # administrator can lower the live limit from the admin panel, but only DOWNWARD from this.
    max_file_size_mb: int = Field(default=10240)
    # Cap on the files of ONE multipart upload request (POST /vaults/{vault_id}/files), in MB, bounded
    # by the largest file above. Such a request is spooled whole to /tmp (a tmpfs, so memory) before
    # the route checks anything, so the file ceiling (10 GB, more than the web container's memory) is
    # no bound on it. Larger files go through the resumable uploader, which the web app (also the copy
    # inside the desktop app) and the upload-link page always use. 0 turns this cap off (the largest
    # file alone then bounds the request).
    max_single_request_upload_mb: int = Field(default=64, ge=0)
    # The deployment's HARD ceiling on total STORED bytes, in GB (-1, the default, = unlimited).
    # An administrator tunes the live limit from the admin panel, but only DOWNWARD from this
    # value — the panel offers 0 .. MAX_STORAGE_GB and shows the ceiling, so the operator who set
    # this number stays in control of the maximum. Only bytes actually written count toward it:
    # empty vaults, however many, cost nothing. The earlier PLAN_MAX_STORAGE_GB spelling is still
    # accepted so an existing deployment's .env keeps working across an update.
    # A float, not an int: an operator sizing a small deployment reasonably writes 1.5, and an
    # int field would refuse the whole settings model and stop the deployment from starting.
    max_storage_gb: float = Field(
        default=-1,
        validation_alias=AliasChoices("max_storage_gb", "plan_max_storage_gb"),
    )
    # The free space, in GB, the storage volume keeps: an upload, an SFTP write or a copy that would leave less is
    # refused, before it starts when its size is known and as its bytes are written (app/core/free_space.py). -1,
    # the default, is the larger of 2 GB and 5% of the volume, never more than half of it nor more than 20 GB; 0 turns
    # it off; any other value is that many GB, more than 20 GB too; inf or nan reads as -1 (a value that is not a
    # number, or an empty one, fails this model, so the server does not start, as for any other setting). Nothing
    # else bounds the disk while MAX_STORAGE_GB is unlimited, and the database usually shares it.
    min_free_space_gb: float = Field(default=-1)
    transfer_speed_limit_kb: int = Field(default=0)  # 0 = no limit, otherwise KB/s
    # Hours a resumable chunked-upload session may live before it is considered
    # abandoned and its buffered chunks under _uploads/<sid>/ become eligible for
    # cleanup (periodic sweep + the operator maintenance endpoint). Operators can
    # shorten this to reclaim transient disk faster on tight volumes, or lengthen it
    # to allow longer multi-day resumes. Effective value is floored at 1h in code so a
    # mis-set 0/negative can't expire every session the instant it's created.
    chunk_session_ttl_hours: int = Field(default=24)
    # Whether a vault's "expire files after" setting (and an upload link's retention, which is the
    # same setting on the link's vault) is enforced. On, an expired file disappears from every read
    # path the moment it expires, and a sweep in the web process deletes it and its stored bytes
    # within about a minute. Off, nothing is hidden and nothing is deleted -- the behaviour before
    # enforcement existed -- so an operator can postpone it while reviewing what it would remove.
    # Expiry times are recorded at upload either way. See app/core/file_expiry.py.
    enforce_file_expiry: bool = Field(default=True)
    # Start although a newer release has changed this database in a way this one cannot read (a row
    # in data_requirements names a version above this one). Off, the web and SFTP processes refuse to
    # start and say what changed and how to undo it with the newer release. An escape for an operator
    # who has decided to run the older release on that data anyway; never written by setup. See
    # app/core/data_requirements.py.
    allow_start_on_newer_data: bool = Field(default=False)
    # Whether a request that changes a zero-knowledge vault's keys -- creating one, sharing it, rotating
    # its key, setting its name-index key -- must carry a key proof (app/services/zk_key_proof.py). On,
    # such a request without one is refused; off, it is accepted as before and recorded in the audit
    # log, while a request that does carry a proof is still checked in full. Environment only: the
    # settings page refuses it, so only the host operator can turn it off.
    zk_key_proof_enforce: bool = Field(default=True)
    # For how many days after an administrator (or the host operator) changed an account's sign-in details
    # the account's zero-knowledge key envelope is released to a session only once that session has entered
    # a code sent by email (to the address the account had before, after an email change; see
    # app/core/envelope_hold.py). 0 turns this off. At most 14: the records of those changes are kept for 14
    # days, so a longer hold would have nothing to read. Environment only, like the switch above.
    zk_envelope_hold_days: int = Field(default=14)
    
    # Rate Limiting
    rate_limit_login_attempts: int = Field(default=5)
    rate_limit_login_window_seconds: int = Field(default=300)
    # Per-IP throttle on SFTP SSH-public-key auth attempts (FAILED offers only), so a flood
    # of key offers from one source is bounded. Key auth is not password-guessable, so this
    # is a DoS / authorized-key-enumeration bound, not a credential-brute-force control —
    # generous, and fails OPEN on a Redis error (account lockout + is_active stay primary).
    rate_limit_sftp_key_attempts: int = Field(default=30)
    # Device-sync auth (a temp credential minted for one device) is throttled in its OWN per-device
    # bucket, separate from the human's shared IP/username login throttle, so a looping sync client
    # bounds only itself. A real sync run makes ~1-2 auths and runs no more than ~once/45 s, so ~2/min
    # sustained; 30 per 5 min is roughly 3x that headroom and still a firm ceiling on a runaway client.
    rate_limit_device_sync_attempts: int = Field(default=30)
    rate_limit_device_sync_window_seconds: int = Field(default=300)
    # How long (minutes) new sign-ins stay refused after too many failed ones: from one address, or
    # from every address once the account-wide limit below is reached. The lock ends by itself;
    # sessions already signed in keep working. An ADMIN lock (set via the API) stays permanent.
    # 0 keeps an automatic lock until an administrator clears it, except an administrator's own, which
    # then still ends: after 15 minutes from one address (app/core/sign_in_lockout.py,
    # ADMINISTRATOR_LOCK_MINUTES), and the account-wide pause no sooner than its count has lost a
    # failure (72 minutes by default); the host tool can clear any lock (python dockvault.py accounts
    # --action unlock).
    account_lockout_minutes: int = Field(default=15)
    # The account-wide lock: failed sign-ins to one account from ALL addresses together per 24 hours
    # that refuse new sign-ins from everywhere, as a multiple of rate_limit_login_attempts (the
    # per-address limit). 4 with the default 5 = 20 a day; the count loses one every 24 h / 20 = 72
    # minutes, and while it is full each further failure pauses sign-ins again (see
    # app/core/sign_in_lockout.py). The answer to many addresses guessing at once: attempts on one
    # account are checked one at a time, so no more than this many are checked a day. Its cost,
    # accepted: one failure every 72 minutes keeps new sign-ins to the account paused for everyone.
    account_lockout_backstop_multiplier: int = Field(default=4)
    # Trust X-Forwarded-For ONLY when the immediate peer is one of these networks (CIDR /
    # bare IP, comma-separated). Empty (the default) => trust NO proxy: XFF is ignored and the
    # immediate peer is used (fail-closed — the shipped direct-port-mapped topology has no
    # fronting proxy, so a private-range default would let a direct client forge its IP). Behind
    # a genuine reverse proxy, set this to that proxy's network to get real client IPs. Set
    # trust_all_proxies=true to honour XFF from any peer (only behind a proxy that strips
    # client-supplied XFF).
    trusted_proxies: str = Field(default="")
    trust_all_proxies: bool = Field(default=False)
    # A PEM file of the certificate authorities a single sign-on provider inside the network uses
    # (app/services/oidc_client._default_opener): trusted for the calls to providers only, beside the image's own
    # store. Empty (the default): only the image's store. A file that cannot be read stops every provider call.
    sso_ca_bundle: str = Field(default="")
    # Optional Host-header allowlist (comma-separated hostnames; TrustedHostMiddleware supports
    # a leading '*.' wildcard). EMPTY (the default) => permissive ('*', no Host validation), since a
    # self-hosted vault's served hostname is deployment-specific and unknown at build time. Set it to
    # the served name(s) to reject a forged/unexpected Host / X-Forwarded-Host (the classic primitive
    # for link-poisoning / cache-poisoning). 'localhost'/'127.0.0.1' are always allowed in addition so
    # the container's own /health probe keeps working. An entry may also be a full origin (https://name:port):
    # the first entry that is not a wildcard is the base of every emailed link, so it is the address people open
    # (behind a proxy, the proxy's). An entry with no host name stops the start (app/core/allowed_hosts.py).
    allowed_hosts: str = Field(default="")
    # A PEM bundle of root certificates for direct passkey attestation (app/core/webauthn_settings.py); empty: direct
    # attestation cannot be turned on.
    webauthn_attestation_roots: str = Field(default="")
    # The passkey settings' deployment values (app/core/webauthn_settings.py): what Settings -> Sign-in starts from,
    # and what SETTINGS_LOCKED_KEYS (naming a key, webauthn or *) holds. A list is written comma-separated. An
    # administrator's saved value wins while nothing locks them.
    webauthn_mode: str = Field(default="optional")                    # off, optional or required_for_roles
    webauthn_required_roles: str = Field(default="")                  # among user, external, admin
    webauthn_enrollment_grace_days: int = Field(default=14)           # 1 to 90
    webauthn_sign_in: str = Field(default="user,external")            # among user, external (never admin)
    webauthn_require_uv: bool = Field(default=True)
    webauthn_allowed_algs: str = Field(default="ES256,RS256,EdDSA")   # at least one of ES256, RS256, EdDSA
    webauthn_device_bound_roles: str = Field(default="")              # among user, external, admin
    # Offer a passkey after a sign-in with a password. Off; a new vault's first start turns it on in Settings.
    passkey_offer: bool = Field(default=False)
    rate_limit_vault_attempts: int = Field(default=5)  # Regular users
    rate_limit_vault_attempts_admin: int = Field(default=20)  # Admins get higher limit
    rate_limit_vault_window_seconds: int = Field(default=300)  # 5 minutes
    
    # API Rate Limiting (General)
    rate_limit_api_enabled: bool = Field(default=True)  # Enable general API rate limiting
    rate_limit_api_default: int = Field(default=100)  # Default requests per minute for all API endpoints
    rate_limit_api_default_window: int = Field(default=60)  # 1 minute window
    rate_limit_api_auth: int = Field(default=10)  # Auth endpoints (more restrictive)
    rate_limit_api_auth_window: int = Field(default=60)
    rate_limit_api_upload: int = Field(default=60)  # Upload OPERATIONS (init + complete) per minute
    rate_limit_api_upload_window: int = Field(default=60)
    # Per-CHUNK upload PUTs. One resumable upload is many chunk PUTs, so this must be high enough that
    # a large file never trips it mid-transfer (at the 5 MiB client chunk size, ~15 GB/min ceiling;
    # still bounded against a runaway).
    rate_limit_api_upload_chunk: int = Field(default=3000)
    rate_limit_api_upload_chunk_window: int = Field(default=60)
    rate_limit_api_download: int = Field(default=300)  # File downloads (headroom for many files/ranges)
    rate_limit_api_download_window: int = Field(default=60)
    # Reads the page repeats on a timer (security events, notifications, audit, monitor). Profile photos have a budget
    # of their own (app/core/rate_limiter.py). Lenient so normal polling plus a browsing burst never trips the
    # shared default bucket.
    rate_limit_api_poll: int = Field(default=600)
    rate_limit_api_poll_window: int = Field(default=60)
    # A call's signalling and keep-alive (two-person and group calls), for each signed-in account. A six-person
    # group call (a mesh) sends a few hundred signals a person in its first minute; each route still keeps its own
    # limit per account (900 signals, 60 keep-alives a minute). A request without a valid token is counted in the
    # default class, by address.
    rate_limit_api_call: int = Field(default=1000)
    rate_limit_api_call_window: int = Field(default=60)
    # WebSocket connects per client address (an IPv6 address counted as its /64) per window, which
    # the HTTP rate limiter never sees. The page opens one socket per tab and reconnects no faster
    # than every 5 seconds, so this is far above a browser's use and still bounds a flood of sockets
    # opened by anyone before they say who they are. 0 turns it off. Fails open on a Redis error.
    # See app/core/websocket_guard.py.
    rate_limit_ws_connect: int = Field(default=120)
    rate_limit_ws_connect_window: int = Field(default=60)

    # How many file transfers the deployment carries at once, and what happens to the rest.
    #
    # A transfer costs a bounded amount of memory, whatever the file weighs, so a ceiling here is
    # what turns that into a ceiling on the deployment. Sixteen leaves the measured worst case
    # inside the container limit with a wide margin, and is far more concurrency than a self-hosted
    # vault normally sees; one serving many people at once may raise it. How much memory a vault
    # needs is in docs/resource-budgets.md.
    #
    # Arrivals beyond the ceiling wait rather than being refused, because a burst is normal and a
    # refusal a client cannot distinguish from a broken file is not. Only when the waiting room is
    # also full, or a caller has waited out the timeout, is it told to come back.
    max_concurrent_transfers: int = Field(default=16)
    max_queued_transfers: int = Field(default=32)
    transfer_queue_wait_seconds: float = Field(default=20.0)
    # A request of the web server that waits for a database lock pauses alone, and the others are answered meanwhile
    # (app/core/lock_wait.py). false turns that off, to find out whether it is behind a problem. From the environment
    # only, read at the start.
    pause_on_lock_wait: bool = Field(default=True)
    
    # Security Monitoring Configuration
    security_failed_login_warning: int = Field(default=5)  # Failed logins before WARNING alert
    security_failed_login_critical: int = Field(default=10)  # Failed logins before CRITICAL alert
    security_failed_login_window: int = Field(default=10)  # Time window in minutes
    security_bulk_deletion_threshold: int = Field(default=10)  # Files deleted or replaced in time window
    security_bulk_deletion_window: int = Field(default=60)  # Time window in seconds
    security_alert_retention_days: int = Field(default=90)  # How long to keep resolved alerts
    # The security record (app/core/security_records.py): each failed sign-in in full, with the name typed and
    # the address, for this many days (the panel may change it between the two bounds); alerts lose their
    # names and addresses after the same time.
    security_record_days: int = Field(default=30)
    security_record_min_days: int = Field(default=7)
    security_record_max_days: int = Field(default=365)
    # The most the audit log may record of each kind of personal data (app/core/audit_privacy.py): the
    # panel's recording levels stay at or below these. Names (vault, file and folder): none, fingerprint or
    # full. Names typed at a failed sign-in (no such account): none, fingerprint or full. Email addresses:
    # none or full. IP addresses: none, shortened or full. Browser descriptions: none or full. A value that is
    # none of these refuses to start. With audit_levels in SETTINGS_LOCKED_KEYS each limit is also the level.
    audit_max_names: str = Field(default="full")
    audit_max_signin_names: str = Field(default="full")
    audit_max_emails: str = Field(default="full")
    audit_max_ip: str = Field(default="full")
    audit_max_user_agent: str = Field(default="full")
    # KEEP_NO_ADDRESSES: true keeps no address a client connected from, whole or in part, anywhere that lasts: the
    # audit log records none (as AUDIT_MAX_IP=none), no other table, Redis key, log line, notice or export holds one,
    # and what was stored before is removed after the start (app/core/addresses.py, app/core/address_removal.py).
    # Counts by place go on under a stand-in whose key is only in memory and new every day.
    keep_no_addresses: bool = Field(default=False)
    # The key of the fingerprints the audit log keeps of names recorded at the fingerprint level
    # (app/core/audit_fingerprints.py): at least 32 characters. Empty derives one from ENCRYPTION_KEY.
    audit_fingerprint_key: str = Field(default="")
    # Audit-log retention in days. 0 (the default) keeps every audit row: a deleted record of what
    # happened cannot be brought back, so deleting them is left to the operator. A positive value
    # deletes rows older than that many days; the pruner (app/core/retention.py) does it on a timer.
    # The app only adds rows and deletes old ones; the table is an ordinary one that anyone with
    # database access can change.
    audit_log_retention_days: int = Field(default=0)
    # The rest of the audit log's retention (app/core/audit_retention.py). AUDIT_MIN_RETENTION_DAYS: no row
    # younger is deleted, and the panel cannot go below it. AUDIT_PROTECTED_MIN_DAYS: no administration or
    # security row younger is deleted by age; only .env can lower it. AUDIT_LOG_MAX_MB: a size cap (0 is
    # off) that deletes the oldest rows, never administration or security rows. PLAN_LOG_MAX_DAYS and
    # PLAN_LOG_MAX_MB: ceilings on the maximum and the cap (-1 is none; a ceiling forbids "for ever" and
    # "off").
    audit_min_retention_days: int = Field(default=0)
    audit_protected_min_days: int = Field(default=365)
    audit_log_max_mb: int = Field(default=0)
    # A per-person erase (app/core/person_erase.py) waits, with this true, while any audit row it would change is
    # younger than the protected minimum for its kind (AUDIT_MIN_RETENTION_DAYS for every row, the panel's
    # protected minimum for administration and security rows): for deployments whose records must be kept
    # intact that long. False (the default): an erase runs once its delay has passed.
    erase_blocked_by_protected_minimum: bool = Field(default=False)
    plan_log_max_days: int = Field(default=-1)
    plan_log_max_mb: int = Field(default=-1)
    # How long records are kept is managed in the panel (app/core/settings_registry.py), within the limits
    # set here. A change there that makes records be deleted sooner waits this many days before it takes
    # effect (1-90); any administrator can cancel it meanwhile (app/core/setting_changes.py).
    retention_reduction_delay_days: int = Field(default=7)
    # The pruner (app/core/retention.py): the minutes between two passes (1-1440), the rows it deletes
    # in one transaction (100-100000), and the hold switch's deployment value. RETENTION_HOLD=true stops
    # every deletion of audit rows, security records and alerts, and the panel cannot turn it off.
    log_prune_interval_minutes: int = Field(default=15)
    log_prune_batch_rows: int = Field(default=5000)
    retention_hold: bool = Field(default=False)
    # Compliance access: an auditor's investigation of a vault, approved by a second administrator and told
    # to the vault's owner at once, and legal holds (app/core/compliance_settings.py has each setting's bounds;
    # a value outside them refuses to start). Only .env sets them, never the admin panel. COMPLIANCE_ACCESS:
    # enabled or disabled (holds stay in force). COMPLIANCE_PASSWORD_VAULTS: refuse, with_password or override.
    # COMPLIANCE_EXPORT: allowed or disabled. The rest are days, hours, counts and a switch; a case never
    # widens with a later change here: it uses the stricter of the value at its approval and the current one.
    compliance_access: str = Field(default="enabled")
    compliance_password_vaults: str = Field(default="with_password")
    compliance_export: str = Field(default="allowed")
    compliance_max_access_days: int = Field(default=30)
    compliance_max_total_days: int = Field(default=90)
    compliance_max_case_vaults: int = Field(default=25)
    compliance_export_ttl_hours: int = Field(default=24)
    compliance_hold_confirm_days: int = Field(default=7)
    compliance_hold_purge_delay_days: int = Field(default=7)
    compliance_hold_review_days: int = Field(default=180)
    compliance_view_rate: int = Field(default=600)
    compliance_reveals_per_day: int = Field(default=100)
    compliance_auditor_not_admin: bool = Field(default=False)
    compliance_auditor_grant_days: int = Field(default=365)
    compliance_record_min_days: int = Field(default=2190)

    # Working records (app/core/working_records.py). Each person's notifications are deleted this many days
    # after they arrive, read or not (30-3650; 0, the default, keeps them until the person dismisses them);
    # the panel may change it. The log-access file (LOG_PULL_SINK_PATH) and its two older copies hold
    # LOG_PULL_SINK_MAX_MB in all (3-1000).
    notification_retention_days: int = Field(default=0)
    # How many days an address in an audit row stays in full before it is shortened to its network
    # (app/core/audit_rewrite.py); 0, the default, keeps it as recorded. The panel may change it (a lower number
    # waits the reduction delay).
    audit_ip_full_days: int = Field(default=0)
    log_pull_sink_max_mb: int = Field(default=15)
    # The audit log's integrity chain (app/core/audit_integrity.py): every closed hour of audit rows is
    # sealed, and the seals are chained under a key the database never holds. AUDIT_CHAIN_KEY is that key's
    # secret (at least 32 random characters, not ENCRYPTION_KEY; setup writes one). Unset, the key is
    # derived from ENCRYPTION_KEY, which everyone who holds ENCRYPTION_KEY can then use too. An hour is
    # sealed AUDIT_SEAL_LAG_MINUTES after it closes (0-1440). AUDIT_CHAIN_HEAD_FILE is where the server
    # keeps its own copy of the chain's head, outside the database, on the keys volume.
    audit_chain_key: str = Field(default="")
    audit_seal_lag_minutes: int = Field(default=60)
    audit_chain_head_file: str = Field(default="/app/keys/audit-chain-head.json")
    # The audit log's archive (app/core/audit_archive.py): UTC days older than AUDIT_HOT_DAYS (31-3650) are
    # compressed into daily blocks, each checked against the seals before its rows are removed; nothing is
    # deleted, and `dockvault.py audit unarchive` restores them. The panel can change the window within those
    # bounds. Archiving starts AUDIT_ARCHIVE_START_AFTER_DAYS (0-90) after this release first ran here (the
    # chain's genesis), and again that long after it runs once more following more than 12 hours on an earlier
    # release that wrote to the audit log, or more than 3 days on one or stopped, so going back to an earlier
    # release meanwhile needs no unarchive.
    audit_hot_days: int = Field(default=90)
    audit_archive_start_after_days: int = Field(default=14)
    
    # Logging. Logs go to the container's output; the in-app log access (Settings -> Log access)
    # keeps its own size-capped file (LOG_PULL_SINK_PATH, which creates its own directory). An old
    # .env's LOG_FILE_PATH -- once shipped here but never written -- is ignored like any unknown key.
    log_level: str = Field(default="INFO")
    
    # Admin Configuration
    admin_username: str = Field(default="admin")
    admin_password: str = Field(
        default_factory=lambda: _credential_default('ADMIN_PASSWORD', ""),
        description="Admin password (encrypted)"
    )
    admin_email: str = Field(default="admin@example.com")
    
    # The crypto policy (app/core/crypto_policy.py has each rule; a value it refuses stops the start, naming the
    # .env line). Only .env sets them. In this release two are read: CRYPTO_REWRAP decides whether people get a
    # post-quantum key beside their encryption key, and a CRYPTO_ALLOWED_SUITES that leaves out a suite calls are
    # encrypted with turns calls off. The others are checked and reported, and nothing reads them to
    # choose what to write: they take effect with the post-quantum writer. CRYPTO_ALLOWED_SUITES and
    # CRYPTO_REQUIRED_KEY_SUITES: "default" (the registry's own choice) or a comma list of suite names of
    # docs/crypto-suites.json. CRYPTO_PREFERRED_WRAP_SUITE and CRYPTO_MIN_WRAP_SUITE: a level of the registry's
    # ordered list of wrap levels (wrap_order), the floor never above the preferred one. CRYPTO_REWRAP: on-unlock
    # (the default) or off; admin-run is refused in this release.
    # CRYPTO_ENVELOPE_KDF_COST: the work factor of a new version-2 key envelope, not below the registry's floor (a
    # lower value, like a suite list that leaves out a suite the vault writes, is warned about at the start in this
    # release and refused once the policy takes effect).
    # CRYPTO_PQ_EXPERIMENTAL: off or allow. CRYPTO_PQ_VAULT_OPT_IN: owners-and-admins or admins-only.
    # CRYPTO_PROFILE: default or cnsa2.
    crypto_allowed_suites: str = Field(default="default")
    crypto_preferred_wrap_suite: str = Field(default="p384-v2")
    crypto_min_wrap_suite: str = Field(default="p384-v2")
    crypto_require_pq_for_new_vaults: bool = Field(default=False)
    crypto_rewrap: str = Field(default="on-unlock")
    crypto_required_key_suites: str = Field(default="default")
    crypto_envelope_kdf_cost: int = Field(default=600000)
    crypto_pq_experimental: str = Field(default="off")
    crypto_pq_vault_opt_in: str = Field(default="owners-and-admins")
    crypto_profile: str = Field(default="default")

    # What each of the vault's detectors does when it fires (app/core/tripwire.py): off, observe (the default) or
    # block, which this release does not offer (a line that sets it stops the start). An administrator's saved value
    # (Settings, Activity and records) replaces it unless SETTINGS_LOCKED_KEYS names the key, the group tripwire or *.
    tripwire_mode_response_hit: str = Field(default="observe")       # a decoy's value in a response
    tripwire_mode_decoy_presented: str = Field(default="observe")    # a decoy's value sent in a request
    # The response filter (app/core/response_tripwire.py), which reads each response and request for the decoys'
    # values: off stops it whatever the detectors' modes say (read from here, never from the database, so it works
    # when the settings table cannot be read); on (the default) lets it run. RESPONSE_TRIPWIRE_MAX_BODY_MB (1-64) is
    # the largest response body it holds and reads whole; a larger one is read piece by piece as it goes out.
    response_tripwire: str = Field(default="on")
    response_tripwire_max_body_mb: int = Field(default=4, ge=1, le=64)

    @validator('response_tripwire')
    def validate_response_tripwire(cls, v):
        """on or off, in any case (empty is on): refused at start otherwise."""
        value = str(v or "").strip().lower() or "on"
        if value not in ("on", "off"):
            raise ValueError('RESPONSE_TRIPWIRE must be on or off')
        return value

    @validator('internal_tls', pre=True)
    def validate_internal_tls(cls, v):
        """on, true, 1 or yes; off, false, 0 or no (or empty); in any case, as the compose files read it. Another word
        (y, t, enabled) would leave the database and the cache in one state and the vault in the other, so it is
        refused at start; so is a word with spaces around it, which the compose files do not trim (" on" is off
        there)."""
        if isinstance(v, bool):
            return v
        value = str(v if v is not None else "")
        if value != value.strip():
            raise ValueError("INTERNAL_TLS must be on or off with no spaces around it")
        value = value.lower()
        if value in ("on", "true", "1", "yes"):
            return True
        if value in ("off", "false", "0", "no", ""):
            return False
        raise ValueError("INTERNAL_TLS must be on or off (also true, 1, yes; false, 0, no)")

    @validator('log_level')
    def validate_log_level(cls, v):
        """Validate log level."""
        allowed_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        if v.upper() not in allowed_levels:
            raise ValueError(f'Log level must be one of {allowed_levels}')
        return v.upper()
    
    @validator('sftp_kex_policy')
    def validate_sftp_kex_policy(cls, v):
        """One of the two policies, in any case: refused at start otherwise (see sftp_kex_policy)."""
        value = str(v or "").strip().lower()
        if value not in ("default", "pq-required"):
            raise ValueError('SFTP_KEX_POLICY must be one of default, pq-required')
        return value

    @validator('admin_surface')
    def normalise_admin_surface(cls, v):
        """In any case, without the spaces around it. Which values the start takes is checked with the others in
        _validate_runtime_settings, so its words reach the operator (app/core/surfaces.py, setting_problems)."""
        return str(v or "").strip().lower()

    @validator('deployment_profile')
    def normalise_deployment_profile(cls, v):
        """In lower case, without the spaces around it, an empty line standard; which values the start takes is
        checked with the others in _validate_runtime_settings (app/core/deployment_profile.py, setting_problems)."""
        from app.core.deployment_profile import normalise
        return normalise(v)

    @validator('admin_surface_url')
    def normalise_admin_surface_url(cls, v):
        """Without the spaces around it; checked at start with the others (setting_problems)."""
        return str(v or "").strip()

    @validator('zk_envelope_hold_days')
    def validate_envelope_hold_days(cls, v):
        """0 to 14: refused at start otherwise (see zk_envelope_hold_days)."""
        if not 0 <= int(v) <= 14:
            raise ValueError('ZK_ENVELOPE_HOLD_DAYS must be between 0 and 14')
        return int(v)

    @validator('temp_cred_validity_minutes', 'temp_cred_session_grace_minutes', 'temp_cred_total_lifetime_minutes')
    def validate_positive_minutes(cls, v):
        """Validate that minute values are positive."""
        if v <= 0:
            raise ValueError('Time values must be positive')
        return v
    
    def ensure_directories(self):
        """Ensure required directories exist. Each one a start creates is synced into its parent, as
        every directory stored files need is: a storage path or a host-key directory that does not
        exist yet is made here, at every process start, before anything else would make it."""
        from app.core.durable_write import make_directories

        directories = [
            self.file_storage_path,
            Path(self.sftp_host_key_path).parent,
        ]
        for directory in directories:
            make_directories(directory)


# The host port every shipped compose file publishes SFTP on, unless SFTP_HOST_PORT says otherwise.
STANDARD_SFTP_HOST_PORT = 2322


def advertised_sftp_endpoint(s=None, *, in_container=None):
    """``(host, port)`` that SFTP clients are told to connect to.

    ``host`` is the configured public hostname, or None when none is advertised (the client then uses
    the address it already reached this server on). ``port`` is the configured public port. Without
    one, a server running in a container derives the port its host publishes the way the compose files
    do -- ``SFTP_HOST_PORT``, else the standard 2322 -- because the port it binds inside the container is
    never the one a client reaches. That also covers a deployment whose compose file predates
    ``SFTP_PUBLIC_PORT``: updating by pulling the image does not touch the checkout. Outside a
    container the bind port is the reachable one. Every place that tells a client where SFTP is reads
    it from here, so the device mint and the web dialog cannot disagree.
    """
    s = settings if s is None else s
    host = (getattr(s, "sftp_public_host", "") or "").strip() or None
    port = int(getattr(s, "sftp_public_port", 0) or 0)
    if not port:
        if _is_container_runtime() if in_container is None else in_container:
            port = int(getattr(s, "sftp_host_port", 0) or 0) or STANDARD_SFTP_HOST_PORT
        else:
            port = int(s.sftp_port)
    return host, port


# Pure import-time defaults. ``model_construct`` deliberately bypasses settings sources and
# validation so even malformed ambient environment cannot make helper imports active. Runtime
# bootstrap constructs and validates the real settings, then mutates this stable object in place.
settings = Settings.model_construct()

_runtime_lock = threading.Lock()
_runtime_initialized = False

_JWT_SECRET_PLACEHOLDERS = {
    "your_jwt_secret_key_here", "changeme", "change_this", "changethis", "change_me",
    "secret", "your_secret_key", "your-secret-key", "please_change_me", "jwt_secret",
}
_ADMIN_PASSWORD_SHIPPED_PLACEHOLDERS = {"replace_me"}
_ADMIN_PASSWORD_PLACEHOLDERS = {
    "replace_me", "change_this_secure_password", "changeme", "change_me", "change_this",
    "changethis", "password", "admin", "admin123", "your_admin_password", "your_password_here",
}
_ADMIN_PASSWORD_MIN_LENGTH = 12


def runtime_is_initialized() -> bool:
    """Return whether this process completed runtime initialization."""
    return _runtime_initialized


def _is_container_runtime() -> bool:
    marker = (os.getenv("DOCKER_CONTAINER") or "").strip().lower()
    return marker in {"1", "true", "yes", "on"} or Path("/.dockerenv").exists()


def load_runtime_environment(dotenv_path=None):
    """Load one explicit host dotenv without overriding the process environment.

    Container entrypoints already receive their environment from Compose/orchestration and
    never read a baked or mounted dotenv implicitly. On a host, the default is exactly
    ``cwd/.env``; no parent-directory search occurs. Supplying ``dotenv_path`` is explicit
    and is honored in either environment, which also makes the precedence contract testable.
    """
    if dotenv_path is None:
        if _is_container_runtime():
            return None
        path = Path.cwd() / ".env"
    else:
        path = Path(dotenv_path)
    if path.is_file():
        load_dotenv(dotenv_path=path, override=False)
        return path
    return None


def env_line_refusals(candidate) -> list:
    """The start's refusals that an .env line causes and that need no secret, as (code, message) in the order the start
    checks them (_validate_runtime_settings raises the first). Also asked before a start, by python -m
    app.core.start_check, in a throwaway container of the image about to start."""
    found = []
    from app.core.audit_privacy import env_problems
    unreadable = env_problems(candidate)
    if unreadable:
        found.append((
            "audit-recording-limit-invalid",
            "A recording limit in .env cannot be read: " + "; ".join(unreadable)
            + ". Fix the line in .env, then restart the vault (python dockvault.py restart).",
        ))

    # Where the administration is served (ADMIN_SURFACE and the settings beside it), in words that name the line: a
    # value the start does not take stops it, on a combined deployment too. Not secrets, so each value is named.
    from app.core.surfaces import setting_problems as admin_surface_problems
    wrong = admin_surface_problems(candidate)
    if wrong:
        found.append((
            "admin-surface-invalid",
            "; ".join(wrong) + ". Fix the line in .env, then restart the vault (python dockvault.py restart).",
        ))

    # What kind of deployment this is (DEPLOYMENT_PROFILE), in the same words: a value that is not a profile, and
    # with personal a way of serving the administration other than on demand or an .env line that sets one of its
    # values to another, stop the start. Not secrets, so each value is named.
    from app.core.deployment_profile import setting_problems as profile_problems
    wrong = profile_problems(candidate)
    if wrong:
        found.append((
            "deployment-profile-invalid",
            "; ".join(wrong) + ". Fix the line in .env, then restart the vault (python dockvault.py restart).",
        ))
    return found


def allowed_hosts_refusal(candidate):
    """The start's refusal of ALLOWED_HOSTS as (code, message), or None. Asked before a start as well
    (app/core/start_check.py)."""
    # An ALLOWED_HOSTS entry with no host name to check would otherwise be dropped (with it alone, no Host check at
    # all) or stop the API with a traceback. Host names are not secrets, so the entry is named.
    from app.core.allowed_hosts import problems as allowed_hosts_problems
    unreadable = allowed_hosts_problems(candidate.allowed_hosts)
    if unreadable:
        return (
            "allowed-hosts-invalid",
            "ALLOWED_HOSTS has an entry with no host name that can be read: " + ", ".join(unreadable)
            + ". Write each entry as a name (vault.example.com), a wildcard (*.example.com) or an address "
            "(https://vault.example.com:8443), then restart the vault (python dockvault.py restart).",
        )
    return None


def component_refusal(component: str, candidate):
    """The start's refusal of the process ``component`` (API, SFTP) under the deployment's profile, as (code, message),
    or None. Asked before a start as well (app/core/start_check.py)."""
    from app.core.deployment_profile import refuse_component
    refused = refuse_component(component, candidate)
    if refused:
        return ("deployment-profile-component",
                refused + ". Take it out of the deployment (RUN_SFTP, the split layout).")
    return None


def _validate_runtime_settings(candidate: Settings) -> None:
    required = {
        "DATABASE_URL": candidate.database_url,
        "ENCRYPTION_KEY": candidate.encryption_key,
        "JWT_SECRET_KEY": candidate.jwt_secret_key,
    }
    if any(not (value or "").strip() for value in required.values()):
        raise RuntimeBootstrapError(
            "required-secret-missing",
            "One or more required runtime credentials are unavailable.",
        )

    try:
        Fernet(candidate.encryption_key.encode())
    except Exception:
        raise RuntimeBootstrapError(
            "encryption-key-invalid",
            "The configured file-encryption key is invalid.",
        ) from None

    jwt_secret = (candidate.jwt_secret_key or "").strip()
    if len(jwt_secret) < 32 or jwt_secret.lower() in _JWT_SECRET_PLACEHOLDERS:
        raise RuntimeBootstrapError(
            "jwt-secret-weak",
            "The JWT signing secret is missing, too short, or a known placeholder.",
        )

    for code, message in env_line_refusals(candidate):
        raise RuntimeBootstrapError(code, message)

    from app.core.audit_fingerprints import key_problem
    weak = key_problem(candidate)
    if weak:
        raise RuntimeBootstrapError("audit-fingerprint-key-weak", weak + ".")

    from app.core.audit_chain_keys import key_problem as chain_key_problem
    weak = chain_key_problem(candidate)
    if weak:
        raise RuntimeBootstrapError("audit-chain-key-weak", weak + ".")

    refused = allowed_hosts_refusal(candidate)
    if refused:
        raise RuntimeBootstrapError(*refused)

    if (candidate.jwt_algorithm or "").strip() not in {"HS256", "HS384", "HS512"}:
        raise RuntimeBootstrapError(
            "jwt-algorithm-invalid",
            "The JWT algorithm must be an exact supported HMAC algorithm.",
        )

    admin_password = (candidate.admin_password or "").strip()
    if admin_password:
        lowered = admin_password.lower()
        strict = (candidate.environment or "").strip().lower() != "development"
        weak = lowered in _ADMIN_PASSWORD_SHIPPED_PLACEHOLDERS
        weak = weak or (strict and lowered in _ADMIN_PASSWORD_PLACEHOLDERS)
        weak = weak or (strict and len(admin_password) < _ADMIN_PASSWORD_MIN_LENGTH)
        if weak:
            raise RuntimeBootstrapError(
                "admin-bootstrap-password-weak",
                "The bootstrap administrator password is weak or a known placeholder.",
            )


def _install_settings(candidate: Settings) -> None:
    # Preserve object identity for the many modules that import ``settings`` directly.
    for field_name in Settings.model_fields:
        setattr(settings, field_name, getattr(candidate, field_name))


def unreadable_settings(exc: ValidationError) -> str:
    """The sentence of a start refused for settings that cannot be read, with the name of each and never its value."""
    names = sorted({str(error["loc"][0]).upper() for error in exc.errors() if error.get("loc")})
    return "One or more runtime settings have an invalid value" + (": " + ", ".join(names) if names else ".")


def initialize_runtime(*, dotenv_path=None, master_password=None, interactive=True) -> Settings:
    """Initialize credentials, validated settings, and runtime directories exactly once."""
    global _runtime_initialized
    with _runtime_lock:
        if _runtime_initialized:
            return settings

        load_runtime_environment(dotenv_path)
        try:
            credential_manager.unlock_or_raise(
                master_password=master_password,
                interactive=interactive,
            )
        except CredentialUnlockError as exc:
            raise RuntimeBootstrapError(exc.code, exc.safe_message) from None

        try:
            candidate = Settings()
        except ValidationError as exc:
            raise RuntimeBootstrapError("settings-invalid", unreadable_settings(exc)) from None

        _validate_runtime_settings(candidate)
        try:
            candidate.ensure_directories()
        except OSError:
            raise RuntimeBootstrapError(
                "runtime-directory-unavailable",
                "A required runtime directory could not be created or accessed.",
            ) from None

        _install_settings(candidate)
        _runtime_initialized = True
        return settings


def bootstrap_entrypoint(component: str, *, dotenv_path=None, master_password=None, interactive=True) -> Settings:
    """Initialize one server process or exit nonzero with a sanitized operator error. ``interactive``: whether an
    encrypted credential store may ask for its master password on the terminal (the web and SFTP servers may; the
    administration's own process on demand, whose standard input is its launcher's, never does)."""
    # First, so that whatever the start says reaches the container's log as it says it.
    from app.core.container_output import line_by_line
    line_by_line()
    try:
        active = initialize_runtime(
            dotenv_path=dotenv_path,
            master_password=master_password,
            interactive=interactive,
        )
        # A process the deployment's profile does not run (the SFTP server on a personal deployment) stops here.
        refused = component_refusal(component, active)
        if refused:
            raise RuntimeBootstrapError(*refused)
        # Import only after credentials/settings are installed; database.py is import-safe
        # and this explicit call constructs the SQLAlchemy/Redis consumers once. Only the web server
        # carries the transfers the ceiling admits, so only its pool is sized from the ceiling.
        from app.core.database import initialize_consumers
        initialize_consumers(carries_transfers=component == "API")
    except RuntimeBootstrapError as exc:
        print(
            f"DockVault {component} startup failed [{exc.code}]: {exc.safe_message}",
            file=sys.stderr,
        )
        raise SystemExit(1) from None

    from app.core.addresses import keeps_addresses
    if not keeps_addresses(active):
        from app.core.container_output import errors_without_addresses
        errors_without_addresses()
    if active.plan_log_pull and len((active.log_token_pepper or "").strip()) < 32:
        print(
            "DockVault startup warning: log-pull remains disabled until a strong token pepper is configured.",
            file=sys.stderr,
        )
    return active
