FROM python:3.15-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1

# Patch base-OS packages against the alpine security repository. The pinned base image is rebuilt
# less often than the repo publishes fixes, so it can still carry an openssl (libcrypto3/libssl3)
# with fixed HIGH CVEs installed -- which the release image scan (grype --fail-on high) rejects.
# Upgrading here pulls the patched packages at build time; --no-cache keeps the apk index out of the
# layer. The base digest stays pinned, so the starting point is still reproducible.
RUN apk --no-cache upgrade

# No SQLite in the image. The vault keeps its data in PostgreSQL, and nothing that runs here (the
# application, its locked dependencies, the commands the host tool runs in the container) imports
# Python's sqlite3. The base installs Alpine's sqlite-libs only for that module: .python-rundeps, the
# virtual package that holds Python's own run-time libraries, lists libsqlite3.so.0. Dropping that one
# entry lets apk remove the library (nothing is fetched: --no-network), and the module that needs it
# goes too, so `import sqlite3` fails as on a Python built without SQLite instead of finding a module
# whose library is gone. Every other library the virtual package lists stays, and the modules that
# load them are imported below. A base that no longer lists the library there stops the build, so
# that a changed base is looked at again rather than guessed at.
RUN rundeps="$(apk info -R .python-rundeps | grep '^so:')" \
    && { printf '%s\n' "$rundeps" | grep -qx 'so:libsqlite3\.so\.0' \
         || { echo "the base's .python-rundeps no longer lists libsqlite3.so.0: see the SQLite removal step" >&2; exit 1; }; } \
    && apk add --no-cache --no-network --virtual .python-rundeps $(printf '%s\n' "$rundeps" | grep -vx 'so:libsqlite3\.so\.0') \
    && ! apk info -e sqlite-libs \
    && rm /usr/local/lib/python3.14/lib-dynload/_sqlite3.cpython-314-*.so \
    && python -c 'import importlib.util, sys; sys.exit(importlib.util.find_spec("_sqlite3") is not None)' \
    && python -c 'import _bz2, _ctypes, _curses, _curses_panel, _dbm, _gdbm, _hashlib, _lzma, _ssl, _uuid, _zstd, readline, zlib'

WORKDIR /app

# Bound DNS resolution so a Redis (or DB) outage fails FAST. socket_connect_timeout does NOT
# cover getaddrinfo, so a dead/removed host can stall name resolution for ~8s per attempt —
# which made every Redis call (login throttle, security monitor, broadcasts) crawl during an
# outage. RES_OPTIONS is baked into the image (portable to every deployment), unlike a
# docker --dns-option. timeout:1 attempts:1 => ~1s fail.
ENV RES_OPTIONS="timeout:1 attempts:1"

# Install the fully resolved, hash-locked production dependencies first for layer caching.
# The healthcheck uses Python's standard library, so the runtime needs no apt packages.
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
    && pip check \
    && python -m pip uninstall --yes pip

# The standard library is the base image's own, unmodified. Earlier images copied two files over it
# from a reviewed CPython snapshot; once the base carried those fixes and newer ones, the copy could
# only take a file back to an older version, so it was retired. A future patch to the standard
# library must first check the base image's own file hash, so that a base which has moved on fails
# the build instead of being quietly undone.

# Copy application code
COPY . .

# Runtime data directories (config.ensure_directories() and the SFTP server also
# create these, but pre-making them keeps volume mounts clean). `brand` holds
# admin-uploaded logo/favicon assets and is backed by a writable named volume
# so uploads survive a restart even under the read-only root fs; pre-making it here
# (before the chown below) means a fresh volume mounted over it inherits appuser
# ownership, so the non-root process can write uploads into it.
RUN mkdir -p storage logs keys certs brand

# The vault container handles untrusted uploads / SFTP / at-rest crypto, so
# root-in-container is the most valuable to drop. chown /app so the runtime dirs (storage/
# logs/keys/certs) are appuser-owned, and a fresh named volume mounted over them inherits it.
ENV PYTHONDONTWRITEBYTECODE=1
# A line the vault prints is in `docker logs` at once, also the last one before it stops.
ENV PYTHONUNBUFFERED=1
# One parser decides the client address: app.core.net_utils, from TRUSTED_PROXIES. The app starts
# uvicorn with proxy_headers off; this also empties uvicorn's own trusted list (127.0.0.1 and ::1 by
# default) for anyone who launches the app with the uvicorn command line instead, which would otherwise
# believe X-Forwarded-For from a loopback peer.
ENV FORWARDED_ALLOW_IPS=""
# The page's scripts, styles and pages are compressed here, once, and never while a request waits
# (app/core/page_files.py). In this step, so that the copies are in the image once.
RUN adduser -D -u 10001 appuser && python -B -m app.core.page_files && chown -R appuser:appuser /app

# NOTE: we deliberately do NOT `USER appuser`. The container starts as root so the entrypoint
# (docker-entrypoint.py) can chown persistent volumes that an OLDER, root-era image may have
# created root-owned — otherwise an in-place UPGRADE to this non-root image BRICKS the
# container (the non-root app can't read its SSH host key, and worse, its stored
# /app/storage files). The entrypoint runs as root ONLY for that brief fixup, then DROPS to
# appuser (uid 10001) before exec'ing the command — so the workload never runs as root
# (the postgres/redis official-image pattern). SFTP needs no runtime root (paramiko
# app-level server; no OS chroot/chown; binds 2222 > 1024). Defense-in-depth is preserved:
# the actual web/SFTP processes run as appuser.

# App version. By default the image self-reports the baked VERSION file (copied by `COPY . .`
# above and read by app/config/branding.py). A CI/release build MAY override it with
# `--build-arg APP_VERSION=x.y.z`; an empty value (the default) falls back to the VERSION file.
ARG APP_VERSION=
ENV BRAND_APP_VERSION=${APP_VERSION}

# Standard OCI identity. Release builds replace the development defaults with the exact
# public source URL, semantic version, and tested commit before publication.
ARG OCI_SOURCE=https://github.com/DockVault/vault
ARG OCI_VERSION=development
ARG OCI_REVISION=unknown
LABEL org.opencontainers.image.source=${OCI_SOURCE} \
      org.opencontainers.image.version=${OCI_VERSION} \
      org.opencontainers.image.revision=${OCI_REVISION} \
      org.opencontainers.image.licenses=AGPL-3.0-only

# 8000 - FastAPI web UI / API
# 2222 - SFTP
EXPOSE 8000 2222

# Health check (stdlib only): the app's /health over API_USE_HTTPS / API_PORT, and -- when SFTP runs in
# this container -- the SFTP half's heartbeat, as reported there. See app/core/healthcheck.py.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=5 \
    CMD ["python", "-B", "-m", "app.core.healthcheck"]

# Root-init entrypoint: fix volume ownership, then drop to appuser and exec the CMD (below)
# or any compose/worker-supplied command. Idempotent + cheap when volumes are already owned.
ENTRYPOINT ["python", "/app/docker-entrypoint.py"]

# Default: run BOTH the web/API process (8000) and the SFTP server (2222) in one
# container, so a combined deployment exposes SFTP without needing a
# second container or a shared volume. run_combined.py supervises both and exits
# if either dies, so the container's restart policy recreates the whole thing.
# The dev stack and the bundle composer override this with an explicit
# `command: ["python", "-m", "app.api.api_server"]` / `["python", "-m", "app.sftp.sftp_server"]`.
CMD ["python", "run_combined.py"]
