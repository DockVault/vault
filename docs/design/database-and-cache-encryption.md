# Encrypted connections to the database and the cache

Status: built for 0.40.0. On by default for a new setup; an existing deployment turns it on with
`python3 dockvault.py update` (or `python3 dockvault.py tls on`).

## What is encrypted

A self-hosted vault is four containers on one Docker network: the vault itself (`vault`, or `vault-api` and
`vault-sftp`), PostgreSQL (`vault-db`) and Redis (`vault-redis`). Until 0.40.0 the vault spoke to PostgreSQL and
Redis in plain text on that network, and Redis asked for a password only when `REDIS_PASSWORD` was set.

With `INTERNAL_TLS=on` in `.env`:

- **PostgreSQL** serves TLS only. A connection over the network that does not start TLS is refused
  (`hostnossl ... reject`), and one that does must still give the database password (`scram-sha-256`). The
  vault connects with `sslmode=verify-full`: it checks that the server's certificate was issued by this
  installation's authority and names `vault-db`. Every connection the vault makes goes through one engine
  (`app/core/database.py`), so this covers the web server, the SFTP server, the start-up schema steps, the
  background work and the commands `dockvault.py` runs inside the vault container.
- **Redis** listens with TLS only (`tls-port 6379`, `port 0`): there is no plain-text port. It requires a password,
  and the vault checks the server's certificate and that it names `vault-redis`. That covers every Redis client:
  the shared client, the rate limiter's probe, the live updates' subscription, and the SFTP server's listener for
  ended sessions.
- Both servers accept TLS 1.3 only. Both certificates are ECDSA P-384, signed with SHA-384.

What it answers: anyone who can read or change traffic on the Docker network or the host's bridge (another
container on the same network, a compromised sidecar, a packet capture on the host) no longer reads the queries and
results (file names, sessions, wrapped keys, the audit log) or the cache (sign-in counters, session hashes, live
events), and cannot pose as the database or the cache to the vault. Redis no longer answers anyone who reaches it
without the password.

## Defaults

The rule: helpful security is on by default unless it is an edge case or cannot be undone. This can be undone
(`INTERNAL_TLS=off` and a restart), costs little, and needs nothing the operator has to know. So:

- `python3 dockvault.py setup` writes `INTERNAL_TLS=on` and a random `REDIS_PASSWORD` into a new `.env`, and makes
  the certificates before the first start.
- The vault's own default, with no `INTERNAL_TLS` line at all, is off. That keeps a deployment that has not been
  updated by the tool (an older `.env`, or a deployment provisioned by other means) working as before; the
  compose files read a missing line as `off` too.
- `.env.example` ships `INTERNAL_TLS=on`.

## Certificates

Each installation has its own private certificate authority, made by `dockvault.py` on the host. Nothing is
downloaded and no public authority is involved.

| File (beside `.env`) | What | Mode | Mounted into |
| --- | --- | --- | --- |
| `tls/ca-key.pem` | the authority's private key | 600 | nothing (only the one-shot container that issues) |
| `tls/ca/ca.pem` | the authority's certificate | 644 | the vault containers, read-only, at `/app/tls` |
| `tls/db/server.pem`, `server-key.pem`, `ca.pem` | the database's certificate and key | 644 / 600 | `vault-db`, read-only, at `/tls` |
| `tls/redis/server.pem`, `server-key.pem`, `ca.pem` | the cache's certificate and key | 644 / 600 | `vault-redis`, read-only, at `/tls` |

`tls/` itself is 700, `tls/db` and `tls/redis` 700. Each container sees only its own folder: the vault never sees a
private key, and the database never sees the cache's. The database and cache containers start as root (as their
official images do), copy their key into a memory-only folder owned by their own user (`postgres`, `redis`) with
mode 600, and then drop to that user; PostgreSQL refuses a key that others can read, and this way the host's file
modes never have to match a user inside the container.

The certificates are made by a short-lived container of the deployment's own image
(`python -m app.core.internal_tls ensure`), with no network, a read-only root, every capability dropped and the
host user's id (the owner of `tls/`), using the image's `cryptography` library. The host needs only Docker, on
Linux, macOS and Windows alike.

- **The authority:** valid 3 years. It may only sign for `vault-db`, `vault-redis`, `localhost` and `127.0.0.1`
  (a critical name constraint), and only end certificates (path length 0).
- **The database and cache certificates:** valid 1 year, for their service name plus `localhost` and `127.0.0.1`
  (the checks inside the container), for server authentication only.
- **Renewal:** every `setup`, `start`, `restart` and `update` runs the issuer before it starts the containers. It
  makes what is missing, renews a server certificate with fewer than 90 days left, and renews the authority (and so
  both certificates) with fewer than 180 days left; the containers it then starts read the new files. A deployment
  restarted at least every nine months never meets an expired certificate. `python3 dockvault.py tls renew` renews
  everything now and restarts; `python3 dockvault.py tls status` (and `status`) show the dates and warn when one
  is near its end.
- A certificate that expires while the vault runs breaks new connections, not open ones: the vault's pool opens a
  connection when it needs one, so expect errors after the date. `status` warns 30 days ahead.

## Existing deployments

`python3 dockvault.py update`, moving to a release that has this (0.40.0 or later), turns it on when `.env` has no
`INTERNAL_TLS` line:

1. It pulls (or builds) the new image, as before.
2. It writes a random `REDIS_PASSWORD` if `.env` has none, and `INTERNAL_TLS=on`.
3. It makes the authority and the certificates with the new image.
4. It recreates the services: Compose starts PostgreSQL and Redis first, waits until each answers its health
   check (over TLS), then the vault.
5. It waits for the vault to report healthy, which needs the database and the cache.

If the vault does not come back, update puts `INTERNAL_TLS` and `REDIS_PASSWORD` back as they were, starts the
deployment again without encryption, says so, and leaves the new version in place. The data is never touched:
PostgreSQL keeps its data folder (only how it accepts connections changes), and Redis holds only a cache.

An explicit `INTERNAL_TLS=off` is kept: update says the connections are not encrypted and how to turn them on.
Going back to a release older than 0.40.0 sets `INTERNAL_TLS=off` first (an older vault cannot speak TLS to
Redis), and says so.

By hand, without update: `python3 dockvault.py tls on` does steps 2 to 5 for the version already running, and
`python3 dockvault.py tls off` undoes it. An operator who drives Compose directly runs `python3 dockvault.py tls
renew` once (it makes the files), sets `INTERNAL_TLS=on` and a `REDIS_PASSWORD` in `.env`, and runs
`docker compose -f docker-compose.secure.yml up -d --force-recreate`.

## How an operator checks it

- `python3 dockvault.py tls status`: whether it is on, each certificate's dates, and what the database and the
  cache answer (it asks each over TLS from inside its own container, and asks the database whether the vault's own
  connections use TLS: `pg_stat_ssl`).
- By hand: `docker exec vault-db psql -U sftp_user -d sftp_db -c "select ssl, version from pg_stat_ssl join
  pg_stat_activity using (pid) where usename = 'sftp_user'"` lists the vault's connections, each with `ssl = t`.
- `docker exec vault-redis redis-cli ping` still works: inside the cache's container `redis-cli` goes through a
  local socket that only that container can reach, with the password from its environment. A connection to port
  6379 without TLS gets no answer.

## What it does not cover

- **Client certificates.** The vault proves itself to PostgreSQL and Redis with their passwords, not with a
  certificate. Mutual TLS would put a private key inside the vault container, which today holds none of these.
- **Traffic inside one container.** The tool's own checks that run inside the database container (the password
  probe before a start, the checks above) connect to that container itself: they use TLS where the server requires
  it, but they do not verify the name, since nothing leaves the container. The same holds for `redis-cli` over the
  local socket.
- **Data at rest.** This changes nothing about how PostgreSQL stores its files or how the vault encrypts files;
  see the at-rest design notes.
- **The hosted service's provisioning,** which another team runs. A deployment with its own database or cache can
  pass its own certificates through the same settings: `INTERNAL_TLS=on`, and `INTERNAL_TLS_CA_FILE` naming the
  authority (or bundle) that issued the servers' certificates, which must name the hosts in `DATABASE_URL` and
  `REDIS_HOST`.
- **A host that is already compromised.** Whoever is root on the host reads `.env` and `tls/` and the containers'
  memory. This protects the network between the containers, not the host.
- **User-namespace-remapped Docker engines.** There, root inside a container is not root on the host and cannot read
  a key the host's root owns. `dockvault.py` says so when it finds such an engine; give `tls/db` and `tls/redis` to
  the mapped user, or turn this off.
