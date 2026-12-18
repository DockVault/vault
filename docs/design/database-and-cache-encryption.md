# Encrypted connections to the database and the cache

Status: built for 0.40.0. On by default for a new setup (except on Docker Desktop, where it is not proven yet, and on
an engine that remaps users); an existing deployment turns it on with `python3 dockvault.py update` (not on Docker
Desktop) or `python3 dockvault.py tls on`.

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
- Both servers accept TLS 1.3 only, and the vault's clients nothing older than TLS 1.2 (a database or cache of
  the operator's own may speak 1.2). Both certificates are ECDSA P-384, signed with SHA-384.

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
- `python3 dockvault.py update` to 0.40.0 or later writes a random `REDIS_PASSWORD` wherever `.env` has none, and
  turns encryption on where `.env` has no `INTERNAL_TLS` line (below).
- A new volume set (`python3 dockvault.py volumes`, or setup's "deploy a new set") keeps the source `.env`'s
  `INTERNAL_TLS` line, an empty one included (that is off, as update reads it); with no line it follows setup: on,
  except on Docker Desktop and on an engine that remaps users, where it is off and that is said.

## Certificates

Each installation has its own private certificate authority, made on the host at setup. Nothing is downloaded and no
public authority is involved.

| File (beside `.env`) | What | Mode | Mounted into |
| --- | --- | --- | --- |
| `tls/ca-key.pem` | the authority's private key | 600 | nothing that runs (only the one-shot containers that issue, and that give `tls/` back to the host user) |
| `tls/ca/ca.pem` | the authority's certificate, then, until a start runs on it, any it replaced (below) | 644 | the vault containers, read-only, at `/app/tls` |
| `tls/ca/vault-db.pem`, `vault-redis.pem` | copies of the two server certificates (no key), so the vault can warn before one ends | 644 | the same |
| `tls/db/server.pem`, `server-key.pem`, `ca.pem` | the database's certificate and key | 644 / 600 | `vault-db`, read-only, at `/tls` |
| `tls/redis/server.pem`, `server-key.pem`, `ca.pem` | the cache's certificate and key | 644 / 600 | `vault-redis`, read-only, at `/tls` |
| `tls/dates.json` | each certificate's dates (names and dates only) | 644 | nothing; `dockvault.py status` reads it |

`tls/` itself is 700, `tls/db` and `tls/redis` 700. Each container sees only its own folder: the vault never sees a
private key, and the database never sees the cache's. The database and cache containers start as root (as their
official images do), copy their key into a memory-only folder owned by their own user (`postgres`, `redis`) with
mode 600, and then drop to that user; PostgreSQL refuses a key that others can read, and this way the host's file
modes never have to match a user inside the container. A key whose mode lets other users read it (one copied back
by hand, for example) is given mode 600 again by the next start, and `python3 dockvault.py tls status` names it
until then.

The certificates are made by a short-lived container of the deployment's own image
(`python -m app.core.internal_tls ensure`), with no network, a read-only root, every capability dropped and the
image's `cryptography` library. On a rootful engine it runs as the owner of `tls/`, so the files are the host
user's (an engine that cannot be asked is taken for a rootful one, except on Windows); on a rootless engine as the
engine's own user; on Docker Desktop, whose file sharing maps owners itself, as root (the image names no user of its
own) with only the two capabilities it needs to write into the shared folder. Colima, OrbStack and Rancher Desktop
report themselves as a plain Linux engine, so they are treated as one and get encryption on, as a server does,
without having been tried. The switch's proof from the vault's side and its way back cover them for update and
`tls on` only: a fresh setup writes `on` with no marker, so a first start that fails is not put back, and
`python3 dockvault.py tls off` then turns it off. On Windows every engine counts as Docker Desktop, Rancher Desktop
included. Where Docker made a `tls` folder itself, owned by root, a second one-shot container of the same image gives `tls/` back to the host user (below):
it mounts `tls/` too, and only changes owners. The host needs only
Docker, on Linux, macOS and Windows alike. A run that is stopped halfway leaves at most a hidden temporary file,
which the next run removes; every file is written whole and then moved into place. A shared folder that refuses to
set a file's mode does not stop it: each file is made with its mode, which the umask can only narrow.

Docker Desktop (Windows and macOS) has not been tried yet, so setup there writes `INTERNAL_TLS=off`, update leaves a
`.env` with no `INTERNAL_TLS` line as it is, and a new volume set made from such a `.env` gets off; each says that
`python3 dockvault.py tls on` turns it on once the deployment runs; that switch is proven from the vault's side and
put back if it fails, as on any host.

- **The authority:** valid 10 years. It may only sign for `vault-db`, `vault-redis`, `localhost` and `127.0.0.1`
  (a critical name constraint), and only end certificates (path length 0).
- **The database and cache certificates:** valid 5 years, for their service name plus `localhost` and `127.0.0.1`
  (the checks inside the container), for server authentication only.
- **Why so long.** Nothing revokes these certificates (there is no revocation list and no responder). What ends a
  key someone took is a new authority: `python3 dockvault.py tls renew`, and once the restart is healthy the authority
  it replaced is no longer trusted (below), so nothing it signed passes any more. A short life would also end a key
  nobody knows was taken, sooner. But the authority can sign only for the two service names and the local names, its
  key never leaves `tls/` on the host, and the servers are reached only on the deployment's own network: whoever
  could take the key from there already holds `.env`. What a short life adds is an outage. Docker restarts the
  containers after a reboot without running the renewal, so a deployment that is left alone would lose its database
  the day a certificate ends.
- **Renewal:** every `setup`, `start`, `restart` and `update` runs the issuer before it starts the containers. It
  makes what is missing and renews a certificate once less than half of its life is left (the servers' after two and
  a half years, the authority, and with it both servers, after five); the containers it then starts read the new
  files. `python3 dockvault.py tls renew` renews everything now and restarts.
- **A renewed authority never breaks a running deployment, and ends the old one once it runs.** The renewal writes
  before anything is restarted, and the start after it can fail or be stopped. So `tls/ca/ca.pem` holds the new
  authority first and then the one it replaced (at most three in all; three renewals in a row, each followed by a
  start that failed, push the oldest out, and a database or cache still running on certificates from it is then not
  trusted until a start brings them up on the new ones). The running vault reads that file at each new
  connection and trusts both the certificates the running database and cache still present and the new ones. Once a
  start, restart, update or `tls renew` that started every container again on the new certificates has come back
  healthy, `dockvault.py` runs the issuer once more (`ensure --drop-previous`): every `ca.pem` then holds the current
  authority alone, with nothing restarted, since the servers already present its certificates. A deployment that is
  never started by the tool after a renewal (Docker restarts it by itself) drops the old authority at the first
  start after 90 days, or when it is no longer in date. To end every earlier authority at once without the tool's
  start, stop the deployment, delete `tls/`, and start it with `python3 dockvault.py start`: a new folder keeps
  nothing.
- **Warnings.** The vault warns its administrators 60 days before any of the three ends: a banner on the
  administration pages with the date and what to run, and a warning in its log once a day. `/health`, which anyone
  can ask for, says nothing of it (not even whether the connections are encrypted). `python3 dockvault.py tls status`
  (and `status`) show the dates and warn from the same day.
- A certificate that ends while the vault runs breaks new connections, not open ones: the vault's pool opens a
  connection when it needs one, so expect errors after the date.

The database's health check (`pg_isready`) still goes over the container's own local socket: it says the server is
up, as before. The cache's health check connects over TLS, by the name in its certificate, with the password.

## Existing deployments

What follows is the tool of 0.40.0 or later, so update the checkout first (`git pull`, or `git checkout v0.40.0`).
The `dockvault.py` of an older release moves the deployment to the new version but knows nothing of this: the
connections stay unencrypted until `python3 dockvault.py tls on`, run afterwards with the new tool.

`python3 dockvault.py update`, moving to a release that has this (0.40.0 or later), first writes a random
`REDIS_PASSWORD` wherever `.env` has none (and gives none from a file), whether the connections end up encrypted or
not: the cache then answers no one without it, and every release reads that line. The update itself then runs as
before, unencrypted. Once the new version reports healthy, and `.env` has no `INTERNAL_TLS` line, it turns
encryption on:

1. **What would make it fail, or change something else, first.** It asks the running database two things over its
   local socket. If the vault's password is still stored in the older md5 form (a database first made with
   `password_encryption=md5`), the encrypted connections, which require `scram-sha-256`, could not sign in: it stops,
   changes nothing, and gives the command that stores the password again
   (`docker exec -it vault-db psql -U sftp_user -d sftp_db -c '\password sftp_user'`, then `VAULT_DB_PASSWORD` from
   `.env`). If the data folder's `pg_hba.conf` has rules the image does not write itself, it names their lines: while
   encryption is on the database uses its own rules instead (TLS and a password for every network connection, its
   local socket as before), so a client those lines let in (a backup or reporting role) must then connect that way.
   Update leaves the switch to the operator in that case; `tls on` says the same and goes ahead. The same when the
   database cannot be asked at all (it is not running, or its local socket asks for a password): update says so and
   changes nothing, and `tls on` says it goes ahead without those two checks.
2. **The certificates,** made with the image that runs, before anything in `.env` changes. If they cannot be made,
   nothing is changed.
3. **A marker** beside them, `tls/switching.json`, holding what `INTERNAL_TLS` was (no line, or `off`).
4. **`INTERNAL_TLS=on`** in `.env` (and a random `REDIS_PASSWORD` if there is still none). Every other line of `.env`
   is kept as it was.
5. **The recreate:** Compose starts PostgreSQL and Redis first, waits until each answers its health check, then the
   vault.
6. **The proof, from inside the vault.** Reporting healthy is not enough: the vault stays up through a cache outage.
   The tool runs `python -m app.core.internal_tls probe` in the vault's web container, with the vault's own settings:
   the vault must run with `INTERNAL_TLS` on (an encrypted connection alone proves nothing: with it off the
   database's driver still encrypts when the server offers it, without checking the certificate), a query must reach
   the database over a connection the database says is encrypted (`pg_stat_ssl`), and the cache must answer a ping. Then it asks the database whether every connection of the vault uses TLS. Once all of that
   holds, the marker is removed.

If any of it fails, the tool puts the `INTERNAL_TLS` line back as the marker says (removed, or `off`), removes the
marker, starts the deployment again without encryption, says why with the last log lines, and leaves the new
version in place. If the deployment does not come back even then, it says so in red, and update ends in failure
(exit status 1) without the sign-in address. With no line put back, every later update tries again (not on Docker
Desktop, where update never turns it on by itself; a fault may have been the version's), which the message says,
with what stops it: `python3 dockvault.py tls off` writes `INTERNAL_TLS=off`. A `REDIS_PASSWORD` it wrote stays: it works without encryption too. The data is never touched:
PostgreSQL keeps its data folder (only how it accepts connections changes), and Redis holds only a cache. If the run
is interrupted after step 3 (the terminal closed, the host restarted), the next `python3 dockvault.py start`,
`restart` or `update` finds the marker and finishes the same check, keeping encryption on when it is proven and
putting the line back when not (an update that does so tries nothing more about it that run).

An explicit `INTERNAL_TLS=off` is kept: update says the connections are not encrypted and how to turn them on. The
words are those the compose files read: on, true, 1 or yes; off, false, 0 or no. Any other word (`y`, `enabled`) is
refused by the vault at start and by the tool before it starts anything, since the database and the cache would
read it as off; so is a word with spaces around it inside quotes (`INTERNAL_TLS=" on"`), which the compose files do
not trim. So is a `.env` with more than one `INTERNAL_TLS` line: Compose reads the last one and the tool the
first, and the tool would say the connections are encrypted when they are not. The tool refuses to start, change or
renew anything until one line is left, and `status` says why. A line that begins with `export ` (a `.env` also
sourced by a shell) is read as Compose reads it, as the key after `export`.

An image older than 0.40.0 (going back with update, or a `DOCKVAULT_IMAGE` set by hand) has no certificate maker and
cannot speak TLS to Redis. The tool knows it by the version the image says it is (its version label; for a local
build, which says none, by the maker's absence). The start then takes the `INTERNAL_TLS` line out of `.env` (no line
means off), says so, and starts it unencrypted; the next update to 0.40.0 or later turns it on again (not on
Docker Desktop), run with a checkout of 0.40.0 or later (with an older one, `python3 dockvault.py tls on` afterwards). It does not
write `off`, which every later update would keep. An image that says it is 0.40.0 or later and has no maker is
reported as broken, and nothing is started.

By hand, with the tool: `python3 dockvault.py tls on` does steps 1 to 6 for the version already running (and puts
the line back the same way). When `.env` already says on and the deployment runs, it asks the vault (step 6) rather
than `.env`: a deployment started before the line was written, or with `INTERNAL_TLS` set in the shell that runs
Compose, runs unencrypted, and is then switched as above; if that fails, `INTERNAL_TLS=off` is written, since that is
how it ran. It is switched only when the vault's answer says it runs unencrypted: a vault that cannot be asked, or that
does not reach the database or the cache, says nothing of that, so `tls on` then changes nothing and ends in
failure. With the deployment stopped, `tls on` first refuses what the running path refuses before anything is
written (a cache password given from a file or too short, an image from before 0.40.0, certificates that cannot be
made: step 2), and ends in failure with nothing changed (where the deployment builds this checkout, whose next start
builds it again before it makes its certificates, a missing build is refused with the way on: start first, then
`tls on`; a build from before 0.40.0 is older than the checkout, so building it is an upgrade, and the refusal names
`update --tag v<the checkout's version> --source`, which does it with update's checks, before `start`, which does it
without them); then it writes a random `REDIS_PASSWORD` where `.env` has
none (the cache does not start without one), then the marker, then the line, so that however the run ends the next
start proves it, or puts the line back. When `.env` already says on and no marker is left from an earlier switch,
there is nothing for a start to prove or put back: `tls on` makes the certificates (and the password, where there
is none) and says that nothing checks it at the next start, and that `tls on` once the deployment runs does. The checks of step 1 need a
running database, so they are not made then, and the tool says so. A password stored as md5 is still covered: the vault cannot sign in with it,
so the next start's proof fails and the line is put back. Rules of the database's own in `pg_hba.conf` are not:
nothing at the start looks for them, and while encryption is on they stop applying, so a client they let in without
TLS is refused. `tls on` with the deployment running lists them before it switches. `python3 dockvault.py tls off`
turns it off and restarts, and `python3 dockvault.py tls status` shows where it stands.

If the compose files were once run without the tool, Docker made the missing `tls` folders itself, owned by root.
With encryption off that stops nothing. With it on, the tool gives them back to the host user from a container of
the deployment's own image (no network, only the capabilities that takes), or, where it cannot (a rootless engine),
says the command: `sudo chown -R "$(id -u):$(id -g)" tls`.

By hand, without the tool: put `INTERNAL_TLS=on` and a `REDIS_PASSWORD` (any long random string; the tool refuses
one under 16 characters or with a control character in it, such as a line break) in `.env`, make the
files with the deployment's image, and recreate:

```bash
mkdir -p tls/ca tls/db tls/redis && chmod 700 tls tls/db tls/redis && chmod 755 tls/ca
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" -v "$PWD/tls:/tls" --entrypoint python <image> -m app.core.internal_tls ensure /tls
docker compose -f docker-compose.secure.yml up -d --force-recreate
docker exec vault python -m app.core.internal_tls probe
```

`<image>` is `DOCKVAULT_IMAGE` (or `dockvault-vault:latest` for a deployment built from source); the last command
(`vault-api` for the split layout) prints what the vault reaches, and must say `"internal_tls": true`, `"ssl": true`
for the database and `"ok": true` for both. Check the md5 and `pg_hba.conf` points of step 1 first. Run the same `docker run` again before
a certificate is half way through its life (it renews what is due), then recreate.

## How an operator checks it

- The vault's administration pages show a banner when a certificate is within 60 days of its end.
- `python3 dockvault.py tls status`: whether it is on, each certificate's dates, and what the database and the
  cache answer (it asks each over TLS from inside its own container, and asks the database whether the vault's own
  connections use TLS: `pg_stat_ssl`).
- `docker exec vault python -m app.core.internal_tls probe` (or `vault-api`): what the vault itself reaches, with its
  own settings.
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
- **Windows file permissions.** On Windows the tool sets no file modes on `tls/` (Windows has none), and Docker
  Desktop's file sharing shows every file as readable inside the containers. Who on the host can read `tls/` and its
  keys is then up to the folder's Windows permissions (its access control list), which the tool does not set: keep
  the deployment's folder where only the account that runs it can read it.
- **User-namespace-remapped Docker engines.** There, root inside a container is not root on the host and cannot read
  a key the host's root owns. `dockvault.py` says so when it finds such an engine; give `tls/db` and `tls/redis` to
  the mapped user, or turn this off.
- **SELinux labels.** On a host where SELinux is enforcing (Fedora, RHEL and their kin), a container reads a
  bind-mounted folder only once it carries a container label. `dockvault.py` finds that (`/sys/fs/selinux/enforce`
  reads 1) and mounts `tls/` into its certificate maker with `:z`, which labels the folder for containers, so the
  database's, the cache's and the vault's containers read it after; the compose files add `:z` to none of their
  mounts. If the maker is refused even so, the tool says SELinux is enforcing and names the command that labels it,
  `chcon -R -t container_file_t tls`, as for the deployment's other mounted folders. A start that finds a file in
  `tls/` it cannot read says "missing or unreadable". Two limits: `:z` needs a filesystem that keeps extended
  attributes, so on NFS the engine refuses it (and `chcon` fails too), and a host that relied on `virt_use_nfs` then
  stops at the certificate maker: keep `tls/` on a local filesystem there, or turn this off. And the tool reads
  `/sys/fs/selinux/enforce` on the host it runs on: with `DOCKER_HOST` naming another host's engine, that is not the
  engine's host, and the label is added, or left out, by what this host says.
- **Older PostgreSQL password hashes.** A vault password stored for md5 cannot sign in over the encrypted
  connections, which require `scram-sha-256`; the tool checks before it turns encryption on, and says how to store
  it again.
