# DockVault

A self-hosted **encrypted file vault**: a web app and an SFTP server over the same storage, with one
PostgreSQL and one Redis behind them. Every file is encrypted. In a **standard** vault your server opens
files for the people you let in, which SFTP needs. In a **zero-knowledge** vault only its members can
open them.

![](static/assets/dockvault-hero.webp)

Licensed under **AGPL-3.0** — self-host it freely.

## Features

- **Web UI and SFTP** over the same storage — work in the browser or with any SFTP client.
- **Encryption at rest** (AES-256-GCM): each file in a standard vault is encrypted under its own key,
  derived from the deployment's `ENCRYPTION_KEY`, and file and folder names, MIME types, vault names and note
  text are sealed too. A vault password decides who may open a vault. The files are encrypted the same way with
  or without one.
- **Notes the server cannot read** (optional): a note is encrypted in its owner's browser before it is saved, and so
  is the copy behind a public link to it, or one sent to somebody in the vault. An administrator offers it
  (`NOTES_ENCRYPTION`), and each person chooses.
- **Zero-knowledge vaults** (optional): only the members can open the files, not the people who run the server.
  Files are encrypted in the browser. How to check the web app a server sends you is in the
  [hardening guide](docs/guides/hardening.md#what-zero-knowledge-covers-and-what-it-does-not).
- **Temporary, scoped credentials** — hand out time-limited, least-privilege access to a
  vault or path.
- **Chats, secure rooms and calls**: messages and files between people of the vault, rooms with people from
  outside, and audio and video calls encrypted from browser to browser. Calls are experimental and off until an
  administrator turns them on; the [design](docs/design/calls.md) says how they work.
- **Organizational groups**, role-based access, and an audit log.
- **Compliance access** — an auditor investigates vaults only in a case a second, independent administrator
  approves; the owner is told at once and sees every file opened; legal holds keep what is deleted. See the
  [hardening guide](docs/guides/hardening.md).
- **Storage limits at three levels** — a deployment ceiling (`MAX_STORAGE_GB`, which an
  administrator can lower from the panel but never raise), a per-account quota users spend by
  allocating storage to vaults, and a per-vault size that the owner *and* vault managers can each
  top up from their own quota and reclaim again. Below them all, the storage volume always keeps some free space
  (`MIN_FREE_SPACE_GB`, by default the larger of 2 GB and 5% of the disk, never more than half of it nor more than
  20 GB): an upload that would leave less is refused rather than fill the disk the database shares.
- **Login rate-limiting** and durable session revocation.
- **Passkeys and single sign-on** — people can add passkeys, and administrators can connect OpenID Connect
  identity providers (Microsoft Entra ID, Google Workspace, Okta, Keycloak, Authentik or another); see
  [Passkeys and single sign-on](#passkeys-and-single-sign-on).
- **Single standalone image** — needs only its bundled PostgreSQL + Redis; no external
  services required.

## Quick start — production (HTTPS)

DockVault is meant to run in **production**: HTTPS with a real (or self-signed) TLS certificate,
and for passkeys one the browser trusts (Chrome and Edge make no passkey on a self-signed certificate
until it is trusted on each device), `ENVIRONMENT=production`, and Postgres/Redis kept off the host
network. One tool does the whole setup — it writes `.env` with freshly generated secrets, provisions
the TLS certificate, and starts the HTTPS-only stack (web UI/API on port **443** by default, TLS
terminated in-container, no plaintext listener; optional SFTP). The published host ports are
configurable in `.env` —
`WEB_HOST_PORT` (default 443) and `SFTP_HOST_PORT` (default 2322); the container ports stay
8000/2222. Setup checks a port is free before using it. SFTP clients (device sync, and the command
shown with a temporary credential) are told the published SFTP port; when they reach the server at a
different address or port — through NAT or port forwarding — set `SFTP_PUBLIC_HOST` /
`SFTP_PUBLIC_PORT` (setup asks when you enable SFTP).

Everything is driven by **`dockvault.py`** — an interactive management tool at the repo root
(stdlib-only; needs **Python 3** on the host). **`python dockvault.py setup` is the supported way to
install**: it sets the safe defaults a hand-written `.env` can miss, `ALLOWED_HOSTS` among them (your
server's name, or its full origin on a web port other than 443: every emailed link is built on it). Run it with no arguments for the full menu -- Setup;
Start, Stop, Down and Restart; Status; Lock, Unlock and Change passphrase (seal `.env` at rest);
Backup & Restore; Volumes; Limits; Reset; Update; Logs -- or go straight to setup:

**Linux** — interactive; collects your domain and TLS choice (Let's Encrypt, self-signed, or
bring-your-own certificate):

```bash
sudo python3 dockvault.py setup
```

**Windows** (Docker Desktop):

```powershell
python dockvault.py setup
# ...bring your own certificate (recommended for anything public):
python dockvault.py setup --server-name vault.example.com --cert-mode byo --cert-path fullchain.pem --key-path privkey.pem
```

Setup is idempotent — re-run any time to rebuild; it **reuses your existing `.env`** and keeps your
data. (The old `./setup-secure.sh` / `./setup-secure.ps1` scripts still work — they are now thin
shims that launch `dockvault.py setup`.)

Setup asks where the container image should come from:

| Choice | What happens | When to pick it |
| --- | --- | --- |
| **Published release** (default) | Pulls `ghcr.io/dockvault/vault:<version>` — the image GitHub Actions built, scanned and signed for that tag | Normal installs. No build toolchain, no wait. |
| **Build from source** | Builds this checkout's `Dockerfile` | You changed the code, or you want to verify the build yourself (the AGPL guarantees you can) |

Unattended runs (`--non-interactive`) **build** unless you pass `--image-source release`, so a
scripted install always deploys the code it checked out rather than a different published artifact.
If the checkout's `VERSION` has no matching release yet — which is normal on `main` — setup says so
and builds instead. The choice is recorded as `DOCKVAULT_IMAGE` in `.env`, and re-running setup
honours it: a release-image deployment is never rebuilt over. Setup, start, restart and the end of a
restore use the release image already on the host as it is, without the registry, and pull it only
when it is missing; `restart` does that before it takes anything down, so a host that cannot reach
the registry keeps its running deployment. Start and restart keep a release-image deployment on its
image. A deployment that builds from source is built again from the checkout as it is now by start
and restart too; `restart` builds it before it takes anything down, so a build that fails leaves the
deployment running, and both refuse a checkout older than the version the deployment has run.
`update` moves a deployment to another image; so does a restore, to the image the backup's `.env`
names (the one its data was made with), and a setup re-run that starts this checkout's version: one
where you switch to the published release (it pulls the release of this checkout's `VERSION`) or to
building from source, and any re-run of a deployment that builds from source (it is built again from
the checkout as it is now). Setup, start and restart never go back to an older version than the
deployment has run; `update --tag` does, after its checks.

Setup creates the first admin account from the `ADMIN_USERNAME` / `ADMIN_PASSWORD` it writes to
`.env` (a blank password auto-generates a strong one, shown once). Then open
`https://<your-domain>` and log in with those credentials. After the first login, change the password
under **Your account**, **Sign-in**. No license key, no activation.

A one-time secret the tool shows (a generated admin password, a recovery key, a password reset link)
goes to the controlling terminal, never to standard output, which a log of the run keeps. With no
terminal (cloud-init, a CI job) it goes to a new file only you can read, under the DockVault folder of
your user's application data (beside the default backups, never in the checkout), and the output
names only that file: read it, keep the secret, then delete the file. On Windows it is shown on the
console and also written to such a file, which the output names, since a console started without a
window takes the secret and shows it to nobody. For an unattended setup, give
the admin password with `--admin-password-file <file>` (its first line) or `--admin-password-stdin`;
`--admin-password <value>` still works but warns, as other users of the host can read a command line
and the shell keeps it in its history.

### Production without the script (advanced)

If you'd rather manage `.env` and TLS yourself, provide `./.env` (start from `.env.example`) and
`./certs/{cert.pem,key.pem}`, then start the production stack straight from the repo root. Set
`ALLOWED_HOSTS` to the name people reach the vault by: emailed links (a password reset, an invitation, the
links in notices) are built on it and never on a request's `Host` header, so without it no reset or
invitation email is sent (an administrator copies invitation and reset links instead). The first entry that is not a wildcard is the base of every emailed link, so make it the address people open in their browser: a bare name means `https://name`; when people use another port, or plain http, write that entry as the full origin (`https://name:8443`). Behind a reverse proxy or port forwarding, that is the proxy's or the forwarded address (usually the bare name), not the port the vault publishes. The Host check reads each entry's host name without its scheme or port; a wildcard is never the link base; an entry with no host name stops the vault at start, naming it; IPv6 literals and `0.0.0.0` match no request.

```bash
cp .env.example .env      # then edit it: set ENCRYPTION_KEY, JWT_SECRET_KEY, VAULT_DB_PASSWORD, REDIS_PASSWORD,
                          # and a strong ADMIN_PASSWORD (boot is refused with the shipped placeholder)
# ...put your TLS cert + key at ./certs/cert.pem and ./certs/key.pem...
# ...make the database's and the cache's certificates in ./tls (see below)...
docker compose -f docker-compose.secure.yml up -d --build
```

`.env.example` has `INTERNAL_TLS=on`: the vault's connections to PostgreSQL and Redis are encrypted and checked
against certificates of the deployment's own authority, in `./tls`, and Redis then refuses to start without
`REDIS_PASSWORD`. Make those files once, and again before half their life is gone (they last five years; the
authority ten), with the image the deployment runs; the commands are in
[the design note](docs/design/database-and-cache-encryption.md#existing-deployments) ("By hand, without the tool").
`dockvault.py` does all of this itself. `INTERNAL_TLS=off` runs them unencrypted, as before 0.40.0.

To run a **published release** instead of building, point `DOCKVAULT_IMAGE` at its tag and pull —
no `--build`:

```bash
# in .env:  DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.9.0
docker compose -f docker-compose.secure.yml pull
docker compose -f docker-compose.secure.yml up -d
```

With `ADMIN_SURFACE=on_demand` in `.env` (see [Administration on its own address](#administration-on-its-own-address)),
name the second file in each of these commands, as in
`docker compose -f docker-compose.secure.yml -f deploy/docker-compose.admin-on-demand.yml up -d --build`:
a container started without it does not publish the administration's port.

> **Never add `--build` while `DOCKVAULT_IMAGE` names a release.** Compose tags a local build with
> whatever that variable says, so the build would replace the published image under its own version
> tag — and the deployment would then report a version it is not running.

> **The TLS key must be readable by the container's app user (uid `10001`).** `/app/certs` is a
> read-only bind mount of `./certs`, and the app runs unprivileged — a key that is mode `600` owned
> by `root` makes uvicorn exit with `PermissionError: [Errno 13]` in a restart loop. Check and fix
> it from inside a container (this also works on Docker Desktop, where a host `chown` cannot):
>
> ```bash
> docker run --rm --user 10001:10001 -v "$PWD/certs:/certs:ro" busybox head -c1 /certs/key.pem >/dev/null && echo readable
> docker run --rm -v "$PWD/certs:/certs" busybox sh -c 'chown 10001:10001 /certs/*.pem && chmod 600 /certs/key.pem && chmod 644 /certs/cert.pem'
> ```
>
> `dockvault.py setup` does this for you and refuses to start if the key is still unreadable. Run as
> root it hands the pair to uid `10001` itself; run as another user (in the `docker` group, or with a
> rootless engine) it does it from a container as above, keeping the key `600`, and makes the key
> world-readable (`644`) only when that fails too. Your own user then no longer reads `key.pem`.
>
> The Let's Encrypt renewal hook setup installs runs as root at each renewal. It reads nothing from
> the checkout: it restarts the web container by name (`docker restart`), and it writes the renewed
> pair only into the certificate folder setup made, refusing (and renewing nothing) when that folder
> has been replaced by a link, is writable by others, or is owned by anyone but root or the app user.
> A hook an earlier version installed ran `docker compose` with the checkout's files instead: a setup
> re-run as root (`sudo python3 dockvault.py setup`), which keeps the certificate it finds, rewrites
> this deployment's hook to the current one; run as another user, it says so and leaves it.

> **`.env` is found automatically — never move it.** The root `docker-compose.secure.yml` (and the
> `docker-compose.yml` below) are thin `include:` shims over the real files in `deploy/`. Running
> `docker compose` against a **root** file makes the repo root the Compose project directory, so
> `./.env` loads on its own — no `--env-file`, and you never copy `.env` into `deploy/`.

> Re-running after changing `VAULT_DB_PASSWORD` (or starting fresh by removing `.env`) requires
> resetting the database volume, or Postgres keeps the old password:
> `python dockvault.py reset` (or its Reset menu), then `dockvault.py setup` again. This destroys stored
> data, so only do it before you have real vaults.

### Local trial only (HTTP, no TLS) — not for real use

A throwaway way to click around on your own machine. It serves the product over **plaintext HTTP**
bound to **loopback only** (`127.0.0.1:8200`) and runs in development mode, so it is **not a
supported way to hold real data** — use the production setup above for anything reachable or real.

```bash
cp .env.example .env      # edit the same secrets as above
docker compose up -d      # root dev shim; ./.env auto-loads; web/API on http://localhost:8200
```

## How much memory

A private vault runs on a small server. These sizes were measured with 0.41.0 on two processor cores, with programs that
do what people do at work; [the memory guide](docs/resource-budgets.md#which-size-for-whom) says what went on, how long a
page took, and the smallest size that held.

| For | The vault | With its database and Redis | A server with |
| --- | --- | --- | --- |
| One person, or a family (no SFTP) | 400 MiB | 552 MiB | 1 GB |
| A team of five, with SFTP | 512 MiB | 728 MiB | 1 GB |
| An office of 25 | 512 MiB | 1 GiB | 2 GB |
| An office with very busy hours | 768 MiB | 1.3 GiB | 2 GB |
| A business of 100, all at work at once | 1 GiB, and four cores | 2 GiB | 4 GB |
| An enterprise | not measured; start with 4 GiB | | |

The business of 100 is a hundred people who all work without a pause. It holds, but their longest lists, such as the
chats, then take half a minute and more to come. A hundred people of whom a few work at a time are nearer to the office.

How large your vault may get is a line in `.env`: `VAULT_MEMORY=512m`. Without one it may take up to 4 GiB. Setup asks
whom the vault is for and writes the line, with one for the database (`VAULT_DB_MEMORY`) and one for the cache
(`VAULT_CACHE_MEMORY`). For a vault you have already, `python dockvault.py memory` asks the same question, and
`python dockvault.py memory --for office --non-interactive` or `--memory 768m` sets it without one. Leave the compose
files as they are: an update brings its own.

How many processor cores it may use is a line too: `VAULT_CPUS`, two without one. Docker does not start a container that
may use more cores than the server has, so on a server with one core setup writes `VAULT_CPUS=1`. One core is
enough for the first two rows; only large files that go in and out at the same time take longer there. For a hundred
people, write `VAULT_CPUS=4`.

## Deployment modes: combined vs split

For the **production (HTTPS)** stack, `COMPOSE_PROFILES` in `.env` chooses how the web app and SFTP
run. `dockvault.py setup` writes it (default **combined**) and `.env.example` ships it.

- **`combined` (default, recommended):** a **single container** runs both the web/API and — when
  `RUN_SFTP=1` — the SFTP server, supervised by `run_combined.py`. Simplest to operate: one
  container, one shared storage/keys volume, one restart policy. SFTP is **opt-in** (`RUN_SFTP=1`),
  so a base install is web-only. If you limit the container's memory, give it at least 512 MB with SFTP
  turned on: see [how much memory](#how-much-memory).
- **`split`:** the web app and SFTP run as **two containers** (`vault-api` + `vault-sftp`) over the
  same volumes. Choose this if you want to scale, restart, or resource-limit them independently, or
  run SFTP on a different host.

Switching between the two never moves or loses persistent data — both mount the same named volumes.
`COMPOSE_PROFILES` must contain exactly one value: `combined` or `split`. Change that value in
`.env`, then re-run `python3 dockvault.py setup`; the tool removes only the inactive app
container(s), preserves the database and every named volume, and recreates the selected layout.
Redis cache contents may be cleared because Redis uses temporary storage and is recreated.

If you operate Compose directly, reconcile the inactive layout explicitly before `up`. To switch
to `split`:

```bash
docker compose -f docker-compose.secure.yml --profile combined rm -s -f vault
docker compose -f docker-compose.secure.yml up --build -d --force-recreate
```

To switch back to `combined`:

```bash
docker compose -f docker-compose.secure.yml --profile split rm -s -f vault-api vault-sftp
docker compose -f docker-compose.secure.yml up --build -d --force-recreate
```

With `ADMIN_SURFACE=on_demand` in `.env`, the `up` that brings back `combined` names the second file, as in
`docker compose -f docker-compose.secure.yml -f deploy/docker-compose.admin-on-demand.yml up --build -d --force-recreate`,
or the container does not publish the administration's port (the split layout does not run it at all).

The `rm` line is what removes the other layout: a plain `up` leaves its containers running, on the same
ports. A container you added to the project yourself (a reverse proxy in an override file, say) stays as
it is, and so it does with every `dockvault.py` command, which names it: "Left running: ...". Compose may
call it an orphan and suggest `--remove-orphans`: that would remove it. If you run Compose directly and
stop using the call relay or the media server for group calls, remove its container once with
`docker rm -f vault-call-relay` or `docker rm -f vault-call-media`; `dockvault.py` does that by itself.

If Compose says an existing volume does not match the configuration and asks to recreate it with
data loss, answer **no**. Use `dockvault.py setup`, which takes the safe default without exposing
that prompt, and resolve the deployment/environment pairing before retrying. Keep `-v` out of
profile reconciliation: it is unnecessary on `compose rm`, and `compose down -v` removes the named
data volumes.

**How combined mode behaves:**

- The container **healthcheck covers both halves**: it asks the web app's `/health`, which reads the
  SFTP server's **heartbeat**, so an SFTP half that stops turning (a hung server, or an upload stuck on
  a storage write that never returns) marks the whole container unhealthy -- five to six minutes after
  the stall at the defaults, the same as the split profile's `vault-sftp`. Docker does not restart an
  unhealthy container by itself; `run_combined.py` does exit (and the restart policy recreates the
  container) if **either** process dies.
- Web and SFTP **share one restart policy and resource limit** — an SFTP crash restarts the whole
  container (dropping active web sessions), and you can't size them separately. Both log to one
  stream (each line tagged `[web]` / `[sftp]`).
- **`split` mode** buys independent scaling / restart / blast-radius / resource limits, at the cost
  of two containers that **must share** the storage + keys volume.

In the split layout the web container also watches the SFTP container's leak-detection heartbeat in
Redis: when the SFTP container is missing or has stopped beating, its heartbeat lapses 70 minutes after
its last beat and counts as missing once it has stayed absent for 70 minutes more, about two hours and
twenty minutes after that beat. From the next reading on (each `/health` check, and the dashboard),
`/health` reports `degraded` and the dashboard's System Status card says the SFTP server's heartbeat is
missing. The shipped compose files tell the web container so by setting `DOCKVAULT_SFTP_CONTAINER=split`
on `vault-api`; if you run SFTP in its own container from compose files of your own, add
`DOCKVAULT_SFTP_CONTAINER: split` to the web container's `environment` (not to `.env`).

The **local HTTP trial** (`docker compose up`) always runs the simple two-container dev stack; the
combined/split choice applies to the production `docker compose.secure.yml` stack.

Apart from the layout, `ADMIN_SURFACE` says where the administration is served: at the web address with
everything else (`combined`, the default), or only on demand, opened from the server for a set time on a port
of its own (`on_demand`), which only the combined layout runs. See
[Administration on its own address](#administration-on-its-own-address).

## Administration on its own address

With `ADMIN_SURFACE=on_demand` in `.env`, the web address serves only what people use: their own vaults and
files, sharing, and the sign-in. Every administration address answers 404 there, and an administrator who signs
in there works as a user. The administration (users, settings, Activity, email) opens only when the server's
operator starts it from the server, for a set time, on a port of its own that is published on the server's
loopback address (`127.0.0.1`) and nowhere else, so nothing on the network reaches it; you reach it through an
SSH tunnel to the server. Someone who has an administrator's password then still finds no administration at the
web address. Only the combined layout (`COMPOSE_PROFILES=combined`) runs it; the split layout cannot.

`python dockvault.py setup` asks for it ("Serve the administration only on demand", or
`--admin-surface on_demand`) and writes these lines; the commented ones are the defaults:

```bash
ADMIN_SURFACE=on_demand
ADMIN_ALLOWED_NETWORKS=gateway
# ADMIN_API_PORT=8001
# ADMIN_HOST_PORT=
# ADMIN_ON_DEMAND_MAX_MINUTES=120
# ADMIN_SURFACE_URL=
```

`ADMIN_API_PORT` is the port inside the container, `ADMIN_HOST_PORT` the port on `127.0.0.1` (the same number
when it is empty), and `ADMIN_ON_DEMAND_MAX_MINUTES` the longest one run may last. The administration is never
started while `ADMIN_ALLOWED_NETWORKS` is empty, since it listens on the container's network address. A browser
on the server, or at the end of an SSH tunnel to it, arrives through Docker's port publishing, from the
container's gateway, which the word `gateway` allows and nothing else; setup writes it when the list is empty,
and never changes a list you wrote. A list of your own that names neither `gateway` nor the gateway's address
refuses every connection through that publish, and setup, `status` and `admin` say so: add `gateway` to the list
to let them in. The container does not start while its port on the server is taken, so setup asks for a free
one (`--admin-host-port` sets it without asking), and `restart` and `start` refuse before they take anything
down. It cannot be the web port or SFTP's (`WEB_HOST_PORT`, `SFTP_HOST_PORT`), which the container publishes
already: setup refuses that, and `status` flags it. `.env` is read as Compose reads it: when a name is set on
more than one line, the last one counts, and `status` says when `ADMIN_SURFACE` is.

`dockvault.py` adds `deploy/docker-compose.admin-on-demand.yml`, which publishes that port on `127.0.0.1` alone,
to every compose command it runs while `.env` says `ADMIN_SURFACE=on_demand`, and to none otherwise: a
deployment that serves the administration at its web address publishes nothing more than it always did.
Setting `ADMIN_SURFACE=combined` again and running `python dockvault.py restart` takes the port away. Take
`gateway` out of `ADMIN_ALLOWED_NETWORKS` then too, or put your own list back: left there, it hides the
administration from people who reach the web address directly, and lets in every connection Docker relays
(`status` warns while it is so; the tool never changes the list). If you run Compose yourself on an on-demand
deployment, name both files in every command, as in
`docker compose -f docker-compose.secure.yml -f deploy/docker-compose.admin-on-demand.yml up -d`; a container
recreated without the second file does not publish the port, and `admin status` says so.

```bash
python dockvault.py admin start --minutes 30   # open it for 30 minutes (1 to ADMIN_ON_DEMAND_MAX_MINUTES)
python dockvault.py admin status               # off, starting, running or stopping; until when; how to reach it
python dockvault.py admin stop                 # close it now
python dockvault.py admin account              # a temporary administrator for this run, with a one-time link
python dockvault.py admin account list         # the temporary administrators: this run's, and any left over
python dockvault.py admin account remove       # remove those left over from earlier runs
python dockvault.py admin access               # where the administration may be reached from
python dockvault.py admin access clear         # remove the narrowing set in Settings, Security
```

`admin start` without `--minutes` asks how long, 30 minutes by default; a number outside 1 to
`ADMIN_ON_DEMAND_MAX_MINUTES` is refused before the vault is asked. A start while it runs leaves the run as it
is. `admin start` waits up to a minute for it to serve and then says how to reach it, as `admin status` does
while it runs; both give the end in UTC and in the server's local time, with the minutes left. `admin status` also
counts the temporary administrators (below): those of the run, and any an earlier run left. A refusal prints the
vault's own sentence and exits with status 2. The administration is a process of its own beside the vault, so
`admin start` first looks whether the memory that is free is enough for it, for up to ten seconds; if not, nothing is
started, it says how much is missing, and it exits with status 3. `--anyway` starts it all the same: then the system
may end the administration, or the vault itself may restart and cut everybody off. The menu (`python dockvault.py`)
has the same entries under Administration, and `python dockvault.py status` says whether it runs.

**Reaching it.** The administration uses the web address's certificate, made for the vault's name
(`SERVER_NAME`), and a certificate holds at any port, so open the administration at that name. A browser that
trusts that certificate (Let's Encrypt, your own authority, or setup's self-signed certificate once you have added
`certs/cert.pem` to that computer's trust store, as for the web address) trusts this address too; with a
self-signed certificate it does not trust yet, it warns here as it does at the web address, and `admin status`
says when the certificate is self-signed. At `https://localhost:8001` or `https://127.0.0.1:8001` a browser warns
that the name does not match. Never accept either warning: trust the certificate first, or open the name. From
your computer, open the tunnel (`admin status` prints these lines with your name and port):

```bash
ssh -L 8001:127.0.0.1:8001 you@<ssh-address>
```

Use the server's SSH address there (its IP address, or another name than `vault.example.com`): the hosts-file
line below sends `vault.example.com` to your own computer, so a tunnel opened again to that name would go
nowhere. While you administer, add the line `127.0.0.1 vault.example.com` to that computer's hosts file
(`/etc/hosts`; on Windows `C:\Windows\System32\drivers\etc\hosts`), and open `https://vault.example.com:8001`.
Remove the line when you are done: while it is there, that computer looks for `vault.example.com` on itself, so
the web address does not open on it. Nothing more needs setting: the vault's Host check compares a name without
its port, and `ALLOWED_HOSTS` already lists the vault's name. With `ADMIN_ALLOWED_HOSTS` set, open it at a name
that list holds, and one the certificate names. A vault named by an IP address has a certificate for that address,
which a tunnel cannot give a browser: give it a host name. `ADMIN_SURFACE_URL` (for example
`https://vault.example.com:8001`) shows administrators a link to the administration in the web app, and
`admin status` prints it. A test sign-in of a single sign-on provider comes back to that address, so set it before
you add one: a provider is turned on only after a test passed.

**Who signs in there.** Administrators, those who hold a management grant (to view or to manage users), auditors
whose right is in force, an auditor whose right is suspended, before its end, who may confirm it again, and the
run's temporary administrators; anyone else is refused as a wrong password is, and so is a temporary credential.
Sign in there with your password and a code from your authenticator app, or a recovery code, whatever the sign-in
settings ask at the web address. An account with no authenticator app sets one up at that sign-in, and from then on
cannot remove it, at either address: **Change authenticator app**, under your account, replaces it, with a recovery
code where the old app is lost. With neither, another administrator resets it, or `python dockvault.py accounts` does
on the server. A passkey works
only at the address it was made at, and a sign-in through a provider returns to the web address, so neither is
taken there. Put three kinds of account right at the web address first: one whose only second factor is a passkey
(add an authenticator app), one with no password of its own, and one whose role must hold a passkey and whose time
to make it is over.

**A temporary administrator for one run.** When nobody who can sign in there is at hand (a new server, or its
administrators away), `python dockvault.py admin account` makes an administrator for the running administration
alone. Its name is `run-admin-` and 20 random hex characters. The tool prints the name and what to do, and shows
the account's one-time link on this terminal only: never in its output, which a log may keep, and never in a file.
The link is built on the address you open the administration at (`ADMIN_SURFACE_URL`, else the name and port
`admin status` prints). Open it once, within 15 minutes and before the run ends, and choose the password. Anyone
who has the link before you can use it, and the authenticator app the account sets up at its first sign-in adds
nothing beyond the link: whoever opens it first sets both. So keep it to yourself. The account signs in only at the
administration and only until the run ends; the web address and SFTP refuse it, as they refuse every name of that
form. Type its name in the sign-in field even where people sign in by email address and the field says "Email".
Every other administrator is told when one is made, and each operator gets an account of their own. When the
administration closes, its accounts are switched off and deleted; a sweep every five minutes finishes what the
close could not. One that a legal hold or a compliance case names is kept instead, as a user, switched off and
locked, and Activity says why. `admin account` refuses, before the vault makes anything, while the administration
is not running, while the container does not publish it, or with no terminal to show the link on (on Windows, run it
from PowerShell, cmd or Windows Terminal).

`admin account list` shows each one: of this run or an earlier one, active or switched off, whether its link was
used, whether its authenticator app is set up, and when it was made; after a run, how many changes its accounts made
to other accounts and to the administration. `admin account remove` with no name removes only those left over from
earlier runs, never one of the running administration: it says how many of the run it left, and any it could not
remove now (run it again, or the sweep will). `admin account remove --username NAME` removes that one, of this run
too, once you type its name again (`--confirm-username NAME` when no one is there to type); its sessions end at
once. If its link did not work and a password you did not choose was set, or the one you chose does not sign you in,
someone else used the link first: add `--link-taken`, and Activity records it as a security warning. Then make
another. While a temporary administrator is active or holds the administrator role, a release before 0.39.1
refuses to start and `dockvault.py update` refuses to go back: stop the administration and remove them first.

**What it may do.** What an administrator does, for its run: settings, Activity, people's accounts. It may reset a
person's password or second factor (the first change in 14 days), unlock them, change their address, limits and
entitlements, end their sessions or remove their SSH key, suspend or delete a person who holds no administrator role,
management grant or auditor right, invite a person, and change settings that apply at once. It may not make itself or
anyone else an administrator or an auditor, change anyone's role, auditor right or what people may do, or reach the
sign-in or standing of an account the administration admits; it may not change the sign-in providers, the accounts
linked to them or the administrator requests they raise; it asks for nothing that waits past its run (a change that
deletes records sooner, an erase, a removal of the values kept under earlier recording levels); it may not place a
legal hold or mark a detection expected, which stand past its run; it ends only uploads that have stood still for an
hour; and it leaves behind no credential of its own that signs in (no temporary credential, device, SSH key or
log-pull token). A step it may not take is refused with a sentence that says who can take it: an administrator with an
account of their own, the person themselves (under Your account), or you on the host. Every change it makes is
recorded under its name.

**Under the personal profile it is kept from people's files.** With `DEPLOYMENT_PROFILE=personal` it changes nobody's
sign-in details but its own: no reset link, made or sent, no password, no address or its confirmation, no passkey
removed and no second factor reset, for anyone. The person can, under Your account, and you can on the host
(`python dockvault.py accounts`). It cannot see or change who has access to somebody else's vault or share, nor extend
somebody else's link; somebody else's upload link it can pause but not end, because the days after which the files are
deleted count from the end; it cannot add people to a department that opens a vault or a shared item to them; the
lists of links and the Client tasks page do not show it what people wrote (a note's title, a link's label and message,
a vault's name); and it is not shown people's full names and phone numbers, nor what they named their devices. A note,
a share or access to a vault of its own reaches only the people a person's would: its accepted contacts. It still ends
sessions, and switches off, locks or unlocks a person's account. It deletes nobody who has a main vault, empty or not,
because their files would go with the account: it can disable the account, which keeps them, and you can do either on
the host (`suspend`, or `delete-person --with-data`, below). A disabled account loses its keys to other people's
zero-knowledge vaults, and enabling it again does not bring them back: each vault's owner has to give access again.

It reads the settings that decide how people sign in and where the vault's mail goes, and changes none of them,
because reset links and sign-in codes go through that mail: you set the mail server, password reset and the main
sign-in rules on the host (`mail-server`, `password-reset` and `settings`, below). Nor does it change the vault's name
and the other words that stand in messages and on the sign-in page, change the leak detectors, or have less recorded
than now; more it may. An administrator with an account of their own changes those in Settings. In 0.39.1 and
0.40.0 it could change all of these: if you ran one there, look once at `mail-server show`, `password-reset status`
and `settings show`, and in Settings at the wording of the messages, the vault's name, the leak detectors and the
recording levels.

**What can stand after it.** What it changes in people's accounts and in settings stays after it is gone. None of
it lets the temporary administrator's own account back in, but a password it chose signs in until the person
changes it: an account it made, or a person's password it reset. Look for these after a session:
- an invitation it made for a person, which outlives it until it is accepted or ends (under the personal profile,
  `DEPLOYMENT_PROFILE=personal`, invitations are off). Any administrator can revoke it;
- accounts it made, and passwords it reset: a password it chose signs in until the person changes it. Any
  administrator can deactivate the account. A password it reset is that account's change for 14 days: a second one
  waits for another administrator's approval, or you make it on the host (`python dockvault.py accounts`). A reset
  link it gave out stops working once the temporary administrator is switched off, at the end of its run;
- security alerts it resolved. They stay listed as resolved, and by whom, and Activity records each resolution under
  its name: any administrator can check them there;
- the database decoy, if it rotated it. A value from before a rotation is still looked for in the 90 days after it,
  and the decoy is looked for at four values at most: after three rotations within 90 days, nobody can rotate it
  again until the oldest is past them;
- limits it set: a person's storage, vaults and extras, and in Settings how large files may be, how much is kept and
  for how long, how many requests the vault takes, and what people may share, find and do in chats. Any administrator
  can change them again;
- notices to people's devices, if it turned them off: that deletes every device's permission for them at once. Any
  administrator can turn them on again, and then each person turns them on again on each device;
- accounts it disabled. Any administrator can enable them again, but not give back their keys to other people's
  zero-knowledge vaults: the owners of those give access again;
- upload links it ended, whose files are deleted the days after that which are set, or paused, which their owners can
  resume;
- how the vault looks and is called, and what the leak detectors do. Any administrator can set them again;
- notes it sent: each belongs to the person who received it, and stays with them;
- step-up requirements it lowered, which apply at once. Any administrator can raise them again;
- client tasks it started, or whose wait for the person's yes it ended: they run at the person's next sign-in. Any
  administrator can cancel those not finished, on the Client tasks page under Activity;
- lower recording levels, which apply at once. A row that names an account keeps the name whatever the levels say,
  so its own rows stay as they were. Any administrator can raise them again;
- narrower lists of where the administration may be reached from. A list narrowed to one operator's address can
  keep out a later run from another address. Clear them on the host with `python dockvault.py admin access clear`;
- the sign-in policy (Settings, Accounts & Access, Sign in with) and the passkey settings (Settings, Sign-in
  methods), which apply at once. Switching people to sign in by email address tells people with no address nothing
  until they cannot sign in, and does not keep out later temporary administrators. Any administrator can change
  them back.

A vault of its own goes with its account, with the access it gave to it and the files people put there. While a legal
hold or a compliance case keeps the account, the vault stays too. Under the personal profile, passwords it reset,
step-up requirements, the vault's name, the leak detectors and the last three of the list are not among them: there it
changes none of these.

**Limits to know.** Wrong passwords typed there for one account's name refuse that account to everyone who comes
through the same gateway (every tunnel does) for the lockout duration; a wrong code locks nothing. A link that
someone else used first is found only when you say it did not work, as above. An account of a run that the
database twice refused to switch off stays active until a sweep switches it off (one runs every 300 seconds), and
signs in nowhere once the run's process has stopped.

**It ends.** At the end of its time, at `admin stop`, or when the container stops or restarts: a run never
survives a restart. The sessions made there end with it (each sign-in there expires by the run's end), and a
start ends any session an earlier run left.

**What Activity records.** The start, with its minutes and its port, and the stop, each as `operator@host`; its
end, when its time is up or its process stopped; the sign-ins there, as anywhere; each attempt to reach an
administration address from outside `ADMIN_ALLOWED_NETWORKS` or `ADMIN_ALLOWED_HOSTS`, at most once per source
every five minutes; and each temporary administrator made (a warning), removed (by whom, why, and how many changes
it made), found with its link taken (a security warning), or left active when the database refused to switch it
off.

**Where it may be reached from**, on every deployment (combined too): `admin access` shows the `.env` lists, the
narrowing administrators set in Settings, Security (they may narrow the lists there, never widen them), and what
the vault says of them at its start. `admin access clear` removes that narrowing, both lists, whatever
`SETTINGS_LOCKED_KEYS` says, once you type `clear-admin-access` (or give `--confirm clear-admin-access`); it is
recorded as `operator@host`, every administrator is told, and the web processes take it up within seconds.

## Everyday commands

Once set up, drive the deployment through `dockvault.py` instead of raw `docker compose`:

```bash
python dockvault.py start      # bring it up (waits for health; shows the failing logs if not)
python dockvault.py status     # containers, health, ports, and whether .env is sealed
python dockvault.py stop       # stop the containers, KEEP them (fast restart); data volumes untouched
python dockvault.py down       # stop + REMOVE the containers (clears their secrets from Docker); asks first
python dockvault.py restart    # recreate (down + start), health-checked; picks up .env changes
python dockvault.py tls        # whether the connections to the database and the cache are encrypted, and until when
python dockvault.py verify-web # whether the web files the vault serves are the ones its release was published with
```

`verify-web` also takes the address of any other vault, and ends with a status a monitor can read: see
[Checking the web files from the command line](docs/guides/hardening.md#checking-the-web-files-from-the-command-line).

`python dockvault.py tls on` turns that encryption on for a running deployment (and puts the line back if the
vault does not come back with it), `tls off` turns it off, and `tls renew` makes a new authority and certificates
now: once the deployment is healthy on them, the old authority is no longer trusted, so a key it signed (one you
think was copied, say) stops working. Every `setup`, `start`, `restart` and `update` already makes what is missing
and renews what has less than half its life left; the vault's administration pages and `status` warn 60 days before
one ends.

`stop` mirrors `docker compose stop` (the containers stay, so their secrets stay in Docker's on-disk
config); `down` mirrors `docker compose down` (the containers are removed, clearing those secrets — it
never passes `-v`, so your data volumes always survive). To clear *every* at-rest copy of the secrets in
one step, use `python dockvault.py down --lock` (removes the containers **and** seals `.env`).

Before `setup`, `start`, `restart` or `update` recreate the deployment, they ask the image about to start
whether it starts on your `.env` (in a throwaway container with no volume, given no secret).
A line the vault would refuse, such as `DEPLOYMENT_PROFILE=personal` beside `RUN_SFTP=1`, is named in the
vault's own words and the command stops with nothing taken down: the running deployment keeps running. On a
deployment built from source, the checkout is built first, so the image asked is the one that would start: it
stays built and is not started, and a `docker compose up` would meet the same refusal until the line is fixed. An
image from before 0.37.0 cannot be asked; the command says so and starts as before. A `setup` whose vault
does not report healthy prints its last log lines and exits with a non-zero status.

Where the administration is served on demand, it is opened and closed from the server (see
[Administration on its own address](#administration-on-its-own-address)):

```bash
python dockvault.py admin start --minutes 30   # open the administration for 30 minutes, on 127.0.0.1 only
python dockvault.py admin status               # whether it runs, until when, and how to reach it
python dockvault.py admin stop                 # close it now; its sessions end with it
python dockvault.py admin account              # a temporary administrator for this run (its link on the terminal)
python dockvault.py admin account remove       # remove temporary administrators left over from earlier runs
python dockvault.py admin access               # where the administration may be reached from (every deployment)
```

### Account changes from the host

An administrator may change someone else's sign-in details (a password, a reset link, the second
factor, the email address, an SSH key) once in 14 days; a second change waits until another
administrator approves it. The approver must be independent of it: not one who made or approved a
change to that account within 14 days of the request; neither the approver nor the one who asked may
have made the other an administrator (directly, or through administrators they made, an invitation
included); the approver must have been an administrator for 14 days when the request was made
(administrators from before 0.33.0, and the first one, count as long-standing); and the approver's
current password must be one they set themselves, not one an administrator, a user who manages users,
the host operator or someone else's reset link set. For 14 days after they replaced such a password, or
after someone else changed any of their sign-in details, they cannot approve either. Nor can whoever
changed how the one who asked signs in, made their account or made them an administrator in the 14 days
before they asked, or set the password they used then; nor whoever could have signed in as one of those.
The same goes for whoever approves an auditor's right, a compliance case, a legal hold or an
administrator request from a directory. None of it keeps an administrator whose password is their own
from a step that only stops or keeps something: turning a colleague's request down, narrowing a case or
closing one without a hold, saying that a legal hold is still needed, or undoing the release of one. (A
case that concerns them is not shown to them, and nobody whose account somebody a case concerns made or
changed in the 14 days before can end or narrow it.) A refusal says which of these applied.
When an account is made an administrator, its password stops working, its sessions end, and the person
chooses a new one with a reset link sent to their own address. The promoting administrator gets the link
to hand over when no email can be sent, and when it is not certain whose the address is. They may leave
the new password out, but not for an account that holds a password someone else set, or held one in the
14 days before, nor for one that changed its own email address. The
question before says which of these applies, and names both addresses. It also lists what was added to
the account while somebody else may have known its password (passkeys, SSH keys, devices and the like),
which goes too unless they untick it, and everything older that signs in to it. Every administrator is
told when an administrator is created or promoted, and the user of every change to their sign-in details.
An SSH key shows who added it; when an administrator who added keys to other people's accounts is
demoted, deactivated, locked or deleted, each such account's
owner is told again, by email too, with the way to remove the key, and so are the other administrators.
The keys keep working until someone removes them. What remains, and is accepted: someone who creates
several administrator accounts and waits 14 days can approve their own changes through them, in full
view of those notices; and so can someone who keeps another administrator's account for 14 days, or who
changes the mail settings, or another administrator's email address, where that administrator has no second
factor (see [SECURITY.md](.github/SECURITY.md#what-approval-by-two-people-covers)): every administrator is told when the
mail settings are changed. On a deployment with one administrator, or when no administrator may approve
(with two of them, for 14 days after one was given a new password and chose their own), whoever runs the
server acts from the host instead.

**When somebody else is in an account:** lock the account first, under Users. That ends every
sign-in to it at once, and it is no change to its sign-in details. Then use **Change Password**, or
**Copy reset link**, and tick **Also remove their passkeys and other second factors**: a new password
alone removes no passkey. Both together are one change, so one administrator is enough. Before you
unlock it, look at what else signs in to the account and stays after both, since whoever was in it can
have made any of it:

- its SSH keys, in the account's row under Users: remove those the person does not know;
- its temporary credentials, under **Temp Credentials**: deactivate those the person did not make;
- its registered devices, which no page lists: under **Activity**, each "Device added" of that person
  shows the device's id, and `DELETE /devices/{device_id}` removes it. The person lists their own with
  `GET /devices` once the account is unlocked, and can remove one the same way.

A person who removes a passkey themselves, or sets a new password, is told in the app and by email how
many of each the account has.

The host approves a sign-in change, an auditor's right or a case and confirms a legal hold; more days
for a case, the release of a colleague's hold and a directory's request wait until an administrator may
approve them:

```bash
python dockvault.py accounts   # reset a password or a second factor, approve a waiting change
python dockvault.py accounts --action reset-password --username alice --confirm-username alice --non-interactive
```

When somebody else may know the password, and there is no administrator who can do the above (the only
administrator's own account, say), set a new password first and reset the second factor right after it:

```bash
python dockvault.py accounts --action reset-password --temporary-password
python dockvault.py accounts --action reset-second-factor
```

The other way round, or with a reset link in place of the temporary password, whoever knows the old password can
still sign in with it and set up the next second factor before the account's owner does. Then look at the SSH
keys, temporary credentials and devices of the account as above: the two steps end none of them.

The account's username has to be typed twice. A password reset link (or, with `--temporary-password`
or when reset links are not configured, a temporary password) is shown once on your terminal and
nowhere else. Each change is recorded and audited as the host operator's (`operator@host`), and the
user is told. Under `DEPLOYMENT_PROFILE=personal` an administrator's password and second factor are never
reset from the host, and a temporary administrator (`python dockvault.py admin account`) does the
administration's work but cannot reset them either. Only the person, or another administrator with an account of
their own, can. So keep recovery codes there, and have two administrators: with one, losing the password, or both
the authenticator app and the recovery codes, can leave that account closed for good. The host does not help an
administrator there who lost the authenticator app and the recovery codes.

When a role must hold a passkey (Roles that must have a passkey, under Settings, Sign-in methods) and
someone's browser cannot make one, `clear-passkey-requirement` lets that account sign in without it:

```bash
python dockvault.py accounts --action clear-passkey-requirement --username alice --confirm-username alice
```

The requirement applies again when the account adds a passkey or its role changes, or with
`--action restore-passkey-requirement`. The person and the administrators are told. Before it changes an
account, the tool shows it, and when its requirement was lifted if it is. It refuses an account whose
role is not required to hold a passkey, or one whose requirement is already lifted.

What an administrator turned off of a person's SFTP (its access, or signing in there with the password), the person
cannot turn on. Another administrator can, on the Users page. Where there is none, `restore-sftp` turns it on:

```bash
python dockvault.py accounts --action restore-sftp --username alice --confirm-username alice
```

What the person turned off themselves it leaves as it is. A password stays refused over SFTP for an account that signs
in only through its organisation's provider, which has none.

Compliance access (the Compliance page: cases, legal holds and the auditor right; see the
[hardening guide](docs/guides/hardening.md) and the [DPIA template](docs/guides/dpia-compliance-access.md)) has a
host side too: an auditor right is granted by two people, and a case is approved by a second one. When no administrator is independent enough to be that second person, `python dockvault.py
cases` lets whoever runs the server approve an auditor right (the account's username typed again) or a case
(its reference typed again), recorded as `operator@host`. It refuses while an administrator who can approve
exists, and it also revokes a right and lists what is open.

`python dockvault.py accounts --action user-managers` lists, and changes nothing, the accounts that may
view or manage users without being administrators, with who granted each permission. A change of role
resets an account's permissions to the new role's defaults, keeping those another administrator granted
it; before 0.33.0 it did not, so an administrator demoted then kept the permission to manage users, and is
listed with no granter recorded. Where one is not wanted, revoke View Users with the account's
Permissions button on the Users page, which removes Manage Users with it (revoking only Manage Users
leaves View Users). To keep a leftover one, revoke it and then grant it, so that it records who granted
it: granting it while the account still holds it does nothing.

The tool that `dockvault.py accounts` runs in the web container also reads the deployment's
zero-knowledge state, for a managing operator's tooling or a monitoring script, with no account and no
password, and changes nothing:

```bash
docker exec vault python -m app.core.host_operator zk-status   # vault-api in the split layout
```

It prints one JSON object: whether zero-knowledge vaults can be made, whether new vaults must be
zero-knowledge (for someone in no department; members of departments an administrator exempted may still
make standard vaults), the plan's limit (`-1` for none) and how many active zero-knowledge vaults there are,
and how many zero-knowledge files and folders still carry a name that was never sealed (left from before
sealing was required; 0 on a healthy deployment). Counts and switches only, never a name, a key or content.
It is not audited, since it changes nothing. When something stops it, the database out of reach for one, it
still prints one JSON object, `{"ok": false, ...}`, exits with status 1 and says what happened on standard
error.

The same tool lets a managing operator run a deployment that has no administrator: invite people, suspend
and reactivate them, and delete them with their data. Each prints one JSON object as its last line, exits
with 0 when it was done, 2 when it was refused (the answer says why) and 1 when something stopped it, and
each change is recorded in Activity as `operator@host`; a change asked while the vault is still starting
(the first start of a new release, before its database is ready) is refused with `"starting": true` and
changes nothing, so run it again once the vault answers.

These commands run beside the vault, in its container, and share its memory: `status` takes about 100 MB, one that
loads the web app about 160 MB. Such a command looks first, for up to five seconds, whether that much is free in the
vault's container. If not, it does nothing, answers `{"ok": false, "reason": "not_enough_memory", "needs_mib": ...,
"free_mib": ..., "error": ...}` and exits with 3. Run it again when less is going on or after a restart of the vault,
or add `--anyway`: then it runs all the same, and Linux may end it, or the vault itself may restart.
`python dockvault.py` asks you instead, and takes `--anyway` too. A container without a memory limit is not looked at.

When memory runs out while a command runs, Linux ends the command first, and as a rule the vault goes on. Where that
does not free enough, the vault restarts as well. The command then prints no answer and exits with 137. If it was to change something, that may or may not have been done: look with `lookup`, or
in Activity, before you run it again. `python dockvault.py` says so in words.

The commands:

```bash
docker exec vault python -m app.core.host_operator status
docker exec vault python -m app.core.host_operator invite --email ada@example.com --ttl-hours 72
docker exec vault python -m app.core.host_operator lookup --invitation <the id invite printed>
docker exec vault python -m app.core.host_operator revoke-invite --invitation <the id invite printed>
docker exec vault python -m app.core.host_operator lookup --username ada
docker exec vault python -m app.core.host_operator suspend --username ada --confirm-username ada
docker exec vault python -m app.core.host_operator reactivate --username ada --confirm-username ada
docker exec vault python -m app.core.host_operator delete-person --with-data --username ada --confirm-username ada
docker exec vault python -m app.core.host_operator set-limits --username ada --confirm-username ada --storage-gb 25 --vaults 10 --file-size-mb 500
docker exec vault python -m app.core.host_operator set-entitlements --username ada --confirm-username ada --zero-knowledge on --public-links off
docker exec vault python -m app.core.host_operator limits --username ada
```

- `status` says which address serves what, the version, and counts from the database: how many people
  (active, suspended, invited and not yet signed up), the storage used and its limit, and the vaults. When
  the database does not answer within a few seconds it still says the rest.
- `invite` makes a link for one email address, which works once, for the hours you give (1 to 720), whether
  or not administrators may send invitations. The account it makes takes that address and no other. It
  prints the link's secret part and the path to open (`/?invite=...`) once, and nowhere else; give it to
  the person yourself, as no email is sent. It also prints the invitation's id (`invitation`), which opens
  nothing: keep it to ask what became of the invitation, or to cancel it. The account's username is the one
  `--username` names, or one drawn at random (`user-` and eight hexadecimal digits), printed with it. With a
  drawn one, the person may choose their own when they accept: each name refused as taken counts, and at the
  start of a sign-on through a provider each name tried counts, free or taken; after five, the drawn one
  stays. It is refused when the deployment is full: `PLAN_MAX_USERS` counts the active accounts and the
  invitations not yet used. With
  `--entitlements storage-gb=N,vaults=N,file-size-mb=N,zero-knowledge=on|off,public-links=on|off` (any of
  them) the account gets those limits and extras of its own instead of the deployment's defaults, as
  `set-limits` and `set-entitlements` set them, from the moment it is made.
- `lookup --invitation ID` says what became of an invitation and changes nothing: `waiting`, `accepted`, or
  `ended` (it ran out, was cancelled, or there is none with that id). What cannot be an id, a link's secret say,
  is refused. For an accepted one it gives the address the account holds today and whether the vault has that
  address confirmed (`email_confirmed`), or no account when it was deleted since. An accepted invitation made here
  is kept as long as the account it made.
- `revoke-invite` cancels an invitation that was not used yet: by its id (`--invitation`), by its address
  (`--email`: every one to that address still waiting, and it prints how many), or by its secret. Give the
  secret on standard input (`printf %s "$TOKEN" | docker exec -i vault python -m app.core.host_operator
  revoke-invite --token-stdin`): given with `--token` it can be read by others on the host while the command
  runs.
- `lookup` prints an account's `id`, which stays its own when its username changes. Every command on one
  account takes `--account-id ID` instead of the two names, or beside `--username`: then nothing happens
  unless both name one account. It also prints `manager`: whether the account manages people or audits (an
  administrator, someone with a permission to view or to manage users, or an auditor, from the proposal on).
  `suspend`, `delete-person`, `set-limits` and `set-entitlements` refuse such an account when you add
  `--not-a-manager`, also when it became one since you looked.
- `suspend` turns an account off exactly as an administrator does: every session ends at once, nothing signs
  in as it, its links stop working, and the person is told. `reactivate` turns it back on, when there is a
  place for it: it is refused, as `invite` is, when the active accounts and the invitations not yet used
  fill `PLAN_MAX_USERS`.
- `delete-person --with-data` deletes the account and everything it alone owns: its vaults and their files
  (zero-knowledge ones too, and vaults it shares with others: they are its own), its notes, links and
  shares; it leaves the vaults of others it was a member of, and the files it put there. It prints how many
  vaults and files went, their size, and how many of the vaults' directories could not be removed from the
  disk (`dirs_left`; the vault removes them at a later pass of its timed deletions, an hour after the deletion,
  unless a legal hold keeps them). It is refused while a legal hold or an open compliance case covers the person
  or one of their vaults, and for the last administrator. A refusal for a legal hold names each of their vaults
  it keeps (by its id when it has no name), the cases, and until when.
- `set-limits` gives one person limits of their own: `--storage-gb` (how much they may allocate to vaults;
  with the setting `storage_counts_stored_bytes` on, also how much the vaults they own may store, so a limit
  lowered below what they allocated stops new uploads into them, and their main vault and their upload links'
  vaults set nothing aside from it, the main vault's size being the limit; with it off their main vault is made at
  half of what is left, at most 10 GB and at least 256 MB; turned off after it was on, every grant counts again,
  those written while it was on among them, and a person then past their limit gets back what their vaults set
  aside past it when their main vault is next read: the vaults of their ended upload links are set to what they
  hold, and a main vault still at the size of their limit to half of what is left, never below what it holds,
  while a live link keeps its whole total until it ends), `--vaults` (how many vaults they may own;
  under `DEPLOYMENT_PROFILE=personal` their main vault, where files sent to them in a chat land, is one of them,
  and a person who already owns exactly one vault, theirs alone, has it taken as their main vault; there the vault
  of an upload link is not counted among them, live or ended, so it exists beside the vaults counted, while nothing
  is set aside from their storage for it (nor for their main vault, whose size is their storage limit): the files it
  receives count toward it; once the link is revoked, expires or is used up and nothing is left in its vault, the
  vault is deleted with the link, unless a share, a public link, or a sync grant of the owner's device or a
  temporary credential of the owner's still in use reaches it (another person's, a former member's say, keeps
  nothing); a link made before 0.40.0 is not marked as given the days its files are kept after it ends
  (`receivers.keep_days_applied`) and keeps its vault, unless it later receives a file, is extended or is revoked
  before it ends; a person whose vaults count past
  their limit makes no new link until they delete enough of them to be back at their limit; there `--vaults 0`
  stops ordinary vaults, and upload links for a person who owns any vault counted, their main vault among them:
  to stop every link, take public links away with `set-entitlements`) and `--file-size-mb` (the largest file
  their vaults take, whoever sends it), each a number or `default` to follow the deployment's again; an option
  left out stays as it is. A file size above `MAX_FILE_SIZE_MB`, or a storage limit above `MAX_STORAGE_GB`, is
  refused. Lowering a limit below what the person uses keeps everything they have, readable; only what is new
  is refused. `limits` prints the limits in force, what the person uses (storage allocated, vaults owned as
  the vault count counts them, bytes stored), whether the bytes stored are counted
  (`stored_bytes_counted`), their extras (`entitlements`, in force; `entitled`, whether or not the
  deployment offers them) and their own values, and changes nothing. The deployment's defaults are the
  settings Settings, Storage and General show, `storage_counts_stored_bytes` (off unless saved on with
  `PUT /settings`), and `default_zero_knowledge_entitled` and `default_public_links_entitled` (on unless
  saved off with `PUT /settings`); `SETTINGS_LOCKED_KEYS` naming the group `person_limits` (or one of its
  keys; `*` does not cover it) keeps them as they are, the values saved or else the shipped ones (50 GB, 50
  vaults, `MAX_FILE_SIZE_MB`, off, on and on), and the panel cannot change them.
- `set-entitlements` gives one person extras of their own: `--zero-knowledge` (whether they may make
  zero-knowledge vaults) and `--public-links` (whether they may publish note, file and upload links), each
  `on`, `off` or `default` to follow the deployment's default again; an option left out stays as it is. A
  person has an extra only where the deployment offers it too (its plan and switches). Turning one off keeps
  what the person made: their zero-knowledge vaults stay readable and usable, and a deployment that requires
  zero-knowledge vaults lets them make standard ones; their links stop answering at once, exactly as a link
  that does not exist, are not reminded before they expire, and show to them as paused; turned on again, the
  ones not expired work again.

The account is named twice for each change, as above.

The mail server, the self-service password reset and people's sign-in rules can be set from the host too, on every
deployment. With `DEPLOYMENT_PROFILE=personal` and no administrator with an account of their own, this is the only
place: a temporary administrator reads these settings there and changes none. An administrator with an account of their
own changes them in Settings, as anywhere.

```bash
docker exec -i vault python -m app.core.host_operator mail-server set < mail.json
docker exec vault python -m app.core.host_operator mail-server show
docker exec vault python -m app.core.host_operator mail-server test --to ada@example.com
docker exec vault python -m app.core.host_operator mail-server clear
docker exec vault python -m app.core.host_operator password-reset on        # or off, or status
docker exec vault python -m app.core.host_operator settings show
docker exec -i vault python -m app.core.host_operator settings set < rules.json
```

- `mail-server set` reads one JSON object from standard input, so the password is never in a command that others on the
  host can read:

  ```json
  {"host": "smtp.example.com", "port": 587, "security": "starttls", "username": "vault", "password": "...",
   "from_address": "vault@example.com", "from_name": "Our vault"}
  ```

  `host` and `from_address` are needed. `security` is `starttls` (port 587 unless you give another) or `tls` (port 465,
  the only port on which the vault speaks TLS from the start). Leave out `username` and `password` for a server that
  asks for none. `"allow_unverified_certificate": true` is for a mail server of your own whose certificate no authority
  signed. An address is one address, with no name and nothing else beside it. What you set replaces the server before it
  whole, its password too, and the mail settings an early release kept elsewhere. Delete the file afterwards.
- `mail-server show` prints the server without its password (`has_password` says whether there is one), every other
  sending profile and the messages that go through it instead (`others`, `sends`), and the address that links in emails
  are built on (`public_address`, the first of `ALLOWED_HOSTS`; without one no link is emailed).
- `mail-server test` sends one short message and says `sent`, or why it could not. It waits at most 20
  seconds for the mail server; the command itself takes a few seconds more to start.
- `mail-server clear` removes the server and every other sending profile. The vault then sends no email.
- `password-reset on` lets a person ask for a reset link by email on the sign-in page. It is refused while no mail
  server is set, and when the server's stored password cannot be opened (after a restore under another
  `ENCRYPTION_KEY`, say): then set the server again, with its password. `status` says whether it is on, whether a
  person who asks is sent a link now (`works`), and what is wrong with the stored password when something is
  (`problem`).
- `settings show` prints people's sign-in rules as they are in force. `settings set` reads one JSON object from
  standard input, with the ones to change and nothing else, and prints them all again with the names of what changed
  (`changed`). What `show` prints under `settings` can be sent back with a value changed.

  ```json
  {"password_min_length": 12, "require_uppercase": true, "session_timeout": 60, "mfa_mode": "required",
   "step_up_actions": {"vault.delete": {"require_password": true}}}
  ```

  - The password rules: `password_min_length`, `require_uppercase`, `require_lowercase`, `require_numbers` and
    `require_special`.
  - How long a sign-in lasts: `session_timeout`, in minutes, how long a page stays signed in with nobody using it (it
    ends between half of the time and the whole of it after the last use), and `session_renewal_max_hours`, how long
    work in the vault, a call or "Stay signed in" can keep one sign-in going; 0 for the deployment's own.
  - The second factor: `mfa_mode` (`optional` or `required`), `mfa_required_group_ids` and `mfa_required_user_ids` (the
    departments and people it is required of when it is optional), `mfa_allowed_methods`, `mfa_email_code_ttl_minutes`,
    and for SFTP `mfa_sftp_policy` (`allow` or `temp_credential_only`).
  - The name people sign in with, `login_identifier` (`username`, `email` or `either`), and whether an account needs an
    address, `email_requirement` (`required` or `optional`).
  - Which steps ask for more, `step_up_actions`: by the action's name, `require_otp` and `require_password`.
  - Whether people are offered a passkey after a sign-in with their password, `passkey_offer`.

  What Settings refuses is refused here in the same words, and then nothing is changed. Any other setting is refused by
  its name.

The same plan is the person's own to read, in the web app's API: `GET /account/plan` answers the signed-in
account what `limits` answers, and an administrator (with the permission to view users) reads anyone's at
`GET /users/{id}/plan`. An administrator's own plan tells the limits a vault's create holds them to where
they are signed in now; where those are not the account's (the administration of an on-demand deployment, or
a combined one reached from outside `ADMIN_ALLOWED_NETWORKS` or `ADMIN_ALLOWED_HOSTS`), it adds
`stored_bytes_limit`: how much the vaults they own may store (null: no limit), the limit their uploads are
held to. Administrators set a person's limits and extras through `PATCH /users/{id}`
(`storage_quota_gb`, `vault_limit`, `file_size_limit_mb`, and `zero_knowledge_entitled` and
`public_links_entitled`, each true, false or null for the deployment's default); nobody sets their own. The
link policies a person reads before making a link (`GET /note-link-policy`, `/public-link-policy`,
`/receiver-policy`) say whether their account includes public links (`entitled`) and why no link type is
offered (`reason`), and `GET /zk-enabled` says whether it includes zero-knowledge vaults (`entitled`).

### The audit log from the host

```bash
python dockvault.py                      # the menu: its Audit log entry asks for retention, verify, unarchive or compact
python dockvault.py audit                # the same as audit verify
python dockvault.py audit retention      # how long each kind of record is kept, and where the value comes from
python dockvault.py audit retention --set AUDIT_LOG_RETENTION_DAYS=400   # change a .env limit, checked first
python dockvault.py audit verify         # check the integrity chain; keep the head it prints somewhere else
python dockvault.py audit unarchive --from 2026-01-01 --to 2026-01-31   # archived days back as rows
python dockvault.py audit compact        # give the audit tables' free space back (locks them while it runs)
```

`audit retention --set` asks the running server first: a line it would refuse to start with is not
written, and a change that deletes records sooner says so and needs `yes` (or `--yes`). A change of `.env`
takes effect when the deployment is recreated (`python dockvault.py restart`), without the delay a change
made in Settings, Activity and records waits, so prefer the panel for anything that deletes sooner. An
administrator's value in the panel stays in force over the `.env` value, within the limits `.env` sets.
`audit unarchive` checks that the restored days fit in the database volume before it writes anything.
Every setting is described in `.env.example`, and what each kind of record holds in
[`docs/data-inventory.md`](docs/data-inventory.md).

### Sealing credentials at rest (optional)

`.env` holds every secret (including `ENCRYPTION_KEY`). You can seal it while the deployment is off:

```bash
python dockvault.py lock       # encrypts .env -> .env.enc, removes the plaintext .env
python dockvault.py unlock     # restores .env from .env.enc (needed before start)
```

Forgot the passphrase? `python dockvault.py change-passphrase --recovery-key` sets a new one using the
recovery key (the recovery key itself stays the same).

`lock` asks for an **unlock passphrase** and shows a one-time **credential recovery key** (save it in a
password manager — it opens `.env` if you forget the passphrase). `start` will offer to unlock inline.
Every command that writes `.env` (`setup`, Volumes' new set and repoint, restore, `update`, `audit change-key`,
`audit retention --set` and the other settings) refuses while it is sealed, with nothing written: unlock it
first. A `.env` written beside the sealed one would belong to another set, and a later `lock` would seal it
over the sealed set's only copy. For the same reason a re-`lock` seals only the same set's `.env` again (the
same `VAULT_VOLUME_PREFIX` and `ENCRYPTION_KEY`): it refuses another set's `.env`, leaving `.env.enc` as it was.
`unlock --force` (unlock over a `.env` that is there) refuses another set's `.env` the same way, and says how
to switch sets without losing it; over the same set's `.env`, edited since the lock, it keeps that one first as
`.env.<set>` and prints the command that goes back to it.
Requires the `cryptography` package (`pip install cryptography`).

`lock` seals `.env` only: the `.env.<set>` archives that Volumes and Reset set aside stay in plain text, and so
does the old `AUDIT_CHAIN_KEY` that `audit change-key` keeps beside `.env` until the audit log's chain has moved
off it (`.audit-chain-key.previous.<set>`, the key the chain is still under while that change is not finished).
`lock` names each of them. Finish the change (`python dockvault.py audit rekey --old-key-file <file>`) and remove
the file once the rekey says its key is no longer needed, or keep it off the host until then.

**When the lock counts.** A locked `.env` cannot be read without your passphrase or the recovery key, on a
server that is off or in a copy of its disk. A running deployment needs `.env` open, so for a server that stays
up, encrypt the whole disk. The tool never unlocks by itself, because the key would then have to be kept on the
same server. The reasons in full are in
[`docs/design/credential-lock-and-lifecycle.md`](docs/design/credential-lock-and-lifecycle.md).

> ⚠️ Lose **both** the passphrase and the recovery key and `.env.enc` — hence `ENCRYPTION_KEY` — is
> gone, and every stored file becomes permanently unrecoverable. Back them up.

### What is encrypted at rest — and the host disk-encryption prerequisite

DockVault encrypts **file contents** (AES-256-GCM, with a key for each file derived from the deployment's key),
**file and folder names, MIME types, vault names and note text**. Notes that their owner has encrypted in the
browser cannot be opened by the server at all.

Usernames, email addresses and the audit log (with network addresses and browser names) can be read in the
database (volume `vault_pg_data`), because the vault works with them. One key, `ENCRYPTION_KEY`, opens all
standard vaults: whoever has it and the volumes can open them. A backup made with `dockvault.py` holds both, so
seal it (`backup --lock`) or keep it where only you can reach it.

Every place a deployment keeps personal data — database tables, cache keys, files, logs, emails,
exports — with its fields, purpose, retention and how it is erased, is listed in
[docs/data-inventory.md](docs/data-inventory.md), written for an operator's record of processing.

**Run DockVault on an encrypted disk.** Full-disk encryption (LUKS/dm-crypt, BitLocker, FileVault, or an encrypted
cloud volume) is a prerequisite: it covers what the vault leaves readable in the database, and the `.env` of a
running deployment.

**Zero-knowledge vaults** encrypt names and contents in the browser, and the server holds no key. The number of
files and folders, the size of each file and when it was changed can be seen on the disk, in a zero-knowledge
vault too. Disk encryption covers that.

## Container logs

Docker keeps each container's output (`docker logs`: the web access log and the application's own
lines). The shipped compose files rotate it on every service: Docker's `json-file` driver, at most
`DOCKER_LOG_MAX_FILE` files (default 5) of `DOCKER_LOG_MAX_SIZE` (default `10m`) each, so about 50 MB per
container. To change either, set it in `.env` (for example `DOCKER_LOG_MAX_SIZE=50m`) and run
`python dockvault.py restart`: Docker applies log settings when it creates a container.

**Which deployments have it.** The rotation is in the compose files, not in the image. A deployment set up
or updated from a 0.34.0 checkout (or later) has it. A deployment that updates only by pulling a newer
image (`DOCKVAULT_IMAGE`, the Update menu's default) keeps the compose files it was set up with, and with
them output that is never rotated: update the checkout to the release you run
(`git fetch --tags && git checkout vX.Y.Z`, with that release's number), or add the `logging:` block
of `deploy/docker-compose.secure.yml` to each service of your compose file by hand. To see what Docker
applied to each container:

```bash
docker inspect -f '{{.Name}} {{.HostConfig.LogConfig.Type}} {{.HostConfig.LogConfig.Config}}' \
  $(docker compose -f docker-compose.secure.yml ps -q)
```

**A host that sends every container's output elsewhere.** A service's own `logging:` replaces the host's
default for that container. If your Docker daemon sends container output to journald, syslog or a log
shipper (`log-driver` in `/etc/docker/daemon.json`), DockVault's containers would no longer go there. To
keep the host's driver, delete the `logging: *logging` line from each service in
`deploy/docker-compose.secure.yml` (and `deploy/docker-compose.yml` for the local trial), then run
`python dockvault.py restart`; the host's own settings, including any rotation they set, apply again. Pointing
the block at journald or syslog instead does not work: they refuse the `max-size` and `max-file` options.
An update of the checkout brings the lines back, so remove them again after each one. `dockvault.py setup`
and `update` say so when the daemon's default driver is not `json-file`.

## Update notifications (opt-in)

DockVault can tell an admin when a newer release is available. It is **off by default**; set
`UPDATE_CHECK_ENABLED=true` in `.env` to turn it on. The running container then checks GitHub on a
configurable interval (`UPDATE_CHECK_INTERVAL_MINUTES`, default 360) — or on demand via a **Check for
updates** button — and shows a dismissible banner in **Settings → General** to every admin when a
newer version exists (see [Upgrading](#upgrading) for how to apply it). On an older release line it
also names the newest release of that line, once that release's own published upgrade matrix could
be fetched, and says when the line's support has ended; that banner is dismissed separately.

The check is privacy-preserving: it sends **no** identifier, account data, version, or telemetry —
just an unauthenticated request to GitHub's public release API (the only thing GitHub sees is your
server's egress IP, as with any outbound request), and it **fails silently**, so an air-gapped or
firewalled install is never affected. Leave it off for offline deployments.

## Notices on phones and computers (web push)

From 0.40.0 a person can turn on notices of missed calls and new messages for each of their devices (account menu,
**Notices and sounds**), so a phone shows them while the vault's page is closed or in the background. Nothing is
sent until a person turns notices on for a device. Notices reach that device for up to the **Stay signed in for at
most** limit (24 hours by default) after the person signed in on it, also with the vault closed, and without names
once the sign-in has ended: while it lasts (until its session times out, and longer each time an open page renews it
for somebody who works in it, or the person chooses **Stay signed in** when it asks) a notice says who wrote or called (or nobody, where
the person hides names); after it, every notice says only what happened ("New message", "Missed call") and opens the
vault, which asks to sign in. Signing out stops them on that device at once, and so does an administrator ending the
person's sessions, a password change, a lock or deactivation of the account, and the switch below. A notice never
says what was written; a secure room's notice names nothing. On an iPhone or iPad, the vault must first be added to
the Home Screen (iOS 16.4 or later).

**An outbound request to a third party.** Each notice goes from your server to the push service of the person's
browser: Google (`fcm.googleapis.com`), Mozilla (`updates.push.services.mozilla.com`,
`push.services.mozilla.com`), Apple (`web.push.apple.com` and other `*.push.apple.com`) or Microsoft
(`*.notify.windows.com`); the server contacts no other host for them, follows no redirect, refuses a name that
answers a private address, and gives each send 8 seconds in all, the name lookups included. Behind an HTTPS proxy
named in the environment, the proxy looks the service's name up; the server still resolves it first. The notice
is encrypted to keys only that browser holds, so the service cannot read it: it sees your server's address, that it
sent a notice to that browser, when, how urgent it is, and its size, which is always the same. The server must be
able to reach those services over HTTPS; without the internet, notices do not arrive and everything else works.
Administrators turn it off for everyone with **Notices through browser push services** (Settings, Chats and rooms,
on by default): no device can then turn notices on, every device's permission is deleted, and the server contacts no
push service. What is kept for each device is in the [data inventory](docs/data-inventory.md); the design is in
[docs/design/web-push.md](docs/design/web-push.md).

The key that signs the notices is derived from `ENCRYPTION_KEY`, so it is in every backup of `.env` and a restore
keeps the devices' notices working; a changed `ENCRYPTION_KEY` stops them, and each person turns them on again. Set
`ALLOWED_HOSTS` (its first entry is the address sent to the push services as the vault's contact).

## Upgrading

Upgrading means replacing the container with a newer image — your data lives in named volumes and is
untouched. The entrypoint automatically fixes volume ownership on the way up, so upgrading from an
older (root-era) image "just works".

**The guided way** — `dockvault.py`'s **Update** menu lists the published releases newest-first,
marks the one you're on, and lets you pick a version to **upgrade or downgrade** to. It sets
`DOCKVAULT_IMAGE` (or, with `--source`, does a `git checkout` + build), recreates, and waits for
health. Because the database has no down-migrations, it **warns before any version change** and
recommends a Backup first (Backup & Restore menu). Before it recreates, it adds to the end of `.env`, under a
dated comment, each setting the checkout's `.env.example` names and `.env` lacks: one `.env.example` leaves empty
is added empty, which means the same as no line and stops Docker Compose warning that the variable is not set;
every other one is added commented out, so it changes nothing. It never adds a secret or an id that setup
generates, and no line already in `.env` changes. The manual steps below make the same version change by hand:

**From a prebuilt image** — every tagged release is published to GHCR as
`ghcr.io/dockvault/vault:vX.Y.Z`, for `linux/amd64` and `linux/arm64`. The newest release of each
release line is also `:vX.Y` (for example `:v0.33`), and the highest release overall is `:latest`,
so a patch release of an older line never moves `:latest`. The package is public: no login, no
GitHub account. Set `DOCKVAULT_IMAGE` in `.env` to the release tag, then pull + restart with no
local build:

```bash
# in .env:  DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:v0.9.0
docker compose -f docker-compose.secure.yml pull
docker compose -f docker-compose.secure.yml up -d
```

**From source:**

```bash
git pull
docker compose -f docker-compose.secure.yml up -d --build   # or `docker compose up -d --build` for the local trial
```

On a deployment with `ADMIN_SURFACE=on_demand`, name the second file in these commands too, as in
`docker compose -f docker-compose.secure.yml -f deploy/docker-compose.admin-on-demand.yml up -d`, or upgrade with
`python dockvault.py update`, which names it: a container recreated without it does not publish the
administration's port ([Administration on its own address](#administration-on-its-own-address)).

Re-running `dockvault.py setup` also upgrades, keeping your `.env` and data. It follows whichever
path `DOCKVAULT_IMAGE` describes — pulling a release-image deployment, rebuilding a source one — so
it never replaces a published image with a local build. The `build:` path stays in the compose
files, so you can always build your own (modified) image, which the AGPL license requires you be
able to do.

### Upgrading to 0.43.0

- **Move the checkout first:** `git fetch --tags && git checkout v0.43.0`, then `python dockvault.py update`. Once the
  new image is downloaded, that takes about a minute, and the vault is away for about half of it. It takes no
  backup by itself. To have one, run `python dockvault.py backup` first.
- **People get a calendar at the first start.** To leave it off, write `CALENDAR_ENABLED=false` into `.env` before the
  update. As shipped, administrators can read an event unless whoever makes it chooses otherwise: **Who can open
  events** under Settings, Chats and rooms sets it for everybody.
- **Only if your `.env` has a list in `CRYPTO_ALLOWED_SUITES`.** Most have none, or `default`, and then there is
  nothing to do. To a list, add these eight names after the update, not before: `dv-wrap-note-p384-gcm-v4`,
  `dv-wrap-notelink-p384-gcm-v4`, `dv-wrap-event-p384-gcm-v4`, `dv-wrap-answer-p384-gcm-v4`,
  `dv-wrap-book-p384-gcm-v4`, `dv-wrap-roster-p384-gcm-v4`, `dv-wrap-notecopy-p384-gcm-v4` and `dv-seal-item-key-v1`.
  Until then notes and events work, and the log has a line about it at each start.
- **To go back to 0.42.1, these have to go first:** every event in the calendar, every note that only its owner can
  read, or only they and whoever they sent it to, every open compliance case that asks for a calendar, and what a
  legal hold kept of one. Then take the eight names out of `CRYPTO_ALLOWED_SUITES`, if you have a list there, and run
  `python dockvault.py update --tag v0.42.1`. It names what is still there. The vault keeps this list itself. If it
  still names something that is gone, run `python dockvault.py restart` once.

How each of them goes, and what to do if you cannot wait, is under "Going back" in the [release
notes](docs/release-notes/0.43.0.md).

### Upgrading to 0.42.1

- **Move the checkout first:** `git fetch --tags && git checkout v0.42.1`, then `python dockvault.py update`.
- **If you changed a limit in a shipped compose file, write it into `.env` before that:** `VAULT_MEMORY=512m` for the
  memory, `VAULT_CPUS=1.0` for the processor cores. Then take your change out of the file. Containers no longer swap, so
  a compose file of your own that raises only `mem_limit` stops the vault from starting. The update looks for one before
  it changes anything.
- **If Session Timeout is short so that people sign in often,** lower "Stay signed in for at most" as well. A page
  somebody works in now extends its sign-in by itself, up to that limit.
- **If `.env` has a list in `CRYPTO_ALLOWED_SUITES`,** calls are off until it names what they are encrypted with.
- **Reload open pages once after the update** before you call somebody.

The names for that list, and how to go back, are under "Before you upgrade" and "Going back" in the
[release notes](docs/release-notes/0.42.1.md).

### Upgrading to 0.41.0

- **Take a backup before the update, in the folder your vault runs from, and keep it: it is the way back.** As soon as
  one person has a post-quantum key beside their encryption key, 0.40.0 does not start on the data and
  `dockvault.py update` refuses to go back. To keep every key as it is, put `CRYPTO_REWRAP=off` into `.env` before the
  update.
- **With SFTP turned on, give the vault's container at least 512 MB of memory.**
- **Behind a reverse proxy,** check the vault's address in `ALLOWED_HOSTS` and name the proxy in `TRUSTED_PROXIES`.

More may matter to you: read "Before you upgrade" and "Going back" in the
[release notes](docs/release-notes/0.41.0.md) first.

### Upgrading to 0.40.0

- **Encrypted connections to the database and the cache:** update the checkout first (`git pull`, or
  `git checkout v0.40.0`): the `dockvault.py` of an older release moves the deployment to 0.40.0 but does not turn
  them on (`python dockvault.py tls on`, run afterwards with the new tool, does). Then `python dockvault.py update`
  turns them on once 0.40.0 reports healthy, where `.env` has no `INTERNAL_TLS` line (not on Docker Desktop, where
  they are not proven yet: update leaves them off there and says so): the certificates in `./tls`, a random `REDIS_PASSWORD`
  if there is none (update writes one wherever there is none, encrypted or not), and a restart, which the vault
  itself must then prove (it reaches the database over an encrypted connection, and the cache). If it does not, the
  `INTERNAL_TLS` line is put back and the deployment restarted unencrypted, on 0.40.0; an interrupted switch is
  finished or undone by the next `start` or `update`. A vault password the database still stores for md5, or `pg_hba.conf` rules
  of your own, stop the automatic switch with what to do. A deployment upgraded by hand runs unencrypted until it is
  turned on (`python dockvault.py tls on`, or the steps in
  [the design note](docs/design/database-and-cache-encryption.md#existing-deployments)). Going back below 0.40.0
  takes the `INTERNAL_TLS` line out, so the next update to 0.40.0 or later turns it on again (not on Docker
  Desktop), once the checkout is 0.40.0 or later too (`git pull` first); with an older checkout,
  `python dockvault.py tls on` afterwards.

### Upgrading to 0.34.0

- **SFTP in its own container (the split profile, the trial compose):** update the SFTP container together with the
  web one. A legal hold cannot be placed while an SFTP server of another version may be running: an older one would
  delete what a hold keeps.
- **Encryption keys of accounts an administrator changed lately:** for `ZK_ENVELOPE_HOLD_DAYS` days (14 by default)
  after an administrator changed a person's sign-in details, their zero-knowledge key opens in a browser only after
  they enter a code sent by email, and changes made before the upgrade count, also for someone who sets up a key only
  after the upgrade, while the hold lasts. Someone whose first such change in the 14 days before the upgrade was not
  an email change gets no code (the earlier release kept no address for it), nor does someone whose account had no
  address before that change, or anyone on a deployment without mail: release them with
  `python dockvault.py accounts --action release-key-hold`, or the hold ends `ZK_ENVELOPE_HOLD_DAYS` days after the
  last change. `ZK_ENVELOPE_HOLD_DAYS=0` in `.env` turns it off.
- **Free space on the storage volume:** an upload, an SFTP write or a copy that would leave the volume less free than
  `MIN_FREE_SPACE_GB` (unset: the larger of 2 GB and 5% of the volume, never more than half of it nor more than
  20 GB) is refused with a 507. A volume that already has less free refuses them all from the first start: free
  some space, grow the volume, or set `MIN_FREE_SPACE_GB` lower in `.env` first (`0` turns it off).
  `python dockvault.py update` checks the volume before the upgrade only when the tool itself is 0.34.0 or later, so
  update the checkout first (`git pull`, or `git fetch --tags` and `git checkout vX.Y.Z` for the release you move
  to); an older tool does not check. To check by hand, `docker exec vault df -h /app/storage` (`vault-api` in the
  split layout and the local trial) shows the volume's `Size` and `Available`: `Available` must be more than the
  floor its `Size` gives.
- **Going back:** while a legal hold stands, or what a hold kept (files, folders, the old names of renamed ones)
  waits for its purge, a release before 0.34.0 refuses to start (from 0.33.1 on) and `dockvault.py update` refuses
  the rollback. Release the holds, wait for the purge (`COMPLIANCE_HOLD_PURGE_DELAY_DAYS`), start 0.34.0 once more,
  then roll back. The same holds while a compliance case is open, or while its records, or those of any step of
  compliance access taken (an auditor right given or taken, a name revealed), are younger than
  `COMPLIANCE_RECORD_MIN_DAYS`: an earlier release knows no cases, and when `AUDIT_LOG_RETENTION_DAYS` is positive it
  deletes every audit row older than that. A refused request, a vault owner's own steps on Access to my vaults and a
  notice to a vault's owner (such as of access someone else gave to their vault) do not count. Close the cases and
  wait until those records are that old. Never roll back below 0.33.1 while holds or such records exist: those
  releases do not check.

### Database migrations

The app migrates its own schema on boot, and does more than create missing tables: it replays a
maintained list of idempotent statements that add columns and indexes, tighten constraints, convert
column types, and in a few cases rewrite data. Each statement is applied independently, so one that
cannot apply does not stop the rest — and each records its outcome, so a deployment that came up
with part of its schema missing reports `"schema": "incomplete"` from `/health` and answers 503.
Docker's healthcheck and `dockvault.py`'s health-wait both see that; a half-migrated deployment does
not quietly serve.

**Migrations are forward-only. There are no down-migrations.** Moving to an older release across a
schema change can leave a deployment unable to start, and nothing in the product will undo a
migration for you.

From 0.33.1 on, an image also refuses to start on data a newer release has changed in a way it
cannot read. A release that stores something older versions would misread or delete leaves a mark in
the database naming the oldest version that can read it; an older image then stops before it touches
the data, and its log says what changed and how to undo it with the newer version. The web and SFTP
processes both check, whichever tool changed the image. `ALLOW_START_ON_NEWER_DATA=true` starts it
anyway, at the risk described in `.env.example`. 0.33.0 and earlier do not read the mark, so a
rollback to one of them is not protected by it; `dockvault.py update` from 0.33.1 on refuses such a
rollback while the running version reports a change in the way. From 0.33.5 on, a process that
cannot reach its database yet when it starts, as after a host restart, when the database starts
with it, waits for up to two minutes, logging one line per try, and runs the check once the
database answers; before that it stopped at once, and Docker started the container again. When
one container runs both (`RUN_SFTP=1`), SFTP starts once the web app's start, that wait included,
is done.

What a given upgrade involves is declared in [`docs/upgrade-matrix.json`](docs/upgrade-matrix.json)
and published with each release as an `upgrade.json` asset: whether the hop can be taken directly,
whether it is reversible, whether it requires a backup, and any conditions worth knowing before
starting. A condition may carry a query that finds whether it applies to a deployment, and may say
that while the query finds rows, going back across that step is not possible until the state is
undone with the newer version (`blocks_rollback`). A release cannot be cut without an entry, so the
description is not something a release might forget to write. From 0.42.1 on, each release's entry also
says the least memory its container needs to sign people in, without and with SFTP in the same container
(`least_memory_mib`).

`dockvault.py update` reads it. It tells you what the hop involves before doing anything, takes a
backup when one is required, and, run interactively, asks you to type an acknowledgement for a change
that cannot be rolled back. `--dry-run` reports the plan and changes nothing. Both say, before
anything changes, where the vault's container, as it runs now, may use less memory than the release
it moves to needs, and how to raise it; and, where `.env` has no `INTERNAL_TLS` line, that the update
will encrypt the connections to the database and the cache once the new version is healthy. An
upgrade it cannot find a
description for is treated as the riskiest case rather than assumed safe. A downgrade is described by the
upgrade it takes back: along upgrades the matrix marks reversible it says so, and it is refused across one
it marks irreversible; it always takes a backup first, as there are no down-migrations. Of the conditions
on those upgrades, it shows the ones whose summary begins "Going back", each with its query. When the
running version says that nothing in its data stops the older one from starting, it also says that only
you can stop what those conditions describe.

The version a change starts from is asked of the running container. With nothing running it is a guess,
and the tool says so: the highest of the stopped container's own version, the release `DOCKVAULT_IMAGE`
names, and the checkout's `VERSION` (which an update by pull leaves where it was). Going back from a
guess cannot ask what the data holds that the older version cannot read, so `update` takes it only with
`--force-downgrade`, and to a version older than 0.33.1 (which checks nothing itself) not even then:
start the deployment and run `update` again, so that it can ask. The same holds when the running vault
gives no answer. When it has too little memory free to answer, `update` asks you whether to put the
question all the same (with `--non-interactive` it stops with exit status 3, unless you give `--anyway`).

A setup re-run never goes back to an older version either (pulling the release of an older checkout's
`VERSION`, or building it): it stops, before anything changes, and names the `update --tag` command to
use instead.

### Support lifecycle and end-of-life

Each version in the matrix also declares a support lifecycle: whether it is **end-of-life**, whether
it is **secure** (free of known unpatched vulnerabilities), and — for an end-of-life version kept on
extended support — the dates its code fixes and its (usually longer) security-only support run until.
`dockvault.py update` hides end-of-life releases from the list, refuses to upgrade or downgrade to
one, and warns before moving to a version with known unpatched vulnerabilities. A release it lists is
called supported only while its line is supported, as `.github/SECURITY.md` defines support; one on a
line that is not says so.

The matrix's end-of-life mark is not the end of security support. It marks the releases an install
can no longer move to in place; an install on one can still upgrade to a supported release (see
below). Which release lines are supported, and until when, is stated in
[`.github/SECURITY.md`](.github/SECURITY.md); it calls a line end-of-life once its support ends. Until
1.0, only the newest release is supported: when a new release ships, earlier ones receive no more
fixes from that day. Longer support periods start after 1.0. The matrix states the same in its
top-level `lines` map:
each line from 0.33 on with the last day it is supported (`security_fixes_until`), null for the
newest line, whose end is not known until the next minor release ships. The validator checks each
date against that promise, and requires a mitigation on an advisory that leaves the newest release
of a line affected while the line is supported. A release of a line from 0.33 on whose period has
ended keeps `eol: false` all the same, so a move within its line, or back to it, still
works; it is marked not secure as soon as an advisory affects it. Where `.github/SECURITY.md`
promises a fix to a line that is no longer the newest,
[`docs/guides/maintenance-releases.md`](docs/guides/maintenance-releases.md) describes how it is
released.

When a version is not secure, the matrix says why. Each vulnerability is recorded once, in the
top-level `advisories`: a title and description, its **impact** (what it let someone do), its
**remediation** (usually the release that fixes it, and anything to do after upgrading), an optional
**mitigation** (what to do before, or instead of, upgrading), a **CVSS v4.0 base vector** with the
severity band it scores to, an optional advisory id, the release that fixes it (`fixed_in`) and the
date it was published. When a fix is released on more than one release line, `fixed_in_lines` lists
one release per line and `fixed_in` is the lowest of them. Each affected version lists the advisories
that apply to it, and each entry names the fix for that version's own line. **A version
affected by even one advisory, of any severity, is not secure.** Each entry in that list repeats its
advisory's title and `fixed_in`, which is all that `dockvault.py` and the in-app check read before
0.33.0; from 0.33.0 they also accept an entry that carries only the advisory's id and take the rest
from `advisories`. Below 0.33.6 an entry may carry only the id, which keeps the file small. From
0.33.6 on the validator requires the repeated fields, because the `dockvault.py` of 0.30.0 to 0.32.x
lists the newest releases from them; that boundary moves up as releases are added. An install still
running 0.30.0 to 0.32.x, which are end-of-life, is told by its update check and its `dockvault.py`
that its release is not secure, but counts the advisories published after that release as one
finding without a title or a fix.

The validator recomputes every vector's score and refuses a severity that does not match it, requires
an advisory to be listed on every release from the first it affects up to its fix, and refuses a
`fixed_in` that has not been released. **An issue is normally listed only once a release fixes it** —
this is a public repository, so listing a vulnerability here before its fix would make it known before anybody
can update. The one exception is an advisory with no fix yet (`fixed_in` null), which is accepted only
with a mitigation: it is published when operators need to act before a fix exists.

`dockvault.py update` shows, beside each release it offers, how many known vulnerabilities it has by
severity. Before moving to an affected release it lists each one with its impact and what to do, and
says what the move fixes or brings back compared with the running version. When a release you could
move to instead has only a subset of the target's known vulnerabilities, it names that release and,
run interactively, asks you to type the target's version before continuing. It never refuses a release on this data: a
rollback during an outage is exactly when an older release is needed, and the list is also read from
the copy on `main`, which may warn but must never block.

The file has three readers: `dockvault.py`, the running app's update check, and the documentation site
at vault.dockvault.io, which fetches the copy on `main` and refuses a `schema_version` it does not
know. A change to `schema_version` has to reach that site before it reaches `main`.

**Releases before 0.33.0 are end-of-life from 0.35.0.** From a 0.35.0 checkout `dockvault.py update`
no longer offers them; an install on one upgrades in place to a supported release. Below 0.17.0 there is no in-place
route: 0.17.0 seals vault names, descriptions and file checksums at rest in columns an older image
cannot read, so there is no in-place upgrade into it from 0.16.1 and no in-place downgrade off it — an
older image fails closed rather than serving something wrong. An install older than 0.17.0 reaches
0.17.0 by deploying it as a fresh set and restoring its data from a backup, not by upgrading over the
existing volumes (`dockvault.py update` refuses the in-place move and says so), and upgrades from
there.

## Data volumes

A deployment keeps its data in five named volumes — `vault_pg_data` (database), `vault_storage`
(files), `vault_keys` (the SFTP server's host key and the audit log's chain head), `vault_logs`, and `vault_brand`. These volumes **and
the `.env` that holds their secrets** are one atomic set: `.env` carries `ENCRYPTION_KEY` (which the
stored files are encrypted under) and `VAULT_DB_PASSWORD` (which is baked into `vault_pg_data` on
first init), so a fresh `.env` against existing volumes fails to start — keep them together, and back
them up together.

The compose files label every volume so tooling can find a deployment's set at a glance:

| Label | Value |
|-------|-------|
| `com.dockvault.managed` | `true` on every DockVault volume |
| `com.dockvault.role` | `pg` / `storage` / `keys` / `logs` / `brand` |
| `com.dockvault.bundle` | the deployment's `DEPLOYMENT_ID` (or `default` when unset) |

List a host's managed volumes with
`docker volume ls --filter label=com.dockvault.managed=true`. Labels are applied when a volume is
first created, so a deployment made before this release keeps its (unlabelled) volumes and is treated
as the `default` bundle — no data is moved.

The volume **names** carry a `VAULT_VOLUME_PREFIX` (default `dockvault-vault`, which reproduces the
historical names). Changing the prefix points the stack at a **different set of volumes**, so several
sets can sit side by side on one host, one of them running — each paired with its own `.env` (which
holds that set's secrets). Don't edit the prefix by hand; the management tool's **Volumes** menu manages
sets safely:

- **Reuse** — keep the current set (the default).
- **Create new** — author a fresh set (new volume names) *and* a fresh paired `.env`, born together;
  your current set is kept, its `.env` saved aside.
- **Repoint** — point the deployment at another set; you must supply that set's matching `.env`, and
  the tool verifies it against the set's data (the same secret check as on start) before switching.
  Without `--env-source` it takes the newest kept copy (`.env.<set>`, `.env.<set>.1`, `.2`, ... by
  number: each new copy takes the number after the highest one there, even when a lower name is free),
  and lists them when run interactively.

One Docker runs one vault of this tool: its containers have fixed names, whichever folder it was set up
in. While a vault runs from another folder, every command that would start, stop, back up, change or
ask the running vault does nothing and names that folder; `status` and the other commands that only
show say whose containers they show. Backup also refuses while that vault is stopped: its data would be
kept beside the wrong `.env`. For a second vault, use another computer or virtual machine. To manage the
same vault from a new folder, copy its `.env` there first.

The secret check opens the set's database with the `.env`'s `VAULT_DB_PASSWORD`, then checks its
`ENCRYPTION_KEY` against the key check the vault keeps in that database: a `.env` with the right
password and another key is refused. A database with no key check yet (its vault never started) lets
the `.env` through, and the next check of it reads the key check again. A check that read both
leaves a stamp in the volume, so the next check of that exact `.env` takes a second instead of
starting the database; a stamp an earlier version left after checking the password alone is not
taken, and the next check starts the database and reads both. When setup's existing-volume menu
installs a `.env` you point it at, it first keeps the current one as `.env.<set>`, as a restore
does. If that `.env` is another set's, the menu's choices are then about that set's volume: its
"destroy" option deletes the volumes of the set `.env` names, and says which.

The **Reset** menu tears the current set down with `docker compose down -v` (a strong, typed
confirmation — this destroys the data), removes any of the set's volumes that leaves, and moves the
`.env` aside so a later setup starts fresh. It says the set is destroyed only once Docker lists none of
its volumes. Use it rather than `docker compose down -v` by hand: from Docker Compose 5.7 on, that keeps
the volumes a restore made, with their data.

### Backup & restore

The **Backup & Restore** menu treats a set as one atomic bundle. **Backup** writes a timestamped
directory containing a `tar.gz` of each data volume (`vault_pg_data`, `vault_storage`, `vault_keys`,
and `vault_brand` if present), a copy of the paired **`.env`**, and a `manifest.json`. The manifest
holds **no secret** — only a salted one-way fingerprint that lets restore confirm the `.env` in the
bundle really is the one those volumes were created with. **Restore** verifies that fingerprint,
recreates the volumes, and installs the paired `.env`; it refuses a bundle whose `.env` doesn't match
its volumes, and won't overwrite existing volumes unless you pass `--force`.

`certs/` is not in a backup: keep your own copy of the TLS pair and of the attestation roots file,
and put them back in `certs/` after a restore on another machine. The same goes for the file of a
single sign-on provider's certificate authorities. A restore, and `python dockvault.py status`, say
when a file `.env` names there (`WEBAUTHN_ATTESTATION_ROOTS` or `SSO_CA_BUNDLE`) is not in `certs/`.

Each backup is a folder of its own that only you can open: mode `0700` on Linux and macOS, and on
Windows an ACL for your user, SYSTEM and Administrators only, set before anything is written into it
(a folder on a second drive otherwise commonly lets every signed-in user in). Your account is named
there by its SID, as it is for `.env`, never by a bare name, which Windows can take for a local account
of the same name. The backup folder you
name with `--backup-dir` keeps its own permissions when it already exists; one the tool creates is
`0700`.

A running deployment is paused (not stopped) while its volumes are archived, so the database, the
stored files and the keys are copies of one moment: the vault does not answer until the last archive
is written, then carries on (with the app running, a file deleted between the database's archive and
the storage volume's would come back as a row without its file). When Docker will not pause it, the
backup stops with nothing archived and shows Docker's reason. A deployment that is not running is
archived as it is, so `python dockvault.py stop`, then the backup, then `python dockvault.py start`
backs it up without a pause (an update then goes on with `--backup-verified`; what changes after that
backup is not in it). A backup stopped meanwhile (Ctrl-C,
a closed SSH session, `kill`, a timeout or a service stop; Ctrl-Break on Windows) resumes the
deployment before it ends and removes the incomplete backup; one run under `nohup` goes on when its
terminal closes. A closed terminal and `timeout` signal the tool's whole process group, and a service
stop every process of the service, so the `docker compose pause` and `unpause` it runs are started
apart from its group, a pause that did not answer is resumed all the same, and a resume Docker does
not confirm is asked about and tried again; what is still paused after that is named, with the
command that resumes it. An end the tool cannot see leaves the deployment paused: `kill -9`, the
out-of-memory killer, and on Windows closing the console window or ending the task.
`docker ps --filter status=paused` then lists what it left, and `docker unpause <name> ...` resumes it.

Backup counts an archive only once it is in the backup folder on this host, not empty, and read
through whole as a `tar.gz` (a Docker daemon that writes to a folder of its own, such as one on
another host, fails the backup instead of leaving a bundle without data). The manifest records each
archive's SHA-256 and size. A sealed backup (`--lock`) also carries `manifest.json.mac`, an HMAC of
the manifest under the key its `env.enc` is sealed with. Before restore stops or clears anything, it
reads every archive through, checks it against the recorded checksum, and checks that Docker sees the
same file through the mount it extracts from; for a sealed backup it first checks the manifest's
MAC. A changed or damaged archive, a changed sealed manifest, or an archive Docker cannot see is
refused with nothing changed. Each extraction then copies its archive into the container that
extracts it, hashes the copy, and extracts the copy only when it is the archive checked: a bundle on a
share or a removable disk, or one someone else can write while the restore waits for its
confirmation, can change in between, and an archive changed since is not extracted at all (the
restore stops there). The copy needs room in Docker's storage for one archive at a time: besides the
room the restored data takes, keep as much free space on the disk that holds Docker's storage as the
largest `.tar.gz` in the bundle takes. The check
before anything is stopped makes the same copy, so a host without that room is refused with nothing
changed. The checksums of an unsealed backup show damage only: whoever can write
the bundle can rewrite them too. A backup made before backups recorded checksums (its manifest is of
format 1) is still restored, with a notice that its archives could only be read through, not matched;
a manifest of the format that records them and lacks one is refused. A sealed backup also says, inside
its sealed `env.enc`, that its manifest is authenticated: one stripped of its MAC and its checksums to
pass for an older backup is refused, and only a sealed backup made before manifests were
authenticated restores without a MAC, with a notice. `--bundle-dir` and
`--backup-dir` may be relative paths. A restore that stops part way, once it has stopped the
deployment (a volume that cannot be cleared, an archive that does not extract or changed after the
check, the audit log's restore mark that cannot be written), changes nothing more: it does not install
the backup's `.env` or start the stack, names the volumes it replaced so far, and prints the way back
(start the set the host was on, or run the same restore again; after an archive changed, from a copy
of a backup you trust in a folder only you can write). From before it clears the first volume until
it has installed the backup's `.env`, a restore keeps `.restore-incomplete.<prefix>` beside `.env`,
so a restore that stopped part way, was interrupted or crashed leaves it: while it is there, start,
restart, setup, update, storage (a new limit, unless `--no-restart`), logs (`--enable`) and audit
change-key refuse to start that set (its volumes hold part of a backup) before they change anything,
and say the way back. Setup also refuses when its existing-volume menu points it at such a set's
`.env`, and neither the stack nor, for a check of `.env`, the set's database is started for anything
else while the file is there. Backup refuses that set too: a bundle of those volumes would pass for a
whole set, and its restore would put them back and start them. A restore that finishes but cannot
remove the file says so and does not start the set. The next restore of that set, Reset of it, or
setup's choice to destroy its data removes it.

Before it installs the backup's `.env`, restore keeps the current one as `.env.<prefix>` (the prefix of
the set the host was on; `.env.<prefix>.1`, `.2`, ... after the highest copy there when one is, never
over a file already there, and never as `.env.enc` or `.env.example`, the sealed file's and the
template's names) and says
where. Restoring **another set's** backup leaves the current set's volumes as they were,
and that kept file is the only way to read them again: restore prints the `volumes --action repoint`
command that goes back to them. It refuses to start if the current `.env` cannot be read or the copy
cannot be made, and while `.env` is sealed by `lock` (unlock it first). Nothing is kept when there is no
`.env`, or when it is the backup's own `.env`.

> **The `env` file in a backup holds `ENCRYPTION_KEY`.** Treat the whole bundle as a secret — store it
> off-host, encrypted or access-controlled. Anyone with the bundle can read the vault's data.

## Repository layout

| Path | What lives there |
|------|------------------|
| `app/` | The Python application — `app/api/` (web/API server + the user-management/dashboard/ECC routers), `app/sftp/` (SFTP server), `app/core/` (config, models, security primitives), `app/services/` (vault/auth/domain services), `app/config/` (branding), `app/routers/` (info endpoints) |
| `dockvault.py` | The management tool (Setup / Start / Stop / Restart / Status / Lock / Unlock / Change-passphrase / Backup & Restore / Volumes / Storage limit / Reset / Update / Logs) — run from the repo root |
| `setup-secure.sh`, `setup-secure.ps1` | Retired shims that launch `dockvault.py setup` (kept for compatibility) |
| `.env.example` | Config template — copy to `.env` and fill in (documents every key) |
| `deploy/` | The real Compose stacks — `deploy/docker-compose.yml` (local trial), `deploy/docker-compose.secure.yml` (production HTTPS) |
| `scripts/` | Operator utilities (`scripts/setup_master_password.py`) |
| `static/` | The self-hosted web UI (no CDN assets) |
| `tests/` | pytest offline + deployed integration suite (see `tests/README.md`) |
| `run_combined.py`, `docker-entrypoint.py` | Container entrypoints, kept at the root (the image's ENTRYPOINT/CMD contract) |

The root `docker-compose.yml` and `docker-compose.secure.yml` are thin `include:` shims over the
matching files in `deploy/`, so `docker compose [-f docker-compose.secure.yml] up -d` works from the
repository root and auto-loads the root `.env` (existing deployments keep their project and volume
names). The files a self-hoster touches — `dockvault.py` and `.env.example` —
all live at the root.

## Passkeys and single sign-on

From 0.36.0 people can add passkeys: a phone, computer, security key or password manager keeps the key and unlocks
it with a fingerprint, a face or a PIN. Each person adds their own in **Your account**, under **Sign-in**.
Administrators can connect identity providers that speak OpenID Connect. Both are set under **Settings → Sign-in
methods**. Each change there is saved on its own and asks for the administrator's password, and the second factor
when they have one.

- **The address.** Both are built on the first `ALLOWED_HOSTS` entry, never on the address a request came to.
  Passkeys need an `https` host name, not an address reached by IP (plain `http` only on localhost), and a
  certificate the browser trusts: Chrome and Edge refuse passkeys on a self-signed certificate the device does not
  trust, so use Let's Encrypt or your own certificate. Single sign-on needs an `https` address there too, and an
  IP address serves it where the provider accepts one as a redirect address (Google does not). A passkey works only
  at the host name it was made at. `python dockvault.py status` says whether passkeys can be made at the address,
  and why not.
- **The offer after a sign-in.** Somebody who signed in with a password, on a device that can check a fingerprint, a
  face or a PIN, is offered a passkey on a quiet card, and one press makes it. The card does not come to somebody who
  is at work already (the next sign-in asks), and whoever pays it no heed sees it three times at most, a month apart.
  **Your account** has the same with one press, **Set up this device**. A passkey made there signs its owner in and is
  not asked for after the password, so a lost phone locks nobody out. It is therefore no second factor: where
  the vault asks for one, a sign-in with the password alone still leads to setting one up, until the person signs in
  with such a passkey: it is then the second factor, asked for after the password from there on. **Also ask for a
  passkey after my password** stands beside each passkey under **Your account**, and beside the password when somebody
  adds one there: ticked for any one of them, it holds for the account, on every device. Turning it on needs the
  password, and turning it off needs the same proof as removing the passkey. A person's own steps (an SSH key, an email
  address) take one touch in place of the password where a passkey signs them in alone. Administrators, people who hold
  the auditor right, and people whose password alone does not sign them in (an authenticator app, a passkey asked for
  after it) get no offer: they add a passkey under **Your account**, with their code. Every passkey of an administrator
  or an auditor is asked for. A new vault makes the offer; a vault updated from a release before 0.42.1 does so once an
  administrator turns on **Offer passkeys**.
- **Going back below 0.42.0 (tagged, not published; 0.42.1 is the same release).** An older release asks for every
  passkey after the password, also for one from the offer. Whoever does not have it at hand cannot sign in there with
  the password.
  - Before you go back, have people remove such passkeys under **Your account**.
    `python dockvault.py cases --action downgrade-blockers --target X.Y.Z` says how many people have one, and so does
    the update back.
  - After it, most people need nobody: on the device that holds the passkey one touch still signs them in. They remove
    it there under **Your account**, and their password works everywhere again.
  - Whoever has lost that device needs an administrator, who resets their second factor. It costs something: at their
    next sign-in they must set up an authenticator app, and their passkeys are gone for good, also after you update
    again.
  - Over SFTP the older release refuses the password of somebody who has such a passkey, if people with a second factor
    have to use a temporary credential there.
  - If an administrator removed the passkey somebody was asked for, and one from the offer stayed, the older release
    removes that one too at its first start. It does not come back.
- **Adding a provider.** **Add a provider** offers presets for Microsoft Entra ID, Google Workspace, Okta,
  Keycloak and Authentik, and takes any other OpenID Connect provider. Each provider's **Connection** page shows
  the addresses to give the provider's console: the redirect address
  `https://<address>/auth/sso/<provider id>/callback`, the back-channel logout address and the sign-out return
  address. A provider is turned on only after a **Test sign-in** passed with its settings as they are now. Where the
  administration runs on demand, that test needs `ADMIN_SURFACE_URL`.
- **Who gets in.** By default only people who were invited or are already linked sign in through a provider.
  Making accounts at a first sign-in, or linking an existing account by its email, needs the provider to say who
  may sign in: a tenant, a domain, required groups, or the sign-up domain list when it is an allow-list. A link by
  email needs an address the provider verified and that the vault itself confirmed for the account (an
  administrator or an invitation set it, or the person typed the code sent there). An account from before 0.36.0
  counts as confirmed only when it was made from an invitation that carried the address it still holds.
- **Full name and phone number** (from 0.41.0). A provider can fill these two optional fields of an account, by two
  switches of its own: **Take full name**, on, and **Take phone number**, off. The vault reads the standard's claims
  `name` and `phone_number` from the ID token, or the claim names you give on its **Connection** page. While the number
  is taken, the sign-in also asks for the scope `phone`: allow it at the provider first, since some refuse a whole
  sign-in for a scope they do not know. The provider fills an empty field and renews its own value at each sign-in. It
  never changes what a person or an administrator wrote or removed. A phone number is only shown, never used to sign
  in, to recover an account or to send anything.
- **Signing in automatically** (from 0.42.1, off). With **Sign people in automatically when they open the vault**, on
  the provider's **Sessions** page, a browser whose last sign-in came through this provider asks it without a press
  when the vault is opened again, and the person is in if they are still signed in there. The provider shows nothing:
  where it would have to ask something, or does not know the person any more, the ordinary sign-in page appears. How
  often people sign in is then up to the provider. Whoever gives the vault a code still types it, unless the vault trusts
  the provider's second factor. **Sign out** ends it until the next sign-in, a page that closed in
  front of the person waits for **Continue with ...**, and each person can tick **Do not sign me in automatically on
  this computer** in **Your account**, under **Sign-in**. After an update or a restart that empties the vault's cache,
  everybody presses the button once. It is not for computers people share: whoever opens the vault in a browser where
  the last person did not press **Sign out** comes in as that person. Administrators, auditors, temporary credentials,
  the administration on demand and the installed app always ask for a press.
- **People who leave** (all on by default). A provider's back-channel logout ends the sessions it names. When the
  provider refuses a person it knows, their access here ends. After 30 days without a sign-in through the
  provider, the person's SSH keys, temporary credentials and devices pause, and their password, a passkey by itself
  and Stay signed in are refused until they sign in through the provider again.
- **Administrators always keep a password.** An administrator types the password after a passkey. Neither an
  administrator nor the holder of an auditor right in force (not one that is proposed or suspended) is ever held
  to a provider, so when a provider cannot be reached an administrator signs in with the password and can turn the
  provider off. From the host,
  `python dockvault.py accounts` resets an administrator's password or second factor, and
  `--action clear-passkey-requirement` lets one account whose browser cannot make the passkey its role requires
  sign in without it (see [Account changes from the host](#account-changes-from-the-host)).
- **Zero-knowledge vaults** still open with their passphrase only: neither a passkey nor a provider opens one.
- **Locking.** `SETTINGS_LOCKED_KEYS` with the group `sso` freezes the providers as they are. The passkey settings
  take their `WEBAUTHN_*` and `PASSKEY_OFFER` values in `.env`, the defaults where none is set, and locking them
  (the group `webauthn`) holds those values.
- **The desktop app.** DockVault Desktop 0.2.0-preview.4 carries the web app of 0.33.2, which knows neither
  passkeys nor single sign-on; the 0.36.0 release notes list the accounts it cannot sign in.

The [hardening guide](docs/guides/hardening.md#sign-in-passkeys-and-single-sign-on) says which settings to choose.

## Security model

- **Encryption at rest:** a standard vault's file contents are sealed with AES-256-GCM under a key per file,
  derived from `ENCRYPTION_KEY`, and file and folder names are sealed too. Standard vaults are decrypted
  server-side per request, and a vault password only controls who may open one. **Zero-knowledge** vaults keep
  the key in the browser, so the server never sees plaintext.
- **Transport:** run it behind TLS — a reverse proxy, or the included HTTPS deployment
  script. Where the vault serves HTTPS itself, it agrees each connection's keys with the hybrid post-quantum
  exchange `X25519MLKEM768` whenever the browser offers it; behind a reverse proxy, the proxy decides
  (see [Post-quantum key exchange](#post-quantum-key-exchange) below, and `python dockvault.py status`).
  Inside the deployment, with `INTERNAL_TLS=on` (the default for a new setup, except on Docker Desktop for now), the
  vault reaches PostgreSQL and Redis over TLS 1.3 only, checks their certificates against the deployment's own
  authority, and Redis requires a password ([design note](docs/design/database-and-cache-encryption.md)).
  SFTP uses SSH host keys, and agrees its session keys with the hybrid post-quantum exchange
  `mlkem768x25519-sha256` (ML-KEM-768 with X25519) whenever the client lists it first (the client's order
  decides, and OpenSSH 9.9 and later list it first). That is `SFTP_KEX_POLICY=default`;
  `SFTP_KEX_POLICY=pq-required` refuses clients that do not offer it (see `.env.example`).
- **Calls:** the browsers in a call encrypt sound, pictures and a shared screen themselves, a group call through a
  media server too. Their secret keys combine ML-KEM-1024 with P-384, last for one call and never leave the browsers.
  The vault still sees who calls whom and when; the call relay and the media server see network addresses, and when and
  how much is sent:
  [`.github/SECURITY.md`](.github/SECURITY.md), "Calls: who can see what".
- **Container hardening:** runs as a non-root user on a read-only root filesystem with no
  new privileges; login throttling and account lockout are built in.
- **Administration:** `ADMIN_SURFACE=on_demand` keeps it off the web address; it opens from the server for a set
  time, on `127.0.0.1` alone (see [Administration on its own address](#administration-on-its-own-address)).
  `ADMIN_ALLOWED_NETWORKS` and `ADMIN_ALLOWED_HOSTS` limit where it may be reached from in every mode.
- **Secrets:** all keys and passwords come from `.env`. Use fresh encryption/JWT keys per deployment.
- **What the operator can do outside the app**, what stays the operator's to do, and how compliance access is run
  safely: the [hardening guide](docs/guides/hardening.md).

### Post-quantum key exchange

When the vault serves HTTPS itself (`API_USE_HTTPS=true`, which `dockvault.py setup` and
`deploy/docker-compose.secure.yml` use), a current browser and the vault agree on their session keys
with **X25519MLKEM768**, a post-quantum hybrid key exchange: ML-KEM-768 combined with X25519
(RFC 10024). Traffic recorded today cannot be decrypted later by breaking X25519 alone, which is what a
future quantum computer is expected to do. The vault sets no key exchange group, curve or cipher of its
own; the image's OpenSSL (3.5 or later) prefers the hybrid by default, and current Chrome, Edge and
Firefox, and Apple's iOS, iPadOS and macOS 26, offer it. A client that does not offer it still connects
with a classical key exchange, as does any TLS 1.2 client. The certificate stays classical: it proves
the server's identity while the connection is made, and a recording cannot be used to forge it later.

**Behind a reverse proxy**, where the vault serves plain HTTP and the proxy terminates HTTPS, the proxy
chooses the key exchange, not the vault: what browsers get depends on the proxy and its TLS library. The
[hardening guide](docs/guides/hardening.md#post-quantum-https) says what a proxy must offer.

To check:

- `python dockvault.py status` asks the running web container which group a default client negotiates, and
  prints it on its `HTTPS key exchange:` line. The client is the image's own OpenSSL with its default groups
  (`X25519MLKEM768` first, as current browsers offer it), so this host's OpenSSL plays no part. The line is
  green when the vault chooses a post-quantum hybrid group, X25519MLKEM768 by default. Where the vault serves
  plain HTTP behind a proxy, the line says so: the proxy decides, and the next check is the one for it.
- From any machine with OpenSSL 3.5 or later, against the vault or the proxy in front of it:

  ```bash
  openssl s_client -connect vault.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep 'Negotiated TLS1.3 group'
  ```

  `Negotiated TLS1.3 group: X25519MLKEM768` means the server offers the hybrid; no output (the handshake
  failed) means it does not.
- In Chrome or Edge, the Security panel of the developer tools names the key exchange of the page's
  connection.

**What stays classical.** The key exchange protects traffic, not stored data. The keys of zero-knowledge
vaults are still wrapped with ECDH on P-384, so a copy of the database or of a backup taken today could be
opened by whoever keeps it and can later break P-384, as a large enough quantum computer is expected to
do. Keep such copies few and encrypted. [`.github/SECURITY.md`](.github/SECURITY.md), "Post-quantum
protection", says what this release protects and what it does not.

## Production checklist

If you front the vault yourself (your own reverse proxy, k8s, `docker run`) rather than using
`dockvault.py setup`, confirm all of these — the tool handles or prompts you for most of
them, but a README-only reader can miss them (the off-host key backup is always yours to do):

- **Back up `ENCRYPTION_KEY` off the host** (e.g. a password manager). Without it, every stored file — and any
  backup of the storage volume — is **permanently unrecoverable**.
- **Change the seeded admin password.** Boot is refused with the shipped placeholder, but pick a strong one.
- **Terminate TLS** in front of the app (or run it with `API_USE_HTTPS=true` + certs). Never expose plaintext.
- **Pass requests through unchanged.** A reverse proxy must forward the `X-ZK-Key-Proof` request header and
  the request body as they are (no re-encoding of JSON bodies): changes to a zero-knowledge vault's keys carry a
  proof over the body's exact bytes, and are refused without it. Stock nginx and HAProxy do this by default.
  The web app's session is in a cookie, so nothing in front may drop, rename or rewrite `Cookie`, `Set-Cookie`,
  `X-DV-Client` or `X-DV-Session`: without them nobody can sign in to the web app. Have the proxy send
  `X-Forwarded-Proto: https`, and write the first `ALLOWED_HOSTS` entry as `https://name`, so that the vault marks
  that cookie Secure.
  Nothing in front of the vault may rewrite its pages, scripts or styles (minify them, or add code to them)
  either: the pages name the hash of each, and a browser refuses one that differs.
  The vault asks every service in front of it to leave them as they are: it sends its pages, scripts, styles, fonts
  and pictures with `Cache-Control: no-transform`, and Cloudflare, for one, then does not write its own script into a
  page. Switch off anything there that still writes into pages (a bot check, visitor statistics, a script loader):
  a page that was written into is no longer the one DockVault released, and the DockVault Verify extension (see the
  [hardening guide](docs/guides/hardening.md#what-zero-knowledge-covers-and-what-it-does-not)) warns about it.
- **Restrict network exposure:** publish only the web/API (and SFTP if used) ports; keep Postgres/Redis on the
  internal network. Keep `INTERNAL_TLS=on` with a `REDIS_PASSWORD`: the vault then reaches both over TLS, checking
  their certificates, and Redis answers no one without the password.
- **Set `ALLOWED_HOSTS`** to the name people reach the vault by. It rejects a forged `Host` header, and every
  emailed link (a password reset, an invitation, the links in notices) is built on it: without it, self-service
  password reset sends nothing and invitations are not emailed. The first entry that is not a wildcard is the base of every emailed link, so make it the address people open in their browser: a bare name means `https://name`; when people use another port, or plain http, write that entry as the full origin (`https://name:8443`). Behind a reverse proxy or port forwarding, that is the proxy's or the forwarded address (usually the bare name), not the port the vault publishes. The Host check reads each entry's host name without its scheme or port; a wildcard is never the link base; an entry with no host name stops the vault at start, naming it; IPv6 literals and `0.0.0.0` match no request.
  Passkeys and single sign-on are built on the same first entry: see
  [Passkeys and single sign-on](#passkeys-and-single-sign-on).
- **Behind a reverse proxy, name it in `TRUSTED_PROXIES`** so the audit log and the sign-in limits see real
  client addresses: a proxy container's address, or `gateway` for a proxy on the same host together with
  `WEB_BIND=127.0.0.1` (the port published on loopback only). A range never trusts the Docker gateway, which
  every connection relayed to a published port comes from. Make the first `ALLOWED_HOSTS` entry the address
  people open, the proxy's (usually the bare name), not the published port: emailed links are built on it.
  `dockvault.py setup` asks for it ("Do people reach the web UI at a different address or port", or
  `--web-public-address`).
- **Leave a group call's word that a tab is there out of your proxy's access log and its compression.** Every tab
  in a group call sends `POST /chat/group-calls/{call id}/alive` every 10 to 15 seconds, and a press of "Show your
  screen" rides in it, sent at once. The vault writes no log line for it, so its own logs cannot show who showed a
  screen, or when; a proxy that logs each request's time may still let someone infer a begin. Every answer to it is
  one size, padded, whether or not it refuses a begin; a proxy that compresses it (nginx `gzip` for JSON, Caddy
  `encode`) shrinks the padding and makes the sizes differ again. The shipped setup has no proxy (the vault ends TLS
  itself), so there is nothing to do there. For your own, turn the log and compression off for that one path, for
  example in nginx `location ~ ^/chat/group-calls/[^/]+/alive$ { access_log off; gzip off; proxy_pass ...; }` (with
  the same proxy settings as your other locations), or in Caddy `@alive path_regexp ^/chat/group-calls/[^/]+/alive$`
  with `log_skip @alive`, and `@compress not path_regexp ^/chat/group-calls/[^/]+/alive$` with
  `encode @compress gzip` in place of a bare `encode`.
- **Your proxy need not compress the web app.** The vault sends its pages, scripts and styles compressed itself, and
  nginx's `gzip` and Caddy's `encode` pass on as it is what is compressed already.
- **Let one command send a whole file to an upload link**, if people will use curl. The link's page sends a file in
  small pieces, and a command sends it in one request, of up to 1 GB:

  | In front of the vault | What it does | What to set |
  |---|---|---|
  | nothing (`dockvault.py setup`), HAProxy | no limit of its own | nothing |
  | nginx | refuses more than 1 MB, and keeps the whole file on its own disk first | for `/u/`: `client_max_body_size 1100m;` and `proxy_request_buffering off;` |
  | Traefik | ends a request after 60 seconds | a longer `respondingTimeouts.readTimeout` |
  | Cloudflare | refuses more than 100 MB (Free and Pro) or 200 MB (Business) | nothing: larger files go through the page |

  The [guide to links from a terminal](docs/guides/links-from-a-terminal.md) has the commands and what each answer
  means.
- **Use fresh `ENCRYPTION_KEY` / `JWT_SECRET_KEY` per deployment.** You can rotate `JWT_SECRET_KEY` (it just
  forces re-login) and passwords on a schedule, but **NEVER rotate `ENCRYPTION_KEY` on a vault that already
  holds data** — it makes every stored file permanently undecryptable.

## Configuration

Every setting lives in `.env`. Copy `.env.example`, which documents each key — database,
Redis, encryption/JWT secrets, SFTP, rate limits, and more. (Email is set up in Settings, or on
the host with `mail-server set`, not in `.env`.)

## License

[AGPL-3.0](LICENSE). If you run a modified version as a network service, you must make the
modified source available to that service's users.
