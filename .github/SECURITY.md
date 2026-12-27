# Security Policy

DockVault Vault is a self-hosted, encrypted file vault. We take the security of the
project — and of everyone who self-hosts it — seriously.

## Supported versions

| Release line | Supported |
|---|---|
| 0.42.x, the latest line | Yes |
| 0.41.x | No. Ended on 2026-12-30, when 0.42.1 shipped. |
| 0.40.x | No. Ended on 2026-12-28, when 0.41.0 shipped. |
| 0.39.x | No. Ended on 2026-12-21, when 0.40.0 shipped. |
| 0.38.x | No. Ended on 2026-12-18, when 0.39.1 shipped. |
| 0.37.x | No. Ended on 2026-12-13, when 0.38.1 shipped. |
| 0.36.x | No. Ended on 2026-12-07, when 0.37.0 shipped. |
| 0.35.x | No. Ended on 2026-12-27. |
| 0.34.x | No. Ended on 2026-12-27. |
| 0.33.x | No. Ended on 2026-12-27. |
| 0.32.x and earlier | No. Upgrade to the latest release. |

Until 1.0, only the newest release is supported: when a new release ships, earlier ones receive no
more fixes from that day. Longer support periods start after 1.0. The table gives the day each line
ends. We made this change to keep security standards high: all our effort goes into the
next releases, with better security and more features.

This replaces the six months of security fixes each line from 0.33 on was given before. 0.33.x,
0.34.x and 0.35.x, which were supported side by side, all reached their end on 2026-12-27, 30 days
after 0.36.0 shipped, instead of 2027-05-09 (0.33.x) and 2027-05-17 (0.34.x). An install on one of
them should move to the latest line now; `dockvault.py update` plans the route, which
runs through 0.35.2, 0.36.1, 0.37.0, 0.38.2, 0.39.1, 0.40.0 and 0.41.0. 0.36.x ended on 2026-12-07, the day 0.37.0 shipped,
0.37.x on 2026-12-13, the day 0.38.1 shipped, 0.38.x on 2026-12-18, the day 0.39.1 shipped,
0.39.x on 2026-12-21, the day 0.40.0 shipped, 0.40.x on 2026-12-28, the day 0.41.0 shipped, and
0.41.x on 2026-12-30, the day 0.42.1 shipped.
0.32.x and earlier receive no more security fixes and are end-of-life: from a 0.35.0 checkout,
`dockvault.py update` no longer moves to them; an install on one upgrades to a supported release.

Security fixes ship as patch releases;
[docs/guides/maintenance-releases.md](../docs/guides/maintenance-releases.md) describes how. Every
fixed vulnerability is published as an advisory, with a CVSS v4 score, in the upgrade matrix
(`docs/upgrade-matrix.json`), which marks each release that has a known advisory as not secure.
`dockvault.py update`, the in-app update notice and the upgrades page of the documentation site
read that matrix.

### Release images

Every release is published as `ghcr.io/dockvault/vault:vX.Y.Z`, which never changes. The newest
release of each line is also tagged `:vX.Y` (for example `:v0.33`), which moves to each new patch
release of that line. `:latest`, and GitHub's "latest release", name the highest version released,
so a patch release of an older line never moves them. A line that has reached its end keeps its
images and tags: nothing is removed, and no new release is made from it.

### Accepted residuals

Four ways remain in which one administrator can be both people of an approval by two:

- Someone who creates several administrator accounts and waits 14 days can approve their own
  changes through them.
- Someone who changes how another administrator signs in, keeps that account for 14 days and then
  acts as both. That administrator is told of each change at once, and can no longer sign in with their
  own password once it was replaced.
- Someone who changes the vault's mail settings decides through which server the vault's emails go,
  the links for resetting a password among them.
- Someone who changes another administrator's email address receives, 14 days later, what the vault
  sends to that address, a link for resetting the password among it.

The last two need the other administrator to have no second factor, or one the single sign-on provider
vouches for, which whoever changes the provider's settings can make it do. Every administrator is told when
an administrator is created or promoted, and when the mail settings or a single sign-on provider are
changed. The account's user is told whenever somebody else changes their sign-in details, a changed address
at the old address too, and of every new password. Require a second factor of every administrator.

From 0.42.1, nobody who could lately have signed in as another administrator is a second person to them.
An administrator whose sign-in details someone else changed cannot approve anything until 14 days after
that, and after they chose a password of their own. And who made such a change in the 14 days before that
person asked for something, made their account or made them an administrator in that time, or set the
password they used then, cannot approve what they asked for; nor can anybody who could have signed in as
one of those, also when the account in between has been deleted since. (What was done before the update to
0.42.1 is counted only as long as that account is there.)

None of it keeps an administrator whose password is their own from a step that only stops or keeps
something: turning a colleague's request down, narrowing a case or closing one without a hold, saying
that a legal hold is still needed, or undoing the release of one. (A case that concerns them is not
shown to them, and nobody whose account somebody a case concerns made or changed in the 14 days before
can end or narrow it.)

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** — do not open a public issue,
pull request, or discussion for a security report.

- Preferred: this repository's **Security** tab → **Report a vulnerability** (a private
  GitHub Security Advisory).
- Please include the affected version/commit, a description, and reproduction steps or
  a proof of concept.

What to expect:

- an acknowledgement within 5 business days;
- a first assessment within 10 business days: whether we can reproduce it, and its severity
  (CVSS v4);
- a fix within 30 days for Critical and High severity and within 90 days for Medium. Low
  findings are fixed in the next regular release.

We will keep you informed, coordinate disclosure with you, and credit you in the release notes
unless you ask us not to. Please allow us to release a fix before any public disclosure.

## Deploying securely

Use the hardened production path, not the local-trial default:

- `dockvault.py setup` + `deploy/docker-compose.secure.yml` — TLS-only, non-root, read-only
  container, the generated `.env` secrets file written at mode `600`, and the
  database/Redis never published to the host. (On rootless / user-namespace-remapped
  engines the TLS private key may be widened to `644` so the remapped container user can
  read it — the tool warns when it does this; keep such hosts single-tenant.) The old
  `./setup-secure.sh` / `.ps1` scripts still work — they are retired shims that launch it.
- Set your **own** strong secrets in `.env`; never reuse the placeholders in
  `.env.example`. The application refuses to boot with placeholder secrets in production.
- Keep `INTERNAL_TLS=on` (what `dockvault.py setup` writes, and what `dockvault.py update`
  turns on from 0.40.0; neither does on Docker Desktop for now, nor setup on an engine that
  remaps users): the vault then reaches PostgreSQL and Redis over TLS 1.3 only,
  checks their certificates against the deployment's own authority, and Redis requires
  `REDIS_PASSWORD`. See `docs/design/database-and-cache-encryption.md`.
- Always run behind TLS. Do not expose the plaintext HTTP listener to an untrusted
  network.

## Encryption at rest, and upgrading an existing deployment

The vault encrypts file **contents** at rest, and recent releases also seal sensitive
**metadata** in the database — note titles/bodies, file/folder names, and vault
names/descriptions — so they are not stored in the clear. What stays in the clear, and every
other place a deployment keeps personal data (the audit log, sessions, cache, logs, emails and
exports), with its retention and how it is erased, is listed in
[docs/data-inventory.md](../docs/data-inventory.md).

When you **upgrade an existing deployment**, the boot migrations seal the rows that were
written in the clear by an older version, in place. This is an important caveat for a
raw-volume threat model:

- **Postgres does not erase the old plaintext when a row is sealed in place.** An in-place
  update writes a new row version and keeps the old one as a *dead tuple* until `VACUUM`
  reclaims it, and records the change (including the old value) in the write-ahead log
  (`pg_wal`) regardless. So for a while after an upgrade, the raw data volume can still
  contain the pre-seal plaintext — recoverable only by someone who can read the raw
  Postgres files or a filesystem-level backup/snapshot, **not** through the application.
- **A fresh install never accumulates this residue** — it writes sealed from the first row.
- To actually retire the residue on an upgraded deployment, use **host full-disk
  encryption** (which protects the whole volume regardless), or **dump and restore onto a
  fresh volume** after upgrading (a new data directory + WAL that never held the plaintext).

If your threat model does not include an attacker obtaining the raw data volume (disk
image, filesystem backup, or storage snapshot), this residue is not reachable and no
action is needed.

## Zero-knowledge key changes need proof of the key

From 0.33.2, creating or sharing a zero-knowledge vault, rotating its key and setting its
name-index key each carry a proof, made in the person's browser over a one-time challenge and
the exact request, that they hold their own encryption key, the vault's current key and any key
the change puts in place. The server refuses a change without a proof (428) or with a wrong one
(403), and changes nothing when it refuses. Signing in as someone — as an administrator who reset
their password can, or anyone holding a stolen session — is therefore no longer enough to change
the key of a zero-knowledge vault they hold. The protocol is specified in
[docs/design/vault-zk-key-proof-v1.md](../docs/design/vault-zk-key-proof-v1.md).

- **`ZK_KEY_PROOF_ENFORCE`** (`.env` only, default `true`). Setting it to `false` accepts changes
  without a proof again, which reopens the problem the proof closes; use it only to postpone
  enforcement while older clients are updated. Each change then made without a proof is recorded
  in the audit log as `zk_key_proof_absent`, and the web container says at startup that it is off.
  An administrator cannot change it from the settings page. Rolling back below 0.33.2 has the same
  effect as `false`.
- **Clients.** The web app a server serves always matches it; reload browser tabs opened before
  an upgrade. A DockVault Desktop build whose built-in web app predates 0.33.2 cannot create or
  share a zero-knowledge vault, rotate its key or set its name-index key, and cannot remove a
  member from one (removal rotates the key first), until it is updated. Reading, uploading,
  downloading and syncing are unaffected, and nobody is signed out.
- **Reverse proxies** must pass the `X-ZK-Key-Proof` request header and the request body on
  unchanged: the proof is a MAC over the body's exact bytes.
- **`ZK_ENVELOPE_HOLD_DAYS`** (`.env` only, default `14`, from 0.34.0). For this many days after an
  administrator or the server's operator changed a person's sign-in details, their encrypted key is
  given to a browser only after it enters a code sent by email, to the address the account had before
  the first of those changes. It needs mail: without it, release a person with `python dockvault.py
  accounts --action release-key-hold`. `0` turns the hold off; more than `14` stops the server starting. An
  administrator cannot change it from the settings page. The code's email, and the encryption-key
  notices, always use their built-in text and the default sending profile: Email Studio cannot bind
  a template or another profile to them.
- **The compatibility promise.** A request without a proof never half-applies: it gets a refusal
  with a plain `detail` and a `reason`, never a 401. Reads, uploads, downloads and sync never depend
  on proof material. A client recognises a server without key proofs by a 404 without a `reason`
  from the challenge route, and sends its request without one. A new version of the proof header
  is accepted by servers at least one minor release before any client sends it, and a new format of
  the stored material ships its reader at least one minor release before its writer.

What this does not cover:

- **A weak zero-knowledge passphrase.** This bounds every zero-knowledge guarantee. Someone who can
  sign in as a person can download their passphrase-encrypted key and try to guess the passphrase
  offline; a guessed passphrase makes them that person. From 0.34.0 a new passphrase must be at least
  12 characters and not a common one, and the hold above keeps the key from whoever changed a
  person's sign-in details, but a weak passphrase set earlier and never changed, a session stolen
  outside the hold, or a mailbox someone else reads is still exposed. So is the key of an account
  whose password an administrator chose, when creating the account or by a change whose hold has
  ended: whoever chose it can sign in as the person for as long as they keep that password. Ask
  people to set their own password before they set up an encryption key. So is the code itself to an
  administrator who changes where the deployment's own mail goes: who repoints the default sending
  profile at a relay of their own, makes another profile the default, deletes the default (the
  oldest profile left becomes the default) or takes the default mark off it, or changes the older
  SMTP settings saved with the general settings, which system mail uses while no profile is the
  default. Keep the mail settings out of
  administrators' hands where you can, and check the audit log for `email_profile_created`,
  `email_profile_updated`, `email_profile_deleted` and `settings_updated` after a change to
  someone's sign-in details. Use a long passphrase.
- **An account that has not set up its encryption key yet.** Whoever sets it up first owns it. If
  someone signs in as a person before that person has set up a key, a vault shared to that account
  afterwards is shared to them. From 0.34.0 the person is told when a key is set up for their
  account, and the share dialog shows the recipient's key fingerprint and flags a key set up soon
  after an administrator changed that account, or while its password was one an administrator chose.
- **Keys changed before the upgrade.** A vault whose key someone else chose before 0.33.2 keeps that
  key. Check the audit log for entries made after an administrator changed a vault member's sign-in
  details: `zk_vault_rekeyed` and `zk_member_key_granted`, and `vault_created` for a zero-knowledge
  vault made by that member's account. Have a key holder rotate any vault with a change nobody
  recognises, and do not upload to a zero-knowledge vault its owner did not create. Setting a vault's
  name-index key is recorded, as `zk_index_key_wrapped`, only from 0.33.0; before that it left no
  entry.

## Post-quantum protection: what 0.41.0 covers and what it does not

A computer that can break today's public-key cryptography (a large enough quantum computer) does not
exist yet. If one is built, whoever kept a recording of today's traffic, or a copy of today's database,
could decrypt what only that cryptography protected. This section says which parts of the vault resist
that in 0.41.0, which do not yet, how to check, and what we do not claim.

The formats named here are suites of the registry in `docs/crypto-suites.json`, each given with its
status there: `preferred` is what this release writes, `allowed` is read (and written only where
something selects it), and `reserved` holds a name that no code reads or writes.

### Traffic: a post-quantum key exchange by default

- **HTTPS.** When the vault serves HTTPS itself (`API_USE_HTTPS=true`, which `dockvault.py setup` and
  `deploy/docker-compose.secure.yml` use), a current browser and the vault agree their session keys
  with `X25519MLKEM768`: ML-KEM-768 combined with X25519, so a recording cannot be decrypted by
  breaking X25519 alone. The vault sets no key exchange group, curve or cipher of its own; the image's
  OpenSSL (3.5 or later) prefers the hybrid by default. The administration's own address, where it has
  one, starts with the same TLS settings. A client that does not offer the hybrid, and any TLS 1.2
  client, still connects, with a classical key exchange. The certificate stays classical: it proves the
  server's identity while the connection is made, and a recording cannot be used to forge it later.
  **Behind a reverse proxy** that ends HTTPS, the proxy chooses the key exchange, not the vault.
  To check: `python dockvault.py status` asks the running web container which group a default client
  negotiates, or says that the vault serves plain HTTP behind a proxy. The README's "Post-quantum key
  exchange" gives an `openssl s_client` command for the vault or for the proxy in front of it.
- **SFTP.** The SFTP server offers `mlkem768x25519-sha256` (ML-KEM-768 with X25519) first. In SSH the
  client's order decides: OpenSSH 9.9 and later list the hybrid before any classical exchange the
  server supports, and agree it; a client that does not offer it agrees a classical exchange. With
  `SFTP_KEX_POLICY=default` (the default) such a client still connects; with
  `SFTP_KEX_POLICY=pq-required` it is refused, and a server that cannot offer the hybrid does not start
  SFTP (in the one-container shape the whole vault stops with it). Host and user keys stay classical (a
  new install's host key is Ed25519): they prove who is speaking, and are not what a recording decrypts.
  To check: the log of the container that runs SFTP has a `kex.agreed.hybrid` or
  `kex.agreed.classical` line for each connection, and `sftp -v` prints the `kex: algorithm` it agreed.
  The [hardening guide](../docs/guides/hardening.md) says what to look for before you set
  `pq-required`.

Both key exchanges are at the ML-KEM-768 level.

- **Calls.** From 0.42.1 the browsers in a call encrypt its sound, its pictures and a shared screen themselves, frame
  by frame, with AES-256-GCM. The secrets for it are sealed to keys that combine ML-KEM-1024 with P-384, made for that
  one call and dropped when it ends (`dv-call-half-mlkem1024-p384-v1` (`preferred`)). Whoever records a call and wants
  to open it later has to break both. Below that lies the browsers' own encryption of the connection (WebRTC,
  DTLS-SRTP), whose key exchange the vault does not choose: take it as classical. It alone protects the short words the
  browsers send each other about who is muted, whose camera is on and what is shown. "Calls: who can see what" below
  says what stays visible. Calls of 0.41.0 and earlier had only the browsers' own encryption.

**Notices through browser push services** are the exception. Where a person turns notices on for a
device, each notice of a call or a message goes to that browser's push service encrypted as web push
fixes it for every browser, with a classical key exchange: ECDH on the P-256 curve, HKDF-SHA256 and
AES-128-GCM, the suite `dv-push-message-aes128gcm` (`preferred`). Whoever records a notice on its way
and can later derive a P-256 private key from its public key can read it: a person's name (or the
vault's name instead, where the person hides names or the device's sign-in has ended), a few fixed
words, and, in every notice but a secure room's and one to a device whose sign-in has ended, the ids
of the conversation and of the call it is about. Those ids link the notices of one conversation, or one call, across every browser that got
them, and the vault's name says which vault sent them; nothing says what was written. Leave notices
off where that matters; an administrator turns them off for everyone with "Notices through browser
push services".

### Stored data: zero-knowledge keys are still wrapped classically

A zero-knowledge vault's files and names are encrypted in the browser with AES-256-GCM under the vault's
data key, and the server keeps that key only wrapped to the public keys of the people and teams who may
open the vault. Every such wrap this release writes is classical: ECDH on the P-384 curve, HKDF-SHA256
and AES-256-GCM, to a P-384 key pair.

| What the server keeps | Suite | Status |
|---|---|---|
| The key pairs of people and teams | `dv-key-p384` | preferred |
| A vault's data key, wrapped to one member | `dv-wrap-direct-p384-gcm-v2` | preferred |
| A vault's data key, wrapped to a team's public key | `dv-wrap-team-p384-gcm-v2` | preferred |
| A team's private key, wrapped to one member | `dv-wrap-teampriv-p384-gcm-v2` | preferred |
| A vault's name-index key, wrapped to one member | `dv-wrap-index-p384-gcm-v2` | preferred |
| A link's address token, wrapped to its owner | `dv-wrap-linktoken-p384-gcm-v2` | preferred |
| The key of a note encrypted in the browser, wrapped to its owner | `dv-wrap-note-p384-gcm-v4` | preferred |
| The key of a public link to an encrypted note, wrapped to the note's owner | `dv-wrap-notelink-p384-gcm-v4` | preferred |
| The key of a copy of an encrypted note that was sent to somebody, wrapped to that person | `dv-wrap-notecopy-p384-gcm-v4` | preferred |
| The key of a calendar event, wrapped to each person in it | `dv-wrap-event-p384-gcm-v4` | preferred |
| The key of a note beside an answer to an event, wrapped to the organiser and to whoever answered | `dv-wrap-answer-p384-gcm-v4` | preferred |
| The key of a person's own calendar settings and kinds, wrapped to that person | `dv-wrap-book-p384-gcm-v4` | preferred |
| The key of an organiser's own list of who can open an event, wrapped to the organiser | `dv-wrap-roster-p384-gcm-v4` | preferred |

The three for notes exist only where an administrator offers the encryption of notes and the note's owner turned it on.
They and the four for the calendar are made with HKDF-SHA384 in place of HKDF-SHA256;
[docs/design/vault-note-encryption-v1.md](../docs/design/vault-note-encryption-v1.md) and
[docs/design/vault-calendar-encryption-v1.md](../docs/design/vault-calendar-encryption-v1.md) say how. For an event
whose choice is "Vault", the server also keeps a copy of the event's key and of the key of each note beside an answer,
sealed under keys of its own, so that it can read them. It deletes these copies when the choice becomes "Nobody else"
and when the event is deleted. Under a legal hold that covers the event it keeps the copies there were until then, each
with the version it opens, until the hold is over and what it kept is deleted.

Hybrid wraps, ML-KEM-1024 combined with P-384, are specified with frozen test vectors in
[docs/design/vault-zk-hybrid-wrap-v3.md](../docs/design/vault-zk-hybrid-wrap-v3.md). The web app's crypto
module reads and writes them from 0.41.0 on, and no vault stores one yet. Their suites are those such as
`dv-wrap-direct-mlkem1024-p384-v3` (`allowed`), and their key type is `dv-key-mlkem1024-p384-cg`
(`allowed`). From 0.41.0 on a person may have a key pair of that type beside the one in the table: the server
keeps its public key, and its private part only inside the person's envelope (below).

What this means, and its limits:

- **A copy taken today stays classical.** A copy of the database or of a backup holds every wrap and
  every public key. Whoever keeps one, and can later derive a P-384 private key from its public key, as
  a large enough quantum computer is expected to do, can open the wraps and read the vault's files as
  they were in the copy; the data key also opens files added later under the same key, for whoever
  obtains those as well. The post-quantum key exchange above does not change this: it protects
  traffic, not what is stored. A later release that writes hybrid wraps protects keys wrapped from then
  on, and re-wrapping existing keys will not reach a copy already taken: that copy keeps the classical
  wraps and the files they open. Only a new data key, the files encrypted again under it and every old
  copy destroyed would help, and a copy someone else holds cannot be destroyed. So treat database
  dumps, backups and snapshots as you treat the data: as few copies as you need, encrypted at rest
  (host full-disk encryption, encrypted backups), and destroyed when no longer needed.
- **The passphrase bounds every wrap.** A person's private key is on the server only inside an
  envelope encrypted under their zero-knowledge passphrase, with PBKDF2-HMAC-SHA256 at 600,000
  iterations for a new envelope (`dv-envelope-legacy` (`preferred`), or `dv-envelope-v2` (`allowed`)
  for a person who has a post-quantum key). Whoever has a copy can try to
  guess a weak passphrase offline with ordinary computers, today, and a guessed passphrase opens every
  wrap made to that person, whatever algorithm wraps it. This is not a quantum problem, and a
  post-quantum wrap will not change it: use a long passphrase (see "What this does not cover" above).
- **Standard vaults use no public-key cryptography at rest.** The server encrypts their files with
  AES-256-GCM and seals their keys with symmetric cryptography: what protects them is `ENCRYPTION_KEY`
  (and a vault's password, where it has one), not a key exchange. The server can read them by design.
  Messages in chats and in rooms are the same: sealed with AES-256-GCM under keys derived from
  `ENCRYPTION_KEY`, and readable by the server.

### Formats read before they are written

A new stored format is read by a release before any release writes it, so that a release that starts
writing it can be rolled back to one that reads it. The private-key envelope below is the exception.
0.41.0 reads three such formats:

- **The server's sealed secrets.** The server keeps a few secrets it must read back: a mail relay's
  password, authenticator seeds, a sign-in provider's client secret and the ID token it keeps to end a
  session there, the one-time private keys of the key challenges, and the value that checks
  `ENCRYPTION_KEY` at start. They are sealed with Fernet, which is AES-128-CBC with HMAC-SHA256, under
  `ENCRYPTION_KEY` (`dv-sealed-secret-fernet` (`preferred`)), and 0.41.0 still writes every one of
  them that way. It also reads secrets sealed with AES-256-GCM under a key derived from
  `ENCRYPTION_KEY` for each key version and bound to the place the value is kept
  (`dv-sealed-secret-aes256gcm-v1` (`allowed`),
  [docs/design/vault-sealed-secret-v1.md](../docs/design/vault-sealed-secret-v1.md)). A value of that
  format that does not open is refused, never used as the secret: a mail relay whose stored password
  does not open refuses to send, and says why. A later release writes the format once every release it
  can be rolled back to reads it.
- **The private-key envelope, version 2.** The web app of 0.40.0 reads a version-2 envelope
  (`dv-envelope-v2` (`allowed`),
  [docs/design/vault-private-key-envelope-v2.md](../docs/design/vault-private-key-envelope-v2.md))
  and writes none. The web app of 0.41.0 writes one for a person who has a post-quantum key, where the
  server keeps such keys. From the first such key on, 0.40.0 does not start on the data, and going back
  needs a backup taken before it.
- **The key wraps of version 3**, sealed to a key that combines ML-KEM-1024 with P-384
  ([docs/design/vault-zk-hybrid-wrap-v3.md](../docs/design/vault-zk-hybrid-wrap-v3.md)). The web app's library
  reads and writes them, and nothing in the web app asks it to yet: every wrap a vault is given is still the
  classical one described above, for a person who has such a key too.

### What we do not claim

- We do not call the vault quantum-proof or quantum-safe. Its stored zero-knowledge wraps are classical,
  as above, and a post-quantum key exchange protects the keys of a connection, nothing stored.
- The vault as a whole does not follow the NSA's Commercial National Security Algorithm Suite 2.0
  (CNSA 2.0), and it has not been validated or approved for national-security systems. Some of its uses
  are at algorithms that suite lists, such as AES-256-GCM for file contents; many are not: the
  zero-knowledge wraps use ECDH P-384, the HTTPS and SFTP key exchanges are at the ML-KEM-768 level, a
  new SFTP host key is Ed25519, session tokens are signed with HMAC-SHA256 by default
  (`JWT_ALGORITHM`), authenticator codes use HMAC-SHA1, the server's sealed secrets are Fernet, and the
  browser's cryptography does not run in a validated module.

## Calls: who can see what

From 0.42.1 every call is encrypted from browser to browser, a group call through a media server too. There is no call
without it: a browser that cannot do it, or a page that lost the part that does it, makes no call and says why. The
design is in [docs/design/calls.md](../docs/design/calls.md).

- **What nobody between the people can hear or see:** the sound, the pictures and a shared screen. Neither the vault
  nor the call relay nor a media server has the keys, and the vault stores none.
- **What the vault still knows:** who calls whom, when, for how long, with video or not, and the network addresses the
  browsers tell each other. Of a group call also who waits outside, who comes and goes when, and who shows a screen
  since when. In a call through a media server the messages between the pages and that server go through the vault, all
  but the sound and the pictures. The vault reads in them only what it needs to pass them on and keeps none, but whoever
  controls it could read in them most of what the media server knows, listed below.
- **What the call relay and whoever runs the media server can still see:** the network addresses of the people in a
  call, when each of them sends and how much; a media server also how many there are, whose microphone, camera or screen
  is on, how loud each of them is, and which kind of browser it is. From that it can be told who speaks. A media server
  gets no names, only random ones made for the call. It can be run on the vault's own host, or elsewhere, and is off
  until the operator turns it on.
- **Whether somebody is in the middle.** The browsers' public keys pass through the vault. Somebody who controls the
  server could put keys of their own there. Up to six people in a call can find out: **Check this call** shows each of
  them eight digits, they read them aloud, and the others compare. If a number differs, somebody may be listening.
  Until somebody checked, the call says "Not checked". The result is shown to the people in the call and stored nowhere.
- **The page comes from the vault's server**, with the code that encrypts. Somebody who can change that server's files
  can hand out a page that does not encrypt. The [hardening guide](../docs/guides/hardening.md) says how a browser can
  compare a vault's files with those of the release.

## Update check (opt-in phone-home)

The optional update check (`UPDATE_CHECK_ENABLED=true`, **default off**) makes an outbound request
on a configurable interval (`UPDATE_CHECK_INTERVAL_MINUTES`, default 360; a shared cache bounds real
requests to that rate no matter how often the UI polls) to GitHub's public API (`api.github.com` /
`raw.githubusercontent.com`) to learn the latest published version, its upgrade matrix, the copy on
`main`, and the matrix of the newest release of each older line that the copy on `main` lists (at
most five, whether or not the line is still supported); these are the same requests
whatever version an install runs. It sends **no** instance identifier, account data, version,
or other telemetry — only the request's egress IP reaches GitHub (inherent to any outbound HTTP).
It is fail-closed-silent (never blocks a request, never errors), the "update available" status is
admin-only, and it is suppressed on centrally managed deployments. Leave `UPDATE_CHECK_ENABLED`
at its default `false` and no such request is made; air-gapped installs are unaffected.

## Notices through browser push services

Where a person turns on notices for a device, the server sends each notice, encrypted, to the push service of that
person's browser (Google, Mozilla, Apple or Microsoft). Nothing is sent before someone does. The service cannot read
the notice; it learns that this deployment, by its address, sent one to that browser, when, and how urgent it was. An
administrator turns this off for everyone with "Notices through browser push services" (Settings, Chats and rooms, on
by default), and the server then contacts no push service. With it off, the update check off, and no mail server or
sign-in provider configured, a vault makes no outbound request. The hosts, and what a send refuses, are in the
[README](../README.md); the cryptography is under the post-quantum section above.

## Profile photos: the address is the permission

A signed-in account is given a person's photo by its address, which holds 128 random bits and is new with every photo.
The server hands that address out only beside the person's name, in the same row, so whoever is not shown the name is
not given the address. The route itself asks for a signed-in account that is not a temporary credential, photos turned
on, and an address that is the photo's current one; it does not check again whether this account is shown that name. So
an account that had the address before it lost sight of the person can still open that photo, until the person changes or
removes it. A wrong address is answered like the address of a person who has no photo. The browser keeps a photo for up
to a day without asking.

## Credentials and repository history

**Any credential value that appears anywhere in this repository's git history is a
non-production development fixture.** Such values have been removed from the current
tree, are treated as invalid, and have been rotated where they were ever used. They must
never be used to access any instance.

- Never copy a password, key, or token out of this repository — its working tree **or**
  its history — into a real deployment.
- Every install generates its own secrets (`dockvault.py setup` does this for you;
  `.env.example` ships only non-functional placeholders).

If you believe a credential found in this repository is, or ever was, valid against a
real instance, please report it through the private channel above so we can confirm it
has been rotated.
