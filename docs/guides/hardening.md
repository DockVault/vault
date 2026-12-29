# Hardening guide

What an operator of a self-hosted DockVault does to run it safely, and what stays theirs to do. The
[README](../../README.md) explains each setting; this guide is the checklist and the reasons, and it says plainly
where the product's protection ends.

## Where the line is

DockVault protects what passes through the application: who may sign in, who may open which vault, what is
recorded and who is told. It cannot protect against whoever runs the server:

- **The operator can read Standard vaults outside the app.** `ENCRYPTION_KEY` opens every Standard vault's files
  and names; anyone with it and the volumes can read them without the app, and nothing is recorded or told.
  Zero-knowledge vaults are the exception: their keys never reach the server.
- **The operator can restore an old backup or edit the database.** A restore can undo a deletion, a release, a
  revocation or a record; an edit can change any row, and nothing in the app can show who made it.
- **The host, its network, its disks and its backups are the operator's.** Disk encryption, patching, SSH access,
  firewalling and backup custody are outside the app.
- **Old bytes of a deleted file can remain on the disk.** The vault fills a deleted file with random data where it lies
  before it removes it; **the files of a vault deleted as a whole are removed without that**. On solid-state disks, on
  file systems that copy on writing, and in snapshots and backups, old bytes can remain either way. What protects there
  is encryption: the old bytes are the encrypted file. Whoever finds them and has neither `ENCRYPTION_KEY` nor, for a
  zero-knowledge vault, a member's key reads nothing in them. Whoever has the whole disk has `.env` with the key too, so
  there the encryption of the disk is the answer. To have a vault's files overwritten, delete them before the vault.
  A server that is stopped while it deletes finishes that shortly after its next start.
- **Zero-knowledge rests on the code the server sends.** See the next section.

Treat `.env` and the backups as the most sensitive things you hold.

### What zero-knowledge covers, and what it does not

A zero-knowledge vault's key is made and kept in your browser, unlocked by your passphrase. The files, their names,
the folders' names and the vault's own name and description are encrypted in the browser before they leave it, and
the server stores only what it cannot decrypt. So a copy of the server's disks, database or backups, or a person who
reads them, cannot read a zero-knowledge vault's content, and neither can the operator through the app.

The server still knows what it works with: the label the vault shows while it is locked, who may open it, how many
files and folders it holds and how they lie in each other, how large each file is, and when it was changed.

Notes, note links, chats, secure rooms and upload links are not part of a zero-knowledge vault. The server encrypts
them with a key it has itself (`ENCRYPTION_KEY` in `.env`): that protects a copy of the database alone, but not from
somebody who has `.env` too, so also not from whoever runs the server or holds a backup with `.env` in it.

Notes that a person has encrypted in the browser (`NOTES_ENCRYPTION`) are protected in the same way, with the same
key and passphrase: the server stores them and cannot read them. Six things to tell the people who use them:

- **What was there before stays for a while.** When a note from before is encrypted, its readable text leaves the note,
  but PostgreSQL's files and write-ahead log keep it until the space is used again, and every backup made before keeps
  it as long as you keep the backup. It protects a note from whoever reads the database later, not from somebody who
  has an earlier copy.
- **Some copies stay readable:** a note that was sent to somebody while it was readable, a public link made before,
  and a note from before that has not been encrypted yet. A copy of an encrypted note is encrypted for whoever gets
  it. If that person does not keep their own notes encrypted, they are asked before they make it readable.
- **Whose key a note is sent to comes from the server.** Whoever runs it could name a key of their own. The page shows
  the person's security code before a note is sent: people who send what matters compare it by phone. The name on a
  note under "Sent to me" goes with a key from the server in the same way, so whoever runs it could write one in
  somebody's name: ask the person before you act on what matters.
- **What the server still sees:** that there is a note, whose it is, who sent it, its star, when it was changed, and
  roughly how long it is.
- **A link is as private as its address.** The key of an encrypted note link stands in the address after the `#`. The
  browser that opens it keeps the whole address in its history, on its disk. For a shared computer, set a PIN, an end
  date or a number of views. Some mail filters change the `#` to `%23`: the note still opens, but the log of a proxy in
  front of the vault then has the key in the address it was asked for.
- **A lost key is a lost note.** Without the passphrase and without the recovery file nobody can open encrypted notes,
  you included.

**"Vault" and "Nobody else".** An item that is encrypted in the browser outside a zero-knowledge vault says who can open
it. With "Nobody else", only its people hold the key. With "Vault", the server keeps a copy of the key, sealed under a
key derived from `ENCRYPTION_KEY`, so that a compliance case, a search, or a person who has no key can read the item
through it. That protects against a dump of the database or a stolen disk of it, not against whoever runs the server or
holds a whole backup, because a backup carries `ENCRYPTION_KEY`. When an item is changed to "Nobody else" the copy is
deleted (under a legal hold it is kept for the case, with what the item said until then), but older backups may still
open the item as it was. If `ENCRYPTION_KEY` is another than the one the copies were made under (a restore with another
`.env`), they do not open and the vault says so; the people's own keys go on working.
A person's own labels in the calendar (what they call their kinds of event, and which event has which) never have a
copy, whatever is chosen: only that person can read them, and a compliance case cannot.

**What the calendar takes from the server.** The server knows when an event is, who is invited and what they answered:
it reminds people and tells others when somebody is busy. The event's own text says the same, encrypted for its people,
so a page compares the two and warns where they differ. The pages do not remark on what has nothing to be compared with.
For those who want to know:

- "Cancelled by" and a name stands where the organiser's own text says it. "Cancelled" alone is the server's word: the
  organiser had not unlocked their calendar, or their account was deleted.
- The answers of people without a passphrase are the server's word, also those they gave before they chose one, and so
  are the counts of a vote, that somebody left, that the organiser kept a time, and the time an event had before. Every
  other answer comes with something that person's key wrote. In an event that only its people can open, the organiser's
  page says so where that is missing. In one that administrators can read it says nothing of it.
- An event that administrators can read is opened by the server for people who have no passphrase yet, or chose it after
  they were invited. Nothing then proves to them who wrote it.
- "Show everybody who is invited" hides names and numbers when it is off. Somebody who looks for a time with one of the
  people can still guess from when that person is busy, and who saw the list before may remember it.
- Until a vote is over, each of its times counts as "maybe" for whoever said yes to it when others look for a time.

It does not cover the code that does the encrypting. Each time you open the vault in a browser, the server sends
the web code (the pages and their scripts) that asks for your passphrase and encrypts and decrypts your files and
notes. A server that has been changed, by an attacker or by whoever runs it, or anything placed between you and it,
could send code that keeps a copy of your passphrase or of the files you open. Your browser cannot tell, on its
own, that the code it received is not what DockVault released.

Three things help you check:

- **The DockVault Verify browser extension** (Firefox first) compares every page and script a vault you add to it
  sends with the list of web files DockVault signs for each release, and warns you as soon as anything differs; in
  Firefox it also holds back a changed file so it does not run. It checks only the addresses you add. It says
  "Cannot check" when it has no signed list for the release the server runs, which is not a verdict either way.
- **The pages carry their scripts' hashes.** Every script and stylesheet a page loads from the vault itself has a
  Subresource Integrity hash, so the browser refuses one whose bytes are not those the page names; the extension
  checks that the page itself, with those hashes, is the release's. A proxy or a content network in front of the
  vault that rewrites pages, scripts or styles stops the web app from loading.
- **`python dockvault.py verify-web https://vault.example.com`** does the comparison from the command line, for any
  vault you can reach, and for a monitor (see [below](#checking-the-web-files-from-the-command-line)).

Two things such a check does not tell you:

- **That the release is the newest.** Every release's list stays validly signed, so a changed server can send
  an older release's web files with their own signed list, with whatever faults that release had, and nothing
  differs. Each release publishes a signed status file that names the releases known not to be secure, and the
  extension warns about a vault that runs one. It cannot say that a release with no known problem is the newest, so
  compare the version with the [latest release](https://github.com/DockVault/vault/releases/latest) yourself.
- **That what the pages show is true.** It checks code, not data: the file lists, names, messages, people's public
  keys and settings the server sends are not in the list, and nor is what an administrator can change, such as the
  logo.

The other way is the **DockVault desktop app** (in preview): it carries its own web code, installed on your
computer, instead of taking it from the server each time you open a vault.

Zero-knowledge also does not hide structure: how many vaults, files and folders there are, each file's size (to
within a fixed overhead) and when it changed stay visible to whoever holds the disks.

### Checking the web files from the command line

`python dockvault.py verify-web [address]` asks the vault which release it runs, fetches that release's list of web
files and its signature from the release's page on GitHub, checks the signature with the release key this tool carries,
and only then compares: each file on the list, and each address that serves one of them, such as the sign-in page.
Without an address it checks the deployment of the checkout it runs in. It needs Python and nothing else, changes
nothing, signs in nowhere, and sends no cookie, password or token. Run it from a computer other than the server's: on
the server, whoever changed the vault could have changed the tool.

It ends with a status a monitor can read:

| Status | What it means |
|---|---|
| `0` | Every web file is as released. |
| `3` | At least one file differs or is missing; it names them. |
| `4` | The list's signature does not hold. Nothing was compared. |
| `5` | Not a published release with a list: a build of your own, or a release before 0.39.1. |
| `6` | The list could not be fetched or read, or it is another release's. |
| `7` | The vault could not be reached, not every file could be read, or the time was over: no verdict. |

It ends by itself after five minutes, however slowly the vault or GitHub answers, and prints what it found by then. A
file that differs still gives `3`; anything else gives `7`.

A vault with a certificate of its own needs `--ca-file certs/cert.pem` (a copy of that file is enough; it is not
secret); the deployment of the checkout itself needs nothing. Where there is no way to GitHub, fetch the list and its
signature elsewhere and name the first with `--list`; the second is expected beside it, or named with `--signature`:

```bash
curl -LO https://github.com/DockVault/vault/releases/download/v0.41.0/dockvault-v0.41.0-webfiles.json
curl -LO https://github.com/DockVault/vault/releases/download/v0.41.0/dockvault-v0.41.0-webfiles.json.sig
python dockvault.py verify-web https://vault.example.com --list dockvault-v0.41.0-webfiles.json
```

**What it cannot see.** It checks what the vault sent to this computer at this moment. A server that was changed can
tell this check from a person's browser and send it the released files, or send changed files to one person only, or
only at some times. The browser extension is the stronger check for the person who uses it, because it looks at what
that person's own browser received. This command also does not look at the headers sent with a page, and it does not
read the status file that names releases known not to be secure: like the extension, it cannot say that a release is the
newest.

## The checklist

- **Keep `ENCRYPTION_KEY` safe, and off the host.** Back it up (a password manager, a safe); never rotate it on a
  vault that holds data.
- **Terminate TLS in front of the app**, and name your reverse proxy in `TRUSTED_PROXIES` so the audit log and the
  sign-in limits see real addresses. A browser also needs https (or `localhost`) to save a file over 256 MB: without
  it, or with `download_sink_policy` set to `buffered`, people read that the file is too large for their browser. Over
  SFTP an ordinary vault gives it out.
- **Limit connections and requests for each address in front of the vault,** in the reverse proxy (nginx:
  `limit_conn`, `limit_req`) or the firewall. The vault keeps some places free of any one address, but where everybody
  reaches it through one, such as a proxy or Docker's gateway, it cannot tell one person's connections from another's:
  only what stands in front can. Have the proxy pass the real address on in `X-Forwarded-For` and name it in
  `TRUSTED_PROXIES`, and the vault's own limits on requests count each person again. An office behind one address counts
  as one: leave it room for six connections a person.
- **Check the key exchange.** The vault's own HTTPS uses the post-quantum hybrid X25519MLKEM768 with current
  browsers; behind a reverse proxy, the proxy decides. `python dockvault.py status` says which applies, and
  [Post-quantum HTTPS](#post-quantum-https) below says how to check a proxy.
- **Publish only what is used:** the web port, and the SFTP port only if SFTP is used. Keep PostgreSQL and Redis on
  the internal network; set `REDIS_PASSWORD` and `ALLOWED_HOSTS`.
- **Encrypt the connections to the database and the cache.** `INTERNAL_TLS=on` (what setup writes, and what update
  turns on) makes PostgreSQL and Redis serve TLS 1.3 only, with certificates from the deployment's own authority in
  `tls/` beside `.env`, which the vault checks; Redis then requires `REDIS_PASSWORD`. `python dockvault.py tls`
  says whether it is on and until when the certificates run; back up `tls/` with `.env` or let the next start make
  new ones. [Encrypted connections to the database and the cache](../design/database-and-cache-encryption.md) says
  what it covers and what it does not.
- **A PostgreSQL of your own** (a `DATABASE_URL` that points away from the bundled one) must not use a Turkish or
  Azeri character type (`LC_CTYPE` `tr_TR` or `az_AZ`). A sign-in takes a username or an address with its letters A
  to Z in any case and asks the database to fold them; under those character types the database folds the capital I
  to a dotless i, so a name typed with a capital I is not found, and its failures are counted apart from the
  account's. The bundled PostgreSQL, as the setup files make it (the image's default locale provider, libc), folds A
  to Z the same whatever its locale; a database made with an ICU locale such as Turkish (for example through
  `POSTGRES_INITDB_ARGS`) folds the capital I to a dotless i in the same way, and is not supported.
- **The log of a PostgreSQL of your own** keeps each statement that fails, with its values (names, addresses, password
  hashes), unless it is told not to. The bundled one is started with `log_min_error_statement=panic` and
  `log_error_verbosity=terse`; set the two in yours too.
- **Watch SFTP sign-ins in Activity.** Password guesses over SFTP count against the account's own sign-in locks and
  are kept in the security records, but the brute-force alerts (many failed sign-ins for one account or from one
  address) come from the web sign-in only.
- **Post-quantum SFTP.** `SFTP_KEX_POLICY` takes two values. `default` (also what you get with no value) agrees
  the hybrid ML-KEM exchange with every client that lists it first; the client's order decides (OpenSSH 9.9 and
  later list it first). `pq-required` refuses clients without it. Before you set `pq-required`, look in the log
  of the container that runs SFTP for `kex.agreed.classical` lines: each one is a client that would then be
  refused. Under
  `pq-required` a server that cannot offer the hybrid exchange does not start SFTP, and in the one-container shape
  the whole vault stops with it.
- **Require a second factor for administrators.** Every compliance step asks for the password and an
  authenticator code, a recovery code or a passkey that verified the person (for an auditor who is not an
  administrator, only a passkey their auditor right was approved or last reconfirmed with) whatever the step-up
  settings say, but the rest of an administrator's work follows the step-up matrix in Settings. A few changes always ask for the password, and the second factor when the
  administrator has one, whatever the matrix says: how long records are kept, what the audit log records,
  acknowledging its integrity warnings, letting a sign-in last longer (a longer session timeout or "Stay
  signed in" limit), how people sign in, and changing or testing the mail server settings (a sending profile,
  or the SMTP settings saved with the general settings). The stored SMTP password goes only to the server it
  was entered for: pointing it at another server, port or username, or turning the certificate check off,
  needs the SMTP password entered again.
- **Serve the administration on demand** (`ADMIN_SURFACE=on_demand`): the web address then has no administration,
  and the administration opens only when the server's operator starts it, for a set time, on the server's loopback
  address, reached through an SSH tunnel. It always asks for the password and a code from an authenticator app (or a
  recovery code), whatever the sign-in settings say. See [The administration on demand](#the-administration-on-demand).
- **Decide whether the vault keeps addresses at all.** As shipped it records which IP address somebody connected from.
  With `KEEP_NO_ADDRESSES=true` it writes down none. See
  [A vault that keeps no addresses](#a-vault-that-keeps-no-addresses) for what that costs and what it cannot reach.
- **Keep sign-ins short.** Session Timeout is how long a page stays signed in with nobody at it, at most: after the
  last use the sign-in ends between half of that time and the whole of it. Whoever works in the vault is kept signed
  in without being asked: a key, a press or the moved pointer once half of the time is over, or in the last three
  minutes before the page would ask (a quarter of the time, where the timeout is shorter than twelve minutes), in a
  page that shows and has the keyboard, in any tab of the same sign-in. A held key, a pointer that only trembles, and
  a page that is only open, asks the server something, plays or rings do not count; there the page asks for a minute
  whether to stay, and then signs out. During a call its person is kept signed in too. "Stay signed in for at most"
  (24 hours by default) is how long any of this can keep one sign-in going, and nothing extends it: the page says ten
  minutes before that the sign-in ends. A longer limit counts from the next renewal: whoever has already been told
  when the sign-in ends signs in again. On shared computers choose a short Session Timeout, and tell people to sign
  out.
- **Configure email.** Owners are told of access to their vaults in the app always, and by email only when the
  vault can send email; an owner who seldom signs in learns of it by email.
- **State a contact** in Settings (the recording notice's contact): it is the address every notice to a vault's
  owner gives for questions and objections.
- **Lock what must not change from the admin panel** with `SETTINGS_LOCKED_KEYS` (a key, or a group). The
  compliance settings are set in `.env` only. The groups `sso` and `webauthn` act differently: see
  [Sign-in](#sign-in-passkeys-and-single-sign-on).
- **Know what a file from a stranger can do.** Over an upload link people without an account send files, and whoever
  opens one sees it in a preview. The preview runs nothing out of a file. A PDF is the special case, since the browser's
  own viewer shows it. Firefox's viewer runs in a sandbox, where a PDF's scripts and forms do nothing. Chrome and Edge
  do not start theirs in one, and Safari opens a PDF in a tab, so for these the page reads the whole PDF first, on the
  person's own device. It does not show a PDF with a script, a form that sends, or anything that starts, loads or opens
  something, nor one that is encrypted, damaged where that matters, or too long to check. Links, attached files and
  plain forms stay, and so do signatures. A check that finds nothing is no scan for malware, and it does not cover a
  file somebody downloads: there the program that opens it decides what the file may do.
- **Keep the images current** with `dockvault.py update`, and read the upgrade notes of each release.

### When the vault answers everybody "Too many requests"

The limits on how many requests the vault takes count everybody's, the administrators' too. What administrators save for
them under Settings, Security always leaves room for a page, a sign-in with a second factor and a change in Settings,
over a minute at most: at least 100 general requests, 10 sign-in requests, 20 file uploads started or finished, 600
pieces of files, 60 downloads, 300 reads of open pages (people who open the vault before they sign in count there too,
four each, all behind one address together) and 300 call messages. A smaller number saved before 0.41.0 is read as
that least number. A limit saved with a longer time is read as the same rate over 60 seconds, and never as less
than that least number: 600 requests over 300 seconds, for example, as 120 a minute.

`RATE_LIMIT_API_*` in `.env` has no such floor. If a value there shuts everybody out, change it and restart the vault.
To set every saved limit aside at once, the ones on wrong passwords included, add `rate_limits` to
`SETTINGS_LOCKED_KEYS` in `.env`, keeping what is there, and restart: the values of `.env` then count alone, and
Settings shows them as set by the provider. Take it out again when you want administrators to set them.

An account that wrong passwords locked is unlocked on the host (`python dockvault.py accounts`). The person still waits
until the limit on wrong passwords from one address has passed: five minutes, or what is set for it.

## Post-quantum HTTPS

**What the vault does itself.** Where the vault serves HTTPS itself (`API_USE_HTTPS=true`, which
`deploy/docker-compose.secure.yml` sets), the image's OpenSSL (3.5 or later) agrees each connection's keys with
the hybrid post-quantum exchange `X25519MLKEM768` (ML-KEM-768 with X25519) whenever the browser offers it; current
Chrome, Edge and Firefox offer it first. There is nothing to set. A client without it still connects, with a
classical exchange.

**Behind a reverse proxy, the proxy decides.** The browser agrees its keys with the proxy, not with the vault, so
the proxy must offer `X25519MLKEM768` itself. A proxy built on OpenSSL 3.5 or later, or on Go 1.24 or later (Caddy
2.10 and later), offers it unless its configuration names the groups itself: a list of curves or groups that
names only classical ones, such as an nginx `ssl_ecdh_curve` line, turns it off, and one that ranks a classical
group above it can give browsers the classical group.

**How to check.** While the deployment runs, `python dockvault.py status` asks the running web container and
prints an `HTTPS key exchange:` line. Inside the container, a client on the image's own OpenSSL with its default
groups (`X25519MLKEM768` first, classical groups too, as browsers ask) connects to the vault's own HTTPS port and
reads the group the vault chooses, so this host's OpenSSL plays no part. The line is green only when that group is
a post-quantum hybrid group, `X25519MLKEM768` by default; otherwise it names the classical group the vault chose
and what can cause it: an image whose OpenSSL is older than 3.5, or something given to the deployment that narrows
the groups, such as an OpenSSL configuration file. It checks the vault, never the proxy: where the vault serves
plain HTTP behind a proxy, the line says so, and that the proxy decides. To check the address people use (the
proxy's), run OpenSSL 3.5 or later from any machine:

```bash
openssl s_client -connect vault.example.com:443 -groups X25519MLKEM768 </dev/null
```

It connects only if the server agrees `X25519MLKEM768`, and fails with a handshake failure otherwise. That shows the
server can agree it, not that browsers get it; a browser tells you that: in Chrome's developer tools, the Security
panel names the key exchange of the page's connection.

## Sign-in: passkeys and single sign-on

Both are set under Settings, Sign-in methods. Each change there is saved on its own and asks for the
administrator's password, and the second factor when they have one. Both work only at the vault's address, the
first `ALLOWED_HOSTS` entry. Passkeys need an `https` host name (not an address reached by IP) with a certificate
browsers trust: Chrome and Edge refuse passkeys on a self-signed certificate the device does not trust. Single
sign-on needs an `https` address, and an IP address serves it where the provider accepts one as a redirect address
(Google does not). `python dockvault.py status` says whether passkeys can be made at the address, and why not.

- **Require passkeys where you want sign-ins that cannot be phished**, administrators first. Set **Passkeys** to
  **Required for roles** and choose the roles in **Roles that must have a passkey**, which is empty by default, so
  the mode alone requires nobody. Each account then has **Days to set a required passkey up** (14 by default),
  counted from its first sign-in under the requirement. The requirement waits while no passkey can be made at the
  vault's address. A passkey somebody took from the offer after a sign-in (**Offer passkeys**, below) is asked for at
  once, without those days. The setting says how many people that is, and each of them is told once, in the app and by
  email: a passkey that is not theirs may be a stranger's. When a person's browser cannot make a
  passkey, the server's operator lets that one account in without it: `python dockvault.py accounts --action
  clear-passkey-requirement`, with the account's username typed twice (see the
  [README](../../README.md#account-changes-from-the-host)).
- **Keep The authenticator must verify the person on**, as it is by default. Off, a passkey that checked no PIN,
  fingerprint or face is one factor: the password always follows it, and it never counts for a compliance step-up.
- **Roles a passkey signs in alone** (user and external by default): for these roles a passkey that verified the
  person, and that the device keeps with the account, is the whole sign-in. Administrators and holders of the
  auditor right always type their password too. Empty the list to keep the password for everyone.
- **Offer passkeys** (on in a new vault, off after an update until you turn it on) offers a passkey after a sign-in
  with a password. It replaces typed passwords with something that cannot be phished, and it is no second factor: a
  passkey made there is not asked for after the password, so the password alone still opens the account. Where that is
  not enough, require a second factor (Settings, Accounts & Access) or a passkey for the role: every passkey of a role
  that must hold one is asked for, and so is every passkey of an administrator or a holder of the auditor right. Under
  a required second factor, whoever signs in with the password sets one up at that sign-in, and whoever signs in with a
  passkey from the offer has that passkey asked for after the password from then on. Until a person's first sign-in
  under the requirement, their password alone still leads to setting a factor up. A person whose password alone signs
  them in chooses the same when they add a passkey by hand: untick **Also ask for a passkey after my password**, and it
  is no second factor either.
- **When a password was stolen, look for a passkey.** Whoever knows a password can add a passkey under the offer, and a
  new password does not remove it. Under Users, lock the account first: that ends every sign-in to it at once. Then
  **Change Password**, or a reset link, with **Also remove their passkeys and other second factors** ticked: one change,
  which one administrator can make. Its passkeys are named there with the day each was added. A person who still can
  sign in removes a passkey they do not know under Your account; every sign-in made with it ends. Neither the new
  password nor the removal ends what else whoever was in the account can have made: look at its SSH keys (in the
  account's row under Users, or under Your account), its temporary credentials (under **Temp Credentials**: deactivate
  those the person did not make) and its registered devices (no page lists them: under **Activity**, each "Device added"
  of that person shows the device's id, and `DELETE /devices/{device_id}` removes it) before you unlock it. While the
  account is locked none of them signs in; after that each does again.
- **Making somebody an administrator.** Leave **Ask them to choose a new password** ticked: their old password stops
  working, and they choose a new one with a link sent to their email address. The tick cannot be taken away where the
  vault itself has a reason for it: an administrator chose their password, or did so in the last 14 days, or the
  account changed its own email address. The question says which. The link is emailed only to an address that an
  administrator, whoever runs the server or your provider gave the account. To any other no email is sent, however
  long ago the account got it: you read who changed it, from what and on which day, get the link on the page, and give
  it to the person yourself, face to face or in a call. Ask them then whether the address is theirs. A password chosen
  with a link you handed over counts as one you may know, so ask them to change it once more under Your account: until
  they have, they may not approve what waits for a second administrator. Take the tick away only for somebody whose
  password you know to be theirs alone; the activity log then says that it stayed, and who decided so.
- **Their email address afterwards.** Until the new administrator has confirmed such an address, "Forgot your
  password?" sends no link there, and neither does **Send reset link**. After they sign in the page asks them once;
  under Your account they have a code sent to the address and type it. Where the vault sends no email, or they cannot,
  another administrator uses **Confirm address** on their row in Users, or gives them another address: ask the person
  first, as whoever reads that mailbox can then sign in as this administrator. If you hand them a link or set a
  password for them later, the address is to be confirmed once more. Whoever runs the server can always make a link
  (`dockvault.py accounts`).
- **Administrators from before 0.43.0.** Where the activity log shows that somebody changed their own address before
  they became an administrator, links go there for 14 days more, or until the page has asked them. They are told in
  the app and by email, and you in the app: speak to them in those days, and if the address is not theirs, change it
  at once. The log may not reach far enough back to show every such change, so go through the addresses of your
  administrators once yourself.
- **What else signs in to that account.** The same question lists what was added to the account while somebody else may
  have known the password (passkeys, an authenticator app, SSH keys, temporary credentials, devices, a linked
  provider). Leave **Remove them too** ticked unless the person tells you that all of it is theirs: they are told what
  was removed and add their own again. Open **What else is on this account** too: everything older is there with the day
  it was added, and it stays. Ask the person about anything you do not know, and remove what is not theirs first. If
  they do not get to the link in time and the vault could not email it, **Show their link again** on their row in Users
  makes a new one, for you only, until they use it.
- **When you approve an administrator role that a provider asked for** and their sign-in through that provider is
  removed, they link it again under Your account. Until they have, taking them out of the group at the provider does
  not take the role away in the vault: take it away under Users.
- **A person whose "Forgot your password?" brings no email** may have an address the vault does not send to. They ask
  an administrator for a link. The page says so to everybody, whoever they are.
- **Set up email (SMTP).** Whoever changes their own address is told of it in the app. With email set up, the address
  before is told too, so the person hears of a change that was not theirs, and the new address has to be confirmed with
  a code (Settings, Accounts & Access; leave that on).
- **Roles whose passkeys must be device-bound** refuses a synced passkey for those roles when one is added and in
  a compliance step-up. Without direct attestation the authenticator's own word is taken for whether a key is
  synced.
- **Attestation** set to **Direct** checks the make of each new passkey against the root certificates in the file
  `WEBAUTHN_ATTESTATION_ROOTS` names, and **Allowed authenticator makes** can then limit new passkeys to the makes
  you list. Put only authenticator vendors' attestation roots in that file, never a general-purpose certificate
  authority. Only the HTTPS compose lets the server read the file. Passkeys added before direct attestation was
  turned on keep signing in, and no longer prove a compliance step-up.
- **Restrict every provider** to your organisation on its Access page: **Tenants** (Microsoft Entra ID),
  **Domains** (Google Workspace), **Required groups**, or the sign-up domain list when it is an allow-list. A
  provider makes accounts at a first sign-in, or links an existing account by its email, only when it says who
  may sign in. A link by email also needs an address the vault itself confirmed for the account, not only one the
  provider verified. An Entra issuer already names your tenant, so a tenant there keeps nobody out: require a
  group, and in Entra let only assigned people use the app.
- **Keep the leaver rules on** (the provider's Sessions page, all on by default): back-channel logout; a refusal
  by the provider ends access here; the days a person may go without signing in through the provider (30; 0 turns
  it off), after which their SSH keys, temporary credentials and devices pause; and after those days or a refusal,
  the account signs in only through a provider (its password on the web and over SFTP, a passkey by itself, and
  Stay signed in after a sign-in made without a provider are refused). Microsoft Entra ID and Google send no
  back-channel logout, so for their people the days and the refusal are what end access. Turning a provider off
  during an incident gives nobody a password back: the accounts it held stay held.
- **Count a provider's second factor only on purpose** (off by default), and only with the `amr` or `acr` values
  you list. The Second factor page shows what the last test sign-in carried.
- **Leave the automatic sign-in off where people share computers** (**Sign people in automatically when they open the
  vault**, on the provider's Sessions page, off by default). With it, the length of a sign-in at the vault no longer
  says how often a person proves who they are: the provider does, and whoever sits down at a browser that is still
  signed in there opens the vault as that person, unless they pressed **Sign out** in it or told it **Do not sign me
  in automatically on this computer**. A press on **Sign out** with no connection to the vault counts in that browser
  only: one that is stopped in the seconds after it can come back with what it held before. Turn it on where each
  person has a computer of their own that locks by itself, and set the provider's own sign-in frequency to what you
  want. The vault's second factor is still asked for, unless you count the provider's (above).
- **Take phone numbers only if you want them in the vault** (**Take phone number**, off by default). Administrators
  see every number, except a temporary administrator under the personal profile. Other people see it on the card with
  a person's details only while Settings, Accounts & Access, **What people see about each other** shows it (off by
  default too). The vault never treats a number, or the provider's word that it was verified, as proof of who
  somebody is.
- **Administrators keep their password.** No administrator, and no holder of an auditor right in force (not one
  that is proposed or suspended), is held to a provider. When a provider cannot be reached, an administrator signs
  in with the password (and the second factor), and can turn the provider off.

**Locking.** `SETTINGS_LOCKED_KEYS=sso` freezes the providers as they are: nothing is added, changed, turned on or
off, or removed in the panel, while reading them and running a test sign-in stay open. The passkey settings take
their `WEBAUTHN_*` and `PASSKEY_OFFER` values in `.env` (their defaults where none is set), and an administrator's
change in the panel replaces those unless the setting is locked: locking them (the group `webauthn`, `*`, or one key)
holds the `.env` value. Attestation and the allowed authenticator makes have no `.env` value: locked, they stay at
none and any make.

**Going back below 0.36.0** reopens what 0.36.0 closes. People a provider refused, or whose days ran out, get their
password, SSH keys, temporary credentials and devices back. A passkey or a provider's second factor is no second
factor there, and a role's passkey requirement is not asked for. First disable the accounts of people who left,
and have each account whose second factor is a passkey or a provider's add an authenticator app. Each of the
release's upgrade conditions gives a query that finds them.

**Going back below 0.42.1** makes every passkey a second factor again: an account that took the offer after a sign-in
is asked for its passkey after the password, and whoever does not have it at hand cannot sign in there with the
password. `python dockvault.py cases --action downgrade-blockers --target X.Y.Z` says how many people that is.

- Best is to have them remove such passkeys under **Your account** before you go back. After you go back, one touch
  still signs them in on the device that holds the passkey, and they remove it there. No administrator is needed for
  either.
- Whoever has lost that device needs an administrator to reset their second factor. They must then set up an
  authenticator app at their next sign-in, and their passkeys are gone for good, also after an update back to 0.42.1.
- Where people with a second factor have to use a temporary credential over SFTP, the older release refuses their
  password there.
- If an administrator removed the passkey somebody was asked for, and one from the offer stayed, the older release
  removes that one too at its first start. It does not come back.

## The administration on demand

The README's [Administration on its own address](../../README.md#administration-on-its-own-address) says how to set
it up, start it and reach it. At its sign-in every account gives its password and then a code from an authenticator
app, or a recovery code, whatever the sign-in settings ask at the web address; an account with no authenticator app
sets one up at that sign-in. While the administration would let the account in, its authenticator app cannot be
turned off, at either address: whoever knew the password alone could then set up one of their own there. **Change
authenticator app**, under the account, replaces it: it asks for the password and the factor in use, and the old app
stays in use until a code of the new one is entered. The account's recovery codes stay good. Someone who has lost
the app signs in with a recovery code and changes the app with another. Someone who has lost the codes too has
another administrator reset the second factor, or resets it on the server (`python dockvault.py accounts`; not under
the personal profile, where the host resets no administrator's: keep two administrators there, or the recovery
codes); nobody resets their own on the page. A passkey is not taken there, so an account whose only second factor is
a passkey adds an authenticator app at the web address first. An account with no password of its own, or whose role
must hold a passkey and whose time to make it is over, is refused there too, until that is put right at the web
address. When passkeys are turned off, an account that held only passkeys is left with no second factor until it
sets one up.

**A temporary administrator** is for a run when nobody who can sign in there is at hand. `python dockvault.py admin
account` makes one, named `run-admin-` and 20 random hex characters; its one-time link goes to the terminal only,
never to the tool's output or to a file. Anyone who has the link first can use it, and the authenticator app the
account sets up adds nothing beyond the link, so keep it to yourself. It signs in only at the administration and only
during its run; the web address and SFTP refuse every name of that form, in any case, and no new account or invitation
may take a name that starts with `run-admin-`. It signs in by its name even where people sign in by email address (the
field then says "Email"). Every other administrator is told when one is made. It is switched off and deleted when the
administration closes, or kept as a user, switched off and locked, while a legal hold or a compliance case names it.
`admin account remove` with no name removes only those left over from earlier runs; one of the running administration
is removed by its name.

It may reset a person's password or second factor (the first change in 14 days), unlock them, change their address,
limits and entitlements, end their sessions or remove their SSH key, suspend or delete a person who holds no
administrator role, management grant or auditor right, invite a person, and change settings that apply at once.
Each change is recorded under its name. It may not make itself or anyone else an administrator or an auditor, change
anyone's role, auditor right or what people may do, or reach the sign-in or standing of an account the administration
admits; it may not change the sign-in providers, the accounts linked to them or the administrator requests they
raise; it asks for nothing that waits past its run (a change that deletes records sooner, an erase, a removal of the
values kept under earlier recording levels); it may not place a legal hold or mark a detection expected, which stand
past its run; it leaves behind no credential of its own that signs in. A step it may not take is refused with a
sentence that says who can take it: an administrator with an account of their own, the person themselves (under Your
account), or the server's operator on the host.

Under the personal profile (`DEPLOYMENT_PROFILE=personal`) it is kept from people's files as well. It changes nobody's
sign-in details but its own (a reset link made or sent, a password, an address or its confirmation, a passkey, a
second factor): the person can, under Your account, and the server's operator can on the host. It cannot see or change
who has access to somebody else's vault or share, extend somebody else's link, or add people to a department that
opens a vault or a shared item to them. Somebody else's upload link it pauses and does not end, because the days after
which the files are deleted count from the end: the owner resumes or ends it. The lists of links and the Client tasks
page do not show it what people wrote: a note's title, a link's label and message, a vault's name. It is not shown
people's full names and phone numbers, nor what they named their devices. Its own notes, shares and vaults reach only
the people a person's would, its accepted contacts. Ending sessions, and switching off, locking or unlocking a
person's account, stay open to it. It deletes nobody who has a main vault, empty or not: their files would go with the
account. A person's account it disables keeps its files but loses its keys to other people's zero-knowledge vaults:
once it is enabled again, each vault's owner has to give access again.

It reads the settings that decide how people sign in and where the vault's mail goes, and changes none of them: the mail
server, the messages and their wording, password reset, the second factor, passkeys, the password rules, the sign-in
limits. Whoever could change those could have a reset link for anybody sent to themselves, or take the second factor
off everybody. The same goes for the vault's name and the other words that stand in messages and on the sign-in page,
for the leak detectors, and for recording less than now. Settings marks them Read only. The server's operator sets the
mail server, password reset and the main sign-in rules on the host (`mail-server`, `password-reset` and `settings`, see
the README). Each try is in Activity, as `run_administrator_refused`.

**If you ran a temporary administrator on such a deployment with 0.39.1 or 0.40.0, look once.** There it could still
change all of these, and what it changed stayed. Check the mail server and who sends what
(`mail-server show`), password reset (`password-reset status`), the wording of the messages (Settings, Email), the
sign-in rules (`settings show` on the host, or Settings, Accounts & Access and Sign-in methods), the vault's name, the
leak detectors and the recording levels, and in Activity the changes made under a name that starts with `run-admin-`.

### What can stand after it

What it changes in people's accounts and in settings stays after it is gone. None of it lets its own account back
in, but a password it chose signs in until the person changes it: an account it made, or a person's password it
reset. Look for these after each support session:

- **An invitation it made** for a person outlives it until it is accepted or ends (under the personal profile,
  `DEPLOYMENT_PROFILE=personal`, invitations are off). Any administrator can revoke it.
- **Accounts it made, and passwords it reset:** a password it chose signs in until the person changes it. Any
  administrator can deactivate the account. A password it reset is that account's change for 14 days: a second one
  waits for another administrator's approval, or the server's operator makes it on the host
  (`python dockvault.py accounts`). A reset link it gave out stops working once the temporary administrator is
  switched off, at the end of its run.
- **Security alerts it resolved** stay listed as resolved, and by whom, and Activity records each resolution under its
  name. Any administrator can check them there.
- **The database decoy, if it rotated it:** a value from before a rotation is still looked for in the 90 days after
  it, and the decoy is looked for at four values at most, so after three rotations within 90 days nobody can rotate
  it again until the oldest is past them.
- **Limits it set** apply at once: a person's storage, vaults and extras, and in Settings how large files may be, how
  much is kept and for how long, how many requests the vault takes, and what people may share, find and do in chats.
  Any administrator can change them again.
- **Notices to people's devices, if it turned them off:** that deletes every device's permission for them at once. Any
  administrator can turn them on again, and then each person turns them on again on each device.
- **Accounts it disabled** can be enabled again by any administrator, but do not get back their keys to other people's
  zero-knowledge vaults: the owners of those give access again.
- **Upload links it ended or paused.** The files of an ended one are deleted the days after that which are set; a
  paused one its owner can resume.
- **How the vault looks and is called, and what the leak detectors do.** Any administrator can set them again.
- **Notes it sent** belong to the people who received them, and stay with them.
- **Step-up requirements it lowered** apply at once. Any administrator can raise them again.
- **Client tasks it started, or whose wait for the person's yes it ended,** run at the person's next sign-in. Any
  administrator can cancel those not finished, on the Client tasks page under Activity.
- **Lower recording levels** apply at once. A row that names an account keeps the name whatever the levels say, so
  its own rows stay as they were. Any administrator can raise them again.
- **Narrower lists of where the administration may be reached from** can keep out a later run from another
  address. Clear them on the host with `python dockvault.py admin access clear`.
- **The sign-in policy** (Settings, Accounts & Access, Sign in with) **and the passkey settings** (Settings,
  Sign-in methods) apply at once. Switching people to sign in by email address tells people with no address
  nothing until they cannot sign in, and does not keep out later temporary administrators. Any administrator can
  change them back.

A vault of its own goes with its account, with the access it gave to it and the files people put there. While a legal
hold or a compliance case keeps the account, the vault stays too. Under the personal profile, passwords it reset,
step-up requirements, the vault's name, the leak detectors and the last three of the list are not among them: there it
changes none of these.

### Limits

- Wrong passwords typed at the administration for one account's name refuse that account to everyone who comes
  through the same gateway (every tunnel does) for the lockout duration. A wrong code locks nothing.
- A link that someone else used first is found only when the operator says it did not work, or that the password
  set is not theirs or does not sign them in: `admin account remove --username NAME --link-taken` records it.
- An account of a run that the database twice refused to switch off stays active until a sweep switches it off
  (one runs every 300 seconds), and signs in nowhere once the run's process has stopped.

### Going back below 0.39.1

While a temporary administrator is active or holds the administrator role, a release before 0.39.1 refuses to
start and `dockvault.py update` refuses the rollback: stop the administration and remove them first
(`python dockvault.py admin account remove`), or wait for the vault to delete them. 0.38.2 asks there what the
sign-in settings ask, so an account without an authenticator app gets in there with what the web address asks of
it, the password alone where no second factor is asked. Each of the release's upgrade conditions that concerns
accounts gives a query that finds them.

## A vault that keeps no addresses

`KEEP_NO_ADDRESSES=true` in `.env` (`dockvault.py setup` asks for it; restart the vault after a change) makes a vault
that writes down no IP address anybody connected from, and no part of one: not in the database or the cache, not in
the web, SFTP, administration or call relay log, not in a notice, an email, an export or the log-access file. The
browser's description is not an address; its own recording level decides it. An administrator sees in Settings, at the
top of Activity and records, that it is on, and cannot turn it off there.

**What you give up.** After an attack nothing in the vault says where it came from. No event can be searched by address,
no detection can be marked expected by its address, and an alert says at most from how many places somebody guessed. If
you must be able to answer that question, leave it off and choose a level instead: a shortened address, or full
addresses for a number of days (`AUDIT_MAX_IP`, `AUDIT_IP_FULL_DAYS`).

**What works as before.** Wrong passwords, codes and links are limited by place, `TRUSTED_PROXIES` and the networks the
administration may be used from are read from the live connection, and the call relay gives its permits. The page where
an administrator sets those networks still shows them the address they ask from, so that they do not lock themselves
out: it is read from that request and kept nowhere. A limit that asks "the same place as before?" compares a code: 128
bits of HMAC-SHA256 of the address (of an IPv6 address, its /64) under a random key. The key is made in the web
process, is new every day, and stands in no file, setting, table, cache or log. The key before it is kept for one more
hour, in memory, for what was locked under it. So a key is gone 25 hours after it was made at the latest, and with a
restart; from then on nobody can try its codes against a list of addresses, the server's operator included. Two things
follow from that:

- a restart of the web server, and each daily change of the key, begins the counts by place again; a lock by place ends
  with a restart, and at the latest with its key. The count for one account from all places together, and a lock an
  administrator set, do not depend on the key and stay;
- **while a key lives it can be had by whoever controls the running vault**: by reading its memory, or by running a
  command in its container as the vault's own account (`docker exec`), which may ask the web process for the key as the
  SFTP server does. With the key and the database, each code of the last 25 hours can then be tried against every IPv4
  address there is. Whoever may use Docker on the host can do this; they could as well watch the live connections.

Write the name as it stands here, in capitals. The vault ignores a setting it does not know, so a misspelt line keeps
the addresses in silence; `dockvault.py` warns of one that is nearly named so when it starts or restarts the vault. The
start's log and Settings say "this vault keeps no addresses" where it does.

**What was stored before** goes too when a vault that kept addresses is told to keep none. Sessions, counts, locks,
notices, saved searches, security alerts and the log-access file are cleaned in the first passes of the timer that
deletes old records (`LOG_PRUNE_INTERVAL_MINUTES`), and an identity provider's token kept for signing out there too goes
where it names an address (the provider may then ask the person whether to sign out). The cache then writes its copy on
the disk again, and the vault says that the addresses are gone only once the cache reports that a copy begun after that
ended well. In a cache that serves other programs too, only keys that begin with one of the vault's own names
(`app/core/cache_names.py`) are touched. The cache's list of slow commands is another matter: it is the whole server's,
and it is emptied, once, where a command in it names an address.
The database's statistics, which hold samples of the values of a column, are made again. The activity log's addresses
are taken out through its integrity chain, which then still verifies: about two hours and a half as shipped, and
within a day of the start where nothing of the list below holds it up. Before the vault says that they are gone, it
looks for one left, and takes that one out too. This look reads the place of the address in every event, but the
details only of the events since the removal and of two hours before. After that the vault looks once a day at the
events written since the last look and in the two hours before it, and each look asks the sessions, the failed
sign-ins and their counts too. So an event that comes into the log more than two hours after the time it is dated can
keep an address: the first look misses one that stands only in the details, the daily ones any. The container's log
and the same place in Settings say when it is done, or what it waits for. The lists of events, their export and the
alerts leave an address out from the start on, also one a hold keeps: turn the setting off to see that one. A search
for an address can still find the events that hold it, until it is taken out. The removal waits:

- while the hold switch is on (`RETENTION_HOLD`, or the panel);
- for each row that a legal hold or an open compliance case keeps, until it is let go;
- while another removal of recorded values runs;
- while a part of the vault still runs with the old settings, such as an SFTP server in a container of its own that
  was left out of the restart. It goes on writing addresses, with its sessions and failed sign-ins and, once it is
  started again with the old settings, in its events, and they are taken out again and again. One that writes rarely
  may do so after the vault has said that they are gone: the next daily look finds what it wrote, and the vault takes
  that back until this address is out as well. From the second time on the container's log and, for as long as the
  removal takes, Settings name the time of such an entry and say what to do: restart all of it
  (`python dockvault.py restart`);
- **after a restore of a backup**, with the activity log, the security alerts and the failed sign-ins kept in full: the
  vault then deletes and changes nothing recorded until the restore is accepted
  (`python dockvault.py audit accept-restore`, which a restore at the keyboard runs itself) and for seven days of
  running time after that, so that a wrong backup can still be put right. It is the longest delay before a shorter
  retention counts (`RETENTION_REDUCTION_DELAY_DAYS`) that the vault knows of. Settings and the start's log name the
  day. What is beside sessions, counts and notices goes in the first passes all the same;
- while the activity log's integrity chain does not check out: the integrity status on the Activity page says what to
  do;
- for an event dated ahead, because the server's clock was wrong when it was written, until its time has come. Settings
  say how many there are and name the latest time. Some hours or days need nothing but patience. Where the time is far
  off, or an event has no time at all, only its deletion by hand ends the wait. First see that the server's clock is
  right now: by one that is slow, good events are dated ahead. Then make a backup, look at these events, and delete
  each by its id.

  ```bash
  docker exec vault-db psql -U sftp_user -d sftp_db -c "SELECT id, timestamp, action, username FROM audit_logs WHERE timestamp IS NULL OR timestamp > now() + interval '1 day'"
  docker exec vault-db psql -U sftp_user -d sftp_db -c "DELETE FROM audit_logs WHERE id = '<the id>'"
  ```

  The log still checks out afterwards. Only an event with no time that is older than the integrity chain itself was
  counted in it, and the check then names it as missing.

**What no switch reaches.** Look after these yourself:

- **backups made before**, and the exports people downloaded, those of a compliance case included. Delete them once you
  no longer need them, or let them age out. Restored over the vault it was made of, such a backup does not have it keep
  addresses again: `dockvault.py restore` carries `KEEP_NO_ADDRESSES=true` over into the restored `.env`, says so, and
  the restored addresses are taken out like those before, the recorded ones seven days after the restore is accepted
  (see above). It does the same for an older backup of a set of volumes this host has left, when that set's last
  `.env`, kept beside the current one, has the line. Restored on another host, or by hand, the backup's own `.env`
  decides: add the line before the first start. **To turn the setting off with a restore**, take the line out of
  `.env` before it (of the kept one, for a set the host has left: the tool names the file and, without
  `--non-interactive`, waits for your answer). Afterwards some are gone already: the vault begins to take the
  addresses out a minute after its start, with those beside sessions, counts and notices;
- **the database's own files.** PostgreSQL overwrites a changed row later, not at once, and its write-ahead log
  (`pg_wal`) holds the old content until it is written over. On a quiet vault that can take days. To hurry it, once the
  page says that it is done and while nobody works, run `VACUUM FULL` on the whole database (no table named, so that
  the server's own tables, which held the old statistics, are written anew as well), or move to a new volume with a
  backup and a restore made after the page says so;
- **a cache of your own** (`REDIS_HOST`) whose account for the vault may not ask for its copy on the disk, or a hosted
  one without these commands. The vault then says once in its log, and in Settings, that it cannot see to it: have the
  copy written again there (`BGSAVE`, and `BGREWRITEAOF` where `appendonly` is on) and empty its list of slow
  commands (`SLOWLOG RESET`). One that saves nothing any more may still have a copy from before on its disk
  (`dump.rdb`), which names addresses and is loaded back at the cache's next start: delete that file. Its replicas and
  its own backups are yours too;
- **the output Docker kept.** `python dockvault.py restart` and `update` make the containers anew where a setting
  changed, and the old log goes with the old container. A log sent on to journald, syslog or a collector stays there;
- **a reverse proxy, a tunnel or a load balancer** in front of the vault, which writes its own log, and names an address
  in it unless you tell it not to (nginx: `access_log off`, or a `log_format` without `$remote_addr`);
- **the host**: its firewall, `sshd`, and whatever watches the network. An on-demand administration is reached through
  SSH, and that server's log names where you came from;
- **what people type**: an address in a file, a note, a chat or the reason somebody gives for a change is theirs;
- **the other side.** A mail server, a sign-in provider and a browser's push service see the vault's address, and the
  sign-in provider the person's as well. In a call, each browser learns the other's address unless "Hide network
  addresses in calls" is on.

**Turning it off** is allowed. Addresses are kept from then on as the other settings say, and none comes back. The
activity log holds a row for each change.

No release before 0.42.1 starts while the setting is on, because it would write addresses down again: turn it off and
start the vault once before you go back. And once addresses were taken out of the activity log of a vault that kept
them before, no such release starts at all, since it could not verify the log any more: only a backup made before the
setting was turned on goes back. `python dockvault.py update` says so and refuses.

## Compliance access

Compliance access lets an auditor investigate other people's vaults in a case that a second, independent
administrator approves. It is on by default because a legal hold, which preserves files a court or a regulator
needs, is part of it. If you will never investigate a vault or hold one, turn it off:

```
COMPLIANCE_ACCESS=disabled
```

Turned off, active cases are suspended and nothing new can be granted, asked for, approved, opened or revealed;
legal holds already placed stay in force and can still be confirmed, reviewed and released. Turning it on again
needs no migration.

When you keep it on:

- **Grant the auditor right sparingly**, to people whose job is investigations, and let it expire
  (`COMPLIANCE_AUDITOR_GRANT_DAYS`, a year at most); renewing it is a new grant by two administrators.
- **Consider `COMPLIANCE_AUDITOR_NOT_ADMIN=true`**, so an auditor cannot also be an administrator.
- **Have auditors' accounts created by an administrator who did not make the others.** No administrator in the
  line of whoever created an auditor's account (one the creator made an administrator, directly or through others,
  or one who made the creator one) may approve that auditor's right or cases. Where one administrator made all the
  others and also creates the auditor's account, no administrator in the app can approve, and only the server's
  operator decides, on the host (`dockvault.py cases`).
- **Choose how vaults with a password are treated** (`COMPLIANCE_PASSWORD_VAULTS`): `refuse` (a case never opens
  them), `with_password` (the default: the auditor must give the password), or `override` (an approved case may
  open them without it). With `override`, an owner who sets a vault password is not protected from an
  investigation by it, and the owner's notice says so.
- **Keep exports off unless you need them** (`COMPLIANCE_EXPORT=disabled`): an export is a copy that leaves the
  vault.
- **Keep the record floor** (`COMPLIANCE_RECORD_MIN_DAYS`, six years by default): the records of a case outlive it.
  The server refuses to start when the audit log's ceiling (`PLAN_LOG_MAX_DAYS`) is shorter.
- **Tell your people** that compliance access exists and how it works: the *Privacy* page (`/recording`), under
  *What this vault records*, has a section on it, filled from your settings.

### Owners are told at once: the tipping-off question

A case tells each owner of a vault it covers at the moment it is approved, in the app (and by email when the server
sends email and the owner has an address), and every file opened is listed for the owner as it happens. DockVault
offers no delayed or silent access.

Some laws forbid warning the person under investigation: anti-money-laundering rules on tipping-off, some
law-enforcement requests, and national restrictions under GDPR Art. 23. **Where the law forbids telling the owner,
do not open a case.** Take legal advice, and preserve the data by other means agreed with your counsel (a legal
hold also tells the owner). The purpose "Regulator or authority request" does not change this.

### What remains, by design

- **Two administrators acting together can open a vault.** The owner is told at once and sees every file opened:
  the product detects this; it cannot prevent it.
- **Two administrators made by the same administrator count as independent of each other.** If one administrator
  makes two others, one of them can create an account and propose its auditor right and the other approve it and
  its cases: the rule refuses an approver in the line of the account's creator, of the proposer or of the auditor,
  not one beside them. Refusing those too would leave the usual install, where the first administrator made the
  others, with no approver in the app. Every new administrator is announced to all the others, waits 14 days
  before approving anything, and the owner is told at once and sees every file opened.
- **What is shown can be captured.** A screenshot or a saved page is not recorded; the watermark on the viewer and
  the record of each file opened deter it.
- **Email is configured by administrators.** Only the notice in the app is guaranteed; the email's address is the
  one the owner had when the notice was written, and a copy goes to the previous one after a recent administrator
  change.
- **Choosing vaults without their names is clumsy for an auditor.** The vault picker shows a name only where the
  auditor can read the vault already: the names of other people's vaults are not disclosed before a case is
  approved.
- **The vault picker shows any administrator, and any auditor whose right is in force, an account's vaults**: for
  each, its type, whether it has a password, its number of files, its size and when it was made (an administrator
  needs this to place a legal hold). It never shows a vault's name to someone who could not read the vault anyway,
  and each look is recorded (`case_picker_viewed`, with the id of the account looked at; a look that finds no
  such account is recorded too, as a failure, without what was looked for).
- **Chats are covered only when a case asks for them** (0.40.0): a person's chats, or a secure room's channels, named
  beside the vaults or on their own. The people whose chats they are, and the room's admins, are told as a vault's owner
  is. **The other people in those conversations are not told**, although the auditor reads what they wrote: if your law or
  your agreements require it, tell them yourself. The vault picker also shows how many conversations the account is in,
  and the secure rooms it is in, with a room's name only for someone in it.
- **An administrator or another auditor whom a case concerns cannot see it on the Compliance page, and can learn
  little of it from the Activity page.** There, and in the export and the dashboard's list of recent events, each
  event of that case says only "Compliance event" and its time: no case number, person, details or address, and no
  filter or search finds more (0.41.0; before, they read these rows whole). The same goes for the events about a
  vault or a chat of the case that are recorded without its number: what its hold kept and what was deleted when the
  hold had ended, and a name an auditor revealed there. An auditor still reads what they revealed themselves, and
  their own refused requests as they were answered: in the same words for a case that is not there and for another
  auditor's, whether or not it is about them. The summary above the list counts all of these in the total, the
  category and the chart only, and says of none whether it failed. The number of events is the same for everyone who
  reads the page, so a person who counts them can tell that some case about them exists, even one not yet approved.
  The screen of an administrator or an auditor the case does not concern shows the rows whole, and so does the
  database. Outside Activity the same rule holds for such an administrator (0.41.0): the analysis of a person's
  actions (`GET /api/security/user-activity`) leaves the case's events out, the security alert about an email to a
  vault's owner that could not be sent names no case to anybody, and no line of the container's log says which case it
  is about. These kinds of event belong to no case and stay as they are, for every reader of the page:
  - an auditor's look at the vault picker, with the id of the account whose vaults were listed;
  - a right given to or taken from an auditor;
  - a step that was refused before there was a case, such as a request for a case, for a hold or for a revealed name;
  - a wrong code or password at one of these steps, with who entered it;
  - that a vault's owner read a notice about it or unlocked their vault on Access to my vaults, and that an email
    about a revealed name was sent to them or could not be sent.

  Weigh this before you open a case about an administrator or an auditor.
- **A revealed name follows the vault's password as it is now**, as the names on the Activity page do: names
  recorded while a vault had a password can be revealed once its owner removes the password, and a vault given a
  password later no longer has any of its recorded names revealed, including those recorded before.

### What a legal hold refuses

A hold names at least one vault, and covers chats only when they were chosen with it. People go on using those chats
as before: a message changed, deleted for everyone or removed by the retention setting is kept for the case, as it was,
until the hold is released and its purge delay passes. A message deleted for everyone before the hold is gone.

From 0.43.0 a hold covers the calendars of the people it is about, when they were chosen with it: every event they are
in, or were in. People go on using their calendars as before: whoever organises an event can still change and delete
it, and everybody can change their answers. But each version of a covered event is kept for the case as it was, with
its times, who was in it, the answers and the keys wrapped for its people, until the hold is released and its purge
delay passes. Where the vault had a copy of an event's key ("Vault"), that copy is kept too, also when the event later
becomes "Nobody else": the case can then still read what the event said before. What is written afterwards stays
readable only for the people in the event. The person whose calendar the hold covers is told when it is placed,
confirmed and released; nobody else in an event is told that it is kept. While a hold stands, past events are not
deleted by the setting that deletes them after some days. A version saved over before the hold is gone.

While a legal hold stands on a vault, or what it kept waits for its purge (files and folders deleted from the
vault, and the old names of those renamed in it), the vault cannot be deleted, and a zero-knowledge vault's older
key versions are not retired: what was kept was sealed under them, and only their owner's keys open it. A case
about a person (its custodian) keeps their account as well: it cannot be deleted while the case's hold stands or
what the hold kept waits for its purge. So does a hold on a vault the person owns, one placed on the vault alone
included: an account that owns a vault cannot be deleted, nor can the vault while the hold keeps it. Each refusal is
recorded under the case (`hold_blocked_delete`), and says why: to the vault's owner and to an administrator who may
read the case it names the case, while another manager of the vault refused a retire is told only that a legal hold
keeps it, and an administrator the case concerns is told only that a case keeps the account, or a legal hold the vault,
not which case nor the date of its purge. When a case keeps the account (any of these, or the account of a case's
auditor), the Users page offers to disable the account instead. A per-person erase, and a removal of earlier values,
waits while any confirmed hold stands or any case is open. The Settings page says so, and which case it waits for,
but not to an administrator whom one of those cases concerns: they read only that a hold stands or a case is open
(0.41.0). The line about it in the container's log names no case either. A hold nobody has
confirmed yet keeps what is deleted from its vaults, which counts toward the deployment's storage limit
(`MAX_STORAGE_GB`, or the lower limit set on the
Settings page), but holds no erase back: one person places it alone. One person can have at most five hold-only
cases waiting for confirmation at once. Without a storage limit (the default), what holds keep is bounded by the
free space the storage volume keeps (`MIN_FREE_SPACE_GB`: by default the larger of 2 GB and 5% of the volume,
never more than half of it nor more than 20 GB): uploads, SFTP writes and copies that would leave less are
refused, so deleting and uploading in turn in a held vault cannot fill the disk.

### Upgrading with SFTP in its own container

In the split profile (and the trial compose) the SFTP server runs in a container of its own. An SFTP server of an
older release does not know about legal holds and would delete what a hold keeps, so **a legal hold cannot be
placed while an SFTP server of another version may be running**: the page says so. Update the SFTP container
together with the web container, then place holds.

### Going back to an older release

While a legal hold stands, or what a hold kept (files, folders, the old names of renamed ones) waits for its purge,
a release before 0.34.0 would destroy it. From 0.33.1 on, an older release refuses to start on such data, and
`dockvault.py update` refuses the rollback. To roll back: release every hold on the Compliance page
(`dockvault.py cases` cannot release one), wait until what they kept is purged
(`COMPLIANCE_HOLD_PURGE_DELAY_DAYS` after the release), then start 0.34.0 or later once more so it removes the
marker. A release before 0.33.1 does not read the marker: never roll back that far while holds exist.

### Someone else giving access

When someone other than the owner gives another person access to a vault (a grant to the person or to their
department, adding them to a department, removing their own access row so their departments' wider access applies),
the vault's owner is told at once in the app, and by email too when that someone could not open the vault themselves
(an administrator who is not one of its members), this server sends email and the owner has an address. The notice
names the person; where the vault does not show the owner that name, it says "someone" and the start of the account's
id. It also says how old the account is, who created it and whether its password was set by someone else.
This is how an owner learns that an administrator made an account and gave it their vault.

### A data protection impact assessment

Investigating people's files is likely to need one. The [DPIA template](dpia-compliance-access.md) is filled in with
what the product does; you add your purposes, your legal basis, your people and your decision.

## Detection: the response filter

The response filter reads each response of the web server, and each WebSocket frame it sends, for the decoys'
values before it goes out (`app/core/response_tripwire.py` says exactly what it reads and what it does not). It is on
by default (`RESPONSE_TRIPWIRE`), and `RESPONSE_TRIPWIRE_MAX_BODY_MB` (4 by default) is the largest answer it holds
whole before it lets it out; a larger one, or one with no declared length, is read piece by piece as it goes out. So
is one that comes while 8 MiB are held for others already, since each stays in memory until its reader has taken it.

It does not read a stored file's own bytes: a download, a preview and a rendered preview, a public link's download, a
file shown in a compliance case and its rendered preview, and a compliance case's export (an archive of the case's
files, fetched once by the auditor who prepared it). Each is decrypted with that file's own key as it is read, so a
path that reached anything else would fail rather than print it. A copy of `.env` or of a database dump that someone
keeps in a vault is theirs to download, and the filter does not report it as a leak each time it goes out. Nor does it
read the web app's own pages, scripts and styles where they go out as the compressed copies in the image: they are the
same for everybody and hold nobody's data. Every other answer is read, and so are those routes' refusals and errors.

The Decoys card (Settings, Activity and records) shows what the detector counted since the web server last started:
what went wrong (fields of a detection refused, outputs that failed, the filter's faults, reports dropped while too
many waited, readings of the decoys that failed) and what is not read by design (the exempt answers above, compressed
answers, and those read as they passed rather than held). The counts are kept in memory and start again at each
restart. The web server is a single process, so they are the whole web server's; the SFTP server keeps its own, which
the card does not show, and the administration served on demand shows none ("Not read here").

### What it costs

Measured on the 0.38 line's image (Alpine 3.24.3, one web process) on a test server with 8 virtual CPUs:

Time to the last byte, in ms, median / p95:

| Answer | Bytes | Times | Off | On, run 1 | On, run 2 |
|---|---|---|---|---|---|
| The page `/` | 379,745 | 400 | 3.91 / 7.28 | 4.66 / 5.18 | 4.87 / 5.69 |
| A vault's file list, JSON, held | 4,187,521 | 60 | 1348 / 1515 | 1722 / 1951 | 1482 / 1650 |
| `static/js/app.js`, held | 1,513,638 | 150 | 7.82 / 8.85 | 11.28 / 12.76 | 12.79 / 15.08 |
| `openapi.json`, held | 496,106 | 150 | 7.38 / 9.32 | 9.93 / 14.45 | 11.19 / 12.54 |
| The Activity export, NDJSON, a stream | about 51.8 MB | 8 | 12259 / 12687 | 12669 / 12865 | 14235 / 14415 |
| A download, exempt, not read | 32 MiB | 20 | 129.3 / 218.5 | 119.5 / 126.3 | 141.8 / 200.9 |
| A WebSocket ping and pong | | 2,000 | 0.168 / 0.223 | 0.179 / 0.209 | 0.220 / 0.318 |

The web process's CPU for each answer, in ms, and the filter's own read of the same body:

| Answer | Off | On, run 1 | On, run 2 | The filter's read alone |
|---|---|---|---|---|
| The page `/` | 4.51 | 4.80 | 5.04 | 1.03 ms |
| A vault's file list, JSON, held | 1338 | 1597 | 1451 | 12.4 ms |
| `static/js/app.js`, held | 7.87 | 11.64 | 13.14 | 4.3 ms |
| `openapi.json`, held | 7.44 | 10.18 | 10.97 | 1.4 ms |
| The Activity export, NDJSON, a stream | 11736 | 12151 | 13615 | 152 ms in 1 MiB pieces, 164 ms in 64 KiB |
| A download, exempt, not read | 112 | 104 | 116 | not read |
| A WebSocket ping and pong | 0.091 | 0.119 | 0.139 | 0.011 ms a frame |

The filter's own read costs about 3 ms for each MB of text; end to end it added about 1 ms to the page, 3 to 5 ms to a
file of 0.5 to 1.5 MB, and a few hundredths of a millisecond to a WebSocket frame. From 0.41.0 on it does not read the
page and `app.js` where the browser takes them compressed. A download it does not read costs
nothing measurable. The two long answers vary from one run to the next by more than the filter costs; for them the
last column is the clean number.

How it was measured:

- A stack built from the release's source as the test workflow's integration job builds one, its own containers on
  their own port, the filter confirmed on with both detectors observing (`GET /detection/decoys`), three decoys.
- Data: one Standard vault; a 32 MiB upload; rows of a small file copied in the database until the vault's file list
  (`GET /vaults/{id}/files`, as an administrator) is just under the 4 MiB cap; about 49,600 audit rows, so that
  `GET /activity/export?format=ndjson` is a stream of about 52 MB with no declared length.
- Runs: on, off (`RESPONSE_TRIPWIRE=off`), on again, the web container recreated before each and given 20 seconds to
  settle. Requests one at a time on a kept-alive connection after warm-up requests, each timed to its last byte.
- CPU: the web container's cgroup `usage_usec` over each batch, less its idle rate (about 13 ms a second).
- WebSocket: 2,000 ping and pong round trips on `/ws/monitor` after it authenticated; the client's frames are read
  too, since they fall within the first 64 KiB.
- The filter's read alone: the same bodies read inside the container on the same image (the scanner's `find`, and a
  stream's `read` in pieces), the median of many runs.

### The 4 MiB JSON answer

In the runs above, the file list came out 134 and 374 ms slower with the filter on, against the filter's own read of
12 ms. **That difference is noise, not the filter.** The filter does hold an answer up to the cap whole before its
first byte goes out, but the application has the whole of this answer before it sends anything: it renders the JSON
once and sends it as one message, so with the filter off too the first byte waits for the whole body. Holding it
adds only the read.

Measured again on a stack built the same way (the answer 4,181,586 bytes, with a declared length; each setting run 60
times after warm-up requests, the web container recreated for each, two rounds), the time to the first byte and to
the last, in ms, median / p95:

| Setting | Round 1, first byte | Round 1, last byte | Round 2, first byte | Round 2, last byte |
|---|---|---|---|---|
| On, `RESPONSE_TRIPWIRE_MAX_BODY_MB=4` (held) | 1562 / 1881 | 1563 / 1883 | 2723 / 3356 | 2725 / 3357 |
| Off | 1689 / 2019 | 1690 / 2020 | 1464 / 2857 | 1466 / 2858 |
| On, `RESPONSE_TRIPWIRE_MAX_BODY_MB=1` (read as it passes) | 1802 / 2184 | 1812 / 2187 | 1460 / 1681 | 1463 / 1685 |

The same setting differs by more than a second from one round to the next, and the filter off was slower than on in
the first round: the test server ran other work at the time (a load average of 4 to 7 on 8 CPUs). In every run the
last byte came 1 to 9 ms after the first.

So the filter's own part was measured apart from that noise: inside the same container, the captured answer sent
through the filter as the application sends it (a start, then one body), the three settings taken in turn 60 times
so that the load falls on all three alike:

| Setting | First byte, median / p95 ms | Last byte, median / p95 ms |
|---|---|---|
| On, 4 MiB (held) | 12.68 / 13.40 | 12.68 / 13.40 |
| Off | 0.01 / 0.01 | 0.01 / 0.02 |
| On, 1 MiB (read as it passes) | 0.02 / 0.03 | 12.69 / 13.45 |

**A lower setting does not remove the cost; it moves it.** At 1 MiB the start goes out at once, but the answer's one
4 MiB piece still waits for its read before it goes on (a value found in it is written down before it leaves), so the
whole answer arrives at the same moment as when held. A lower setting brings the first byte forward only for an
answer the application sends in several pieces, and each piece then waits for its own read. Lowering it is not worth
it for this answer.

### When recording is slow

What the filter finds is recorded (the audit row, the alert, its email) by a thread of its own, so nothing that goes
out waits on the database, Redis or mail. Before a detection is handed to that thread, the filter writes an early
line on the container's error output, `[tripwire]` and a record with `"message": "detection_found_early"` and
`"stage": "found"`: the detector, the route's template, the decoy's id and where it was found, and for a value in a
response the epoch and the encoding of the value found; never the value. For a stream or a WebSocket this line is
written before the piece or frame that held the value goes on. A decoy sent in a request (`decoy_presented`) gets
the same early line, without the epoch or the encoding.

When the thread records the detection, it writes another line, named by the detection's audit action
(`"action": "tripwire_response_hit"` or `"action": "tripwire_decoy_presented"`). **One detection makes one such
line: count hits from those lines, never from the early ones.** An early line with no line of the action to match it
is a report that was lost: dropped (below), or still waiting when the process stopped.

At most 1,024 reports wait for that thread. When that many are waiting (the database or Redis is down, or very
slow), a new report is dropped at once and nothing waits: the reports already waiting are kept and recorded in turn,
and each drop writes a line with `"stage": "report"`, `"failed": "Full"` and the counts of reports and detections
dropped so far. **A dropped report is still in the local log:** its hits were written on the error output before it
was handed over, so keep the container's output (or ship it) as you keep the audit log. A report still waiting when
the process stops is lost to the audit log the same way, and is in the local log the same way.

### Detections marked expected

An entry marked expected silences its detector's alert and email for the detections it matches, so its match must
name who or what they are about: a decoy's, an account's or a vault's id, or a client address (`decoy_id`,
`user_id`, `vault_id`, `client_ip`); a route, a method or a status counts only beside one of them. **Adding an entry
is told to every administrator, in the app and by email, as a change of a detector's mode is**, with who added it,
what it matches and when it expires; removing one, or its running out, is recorded in the audit log only. The Decoys
card (Settings, Activity and records) lists the entries in force, each with Remove, and adds one:
- From an alert. "Recent detections" lists the detections' alerts not resolved, the 20 newest first ("and N more"
  below when there are more; resolve some to see the rest). "Mark expected" on one opens the form with a box for
  each field the alert recorded, all ticked: untick those a later detection may differ in, give the reason and how
  many days (at most 90). The match takes the values the alert recorded. A detection is marked expected from this
  list only, not from its row on the Activity page.
- By hand. "Mark a detection expected" takes a detector, its fields with their values, the reason and the days.

Each asks your password, as a rotation does. The list and these controls show only where the vault lets you add and
remove an entry: to an administrator, in their own session.
