# Moving zero-knowledge vaults to post-quantum key wraps

Status: **design only.** No build runs anything this document describes. It is the companion of
`docs/design/vault-zk-hybrid-wrap-v3.md` ("the v3 design"), which defines the formats, the records, the
proof of possession and retirement. This document says how a deployment moves existing people and vaults
to them: the tasks, the states a vault goes through, the switches, who may write what, and what a rollback
does. Amended on 2026-12-22, with the second amendment of the v3 design.

## 1. What moves, and what does not

- **Each person** gets a hybrid key (v3 design, section 2), whose 32-byte seed is kept in their private-key
  envelope of version 2 (`docs/design/vault-private-key-envelope-v2.md`) and in a recovery kit of version 2.
- **Each zero-knowledge vault** gets version-3 wraps beside its version-2 wraps ("dual-wrapped"), for every
  kind, every epoch and every team generation its members hold. Later, when an administrator or the vault
  asks for it and the preconditions hold, its version-2 wraps are retired (v3 design, section 16).
- **Each link token** gets a version-3 wrap from its owner, beside its version-2 copy in `token_enc`, which
  stays. Link tokens are the addresses of share links, note links and upload links, which belong to
  Standard vaults and notes; a zero-knowledge vault has none. The owner's task sets `token_enc` to NULL
  only while the administrator switch is on (section 5). A copy of the database made before then keeps
  the classical copy. A link token is a live address: the remedy for an old copy is to replace the link.

**Nobody's reach changes.** A member opens through version 3 exactly what they open through version 2: in
a direct vault, the epochs of their active rows; in a hierarchical vault, the epochs of the team
generations they hold (v3 design, section 3.2). The move never gives anyone an epoch they could not open
before, and never takes one away.

Not moved: file content and names (AES-256 is not what a quantum computer breaks), proof keys (sealed
under the data key), Standard vaults (sealed by the server, outside the zero-knowledge model), and old
files' data keys, which stay those of their epochs. Encrypting old files again under a new key is not part
of this release.

Every key operation runs in a person's browser. The server stores and checks structure; it never receives
a seed, a data key or a passphrase.

## 2. The tasks

The move is built as client tasks (`app/core/client_tasks.py`): each has a catalog entry, a browser
handler, a rule that says from the rows when it is done, and the guarantee that it keeps what it replaces
until it is done.

Each entry gives the task, its scope, when it runs, who runs it, and when it is done:

- `envelope.v2-upgrade` (a person): at unlock, once the person's gate allows, they chose the early path
  (section 4), or they had a hybrid key before; run by the person; done when their stored envelope is
  version 2.
- `key.create` (a person): at unlock, under the same condition, after the envelope task; run by the person;
  done when they have an `active` hybrid component.
- `kit.save` (a person): offered after `key.create`, and postponable; for a key holder whom the kit rule
  of a vault marked "at risk" names (section 3), the first thing asked at their next unlock; run by the
  person; done when their `active` component has `kit_acknowledged_at`.
- `wraps.v3-add` (a vault): when a key holder unlocks; run by a member who may manage the vault's keys and
  holds them, and for a team generation by such a member who holds that generation; done when every
  member with an `active` hybrid key has, for every epoch and generation they actively hold, a counted
  version-3 row sealed to their `active` component, and, for a member with an active name-index row, a
  `0x0232`; and every epoch's team data-key wrap is sealed to the hybrid component of its own generation.
  A row with an open failure report (v3 design, section 10.1) stays served but does not count here, so the
  task writes it again; a lapsed, closed or recorded report does not stop it counting.
- `links.v3-add` (a person): at unlock; run by the link's owner; done when every link they own that has a
  version-2 `token_enc` has a verified version-3 token wrap, and, while the switch is on, `token_enc` is
  NULL.
- `wraps.v3-verify` (a person): at unlock; run by the recipient, or for a team data-key wrap by any
  holder of its generation; done when every counted version-3 row that keeps a version-2 form (judged by
  its kind: a direct or team data-key row by its epoch, a team private-key row by its generation, a
  name-index row by its version), the person's `0x0232` included, has a verification that counts now (v3
  design, section 10.1).
- `wraps.v2-retire` (a vault): by the administrator switch or the vault's own action; run by the owner or a
  member who may manage the vault's keys and holds them; done when the vault is `protected`.

- **Authority.** Every write and report these tasks make carries the identity key proof, and every wrap
  write also the current-key proof (section 7). A temporary credential runs none of them.
- **Interruption.** Each step can be repeated: the unique key of `key_wraps` makes a second seal of the same
  row a no-op or a conflict the handler treats as done. A step carries the epoch and team generation it
  was made for, so a rotation in between refuses the stale step and the task resumes at the new epoch.
  Repeated failures move a task to the background with one alert, as for every client task.
- **Team keys.** `wraps.v3-add` does **no** team rotation: a rotation would leave every member added
  later without the files of the generations before it. The generation back-fill (v3 design, section 3.2)
  covers every generation with an epoch in the version-2 `team_key` entries, the current one included: in
  one request per generation, by a manager who holds it, it adds the generation's two `wrap` components,
  seals the generation's team private-key wrap to its active holders, and each of its epochs' team
  data-key wraps to its hybrid component. A later team rotation makes both components of the new
  generation.
- **Earlier epochs.** `wraps.v3-add` writes version-3 wraps of earlier epochs and generations under the
  rules of v3 design section 10.1; each counts only once its recipient has verified it.
- **People without a hybrid key** keep their version-2 wraps. They hold back their vaults' retirement, and
  the administrators' page lists them with their last sign-in. Nobody is removed from a vault by the move.

## 3. The states of a vault

A vault's state is computed from its rows at every start and after every key write; a stored value is a
cache that the rows overrule.

| State | Meaning |
|---|---|
| `classical` | no version-3 wrap yet |
| `moving` | some version-3 wraps, not yet every member, kind, epoch and generation, or not yet verified |
| `moving: on legal hold` | as `moving`, and a legal hold refuses its retirement |
| `ready` | every precondition of retirement holds (v3 design, section 16.1) |
| `retiring` | rotated forward to a version-3-only epoch; version-2 forms not yet removed |
| `retiring: on legal hold` | as `retiring`, and a legal hold was placed between the two transactions |
| `protected` | the four conditions of v3 design section 16.2 hold |
| `not protected: an older release changed its key` | was `protected`; a classical epoch was written since (6) |

`retiring` has one exit: the second transaction of v3 design section 16.2. There is no way back to
`moving`. A vault in `retiring: on legal hold` stays there until the hold ends and the transaction runs.

Two marks are shown beside a state:

- **pending**, on a member: one with an active key row at the current epoch but no counted wrap, because
  they have no `active` hybrid component. They open nothing of a vault whose current epoch is version-3
  only. Rotations keep writing their rows without a wrap, and once they have a new component a re-grant
  covers every epoch of those rows (v3 design, sections 10.1 and 16.2);
- **at risk: no saved recovery kit**, on a vault without version-2 wraps where some epoch or generation no
  longer has the kit the kit rule asks for: an active holder who may manage the vault, or, where no manager
  holds it, any holder, with an acknowledged kit for their `active` component (v3 design, section 16.1).
  The remaining key holders and the administrators see it, and `kit.save` runs first at the next unlock of
  the holders the rule names.

A `moving` vault shows what it waits for: a member without a hybrid key, an unverified row, a team row
"waiting for another key holder to check" (section 7.1), no key holder with a saved recovery kit, a legal
hold. Nothing it waits for is a dead end: its version-2 forms simply stay. A `protected` vault shows when
its clean-up pass ran, or "protected; copies not clean yet: <reason>" until it has (section 9).

`protected` is the only state in which the vault is described as protected against a stored copy. A
dual-wrapped vault is never described so: its version-2 wraps open every file through P-384 alone.

## 4. When a person moves: the gate

A person's envelope moves to version 2 one way: from then on, a client that does not read version 2
cannot unlock their key. The desktop preview does not read it. So a person moves only when the server has
seen that the clients they use can:

- from the upgrade, under every `CRYPTO_REWRAP` mode, the server records every fetch of the person's
  private-key envelope by any client that can fetch it (a web session or a token), with whether it carried
  `X-DV-Crypto` listing `0x0503` (v3 design, section 10.2). Each record keeps the kind of client, the name
  it gives in its requests and its last fetch. A session opened before the upgrade counts once it fetches;
- a person moves when their first recorded fetch is at least 30 days old and no fetch of the last 30 days
  lacked the header. A client that was signed out still counts until 30 days after its last fetch;
- the gate is for a person's **first** hybrid key. A person who has had one gets the replacement, and a
  version-2 envelope, at their next unlock. A fetch refused because the envelope is version 2 is recorded
  but does not count;
- **early, by choice:** a person whose recorded fetches all sent the header may move at once by
  confirming in their own settings that they use only the web app. The page states the consequence: "The
  DockVault desktop preview will not unlock your vaults until its next version. The web app keeps working.
  Nothing is lost." It is off until the person chooses it. The choice is made while unlocked, carries the
  identity key proof (section 7) and is audited. It is never offered to someone with a recorded fetch
  without the header, under `CRYPTO_REWRAP=off`, or under `admin-run` before an administrator has started
  the run;
- after the move, a fetch without the header gets the refusal `zk-envelope-client-too-old` (428), which
  names the cause and the fix ("Reload the page. In DockVault Desktop, use the web app until the app is
  updated."), not a failure.

Until then the administrators' page lists the person as "waiting: 30 days of use" or "uses an app that
cannot hold a post-quantum key yet". The person and the administrators see which client it is, its last
fetch and the date the wait ends, with "sign it out".

## 5. The switches

- `CRYPTO_REWRAP`: `off`, `on-unlock` (the default) or `admin-run`. `off` starts nothing new: no move
  task, no first version-2 envelope, no first hybrid key and no early choice, so on a deployment that has
  none yet the first data marker is never written. `on-unlock` runs the add tasks at unlock. `admin-run`
  runs them only when an administrator starts them, and offers the early path only after that.

  `off` and `admin-run` stop the move's tasks, first conversions and the early choice. A person whose
  envelope is version 2 already is converted: the envelope wait says so under every setting, and their
  passphrase change or restore goes through, as does that of a person who was given a hybrid key number
  (envelope design, section 9). They never stop a version-3 write to a vault whose current epoch is
  version-3 only: its uploads' key changes, shares, rotations, re-grants, the earlier-files grant, and a
  member's replacement key and envelope. `status` counts such vaults. `off` holds in both directions: a new
  wrap of a vault that is not version-3 only stays version 2 (no version-3 wrap is written there), and a
  vault whose current epoch is version-3 only writes version 3 only. The envelope wait's `waiting` and `off`
  are the one word for "this server makes no new keys now": the page writes no first version-2 envelope
  unless the state is `ready`, and after a refusal for that cause it does not send the write again until the
  person signs in again.
- `CRYPTO_REQUIRE_PQ_WRAPS`: false (the default) or true. The administration page can turn it on, never
  off, behind a step-up, and `SETTINGS_LOCKED_KEYS` can lock it. Once on:
  - new zero-knowledge vaults are created version-3 only (`v3_only_epoch` set, the second data marker
    brought up to date in that transaction); creating one needs the creator's `active` hybrid key and a
    kit acknowledgement for it;
  - `CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS` is implied;
  - `wraps.v2-retire` runs for every vault whose preconditions hold;
  - `links.v3-add` sets `token_enc` to NULL once the version-3 copy is verified.

  Its confirmation says who loses what, with live counts ("N of M people have a post-quantum key; the
  others can from about <date>"), and names the way back: `CRYPTO_REQUIRE_PQ_WRAPS=false` in `.env`, with
  the key added to `SETTINGS_LOCKED_KEYS`. It also says, as the public page does: "People you add to a
  vault after it is protected can open the files added from then on. Whoever shares an ordinary vault can
  also let them open the older files (section 7.2). A vault in Team mode keeps its older files open to
  them, unless its team key had to change."
- The vault's own action, "Require post-quantum key wraps for this vault", for the roles the deployment
  allows (`CRYPTO_PQ_VAULT_OPT_IN`), while the switch is off.

Retirement is off by default and runs only by the switch or the vault's own action. `CRYPTO_REWRAP=off`
with the switch on is refused at start, naming both. The switch with `CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS`
left false is not a contradiction: the switch implies it.

**Settings refused from this release on.** One list, used word for word wherever these settings are
named (the upgrade edge of section 6, the release notes, the public page):

> `CRYPTO_ALLOWED_SUITES` that leaves out a suite the vault writes by preference, or names one it may not
> write; `CRYPTO_PREFERRED_WRAP_SUITE` other than `p384-v2`; `CRYPTO_MIN_WRAP_SUITE=mlkem1024-p384-v3`;
> `CRYPTO_REQUIRED_KEY_SUITES` that names the hybrid key or leaves out `dv-key-p384`;
> `CRYPTO_ENVELOPE_KDF_COST` below 600000.

The start check names each such line, so `dockvault.py update` stops before it changes the running
deployment, and names the line.

`CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS=true`, alone, means that a new zero-knowledge vault is created
dual-wrapped, and that creating one needs the creator's `active` hybrid key. Its label on the
administration page and its entry in `.env.example` say exactly that.

**Lowering the switch in `.env`** after vaults are protected leaves them protected (no release from this
one writes a version-2 form to a vault whose current epoch is version-3 only); new vaults are dual-wrapped
again, and the start log and `dockvault.py status` say so. A switch raised on the administration page is a
stored value, which `.env` does not lower unless the key is in `SETTINGS_LOCKED_KEYS`.

## 6. Rollback

Three data markers (v3 design, sections 13 and 16.3) tell an older image what it would meet. Each is a
derived row in the shape of `app/core/rollback_markers.py`, brought up to date in the transaction that
writes what it is about:

- `older-releases-refuse-pq-wraps` holds while any version-2 envelope or hybrid component exists, and ends
  when none does;
- `older-releases-refuse-version-3-wraps` holds while any `key_wraps` row exists, and ends when none does. It
  asks for a version above every release that serves no version-3 wrap (0.43.0: no release up to 0.42 serves one);
- `older-releases-refuse-pq-only-vaults` holds while any zero-knowledge vault has `v3_only_epoch` equal to
  its `dek_version`, or still uses a data-key epoch that has no version-2 wrap left (for a file's content, a
  folder's name, the vault's own name or what a legal hold kept), and ends when no vault does (v3 design,
  16.3).

- **While the first holds**, an older image refuses to start unless `ALLOW_START_ON_NEWER_DATA=true`. With
  it, every dual-wrapped vault opens through its version-2 wraps. It cannot change the passphrase of a
  person whose envelope is version 2 or save their kit, and its restore from a kit overwrites that envelope
  without the hybrid seed. The first marker's text says: do not restore anyone from a recovery kit under the
  escape.
- **While the third holds**, some vaults hold only version-3 wraps. An older image started under the
  escape cannot open them: it shows them as held, and its page refuses an upload, since it is served no
  version-2 wrap of the current epoch. Its server does not: 0.40.0 takes an upload at the version-3-only
  epoch from a program that brings a data key of its own, which no member's wrap opens. Its owner key reset
  can write a classical epoch to them.

**The upgrade edge.** In `docs/upgrade-matrix.json` the edge into the release that ships this is
`"reversible": true` with `"requires_backup": true`, and carries three conditions named as the three markers.
Each has a `detect` over `data_requirements` and `blocks_rollback: true`, so a rollback is refused while
its marker holds unless it is forced. `"reversible": false` is not used: it has no way to force. The first
condition's `summary` also carries the check to make before upgrading: section 5's list of settings
refused from this release on, word for word; the change of the `CRYPTO_REWRAP` default; and the early path
of section 4. The installed older `dockvault.py` prints each condition's `summary` and `detect`, so that is
where an operator reads them.

`dockvault.py update` refuses a rollback past any of them unless forced (`--force-downgrade`), and names
the reason. The only clean rollback is from a backup taken before the upgrade.

When the newer release starts again, it reconciles (v3 design, section 13):

- a classical epoch puts the vault in `not protected: an older release changed its key` until it is
  rotated version-3 only and retired again;
- a person whose seed was lost to an older restore keeps their component `active`: nothing retires it on
  a report. The page offers the restore from their recovery kit of version 2, which writes the seed back.
  Without that kit, the person may retire the component only by their own envelope write naming it, after
  the page has named the vaults it would lose in whole or in part (any epoch or generation that no other
  active holder who may manage the vault holds) and they have confirmed by typing;
- members shared by the older image are picked up by `wraps.v3-add`.

## 7. Who may write what, and what else reads the version-2 records

### 7.1 Who may write what

Every new write or report that changes keys, or what counts toward retirement, carries the person's
identity key proof (`docs/design/vault-zk-key-proof-v1.md`, section 14). A temporary credential is refused
on each before the rate budget is charged. Below, a manager is a member who may manage the vault's keys.
A wrap write is operation `0x09`: identity and current key, the roles of a share, with the request body
bound; it has its own operation, so a challenge issued for a share never serves it:

| Write or report | Who | Proof |
|---|---|---|
| a hybrid key's registration and proof of possession | the person | operation `0x07` |
| the kit acknowledgement | the person | operation `0x08`, an account statement |
| the early choice of section 4 | the person | operation `0x08`, an account statement |
| a wrap of an earlier epoch (back-fill) | a manager who holds that epoch | operation `0x09`, a wrap write |
| a generation back-fill | a manager who holds that generation | operation `0x09`, a wrap write |
| a re-grant after protection | a manager who holds the vault's keys | operation `0x09`, a wrap write |
| a report on rows sealed to the reporter's own component | the recipient | operation `0x08`, naming vault and rows |
| a report on a team data-key wrap | any active holder of its generation | operation `0x08`, naming vault and rows |
| a link token's version-3 wrap | the link's owner, sealed to their own component | operation `0x08`, `link-wrap` |
| a report on a link token's wrap | the link's owner | operation `0x08`, `verified-link` |
| retirement | the owner or a manager who holds the vault's keys | the rotation's key proof |
| retiring one's own component in an envelope write | the person | operation `0x0A`, `envelope_retire` |
| a share into a vault whose current epoch is version-3 only | a manager who holds it | operation `0x09` |

A re-grant gives a member's new component exactly what they held, and nothing more. A person's component
is retired only by their own envelope write naming it, or by their erasure, never by a report. Wrap
writes stay with managers. A verification report writes nothing, so any member makes it as an account
statement, which needs no current-key proof (key-proof design, section 14.3); a manager reports the same
way, never under a wrap write. It binds the vault id, and for each row its id, its
epoch and the SHA-256 of its wrap, so a report cannot be reused for a row written in its place; every row
it names must be a row of that vault.

**Team rows need a second holder.** As in v3 design section 10.1: a team data-key wrap counts as verified
only when a holder of its generation other than its writer verified it, or when its writer, who is the
generation's only holder, verified it; a generation's two components count as confirmed only when a
holder other than the back-fill's writer verified their own team private-key wrap, or the writer, who is
the only holder, verified their own; and a team private-key wrap counts once its recipient verified it,
and only beside its generation's confirmed components. Holders and verifiers are read from the rows now,
under the vault's lock, at each check that asks whether a row counts, never remembered from the report: a
second holder who exists by then ends the only-holder exception. The
verifier must hold the generation both when they report and when the row is counted; a report by someone
removed since does not count while they are out, and counts again once they are added again. Until then the
vault stays `moving`, and its settings say "waiting for another key holder to check".

### 7.2 People added after protection: the earlier-files grant

A share gives the current epoch only. On an ordinary (direct) vault that retirement rotated, a person added
afterwards would therefore not open the files under earlier epochs, as after any key change today; and the
switch rotates every vault it retires. So the share offers the older files too, as the sharer's explicit,
audited choice. The upgrade itself changes nobody's reach.

1. **One question.** When a manager shares a direct vault whose current epoch is version-3 only
   (condition (3) of v3 design section 16.2) and that has earlier epochs the manager holds, the share
   dialog asks "Which files can they open?", with radio choices whose dates are filled in:
   - "Files added since <start of the earlier key>": the epoch that was current when retirement rotated,
     and the ones after it. Preselected only while `vaults.dek_version` equals `vaults.retirement_epoch`.
     It gives what a share gave the day before the switch, not more;
   - "Only files added since <date of the current key>": preselected otherwise, because people rotate a
     key to shut someone out;
   - "All files you can open": every earlier epoch the manager holds.

   Only the choices the manager's own rows cover are offered, and there is no question when there is one
   answer. A vault whose current epoch is not version-3 only keeps today's share.
2. **What the dates mean.** A file carries the epoch it was uploaded under, and a file overwritten under
   the same name is a new upload under the current key, so the help text says "files added or replaced
   since". Folder names and the vault's name keep the epoch they were sealed under: with a later-only
   choice, older folder names stay unreadable to the person, as after any key change today, and the help
   text says so.
3. **Rows, not only wraps.** A version-3 row counts only beside an active version-2 table row (v3 design,
   section 3.3). So the grant writes the person's active `vault_member_keys` rows at the epochs chosen,
   with NULL version-2 columns, and the `0x0204` wraps sealed to their `active` hybrid component. A share
   of such a vault needs the person's active hybrid key (v3 design, section 16.2) and writes the current
   epoch's version-3 row alone; the grant follows as a write of its own that names earlier epochs only, to
   a member who holds the current epoch's row. When the share succeeds and the grant fails, the person is
   told that the new member cannot open the earlier files yet, with a button to try again. A member who
   holds that row but has no `active` component (their component was retired by a restore from an older
   kit) is pending: the grant writes the rows only.
4. **Pending, audited.** The audit event names the epochs granted and the epoch of the grant. The re-grant
   that later gives a pending person their wraps is limited to exactly those epochs, and to the epochs
   from the grant's own epoch on that they hold; a person removed before it gets nothing, because the
   removal switched the rows off.
5. **Authority.** Operation `0x09`, a wrap write with the roles of a share; never for a temporary
   credential; the manager must hold each epoch given; the person verifies each row (operation `0x08`).

A vault in Team mode (hierarchical) needs none of this: the add task rotates no team key (section 2), so a
new member gets the current generation, which opens every epoch of that generation. After a team rotation
owed to a removal, today's rule stays.

### 7.3 What else reads the version-2 records

Every server reader of the version-2 key columns is taught the version-3 rows in the same release. Each
counts only rows sealed to the recipient's `active` component, or for a team data-key wrap to the
component of the epoch's generation, and only beside the recipient's active version-2 table row at the
same epoch or generation, or their active name-index row (v3 design, section 3.3):

- **Temporary credentials.** A member holds a current key of a vault if they have an `active` hybrid
  component and a counted version-3 row at the current epoch (direct: `0x0204`; hierarchical: `0x0223` at
  the current epoch's team generation), or the version-2 columns as before. Without this, every temporary
  credential on a protected vault would fail closed.
- **Access listings** count a counted team data-key wrap of `0x0213` at an epoch as access, for a member
  with an active team private-key row at the epoch's generation.
- **Serving.** Counted version-3 rows go to a client that sends the header; without it, a vault whose
  current epoch is version-3 only gets a named refusal (v3 design, section 10.2).
- **Shares, rotations and retiring an epoch** refuse version-2 writes while the current epoch is version-3
  only, write `0x0213` where a hierarchical rotation appended to `vaults.team_key` in a version-3-only
  rotation, and delete the version-3 rows of an epoch they retire.
- **Retiring old epochs, and the start's purge,** use two floors, each on its own kind (v3 design, section
  3.3). The data floor is the lowest data-key epoch still in use, capped at the current epoch, and applies
  to direct and team data-key rows only. The team floor is the lowest generation that a surviving `0x0213`
  row or `team_key` entry belongs to, and applies to team private-key rows, `0x0223` rows and team
  components; it is never the current generation merely because `team_key` is NULL. Index and link rows
  have no floor. A vault under a legal hold is skipped, and where a floor cannot be computed nothing is
  deleted. Team private-key rows that an older image's retirement of old epochs deleted on a protected
  vault are made again from the `0x0223` rows (v3 design, section 13).
- **Switching a person's key rows off** (a removal, a rotation that removes them, a deactivation) deletes
  their version-3 rows in the same transaction.
- **The crypto inventory** counts version-3 rows by suite id beside the version-2 values.

## 8. Erasure

Erasing a person deletes their hybrid key components and every `key_wraps` row whose recipient they are,
with the rest of their records. A vault's team key components are the vault's, and go with the vault. The
kit acknowledgement is a column of the component, so it goes with it; the kit itself was never stored.
The foreign keys of the new tables cascade (v3 design, section 3.3), so an older image that deletes an
account leaves no row behind; a row's writer and verifier are set to NULL, and the row stays. A removed
member's version-3 rows are deleted with the removal; `ZK_ORPHAN_GRACE_SECONDS` applies only to the sweep
of orphan rows an older image leaves.

## 9. Limits

- Signed key bundles are not part of this: a server that serves another key is an active attacker, as it
  is for version 2. The claim is against recording now and opening later.
- Old files keep their epochs' data keys. A copy of the database taken before retirement keeps the
  version-2 wraps of every epoch up to then, and with them those files.
- **Copies taken after protection.** Retirement sets values to NULL, and the database keeps old row
  versions in its table pages, its statistics and its write-ahead log until they are rewritten. After
  retirement's commit, at most once an hour for the deployment and one at a time (an advisory lock), a
  clean-up pass (v3 design, section 16.4):
  1. checks the free disk space first;
  2. checks that no client backend (`backend_xid`, `backend_xmin`), prepared transaction or replication
     slot is older than the retirement, waiting a bounded time; if one stays open it gives up for that
     round with "not cleaned: a transaction has been open since <time>", tries again at the next pass,
     and never ends another session;
  3. runs `ANALYZE` on each cleaned table, and deletes the statistics rows of a table that is now empty;
  4. runs `VACUUM FULL` on the cleaned tables, one at a time with `lock_timeout` 2 seconds (what fails is
     tried at the next pass), then on `pg_statistic`;
  5. runs `pg_switch_wal()`, then `CHECKPOINT`;
  6. runs rounds of a small write, `pg_switch_wal()` and `CHECKPOINT`: as many as the segments
     `pg_ls_waldir()` lists after the current one, plus one (where it cannot be read: `min_wal_size`
     divided by the segment size, plus one), until each of those segments is overwritten or gone; spread
     out and capped, a pass that reaches the cap carrying on at the next pass;
  7. where the role may read the files, searches the write-ahead log segments and the tables' files, with
     `pg_statistic`'s, each with its TOAST table, for the exact bytes of each value set to NULL, held in
     memory only while the pass runs, and says "checked" only if none is found; it never stores the
     values. After a restart between retirement and the pass, or where the files cannot be read, it says "rounds only";
  8. records the time last, and only if every step succeeded: "copies of the database files are clean
     from <time>", with "checked" or "rounds only".

  Until then the vault, the administrators' page and `status` say "protected; copies not clean yet:
  <reason>" (open transfers; missing rights, with the rights named, or the dump-and-restore alternative
  of `.github/SECURITY.md`; disk space; a failed `VACUUM FULL`), with a warning after a day. With
  `archive_mode` on, or a replication slot holding write-ahead log, the status says that old segments
  live on elsewhere. `note_public_links`, `public_links` and `receivers` are cleaned too, after links have
  moved, with their own date. The page says: "On a database of your own, the clean-up may need rights that
  its administrator gives." No database setting is changed.

  The claim covers a copy of the database files taken after the time recorded. A disk or virtual machine
  snapshot, or an archive of the write-ahead log, taken around the time of protection counts as a copy
  from before it, and so does a backup made before the pass.
- The browser holds the hybrid seed as bytes while unlocked (v3 design, section 2.2).
- Link tokens move with their owner, not with a vault; a vault's state does not wait for its links. Their
  classical copy stays until the switch is on (section 1).
