# Moving zero-knowledge vaults to post-quantum key wraps

Status: **design only.** No build runs anything this document describes. It is the companion of
`docs/design/vault-zk-hybrid-wrap-v3.md` ("the v3 design"), which defines the formats, the records, the
proof of possession and retirement. This document says how a deployment moves existing people and vaults
to them: the tasks, the states a vault goes through, the switches, and what a rollback does.

## 1. What moves, and what does not

- **Each person** gets a hybrid key (v3 design, section 2), whose 32-byte seed is kept in their private-key
  envelope of version 2 (`docs/design/vault-private-key-envelope-v2.md`) and in a recovery kit of version 2.
- **Each zero-knowledge vault** gets version-3 wraps beside its version-2 wraps ("dual-wrapped"), for every
  kind and every epoch it keeps. Later, when an administrator or the vault asks for it and the
  preconditions hold, its version-2 wraps are retired (v3 design, section 16).
- **Each link token** gets a version-3 wrap from its owner, who then removes the version-2 one.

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

- `envelope.v2-upgrade` (a person): at unlock, once the person's gate allows (section 4); run by the person;
  done when their stored envelope is version 2.
- `key.create` (a person): at unlock, after the envelope task; run by the person; done when they have an
  `active` hybrid component.
- `kit.save` (a person): offered after `key.create`, and postponable; run by the person; done when their
  `active` component has `kit_acknowledged_at`.
- `wraps.v3-add` (a vault): when a key holder unlocks; run by a member who may manage the vault's keys; done
  when every member with an `active` hybrid key has a version-3 row of every kind and epoch the vault keeps.
- `links.v3-add` (a person): at unlock; run by the link's owner; done when every link they own has a
  verified version-3 token wrap and no version-2 one.
- `wraps.v3-verify` (a person): at unlock; run by the recipient, or for a team data-key wrap by a key
  holder; done when every version-3 row to them has `verified_at`.
- `wraps.v2-retire` (a vault): by the administrator switch or the vault's own action; run by a member who
  may manage the vault's keys; done when the vault is `protected`.

- **Interruption.** Each step can be repeated: the unique key of `key_wraps` makes a second seal of the same
  row a no-op or a conflict the handler treats as done. A step carries the epoch and team generation it
  was made for, so a rotation in between refuses the stale step and the task resumes at the new epoch.
  Repeated failures move a task to the background with one alert, as for every client task.
- **Team keys.** A hierarchical vault gets its hybrid team key through one team rotation that makes two
  `wrap` components of the new generation (v3 design, section 3.2). Then `wraps.v3-add` seals the team
  private-key wrap to each member with a hybrid key, and a team data-key wrap for every data-key epoch.
- **Earlier epochs.** `wraps.v3-add` writes version-3 wraps of earlier epochs under the rules of v3 design
  section 10.1; each counts only once its recipient has verified it.
- **People without a hybrid key** keep their version-2 wraps. They hold back their vaults' retirement, and
  the administrators' page lists them with their last sign-in. Nobody is removed from a vault by the move.

## 3. The states of a vault

A vault's state is computed from its rows at every start and after every key write; a stored value is a
cache that the rows overrule.

| State | Meaning |
|---|---|
| `classical` | no version-3 wrap yet |
| `moving` | some version-3 wraps, not yet every member and kind |
| `moving: on legal hold` | as `moving`, and a legal hold refuses its retirement |
| `ready` | every precondition of retirement holds (v3 design, section 16.1) |
| `retiring` | rotated forward to a version-3-only epoch; version-2 forms not yet removed |
| `protected` | v3 design section 16.2's conditions hold |
| `not protected: an older release changed its key` | was `protected`; a classical epoch was written since (6) |

`protected` is the only state in which the vault is described as protected against a stored copy. A
dual-wrapped vault is never described so: its version-2 wraps open every file through P-384 alone.

## 4. When a person moves: the gate

A person's envelope moves to version 2 one way: from then on, a client that does not read version 2
cannot unlock their key. The desktop preview does not read it. So a person moves only when the server has
seen that the clients they use can:

- the server records, for each interactive web session created after the upgrade, whether its requests
  carried `X-DV-Crypto` listing `0x0503` (v3 design, section 10.2);
- a person moves when their first such session is at least 30 days old and none of their sessions of the
  last 30 days lacked the header. Sessions from before the upgrade, API tokens and SFTP do not count;
- **early, by choice:** a person whose recorded sessions all sent the header may move at once by
  confirming in their own settings that they use only the web app. The page states the consequence: "The
  DockVault desktop preview will not unlock your vaults until its next version. The web app keeps working.
  Nothing is lost." It is off until the person chooses it, never offered to someone with a recorded session
  without the header, and audited;
- after the move, a session without the header gets a refusal that names the cause and the fix (use the
  web app, or update the app), not a failure.

Until then the administrators' page lists the person as "waiting: 30 days of sessions" or "uses an app that
cannot hold a post-quantum key yet".

## 5. The switches

- `CRYPTO_REWRAP`: `off`, `on-unlock` (the default) or `admin-run`. `off` writes nothing new: no version-2
  envelope, no hybrid key, no version-3 wrap. `on-unlock` runs the add tasks at unlock. `admin-run` runs
  them only when an administrator starts them.
- `CRYPTO_REQUIRE_PQ_WRAPS`: false (the default) or true. It retires the version-2 wraps of every vault whose
  preconditions hold, and creates new zero-knowledge vaults version-3 only. The administration page can turn
  it on, never off; its confirmation says who loses what.
- The vault's own action, "Require post-quantum key wraps for this vault", for the roles the deployment
  allows, while the switch is off.

Retirement is off by default and runs only by the switch or the vault's own action. `CRYPTO_REWRAP=off`
with the switch on is refused at start. Lowering the switch in `.env` after vaults are protected leaves
them protected (no release from this one writes a version-2 form to a protected vault); new vaults are
dual-wrapped again, and the start log and `dockvault.py status` say so.

## 6. Rollback

Two data markers (v3 design, sections 13 and 16.3) tell an older image what it would meet:

- **After the first marker**, an older image refuses to start unless `ALLOW_START_ON_NEWER_DATA=true`. With
  it, every dual-wrapped vault opens through its version-2 wraps. It cannot change the passphrase of a
  person whose envelope is version 2 or save their kit, and its restore from a kit overwrites that envelope
  without the hybrid seed. The first marker's text says: do not restore anyone from a recovery kit under the
  escape.
- **After the second marker**, some vaults hold only version-3 wraps. An older image started under the
  escape cannot open them, and its owner key reset can write a classical epoch to them.

When the newer release starts again, it reconciles (v3 design, section 13): a classical epoch puts the vault
in `not protected: an older release changed its key` until it is retired again; a person whose seed was
lost to an older restore gets a new hybrid key, and their earlier component is retired; members shared by
the older image are picked up by `wraps.v3-add`.

`dockvault.py update` refuses a rollback past either marker unless forced, and names the reason. The only
clean rollback is from a backup taken before the upgrade.

## 7. What else reads the version-2 records

Every server reader of the version-2 key columns is taught the version-3 rows in the same release:

- **Temporary credentials.** A member holds a current key of a vault if they have an `active` hybrid
  component and a version-3 row of the right kind at the current epoch (direct: `0x0204`; hierarchical:
  `0x0223` at the current team generation), or the version-2 columns as before. Without this, every
  temporary credential on a protected vault would fail closed.
- **Access listings** count a team data-key wrap of `0x0213` at the current epoch as access.
- **Shares, rotations and retiring an epoch** refuse version-2 writes on a `retiring` or `protected` vault,
  write `0x0213` where a hierarchical rotation appended to `vaults.team_key`, and delete the version-3 rows
  of an epoch they retire.
- **The crypto inventory** counts version-3 rows by suite id beside the version-2 values.

## 8. Erasure

Erasing a person deletes their hybrid key components and every `key_wraps` row whose recipient they are,
with the rest of their records. A vault's team key components are the vault's, and go with the vault. The
kit acknowledgement is a column of the component, so it goes with it; the kit itself was never stored.

## 9. Limits

- Signed key bundles are not part of this: a server that serves another key is an active attacker, as it
  is for version 2. The claim is against recording now and opening later.
- Old files keep their epochs' data keys. A copy of the database taken before retirement keeps the
  version-2 wraps of every epoch up to then, and with them those files.
- The browser holds the hybrid seed as bytes while unlocked (v3 design, section 2.2).
- Link tokens move with their owner, not with a vault; a vault's state does not wait for its links.
