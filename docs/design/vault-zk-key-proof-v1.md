# Proof of key for zero-knowledge key changes, version 1

Status: **shipped in 0.33.2**. The transcript, the MACs, the header, the stored material and the refusal
contract below are fixed; both implementations reproduce the frozen vectors in
`tests/fixtures/crypto/zk-key-proof-v1/`. Where this document and the code differ, that is a bug in one of
them. The server's side is `app/services/zk_key_proof.py` and the routes in `app/api/ecc_router.py`; the
browser's side is `static/js/ecc_crypto.js` (the cryptography) and `static/js/app.js` (the requests); the
test suite's reference implementation is `tests/zk_key_proof_reference.py`.

0.34.0 adds what members' browsers check with the stored material (§11), who is told about key events (§12), and
two measures against guessing the passphrase (§13). None of them changes the protocol above.

Advisory: `zero-knowledge-key-changed-through-a-taken-over-account`, in `docs/upgrade-matrix.json`.

---

## 1. The problem

Four requests hand out or fix zero-knowledge key material:

| Request | What it does |
|---|---|
| `POST /ecc/vaults/{id}/rekey` | rotates the vault to a new key (a new DEK epoch) |
| `POST /ecc/vaults/{id}/members` | gives a member a copy of the vault's current key |
| `PUT /ecc/vaults/{id}/index-key` | sets the name-index key every member then uses |
| `POST /vaults` with `type: zero_knowledge` | creates a vault under a key the client supplies |

Before 0.33.2 each was checked against the **account**, not against the **keys** the person holds. A
rotation needed no old key at all: the browser minted a new DEK and wrapped it to each remaining member's
*public* key. A share re-wrapped "the current key" for someone else, and the server could not tell a real key
from a chosen one. Creating a vault needed only the owner's public key.

So whoever could act as the account of someone who holds a vault's key could rotate the vault to a key of
their choosing, replace a member's copy of the key, set a name-index key they know, or create a vault in
that person's name under a key they know. Acting as an account needs only its sign-in: an administrator who
set the person's password, made them a reset link, reset their second factor or changed their email
address could do it, and so could anyone holding a stolen session. Files uploaded after such a change were
readable to that person; files uploaded before were not; members noticed nothing.

The server never holds a zero-knowledge key, so it cannot check a key by looking at it. What it can check is
a **proof**: a MAC the browser computes with the keys it holds, over a one-time challenge and over the exact
request, which only a holder of those keys can produce.

---

## 2. Threat model

This sits inside the zero-knowledge boundary as it was: the server cannot read zero-knowledge content, and a
host operator who serves the JavaScript can still attack a browser client. It does not move that boundary; it
closes a hole inside it.

### 2.1 Who it is about

| Adversary | Has | Lacks | Outcome |
|---|---|---|---|
| **A session without the key**: an administrator who set or reset the person's password, reset their second factor or changed their email, or anyone with a stolen session | a session as the person; perhaps captured requests (a shared HAR file, a proxy that logs) | the person's zero-knowledge passphrase, identity private key and DEKs | every one of the four changes is refused, and so are setting up a key check and resetting the vault's key; nothing captured can be replayed |
| **Someone who knows the key without holding it**: a member removed without a rotation, a holder whose key rows were deactivated, a deleted member | the vault's DEK, perhaps its proof key, perhaps a session of a *different* holder | that holder's identity private key | refused, through any account |
| **An insider**: a manager who really holds the key and acts maliciously | everything a holder has | - | cannot make things worse than before; the owner can repair (§4.4) |
| **A database reader** (a backup, a read-only hole), alone or with a session | database rows | `.env`, live keys | cannot forge a proof: the one secret a proof is checked with is sealed with `ENCRYPTION_KEY` |
| **A downgrade**: an old client, a request without a proof, a rollback, the enforcement switch | - | - | fails safe; never silently lowers the requirement (§3.8, §9) |
| **A database writer** who is not the code | row writes | the JavaScript | server checks cannot stop it; from 0.34.0 members' clients (§11) see a key put in place at an epoch whose stored key check is left as it was (§3.5), and a rotation with a lineage tag that does not check out (§3.6); they cannot see an epoch written with no stored material at all, nor one whose row says the owner reset it |
| **A host operator** who serves the code | everything | - | out of reach in the browser, as before |

Out of scope: script injection on the vault's origin; a member whose passphrase is compromised (they *are* that
member); retroactive secrecy for content a removed member could already read.

### 2.2 Why the identity key is what a takeover lacks

- The zero-knowledge passphrase is separate from the sign-in password, is typed only into the browser and
  never reaches the server. The stored identity envelope is PBKDF2-SHA256 (600,000 iterations) and
  AES-256-GCM (see `vault-private-key-envelope-v1.md`). A password reset changes nothing about it.
- Once unlocked, the identity private key lives in memory as a non-extractable WebCrypto key and is dropped on
  idle lock, lock-all and sign-out. A stolen token carries no key.
- The registered public key cannot be replaced from a session: registration is first-write-wins and needs its
  own proof of possession; replacing the envelope needs a proof by the registered key
  (`vault-private-key-update-pop-v1.md`) and keeps the public key.

### 2.3 What this does not remove

- **A weak passphrase. This is the residual that bounds every zero-knowledge guarantee, this one included.** A
  session for the account can download the passphrase-encrypted envelope and guess the passphrase offline, at
  thousands of guesses a second on one GPU against PBKDF2-SHA256 at 600,000 iterations; a guessed passphrase
  makes the guesser that member, and every proof above then passes for them. From 0.34.0 a new passphrase must
  be at least 12 characters and not a common one, and for up to 14 days after an administrator changed the
  account's sign-in details the envelope goes only to a session that entered a code sent by email (§13).
  Neither helps against a weak passphrase set before 0.34.0 and never changed, a stolen session outside the
  hold, a hold switched off (`ZK_ENVELOPE_HOLD_DAYS=0`), someone who can read the person's email -- which
  includes an administrator who repoints the deployment's default sending profile at a relay of their own
  (§13.2) -- or whoever chose the password of an account they created: that records no change of its sign-in
  details, so the hold does not cover it while the person keeps that password (§13.2). Choose a long
  passphrase.
- **An account with no identity key yet.** Whoever registers first owns the account's identity. If someone
  signs in as a person before that person has registered a key, and an honest manager then shares a vault to
  that account, the key goes to the attacker's key. From 0.34.0 the person is told, in the app and by email,
  when a key is set up for their account, and the share dialog shows the security code of the recipient's key and flags
  a key set up within 14 days after an administrator changed that account's sign-in details, or while its
  password was one an administrator chose (§12); it does not stop the share.
- **An account that wrongly holds a current key row** (a bug, a database edit) passes the setup of a direct
  epoch that has no proof key yet (§4). Members' clients detect it with the key check (§3.5), and from 0.34.0
  the web app refuses to write under a key that fails it (§11); the owner repairs it with an owner reset (§4.4).
- **The switch set to false, or a rollback below 0.33.2,** accepts changes without a proof again (§3.8, §9).
- **History.** A vault whose key someone else chose before 0.33.2 keeps that key. Nothing can detect that after
  the fact: check the audit entries made after an administrator changed a member's sign-in details
  (`zk_vault_rekeyed`, `zk_member_key_granted`, and `vault_created` for a zero-knowledge vault made by that
  member's account), have a key holder rotate any vault with a change nobody recognises, and do not upload to a
  zero-knowledge vault its owner did not create. Setting a name-index key is recorded, as `zk_index_key_wrapped`,
  only from 0.33.0; before that it left no entry.

---

## 3. Design

### 3.1 Three proofs, one challenge

| Role | Private key the browser uses | Public key the server checks against |
|---|---|---|
| **identity** | the caller's identity private key | the account's registered public key |
| **current-key** | hierarchical vault: the team private key of the current team epoch; direct vault: the current DEK epoch's **proof private key**, opened with that DEK | hierarchical: the vault's team public key; direct: the epoch's proof public key |
| **new-key** | the private half of the public key the request installs | the public key in the request body |

Each role is an ECDH key confirmation against the same one-time server key, the construction that already
guards private-key replacement, in a domain of its own (§5.3). The server decides which roles a request needs
from the operation and the vault's state, never from the request (§5.5).

- **identity** is what a taken-over account lacks. It is required on every operation: a current-key proof
  alone could be made by someone who kept an old copy of the key, using another person's session.
- **current-key** makes the rule literal: only someone who holds the key in use may change it. It does not
  depend on the key rows being right, and it anchors the per-epoch material members check.
- **new-key** keeps an invariant: every public key the server stores as a verifier has a private half someone
  proved they hold. A buggy or hostile client cannot install a verifier nobody can answer.

### 3.2 Direct vaults: a proof keypair per epoch

A direct vault's members each hold the DEK wrapped to their own key; the server has nothing to check a DEK
against. So for each DEK epoch *n*, whoever establishes the epoch (the creator at *n* = 1, the rotator at
*n* + 1, or the manager who sets up an epoch made before 0.33.2) generates a fresh P-384 ECDH keypair `H_n`
and stores its public half as the epoch's verifier and its private half sealed under the epoch's DEK:

```
P_n      = SPKI PEM of H_n.public                                   the verifier
P_point  = the 97-byte uncompressed point of H_n.public
context  = vault_id (36 ASCII, lowercase) || 0x00 || u32be(n) || 0x00 || SHA-256(P_point)
header   = "DVZ2" 0x02 0x07 0x00 0x00                               version-2 family, purpose 0x07 "key proof key"
info     = "dockvault-zk-key-proof-key-v2" || 0x00 || context
aad      = header || context
K_seal   = HKDF-SHA256(raw DEK_n, V2 salt, info) -> AES-256-GCM key (refused for a DEK that is not AES-256-GCM)
           V2 salt is "dockvault-zk-envelope-v2-salt-01", the salt of every version-2 derivation
S_n      = header || nonce (12) || AES-256-GCM(K_seal, nonce, PKCS8(H_n.private), aad)
bounds   = 36..8192 bytes, as the team private-key wrap; a P-384 PKCS8 seals to about 225
```

- **Only DEK holders can open it.** `K_seal` comes from the 256-bit DEK.
- **The pair cannot be separated.** `SHA-256(P_point)` is in both `info` and `aad`, so `S_n` opens only with the
  `P_n` it was sealed for. After opening, the browser also compares the recovered key's public point with `P_n`
  and fails closed (`KEY_MISMATCH`): AES-GCM is not key-committing, and the comparison is what makes a successful
  open prove that the opener's DEK is the one the installer sealed with.
- **Least privilege.** The opened key is re-imported non-extractable, usable only for `deriveBits`.
- **Domain separation.** The label is distinct from every other DEK-derived label (content, resume MAC, the key
  check and lineage labels below, the name blind index), and every label ends in `0x00` before its context, so
  none is a prefix of another. Purpose byte `0x07` is registered in `vault-zk-envelope-v2.md`.
- **Nothing to guess offline.** `P_n` is a random public key and `S_n` is sealed under a key from a 256-bit DEK;
  neither involves the passphrase.

Not chosen: a hash of a DEK-derived value as the verifier (presenting it would put a bearer token in every
request body, which a captured request replays, and it binds neither the request nor the person); a keypair
derived from the DEK (WebCrypto cannot compute a public point from a scalar); ECDSA signatures (as strong, but a
second primitive and a different key type from the team key, where key confirmation lets one verifier shape
serve both modes).

### 3.3 Hierarchical vaults: the team key is the verifier

Every member who holds a hierarchical vault's current key holds the team private key of the current team epoch,
and the vault's team public key has been stored since creation. It is the verifier: no new material, nothing to
set up. From 0.33.2:

- the team public key is validated as a P-384 SPKI key at creation and at every team rotation;
- installing a new one needs the new-key proof;
- whether a rotation changes the team key is decided by comparing **points**, not PEM text. A re-encoded copy of
  the current key used to count as a new key: the team epoch advanced while the keypair stayed, and a member
  removed in that rotation kept the team private key. A team rotation that reinstalls the current point is now
  refused (400).

### 3.4 Storage

Two tables. No existing column changes, so an older release ignores them; their foreign keys are declared with
`ON DELETE` rules in the database, so the cascades still fire under an older release.

**`vault_key_proofs`**, one row per DEK epoch made from 0.33.2 on, in both modes:

| Column | Notes |
|---|---|
| `id` | UUID primary key |
| `vault_id` | references `vaults.id`, `ON DELETE CASCADE`; unique together with `dek_epoch` |
| `dek_epoch` | the epoch |
| `format` | the format of the stored material, 1 (§8) |
| `proof_public_key` | direct: `P_n`; NULL for hierarchical |
| `sealed_private_key` | direct: base64 of `S_n`; the server checks only its header and bounds |
| `dek_check` | direct: base64 of 32 bytes (§3.5) |
| `lineage_tag` | base64 of 32 bytes (§3.6); NULL at epoch 1, after a setup, and on an owner reset whose owner could not open the previous epoch |
| `source` | `create`, `rotate`, `bootstrap` or `owner_reset` |
| `created_by` | references `users.id`, `ON DELETE SET NULL` |
| `created_at` | |

- **Rows are immutable.** No route updates one; damaged material is repaired only through a new epoch (§4.4).
  A client can therefore treat any change to an epoch's material as tampering.
- A direct row carries all three direct columns, or the row is hierarchical and carries none (a database
  constraint).
- Rows are **deleted only** with their vault, and by `retire-version`, which prunes rows with
  `dek_epoch < min(retired floor, current epoch)`: the current epoch's row stays even if a file ever declared an
  epoch above the current one. The rows authorize key changes; nothing reads data with them, so they never hold
  the retire floor up.
- **No row** means the epoch was made before 0.33.2, while rolled back to an older release, or by a request
  without a proof while enforcement was off (§3.8).

**`zk_key_proof_challenges`**, a table of its own (a challenge for one protocol is unreachable from another's
verifier, not merely filtered out):

| Column | Notes |
|---|---|
| `id` | the challenge id |
| `user_id` | references `users.id`, `ON DELETE CASCADE`; bound at issuance |
| `vault_id` | bound at issuance; no foreign key, because a create names a vault that does not exist yet |
| `op` | `rekey`, `share`, `index_key`, `bootstrap`, `create` or `owner_reset` |
| `server_private_key_sealed` | the server's one-time private key, sealed with the deployment key |
| `nonce` | base64 of 32 bytes |
| `mode`, `dek_epoch`, `team_epoch` | the vault's state at issuance |
| `verifier_sha256` | SHA-256 of the current verifier's point at issuance, NULL when there is none |
| `created_at` | a challenge lives 300 seconds |

- **The server's one-time key is sealed.** ECDH is symmetric: anyone who reads a live, plaintext one-time key
  can compute the MAC the server expects for any public key. Sealed with the deployment key, a database read
  alone is not enough. It is opened with a strict decrypt that refuses anything this deployment did not seal, so
  a planted plaintext row never verifies.
- **Up to 32 live challenges per account.** A bulk share asks for one challenge per person, in parallel, so they
  must not evict one another. Issuing the 33rd deletes the oldest; issuance is serialized on the account's row
  and deletes the account's expired challenges, and the pruner's `key_proof_challenges` job deletes the rest
  once they have expired.

### 3.5 The key check (direct vaults)

The sealed proof key is released only to managers (§5.6). So that a plain member can also confirm the DEK they
were given, each direct row carries a key check:

```
kc_ctx    = vault_id (36) || 0x00 || u32be(n)
k_check   = HKDF-SHA256(raw DEK_n, V2 salt, "dockvault-zk-dek-check-v1" || 0x00 || kc_ctx), as an HMAC-SHA256 key
dek_check = HMAC-SHA256(k_check, "dockvault-zk-dek-check-v1" || 0x00 || kc_ctx)             32 bytes
```

A MAC under a 256-bit key over public data: useless offline. A member whose DEK does not reproduce it holds the
wrong key: a bad share, a wrap substituted by a key-holding manager, or a database edit. 0.33.2 writes the key
check at create, rotation and setup; from 0.34.0 the member's browser reads it on the write path (§11.1), and rows
are immutable, so a row written by 0.33.2 is complete when 0.34.0 reads it.

A hierarchical vault needs no key check: all members read the same team DEK wrap. A member who opens the team
private key of the current epoch can instead compare its public point with the vault's team public key
(`teamPrivateKeyMatchesPublic`).

### 3.6 The lineage tag (both modes)

A rotation from DEK epoch *p* to *p* + 1 carries a tag only a holder of DEK_p can compute:

```
k_line = HKDF-SHA256(raw DEK_p, V2 salt,
                     "dockvault-zk-key-lineage-v1" || 0x00 || vault_id (36) || 0x00 || u32be(p)), as an HMAC-SHA256 key
msg    = SHA-256( "dockvault-zk-key-lineage-v1" || 0x00 || vault_id || 0x00 || u32be(p) || 0x00 || u32be(p+1)
                  || 0x00 || mode (1 byte) || 0x00 || u32be(team epoch at p+1)
                  || 0x00 || SHA-256(point of the verifier at p+1: P_{p+1}, or the team public key at p+1)
                  || 0x00 || dek_check at p+1 (32 bytes; 32 zero bytes in hierarchical mode)
                  || 0x00 || SHA-256(base64-decoded team DEK wrap at p+1; 32 zero bytes in direct mode) )
lineage_tag = HMAC-SHA256(k_line, msg)
```

In hierarchical mode the team DEK wrap is what the tag binds, so it must be present and non-empty: the browser
refuses to compute a tag over no wrap (`INVALID_INPUT`), and a verification that cannot compute the tag answers
false.

A member who held DEK_p can verify the tag when they first load *p* + 1, then check their own DEK_{p+1} against
the key check (direct) or their team key against the team public key (hierarchical). Together that says "the
key I now hold was introduced by someone who held the one before". The server cannot forge it, so it can show a
database writer who rotated a vault by writing new wraps to members' public keys. An absent tag on a row that
should have one is not a pass. 0.33.2 writes the tag on every proven rotation (the server refuses a proven
rotation without one, except an owner reset); from 0.34.0 the member's browser verifies the current epoch's tag
when a vault is opened (§11.2).

### 3.7 Creation is covered too

`POST /vaults` for a zero-knowledge vault needs a proof with the identity and new-key roles (op `create`). The
new key is `P_1` for a direct vault (the body also carries `S_1` and the key check) or the team public key for a
hierarchical one. The challenge binds the vault id the client chose, so a proof made for one create cannot
create another vault. Every check happens **before** anything is created: a refused create leaves no vault.

This closes the vault a taken-over account could create "as" its victim, and gives every vault created from
0.33.2 on its first material from a proven creator. The cost is that creating a zero-knowledge vault now needs
the identity key unlocked, which the name-index key set right after creation needed anyway. A temporary
credential can therefore create a zero-knowledge vault only when its policy lets it unlock the account's
identity key; one allowed only to create vaults is refused, and nothing is created. (Before, such a credential
could create a vault it could not then open.)

### 3.8 The enforcement switch

`ZK_KEY_PROOF_ENFORCE` in `.env`, **default `true`**.

- **On:** a guarded request without a proof gets 428.
- **Off:** a request *without* a proof runs as before 0.33.2 and writes the audit entry `zk_key_proof_absent`. A
  request *with* a proof is still fully checked and refused if the proof fails. Material is stored only from a
  request whose proofs verified, so an unproven request never installs a verifier (an epoch it creates has no
  row and is set up later). Setting up a key check and an owner reset always need a proof.
- **Environment only.** It is not a settings-page key, and a settings save that names it is refused, so an
  application administrator cannot turn the defence off. The host operator can, but the host operator already
  controls the code.
- The web container says at startup when it is off.
- **Why a switch at all:** the only thing enforcement refuses is these changes from clients that predate the
  proof (stale browser tabs; a DockVault Desktop build whose built-in web app predates 0.33.2). An operator whose
  users depend on such a client can postpone enforcement without rolling back, which would reopen the hole *and*
  drop every other fix in the release. Off reopens the hole.

---

## 4. Setting up older epochs, and the owner reset

### 4.1 What needs setting up

- **Hierarchical vaults: nothing.** The team public key has been the verifier since creation.
- **Direct vaults:** every epoch with no `vault_key_proofs` row. Until it has one, a change that must prove the
  current key answers 428 `zk-key-proof-setup-required`, and the web app sets it up and retries.

### 4.2 Who may set it up

`PUT /ecc/vaults/{id}/key-proof` (op `bootstrap`) is one of the two operations that accept a proof without the
current-key role, since there is no verifier to prove against yet. It needs, checked under the vault's row lock:

- an interactive session (a temporary credential is refused before the rate budget is charged);
- a manager of the vault who holds an active key row at the current epoch;
- a direct vault whose current epoch has no row;
- the **identity** proof, and the **new-key** proof for the `P_n` it installs.

Any manager who holds the key may do it, not only the owner, so an absent owner cannot stall an urgent removal.

### 4.3 Why a taken-over account cannot use it or get there first

- A session without the key lacks the identity private key, so it can neither set up a check nor plant material
  before an honest manager does.
- Someone who knows the key through a *different* account lacks that account's identity key; through their own
  account they hold no current key row.
- Nothing can push a vault back to "no row": rows are immutable, deleted only below the current epoch or with the
  vault, and every epoch created by a proven request gets its row in the same transaction.
- Before its epoch is set up, a direct vault is still protected by the identity proof: "no row" means "no
  current-key proof yet", not "unprotected".

### 4.4 Owner reset

If an epoch's proof material is damaged (a client bug, a database edit, material planted by a malicious holder),
nobody can pass the current-key proof at that epoch. The owner is the vault's guaranteed key holder (every
rotation must re-wrap them), so the owner has a way out that does not need the current-key proof:

- `POST /ecc/vaults/{id}/rekey` with `"owner_reset": true`, on a challenge issued for op `owner_reset`;
- the caller is the vault's owner, holds an active key row at the current epoch (even a damaged one), uses an
  interactive session, and passes a **fixed step-up**: whenever the owner has a second factor enrolled, the reset
  needs it, whatever the administrator's step-up settings say. It is asked for before the challenge is consumed,
  so the retry after the prompt still finds it;
- proofs: identity and new-key; no current-key;
- it always creates a **new epoch with fresh material** (a new DEK and proof keypair; for a hierarchical vault a
  new team keypair and DEK). Existing rows are never replaced;
- the new row carries a lineage tag whenever the owner can still open the previous epoch's DEK; only when the
  owner cannot does it have `source = owner_reset` and no tag;
- recorded as `zk_owner_key_reset`, in the rotation's own transaction.

It is safe because it still needs the owner's identity private key. Sharing and the name-index key get no such
exception: only a rotation produces fresh material.

### 4.5 When setup runs

- **On demand:** a 428 `zk-key-proof-setup-required` makes the web app set the epoch up and retry once.
- **Races:** two setups at once: the lock and the unique constraint let one win; the other gets 409
  `zk-key-proof-exists` (the same material again from the same person gets 200 `"unchanged": true`, an
  idempotent retry). A setup racing a rotation fails the state pin (409) and sets up the new epoch if it still has
  no row.
- Vaults nobody changes stay without a row and remain protected at the identity level.

---

## 5. Protocol

### 5.1 Challenge

`POST /ecc/vaults/{vault_id}/key-proof/challenge` with `{"op": "rekey" | "share" | "index_key" | "bootstrap" |
"create" | "owner_reset"}`, and for `create` only `"mode": "direct" | "hierarchical"` (default `direct`): the
vault does not exist yet, so its mode, which the transcript binds, comes from the request, and the create must
then be for a vault of that mode. Every other operation takes the mode from the vault.

Checks, in order:
- `bootstrap` and `owner_reset`: a temporary credential is refused (403 `zk-key-proof-interactive-only`) before
  the rate budget is charged.
- The rate budget `key_proof_challenge`: 400 per minute per account.
- `create`: the caller passes the same checks `POST /vaults` makes (from the same helpers), the id is unused and
  was never used, and the caller has an encryption key.
- Every other operation: the caller reaches the vault (a stranger gets the same 403 whether or not the vault
  exists), may use its key under their credential's policy, manages it, holds its current key, and has an
  encryption key. `owner_reset`: the caller is the owner. `bootstrap`: a direct vault whose current epoch has no
  row, else 409 `zk-key-proof-exists`. These checks are advisory: the guarded request repeats them under the
  vault's row lock.
- Issued under the account-row lock, applying the cap of §3.4.

The route itself writes no audit entry; a refused or failed proof is recorded by the route it guards.

Answer:

```
{ challenge_id, server_ephemeral_public_key (PEM), nonce (base64, 32 bytes), expires_in: 300,
  mode, dek_epoch, team_epoch,
  verifier: null | { public_key, source, lineage_tag, sealed_private_key and dek_check (direct only) } }
```

`verifier` is null for `create`, for `bootstrap`, and when the current direct epoch has no row.

### 5.2 Transcript

```
T = SHA-256( L 0x00 op 0x00 cid 0x00 nonce 0x00 uid 0x00 vid 0x00 mode 0x00 de 0x00 te
             0x00 h_id 0x00 h_cur 0x00 h_new 0x00 h_body )

L      ASCII "dockvault-zk-key-proof-v1"
op     1 byte: 0x01 rekey, 0x02 share, 0x03 index_key, 0x04 bootstrap, 0x05 create, 0x06 owner_reset
cid    the challenge id, 36 bytes, lowercase canonical UUID
nonce  32 raw bytes (base64-decoded)
uid    the signed-in account's id, 36 bytes, lowercase
vid    the vault id, 36 bytes, lowercase (for create: the id in the create request)
mode   1 byte: 0x01 direct, 0x02 hierarchical
de, te the challenge's DEK epoch and team epoch, 4 bytes big-endian each (create: 1, 1)
h_id   SHA-256 of the 97-byte uncompressed point of the account's registered public key
h_cur  SHA-256 of the verifier's point, or 32 zero bytes for an operation that proves no current key
       (bootstrap, create, owner_reset)
h_new  SHA-256 of the point of the public key the request installs, or 32 zero bytes when it installs none
h_body SHA-256 of the exact request body bytes
```

Every field after the label has a fixed width, so the encoding is injective; the `0x00` bytes are readability.
Ids must be whole UUIDs (an id with anything after it is refused, not bound). Points, not PEMs, are hashed, so a
cosmetic re-encoding of a stored key cannot break a genuine proof.

**The body is bound as bytes.** The browser serializes the body once, hashes those UTF-8 bytes, and sends the same
string. The server hashes the body exactly as it arrived, after every middleware; the body-size limit buffers a
body and passes on the same bytes, and nothing rewrites one. A proof therefore authorizes exactly one request:
any other body, including one that differs only in a field the server ignores, fails. A rotation for the largest
membership, 512 members with realistic wraps, is well under the 1 MiB limit for these routes, and the proof adds
under 2 KB.

### 5.3 MACs and header

```
K_role   = HKDF-SHA256(IKM = ECDH(private key of the role, server one-time public key) (48 bytes),
                       salt = "dv-zk-key-proof-v1", info = role, length 32)
role     = "identity" | "current-key" | "new-key"
mac_role = HMAC-SHA256(K_role, T)

X-ZK-Key-Proof: v1.<challenge id>.<mac_identity>.<mac_current or ->.<mac_new or ->
```

MACs are unpadded base64url of 32 bytes; `-` marks a MAC the operation does not use. The server computes each
expected MAC with its sealed one-time private key and the role's public key, and compares in constant time. The
salt, role names, label and table differ from registration (`dv-ecc-pop-v1`) and from envelope replacement
(`dv-ecc-update-pop-v1`) and from every wrap derivation, so no MAC, key or challenge crosses protocols.

Three MACs rather than one over concatenated secrets: the security is the same (each is over the same transcript
and challenge), and the server can record *which* role failed. A failed identity proof from a genuine session
almost always means someone else is using it.

**The server is not an oracle.** A malicious server could choose its one-time key equal to the ephemeral key of
one of a member's wraps, so that the browser's ECDH output equals that wrap's shared secret. The browser releases
only an HMAC under an HKDF key in a separate domain, which says nothing about the wrap key. WebCrypto and the
server's library reject off-curve points, and P-384 has cofactor 1.

A header rather than a body field: one helper guards every route, the body hash is well defined, and a future
`v2` is a prefix change. The name uses hyphens, which common proxies pass by default.

### 5.4 What each request carries

| Request | Op | Roles | Body additions |
|---|---|---|---|
| `POST /ecc/vaults/{id}/members` | share | identity, current-key | direct: `dek_version` is required with a proof |
| `PUT /ecc/vaults/{id}/index-key` | index_key | identity, current-key | none |
| `POST .../rekey`, direct | rekey | identity, current-key, new-key (`P_{n+1}`) | `next_key_proof: {public_key, sealed_private_key, dek_check}` for the new epoch, `lineage_tag` |
| `POST .../rekey`, hierarchical, DEK only | rekey | identity, current-key | `lineage_tag` |
| `POST .../rekey`, hierarchical, new team key | rekey | identity, current-key, new-key (the body's `team_public_key`) | `lineage_tag` |
| `POST .../rekey` with `owner_reset: true` | owner_reset | identity, new-key | as the matching rotation; `lineage_tag` when the owner can open the previous epoch; a hierarchical reset must replace the team key |
| `PUT /ecc/vaults/{id}/key-proof` | bootstrap | identity, new-key (`P_n`) | `{dek_epoch, public_key, sealed_private_key, dek_check}` |
| `POST /vaults`, zero-knowledge | create | identity, new-key (`P_1` or `team_public_key`) | direct: `key_proof: {public_key, sealed_private_key, dek_check}`; `id` is required with a proof |

An older server ignores the new body fields: none of these request models forbids extra fields.

The server cannot check that `S_{n+1}` really is sealed under DEK_{n+1}, and does not try: the rotator has just
proved they hold epoch *n*, and chose DEK_{n+1} anyway, so bogus material gives them no power they lack. The key
check lets members detect it.

### 5.5 How the server chooses the roles

From the operation in the challenge row and the locked vault, never from the request: the mode from the vault,
whether a verifier exists from its `vault_key_proofs` row, whether new material is installed from the operation
and mode. The only request input that lowers the bar is `owner_reset`, which needs a challenge issued for that
operation, the owner, a current key row, an interactive session and the step-up. A MAC the server does not
require is ignored.

### 5.6 Read side

`GET /ecc/vaults/{id}/keys` carries `key_proof` for the returned key version, only to someone with access:

- direct with a row: `{state: "set", source, created_at, public_key, dek_check, lineage_tag}`, plus
  `sealed_private_key` **only for someone who may manage the vault** (only managers make the guarded changes;
  plain members verify with the key check), and from 0.34.0 `created_by`, who set the material up, also only for
  them;
- direct without a row: `{state: "missing"}`;
- hierarchical: `{state: "team", source, lineage_tag, created_at}` when a row exists (and `created_by` for someone
  who may manage the vault), else `{state: "team"}`.

`/keys?key_version=p` is how a member fetches an older epoch's tag and check. No read of files, names or keys
consults `vault_key_proofs`.

### 5.7 Refusal contract

Every refusal is a JSON body `{"detail": "<sentence>", "reason": "<slug>"}` with a plain-string `detail`, never a
401. Clients read only `detail`, with a substring test, and the web app, including the older one DockVault Desktop
bundles, signs a person out on a 403 whose detail contains `inactive`, `terminated` or `locked`, and treats one
containing `password`, `Password`, `Unauthorized` or `401` as a sign-in problem. No sentence contains any of these
(`locked` also rules out "unlocked").

| Status | When | `detail` | `reason` |
|---|---|---|---|
| 428 | no proof, enforcement on | "This change needs proof that you hold this vault's key, which this version of the app cannot give. Reload the page (or update DockVault Desktop) and try again." | `zk-key-proof-required` |
| 428 | a direct epoch without a proof key | "This vault's key check has not been set up yet. Open the vault once as a manager who holds its key, then try again." | `zk-key-proof-setup-required` |
| 400 | a malformed header or material (nothing consumed) | a sentence naming the shape problem | `zk-key-proof-malformed` |
| 403 | any failed proof: no live challenge, an expired one, a wrong MAC | "The proof that you hold this vault's key did not check out. Try again." | `zk-key-proof-failed` |
| 403 | a temporary credential at setup or owner reset | "A temporary credential cannot set up or reset a vault's key check." | `zk-key-proof-interactive-only` |
| 409 | the vault's key state moved since the challenge | "This vault's key changed while the change was being prepared. Try again." | `zk-key-proof-stale` |
| 409 | setting up an epoch that has a row | "This vault's key check was just set up by someone else. Try again." | `zk-key-proof-exists` |
| 409 | a team public key that is not a usable P-384 key | "This vault's key record is inconsistent. Its owner can reset the key." | `zk-key-proof-verifier-unusable` |
| 403 | the account's key envelope, for a while after an administrator changed its sign-in details, to a session that has not entered the emailed code (§13.2) | "Your sign-in details were changed by an administrator recently, so your encryption key is released only after you enter a code sent to your email. Ask for the code, then enter it." | `zk-envelope-hold` |
| 409 | that code, when it cannot be sent by email | "No code can be sent to this account by email. Ask the person who runs the server to release your encryption key." | `zk-envelope-hold-no-mail` |
| 403 | a wrong or expired code | "That code is not right, or it has expired. Ask for a new one." | `zk-envelope-hold-code-failed` |

One sentence covers every failed proof: telling a caller which part failed helps only an attacker. The owner
reset's step-up keeps the existing step-up 403, which the web app answers with its prompt and a retry.

---

## 6. Server checks and their order

### 6.1 Rules every guarded route follows

1. **Shapes before consuming.** The header's syntax and the shape of every key and value in the body (a P-384
   PEM; a sealed key of 36..8192 bytes with the `DVZ2` header and purpose `0x07`; a 32-byte key check and lineage
   tag) are checked first. A malformed request gets 400 and consumes nothing, so an honest client cannot destroy
   its own challenge.
2. **The owner reset's step-up before consuming,** so the retry after the prompt still finds the challenge.
3. **Consume before the vault lock, in its own commit.** The challenge whose id, account, vault and operation all
   match is locked, captured and deleted, and that is committed. Missing or expired: 403, recorded. Consumption
   never depends on the outcome, so each guess costs a fresh, rate-limited challenge.
4. **Under the vault's row lock, in this order:** the caller holds the current key; the **state pin** (the live
   mode, DEK epoch, team epoch and the SHA-256 of the live verifier's point must equal the challenge's, else 409
   `zk-key-proof-stale`); the required MACs (else roll back, record the role that failed, 403). Only then is
   anything in the body used beyond hashing it and checking its shape.
5. **No commit between the lock and the final commit.** Failure paths roll back before recording.
6. With enforcement off and no proof, the route runs as before 0.33.2, records `zk_key_proof_absent`, and stores
   no proof material.

### 6.2 Per route

- **Rotation** (`POST /ecc/vaults/{id}/rekey`): the owner-reset step-up; the rate budget; the vault and the
  manager check; the header (428 when enforcing and absent); shapes; consume (`rekey`, or `owner_reset` when the
  body says so; a challenge issued for the other one is 400); the orphan-key cleanup; the lock; key holder;
  state pin; for an owner reset, the owner; MACs (current-key against the team public key or the epoch's row,
  skipped for an owner reset; new-key against the new proof key or the new team key; identity always). Then the
  existing checks and writes, with the team public key validated as P-384 and the point comparison of §3.3. The
  new epoch's `vault_key_proofs` row is inserted in the rotation's single commit.
- **Share** (`POST /ecc/vaults/{id}/members`): the existing checks that read only the target; the header, shapes,
  consume (`share`; a direct vault's proven share must name its `dek_version`); the lock; key holder; state pin;
  MACs; then the existing grant, which refuses a share made for any epoch but the current one.
- **Name-index key** (`PUT /ecc/vaults/{id}/index-key`): header, shapes, consume (`index_key`); the lock; key
  holder; state pin; MACs; the existing logic.
- **Setup** (`PUT /ecc/vaults/{id}/key-proof`): §4.2; the row is inserted with `source = bootstrap`, and a
  unique-constraint conflict becomes 409 `zk-key-proof-exists`.
- **Create** (`POST /vaults`, zero-knowledge): everything before the vault is built. The id is required with a
  proof, and the encryption-key check comes first; header, shapes, consume (`create`, for the requested id); no
  vault lock (the id is new and the primary key keeps it unique); MACs against the caller's registered key and
  `P_1` or the team public key; then the vault is created with its epoch-1 row in the same transaction,
  `source = create`.

### 6.3 Audit

| Action | Level | When |
|---|---|---|
| `zk_key_proof_failed` | warning | a proof failed; `reason` is `no_live_challenge`, `expired`, `identity`, `current_key` or `new_key` |
| `zk_key_proof_absent` | warning | a change accepted without a proof while enforcement is off |
| `zk_key_proof_bootstrapped` | notice | an epoch's key check was set up |
| `zk_owner_key_reset` | warning | the owner reset the vault's key |
| `zk_key_check_mismatch` | warning | a member's app reported a key that does not match (0.34.0, §11); details: the epoch, the finding, the mode |
| `zk_envelope_release_code_sent` | info | a code that releases the key envelope was sent (0.34.0, §13.2) |
| `zk_envelope_release_failed` | warning | a wrong or expired code, or no session to release (0.34.0); details: the reason |
| `zk_envelope_released` | notice | the envelope was released, by a code or by the host operator (0.34.0); details: `by` |

`zk_vault_rekeyed`, `zk_member_key_granted` and `zk_index_key_wrapped` carry `proof`: `key`, `owner_reset` or
`absent`. The key-proof details are `op`, `reason`, `mode`, the epochs and `proof`; no entry holds a MAC, a nonce,
a challenge id or the body, and the `X-ZK-Key-Proof` header is never recorded.

---

## 7. Clients

### 7.1 `static/js/ecc_crypto.js`

| Operation | Does |
|---|---|
| `sealKeyProofKey(dek, vaultId, dekEpoch)` | makes `H_n`: its public PEM, `S_n`, the key check, and the private key re-imported non-extractable |
| `openKeyProofKey(sealed, publicKeyPem, dek, vaultId, dekEpoch)` | opens `S_n` and compares points; `WRAP_INVALID`, `WRAP_FAILED` or `KEY_MISMATCH` on failure |
| `dekCheck(dek, vaultId, dekEpoch)` | the key check of §3.5 |
| `keyLineageTag(prevDek, fields)`, `verifyKeyLineageTag(prevDek, fields, tag)` | the lineage tag of §3.6 |
| `teamPrivateKeyMatchesPublic(pkcs8, publicKeyPem)` | the team-key point comparison |
| `keyProofTranscript(params)`, `computeKeyProof(params, keys)` | the transcript of §5.2 and the header of §5.3 |

Error codes and their meaning are in `vault-client-crypto-errors-v1.md` §4.1. `ZK_KEY_PROOF_WRITE_FORMAT` is 1.

### 7.2 `static/js/app.js`

Every guarded request goes through one helper, `zkKeyProofRequest`:

1. Serialize the body once.
2. Unlock the identity key and get the current key material: the team private key, or the DEK at the body's epoch
   and the opened proof key. Prompts happen here, before the challenge, so its five minutes cover only computing.
   Concurrent callers share one unlock, so a locked bulk share asks for the passphrase once.
3. Ask for a challenge. A **404 whose body has no `reason`** means the server predates key proofs (an older or
   rolled-back server): the request is sent without a proof. A server with key proofs never answers the challenge
   route with 404 (a missing vault is 403), and only a server that checks proofs can refuse one, so this is safe.
4. Compare the challenge's mode and epochs with what the body was built for; a mismatch is a stale error the
   caller's retry handles. No verifier on a direct operation that needs one: set the epoch up, then start again
   once.
5. Open and check the verifier before using it (open `S_n` and compare points).
6. Compute the MACs and send with the header. On `zk-key-proof-failed`, retry once with a fresh challenge (which
   covers an expired one); on `zk-key-proof-setup-required`, set up and retry once; `zk-key-proof-stale` goes to
   the caller's own retry.

Creating a vault seals `H_1` (direct) or proves the new team key; a rotation opens the current proof key, makes
the next epoch's material and the lineage tag, and proves all three roles. **Removing a member is never held up by
the proof:** when the rotation that removal starts with fails on a key-proof reason, the web app offers "Remove
access now without rotating", which removes access and deactivates the person's key rows, and the vault then asks
its key holders to rotate. When the owner's proof key will not open, the web app offers the owner reset.

### 7.3 The compatibility rule

1. **Server.** A guarded request without a proof never half-applies. It gets 428 with a plain-string `detail` and a
   `reason`, never a 401 and none of the sign-out words. Reading, uploading, downloading and syncing never depend
   on proof material.
2. **New client, old server.** A client with key proofs recognises an older server by a 404 without a `reason` from
   the challenge route, and sends the request without a proof.
3. **Old client, new server.** A client without key proofs loses exactly the four changes, and, because removing a
   member from a zero-knowledge vault starts with a rotation, member removal. Everything else works and nobody is
   signed out. The operator can postpone enforcement with `ZK_KEY_PROOF_ENFORCE=false` while such clients are
   updated; each change then made without a proof is recorded as `zk_key_proof_absent`.
4. **Protocol changes.** A new header version is accepted by servers at least one minor release before any client
   sends it, and `v1` stays accepted while any supported DockVault Desktop build sends it. A new stored-material
   `format` ships its reader at least one minor release before its writer.

**DockVault Desktop** forwards API requests unchanged and serves a built-in web app. A build whose web app
predates 0.33.2, against a server that enforces the proof:

| Action | Result |
|---|---|
| Create a zero-knowledge vault | refused (428); nothing is created. Standard vaults are unaffected |
| Share a zero-knowledge vault | refused at the key grant, which that web app sends before the access grant, so no access is granted |
| Remove a member from a zero-knowledge vault | that web app rotates first, the rotation is refused, and it reports that access was not revoked; the member keeps access |
| Set the name-index key | refused, and ignored by that web app, which then uses its per-epoch name indices |
| Read, upload, download, sync | unchanged; nobody is signed out |

A build whose web app includes key proofs needs nothing from the operator. Syncing uses device credentials that
reach no zero-knowledge vault, and is unaffected either way.

### 7.4 Reverse proxies

The proof is a MAC over the exact request body, carried in the `X-ZK-Key-Proof` request header. A reverse proxy
must pass both on unchanged: it must not drop or rename the header, and must not re-encode, re-serialize or
decompress-and-rewrite JSON request bodies. Stock nginx and HAProxy do neither; the proxy matrix
(`.github/workflows/proxy-matrix.yml`) creates a zero-knowledge vault and rotates its key with proofs behind
nginx, nginx with TLS, two nginx in a chain, and HAProxy. A proxy that strips the header shows as
`zk-key-proof-required` on every such change; one that rewrites the body shows as `zk-key-proof-failed`.

---

## 8. Formats

- **No format any reader needs to open data changed.** DEK wraps, team wraps, file content, names and the identity
  envelope are untouched, and so are the key-wrap algorithm labels.
- **Proofs never become a read requirement.** No read path consults `vault_key_proofs`; a missing, damaged or
  unknown-format row can block a key change, never a read.
- **The new format (purpose `0x07`) is read only to make a proof or run a check,** by the web app the same server
  serves, so the writer and every reader ship together.
- **A future change** to the sealed key, the key check, the lineage tag or the transcript gets a new `format`
  value (the column on each row, and `ZK_KEY_PROOF_WRITE_FORMAT` in the browser module) and ships its reader at
  least one minor release before its writer, and not before DockVault Desktop's built-in web app contains the
  reader. The server stores material without parsing its format.

---

## 9. Upgrade and rollback

- **Upgrading to 0.33.2** adds the two tables; nothing is migrated or deleted. Hierarchical vaults are covered at
  once; a direct vault's current epoch gets its key check the first time a manager who holds the key makes one of
  these changes (the web app does it on demand). Reload browser tabs opened before the upgrade.
- **Rolling back below 0.33.2** strands nothing: the older release ignores the tables, their delete rules still
  fire, and no wrap, content, name or envelope format changed. The protection is off while rolled back. A browser
  tab of 0.33.2 left open against the older server recognises it (§7.2) and keeps working.
- **Upgrading again:** a direct epoch rotated while rolled back has no row; it reads `state: missing` and is set up
  the next time a manager changes it. Changes without a proof are refused again. This is tested with real Docker
  (`tests/test_zk_key_proof_rollback_drill.py`).
- **0.34.0** adds nullable columns only (a vault's owed rotation, whether a key was set up after an administrator's
  change, and the envelope hold's release times) and changes no format. Rolled back to 0.33.2, the member-side
  checks, the notices and the envelope hold stop; a registration or envelope challenge 0.34.0 issued fails once on
  the older server and the web app asks for a new one; nothing becomes unreadable.

---

## 10. Tests

| Kind | Where |
|---|---|
| Frozen vectors (transcripts per operation and mode, MACs per role, headers, the seal, key checks, lineage tags), reproduced by the server, the reference and `ecc_crypto.js` under Node; domain separation; the strict decrypt | `tests/test_zk_key_proof_v1.py`, `tests/fixtures/crypto/zk-key-proof-v1/` |
| The refusal contract and the forbidden words | `tests/test_zk_key_proof_refusals.py` |
| The switch, and the settings page refusing it | `tests/test_zk_key_proof_switch.py`, `tests/test_zk_key_proof_switch_live.py` |
| The tables, their constraints and delete rules, the challenge purge | `tests/test_zk_key_proof_schema.py`, `tests/test_zk_key_proof_schema_live.py` |
| The challenge route: its checks, sealing, the cap, the budget | `tests/test_zk_key_proof_challenge.py`, `tests/test_zk_key_proof_challenge_live.py` |
| Each guarded route with the lock observable: consumption, shapes, roles, the state pin, the switch, setup, owner reset | `tests/test_zk_key_proof_handler.py` |
| Source pins: the order of checks in each route; every writer of key material is a guarded route; only setup and the owner reset skip the current key | `tests/test_zk_key_proof_pins.py` |
| Live: a session without the identity key changes nothing; knowing the key is not enough; replay and body binding; races under the lock; rotations; create; setup; owner reset; the read side; retire; audit rows hold no proof | `tests/test_zk_key_proof_live.py` |
| The web app: every guarded request goes through the helper; the string proved is the string sent; an older server is recognised | `tests/test_zk_key_proof_client.py`, `tests/test_ui_zk_key_proof.py` |
| The v0.27.0 web app against an enforcing server | `tests/test_ui_zk_key_proof_old_bundle.py` |
| 0.34.0: what the member-side checks conclude, on real keys, including every case that must not block; the team key compared as it is unwrapped | `tests/test_zk_key_checks.py`, `tests/js/zk_key_checks.js` |
| 0.34.0: every encryption under a vault's key goes through the checked path; the checks never ask for the passphrase | `tests/test_zk_member_checks_client.py` |
| 0.34.0: a member's report, and who is told | `tests/test_zk_key_proof_handler.py`, `tests/test_zk_key_check_report_live.py`, `tests/test_zk_notices.py`, `tests/test_zk_notices_live.py` |
| 0.34.0: the checks, the key details, the owner's reset, the share dialog in a browser | `tests/test_ui_zk_member_checks.py` |
| 0.34.0: the passphrase rule and the envelope hold | `tests/test_zk_envelope_hold.py`, `tests/js/zk_passphrase.js`, `tests/test_zk_envelope_hold_live.py`, `tests/test_ui_zk_passphrase_and_hold.py` |
| 0.34.0: a share never replaces a key holder's copy; a deleted holder leaves a rotation owed; sealed registration and envelope challenges | `tests/test_zk_grant_keeps_holders_copy_live.py`, `tests/test_zk_rotation_owed_after_delete.py`, `tests/test_possession_challenges_sealed.py` |
| A rollback and a return, with real Docker | `tests/test_zk_key_proof_rollback_drill.py` |
| Behind each proxy | `.github/scripts/proxy_matrix.py` |
| This document against the code: the labels, bytes, bounds, limits, refusals, audit actions and switch it states | `tests/test_zk_key_proof_doc.py` |

---

## 11. What members check (0.34.0)

The server cannot tell a member whether the key they were given is the vault's: it never sees a key. The key check
(§3.5), the team public key (§3.3) and the lineage tag (§3.6), written since 0.33.2, let the member's browser tell
for itself. From 0.34.0 the web app uses them. What each check concludes is decided in `static/js/zk_key_checks.js`.

### 11.1 The write path

Every write under a vault's key -- an upload, a resumed upload, a rename, a new folder, a vault's name, the sealing
of an old name -- takes its key through one checked path, which asks, once per key epoch and session:

- **direct:** does the member's DEK reproduce the epoch's key check?
- **hierarchical:** at the vault's current epoch, is the team private key the member unwrapped the pair of the
  vault's team public key? It is compared while it is unwrapped (`unwrapTeamPrivateKeyWithCheck` in
  `static/js/ecc_crypto.js`), since it is non-extractable afterwards. The browser reads the scalar out of the
  unwrapped bytes itself and imports a form it made of that scalar: engines differ on oddly written keys, and
  whoever gave the member the key chose how it is written. Bytes that hold no P-384 scalar give no key. The scalar is
  read as a number, with fewer or more zero bytes in front than the 48 that RFC 5915 asks for: one key in 256 begins
  with a zero byte, and an engine that leaves it out wrote the same key. (Firefox did until version 67, for a key it
  had taken in and gave out again: NSS before 3.45 stripped the zeros of an imported EC key. Firefox, Chromium and
  WebKit of 2026 write 48 bytes, for keys they made and keys they took in; so do the test vectors of every release.)

A key that does not match is refused: nothing is written with it, the person is told "The key you were given for
this vault does not match it", and the vault's owner is told (§11.3). **Only a positive mismatch blocks.** An epoch
with no stored material (made before 0.33.2, while the server was rolled back, or by a change accepted without a
proof), an older team epoch, an answer from an older server, or a check that cannot run for any other reason (a
stored team public key the browser cannot read, for one) writes as before. Reading is never affected.

### 11.2 When a vault is opened

When a vault is opened, or its Info tab shown, and the account key is already unlocked (the checks never ask for
the passphrase), the browser checks its key as above, a manager also opens the epoch's sealed key check (§3.2),
and the current epoch's lineage is verified. The vault's key details show one of:

| State | When |
|---|---|
| verified | the current epoch's tag checks out against the previous epoch's key |
| not verifiable | the member never held the previous key, or the epoch has no row, or was set up afterwards |
| reset by the owner | the epoch's row records an owner's reset without the previous key (no tag); a database writer can write such a row too |
| failed | a tag that does not check out, or none where a rotation should have left one |
| first | the vault's first epoch |

A failure is shown on the vault and filed as a report. A failed lineage tag warns and never blocks writing: the
server serves the web app, so a block there would defend against nothing it could not also remove. The owner can
reset the vault's key from its key details (§4.4), and when the current key's material was set up by someone else
and something about it failed, is offered to remove that person in the same step.

### 11.3 The report

`POST /ecc/vaults/{id}/key-proof/report` with `{"dek_epoch": n, "finding": "dek_check" | "seal" | "team_key" |
"lineage"}` records what a member's check found (`zk_key_check_mismatch`) and tells the vault's owner in the app,
once a day for each vault. The notice opens that vault (by its id) and says what was found, and whether it stops
the member writing: a key that does not match does, a seal or lineage finding does not. It is open to anyone who holds a key of the vault at any epoch (everyone else gets the
same 403 whether or not the vault exists), is rate-limited, and changes nothing else: filing one gives a member
nothing.

### 11.4 Hardening in the same release

- **A share never replaces the copy of someone who already holds the current key.** The server cannot tell a
  correct wrap from one of another key; a share to a member with an active copy at the current epoch answers 200
  with `unchanged` and changes nothing. A first share, a copy that was switched off, and a person's own copy go
  ahead.
- **Deleting an account that held a vault's current key leaves the vault owing a rotation.** The account's key rows
  go with it, so the epoch is recorded on the vault (`rotation_owed_epoch`) until a rotation moves past it; a
  hierarchical vault then refuses a rotation of its DEK alone. A copy of the current key that was switched off
  first (the account deactivated, or the member removed without a rotation) counts too: the usual offboarding
  deactivates an account and deletes it later.
- **The challenges of key registration and envelope replacement keep their one-time key sealed** with
  `ENCRYPTION_KEY`, as the key-proof challenges do, and the periodic cleanup deletes them once they expire.

---

## 12. Who is told (0.34.0)

Each notice is in the app and, where it says so, by email through the system email "Encryption key notice", which
is locked to its built-in text and the default sending profile (§13.2). The email goes to the account's address and,
for 14 days after an administrator changed the account's sign-in details, also to the address it had before the
first of those changes: whoever made the change can move the address through the account's own settings.
None names a vault: a zero-knowledge vault's name is sealed, and the server does not know it.

| What happened | Who is told | How often |
|---|---|---|
| A key change was refused because it did not come with the account's own encryption key (a failed identity proof: a session for the account without its key) | the account's user, in the app and by email | at most once an hour |
| A vault's owner reset its key | every other manager of the vault, in the app and by email | each time |
| An encryption key was set up for an account | the account's user, in the app and by email | each time |
| A member's app reported a key that does not match | the vault's owner, in the app | once a day for each vault |

The notice of a new key holds no security code. It says where a person reads their own: under "Encryption key" in the
account menu, where the page shows it only after the passphrase has opened the key and the page has compared that key
with the one the server names. Which key the notice is about is a field beside it (`key_name`, as in
`user_keypairs.fingerprint`), by which the page that set the key up knows its own.

The share dialog of a zero-knowledge vault shows, for each person ticked, the security code of their key (the one they
see for their own key: the first 32 hex digits of the SHA-256 of the public key's PEM text, as the page writes it) and
when it was set up. At the press it asks the server once more, and shares only with the keys whose codes stand there: a
code that changed is shown with a warning, and shared with only after another press. A press counts from one second
after the last code was drawn. The dialog flags a key set up within 14 days after an
administrator changed that account's sign-in details, or while the account's password was one someone else chose: an
administrator who created the account with a password, or set it, until the person sets their own
(`users.password_set_by_other_at`, `app/core/password_origin.py`). Either way someone other than the person could
sign in as them and set up the key first. Whether it was is decided when the key is set up, while the record of the
change still exists. `GET /ecc/users/{id}/public-key` gives when and whether only for someone the caller could pick
in the recipient picker (the directory's own rule, `directory_search_scope`); for anyone else it would say of any
account that an administrator changed its sign-in details shortly before, or chose its password.

---

## 13. The passphrase and its envelope (0.34.0)

The zero-knowledge passphrase is the one low-entropy secret here. The account's identity private key is on the
server only as an envelope sealed under it (PBKDF2-SHA256 with 600,000 iterations, then AES-GCM), and
`GET /ecc/keys/private` hands the envelope to the account's sessions so a browser can unlock it. Whoever can act as
the account -- an administrator who reset its password, a stolen session -- can take the envelope away and guess
the passphrase offline, and a guessed passphrase makes them that member: every proof above then passes. Two
measures narrow this; neither changes any format, so a rollback strands nothing.

### 13.1 The rule for a new passphrase

A new or changed passphrase, and a recovery kit's, must be at least 12 characters and not a common one: not a
listed common passphrase, not a common word with only digits or symbols around it (`p@ssw0rd` counts as
`password`), not one character or a short run repeated, not a run of the alphabet, the digits or a keyboard row,
not only digits and symbols, and not mostly the account's own name. The rule is in `static/js/zk_passphrase.js`
and runs in the browser, the only place the passphrase exists. A passphrase set before the rule still unlocks;
the web app then suggests changing it, once a session, and never stops the unlock.

### 13.2 The envelope hold

For `ZK_ENVELOPE_HOLD_DAYS` days (in `.env` only, default 14, 0 turns it off, at most 14) after an administrator or
the server's operator changed an account's sign-in details -- a password, a reset link, a second factor, an email
address, an SSH key -- `GET /ecc/keys/private` gives the envelope only to a session that has entered a code sent
by email:

1. Refused session: 403 `zk-envelope-hold`.
2. `POST /ecc/keys/private/hold/code` sends a code (it lives 15 minutes, and three wrong guesses end it) to the
   address the account had just before the first of the changes that hold it: for an email change, the address
   it replaced. Every applied change keeps that address with its record. Never to the address the account has
   now: whoever made the change can sign in with a password they set and move the address through the
   account's own settings, and the code would follow them. No mail, an account that had no address, or a
   change recorded before 0.34.0 that kept none (only an email change did): 409 `zk-envelope-hold-no-mail`.
3. `POST /ecc/keys/private/hold/release` with the code releases the envelope to that session, for the changes made
   so far; a later change holds it again. A wrong or expired code: 403 `zk-envelope-hold-code-failed`.

The person's own sessions are held too: the server cannot tell them from the administrator's, and the mailbox is
what does.

**What the hold does not cover:** an account whose password an administrator chose, when creating it (which
records no change of the account's sign-in details, so nothing holds it) or by a change whose hold has ended.
Whoever chose the password can sign in as the person and take the envelope for as long as the person keeps that
password -- or set up the account's key before the person does. The account records that its password is someone
else's (`users.password_set_by_other_at`, until the person sets their own), and the share dialog flags a key set up
while it is (§12). Ask people to set their own password before they set up an encryption key.

The code's email ("Encryption key release code") is locked, as is "Encryption key notice": it always goes out with
its built-in text through the deployment's default sending profile. A template bound to it is ignored, and so is
that template's sending profile, and Email Studio refuses any change to it; otherwise an administrator could route
every code through a relay of their own, or carry it in a link. **What remains:** an administrator who changes
where the deployment's own mail goes can read the code as it passes, and use it before the person does: by
repointing the default sending profile -- its server, or its address -- at a relay they run, by making another
profile the default, by deleting the default (the oldest profile left becomes the default) or taking the default
mark off it, or by changing the older SMTP settings saved with the general settings, which system mail goes through
while no profile is the default. Each is in the audit log: `email_profile_created`, `email_profile_updated` and
`email_profile_deleted` for the profiles, `settings_updated` for the general settings. A deployment that relies on
the hold should keep its mail settings out of administrators' hands where it can, and check those entries after a
change to someone's sign-in details. Without mail, the server's operator releases an account with
`python dockvault.py accounts --action release-key-hold`, and the person is told. The records the hold reads
(`credential_changes`) are kept for 14 days after a change, which is why the hold cannot be longer;
`app/core/envelope_hold.py` has the rest. Audit entries: `zk_envelope_release_code_sent` (info),
`zk_envelope_release_failed` (warning), `zk_envelope_released` (notice). A release before 0.34.0 does not hold the
envelope, so a rollback lifts the hold.

## 14. Hybrid keys (designed, not yet built)

Status: **design only**, amended on 2026-12-22 for the release that ships post-quantum key wraps
(`docs/design/vault-zk-hybrid-wrap-v3.md`). Operations `0x07` (14.1), `0x08` (14.3), `0x09` (14.4) and `0x0A`
(14.5) are not in §5.2's list of operations yet: the release that builds them adds them there, in the code's list of
operations and in their frozen vectors together.

Every request this section names refuses a temporary credential before the rate budget is charged, as
setting up a key check and the owner reset do (§5.1): each one changes which keys others seal to, or what
counts toward retirement.

A route that stores a P-384 public key (the account's registration, a vault's creation and its rotation)
stores it in one form only: the server decodes it, encodes it again as a SubjectPublicKeyInfo DER of 120
bytes (an uncompressed point) and compares; any difference is refused (`key-not-canonical`). The input of the
key's fingerprint, its compressed point, does not change.

A crypto provider a route needs (the post-quantum key check, sealing a challenge, counting what a retirement
loses) that the server cannot load is answered with its own refusal, 503 `crypto-unavailable`, which carries an
`error_id` and no Retry-After, never with the busy answer (503 `busy`, with Retry-After), which a page retries.
Nothing is written, and the page goes on with the classical keys.

### 14.1 A new operation for registering a hybrid key

A hybrid key is registered as `pending-pop` and becomes `active` through its own proof of possession
(v3 design, section 5.4). That proof shows that whoever answered holds the new key; it does not show that
they hold the account. So the same request also carries this protocol's identity proof, under a new
operation that is scoped to the account, not to a vault:

```
op     0x07 hybrid_key
```

The challenge is the one `POST /ecc/keys/hybrid/challenge` issues: beside the sealed challenge of the v3
design, it carries a server one-time P-384 key and a 32-byte nonce as §5.1 does, under the same challenge
id, with the same lifetime and the same rate budget. The transcript of operation `0x07` has its own fields,
each of fixed width, after the label and the operation byte, which decide them:

```
T = SHA-256( L 0x00 op 0x00 cid 0x00 nonce 0x00 uid 0x00 cmp 0x00 ks 0x00 gen 0x00 h_id 0x00 h_new 0x00 h_body )

cmp    the component id, 36 bytes, lowercase canonical UUID
ks     the key suite of the component, 2 bytes big-endian (0x0102)
gen    the component's generation, 4 bytes big-endian
h_new  SHA-384 of the component's 1,665-byte public key (48 bytes)
```

`L`, `cid`, `nonce`, `uid`, `h_id` and `h_body` are as in §5.2. There is no vault, mode or epoch. Roles:
identity only (`mac_current` and `mac_new` are `-`): the new key's possession is the v3 design's proof,
and the identity MAC binds that proof's request body through `h_body`, the SHA-256 of the stored
envelope that holds the seed included.

The body of the proof of possession is compact JSON, with these keys in this order and no others, under
the rules of 14.3 for keys:

```
{"component_id":<uuid>,"challenge_id":<uuid>,"answer":<base64 of 48 bytes>,
 "envelope_sha256":<64 lowercase hex>}
```

The challenge row lives in a table keyed by account, not in `zk_key_proof_challenges`, which is keyed by
vault. One row holds both challenges, the sealed one and the one-time key, so it is consumed once for
both: it is captured, deleted and the deletion committed before either proof is checked, as §6.1 rule 3
consumes a key-proof challenge. A refused request for a component that does not exist, is another
person's or is not `pending-pop` leaves the row as it was and gets one refusal for all three. Then, in
one transaction under the account row lock, the server checks the identity MAC first, then the answer and
the envelope hash (v3 design, section 5.4, step 4); any of them failing leaves the component
`pending-pop`.

### 14.2 The lineage tag over an epoch wrapped only in version 3

When a vault's classical wraps are retired (v3 design, section 16), its rotation to the new epoch writes
no version-2 team data-key wrap. For a hierarchical rotation whose epoch *p* + 1 has no version-2 team
data-key wrap, the last field of §3.6's `msg` is SHA-256 of the whole `0x0213` wrap of epoch *p* + 1, as
stored in `key_wraps.blob` (header first), instead of the base64-decoded version-2 wrap. The bytes hashed
are the wrap itself: what the API carries as base64, decoded, as §3.6 does for the version-2 wrap.
Everything else in `msg` is unchanged; the team public key at *p* + 1 stays the classical `wrap` component of that
generation, the vault's key-proof verifier.

The row is the `0x0213` row of epoch *p* + 1 sealed to the hybrid `wrap` component of the team generation
that `msg` already names (the team epoch at *p* + 1). That generation and the suite pick exactly one
row, so the tag needs no row id. The row is deleted only with its epoch.

Which wrap the tag binds is decided by the epoch, never by the request: a verifier reads whether epoch
*p* + 1 has a version-2 team data-key wrap and, if not, binds the `0x0213` row. A tag computed over a
version-2 wrap for an epoch that has none does not verify, and is treated as a tag that does not check out
(§11.2). A direct vault's tag is unchanged: it binds the verifier point and the key check of *p* + 1,
which a version-3-only rotation writes as before.

The tag is checked only at the vault's current epoch, when a member first loads it (§11.2), as today.
After retirement no epoch has a version-2 team data-key wrap any more, so the tag of an earlier epoch,
read later through `/keys?key_version=p`, would be held to a back-filled row it never bound. It is not
checked there.

### 14.3 Account statements: operation `0x08`

An account statement is scoped to the account, not to a vault. Seven statements change what counts, and
one of them stores a value:

- the kit acknowledgement: a recovery kit that holds a hybrid seed was saved and read back
  (`docs/design/vault-private-key-envelope-v2.md`, section 10), which retirement and the creation of a
  version-3-only vault depend on;
- the early choice to use only the web app, which moves a person's envelope before the 30 days
  (`docs/design/vault-pq-rewrap.md`, section 4);
- a verification report, and a failure report: that version-3 rows sealed to the reporter's own
  component, or team data-key rows of a generation the reporter holds, did or did not open to the right
  key (v3 design, section 10.1). The reporter need not manage the vault, so the challenge route of §5.1
  and a direct epoch's sealed proof key (§5.6) may not be open to them;
- a manager's close of one reporter's failure report on a `0x0213` team data-key row (`failure-closed`),
  made on the manager's own passing check of the row (v3 design, section 10.1);
- a link token's version-3 wrap (`link-wrap`), the one statement that stores a value: the wrap, written
  by the link's owner and sealed to their own `active` component; nobody else may write it;
- the report that a link token's wrap opened to the right token (`verified-link`).

A session without the identity key must not be able to make any of them. Each is an account statement and
carries the identity proof under its own operation:

```
op     0x08 account_statement
```

```
T = SHA-256( L 0x00 op 0x00 cid 0x00 nonce 0x00 uid 0x00 h_id 0x00 h_body )
```

Every field is as in §5.2, and as wide. The transcript has no vault, mode, epoch, component or new key:
the statement is the request body, and `h_body` binds it byte for byte. The kit acknowledgement names the
ids of the components whose secrets the kit holds; the early choice names only itself; a verification
report names the vault id and, for each row it reports, the row's id, its epoch and the SHA-256 of its
wrap, so a report cannot be reused after a row is replaced. Roles: identity only. The server accepts a
verification or failure report under this operation only for rows sealed to the caller's own `active`
component (for a name-index row, while the caller has an active name-index row), and for `0x0213` team
data-key rows of a generation at which the caller holds an active team private-key row. A report writes
no key; it only counts toward verification, under the second-holder rule of v3 design section 10.1. The
`wrap_sha256` a report gives is of the bytes the reporter read back from the server in a later request,
never of what their browser still holds from writing the row; the server compares it with the stored row.
A failure report is bounded, lapses, and is settled or closed as v3 design section 10.1 says. It records the
reporter's holding of the row's key when it is made, the id of their key row at the row's epoch or
generation (or name-index version), that key row's activation count at that moment, and the id of their
component, and stands only while that same key row is active with the same count and that component: a report
made before a removal stays lapsed once the person is added again, since adding them again switches their key
row on with its count raised. Every row a
report or a close names must be a row of the vault the statement names; any other row, a row of another
vault included, is no such row and refuses the whole statement. The caller is checked first: a person who
holds no key of the vault the statement names (no active key row, team private-key row or name-index row
of it) gets `not-reportable`, whatever the rows say, so a statement never tells someone outside the vault
whether a row id exists, whether its bytes changed or whether it was deleted.

The bodies are compact JSON, with the keys in this order and no others; an extra or repeated key, an
empty list or a repeated id is refused as malformed. Every id is a lowercase UUID, written as such. The
server reads the body as signed: it parses the bytes strictly, writes the value again as compact JSON (no
whitespace, the keys in the order of its form, no escape that is not needed) and compares the result with the
bytes received. Any difference is malformed, and nothing is consumed: the check comes before the challenge
is looked up, so a body in another spelling, with spaces, another key order, an escaped letter or an id in
upper case, is never accepted and spends no challenge, though its MAC is over exactly those bytes:

```
kit acknowledgement  {"statement":"kit-acknowledged","component_ids":[<uuid>, ...]}
early choice         {"statement":"web-only"}
verification report  {"statement":"verified","vault_id":<uuid>,
                      "rows":[{"row_id":<uuid>,"epoch":<int>,"wrap_sha256":<64 lowercase hex>}, ...]}
failure report       {"statement":"failed","vault_id":<uuid>,
                      "rows":[{"row_id":<uuid>,"epoch":<int>,"wrap_sha256":<64 lowercase hex>}, ...]}
failure close        {"statement":"failure-closed","vault_id":<uuid>,"reporter_id":<uuid>,
                      "rows":[{"row_id":<uuid>,"epoch":<int>,"wrap_sha256":<64 lowercase hex>}, ...]}
link token wrap      {"statement":"link-wrap","link_id":<uuid>,
                      "link_kind":"note-link"|"file-link"|"upload-link","blob":<base64>}
link token report    {"statement":"verified-link","link_id":<uuid>,"wrap_sha256":<64 lowercase hex>}
```

A `link-wrap` is accepted only from the link's owner and only sealed to the owner's own `active`
component; its link and kind must match a link that person owns. The three kinds are the vault's three links
with a token, in the words of field 3 of the wrap's context (v3 design, section 5.2): a note link, a file link
(a file or a folder) and an upload link. The link must be live. The server records with the wrap the SHA-256 of
the link's token as it is when the wrap is stored, and reads a wrap whose recorded hash is not the link's
present one as no wrap, so a wrap made before the link's address changed opens nothing. A failure report has
the row binding and the rules for who may report of a verification report.

A close is accepted only from a person who may manage the vault's keys and holds the row's generation,
only for `0x0213` team data-key rows, and only while the reporter it names has a failure report on each
row, open or recorded, that has not lapsed, and who does not manage the vault's keys (such a reporter writes
the row again instead); its `wrap_sha256` is of the bytes the manager read back, as for a report. Whether the
reporter manages the vault's keys is read when the close is asked for, never from the time of the report: a
reporter who no longer manages them is closed like any other. A team
private-key, direct or name-index row is its recipient's alone and takes no close.

A verification report that takes effect on the caller's own direct or team private-key row, sealed to their
component in use, deletes in the same transaction the caller's kept rows of the same kind at that row's epoch
(direct) or generation (team private key): the rows sealed to a key they gave up, kept until they had opened
the new one (v3 design, section 3.3, "The kept row of a key given up"). A failure report and a close delete
none, and nor does the write of the new row.

The kit acknowledgement names only the caller's own `active` components. A row reported must also be
served (v3 design, section 3.3); a row with an open failure report is served and may be reported by
another holder. For a verification or a close of a team row, while the row's generation still keeps its
version-2 value, the generation's classical component must match the key the caller's own version-2 row of
it opens to (v3 design, section 3.2). A failure report is never refused for it: a person who finds the
classical component wrong reports the row as failed.

A report or a close that the server takes answers `accepted`; a failure report that is only recorded
answers why: `row-verified` (the row counts now) or `failure-recorded-no-effect` (the row keeps no
version-2 form). The refusals of a report or a close, each refusing the whole statement and changing
nothing:

| Answer | When |
|---|---|
| `malformed` | the body is not one of the forms above |
| `no-such-row` | a row is not a row of the vault the statement names |
| `row-changed` | a row's epoch or the SHA-256 of its stored wrap differs from the statement's |
| `not-reportable` | the caller has no key of the vault (asked first), may not report the row, or closes it keyless |
| `classical-key-not-confirmed` | a verification or a close of a team row whose classical component is not its key |
| `failure-report-open-on-row` | a verification report names a row with an open failure report |
| `failure-report-open` | the caller already has a failure report on the row, open or recorded, not lapsed |
| `failure-report-closed` | the caller's report on the row was closed, and the row still holds those bytes |
| `failure-report-limit` | the reports would pass the caller's limit, in the vault or overall |
| `not-a-manager` | a close from a person who may not manage the vault's keys |
| `recipient-decides` | a close of a row that is not a `0x0213` team data-key row |
| `no-open-failure-report` | a close names a reporter with no failure report on the row, or a lapsed one |
| `reporter-manages` | a close names a reporter who manages the vault's keys |

The table lists the answers; where a row fails more than one rule, the first in this order is given. Before
any row: `malformed`, then `not-reportable` for a caller who holds no key of the vault; then for each row
in turn, `no-such-row`, then `row-changed`, then the row's own rules. For a verification: `not-reportable`,
`classical-key-not-confirmed`, `failure-report-open-on-row`. For a failure report: `not-reportable`,
`failure-report-open`, `failure-report-closed`, and after every row `failure-report-limit`. For a close:
`recipient-decides`, `not-a-manager`, `not-reportable`, `classical-key-not-confirmed`,
`no-open-failure-report`, `reporter-manages`. A failure report the server takes is judged for each row: a
row that keeps no version-2 form is `failure-recorded-no-effect` even if it counts, then a row that counts
is `row-verified`, else the report takes effect. The statement answers `accepted` when it takes effect on
any row it names, else `row-verified` when one of them counts, else `failure-recorded-no-effect`.

The header carries the identity MAC and `-` in both other places. A header without the identity MAC,
with a MAC in a place the operation does not use, or with a MAC that is not the one spelling of its 32 bytes
(43 base64url characters whose last one leaves its two unused bits zero) is malformed, before the challenge
is looked up. The same holds for every operation of this section and of §5.4: a MAC is spelled one way, and
a place is filled exactly when the operation uses that role.

The challenge is account-scoped, from the same account-keyed table as operation `0x07`, issued for
operation `0x08`: a server one-time P-384 key and a 32-byte nonce, with no sealed challenge, the same
lifetime and the same rate budget. It is consumed as in 14.1. The operation is in the transcript and in
the challenge row, so a proof made for one operation never passes for the other.

### 14.4 Wrap writes: operation `0x09`

Five requests write wraps of a vault, and so change what counts toward its retirement or what a member
can open (v3 design, sections 3.2 and 10.1). Only a manager who holds the keys concerned makes them:

- a version-3 wrap of any epoch or generation the vault has (back-fill), the current one included for a
  vault that keeps both forms;
- the share into a vault whose current epoch is version-3 only (v3 design, section 16.2), which writes the
  current epoch's version-3 row alone;
- the hybrid components and wraps of an earlier team generation (generation back-fill);
- a re-grant to a member's new component after the vault is protected;
- the earlier-files grant made with a share after protection (`docs/design/vault-pq-rewrap.md`, section
  7.2).

Each carries this protocol's proof under its own operation:

```
op     0x09 wrap_write
```

The transcript is §5.2's, field for field, with this operation byte. Roles: those of `share` (§5.4),
identity and current-key, against the vault's current verifier, with the state pin of §6.1. Its `h_body`
is the SHA-256 of the exact request body, which holds the rows written, so a proof authorizes exactly
those rows and no others. It never carries a verification report: a report offered under this operation
is refused, whoever makes it.

The bodies are compact JSON, with the keys in this order and no others, read as signed as 14.3 says
(written again and compared byte for byte before the challenge is looked up; any difference is malformed).
One write names a row once: two rows with one `row_id`, or with one kind, epoch, recipient and component,
are malformed. A row's `row_id` is checked as v3 design section 10 says (`row-id-in-use`,
`row-id-not-the-stored-rows`); a write that replaces a generation's components names each row of the
generation it replaces by its stored id and component:

```
back-fill, generation back-fill, re-grant
  {"vault_id":<uuid>,
   "components":[{"generation":<int>,"kind":"hybrid"|"classical","public_key":<base64>}, ...],
   "rows":[{"row_id","kind","epoch","recipient_id","component","blob"}, ...]}
earlier-files grant (vaults that are not in Team mode)
  {"vault_id":<uuid>,"grant":{"recipient_id":<uuid>,"epochs":[<int>, ...]},"rows":[...]}
share into a vault whose current epoch is version-3 only
  {"vault_id":<uuid>,"share":{"recipient_id":<uuid>},
   "row":{"row_id","kind","epoch","recipient_id","component","blob"}}
```

A classical `public_key` is the 97-byte uncompressed P-384 point; `blob` is base64. A row's `kind` is one
of `direct`, `team`, `teampriv` and `index`. Its `component` is a team generation number for a `team` row
(the hybrid `wrap` component of that generation) and a component UUID for any other kind. A new generation
gets exactly one hybrid and one classical component in the same write, or none; for the current generation
the classical key must equal the vault's team public key. A vault not in Team mode takes no components and
only `direct` and `index` rows; a vault in Team mode takes `team`, `teampriv` and `index` rows. An `index`
row is stored only when the writer holds the name-index key (an active name-index row of their own) and
the recipient has an active name-index row. A `teampriv` row is stored only while its generation's hybrid
`wrap` component is `active`, stored already or written by the same write (`generation-components-not-active`,
v3 design, section 3.2). An earlier-files grant writes one row per epoch when the
person has an `active` component, and none when they are pending. A `team` row of an epoch that lost its
version-2 wrap while its generation keeps its version-2 value is refused (`epoch-lost-its-version-2-wrap`, v3
design, section 10.1); an epoch born version-3 only is not such an epoch.

The challenge is the one of §5.1, requested with the operation `wrap_write`, under the same checks as
`share`: the caller manages the vault and holds its current key. A challenge is bound to the operation it
was issued for, so a challenge issued for `share` never serves a wrap write, nor the reverse; a distinct
operation keeps the two apart even though their roles are the same.

Every verification report, a manager's included, is an account statement (14.3), not a wrap write.

### 14.5 Envelope writes that retire a component: operation `0x0A`

A replacement of a person's private-key envelope that leaves out one of their key components retires that
component by name (`docs/design/vault-private-key-envelope-v2.md`, section 9). It deletes every wrap sealed
to the component and may lose the person whole vaults, so a session without the identity key must not be
able to make one. It carries this protocol's identity proof under its own operation:

```
op     0x0A envelope_retire
```

The transcript is 14.3's, field for field, with this operation byte:

```
T = SHA-256( L 0x00 op 0x00 cid 0x00 nonce 0x00 uid 0x00 h_id 0x00 h_body )
```

Roles: identity only; both other places of the header hold `-`. The body is compact JSON, read as signed
as 14.3 says, with exactly these six keys, in this order, each always present:

```
{"encrypted_private_key":<the new envelope, as the string stored>,"replaces":<64 lowercase hex or null>,
 "keeps":[<uuid>, ...],"retires":[<uuid>, ...],"lost_vaults":[<a vault lost>, ...],"gives_up":<uuid or null>}
```

```
a vault lost   {"vault_id":<uuid>,"epochs":[<int>, ...]}         a direct vault
               {"vault_id":<uuid>,"generations":[<int>, ...]}    a hierarchical vault
```

`replaces` is the SHA-256 of the stored envelope the writer read, `keeps` the components whose secrets the
new envelope holds, `retires` the components it retires (never none: a write that retires nothing is not
this operation), `lost_vaults` the vaults the person confirmed losing, each with the epochs (direct) or team
generations (hierarchical) of it that are lost, as the loss read named them (an empty list when none), and
`gives_up` the component in use that the person agreed to give up, one of those in `retires`, or `null`,
written out, when the write gives up none and retires only waiting keys. A body with five keys or seven, a
key twice, `gives_up` left out, the string `"null"`, or a uuid in capitals or without its hyphens is
malformed, and so is a `gives_up` that is not `null` and is not in `retires`, and a component named both in
`keeps` and in `retires` (no page sends one).
`replaces` is `null`, written out, only while nothing is stored (a restore from an older kit by an account
with a key in use and no envelope); `null` while an envelope is stored, or a hash while none is, is
`envelope-changed`.

`lost_vaults` is written in one order only, so that one loss has exactly one body. Each vault lost is an
object with exactly two keys: `vault_id` first, then `epochs` for a direct vault or `generations` for a
hierarchical one, never both and never neither. The numbers are whole numbers in ascending order, none
twice, and never none. The vaults are in ascending order of their ids, none twice; an id is lowercase, so
the order of its text is the order of its bytes. Anything else is malformed: a list of bare vault ids (the
form of the first text of this section), a vault with both lists or neither, an empty list of numbers,
numbers or vaults out of order or named twice, a number written as text, the numbers before the id, and a
third key, `whole` among them. So a proof authorizes one replacement of one envelope with one set of
retirements, one loss and one key given up: a proof made before another tab wrote the envelope fails
`replaces`, and a body that names other vaults, other epochs or generations or another key fails the MAC.

**What the confirmation binds.** The signature binds which vaults are lost and which epochs or generations
of each. The loss read (`GET /ecc/keys/loss?for=restore`, `docs/design/vault-private-key-envelope-v2.md`,
section 10, step 3) names the same thing in the same form: each vault it lists carries its `epochs` or its
`generations` beside `whole` and `files`. The page sends back what it showed, as it read it, and works
nothing out itself. Named by the read and not bound: whether a vault is lost in whole (`whole`), how many
files no other holder who may manage the vault is known to have opened, so that they may be lost for good
(`files`), and how many saved link addresses are lost (`links_lost`).
They are told to the person, never sent back. The server computes the loss again under its locks and
compares the two as sets of vault, kind and number. Anything more than was confirmed is a difference, and so
is anything less: an epoch or generation more or fewer, a vault more or fewer, and a vault whose kind changed
between the read and the write (its epochs confirmed and its generations found now, or the reverse) are each
`loss-list-differs`, and the page reads the loss again and asks again. The same epochs or generations lost
are the same loss, whatever else changed: where another epoch or generation of the vault went away in
between for another reason, so that what was lost in part is now all the person held of it, the same body is
taken.

**How long the body may be.** The route reads at most 1 MiB (1,048,576 bytes) of body, as every key route
but the wrap write; a longer body is refused before the route runs (`body-too-large`, 413). Everything but
the vaults lost takes at most 49,425 bytes: the envelope is at most 16,384 bytes, which the compact form
writes in at most three bytes each (a character outside ASCII is escaped), and `replaces`, the keys and
their names take 273 more with the two components a person can have at once named in `keeps` and
`retires`. That leaves 999,151 bytes for `lost_vaults`. A vault lost takes 68 bytes besides its numbers
with `generations` (63 with `epochs`), and one more for the comma before it; a number takes at most eleven,
since an epoch and a generation are stored as 32-bit integers (at most ten digits) and a comma comes
before each but the first. So 12,647 vaults of one epoch each fit, or 1,000 vaults of 84 epochs each, or
one vault of 90,825 epochs, each epoch of ten digits; numbers of fewer digits leave more room. Nothing bounds
how many vaults a person holds a key of: their own vault limit counts only the vaults they own, may be no
limit at all (and is at most 100,000 when set), and no limit counts the vaults shared with them, while a
deployment's limit on zero-knowledge vaults is unlimited by default. Nothing bounds how many epochs or
generations a vault has either: each rotation adds one. So a loss may be too long to confirm in one body.
The page works out the body's length before it asks for a challenge, and when it would pass 1 MiB it sends
nothing and tells the person: "This restore would lose more vaults than one confirmation can name. Nothing
was saved. Leave or delete the vaults you will not need again, or ask the people who manage them to open
them, so that fewer are lost, and try again." A passphrase change gives up a key too; for one, the page says
the same with its own first sentence: "This change would lose more vaults than one confirmation can name.
Nothing was saved. Leave or delete the vaults you will not need again, or ask the people who manage them to
open them, so that fewer are lost, and try again." The reason it gives is that the confirmation must name every
vault and every epoch or generation lost, and one request carries at most 1 MiB. Either way out makes the
loss shorter: a vault the person no longer holds a key of is not lost to them (a member's own leaving is
never refused for what it leaves unopened, v3 design, section 16.1), and an epoch or generation that
another holder who may manage the vault has opened no longer counts. A body sent anyway is
`body-too-large`; no other refusal is needed.

The challenge is account-scoped, from the same table as `0x07` and `0x08`, issued for operation `0x0A`,
with the same lifetime and rate budget; it is consumed as in 14.1. The server checks, in this order: the
header (`malformed`); the body (`malformed`); a live challenge of the caller's (`no-challenge`) issued for
`0x0A` (`other-operation`); the identity MAC (`proof-failed`); then, under the locks of section 16.1 of
`docs/design/vault-zk-hybrid-wrap-v3.md` and with the caller's components as read under them: `replaces`
against the stored envelope (`envelope-changed`); a `gives_up` that is not `null` against the caller's key
in use at that moment (`gives-up-not-in-use`); each other component in `retires` against the caller's
waiting keys at that moment (`key-in-use`); every component of the caller's in use or waiting against
`keeps` and `retires` (`components-not-kept`); and the vaults lost against `lost_vaults`
(`loss-confirmation-required`, then `loss-list-differs`). The first that fails is the answer, and nothing
changes. Each is described below; the envelope's own proof of possession is not part of this write.

- **`malformed`**, for a `gives_up` that is not `null` and not in `retires`, is answered 422: the body is
  well formed but contradicts itself. The other forms above are refused as every malformed body is.
- **`gives-up-not-in-use`** (409): `gives_up` names a key that is not the caller's key in use at that
  moment: a key retired before, a waiting key, or another person's. The key in use is given up only by
  being named here.
- **`key-in-use`** (409): a component in `retires` other than `gives_up` is not one of the caller's waiting
  keys at that moment: the key in use not named as given up, a key retired before, or another person's.
- **`components-not-kept`** (409): a component of the caller's, in use or waiting, is in neither `keeps`
  nor `retires`, so the new envelope would drop a seed without saying so.
- **`loss-confirmation-required`** and **`loss-list-differs`** (409): the server computes what the write
  would lose, under the same locks (`docs/design/vault-private-key-envelope-v2.md`, section 10, step 4): the
  vaults, and the epochs or generations of each. Only giving up the key in use loses vaults; retiring a
  waiting key loses none, since nothing is sealed to it. A vault is lost in part where an epoch or generation
  the caller holds keeps no version-2 form and no other holder counts. Another holder counts only if they may
  manage the vault and have themselves opened a wrap of that epoch or generation sealed to their key in use
  now, and said so by a verification report (14.3), or a version-2 wrap of it is left. Neither their key row
  alone nor a wrap nobody has opened counts. When that set is not empty and `lost_vaults` is, the answer is
  the first; otherwise `lost_vaults`, read as a set of vault, kind and number, must equal the set, or the
  answer is the second.

A request that was taken and is sent again is refused with `envelope-changed` and retires nothing: its
envelope is then the stored one, so its `replaces` no longer matches, and this is checked first, before the
key it gave up (now retired) is looked at.

A write with `retires` that carries a `pop` or no `0x0A` proof is refused (`retires-needs-retire-proof`), and
so is a `0x0A` proof on a write without `retires` (`retire-proof-without-retires`). The second-factor check of
the envelope write is asked before the challenge is consumed. A restore from a recovery kit that leaves out a
`pending-pop` component retires it with this proof too, with `gives_up` `null`, and so does a passphrase
change or a set-up that finds a `pending-pop` component: it leaves that component's seed out. A passphrase
change whose envelope lacks the seed of the component in use gives it up, once the person has agreed, as a
restore does. A rewrite retires nothing, and neither does a passphrase change while no component waits and the
envelope holds every seed: they carry the envelope-change proof and name every component in `keeps`. A server
that predates this operation refuses such a write, because it has no `pop`.

The write's audit rows go in its own commit, so that both are written or neither: `zk_key_components_retired`
(the components retired, the one given up, and how many vaults it lost and rows it kept and deleted) and
`zk_passphrase_changed`, as every envelope write is recorded. A row that cannot be written stops the write,
which is then busy. A proof that fails writes `zk_key_update_pop_failed` with its reason, as the envelope-change
proof's failures do.

### 14.6 What the first text of section 14 said that no longer holds

The first text of 14.5 was replaced on 2026-12-23. What it said, and what holds instead:

- **The body had five keys**, `{"encrypted_private_key", "replaces", "keeps", "retires", "lost_vaults"}`.
  It has six: `gives_up` follows `lost_vaults`, always present, `null` written out. A five-key body is
  malformed, so a page that writes the first body is refused before any challenge is consumed.
- **`lost_vaults` was a list of vault ids**, so a vault confirmed lost in part and one lost in whole gave the
  same body. Each vault lost now names its epochs or generations, in one order, and the server compares
  them too. A list of bare ids is malformed. No release took the first form, so the operation stays `0x0A`.
- **The checks after the identity MAC ended at `envelope-changed`**, and which components and vaults a write
  may name was left to the envelope design. 14.5 now names each check and its place in the order.
- **A write that retires a component took that component's row first.** The order of the locks is now
  that of section 16.1 of `docs/design/vault-zk-hybrid-wrap-v3.md`: the vault rows in id order, then the
  account row, then the components.
