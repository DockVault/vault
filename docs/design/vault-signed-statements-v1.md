# Signed statements and key bundles, version 1

Status: **design only.** No build signs or verifies anything this document describes. The signature suite
it uses, `0x0c01` `dv-sig-ecdsa-p384-sha384`, is `reserved` in `docs/crypto-suites.json` and stays reserved
(no `body`, no `params`, no `label`, no `source`) until the release that ships the verifier moves it, in the
same change, as section 10 says. Section 13 lists what is not settled.

`tests/test_signed_statements_v1_doc.py` holds this document to the registry and to the client crypto-error
contract: the suite it names exists and is reserved, the prefixes keep the rules of section 4, the field
tables and the sizes of section 6 agree, the reading steps are in the order of section 8, and the example of
section 7 is recomputed from the rules here and its signature checked.

Frozen vectors are in `tests/fixtures/crypto/signed-statements-v1/`, made once by the test-only reference in
`tests/signed_statements_reference.py`; `tests/test_signed_statements_v1_vectors.py` holds this document, the
reference and the vectors to each other. Every key in them is derived from a name and protects nothing. ECDSA
draws a fresh nonce for each signature, so the vectors were signed with deterministic nonces and each is signed
again to the same bytes; each frozen signature is verified by pyca, by a second verifier written from FIPS 186-5,
and by Node's WebCrypto. A refusal vector gives the answer and the step of section 8.

## 1. What this adds, and what it leaves alone

A member's browser takes from the server every public key it wraps a data key to, and every fact about a
vault's keys: which epoch the vault is at, which team keys belong to that epoch, whether the owner reset the
vault's key, and which key types the vault uses. The key proof (`docs/design/vault-zk-key-proof-v1.md`)
makes a key change prove that its maker held the keys, and its key check and lineage tag let a member
confirm the data key it was given. None of it lets a member confirm a **public** key: a server, or someone
who can write to its database, can hand a member another account's key, or a team key of its own, and the
next wrap is made to it. The hybrid wraps (`docs/design/vault-zk-hybrid-wrap-v3.md`, section 14) leave the
same gap, and one more: a server can serve only a vault's classical wraps and say nothing of its hybrid ones.

Version 1 adds a signing key for each account and four kinds of statement the account signs with it:

- **key epoch:** a vault's epoch, its key check, the team keys or the proof key of that epoch, and the wrap
  suites its data key is wrapped with;
- **reset:** an owner's reset of a vault's key, naming the epoch it installs;
- **key bundle:** every public key the account holds;
- **vault suite:** the key types a vault uses, all of them, each time one is turned on or off.

A statement is bytes: the server stores and serves it, and a browser checks it against the signer's key.
It is additive. Every key, wrap, proof, key check and lineage tag stays as it is, and nothing a reader does
today changes.

In scope: the signing key and where its halves are kept; the bytes; the message each signature covers and
its domain-separation prefix; the four types and the rules each field keeps; the sizes; a worked example;
the verifier's checks and their order; what a verifier answers for each failure under the client
crypto-error contract (`docs/design/vault-client-crypto-errors-v1.md`); the writer's checks; the registry;
and what an older reader does.

Not in scope: the tables and routes that store and serve statements; when a client asks for them; how a
person first comes to trust another person's key, and what a page shows them; and signature suites other
than `0x0c01`. The header names its suite, so a later suite needs no new version (section 10).

## 2. The signing key

Each account has a signing key: ECDSA on the curve P-384 with SHA-384 (FIPS 186-5), the registry's
`0x0c01` `dv-sig-ecdsa-p384-sha384`. The browser makes it with WebCrypto (`ECDSA`, `namedCurve` `P-384`)
and it never leaves the browser unsealed. It is a key of its own: the account's P-384 key `0x0101` is an
ECDH key, which WebCrypto does not let sign, and a key is used for one algorithm only. The page imports
the private half **non-extractable, with the usage `sign` alone**: once unlocked, it can sign and do
nothing else, and no script of the page can read it out again. Its PKCS#8 encoding is the one the
`0x0101` record uses, so what keeps the two records apart is the envelope's authenticated suite id and
generation of each record, never their bytes.

- **Generation.** 1 for an account's first signing key, then 2, 3, ... for each that replaces it; 1 to
  2^31 - 1. Generations count per account, whatever the key's signature suite: a key of a later suite
  takes the next generation, as any new key does. Section 5.3 says how a key hands over to the next.
- **The private half** is a key record of the account's private-key envelope of version 2
  (`docs/design/vault-private-key-envelope-v2.md`, section 3.6): key suite `0x0c01`, the signing key's
  generation, and as its secret the PKCS#8 (DER) encoding of the P-384 private key, the encoding the
  `0x0101` record uses. A reader that uses the record checks that the public point it gives is the one the
  account registered for that generation, as it does for `0x0101`.
- **The public half** is the 97-byte uncompressed point (SEC 1, section 2.3.3: `0x04 || X || Y`). It is
  registered as a `user_key_components` row (`docs/design/vault-zk-hybrid-wrap-v3.md`, section 3.1) with
  `key_suite_id` `0x0c01` and the key's generation.
- **The key hash** names a key: the SHA-384 of its public key bytes in their one form: for a P-384 key the
  97-byte uncompressed point, for a hybrid key its 1,665 bytes (`docs/design/vault-zk-hybrid-wrap-v3.md`,
  section 2). A key is registered only in that form. A statement names its signer, and every key it
  speaks of, by key hash and never by a database row id: a verifier can compute a hash from the key it was
  handed, and cannot check that a row id means the key the server says it does.
- **Hashing a key one was served.** A caller that compares a served key with a statement takes the bytes
  it was served, checks them in that form (a P-384 point of 97 bytes beginning `0x04`, on the curve; a
  hybrid key of 1,665 bytes whose point keeps the same rule), and only then hashes them. A 49-byte
  compressed point is refused, never decompressed and hashed: the same key would then have two hashes, and
  a caller that hashed what it was served could not compare it with a statement.

The signing key signs statements and nothing else. Every message it signs begins with one of the prefixes of
section 4.

## 3. The bytes

```text
statement = header (8) || signer block || fields || signature
```

### 3.1 The header

| Offset | Bytes | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `DVST` (`44 56 53 54`) |
| 4 | 1 | version | `0x01` |
| 5 | 1 | type | `0x01` key epoch, `0x02` reset, `0x03` key bundle, `0x04` vault suite |
| 6 | 2 | suite | the signature suite, big-endian: `0x0c01` |

The version is read before anything the version defines (the contract's amendment of 2026-11-25): a later
version is unsupported at any length, whatever its other bytes are.

### 3.2 The fields

After the header come the signer block (3.3) and the type's fields (section 5), in the order their tables
list, every one present and none repeated. Each is a 2-byte big-endian length and then that many bytes.
After the last field there is the signature and nothing else. Every field has one encoding:

| Encoding | Bytes | Rule |
|---|---|---|
| `uuid` | 36 | lowercase, hyphenated ASCII: 8, 4, 4, 4 and 12 hexadecimal digits |
| `u8` | 1 | an unsigned integer |
| `u16` | 2 | an unsigned integer, big-endian |
| `u32` | 4 | an unsigned integer, big-endian |
| `hash` | 48 | a SHA-384 output |
| `check` | 32 | a key check, `dv-keycheck-dek-v1` (`0x0711`) |
| `list` | entries times their size | whole entries of a fixed size, within the type's bounds, strictly ascending |

A length other than the encoding's size is malformed, and so is a list whose length is not a whole number of
entries. The length of a fixed-size field says nothing a reader does not know; it is there so that every field
is read the same way. With one encoding for each value and every field in a fixed order, a set of values has
exactly one statement, and the bytes a writer signs are the bytes every reader parses.

### 3.3 The signer block

Three fields open every statement:

| Field | Encoding | Holds |
|---|---|---|
| `signer_id` | `uuid` | the account that signed |
| `signer_generation` | `u32` | the generation of its signing key, 1 to 2^31 - 1 |
| `signer_key_hash` | `hash` | the key hash of that signing key |

### 3.4 The signature

The signature of suite `0x0c01` is 96 bytes: `r || s`, each a 48-byte big-endian integer. This is the form
WebCrypto's ECDSA gives and takes (IEEE P1363), not DER.

- It is ECDSA over the message of section 4 with SHA-384 (FIPS 186-5, section 6.4). P-384's order is 384
  bits, as long as SHA-384's output, so the whole hash is the integer the signature is computed on.
- 1 <= r < n, and 1 <= s <= (n - 1) / 2, where n is the order of P-384. ECDSA accepts both s and n - s;
  the format accepts only the lower one, so a statement that verifies has exactly one signature. Without
  the rule, anyone could turn a stored statement into a second one with different bytes that verifies
  too. WebCrypto's signatures carry either; a writer whose s is in the upper half replaces it with n - s,
  which is still a valid signature of the same message.
- A writer's nonce is WebCrypto's, which is random. Nothing in the format depends on how it was drawn.

## 4. The message and the prefixes

What a signature covers is the type's prefix, one zero byte, and every byte of the statement before the
signature:

```text
message = prefix (of the type) || 0x00 || header || signer block || fields
digest  = SHA-384(message)
```

| Type | Name | Prefix | Bytes |
|---|---|---|---|
| `0x01` | key epoch | `dockvault-key-epoch v1` | 22 |
| `0x02` | reset | `dockvault-key-reset v1` | 22 |
| `0x03` | key bundle | `dockvault-key-bundle v1` | 23 |
| `0x04` | vault suite | `dockvault-vault-suite v1` | 24 |

The prefixes are ASCII, and none is another, or begins another, or contains a zero byte, so the zero byte
ends each. None is a label of any other use of a key in this project. A message of one type is therefore
never a message of another type, nor of anything else the key could be asked to sign.

The type is in the header as well, which tells a reader what to parse. A verifier builds the message from the
type it **expects**, never from the header's type byte, and compares the two first (section 8, step 4). So a
statement of one type cannot verify as another, even through a verifier that did not compare them.

A statement is named by its **digest**. The signature is not part of the name: a reset names the key epoch
statement it installs by digest (section 5.2), and that name holds whichever signature the statement carries.

## 5. The statement types

A rule this section gives for a field is part of reading: a statement that breaks one is malformed (section 8,
step 6), however good its signature. In every suite field, `0x0000` and `0xffff` are never a suite; a suite
the reader's registry lists under a kind the field does not allow is malformed; and a suite the reader's
registry does not list is kept and never interpreted, so a later key type or wrap suite does not need a new
version. Kept is not ignored: a build that would wrap with a statement naming a suite it does not implement
makes no wraps at all (section 8.1).

Which accounts a verifier accepts as the signer of each type (a vault's owner, its administrators, the member
who rotated its key) is the caller's rule, not the format's: the caller passes the signer to check against
(section 8).

### 5.1 Key epoch (`0x01`)

The account that makes a vault's epoch (by creating the vault, by rotating its key, or by setting up an epoch
made before key proofs) signs a statement of it:

| Field | Encoding | Holds |
|---|---|---|
| `vault_id` | `uuid` | the vault |
| `mode` | `u8` | `0x01` direct, `0x02` hierarchical |
| `epoch` | `u32` | the data key's epoch, 1 to 2^31 - 1 |
| `team_generation` | `u32` | 0 if direct; if hierarchical, the team generation it is wrapped to, 1 to 2^31 - 1 |
| `key_check` | `check` | the epoch's key check under its data key, over the vault and the epoch |
| `components` | `list` | 1 to 8 entries of 51 bytes: role (`u8`), key suite (`u16`), key hash (48) |
| `wrap_suites` | `list` | 1 to 16 entries of 2 bytes: each a wrap suite this epoch's keys are wrapped with |

- **The key check** is `dv-keycheck-dek-v1`, as the key proof's section 3.5 computes it. A hierarchical
  vault stores none today; its statement's signer computes it the same way. It names the data key without
  revealing it: a member whose data key reproduces it holds the key the signer installed.
- **The components.** Role `0x01` is `wrap` (data keys are wrapped to it) and `0x02` is `proof` (it verifies
  key proofs only), as `vault_team_key_components` names them. Each key suite is a key type (kind `key`).
  The entries are strictly ascending by (role, key suite), so each role has one key of each type.
- **Direct:** `team_generation` is 0 and there is exactly one component: role `proof`, key suite `0x0101`,
  the hash of the epoch's proof key's point (the key proof's section 3.2).
- **Hierarchical:** `team_generation` is at least 1 and at least one component has role `wrap`: the team
  keys of that generation, which a member wraps the data key to when it shares the vault.
- **The wrap suites** are strictly ascending, each of a `wrap-` kind. They are every suite the epoch's data
  key, team private keys, name-index key and link tokens are wrapped with. A member that finds a suite here
  of which the server served no wrap knows something was left out: the server cannot serve only a vault's
  classical wraps without that being seen.
- **The epoch is the sequence.** Epochs only rise, so a verifier with memory keeps, for each vault, the
  highest epoch it has applied and the digest of the key epoch statement it accepted for each epoch. A key
  epoch statement of a lower epoch is stale, and a second statement of an epoch it accepted, with another
  digest, is `wrong-subject` (section 8, step 10): a server cannot take a member back to the epoch before a
  removal, nor show two members two different statements of one epoch, to a verifier that has seen the
  later or the other one.

### 5.2 Reset (`0x02`)

When an owner resets a vault's key and can no longer open the previous epoch's data key, the new epoch has no
lineage tag (the key proof's section 4.4). The owner signs a reset in its place:

| Field | Encoding | Holds |
|---|---|---|
| `vault_id` | `uuid` | the vault |
| `previous_epoch` | `u32` | the epoch reset, 1 to 2^31 - 2 |
| `new_epoch` | `u32` | `previous_epoch` + 1 |
| `previous_epoch_statement` | `hash` | the digest of the key epoch statement of the epoch reset, or 48 zero bytes |
| `new_epoch_statement` | `hash` | the digest of the key epoch statement of the new epoch |

A caller that verifies a reset also verifies the key epoch statement it names, and checks that its digest is
`new_epoch_statement` and that its vault and epoch are the reset's `vault_id` and `new_epoch`. The reset also
names the statement of the epoch it resets, so it belongs to one branch: a caller that accepted a key epoch
statement for that vault and `previous_epoch` checks that its digest is `previous_epoch_statement`. 48 zero
bytes say that the epoch reset has no key epoch statement (an epoch made before statements); a caller that
holds one for it does not accept such a reset.

### 5.3 Key bundle (`0x03`)

An account signs the list of its public keys:

| Field | Encoding | Holds |
|---|---|---|
| `sequence` | `u32` | 1 to 2^31 - 1, higher with each bundle the account signs |
| `components` | `list` | 2 to 16 entries of 54 bytes: key suite (`u16`), generation (`u32`), key hash (48) |

- Each key suite is a key type or a signature suite (kind `key` or `signature`); the entries are strictly
  ascending by (key suite, generation).
- At least one entry is the account's P-384 key, `0x0101`.
- One entry is the signer's own key: the header's suite, the signer's generation and the signer's key hash.
- Besides it, at most one entry is of a signature suite (kind `signature`), and its generation is the
  signer's generation + 1: the key it hands over to. A bundle of the highest generation lists none.
- **Handing over to a new signing key.** The key of generation n signs a bundle that lists itself and the key
  of generation n + 1; then the new key signs bundles that list itself alone. A verifier that holds generation
  n accepts generation n + 1 only through such a bundle. Once it has applied that bundle, it holds n + 1 as
  the account's pinned generation, and a statement signed by a key of a lower generation is `wrong-signer`
  (section 8, step 8): a stolen key of generation n stops counting for every verifier that saw the handover.
  An account that has lost its signing key has no key to hand over with; section 13 leaves that case open.
- A verifier keeps the highest sequence it has applied for each account, and a bundle at or below it is
  stale (section 8, step 10). A server cannot serve an older bundle, one without the account's hybrid key
  for instance, to a verifier that has seen a later one.

### 5.4 Vault suite (`0x04`)

An owner or an administrator turns a key type on or off for a vault, and signs the whole list of the key types
that are on:

| Field | Encoding | Holds |
|---|---|---|
| `vault_id` | `uuid` | the vault |
| `key_suites` | `list` | 0 to 16 entries of 2 bytes: every key type that is on, besides `0x0101` |
| `sequence` | `u32` | 1 to 2^31 - 1, higher with each statement of this type for the vault |

- Each entry is a key type (kind `key`) other than `0x0101`, which is always on; the entries are strictly
  ascending. An empty list says that only `0x0101` is on.
- **The latest statement is the whole state.** Each statement lists every key type that is on, not the one
  that changed, so a verifier needs no earlier statement to know the vault's key types. A verifier keeps the
  highest sequence it has applied for each vault, and a statement at or below it is stale: refusing it loses
  nothing, because the later statement already says all of it.
- While the latest statement it holds lists a key type, a member's browser does not make a vault's wraps
  without that type: a server cannot have it wrap the data key to classical keys alone.

## 6. Sizes

The header is 8 bytes, the signer block 94 (36, 4 and 48, each with its 2-byte length) and the signature of
`0x0c01` 96. A message is the statement without its 96-byte signature, plus the prefix and its zero byte.

| Type | Bytes | Fewest | Most |
|---|---|---|---|
| key epoch | 289 + 51 x components + 2 x wrap suites | 342 | 729 |
| reset | 348 | 348 | 348 |
| key bundle | 206 + 54 x components | 314 | 1,070 |
| vault suite | 244 + 2 x key suites | 244 | 276 |

A reader refuses a statement longer than **65,536 bytes** before it reads any field (section 8, step 3). No
statement of `0x0c01` comes near it; the ceiling bounds a reader's work, and leaves room in version 1 for a
later signature suite: an ML-DSA-87 signature is 4,627 bytes, and the largest SLH-DSA one 49,856.

## 7. Example

A vault suite statement: the owner turns the hybrid key type on for a vault, so the list of the key types
that are on is that one. The signing key is a public test
key of the frozen vectors, and protects nothing. The signature was made with a deterministic nonce, so it can
be made again; a writer's nonce is random, and a verifier cannot tell the two apart.

```text
type              0x04 vault suite
suite             0x0c01
signer id         0d9e8f7a-6b5c-4d3e-9f2a-1b0c9d8e7f6a
signer generation 1
signer key        04a9d642d77614b94960c39f5390c630f918cca480e17fa452bce99150a500b2fefb0ee8619a4aead1eb9b0a23b02362
                  b585cec2ffdf1dd694fd357d2f7a544c4c742ed39e25be8d973a3fc131297db48da628415325d047f2d44883ece8667a
                  1e
vault id          6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b
key suites        0x0102
sequence          1
header (hex)      4456535401040c01
statement bytes   246
message bytes     175
unsigned (hex)    4456535401040c01002430643965386637612d366235632d346433652d396632612d3162306339643865376636610004
                  0000000100309d7cb6c15710dc80c3c5fb7009c96f8389d7861006d70fb0ec0a439225bc9b120724ec16831aa09209f8
                  7ae33807c35c002436663163326139652d336234642d346535662d386137622d39633064316532663361346200020102
                  000400000001
digest            59b61e7c727f39e1e11c63a71bc0730ffb919c5254dffeecda7ee637cdeb0acb763238fb9cca039ea2994075c394e7c9
signature (hex)   419eb67818b5cf07db1da350580c59670b97be221e7673144d390c1d36053dfda21616e11b77fa7bcd1bb94cd36899e1
                  1bfd83a3e223aa264f97b0c3b38b0cf97cb9fb708bcd966f2d26f5edf9d1b7271e963713130fbb7fb667de14acacba05
```

The statement is the unsigned bytes and the signature. The message is `dockvault-vault-suite v1`, a zero byte
and the unsigned bytes.

## 8. Verifying, and the answer for each failure

A caller passes a verifier:

- the statement's bytes;
- the type it expects;
- the signer to check against: an account id, a signing key's generation and its public key, which the caller
  takes from what it holds (a key it pinned, or the account's verified key bundle) and never from the
  statement;
- optionally, the values it holds itself for fields of that type (the vault it is opening, the key check its
  data key gives), and for a key bundle or a vault suite statement the highest sequence it has applied;
- optionally, for a key epoch statement or a reset, the highest epoch it has applied for the vault, and for a
  key epoch statement the digest of the statement it accepted for that vault and epoch;
- optionally, for a key epoch statement or a key bundle, the public keys it was served for the components,
  each with its key suite;
- optionally, for the signer's account, the strongest signature suite it has seen in a verified bundle of that
  account, and the generation it holds pinned for it (section 5.3).

The verifier runs these steps in order, and the first that fails gives the answer. Everything that needs no key
comes before the signer and the signature.

1. **family**: fewer than 8 bytes, or not the magic: `malformed`.
2. **version**: above 1: `unsupported`, at any length and whatever follows. 0: `malformed`.
3. **size**: more than 65,536 bytes: `malformed`.
4. **type**: not a type of section 4: `malformed`. Not the type the caller expects: `wrong-type`.
5. **suite**: `0x0000`, `0xffff`, or a suite the registry lists under a kind other than `signature` (a
   passkey's, a provider's token's, a key type, a wrap): `malformed`. A signature suite this build does not
   implement, reserved or not listed: `unsupported`.
6. **fields**: each field present, in order, of its encoding's size, keeping every rule of sections 3.3 and
   5, and then exactly the suite's signature length left: otherwise `malformed`.
7. **signature encoding**: r or s out of the range of section 3.4, s in the upper half included: `malformed`.
8. **signer**: the caller's public key is a point of P-384 and its suite is the statement's, and the
   statement's `signer_id`, `signer_generation` and `signer_key_hash` are the caller's account, generation and
   that key's hash; the suite is not weaker than the strongest the caller has seen for the account (section
   10), and the generation not below the one it holds pinned: otherwise `wrong-signer`.
9. **signature**: ECDSA with SHA-384 over the message of the expected type does not verify: `bad-signature`.
10. **subject**: a field differs from the value the caller holds, a served key's hash (section 2) is not
    the one its component names, or a key epoch statement's digest is not the one the caller accepted for
    that vault and epoch: `wrong-subject`. A sequence at or below the highest the caller has applied, or an
    epoch below the highest it has applied (a key epoch statement's epoch, a reset's new epoch): `stale`.

**The answers.** A verifier answers its caller with one of three results, and raises no error for a statement,
as `verifyKeyLineageTag` answers false rather than raising (the contract's section 4.1):

| Result | When | What the caller does |
|---|---|---|
| `verified` | every step passes | uses the statement's fields |
| `unsupported` | step 2 or step 5 | treats it as not verified; the page says it cannot be checked here, and to update |
| `unverified` | any other step | treats it as not verified; the reason is a diagnostic |

The reason of an `unverified` result (`malformed`, `wrong-type`, `wrong-signer`, `bad-signature`,
`wrong-subject` or `stale`) goes to the diagnostics, not into the sentence a person reads. Every input is
public, so the reason reveals nothing a server does not know.

- **`unsupported` follows the contract's amendment of 2026-11-25.** A later version, or a signature suite this
  build does not implement, means the page is older than the data, and updating helps: the page tells the
  person to reload the page or update the desktop app, and uses no word of damage. A suite this build
  implements but the caller did not expect (not the suite of the signer's key) is `wrong-signer` at step 8,
  never `unsupported`: updating cannot help.
- **Neither result is a pass.** For every decision a caller takes (to wrap a key, to accept a key, to show a
  key as confirmed) `unsupported` and `unverified` count as not verified, and the caller does what it does
  without a statement.
- **What a server can choose.** A server that wants a statement not to count can withhold it, damage it, or
  claim a later version. It can choose which of the two notices a person sees; it cannot make a statement it
  did not get from the signer count as verified.

The verifying operation raises only two codes of the contract: `CRYPTO_UNAVAILABLE` without a usable
WebCrypto, and `INVALID_INPUT` when the caller passes something no statement could be checked against (a type
that is not one of section 4, a malformed account id or generation, a value for a field the type does not
have, a sequence, an epoch, an accepted digest or served keys for a type without one, or something other
than bytes). Its default is
`CRYPTO_OPERATION_FAILED`. No new code is added; section 13 leaves that question open.

### 8.1 Using a statement to wrap

A verified statement says what a vault's keys are; a caller about to wrap a key with what it says applies one
more rule. If the latest vault suite statement lists a key type this build does not implement, or a key epoch
statement names a wrap suite, or a `wrap` component of a key type, that this build does not implement, the
build makes **no** wraps for that vault or that epoch. It answers `unsupported`, as for a later version: the
page says to reload or update, and never falls back to the suites it knows, which would make exactly the
classical-only wraps the statement is there to prevent. This is the caller's rule, not a step of section 8:
the statement is verified either way, and only the decision to wrap with it waits for an update.

## 9. Signing

A writer, before it signs:

1. checks every rule of sections 3 and 5 for the fields it was given, the account id's form and the ceiling,
   and raises `INVALID_INPUT` for a field that breaks one. A vault suite statement lists every key type that
   is on, never the change alone;
2. checks that its signing key is the one the account registered for its generation: `KEY_UNUSABLE` for a key
   it cannot import, `KEY_MISMATCH` for another key;
3. builds the header, the signer block and the fields;
4. signs the message of section 4 with ECDSA and SHA-384, and replaces s with n - s when s is in the upper
   half;
5. reads its own statement back through section 8, against its own key, before it gives it to the server.

The signing operation's default is `CRYPTO_OPERATION_FAILED`.

## 10. Registry entries

| Suite | Name | Kind | Status | Used for |
|---|---|---|---|---|
| `0x0c01` | `dv-sig-ecdsa-p384-sha384` | `signature` | reserved | the signing key and every statement's signature |

It stays `reserved`, with no `label`, `params`, `body` or `source`, until the release that ships the verifier
moves it in the same change. Nothing else here needs an entry: the four types and their prefixes are fixed by
this version.

The other signature suites the registry reserves (`0x0c02` to `0x0c06`) would each be a suite of this version:
a design of its own gives its signature's encoding, length and range rules. Each is post-quantum and counts
as stronger than `0x0c01`; their order among themselves is set by the design that adds the second. A passkey's
suites (`0x0c11` and on) and a provider's token suites (`0x0c21` and on) are of other kinds and never sign a
statement. Already fixed for them:

- **An account moves to a later suite by a handover** (section 5.3): its key takes the next generation, the
  handover bundle is signed by the current key and lists the new one, and from then on the account's
  statements are signed by the new key alone.
- **No downgrade.** A verifier keeps, for each account, the strongest suite it has seen in a verified key
  bundle of that account. From then on a statement signed with a weaker suite is `wrong-signer` (section 8,
  step 8): someone who can forge ECDSA cannot fall back to it once the account has moved on.
- **A composite suite signs with both halves.** `0x0c04` (ML-DSA-65 with ECDSA P-384) signs the whole message
  of section 4, the header that names `0x0c04` included, under each half, and verifies only when both halves
  verify. Because the header's suite is inside the signed bytes, the ECDSA half cannot be lifted out and
  presented as a statement of `0x0c01`.

## 11. What an older reader does

No release reads a statement, so none is affected by one. The private-key envelope's reader of version 2 keeps
a `0x0c01` record byte for byte and never interprets it (its section 3.6). A reader of `user_key_components`
that does not know a key suite does not use its rows. A verifier of version 1 given a later version answers
`unsupported` at any length.

## 12. What this does not prevent

- **A withheld statement.** A server that serves no statement leaves a verifier nothing to check. What a
  missing statement means is the caller's to decide, by the rules that require one.
- **First contact.** A verifier that has never held an account's signing key trusts the first one it is given,
  unless a person compares the key's hash with its owner by another channel. How a page shows that is not
  defined here.
- **A compromised browser** signs whatever the person's own page is made to sign.
- **A stolen signing key**, taken with the envelope and its passphrase, signs until the account hands over to a
  new key. A verifier that holds the old key sees the handover.
- **A verifier with no memory.** `stale` needs the highest sequence a verifier kept; a new device starts with
  none. A server can show different members different, older, validly signed statements, and each member can
  tell only against what it has seen.
- **A quantum computer.** ECDSA on P-384 falls to the computer that breaks P-384's key agreement. A statement
  of `0x0c01` is as strong as a classical signature; a post-quantum suite is a later suite of this version.

## 13. What is not settled

- **The codes.** The verifier answers three results and adds no code. Whether the contract should gain a pair
  of codes for statements (one for a statement from a later version, one for any other failure) is open.
- **The key hash, not a row id.** A statement binds its signer and its components by key hash and generation.
  A row id would be shorter, but a verifier cannot check it.
- **The low-s rule.** WebCrypto's signatures carry either s, so every writer folds; another library's verifier
  accepts the folded signature too, as it is still a valid one.
- **The ceiling** of 65,536 bytes.
- **Which accounts sign each type**, and what a caller does with a missing or unverified statement: the design
  that first requires statements sets both.
- **A lost signing key**, which cannot hand over to a new one.
- **Storing and serving statements**, and when a client asks for them.
- **Live checks.** The frozen vectors verify under pyca, under a second verifier written from FIPS 186-5 and
  under Node's WebCrypto; no browser, phone or desktop app has verified one yet.
