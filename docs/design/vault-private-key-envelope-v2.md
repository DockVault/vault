# Account private-key envelope, version 2

Status: **read, and written beside a post-quantum key.** The browser reads a version-2 envelope (section 14,
step 2), with the key derivation of `dv-envkdf-pbkdf2-sha256` only. The web app writes one, by sections 8 to 10,
for a person whose post-quantum key it makes or keeps, and only on a server that has the routes for such keys; to
any other it writes version 1's formats as before (`static/js/zk-hybrid-keys.js`, `static/js/zk-hybrid-page.js`).
Before the first one for a person, the page checks that it can take every step to the key, up to the answer that shows
the server it holds it (`readyForHybridKey`). Where it cannot, it writes no version-2 envelope.
The envelope suite `dv-envelope-v2` (`0x0503`) is `allowed` in `docs/crypto-suites.json`, with its parameters and
source, as section 13 says. Section 16 lists what is not settled.

This is the successor of `vault-private-key-envelope-v1.md`, which defines version 1 and the legacy shape, and
whose rules for those two do not change. It is not `vault-zk-envelope-v2.md`: that document defines version 2
of the key wraps (the `DVZ2` family), a different format that only shares a number with this one.

`tests/test_private_key_envelope_v2_doc.py` holds this document to the registry, to its own tables and to
the bounds it borrows from the shipped code. Frozen vectors are in
`tests/fixtures/crypto/private-key-envelope-v2/`, made once by the test-only reference in
`tests/private_key_envelope_v2_reference.py`; `tests/test_private_key_envelope_v2_vectors.py` holds this
document, the reference and the vectors to each other, and opens the vectors a second time on the browser's
platform (`tests/js/private_key_envelope_v2.js`, WebCrypto under Node).
`tests/test_private_key_envelope_v2_reader.py` holds the shipped reader in `static/js/ecc_crypto.js` to the
same vectors, refusal by refusal, and `tests/test_private_key_envelope_v2_writer.py` opens what the module's
writer wrote with that reference.

## 1. What this adds, and what it leaves alone

A person who uses zero-knowledge vaults holds a P-384 key pair. The private key is stored on the server only
inside the *envelope*: a JSON text the browser encrypts under a key derived from the person's passphrase, and
which the server stores and returns without reading it. Version 1 holds exactly one key, as PEM text, under
one passphrase.

Version 2 holds **a list of key records**, so that the keys a person gains later (the hybrid key of
`vault-zk-hybrid-wrap-v3.md`, an account signing key) travel in the same envelope, and a key type added later
is one more record rather than a new envelope version. It also separates **how the envelope is unlocked**
from what it holds: a random *envelope key* encrypts the records, and each way of unlocking is a *slot* that
holds the envelope key sealed under its own key. Version 2 defines two slots:

- the **passphrase slot**, which names its key derivation by registry suite and its cost;
- the **PRF slot**, for unlocking with a passkey. Its framing is defined here so that every reader keeps one
  intact, but no reader of this version unlocks with it (section 3.4).

What stays: the primitives (PBKDF2 for the passphrase, AES-256-GCM for every seal), the 600,000-iteration
work factor, the account's P-384 key and its registration, every vault wrap, and the server's part: it stores
and returns the text verbatim, at most 16,384 bytes. The release that writes this version has the server read
one thing in it, the top-level member `v`, and nothing deeper (section 9). Version 1 and legacy envelopes keep
their readers and their rules exactly.

What is new about the work factor: version 1 accepts any iteration count from 1 to 10,000,000, so a weak
envelope can exist. Version 2 has a **reader floor frozen at 600,000** (section 4.1): no version-2 envelope
below it can ever be read, so none can ever be stored in place of a working one (section 9).

## 2. Where the envelope sits

A version-2 envelope is a JSON object with exactly two members:

```json
{"v":2,"env":"<canonical base64 of the bytes of section 3>"}
```

- `v` is the integer 2. Every envelope version after version 1 keeps an integer `v` and stays a JSON object
  of at most 16,384 UTF-8 bytes, so that a reader recognises a later version before anything else
  (`vault-client-crypto-errors-v1.md`, the amendment of 2026-11-25).
- `env` is the canonical base64 (standard alphabet, padded, no whitespace) of the bytes of section 3, at most
  12,000 bytes once decoded. With the 16 bytes of the JSON around it, that keeps the text under 16,384 bytes,
  the bound the server applies to the stored text and every reader checks first.
- A writer writes exactly the text above: `v` first, no whitespace. The proof that binds a replacement to the
  bytes the server stores (`vault-private-key-update-pop-v1.md`) is a digest of this text, and the read-back of
  section 9 compares it byte for byte. A reader accepts any JSON spelling of the same object.

The bytes are binary, not JSON members, so that a record a reader does not understand can be kept byte for
byte: a JSON member could not be written back without re-encoding it, and every seal here binds exact bytes.

## 3. The bytes

```text
envelope   = header || outer record ... || body
header     = magic "DVPK" (4) || version 0x02 (1) || outer record count (1)
outer      = type (2) || length (2) || value (length bytes)
body       = nonce (12) || AES-256-GCM(envelope key, key records) || tag (16)
key record = key suite (2) || generation (4) || secret length (4) || secret
```

Every integer is big-endian and unsigned.

### 3.1 The header

Six bytes: the magic `DVPK`, the version byte `0x02`, and the number of outer records that follow, 1 to 16.
The magic and the version are bound into every seal (section 5), so a slot or a body cannot be moved into
another format. The version byte must be 2: the JSON `v` decides which reader runs, and these bytes must agree
with it.

### 3.2 Outer records

Outer records are outside the encryption and are read before any key is derived. Each is a type, a length
(1 to 2,048) and a value.

| Type | Record | How many |
|---|---|---|
| `0x0001` | the passphrase slot (3.3) | exactly 1 |
| `0x0002` | a PRF slot (3.4) | 0 to 8 |
| any other but `0x0000` | a record a later version defines | kept, never used |

- Outer records are in ascending order of type; records of one type stay in the order they were written.
- `0x0000` is never a type.
- **A record of a type the reader does not know is kept byte for byte, in place, by every rewrite
  (section 8)**; a passphrase change drops it, with the PRF slots. For that to be safe, a later version may
  add an outer record only if a reader that ignores it still reads everything else correctly: another way of
  unlocking, for example. A change to how the body or another record is read is a new envelope version, never
  a new record type.
- The body's seal binds every outer record (section 5), so a changed, added, removed or reordered outer record
  makes the body fail to open, which is reported as damage, not as a wrong passphrase (section 7).

### 3.3 The passphrase slot

```text
KDF suite      2    an envelope-kdf suite of the registry
cost length    1    at least 1
cost           n    the KDF's cost, laid out as the KDF suite says (section 4)
salt           32
nonce          12
wrapped        48   AES-256-GCM(slot key, envelope key (32)) || tag (16)
```

The slot key is the KDF's 32-byte output over the passphrase and the salt at the cost the slot names
(section 4). A PBKDF2 slot is 99 bytes long. A reader checks the framing whatever the KDF suite: the value is
exactly 95 bytes plus the cost length. The KDF suite and the cost are read at steps 8 and 9 of section 7.

### 3.4 The PRF slot

```text
unlock suite   2    the registry id of the construction that turns the passkey's PRF output into the slot key
id length      2    1 to 1,023
credential id  n    the passkey's credential id
PRF input      32   the input the authenticator is given for its PRF
nonce          12
wrapped        48   AES-256-GCM(slot key, envelope key (32)) || tag (16)
```

No registry suite names a PRF unlock construction yet: a later release adds that kind and its first suite,
with a design of its own, when it first unlocks with a PRF slot. Until then **a reader reads a PRF slot's
framing, keeps the slot byte for byte, and never unlocks with it**, and no writer of this version writes one.
The unlock suite may be any id but `0x0000` and `0xffff`, which are never registry ids. A PRF slot of a
different layout, should the release that unlocks with passkeys need one, is a new outer record type.

### 3.5 The body

The body is a 12-byte nonce, then the key records sealed with AES-256-GCM under the envelope key, then the
16-byte tag. The sealed records are 11 to 8,192 bytes, so the body is 39 to 8,220 bytes. The envelope key is
32 random bytes (section 8 says when a writer draws a new one).

### 3.6 Key records

The records inside the body are the person's keys, each named by a registry suite of kind `key` or
`signature` and a generation:

- 1 to 16 records; each secret is 1 to 4,096 bytes; together they fill the plaintext exactly;
- in strictly ascending order of (key suite, generation), so each key of each generation appears once and
  the list has one encoding;
- a generation is 1 to 2^31 - 1; `0x0000` and `0xffff` are never a key suite;
- a key suite the registry lists under another kind is refused; a key suite the reader does not implement,
  whether its registry lists it as reserved or does not list it at all, is **kept byte for byte by every
  rewrite and never interpreted**. A record never changes how another record is read.

The records this document names:

| Key suite | Secret | Generation | This version's reader |
|---|---|---|---|
| `0x0101` `dv-key-p384` | the PKCS#8 (DER) P-384 private key | 1 for every account today | uses it |
| `0x0102` `dv-key-mlkem1024-p384-cg` | the hybrid key's 32-byte seed | per `user_key_components` | keeps it |
| `0x0c01` `dv-sig-ecdsa-p384-sha384` | the PKCS#8 (DER) P-384 signing key | the signing key's | keeps it |

The signing key and its generation are those of `docs/design/vault-signed-statements-v1.md`, section 2.

At least one `0x0101` record is required. The P-384 record holds the DER bytes that version 1 holds as PEM
text: converting a version-1 envelope decodes the PEM armour and stores the bytes inside it unchanged. The
reader uses the `0x0101` record whose public point is the account's registered key (section 7, step 13), so a
later second generation of the P-384 key would be one more record, not a new version.

## 4. The key derivation and its bounds

The passphrase slot names its key derivation by an `envelope-kdf` suite:

| Suite | Name | Status today | Cost | Reader floor | Reader ceiling |
|---|---|---|---|---|---|
| `0x0511` | `dv-envkdf-pbkdf2-sha256` | preferred | iterations, 4 bytes | 600,000 | 10,000,000 |
| `0x0512` | `dv-envkdf-pbkdf2-sha512` | reserved | iterations, 4 bytes | 600,000 | 10,000,000 |
| `0x0513` | `dv-envkdf-argon2id` | reserved | not defined here | none | none |

For both PBKDF2 suites the slot key is PBKDF2 with HMAC-SHA256 or HMAC-SHA512 (RFC 8018) over the
passphrase's UTF-8 bytes exactly as typed, with no normalisation (as version 1 does, so one passphrase works
in both versions), the slot's 32-byte salt and the slot's iteration count, giving 32 bytes. A cost of any
other length than 4 is malformed for these suites.

The reader derives with the suite the slot names, and with no other: it chooses its derivation by the slot's
KDF suite id, never by a default. A reader that implements a second suite names the derivation of each id;
an id it implements but has no derivation for is a reader fault, never derived as another suite.

Argon2id has no cost layout or bounds here. A release that implements it defines both in a section of this
document before any reader accepts it; until then a slot naming it is a key derivation the reader does not
implement (section 7, step 8).

### 4.1 The reader's floor and ceiling: frozen with this version

A reader of version 2 refuses a PBKDF2 passphrase slot below **600,000** or above **10,000,000** iterations,
as `WORK_FACTOR_REJECTED`, before deriving anything. Both numbers are part of this version and never change:

- **The floor is never raised.** Raising it would refuse envelopes that an earlier release wrote and read back
  correctly, which is the lock-out `vault-private-key-envelope-v1.md` (section 3.1) warns about. A later need
  for stronger envelopes is met by the writer's floor (4.2), or by a new KDF suite or envelope version, never
  by editing this one.
- **The floor is never lowered.** 600,000 is the least any envelope has been written with, for any hash.
- **The ceiling bounds the work a hostile file or server can ask for.** It is the same as version 1's. A
  writer never writes above it.

Version 1 has no reader floor, for a reason this version does not share: when version 1 was defined, envelopes
of unknown cost might already exist, and refusing one would have locked its owner out. No version-2 envelope
exists before this floor does, and the read-back of section 9 means none below it can ever replace a working
envelope. The floor is a rule of the format, not a setting: **no setting changes what a reader accepts.**

### 4.2 The writer's floor

A writer derives at a cost of its own choosing between **the writer's floor** and the reader's ceiling. The
writer's floor starts at **600,000** iterations for both PBKDF2 suites. A later release may raise it, so that
new envelopes are stronger; it never lowers it, and raising it changes nothing a reader accepts. The cost a
deployment writes, and the setting that chooses it, belong to the release that ships the writer, which also
records the writer's floor in the registry entry of each envelope-kdf suite it writes. The server tells the
page that cost as `envelope_kdf_cost` on the envelope read and the envelope wait (`docs/pq-key-routes-v1.json`):
absent means 600,000; the page writes at the larger of 600,000 and that value, and stops, writing nothing, on a
value above 10,000,000 or one that is not a positive integer.

## 5. What each seal binds

| Seal | Key | Associated data |
|---|---|---|
| a passphrase slot | the slot key | magic, version, the slot's type and length, its value up to its nonce |
| a PRF slot | the slot key | the same, for its own type and value (when a release first unlocks with one) |
| the body | the envelope key | every byte of the envelope before the body's nonce |

- **A slot binds only itself.** Its seal covers the magic and version (`DVPK 02`), its own four-byte head, the
  KDF suite, the cost and the salt; never the outer record count or another record. So a slot stays valid when
  another slot is added or removed, and a writer that does not hold the passphrase can keep the passphrase slot
  as it is (section 8).
- **The body binds everything before it**, header and every outer record included. So no outer record can be
  added, removed, changed or reordered without the body failing to open.
- **No seal can be moved into another format.** A version-1 envelope binds the text
  `dockvault-private-key-envelope-v1|...` and a legacy envelope binds nothing; a passphrase slot's seal binds
  bytes that begin with `DVPK 02`. So the salt, cost, nonce and sealed key of a slot, repackaged as a
  version-1 or legacy envelope, do not open, even with the right passphrase, and the reverse does not either.
- The salt, iteration count and KDF suite are inputs of the key derivation too: changing any of them gives
  another slot key, so it is caught twice.

## 6. Sizes, and an example

A passphrase slot is 103 bytes with its head. A PRF slot is 100 bytes plus its credential id. A key record is
10 bytes plus its secret: 195 bytes for a P-384 key (its PKCS#8 encoding is 185 bytes, the public point
included) and 42 for a hybrid seed.

The smallest envelope a writer of this version writes holds the passphrase slot and the P-384 key. Laid out,
for the vector `minimal`:

```text
offset   bytes   field
0        4       magic "DVPK"
4        1       version 0x02
5        1       outer record count 1
6        2       type 0x0001, the passphrase slot
8        2       length 99
10       2       KDF suite 0x0511
12       1       cost length 4
13       4       iterations 600,000
17       32      salt
49       12      slot nonce
61       48      sealed envelope key and tag
109      12      body nonce
121      211     sealed key record (195) and tag (16)
332              end
```

Its text is 460 bytes. An envelope that also holds a hybrid seed, a signing key the size of the P-384 key and
eight PRF slots with 64-byte credential ids is under 1,900 bytes, and its text under 2,600: well inside the
bounds below, which are the format's and never change.

| Bound | Value |
|---|---|
| the JSON text | at most 16,384 UTF-8 bytes |
| the decoded `env` member | at most 12,000 bytes |
| outer records | 1 to 16 |
| an outer record's value | 1 to 2,048 bytes |
| passphrase slots | exactly 1 |
| PRF slots | 0 to 8 |
| a credential id | 1 to 1,023 bytes |
| key records | 1 to 16 |
| a key record's secret | 1 to 4,096 bytes |
| the sealed key records | at most 8,192 bytes |
| a generation | 1 to 2^31 - 1 |

## 7. Reading, and the answer for each failure

The reader is given the stored text (or a recovery kit's envelope member), the passphrase as typed, and the
account's registered P-384 public key as the server returned it. It reads in this order, and the first
failure decides the answer. Steps 1 to 9 derive no key, so malformed or hostile input costs nothing, and they
run before the passphrase is asked for where the flow allows.

| Step | Check | Answer |
|---|---|---|
| 1 | the text is above 16,384 UTF-8 bytes | `ENVELOPE_INVALID` |
| 2 | it is not a JSON object | `ENVELOPE_INVALID` |
| 3 | `v` is an integer above 2 | `ENVELOPE_UNSUPPORTED` |
| 4 | the members are not exactly `v` and `env` | `ENVELOPE_INVALID` |
| 5 | `env` is not canonical base64, or decodes to more than 12,000 bytes | `ENVELOPE_INVALID` |
| 6 | the header: magic, version byte 2, an outer record count of 1 to 16 | `ENVELOPE_INVALID` |
| 7 | the outer records and the body length (sections 3.2 to 3.5) | `ENVELOPE_INVALID` |
| 8 | the slot's KDF suite is never an id, or is of another kind | `ENVELOPE_INVALID` |
| 8 | the slot's KDF suite is one this build does not implement | `ENVELOPE_UNSUPPORTED` |
| 9 | the cost's layout is not the suite's | `ENVELOPE_INVALID` |
| 9 | the iterations are below 600,000 or above 10,000,000 | `WORK_FACTOR_REJECTED` |
| 10 | the passphrase slot does not open | `AUTH_FAILED` |
| 11 | the body does not open | `ENVELOPE_INVALID` |
| 12 | the key records: framing, bounds, order, a suite of another kind | `ENVELOPE_INVALID` |
| 13 | no `0x0101` record | `ENVELOPE_INVALID` |
| 13 | a `0x0101` record is not a P-384 PKCS#8 private key | `KEY_UNUSABLE` |
| 13 | no `0x0101` record has the registered public point | `KEY_MISMATCH` |

Notes on the steps:

- **Step 3 decides the reader.** A JSON object without `v` is the legacy shape and goes to the legacy reader;
  a `v` that is not the integer 2 and not an integer above 2 goes to the version-1 reader; both are unchanged
  (`vault-private-key-envelope-v1.md`, section 5). An integer above 2 is unsupported **whatever the other
  members say**. Only step 1 and step 2 come before it.
- **Step 8: unsupported only when updating can help.** A KDF suite this build's registry does not list, or
  lists as an `envelope-kdf` suite it does not implement (reserved in its registry), is
  `ENVELOPE_UNSUPPORTED`: a newer build may read it. A suite of another kind, or `0x0000` or `0xffff`, is
  `ENVELOPE_INVALID`: no update makes it right.
- **Step 10 is the only passphrase answer.** The slot opens with the right passphrase or it does not;
  a wrong passphrase and a changed slot are the same failure, and are reported alike.
- **Step 11 is never a passphrase answer.** Once the slot has opened, the passphrase was right. A body that
  then fails was changed, or written wrong: it is damage, and the remedy is a recovery kit.
- **Step 13 checks the key against the account**, as version 1 does (`vault-private-key-envelope-v1.md`,
  section 6): the record's public point is compared, as 97 uncompressed bytes, with the registered public key.
  Without a registered key to compare against, the reader fails closed and keeps nothing.
- Records of types this build does not implement are not checked beyond step 12 and are kept (section 8). A
  build that implements one checks it by that key type's own rules: the hybrid seed of `0x0102`, for one, must
  give the public key of the person's component of that generation (`vault-zk-hybrid-wrap-v3.md`, section 2).

No message, thrown value or console output composed by a reader includes envelope bytes, a salt, a nonce, a
passphrase, a key or a record. The step survives as the failure's diagnostic, never as something a caller
acts on.

## 8. Writing and rewriting: what is kept

**A new envelope key** is drawn (32 random bytes) when an envelope is made from something that is not a
version-2 envelope of the same person: at key registration, when a version-1 or legacy envelope is converted,
when a recovery kit is written (each kit has its own, section 10), and when one is restored from a kit. It is
also drawn **when the person changes their passphrase**: the change below.

**A passphrase change** is a write whose passphrase slot is made under a passphrase other than the one that
opened the current envelope. Whoever knew the earlier passphrase may hold the envelope key it unlocked, and
with that key alone can seal a body that the new passphrase slot would open, with key records of their
choosing in it (section 15). So a passphrase change:

1. draws a new envelope key;
2. writes a new passphrase slot under the new passphrase, with a fresh salt and nonce;
3. drops every PRF slot and every outer record of a type it does not know: each holds, or may hold, the
   earlier envelope key, which the writer cannot seal again into a slot it cannot open. The page says that
   unlocking with a passkey must be set up again. No PRF slot is written by this version, so none is lost
   today;
4. keeps every key record, byte for byte, and adds a record only for a key the person has just gained;
5. seals the body under the new envelope key and a fresh nonce.

**Every other write is a rewrite**, by a writer that has opened the current envelope and so holds its
envelope key. A rewrite:

1. keeps the envelope key;
2. writes the passphrase slot again with a fresh salt and a fresh nonce if it holds the passphrase (the same
   passphrase, just typed again); otherwise it copies the passphrase slot byte for byte;
3. copies every PRF slot and every outer record of a type it does not know byte for byte, in place;
4. keeps every key record, byte for byte, the ones it does not implement included; adds a record only for a
   key the person has just gained, and removes none: removing a key is an operation of its own, a write that
   retires the key's component by name (section 9);
5. seals the body again under a fresh nonce.

Keeping the envelope key is what keeps a PRF slot, or a slot of a later type, working across a rewrite: each
holds the envelope key, which the writer cannot seal again into a slot it cannot open. A writer that holds a
passphrase other than the one that opened the envelope never rewrites: it makes the change above.

**A seed that was never registered is never used.** A set-up that breaks off leaves a hybrid seed in the
envelope that the server lists no public key for. So does whoever knew an earlier passphrase and put one there,
and a passphrase change keeps it (step 4 above). Nothing tells the two apart, so a client makes no key from
such a record: it leaves the record out and draws a new seed, in one write. A set-up that broke off costs a new
seed and nothing else, since nothing was sealed to a key the server never listed. A change of the passphrase and
a restore leave such records out as well. They also leave out the seed of a key that is registered and still
waits for its possession check, and retire that key: a session is enough to register one, so it proves no more.

**Room for one more key.** The body holds at most 16 records (section 3.5). A set-up that would write one more than
that leaves out, besides such seeds, the oldest seeds of hybrid keys the person has given up, and as few as it needs:
every wrap sealed to such a key was deleted when it was retired, so its seed opens nothing the vault still holds.

Every write draws its salt and nonces from a cryptographic random source, never carries a salt or nonce
forward from an earlier envelope, and uses each nonce once. A writer derives with a PBKDF2 suite only, at a
cost from the writer's floor to the reader's ceiling (section 4), and never below the cost of the envelope or
the kit it writes from: whoever chose a higher one keeps it.

**Restoring from a recovery kit is not a rewrite.** The person cannot open the stored envelope (that is why
they restore), so its slots cannot be kept: they hold an envelope key the restore does not have. The restore
writes a new envelope with a new envelope key, a new passphrase slot and every key record of the kit, and the
page says that unlocking with a passkey must be set up again.

## 9. The read-back rule

An envelope is given up only after its successor has been read back. Before a writer sends a new envelope, or
offers a new recovery kit for download:

1. it parses the exact text it is about to send, with the reader of section 7;
2. it derives the slot key again, from the passphrase as typed and the cost and salt the text holds, never
   from a key it already holds, and opens the slot and the body;
3. it holds the records it reads to the records it meant to write, byte for byte and in order, and every
   outer record it meant to keep to the bytes it kept;
4. it checks the account key against the registered public key (step 13). A hybrid key drawn in this write is
   made from the very seed step 3 compares, so the public key given out for registration is that seed's. A
   record kept from before is held to its bytes and to nothing else: a seed that gives no key was so before,
   and must not stop a change of the passphrase. It is checked against the listed public key when it is used;
5. only then does it send the text, through the proof-bound replacement, whose proof binds the digest of these
   exact bytes;
6. it then fetches the stored envelope and compares it byte for byte with what it sent, whatever the answer to
   the write was: a write can be stored while its answer is lost, or is a refusal a proxy wrote. What is stored
   decides. Until the comparison passes it keeps the previous envelope's exact text. Where the server says it
   stored other bytes than were sent, the page puts the previous text back through the same replacement (with a
   new proof) and tells the person the change did not take; a key retired by the first write stays retired.
   Where the answer never came and the earlier envelope is still stored, the write may yet arrive: the page
   says that it could not check, and not that nothing changed.

A page that finds a key missing from the envelope it opened reads the envelope's hash again before it says so, or
offers to give the key up: another tab may have stored the key between the page's read of the envelope and its read
of the list. And it writes only on what it read after the person's last answer, which may have taken them minutes.

The read-back costs one more key derivation per write. It is what makes the reader floor safe: an envelope
below the floor, or one a faulty writer made unreadable, fails step 2 or 3, and the previous envelope stays.
It applies to the first conversion of a version-1 or legacy envelope as to every later write. A kit is read
back with the recovery passphrase before it is offered; the page asks the person to keep their earlier kit
until the new one has been opened once.

**The server's side of a replacement** (amended 2026-12-22, for the release that writes this version). The
server reads one thing in an envelope: its top-level member `v`, which says whether the stored envelope is
version 2. It reads nothing deeper, and otherwise compares what it can compare. Both routes that write an
envelope apply the same rules: `POST /ecc/keys/register` (the first registration) and `PUT /ecc/keys/private` (every
replacement: a rewrite, a passphrase change, a conversion and a restore from a kit). Each refuses a
temporary credential. A write carries, beside the new text and its proof:

- `replaces`: the SHA-256 of the stored envelope's exact bytes that the writer read and is replacing. The
  server compares it with the stored bytes under the account-row lock and refuses the write (409) if they
  differ, so two tabs cannot overwrite each other's records: the second reads the envelope again. Once the
  stored envelope is version 2, a write without `replaces` is refused, and so is one from a page that lists
  `0x0503` in `X-DV-Crypto`, a write of a version-2 envelope and a write that retires a component. A write of
  a version-1 envelope over a version-1 one, from a page that does not list `0x0503`, is taken without it. A
  write of a version-1 envelope over a stored version-2 one is refused (`envelope-form-older`, "Your saved
  encryption key is newer than this page. Reload the page or update the app. Nothing was saved."), checked
  after `replaces`, so a write whose hash does not match is `envelope-changed` first;
- `gives_up`, in a write that retires components: the id of the `active` component the person agreed to lose, or
  null. A write that would retire a component in use without naming it there is refused (409, `key-in-use`), and
  so is one that names a component no longer in use (409, `gives-up-not-in-use`): a key that came into use while a
  question waited is never given up unasked (`docs/design/vault-zk-key-proof-v1.md`, section 14);
- `keeps`: the ids of the person's key components (`user_key_components`, v3 design section 3.1), `active`
  and `pending-pop` alike, whose secrets the new envelope holds. A write without `keeps` is read as keeping
  none. A write that leaves out such a component is refused (`components-not-kept`) unless the same
  request retires that component, by name, with the person's identity key proof (operation `0x0A`,
  `docs/design/vault-zk-key-proof-v1.md`, section 14.5), after the page has told the person what it would
  lose. That proof also names the component in use the person gives up (`gives_up`), or none: only the
  component in use is given up, and any other component it retires must be waiting. A rewrite retires
  nothing, and names every component in `keeps`. A passphrase change retires the person's waiting key, if
  there is one: it leaves that key's seed out (section 8) and names it in `retires`, with `gives_up` null,
  and every other component in `keeps`; where its envelope lacks the seed of the component in use, it gives
  that one up too, once the person has agreed, as a restore does. A component in both `keeps` and `retires`
  is malformed. Giving up a component that is a
  vault's only way to some of its keys needs the confirmation of section 10; retiring a waiting one loses
  nothing, since nothing is sealed to it. Outside a restore from a recovery kit the page does not ask the
  person: it keeps a component whose seed its envelope holds, and retires a `pending-pop` one whose seed it
  lacks. Only in a restore from a kit that lacks an `active` secret does it tell the person what the
  retirement would lose, and ask.

  The server takes its locks in the order of v3 design section 16.1. It reads, without a lock, the vaults
  in which the person has a key row or a wrap sealed to a component the write retires; locks those vault
  rows in ascending id order; then the account row; then the person's components, those it retires
  `FOR UPDATE`; and reads the set of vaults again. If the set names a vault it did not lock, it runs the
  whole write again. Only then does it check, in this order (key-proof design, section 14.5): `replaces`
  (`envelope-changed`), the component given up (`gives-up-not-in-use`), the other components retired
  (`key-in-use`), the components kept (`components-not-kept`) and the vaults lost
  (`loss-confirmation-required`, then `loss-list-differs`). So a vault's retirement, which reads the
  components `FOR SHARE` after the same vault rows, never misses it.

  An envelope write is the only way a person retires their own component, besides erasure; the server
  deletes every wrap sealed to it in the same transaction, but a direct or team private-key row whose epoch
  (direct) keeps no version-2 form, or whose generation (team private key) keeps none or has an epoch that
  keeps none. That row it keeps, whoever else holds a row of it, until the person states that they opened the
  row written to their new component (v3 design, section 3.3, "The kept row of a key given up"). Every other
  row sealed to the component goes: a team data-key, name-index or link-token row is never kept. A key given
  up as stolen keeps its rows the same way. Before the writing of version-3 rows is turned on, giving one up
  as stolen must also end the person's other sessions and owe a rotation in every vault without version-2
  wraps that they hold (v3 design, section 10.1, "A stolen key"); 0.41.0 does neither.

  While the deployment writes nothing new, or the person's wait has not passed
  (`docs/design/vault-pq-rewrap.md`, sections 4 and 5), the replacement route refuses only the person's
  first version-2 envelope. Which write is the first goes by the person's keys, not by the stored bytes
  alone: a version-2 write is the first only when the person was never given a hybrid key number (no
  component listed, removed or retired), the stored envelope is version 1, and the write retires nothing.
  So a person with a listed component and a version-1 envelope, and a person whose envelope is version 2
  already, change their passphrase or restore from a kit, `keeps` and `retires` included, whatever the
  setting; a restore's first version-2 envelope is taken.

**Registration and activation.** A hybrid key component is registered as `pending-pop` only with the
SHA-256 of the stored envelope that holds its seed, which the server compares with the stored bytes in the
registering transaction, under the account row lock, before anything is written (`envelope-differs`). The proof
of possession that makes it `active` carries that hash again, and the
server compares it once more under the account row lock before it activates (v3 design, section 5.4). With
`keeps` covering `pending-pop` components, no write between the two drops the seed silently. So a component
becomes `active` only while the stored envelope is the one its browser names, in the proof, as holding the
seed, and no write
this release accepts drops its seed afterwards unless the person retires it. An older image started on the
data can (its restore from a kit ignores both fields): the component then stays `active` with its seed
missing, which v3 design section 13 reconciles. That the envelope holds the seed is the browser's
statement, made true by the read-back rule above; the server compares hashes and ids, not records.

**During an envelope hold** (`docs/design/vault-zk-key-proof-v1.md`, section 13.2), the read route
answers a held session with its refusal, 403 `zk-envelope-hold`, which carries `envelope_sha256`, the
SHA-256 of the stored envelope, and never the envelope. That is what a restore from a kit needs to name in
`replaces`, and a hash of the sealed envelope does not help anyone guess the passphrase. It is also the
read-back of a write made during the hold: when the refusal's `envelope_sha256` equals the SHA-256 of the
bytes the page wrote, the write landed.

## 10. Recovery kit, version 2

A recovery kit is a file the person keeps. Version 2 is the wrapper of version 1 with `version` 2, around a
version-2 envelope of its own:

```json
{ "type": "dockvault-zk-recovery-key", "version": 2,
  "user_id": "...", "fingerprint": "...", "public_key": "<PEM>",
  "recovery": {"v":2,"env":"..."} }
```

- The wrapper's rules are version 1's: the file is refused above **65,536 bytes before it is parsed**;
  `type` is exactly `dockvault-zk-recovery-key`; `user_id`, `fingerprint` and `public_key` (the account's
  P-384 key) are strings of at most 4,096 bytes and are never a source of trust; unknown wrapper members are
  ignored.
- The kit's envelope has **its own envelope key** and exactly one outer record, its passphrase slot under the
  recovery passphrase. It holds every key record of the stored envelope, those of types the writer does not
  implement included. A recovery passphrase therefore never opens the stored envelope.
- A writer writes a version-2 envelope only in a kit of version 2. A reader reads the envelope a kit carries
  by its own `v`, whatever the kit's version, because refusing a kit it can read helps no one.
- **Why the kit has its own version.** A page that reads only version-1 kits says
  `RECOVERY_KIT_UNSUPPORTED` for version 2, whose sentence is "keep the kit". Given a version-1 kit holding a
  version-2 envelope, the same page would speak of the envelope instead.
- **A kit can be older than the keys.** A key gained after a kit was written is not in it. When the person
  restores, the page compares the records the kit held with the key components the server lists as active,
  and names those the restore will not bring back before anything is written. A writer offers a new kit
  whenever a key record is added. Since the amendment of 2026-12-22 the restore is a replacement like any
  other (section 9). A `pending-pop` component the kit lacks is retired by the same write, with the
  retirement proof (operation `0x0A`) and `gives_up` `null`, which loses nothing: nothing is sealed to it. A kit
  that lacks the secret of an `active` component is restored only
  in these steps:
  1. if the component has a kit acknowledgement, the page says so first, with its date, and asks for that file.
     The date is the component's `kit_acknowledged_at`, which the own-keys route lists. It goes on only once the
     person says they no longer have it;
  2. the page asks whether the person still knows their passphrase; if they do, they unlock instead, and
     nothing is restored. Here and in step 3 it says that any kit saved after the component was made holds
     its key, and on which day that was: a kit can be saved and its acknowledgement lost;
  3. otherwise the page names every vault the restore would lose **in whole or in part**: every vault with
     any epoch or generation the person holds that keeps no version-2 form and for which no other holder
     counts. Another holder counts only if they may manage the vault and have themselves opened a wrap of
     that epoch or generation sealed to their key in use now, and said so by a verification report
     (operation `0x08`), or a version-2 wrap of it is left. Neither their key row alone nor a wrap nobody
     has opened counts. It reads them from the rows by a route that answers only for the caller
     (`GET /ecc/keys/loss?for=restore`: for each vault, the epochs (direct) or generations (hierarchical) of
     it that are lost, whether it is lost in whole and how many files no other holder who may manage the
     vault is known to have opened, so that they may be lost for good), says how many saved link addresses
     will be lost, and asks the person to confirm by typing. A sealed vault name is opened with the account key
     the kit gave, for this question alone; a vault whose name stays closed is told by its label, the day it was
     made and its size. Where the route gives no answer, the page says that it does not know what would be lost,
     and nothing is written. The vaults and their epochs or generations are what the person confirms, in the
     form the write carries them; whether a vault is lost in whole, the files and the link addresses are told,
     never confirmed. The server compares what the write names with its own loss as sets, never as counts;
  4. the write retires the component, names it as the one given up (`gives_up`), and names that loss in
     `lost_vaults`: each vault with its epochs or generations, exactly as the read gave them, in their one
     order (key-proof design, section 14.5), so that a loss confirmed "in part" cannot grow unseen. It carries
     the identity key proof. The server takes the locks in the order of v3 design section 16.1 (the vault rows
     in id order, the account row, then the component's row `FOR UPDATE`), computes the same loss under them,
     and refuses the write unless the two are equal as sets of vault, kind and number
     (`loss-confirmation-required` when the write names none, else `loss-list-differs`): an epoch or
     generation more or fewer than confirmed, a vault more or fewer, or a vault whose kind changed is a
     difference, and the same epochs or generations are the same loss whatever else of the vault changed. A
     loss too long for one request (more than the route's 1 MiB) is not sent: the page tells the person what
     section 14.5 of the key-proof design says, and how to make it shorter.

  What another holder who may manage the vault holds is regained by a re-grant, once the person has a new
  component (v3 design, section 10.1).
- **A stored envelope without the key in use.** An older image's restore can leave one (section 9). The page says so
  at the next unlock and names the kits that would bring the key back. A person who has none is not left without a
  way on: a change of the passphrase gives the component up in the same steps, with the first question put as
  "do you have a recovery key file?", and a new key is made after it.
- **The acknowledgement.** After a new kit has been read back with its recovery passphrase and saved, the
  page reports it with the identity key proof, as an account statement (operation `0x08`,
  `docs/design/vault-zk-key-proof-v1.md`, section 14.3), and the server records `kit_acknowledged_at` on
  each component whose secret the kit holds; it records that a kit was saved, never the kit. The kit
  rule is kept per epoch and generation: in a vault without version-2 wraps, every epoch (direct) and
  generation (hierarchical) in use keeps at least one active holder who may
  manage the vault with that record for their `active` hybrid component, or, where no manager holds it,
  any holder. Retirement and the creation of a version-3-only vault are refused without it, and a vault
  where it breaks is marked "at risk" (v3 design, section 16.1). After retirement, an epoch whose holders
  have lost their passphrase without such a kit is lost. The person may postpone saving; a vault for which
  the rule needs their kit then waits.

| Step | Check | Answer |
|---|---|---|
| 1 | the file is above 65,536 bytes | `RECOVERY_KIT_INVALID` |
| 2 | it is not a JSON object | `RECOVERY_KIT_INVALID` |
| 3 | `type` is not `dockvault-zk-recovery-key` | `RECOVERY_KIT_INVALID` |
| 4 | `version` is not 1 or 2 | `RECOVERY_KIT_UNSUPPORTED` |
| 5 | a wrapper field is not a string of at most 4,096 bytes | `RECOVERY_KIT_INVALID` |
| 6 | `recovery` is not an object | `RECOVERY_KIT_INVALID` |

The envelope is then read as section 7 says.

## 11. Version 3 and above

Under the client crypto-error contract a later version is recognised before anything whose meaning the version
defines:

- an envelope whose `v` is an integer above 2 is `ENVELOPE_UNSUPPORTED`, at step 3, whatever its other members;
  only the size bound and the JSON shape come first, so **every later version stays a JSON object of at most
  16,384 bytes with an integer `v`**;
- a kit whose `version` is above 2 is `RECOVERY_KIT_UNSUPPORTED`;
- inside a version-2 envelope the header's version byte is 2; a later layout is a later `v`, never a different
  byte under `v` 2.

What the page says for either: a newer version of DockVault wrote this; reload the page or update the desktop
app, and only if that does not help, ask an administrator to update DockVault; the data is fine. It uses no
word of damage, and offers no recovery kit and no new registration: re-registering is named only to say not to.

## 12. What an older reader does

| Reader | A version-2 envelope | A version-2 kit | A version-3 envelope |
|---|---|---|---|
| a page of 0.11.0 to 0.37.0 | `ENVELOPE_INVALID` | `RECOVERY_KIT_UNSUPPORTED` | `ENVELOPE_INVALID` |
| a page that knows later versions | `ENVELOPE_UNSUPPORTED` | `RECOVERY_KIT_UNSUPPORTED` | `ENVELOPE_UNSUPPORTED` |
| a version-2 reader | reads it | reads it | `ENVELOPE_UNSUPPORTED` |
| the server, any image | stores and returns it | never sees it | stores and returns it |

"A page" includes the desktop app's copy of it. "A page that knows later versions" is one built with the
later-version rule of the crypto-error contract but without a version-2 reader. The first version-2 reader
reads a version-2 kit, but restores from none, since a restore writes an envelope (section 14, step 2).

Every release from 0.11.0 up to and including 0.37.0 judges an envelope that has a `v` by version 1's members
before its `v`, and so tells the person their stored key is damaged, for an envelope that is only newer than
the page.
The desktop app's current release carries such a page. Hence the rules of section 14: the server hands a
version-2 envelope only to a client that has said it reads one, and no version-2 envelope is written while a
client that cannot read one is still in use.

A server image up to the one that ships the version-2 reader parses no envelope, in any version: both paths
that write one (first registration and the proof-bound replacement) check only its size, and the proof binds
its exact bytes. The release that writes version 2 reads one member more, the top-level `v`, and compares the
hashes and ids of section 9; it still reads nothing inside `env`.

## 13. Registry entries

| Suite | Name | Kind | Status today | Here |
|---|---|---|---|---|
| `0x0503` | `dv-envelope-v2` | `envelope` | allowed | this format |
| `0x0511` | `dv-envkdf-pbkdf2-sha256` | `envelope-kdf` | preferred | a passphrase slot's KDF |
| `0x0512` | `dv-envkdf-pbkdf2-sha512` | `envelope-kdf` | reserved | a passphrase slot's KDF |
| `0x0513` | `dv-envkdf-argon2id` | `envelope-kdf` | reserved | named, not defined |
| `0x0101` | `dv-key-p384` | `key` | preferred | the account key record |
| `0x0102` | `dv-key-mlkem1024-p384-cg` | `key` | allowed | the hybrid seed record |
| `0x0c01` | `dv-sig-ecdsa-p384-sha384` | `signature` | reserved | the signing key record |

`0x0503`'s components are, and stay: `kdf`, named by an envelope-kdf suite, and `aead`, AES-256-GCM. A
version-2 envelope uses nothing else: the passphrase slot derives with the suite it names and seals with
AES-256-GCM, and the body is AES-256-GCM. A PRF slot's construction is a suite of its own, named in the slot.

The release that ships the reader moved `0x0503` to `allowed` (read, and never written until the writer's
switch is on), and in the same change set its `params` (the version, 2, and the frozen reader floor and
ceiling) and its `source`. It reads no envelope-kdf suite beyond `0x0511`, so no other status moved. Its
`kdf` component names no algorithm, so no provider claims it: in the browser's table of uses, `envelope.v2`
binds only the AES-256-GCM of its slot and body, and the slot derives through the use of the suite it names,
`envelope.kdf`.

## 14. Rollout, and the one-way step

1. **This document and its vectors.** No build reads or writes the format.
2. **The reader, one release before any writer.** The browser reads a version-2 envelope by its passphrase
   slot with the PBKDF2 suites it implements, enforces the frozen bounds, and keeps PRF slots and every record
   it does not know. No writer ships with it. The first reader implements `0x0511` only; a slot naming
   `0x0512` reads as a key derivation it does not implement (section 7, step 8). It needs the account's
   registered key to pick the account key out of the records, and fails closed without it. Since it writes
   nothing, every page action that writes an envelope refuses a version-2 one before asking for a
   passphrase, with the answer of a page that knows later versions (section 12): changing the passphrase and
   saving a recovery kit (`ENVELOPE_UNSUPPORTED`), and restoring from a kit of version 2
   (`RECOVERY_KIT_UNSUPPORTED`) or from a kit that holds a version-2 envelope (`ENVELOPE_UNSUPPORTED`).
   Rewritten in an older format, the key would lose every record the page cannot write.
3. **The writer, behind its own switch, off by default.** Turning it on is one-way for a deployment: the
   server first stamps its data marker, so an image older than the version-2 reader refuses to start on that
   data. It is refused while any session of the last 30 days has not said that it reads version-2 envelopes,
   and until a desktop app release that reads them is out. The server hands a version-2 envelope only to a
   client that has said it reads one.
   *Amended 2026-12-22:* the deployment-wide gate above is replaced by a per-person gate, because the
   desktop app is not released and the deployment-wide condition would never be met. From the upgrade the
   server records every fetch of a person's private-key envelope, by any client that can fetch it (a web
   session or a token), with whether it said that it reads version-2 envelopes (`X-DV-Crypto` listing
   `0x0503`, v3 design section 10.2), the kind of client, the name it gives in its requests and its last
   fetch. A session opened before the upgrade counts once it fetches. A person's envelope is converted only when
   their first recorded fetch is at least 30 days old and no fetch of the last 30 days lacked the header:
   a fetch is exactly what a client that cannot read version 2 would fail on, whatever kind of client it
   is. The first recorded fetch is kept once per person (`zk_web_only_choices.first_fetch_at`), written with
   that fetch and never moved, and a client's record keeps only its last fetch: dropping the records of clients
   long gone can never start a person's wait again. A client that was signed out still counts until 30 days
   after its last fetch. The person and the
   administrators see which client holds them, its last fetch and the date the wait ends, with "sign it
   out". The wait is for a person's first hybrid key: a person who has had one gets the replacement, and a
   version-2 envelope, at their next unlock, and a fetch refused because the envelope is version 2 is
   recorded but does not count. Before the 30 days, a person whose recorded fetches all sent the header may
   choose, in their own settings, to convert at once by confirming that they use only the web app; the page
   states the consequence ("The DockVault desktop preview will not unlock your vaults until its next
   version. The web app keeps working. Nothing is lost."). The choice is made while unlocked, carries the
   identity key proof (operation `0x08`, `docs/design/vault-zk-key-proof-v1.md`, section 14.3) and is
   audited. It is never offered to someone with a recorded fetch without the header, nor while the
   deployment writes nothing new (`docs/design/vault-pq-rewrap.md`, section 5). After conversion, a fetch
   without the header is refused with the cause named.
4. **Each person's envelope is converted at their next unlock** after the switch, under the read-back rule.
   A person who sets up their account after the switch does it in one flow, in this order: the classical
   key's registration; the web-only choice, which is offered because no fetch is recorded yet; a version-2
   envelope that holds the new hybrid key's seed under the next generation; the hybrid key's registration;
   its proof of possession; and last the recovery kit, offered once, after the last write. A break at any
   step leaves a person who can unlock and open everything, and the next unlock resumes from what the
   server lists. A seed the envelope holds that was never registered is left out and a new one drawn. The
   kit is not offered while the deployment writes nothing new.
   From then on, a page without the version-2 reader cannot unlock that person's key in any vault. Keeping a
   version-1 copy beside it for such a page is not done: it would keep the weaker envelope on disk, which is
   what this version removes.
   *Amended 2026-12-23:* the page learns once in a sign-in, from an answer it understands, whether the server
   makes post-quantum keys. Until it has that answer, setting up, unlocking, changing the passphrase, saving a
   recovery kit and restoring go exactly as with version 1: the question is asked beside them, once, and nobody
   waits for it or reads about it. A version-2 envelope or kit is the exception, since it shows that such a key
   exists: there the page needs the answer, and without one it stops, changes nothing and says why. An account
   whose envelope is still version 1 while the server holds a post-quantum key for it is protected by the server,
   which refuses the rewritten envelope; the page then says that the account has such a key. The page's two files
   for post-quantum keys are needed only for a version-2 envelope or kit: where one did not load, only those ask
   for a reload. A first key set up while the server holds the envelope back (after an administrator changed the
   sign-in details) gets its post-quantum key at the next unlock, which asks for the emailed code anyway.
   The page decides on an answer only in the promised form. The list of keys names keys in use (`active`) and
   waiting (`pending-pop`), and `next_generation` as a number; with anything else in it no key is written, given
   up or called lost. What giving up a key loses is `vaults`, each with `vault_id`, `whole` and `files`, and
   `links_lost`, a number: without all of it (`files` may be null) the key is not given up. After a write that
   the server stored differently, the page puts the earlier envelope back only where the answer to the write
   names (`envelope_sha256`) the bytes that are stored now; otherwise another tab may have written them.

## 15. What this does not prevent

- **Offline guessing of a weak passphrase.** A copy of the database holds the passphrase slot; each guess costs
  one key derivation at the slot's cost. The floor makes guessing slower, not a weak passphrase strong.
- **Someone who knew an earlier passphrase.** A passphrase change draws a new envelope key (section 8), so an
  earlier passphrase, and the envelope key it unlocked, neither read nor forge an envelope written since the
  change. Changing the passphrase does not take back what the earlier one opened: that needs new keys, as it
  does for the P-384 key today.
- **Someone who holds the current envelope key.** Whoever holds it (the person's own page, or anyone who
  learned the current passphrase) can write a body the current passphrase slot opens, with any key record in
  it: the slot binds only itself (section 5). So a build uses a key record of a type other than the account's
  P-384 key only after it has checked that record against a public value the person's client trusts, as
  step 13 does for the account key. Where there is no such value, it does not use the record (section 8).
- **An older copy served as the current one.** A server can serve an envelope from before a key was added. The
  reader cannot tell it from the newest; a build that implements the added key type notices that the key is
  missing when it compares the person's key components with the records.
- **Loss of the envelope.** A server can delete or damage it; the recovery kit is the remedy. No one can add a
  working slot without the envelope key, and a passphrase change draws a new one.
- **Modified code.** An operator who serves modified JavaScript to the browser reads everything the person
  unlocks, as with version 1.
- **The browser's memory.** While the person's keys are unlocked, the page holds the envelope key and every
  record it may write back, as bytes in its own memory.

What it gives: the records open only with the passphrase (or, later, a slot of another kind); no slot, record
or body can be changed, moved or repackaged without failing to open; every version-2 envelope any reader
accepts was derived with at least 600,000 iterations; and a key type added later travels in the same envelope,
kept intact by every reader that does not know it.

## 16. What is not settled

- **The PRF slot's unlock construction**, and whether the layout of section 3.4 fits the WebAuthn PRF
  extension as browsers and the desktop app expose it. Those texts have not been read for this design. A
  release that finds the layout wrong uses a new outer record type; nothing is lost, because no PRF slot is
  written before then.
- **The first writer's KDF suite and cost.** PBKDF2-SHA512 is preferred if 600,000 or more of its iterations
  fit the time budget on a named low-end phone; no phone has been measured. Which PBKDF2 suites the first
  reader implements follows from that (the vectors carry both).
- **Argon2id's cost layout and bounds**, should it ever be read.
- **What a page without the version-2 reader is shown** when the server withholds an envelope from it, and the
  request header by which a client says it reads version 2: the release that serves version-2 envelopes adds
  both. The design of both is settled in v3 design section 10.2 (a named refusal, and `X-DV-Crypto`).
- **Using the signing key record.** Its secret is fixed (section 3.6); this version's reader keeps it, and a
  reader that uses it waits for the verifier of `docs/design/vault-signed-statements-v1.md`.
- **Live checks.** The vectors open under the reference, under Node's WebCrypto and through the shipped
  reader under Node; no browser, phone or desktop app has opened one yet.
