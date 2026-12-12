# Hybrid key wraps for zero-knowledge vaults, version 3

Status: **design only.** No build reads or writes anything this document describes. Every suite it names
is `reserved` in `docs/crypto-suites.json` and stays reserved (no `body`, no `params`, no `label`, no
`source`) until the release that ships the reader moves it, in the same change, as section 12 says.
Section 15 lists what the interoperability checks have not settled yet; the suites stay reserved while
any of it is open.

`tests/test_zk_hybrid_wrap_v3_doc.py` holds this document to the registry: every suite it names exists
and is reserved, every label keeps the length rule of section 5.1, and the sizes and the example of
section 5.3 are recomputed from the rules here.

Frozen vectors are in `tests/fixtures/crypto/hybrid-wrap-v3/`, made once by the test-only reference in
`tests/hybrid_wrap_v3_reference.py`; `tests/test_hybrid_wrap_v3_vectors.py` holds this document, the
reference and the vectors to each other. The server's library seals with randomness of its own, so a
vector is reproduced from its KEM output: the reference decapsulates that output with the recipient's key
and computes every other byte of the wrap. A refusal vector gives the answer and the step of section 11.
These vectors are not the published ones section 15 still owes.

## 1. What this adds, and what it leaves alone

A zero-knowledge vault's data key is wrapped to each member's P-384 public key, and the server stores
every wrap and every public key. A copy of the database or of a backup holds both. Someone who can later
derive a P-384 private key from its public key (a large enough quantum computer) opens every wrap made
to that key and reads every file of the vault.

Version 3 adds a **hybrid** wrap beside each version-2 wrap: one seal to a key that combines ML-KEM-1024
with P-384, so that opening it needs both halves broken. It is additive:

- every version-2 wrap stays where it is and keeps opening as it does today;
- a member gains a second key, the hybrid one, beside the P-384 key they already have;
- a vault that has version-3 wraps holds them **as well as** its version-2 wraps ("dual-wrapped").
  Retiring the version-2 wraps of a vault is a separate decision with its own data marker, and nothing
  here takes it.

**Against a stored copy, a dual-wrapped vault gains nothing.** The threat above is a copy kept now and
opened later. A dual-wrapped vault keeps the same data key wrapped to P-384 alone: its direct wraps,
its team data-key wrap (`vaults.team_key`), its version-2 team private-key wraps and the version-2
`token_enc` copies. A copy of such a vault opens every file through P-384 alone, whatever version-3 wraps
sit beside them. Version 3 starts to protect stored data only when both (a) the vault's version-2 wraps
are retired and (b) the data key is rotated, with the files encrypted again under the new key or the
earlier epochs accepted as exposed. Even then, a copy taken before keeps the version-2 wraps of every
epoch up to then, and the files they open. `.github/SECURITY.md` ("A copy taken today stays classical")
tells operators the same. A dual-wrapped vault is never described as protected against stored copies.

In scope: the hybrid key type; the records that hold hybrid keys and version-3 wraps; the version-3
header; the HPKE `info` and the context it binds; the five wraps (direct data key, team data key, team
private key, name-index key, link token); their sizes; what a reader answers for each failure under the
client crypto-error contract (`docs/design/vault-client-crypto-errors-v1.md`); and what every older
reader does with each new record.

Out of scope: file content and names (AES-256 is not what a quantum computer breaks); the next version
of the private-key envelope, which stores a member's hybrid seed; the fingerprints people compare; the
transcript of the proof that a submitted hybrid key is held (section 5.1 reserves its label only); the
key-change proof keyed by a KEM (`0x0704`), which has its own design; signed key bundles.

## 2. The key type: `dv-key-mlkem1024-p384-cg` (`0x0102`)

The key is `MLKEM1024-P384` of `draft-irtf-cfrg-concrete-hybrid-kems`, the KEM that
`draft-ietf-hpke-pq` registers for HPKE as KEM id 0x0051 (an HPKE id, not a registry id). This document
does not restate the drafts; it names the parts a reader must check, and the published test vectors pin
the rest.

- **The secret key is a 32-byte seed.** The draft expands it into the ML-KEM-1024 key (its 64-byte
  `d || z` seed) and the P-384 scalar. Nothing stores the expanded form.
- **The public key is 1,665 bytes:** the ML-KEM-1024 encapsulation key (1,568 bytes), then the P-384
  point (97 bytes, uncompressed, first byte `0x04`).
- **A KEM output (`enc`) is 1,665 bytes:** the ML-KEM-1024 ciphertext (1,568 bytes), then the sender's
  one-time P-384 point (97 bytes, uncompressed).
- **The shared secret** is the draft's combiner over both halves (SHA3-256 over the ML-KEM shared
  secret, the P-384 shared secret, the one-time point, the recipient's point and the KEM's label). It is
  used as the draft defines it and never by a combiner of this product's own: if neither body of
  sections 6 and 7 can be built on the published combiner, no writer ships.

Checks on a public key, before anything is sealed to it, by every writer and by the server when it
stores one:

- exactly 1,665 bytes;
- the ML-KEM-1024 encapsulation key passes the modulus check of FIPS 203 (every coefficient below q);
- the P-384 point is 97 bytes, begins with `0x04`, is on the curve and is not the point at infinity.
  A 49-byte compressed point is refused even though the libraries accept one; so every codec checks
  the length and the first byte itself. The server's point-decompression endpoint is never used for
  these keys.

Checks on one's own key, when it is loaded: the seed is expanded and the public key it gives is compared
byte for byte with the stored public key of the component. A seed that gives another public key is
`KEY_MISMATCH`: it is the caller's own key, which is the one case the contract allows that code for.

A browser cannot hold this key as a non-extractable WebCrypto key: WebCrypto has neither ML-KEM nor
SHA-3. The page holds the 32-byte seed as bytes in its own memory for as long as the key is unlocked.
That is weaker than the P-384 key's handling, and it is stated here so that nobody assumes otherwise.

## 3. The records

Three records hold what this format adds. Each grows by registry rows: a new key type or wrap suite is a
new `key_suite_id` or `wrap_suite_id` value in an existing column, never a new column or table.
Version-2 wraps stay in the columns their readers read today (`vault_member_keys`, the `team_key` column
of `vaults`, `vault_member_index_keys`, the `token_enc` columns of the three link tables). No version-3 wrap
is ever written into one of those columns, and no stored version-2 byte changes.

### 3.1 `user_key_components`

One row per key a person holds, beside the account's existing P-384 key:

| Column | Holds |
|---|---|
| `id` | UUID of the row |
| `user_id` | the person |
| `key_suite_id` | the key type's registry id, `0x0102` for the hybrid key |
| `generation` | 1, 2, ... per person and key type; a new key is a new generation |
| `public_key` | the public key bytes (1,665 for the hybrid key) |
| `fingerprint` | the fingerprint people compare, as the fingerprint design defines it |
| `status` | `pending-pop` until the proof of possession passes, then `active`, later `retired` |
| `created_at`, `pop_verified_at` | when |

Unique on (`user_id`, `key_suite_id`, `generation`). The account's existing P-384 key is read as the
component of `dv-key-p384` (`0x0101`) through an adapter; its stored bytes do not move. Nothing is sealed
to a component that is not `active`.

### 3.2 `vault_team_key_components`

One row per team key a hierarchical vault holds, for every team generation, never overwritten:

| Column | Holds |
|---|---|
| `id` | UUID of the row |
| `vault_id` | the vault |
| `team_generation` | the vault's team generation (`vaults.team_key_version`) the key belongs to |
| `role` | `wrap` (data keys are wrapped to it) or `proof` (it verifies key proofs) |
| `key_suite_id` | the key type |
| `public_key`, `fingerprint` | as in 3.1 |
| `status` | `active` or `retired` |
| `created_at` | when |

Unique on (`vault_id`, `team_generation`, `role`, `key_suite_id`). A team-key rotation that adds the
hybrid key makes **two** `wrap` components of the new generation: the hybrid key, whose seed travels only
in version-3 team-private wraps, and a new P-384 key, whose private key travels in version-2 team-private
wraps to members without a hybrid key and, as a record, inside every version-3 team-private wrap
(section 8). Because every generation keeps its rows, a reader can find the public key of an earlier
generation, which version 2 could not (`docs/design/vault-zk-envelope-v2.md`, section 11).

The `proof` role is for a later key that only verifies key proofs. Until one exists, the classical `wrap`
key of the current generation is also the vault's key-proof verifier, as today's team key is.

**Current means the generation, never the status.** A team component is current only when its
`team_generation` equals the vault's `team_key_version`. A writer seals a team data key only to a hybrid
component of the current generation, and the server refuses to store anything else. This matters after
an older image has run on the data (section 13): it can rotate the team key without knowing these rows,
leaving an `active` hybrid component of a generation that is no longer current, whose seed a removed
member may hold.

### 3.3 `key_wraps`

One row per version-3 wrap:

| Column | Holds |
|---|---|
| `id` | UUID of the row |
| `kind` | `direct`, `team`, `teampriv`, `index` or `linktoken` |
| `subject_type`, `subject_id` | what the wrapped key belongs to: a vault, or a link (section 5.2) |
| `vault_id` | the vault, or empty for a link that belongs to no vault |
| `recipient_type`, `recipient_id` | `user` and the person, or `team` and the vault |
| `recipient_component_id` | the row of 3.1 or 3.2 the wrap is sealed to |
| `epoch` | the epoch of its kind (table below) |
| `wrap_suite_id` | the suite, for example `0x0204` |
| `blob` | the wrap, header first (section 4) |
| `created_at`, `verified_at` | when |

Unique on (`kind`, `subject_type`, `subject_id`, `recipient_type`, `recipient_id`,
`recipient_component_id`, `epoch`, `wrap_suite_id`). A row has no registry label: it names its suite by
id. A later suite of the same kind is one more row with another `wrap_suite_id`.

| Kind | Epoch | Its source |
|---|---|---|
| `direct` | the data-key epoch | `vaults.dek_version` (equal to `vault_member_keys.key_version`) |
| `team` | the data-key epoch | `vaults.dek_version` |
| `teampriv` | the team generation | `vaults.team_key_version` |
| `index` | the name-index key version | `vault_member_index_keys.index_key_version` |
| `linktoken` | always 0 | none: a link's token never rotates |

**Membership is never read from `key_wraps`.** Who is a member of a vault is decided by the records an
older release also keeps (`vault_member_keys` and the vault's member rows). A `key_wraps` row is served
only to its recipient, and only while that recipient is a member by those records. A row whose recipient
is no longer a member is never served and is deleted by the newer release when it finds one.

## 4. The header

Every version-3 wrap begins with eight bytes:

```text
magic       "DVZ2"                    4 bytes
version     0x03                      1 byte
purpose     the version-2 purpose     1 byte
suite_id    the wrap suite's id       2 bytes, big-endian
```

The magic, the version byte and the eight-byte length are those of version 2, so every reader built with
the amendment of 2026-11-25 recognises a version-3 wrap from its first bytes. Version 3 puts the suite's
registry id where version 2 has its two reserved zero bytes. The purposes are version 2's, and version 3
uses five of them:

| Purpose | Wrap |
|---|---|
| `0x01` | direct data-key wrap |
| `0x02` | team data-key wrap |
| `0x03` | team private-key wrap |
| `0x05` | name-index key wrap |
| `0x06` | link-token wrap |

`0x04` (content) and `0x07` (the sealed proof key) have no version-3 form here. Any other purpose byte
under version 3 is malformed, because a new purpose is a new version.

**The header is checked, never trusted to choose.** The reader is chosen by the call site (which wrap it
expects) and by the stored row (which suite the row names in `wrap_suite_id`). The reader rebuilds the
eight bytes from those and compares them with the wire, byte for byte, before anything else is read
after the version. The rebuilt header is also bound into the `info` (section 5.2), so a header changed
after sealing cannot open either.

## 5. The info

The binding goes into HPKE's `info`; the HPKE associated data is empty. The `info` is at most 64 bytes:

```text
info = len(label) || label || SHA-384(context)
```

`len(label)` is one byte. SHA-384 gives 48 bytes, so a label may be at most 15 bytes. RFC 9180 (section
7.2.1) lets an HPKE implementation limit the length of `info` and names 64 bytes as the length every
implementation should accept, so no conforming implementation can refuse these for their length. Should
a later construction ever need longer labels, it uses SHA-256 (labels up to 31 bytes) under a new suite
id; nothing here may change its hash.

### 5.1 Labels

Every label is lowercase ASCII letters, digits and hyphens, 1 to 15 bytes. No label is a prefix of
another, and none is a registry name or label. One label per construction that seals to a hybrid key
with the HPKE suite of section 6, so that no two of them can produce the same `info`:

| Label | Bytes | Info bytes | Used by |
|---|---|---|---|
| `dv-w3-direct` | 12 | 61 | the direct data-key wrap, `0x0204` |
| `dv-w3-teamdek` | 13 | 62 | the team data-key wrap, `0x0213` |
| `dv-w3-teampriv` | 14 | 63 | the team private-key wrap, `0x0223` |
| `dv-w3-index` | 11 | 60 | the name-index key wrap, `0x0232` |
| `dv-w3-link` | 10 | 59 | the link-token wrap, `0x0242` |
| `dv-w3-pop` | 9 | 58 | the proof that a submitted hybrid key is held (reserved; no suite yet) |

The proof of possession seals a fresh challenge to the very key the direct, team-private, name-index and
link-token wraps seal to, which is why its label is reserved here although its transcript is not. Its
design adds its registry suite and fixes its context. A later construction that seals to a hybrid key
with this HPKE suite takes a new label and adds a row to this table.

### 5.2 The context

The context is a list of fields, each written as a two-byte big-endian length and then its bytes, in
this order:

| # | Field | Bytes | Encoding |
|---|---|---|---|
| 1 | label | 1 to 15 | the label of 5.1, ASCII |
| 2 | header | 8 | the header of section 4, rebuilt from the expected suite and purpose |
| 3 | subject type | 1 | `0x01` vault, `0x02` note link, `0x03` file link, `0x04` upload link |
| 4 | subject id | 36 | the vault's or the link's UUID |
| 5 | recipient type | 1 | `0x01` user, `0x02` team |
| 6 | recipient id | 36 | the person's UUID, or the vault's for a team |
| 7 | recipient key suite | 2 | the recipient component's `key_suite_id`, big-endian |
| 8 | recipient generation | 4 | the component's generation, or `team_generation` for a team component |
| 9 | recipient key hash | 48 | SHA-384 of the recipient component's public key bytes |
| 10 | epoch | 4 | the epoch of section 3.3, big-endian |

UUIDs are lowercase hyphenated ASCII, exactly 36 bytes, as in version 2. A reader that holds an id in
another case lowercases it first; anything that is not a UUID is refused before it is encoded. A
generation, and every epoch but the link token's, is 1 to 2^31 - 1; the link token's epoch is 0. A
value outside its range is refused, never encoded.

The recipient key hash is computed from the public key bytes, never read from a column. Both ends have
it: the writer seals to that public key, and the reader expands its own seed (for a member's key) or the
team seed it holds (for a team key) and hashes the public key that gives. This narrows, for version 3,
the gap version 2 left open by design (its section 11): a wrap now names the generation of the key it
was sealed to, and the reader computes that key rather than taking the server's word for it. A server
that lies consistently is still possible (section 14).

What each wrap binds:

| Wrap | Subject | Recipient | Recipient component | Epoch |
|---|---|---|---|---|
| direct, `0x01` | the vault | the member | the member's hybrid key | data-key epoch |
| team, `0x02` | the vault | the team (the vault) | the hybrid team key of the current generation | data-key epoch |
| team private, `0x03` | the vault | the member | the member's hybrid key | the team generation it carries |
| name-index, `0x05` | the vault | the member | the member's hybrid key | name-index key version |
| link token, `0x06` | the link | the link's owner | the owner's hybrid key | 0 |

The team data-key wrap binds two axes, the data-key epoch as its epoch and the team generation as the
generation of its recipient component, because both are known to the writer: it seals to one component
row, which names its generation. The team private-key wrap binds the team generation whose keys it
carries, which the writer knows because it carries them. The server stores each at exactly that value
or refuses (section 10); it never stamps another.

### 5.3 Example

The `info` of a direct data-key wrap. The public key here is a stand-in of 1,665 zero bytes, used only to
show the encoding; the frozen vectors use real keys.

```text
label             dv-w3-direct
suite             0x0204
purpose           0x01
vault id          6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b
member id         0d9e8f7a-6b5c-4d3e-9f2a-1b0c9d8e7f6a
key suite         0x0102
generation        1
public key        1665 zero bytes
data-key epoch    1
header (hex)      44565a3203010204
context bytes     172
SHA-384(context)  5eaf684c718da3cef0a79f0e3e26f076d9f3a2364ef5d845bb52cd1bd0fb3675d6e1a909252b72ed0b70cc9498a6b4e9
info bytes        61
info (hex)        0c64762d77332d6469726563745eaf684c718da3cef0a79f0e3e26f076d9f3a2364ef5d845bb52cd1bd0fb3675d6e1a909
                  252b72ed0b70cc9498a6b4e9
```

## 6. Body A: one HPKE seal

The five suites of this document use **body A**: one HPKE base-mode seal (RFC 9180), the registry body
`hpke`.

```text
HPKE suite  KEM 0x0051 (MLKEM1024-P384), KDF 0x0002 (HKDF-SHA384), AEAD 0x0002 (AES-256-GCM)
enc, ct     = SealBase(recipient public key, info, aad = empty, plaintext)
wrap        = header || enc || ct
```

- **One message per seal.** The sealing context is used once, at sequence number 0, and the exporter is
  not used. The library the server uses exposes nothing else, and nothing here needs more.
- **Nonce.** HPKE derives the AES-GCM key and nonce from the shared secret and the `info`. Each seal draws
  fresh randomness for both KEM halves (a new one-time P-384 key and a new ML-KEM message), so each key
  and nonce pair encrypts exactly one message.
- **Key confirmation.** The AES-GCM tag is the only confirmation that both halves decapsulated to what
  the writer used. A failure of either half, a wrong key, a changed byte anywhere and a wrong `info` all
  give the same answer, and a reader must not tell them apart (section 11).
- **The associated data is empty.** Everything the wrap binds is in the `info`. The server's library has
  no way to pass associated data, so the design does not use it. The interoperability checks found that
  it accepts an `info` of any length from 0 bytes to 1 MiB, and that it agrees byte for byte with
  independent implementations of the key schedule in Python and in JavaScript (section 15).

## 7. Body B: the fallback these suites do not use

If body A could not be used (for example because a published vector disagreed with a library the
browser must use), the fallback is **body B**: the same hybrid KEM, then HKDF-SHA384 over its shared
secret with no salt and the `info` of section 5, then AES-256-GCM with a random 12-byte nonce and the
rebuilt header as associated data:

```text
wrap = header || enc (1,665) || nonce (12) || ciphertext || tag (16)
```

A 32-byte key then gives 1,733 bytes. Body B would take **new suite ids**, never the five of this
document: a suite's body is fixed when its reader ships, and two bodies under one id would make every
stored wrap ambiguous. If neither body fits, no writer ships.

## 8. Plaintexts

- **Direct, team and name-index wraps** carry a 32-byte AES-256 key. Any other length after opening is
  malformed.
- **Link-token wraps** carry the link's token as UTF-8 text, 1 to 6,503 bytes. Text that is not valid
  UTF-8, or that begins with the byte-order mark (`EF BB BF`), is malformed. The check is made on the
  bytes: a JavaScript reader decodes with `TextDecoder('utf-8', {fatal: true, ignoreBOM: true})`, where
  `fatal` refuses an encoded surrogate as Python does and `ignoreBOM` keeps a mark from being dropped
  silently.
- **Team private-key wraps** carry a list of key records, so that the team's keys of one generation
  travel together and a later key type is one more record:

```text
record = key_suite_id (2, big-endian) || generation (4, big-endian) || secret_length (4, big-endian)
         || secret (secret_length bytes)
```

The rules for the list:

- the records fill the plaintext exactly, at most 8 records, each `secret_length` 1 to 4,096;
- records are in strictly ascending order of `key_suite_id`, so each key type appears at most once and
  the list has one encoding;
- every record's `generation` is the wrap's epoch, the team generation;
- exactly one record of `dv-key-mlkem1024-p384-cg` (`0x0102`): a 32-byte seed. Expanded, it must give
  the public key of the vault's hybrid `wrap` component of that generation;
- exactly one record of `dv-key-p384` (`0x0101`): the private key of the classical `wrap` component of
  that generation, in the one PKCS#8 form below. Every generation that has a hybrid team key has that
  classical key (section 3.2), so the reader always checks the record against the vault's classical
  `wrap` component of the wrap's generation; a call site that is served no such component answers
  `WRAP_INVALID` at step 6 and opens nothing. The key is imported non-extractable, for key agreement
  only;
- a record of a key type this build does not implement is skipped, its length checked and nothing else.
  Its id must be one the registry does not list, or lists as a `key`: the ids 0x0000 and 0xffff, and the id of a
  suite of another kind (a wrap, for example) are malformed.

**The classical record has one encoding.** It is the DER PKCS#8 `PrivateKeyInfo` (RFC 5958) of version
0 with the algorithm `id-ecPublicKey` and the named curve `secp384r1`, holding an `ECPrivateKey` (RFC
5915) of version 1 with the 48-byte private key, no `parameters` field and the `publicKey` field: 185
bytes. The reader imports the key, encodes it again in that form and compares the bytes: any other
encoding (a SEC1 `ECPrivateKey` on its own, PKCS#8 without the public key or with explicit curve
parameters) is malformed, whatever the writer's library exported. The pair it checks is computed from
the private scalar, never taken from the embedded public key.

The form is checked when the record is read; the reader does not rely on what an exporter gives. What
was checked: pyca's PKCS#8 export gives this form, and so does `exportKey('pkcs8')` for a P-384 key that
WebCrypto generated, in Node 22.23.4 and in Chromium 151 (25 ECDH and 25 ECDSA keys in each). For a key
imported from PKCS#8 without the public key, Chromium exports this form and Node exports the key as it
was imported, 80 bytes, which the reader refuses. Firefox and Safari were not run. So a writer encodes
the record in this form itself, or checks its export against it, before it seals.

With both records the list is 237 bytes at least and the wrap 1,926 bytes at least. The classical
record is there so that a member who holds the hybrid team key also holds the generation's classical
key, which stays the vault's key-proof verifier.

## 9. Sizes

Every wrap is 8 bytes of header, 1,665 bytes of KEM output, the ciphertext and a 16-byte tag. The bounds
below are checked before anything is opened; the whole wrap is never above 8,192 bytes.

| Suite | Plaintext (bytes) | Wrap (bytes) |
|---|---|---|
| `0x0204` | 32 | 1,721 |
| `0x0213` | 32 | 1,721 |
| `0x0223` | 237 to 6,503 | 1,926 to 8,192 |
| `0x0232` | 32 | 1,721 |
| `0x0242` | 1 to 6,503 | 1,690 to 8,192 |

No version-3 wrap is 40 bytes long, so none can be taken for a legacy data-key wrap, which the contract
reads by its length alone. A version-2 data-key wrap is 68 bytes; version 3 is 25 times larger, which is
the price of the ML-KEM-1024 ciphertext.

## 10. Writing and storing

The writer:

1. checks the recipient's public key as section 2 says, and that its component is `active`;
2. builds the context from values it holds itself (the ids, the epoch it proposes, the component it seals
   to) and never from the bytes of another wrap;
3. seals, and, where the release that ships the writer requires it, opens what it sealed (its own key)
   or checks the encapsulation with a second implementation (another person's key) before sending
   anything. A disagreement sends nothing.

The server, when it stores a version-3 wrap:

- refuses a wrap whose first eight bytes are not the header of the row's `wrap_suite_id` and the kind's
  purpose, or whose length is outside the suite's bounds (section 9);
- refuses a recipient component that is not `active`, is not the recipient's, or (for a team data-key
  wrap) is not of the vault's current team generation;
- takes the vault row lock and refuses, with 409, an epoch that is not the current value of its kind.
  It never stores a wrap under an epoch other than the one the writer bound;
- stores a suite only if its own registry lists the suite as one it reads;
- never replaces an active row of another recipient (the same kind, subject, recipient, component,
  epoch and suite): only that recipient replaces their own. Otherwise the recipient could no longer open
  what was there, and what they uploaded next would be readable to whoever chose the key. The server
  keeps the row that is there and changes nothing, as the version-2 store path does for
  `vault_member_keys` today;
- never writes a version-3 wrap into a version-2 column, and its version-2 store paths refuse a header
  whose version is not 2.

**Who receives a version-3 wrap.** A page built before the amendment of 2026-11-25 calls a version-3 wrap
malformed (section 13). So the server hands a `key_wraps` row only to a client that has said it reads
that suite: the client sends an `X-DV-Crypto` request header listing the wrap suite ids it reads, and a
request without it is answered as for a client that reads version 2 only. No released client sends the
header, and the server does not read it yet; the release that ships the reader adds both.

## 11. Reading, and the answer for each failure

The reader is called with the wrap, the suite the stored row names, and the values of the context it
expects. It reads in this order; the first failure decides the answer:

1. **The family and the version.** A version-3 call site knows the whole header before it reads a byte:
   the magic, version 3, its purpose and the suite the stored row names. It compares the wire with
   those eight bytes first. Shorter than 8 bytes, or not the magic: `WRAP_INVALID`. A version above 3:
   `WRAP_UNSUPPORTED`, at any length. Any other version, 2 included: `WRAP_INVALID`. A version-3 call
   site never hands bytes to the version-2 reader or to the legacy reader: a version-2 wrap, or a 40-byte
   data-key wrap, in a `key_wraps` row is a P-384-only seal in a row that promised a hybrid one, and
   taking it would strip the post-quantum half without a word. Routing by the version byte, and by the
   40-byte length, stays where a version-2 column is read, as it is today.
2. **The purpose.** Not the purpose of the call site: `WRAP_INVALID`.
3. **The suite.** Not the suite the stored row names, or a suite this build implements that is not a
   version-3 suite of this kind (a version-2 suite included), or below a floor the reader has pinned:
   `WRAP_INVALID`. An id this build does not implement at all (not in its registry, or reserved in it):
   `WRAP_UNSUPPORTED`. A suite this build implements but did not expect is never `WRAP_UNSUPPORTED`,
   because updating cannot help.
4. **The rest of the header and the length.** The eight bytes are not the rebuilt header, or the length is
   outside the suite's bounds: `WRAP_INVALID`. For the team private-key wrap, step 1 decodes the first
   bytes alone, as the amendment requires, and the 8,192-byte ceiling is checked on the encoded length
   before the rest is decoded, as version 2 does.
5. **The KEM output.** The one-time P-384 point is not 97 bytes beginning with `0x04`, is not on the
   curve, or is the point at infinity: `WRAP_INVALID`.
6. **The context.** An id that is not a UUID, a generation or epoch outside its range, a value of the
   wrong shape for this wrap (the table of section 5.2: a vault's subject or a link's, a member or the
   team, the hybrid key type), or a missing value: `WRAP_INVALID`, never encoded. For the team
   private-key wrap, a missing value includes the vault's classical `wrap` component of the wrap's
   generation (section 8).
7. **Opening.** The seal does not open, whichever half or byte is at fault: `WRAP_FAILED`. Never
   `AUTH_FAILED`: the person typed no secret for this.
8. **The plaintext.** A data key that is not 32 bytes, a token that is not UTF-8, or a key list that
   breaks a rule of section 8: `WRAP_INVALID`. A team seed or classical key that is not the pair of the
   listed component of its generation: `WRAP_FAILED`. The wrap opened, so a holder of the recipient's
   public key wrote it, but what it holds is not this vault's team key of that generation.

Before any of this, a person's own seed that does not give their stored public key is `KEY_MISMATCH`
(section 2).

**The same epoch's version-2 key.** A dual-wrapped vault holds a version-2 wrap of the same data key
beside each version-3 wrap. Where the call site holds both for one kind, subject, recipient and epoch,
the key the version-3 wrap opens to must equal the key the version-2 wrap opens to, and must pass the
vault's key check (registry kind `key-check`, `dv-keycheck-dek-v1`) where the vault has one. A
difference is `WRAP_FAILED`, and the reader prefers neither key: it uses no key of that epoch, and the
page asks an owner to share the vault again. Otherwise a member who replaced another's version-3 row
(section 10 refuses it) would choose the key that member uploads under.

| Answer | When | What the page says |
|---|---|---|
| `WRAP_UNSUPPORTED` | a later version, or a suite this build does not implement | reload or update; the grant is fine |
| `WRAP_INVALID` | not this wrap, or not the expected suite | ask an owner to share the vault again |
| `WRAP_FAILED` | it does not open, or holds the wrong team key | the vault-key grant is damaged |
| `KEY_MISMATCH` | one's own seed does not give one's public key | this key belongs to a different account |

## 12. Registry entries

All six are `reserved` today. The five wraps name `dv-key-mlkem1024-p384-cg` as their `key_suite` and
have the components `kem` MLKEM1024-P384, `kdf` HKDF-SHA384 and `aead` AES-256-GCM.

| Suite | Name | Kind | Purpose | Label | Epoch |
|---|---|---|---|---|---|
| `0x0102` | `dv-key-mlkem1024-p384-cg` | `key` | none | none | none |
| `0x0204` | `dv-wrap-direct-mlkem1024-p384-v3` | `wrap-direct` | `0x01` | `dv-w3-direct` | data-key epoch |
| `0x0213` | `dv-wrap-team-mlkem1024-p384-v3` | `wrap-team` | `0x02` | `dv-w3-teamdek` | data-key epoch |
| `0x0223` | `dv-wrap-teampriv-mlkem1024-p384-v3` | `wrap-teampriv` | `0x03` | `dv-w3-teampriv` | team generation |
| `0x0232` | `dv-wrap-index-mlkem1024-p384-v3` | `wrap-index` | `0x05` | `dv-w3-index` | name-index key version |
| `0x0242` | `dv-wrap-linktoken-mlkem1024-p384-v3` | `wrap-linktoken` | `0x06` | `dv-w3-link` | 0 |

Until a reader ships, each keeps no `label`, `params`, `body` or `source`. The release that ships the
reader of a suite, in the same change that moves it out of `reserved`, sets `body` to `hpke` and `params`
to the version (3), the purpose, the label as `info_label`, and the size: `length` for a fixed size, or
`min_length` and `max_length`. A version-3 suite has no registry `label`: a `key_wraps` row names its
suite by id, and no `wrapping_algorithm` column holds a version-3 wrap.

Both registry loaders, the server's (`app/core/crypto_suites.py`) and the browser's
(`static/js/crypto_suites.js`), refuse a registry that breaks these rules, so that no suite leaves
`reserved` without them:

- a `wrap-*` suite in use that names a `key_suite` has a `body`;
- a suite whose `body` is `hpke` is of a kind with a version-3 form (`wrap-direct`, `wrap-team`,
  `wrap-teampriv`, `wrap-index`, `wrap-linktoken`) and has no registry `label`. Its `params` hold
  `version` 3, `purpose` the purpose of its kind (section 4), `info_label`, and either `length` or both
  `min_length` and `max_length`: whole numbers from 1 to 8,192, the least not above the most;
- every `info_label` keeps section 5.1: lowercase ASCII letters, digits and hyphens, 1 to 15 bytes; none
  is another's or a prefix of another's, and none is a registry name or label.

There is no registry suite yet for the proof that a submitted hybrid key is held (`0x0702` is the P-384
proof only); its design adds one.

## 13. What an older reader does with each record

Three older readers: a page or desktop app built from any release up to and including 0.37.0 ("before
the amendment"); a page that has the amendment of 2026-11-25 but no version-3 reader ("amended"); and a
server image older than the release that first stores a version-3 wrap ("older image").

| Record | Before the amendment | Amended | Older image |
|---|---|---|---|
| a `key_wraps` row | never served one; if it were, `WRAP_INVALID` | `WRAP_UNSUPPORTED` | does not know the table |
| a hybrid user key | never served one; uses the P-384 key | the same | does not know the table |
| a hybrid team key | never served one; uses `team_public_key` | the same | does not know the table |
| the new generation's classical team key | uses it as the team key | the same | uses it as the team key |
| the data marker of the first write | none | none | refuses to start |

A page built before the amendment answers `WRAP_INVALID` because it judges a wrap's length, or its
reserved bytes, before its version: a 1,721-byte data-key wrap is neither 68 nor 40 bytes, and the suite
id sits where version 2 has its reserved zero bytes. That answer would tell the person to ask for the
vault to be shared again, for data that is intact. Every release up to and including 0.37.0 is such a
page; this is why the server serves a version-3 wrap only to a client that asks for it.

**An older server image.** The release that first stores a version-3 wrap first writes a row in
`data_requirements` naming itself, so an older image refuses to start on the data. An operator can start
one anyway (`ALLOW_START_ON_NEWER_DATA=true`). It then reads and writes only version-2 records: every
member still opens the vault through their version-2 wraps, because a dual-wrapped vault keeps them. What
it writes the newer release must reconcile when it returns:

- a data-key rotation or a team-key rotation done by the older image leaves version-3 rows of an earlier
  epoch or generation. They still open what they opened, and the current epoch has no version-3 wrap
  until one is written again;
- a removed member's version-3 rows stay. The newer release never serves them (membership is never read
  from `key_wraps`, section 3.3) and deletes them;
- a team-key rotation done by the older image leaves the hybrid team component `active` at a generation
  that is no longer current. Nothing is sealed to it again (section 3.2).

Retiring a vault's version-2 wraps would take away what an older image reads; that is why it has its own
data marker, and why nothing in this document retires anything.

## 14. What this does not prevent

- **A server that lies consistently.** The epoch, the generation and the list of components come from the
  server. A server that serves an older generation's wrap together with that generation's component, as
  if both were current, is not caught by these bytes. Signed key bundles are what address that.
- **Who wrote a wrap.** A wrap says who can open it, not who sealed it: anyone with the recipient's public
  key can seal one. This is as in version 2.
- **Leaving out the version-3 wrap.** While a vault is dual-wrapped, a server can serve only the
  version-2 wrap. A client that does not know the vault has version-3 wraps cannot tell.
- **A stored copy of a dual-wrapped vault** (section 1). The version-2 wraps of the same data key open
  every file through P-384 alone. Against a copy, version 3 protects nothing until the vault's version-2
  wraps are retired and the data key is rotated; a copy taken before then keeps what it holds.
- **The browser holding the seed as bytes** (section 2).
- **The classical team key** in the team private-key list is a P-384 key; someone who can break P-384
  derives it from its public key anyway, so carrying it adds nothing to what they can reach.

What it gives: without the recipient's seed, a version-3 wrap opens only for someone who breaks both
ML-KEM-1024 and P-384 (which says nothing of the version-2 wraps of the same key beside it); and a
wrap cannot be moved to another vault, link, recipient, recipient key, epoch or construction without
failing to open.

## 15. What is not settled

The interoperability checks so far compared the server's library (pyca/cryptography 50.0.0 and 51.0.1)
with an independent implementation of the HPKE key schedule in Python and one in JavaScript on WebCrypto,
in both directions, and they agreed byte for byte. Still open, and each must pass before a suite leaves
`reserved`:

- **the published test vectors:** `draft-ietf-hpke-pq` (its MLKEM1024-P384 vectors) and
  `draft-irtf-cfrg-concrete-hybrid-kems` (its MLKEM1024-P384 KEM vectors), for every provider. They have
  not been fetched yet;
- **the browser's ML-KEM and SHA-3:** WebCrypto has neither, so a JavaScript library supplies them and
  its hash code joins what the browser must trust. The candidate library has not been run against the
  server's library or the vectors;
- **arm64, phones and the desktop app:** not yet run;
- **the server's own handling of a submitted key:** the server's library seals and opens with the hybrid
  KEM but has no public way to build a hybrid public key from its bytes or from a seed. The server's
  checks of section 2 and the proof of possession need one; until it exists they cannot ship;
- **the seed expansion of a team private-key list:** the reference holds a key as its two expanded
  halves, so the seed record of the frozen team private-key vectors expands to no key in them, and those
  vectors say "seed expansion not checked". The check of section 8 (the seed gives the hybrid `wrap`
  component of its generation) is not pinned until they are made again from a real 32-byte team seed,
  with a refusal vector for a seed that gives another key.

These ship with the version-3 writer, and the suites stay reserved until they do:

- **the store's description of `key_wraps`:** `app/core/crypto_stores.py` describes a store whose suite
  is told by a registry label or by a header; a `key_wraps` row names its suite by an id column. The
  writer adds a third way, by suite id, rather than overloading the label;
- **the statuses of a dual-written kind:** `wrap-direct` is a single-writer kind and the loader allows
  one `preferred` suite per such kind, so `0x0203` and `0x0204` cannot both be `preferred` while a vault
  is dual-wrapped. The status of each is decided before the writer ships;
- **the version-2 store paths' header check** (section 10): today only the link-token store checks the
  header's version; the direct, team and team private-key store paths do not. The writer adds the
  check to each, and bounds every version-3 field of the API on its decoded length (8,192 bytes, 10,924
  base64 characters).

Body A is chosen on the evidence above; body B (section 7) stays the fallback, under new suite ids, if a
vector or a library forces it.
