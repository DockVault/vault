# Hybrid key wraps for zero-knowledge vaults, version 3

Status: **the web app's crypto module reads and writes it; no vault stores one yet.** The browser's reader and
writer (`openWrapV3`, `sealWrapV3`, `sealAndOpenWrapV3` and `shareTeamKeysV3` of `static/js/ecc_crypto.js`) ship
in 0.41.0, and with them the key type, the five wraps and the fingerprint are `allowed` in
`docs/crypto-suites.json`, with the fields section 12 gives. The proof of possession (5.4) is still `reserved`:
the page's half of it (`answerPossession`) is written and tested, and nothing reaches it until the registry says
that it is in use. Section 15 says what had to be settled first, and how it was.

**Amended on 2026-12-22** for the release that ships the reader and the writer together: the seed
expansion (section 2.1), the fingerprint (3.4), the proof of possession (5.4), wraps of earlier epochs
(10.1), the request header (10.2), retirement and its data markers (16), the reconciliation after an
older image ran (13) and what section 15 had left open. The tasks that move existing vaults, and the
states a vault goes through, are in `docs/design/vault-pq-rewrap.md`.

A second amendment of the same date settles what the first left loose: a component is retired only by
the person's own envelope write or by erasure (3.1); each team generation keeps its own hybrid key, so
nobody's reach changes (3.2); which rows count, and the column that records a version-3-only epoch
(3.3); the challenge table and its one refusal (5.4); who may write and verify a wrap of an earlier
epoch or generation, and the re-grant after protection (10.1); what the request header covers (10.2);
a missing seed (13); and retirement, its clean-up pass and its one exit (16). A third pass of the same
date adds the generation back-fill of the current generation and its two components (3.2), the rule that a
row counts only beside an active version-2 table row, the foreign keys and the two floors of the start
(3.3), the kit rule per epoch and generation, the lock order and the pending rows (16), and the clean-up's
steps (16.4).

`tests/test_zk_hybrid_wrap_v3_doc.py` holds this document to the registry: every suite it names exists
with the fields section 12 gives it, every label keeps the length rule of section 5.1, and the sizes and the example of
section 5.3 are recomputed from the rules here.

Frozen vectors are in `tests/fixtures/crypto/hybrid-wrap-v3/`, made once by the test-only reference in
`tests/hybrid_wrap_v3_reference.py`; `tests/test_hybrid_wrap_v3_vectors.py` holds this document, the
reference and the vectors to each other. The server's library seals with randomness of its own, so a
vector is reproduced from its KEM output: the reference decapsulates that output with the recipient's key
and computes every other byte of the wrap. A refusal vector gives the answer and the step of section 11.
The team key of these vectors is made from a 32-byte seed, so the seed record of every team private-key
list is checked to expand to it (section 8). These vectors are this format's own; the published vectors of
the drafts are pinned beside them (section 15).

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
its team data-key wrap (`vaults.team_key`) and its version-2 team private-key wraps. A copy of such a
vault opens every file through P-384 alone, whatever version-3 wraps sit beside them. Version 3 starts to
protect stored data only when both (a) the vault's version-2 wraps are retired and (b) the data key is
rotated, with the files encrypted again under the new key or the earlier epochs accepted as exposed.
Even then, a copy taken before keeps the version-2 wraps of every epoch up to then, and the files they
open; so does a copy of the database files taken before the clean-up of 16.4 ran. `.github/SECURITY.md`
("A copy taken today stays classical") tells operators the same. A dual-wrapped vault is never described
as protected against stored copies.

The `token_enc` columns hold no data key. They wrap link tokens: the addresses of note links, file
links and upload links, which belong to Standard vaults and notes (a zero-knowledge vault has none). A
link token's version-2 copy is wrapped to its owner's P-384 key and stays beside its version-3 copy
until the owner's browser removes it, which it does only while the administrator switch is on
(`docs/design/vault-pq-rewrap.md`, sections 1 and 2).

In scope: the hybrid key type; the records that hold hybrid keys and version-3 wraps; the version-3
header; the HPKE `info` and the context it binds; the five wraps (direct data key, team data key, team
private key, name-index key, link token); their sizes; what a reader answers for each failure under the
client crypto-error contract (`docs/design/vault-client-crypto-errors-v1.md`); and what every older
reader does with each new record.

Out of scope: file content and names (AES-256 is not what a quantum computer breaks); the next version
of the private-key envelope, which stores a member's hybrid seed (`docs/design/vault-private-key-envelope-v2.md`);
the key-change proof keyed by a KEM (`0x0704`), which has its own design; signed key bundles. The
fingerprint people compare (section 3.4) and the proof that a submitted hybrid key is held (section 5.4)
are in scope since the amendment of 2026-12-22.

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

### 2.1 The seed and its expansion

The seed is drawn as 32 random bytes (`crypto.getRandomValues` in a browser). It is the private key of
the concrete KEM as `draft-irtf-cfrg-concrete-hybrid-kems` (revision 04) defines it, expanded as follows:

```text
out     = SHAKE256(seed, 112 bytes)
d || z  = out[0:64]       the ML-KEM-1024 seed of FIPS 203 (KeyGen_internal)
s       = out[64:112]     the P-384 scalar, big-endian
```

A scalar of 0, or of at least the order of the P-384 group, gives no key. P-384's share of the output
is exactly one scalar long, so the draft has no second try: a writer that draws such a seed draws
another, and a reader that is handed one answers as for a seed that gives another key (section 11).
The chance is below 2^-192; the path exists so that it is never a silent failure.

HPKE's `DeriveKeyPair` (`draft-ietf-hpke-pq`, revision 05) turns input key material into this seed:
`seed = SHAKE256(ikm || "HPKE-v1" || suite_id || I2OSP(13, 2) || "DeriveKeyPair" || I2OSP(32, 2), 32)`,
with `suite_id = "KEM" || I2OSP(0x0051, 2)` and an empty context. No writer here uses it: a seed is drawn
directly. The published HPKE vectors start from `ikm`, so the tests run it to reach their keys.

Both the expansion and `DeriveKeyPair` are pinned by the published vectors
(`tests/fixtures/crypto/published-mlkem1024-p384/`, `tests/test_mlkem1024_p384_published.py`), for the
server's library and for the browser's.

### 2.2 Holding the key in a browser

A browser cannot hold this key as a non-extractable WebCrypto key: WebCrypto has neither ML-KEM nor
SHA-3. The page holds the 32-byte seed as bytes in its own memory for as long as the key is unlocked.
That is weaker than the P-384 key's handling, and it is stated here so that nobody assumes otherwise. The
rest of the page sees only a handle with nothing on it, so a key that is logged, copied or stored by
mistake carries no seed; the seed is overwritten when the page is done with the key.

The P-384 half's public point is worked out from the scalar in the page, because no engine gives it: what
each does with a P-384 private key whose point is missing or another key's (PKCS#8, measured 2026-12-22):

| Engine | No point | Another key's point |
|---|---|---|
| Chromium 151 | takes it, and gives the right point back | refuses it |
| Firefox 153 | takes it | takes it, and gives the wrong point back |
| WebKit 26.5 on Linux | takes it | takes it |
| Safari 27.2 | refuses it | takes it, and gives the wrong point back |

So the page never asks the platform for the public half of a private key it was handed. The exchange of the
scalar with the curve's generator is the point's x, and of the two points at that x the right one verifies a
signature the scalar makes. The key for these two steps is the scalar without a point, and where the engine
refuses that, the scalar beside the generator; it is not extractable and leaves the step with nothing. The
private key the page then uses is imported with its own point.

## 3. The records

Three records hold what this format adds. Each grows by registry rows: a new key type or wrap suite is a
new `key_suite_id` or `wrap_suite_id` value in an existing column, never a new column or table. A suite id
is two bytes in a wrap's header, so both columns are integers checked to 1 to 65534 (neither end, all zeros
or all ones, is an id; a smallint would stop at 32767).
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
| `fingerprint` | the fingerprint people compare (section 3.4) |
| `status` | `pending-pop` until the proof of possession passes, then `active`, later `retired` |
| `created_at`, `pop_verified_at` | when |
| `kit_acknowledged_at` | when the browser reported a recovery kit with this seed saved and read back (16.1) |
| `retired_at` | when it was retired; a check sets it exactly when `status` is `retired` |

Unique on (`user_id`, `key_suite_id`, `generation`), and on (`user_id`, `key_suite_id`, `fingerprint`): a
second registration of the same key finds its row, and a retired key is found and refused. The server works
the fingerprint out from the key type and the key it received (3.4) and never takes it from the page. The
key itself is in no unique key: a PostgreSQL btree entry holds at most 2,704 bytes, less than the public key
of some reserved key types. A person has at most one `active` component of a key
type: a partial unique index on (`user_id`, `key_suite_id`) where `status` is `active` enforces it, and
the proof of possession (5.4) sets a component `active` only under the account row lock. A person also
has at most one `pending-pop` component of a key type: a registration is refused while another one exists,
and a registration never retires or removes anything. A registration's checks come in this order, and the
first that fails is the answer: whether the server writes new keys now (`pq-key-writes-off`, and
`pq-key-waiting` before the 30-day wait has passed); the envelope hash against the stored bytes
(`envelope-differs`); the person's component of the same key type and fingerprint, a `pending-pop` or
`active` one returned as it is (201, `created` false) and a `retired` one refused (`key-retired`); a person
with an `active` component of the type (`active-exists`); a person with another `pending-pop` component of
the type (`waiting-exists`, 409: "Your post-quantum key is being set up in another tab or on another device.
Try again in a moment."), and nothing is written; then the generation, which must be the next one, one more
than the highest the person was ever given for the type, retired components included
(`generation-not-next`). A generation is never used twice. The own-keys route gives the next generation, so
that the envelope record of a seed carries its number before the registration is sent; it lists
`pending-pop` and `active` components only, never a retired one. A first key, of an account never given a
number of the type (its row of numbers), is the one the setting and the wait decide on; an account once given a
number, and the same key sent again, are not asked again.
A `pending-pop` component goes in three ways only: by name in the person's envelope write with the identity
key proof (operation `0x0A` with `gives_up` null, key-proof design, section 14.5), by the clean-up 30 days
after its `created_at`, which retires it and never deletes it, or with the account. The clean-up is one
conditional statement (`UPDATE user_key_components SET status = 'retired' WHERE id = :id AND status =
'pending-pop'`, with `retired_at` set) or runs under the account row lock: a proof of possession that
activates it in between, under that lock, leaves it as it is, where a clean-up that read the component first
and ran later would retire a key just made `active`.

A component is registered only with the SHA-256 of the stored private-key envelope that holds its seed,
compared with the stored bytes in the same transaction (`docs/design/vault-private-key-envelope-v2.md`,
section 9), and only while the stored envelope is of the newer form (`envelope-differs` otherwise): an envelope
of the older form cannot hold a seed, so a key registered under it would, once active, be stored nowhere. The
proof of possession checks the form again, and an envelope write whose body is of the older form names no
component in `keeps` (`components-not-kept`). A proof of possession under `CRYPTO_REWRAP` `off` stays allowed:
the setting stops first keys and first envelopes of the newer form, not the activation of a key already
registered. The proof of possession carries that hash again, and the server compares it once more when it
activates the component. What the server compares is hashes and ids: that the envelope really holds the
seed is the browser's statement, which the read-back rule of that section makes true for an honest page.
A temporary credential is refused on the challenge, the registration, the proof of possession and the
kit acknowledgement, before the rate budget is charged.

**A component is retired in two ways only:** by the person's own envelope write that names it and leaves
its seed out, which carries the person's identity key proof under operation `0x0A` (key-proof design, section
14.5; envelope design, section 9), or by the person's erasure; a `pending-pop` one, to which nothing is
sealed, also by the 30-day clean-up above. Nothing else retires one: not a report, not a seed found missing
at unlock (section 13), not a registration, not the server on its own. In the transaction that retires a
component, every `key_wraps` row sealed to it is deleted (3.3), but a direct or team private-key row that no
version-2 form stands in for, which is kept, whoever else holds a row of it (3.3, "The kept row of a key
given up"). Both come before the component's status changes: the table refuses to retire a component while a
row that is not kept is sealed to it (3.3, "Foreign keys").

A `pending-pop` component, to which nothing is ever sealed, is never removed by a registration of another public
key of the same type (`waiting-exists`, which writes nothing). A proof of possession refused because another
component of the type is already `active` (`active-exists`) retires the component it was sent for: the proof
carries the person's identity key, so this is the person's own act, as when two tabs set up keys at once. Its
generation stays spent once it is retired. A registration never retires one, so a session without the identity
key cannot take a person's waiting key away; the rule holds because registering a key and giving one up are
joined: the envelope write that names a key is the only one that lets it go. The next envelope write may leave
out the record of a component that is neither `pending-pop` nor `active`; ids of retired components in `keeps`
are ignored.

The kit acknowledgement is reported with the identity key proof, as an account statement (operation
`0x08` of `docs/design/vault-zk-key-proof-v1.md`, section 14.3). A session without the identity key
cannot set it.

The account's existing P-384 key is read as the
component of `dv-key-p384` (`0x0101`) through an adapter; its stored bytes do not move. Nothing is sealed
to a component that is not `active`.

### 3.2 `vault_team_key_components`

One row per team key a hierarchical vault holds, for every team generation, never overwritten except as
the generation back-fill below allows:

| Column | Holds |
|---|---|
| `id` | UUID of the row |
| `vault_id` | the vault |
| `team_generation` | the vault's team generation (`vaults.team_key_version`) the key belongs to, 1 or more |
| `role` | `wrap` (data keys are wrapped to it) or `proof` (it verifies key proofs) |
| `key_suite_id` | the key type |
| `public_key`, `fingerprint` | as in 3.1 |
| `status` | `active` or `retired` |
| `created_at`, `retired_at` | when; a check sets `retired_at` exactly when `status` is `retired` |
| `created_by` | the account that wrote the generation's components; NULL once it is deleted |

Unique on (`vault_id`, `team_generation`, `role`, `key_suite_id`). `created_by` names the components' writer, whom the
second-holder rule (10.1) and the replacement below ask about; once it is NULL the components have no writer, so no
manager is the writer and the second-holder rule asks for a holder's own verified row. A team-key rotation that adds the
hybrid key makes **two** `wrap` components of the new generation: the hybrid key, whose seed travels only
in version-3 team-private wraps, and a new P-384 key, whose private key travels in version-2 team-private
wraps to members without a hybrid key and, as a record, inside every version-3 team-private wrap
(section 8). Because every generation keeps its rows, a reader can find the public key of an earlier
generation, which version 2 could not (`docs/design/vault-zk-envelope-v2.md`, section 11).

The `proof` role is for a later key that only verifies key proofs. Until one exists, the classical `wrap`
key of the current generation is also the vault's key-proof verifier, as today's team key is.

**Each epoch stays with its own generation.** Every data-key epoch of a hierarchical vault was made under
one team generation. Version 2 records it in the epoch's entry of `vaults.team_key` (`team_key_version`)
and never wraps an entry again. Version 2's rule for reading is therefore: a member opens epoch e if, and
only if, they hold an active team private-key row at e's generation. Version 3 keeps exactly that reach:

- a `0x0213` row for epoch e is sealed only to the hybrid `wrap` component of e's generation, and the
  server refuses to store one sealed to any other;
- a `0x0223` row at generation T goes only to a member who holds an active team private-key row at T;
- so a member opens through version 3 exactly the epochs they open through version 2, before and after
  retirement and across later rotations.

Sealing older epochs to the current generation would let every later member open them, including a member
removed and added again, to whom version 2 gives only the generation current at their return. The
boundary stays in the keys, not in a check the server makes when it serves a row.

**Generation back-fill.** Every team generation that has an epoch among the version-2 entries of
`vaults.team_key` gets its own hybrid `wrap` component, the current generation included. The task that
adds version-3 wraps rotates no team key (`docs/design/vault-pq-rewrap.md`, section 2): a rotation would
leave every member added later without the files of the generations before it. For each such generation
T, while the vault keeps version-2 forms, a member who may manage the vault's keys and holds an active
team private-key row at T sends one request, which the server stores in one transaction:

1. T's two `wrap` components: the hybrid one, from a new 32-byte seed the browser draws, and the classical
   one, whose public key the browser derives from T's team private key, which it holds. Older
   generations' public keys are stored nowhere else. For the current generation the derived key must
   equal `vaults.team_public_key`. A mismatch stops the back-fill of that generation, and the page shows
   it; it is never skipped;
2. the writer's own `0x0223` at T, and one for each other member with an active team private-key row at
   T, each with both records of section 8;
3. a `0x0213` for each epoch of T, sealed to T's hybrid component.

The request carries the wrap-write key proof (10.1). A second tab that sends the same back-fill gets 409,
and uses the stored components. While T keeps its version-2 value, every epoch of T keeps its version-2
team data-key wrap or has no `0x0213` row, and no row of T counts (10.1), another manager who holds T,
not the one who wrote the components (`created_by`), may replace the components together with their rows, in
one transaction of the same shape. When T's seed reaches nobody, any manager who holds T may replace them,
their writer too, and a `0x0213` row of T that counts does not stop it: no `0x0223` row of T is served
(3.3) without an open failure report on it, so no holder can open T's team private key through the vault and
none can check a `0x0213` row of T either (a holder who lost their component, 10.1, or whose row was withheld).
The rule for an epoch born version-3 only below still comes first. A write of T's components, the first or a
replacement, names again every
`0x0213` and `0x0223` row of T the server holds but a kept one, or it is refused, so no row is left sealed to
components that are gone. The rows sealed to the components it replaces are deleted or written again before
those components go: the table refuses to delete or retire a team component while a row is sealed to it
(3.3). A kept `0x0223` row of T is deleted by that write, which neither names it nor waits for it: it is sealed
to a component its person gave up, so no write can name it, and the seed it holds belongs to the components
that go (3.3, "The kept row of a key given up"). No `0x0213` or `0x0223` row of T is stored before T's
components: only while
T's hybrid `wrap` component is `active`, stored already or written by the same request
(`generation-components-not-active`), since a row sealed before them would seal a seed of components that
do not exist, and the first write of the components would have to name it and could not replace it.
Every write of such rows meets this: the generation back-fill and a team rotation write the components in
the same request as the rows, a version-3-only data-key rotation seals to the current generation's
component, which the back-fill made, a version-3-only creation or owner reset that makes a generation
writes its components with its rows, a member added gets a `0x0223` of a generation only once it has
components (before, the back-fill writes theirs with them), and a re-grant reaches only generations whose
components retirement needed. An epoch born version-3 only (16.2) has no version-2 wrap, and its `0x0213` row
could not be written again, so while it has that row its generation's components are never replaced. An
epoch whose version-2 wrap was lost and that has no `0x0213` row (after a restore from an old backup)
holds nothing the components could strand, and does not stop a replacement. That, and a row with an open
failure report (10.1), are the only cases in which another recipient's stored component or row is
replaced while the row keeps a version-2 form; for a row that keeps none, after protection or at an epoch
born version-3 only while the vault is `retiring`, neither applies, and only the re-grant of 10.1 replaces
another recipient's row: one never verified, not a `0x0213` row, whose own recipient's failure report on it
still stands. Each row counts only once verified (10.1). T's two components count as
confirmed only under the second-holder rule of 10.1: a holder of T other than the back-fill's writer has
verified their own `0x0223` of T by rule 4, or the writer, who is T's only holder, has verified their own.

While a reporter's own version-2 row of T still keeps its version-2 value, their browser also derives the
classical key from the team private key in that row and compares it with T's classical component; a
mismatch is reported as a failure. After retirement no such value is left, and rows are checked against
the stored components by rules 2 to 4 of 10.1. A generation no active member holds is
unreadable in version 2 too: it gets nothing, and its entries go with `vaults.team_key` at retirement
(16.2).

This matters after an older image has run on the data (section 13) too. It can rotate the team key
without knowing these rows. The hybrid component of the earlier generation then stays the component of
that generation: its epochs stay sealed to it, and no epoch of a later generation is ever sealed to it.
The new generation gets its hybrid component by a team rotation or by generation back-fill.

### 3.3 `key_wraps`

One row per version-3 wrap:

| Column | Holds |
|---|---|
| `id` | UUID of the row |
| `kind` | `direct`, `team`, `teampriv`, `index` or `linktoken` |
| `subject_type`, `subject_id` | what the wrapped key belongs to: a vault, or a link (section 5.2) |
| `vault_id` | the vault, or empty for a link that belongs to no vault |
| `recipient_type`, `recipient_id` | `user` and the person, or `team` and the vault |
| `recipient_user_component_id` | the row of 3.1 the wrap is sealed to, or empty |
| `recipient_team_component_id` | the row of 3.2 the wrap is sealed to, or empty |
| `epoch` | the epoch of its kind (table below) |
| `wrap_suite_id` | the suite, for example `0x0204` |
| `blob` | the wrap, header first (section 4), in canonical base64 |
| `blob_sha256` | the SHA-256 of the wrap's bytes in hex, a stored generated column: it cannot disagree with `blob` |
| `created_at`, `created_by` | when, and the person whose browser sealed it |
| `verified_at`, `verified_by` | when, and who reported that it opened to the right key, checked in the order of 10.1 |
| `failed_at` | when a failure report on it took effect (10.1); whether one is open is read from its reports |
| `kept_at` | when its person gave up the component it is sealed to and the row was kept (3.1), or empty |

Unique on (`kind`, `subject_type`, `subject_id`, `recipient_type`, `recipient_id`,
`recipient_user_component_id`, `epoch`, `wrap_suite_id`), and on the same with `recipient_team_component_id` in
place of the person's: one key for each side, so the other side's component column, which is empty there, takes
no part, and no option of a later PostgreSQL (nulls not distinct, from 15 on) is needed. A check requires
exactly one of the two component columns. Six more hold the kinds of the
table below: every row but a link token's has the vault as its subject and names it again in `vault_id`,
so a deleted vault takes its rows with it; a link token's row has a link as its subject, never a vault; a
link token's row, and only it, is at epoch 0 (every other row's epoch or generation is 1 or more); a `team`
row, and only it, has the team as its recipient; the team's component column is set exactly when the
recipient is the team; and that team is the row's own vault, so another vault's deletion never takes it. A
link token's row names its vault where its link belongs to one. The component belongs to the recipient: a
composite foreign key ties (`recipient_user_component_id`, `recipient_id`) to a person's component and its
owner, and another ties (`recipient_team_component_id`, `recipient_id`) to a team component and its vault,
so the table refuses a row sealed to another person's key or to another vault's team key. A row has no
registry label: it names its suite by id. A later suite of the same kind is one more row with another
`wrap_suite_id`. `subject_type` is one of `vault`, `note-link`, `file-link` and `upload-link`, field 3 of the
context of 5.2, and a check refuses any other. A partial index on (`recipient_id`, `vault_id`) where `kept_at`
is set answers the read of a person's own kept rows.

**Failure reports** are kept in `key_wrap_reports`, at most one `open` or `recorded` row per `key_wraps` row and
reporter, beside any number of `closed` ones (a unique index where the state is not `closed`): the reporter, the
wrap's vault (`vault_id`, named with the wrap in one composite foreign key to the wrap's `id` and `vault_id`, so
the two cannot disagree; a link token's row of no vault takes no report), when, the SHA-256 of the wrap the report
named, the reporter's holding of the row's key when they made it (the id of their key row, that row's
`activation_count` then, and the id of their component, 10.1), and its state: `open` (it took effect), `recorded`
(it was recorded with no effect) or `closed` (a manager closed it, recorded with the manager and when). Its wrap,
its vault and its reporter are `ON DELETE CASCADE`: a report goes with its vault, with its wrap and with its
reporter's account; the manager who closed it is `ON DELETE SET NULL`. Two partial indexes where the state is
`open` or `recorded`, one on `vault_id` and the unique one on (reporter, row), answer the limits of 10.1 per vault,
per person and overall. A new write of the row deletes its `open` and `recorded` reports and keeps its `closed`
ones. A report that has lapsed keeps its stored state (`open` or `recorded`): lapsing is read, never stored. So
the reporter's next report on the same row is written into that row, an update, never a second row beside it,
which the unique index would refuse.
An `open` or `recorded` report stands only while its reporter holds the row's key through that same holding
(10.1), and only while the reporter is the vault's owner or a member whose `vault_members.added_at` is not later
than the report's `reported_at`. A report made through a name-index row keeps no count
(`reporter_key_row_activation` is NULL): that membership rule is what ends it when its reporter is removed and
added again. This is read when it is needed, never stored.

| Kind | Epoch | Its source |
|---|---|---|
| `direct` | the data-key epoch | `vaults.dek_version` (equal to `vault_member_keys.key_version`) |
| `team` | the data-key epoch | `vaults.dek_version` |
| `teampriv` | the team generation | `vaults.team_key_version` |
| `index` | the name-index key version | `vault_member_index_keys.index_key_version` |
| `linktoken` | always 0 | none: a link's token never rotates |

**Membership is never read from `key_wraps`.** Who is a member of a vault is decided by the records an
older release also keeps (`vault_member_keys` and the vault's member rows). A `key_wraps` row is served
only to its recipient, and only while that recipient is a member by those records. Every path that
switches a person's key rows off (a removal, a rotation that removes them, the deactivation of their
account) deletes their version-3 rows of that vault in the same transaction, and switches their row of
`vault_member_index_keys` off (built in 0.42.1: `app/services/name_index_keys.py`). The grace of
`ZK_ORPHAN_GRACE_SECONDS`, counted from `created_at`, applies only to the sweep of orphan rows, such as
those an older image leaves (section 13).

**A member row with no version-2 wrap.** Who holds an epoch (a direct row) or a team generation (a team
private-key row) is read from `vault_member_keys`, and a name-index holding from `vault_member_index_keys`,
never from `key_wraps`: the rule above, and holding outlives the version-3 rows, which a retired or lost
component takes with it while its holder keeps the row (the re-grant of 10.1 is for such a holder). An older
image knows nothing of `key_wraps` either. A row whose version-2 wrap is NULL (retired, or written with only a
version-3 wrap) therefore keeps a label, and that label says what the row is: `NO-V2-WRAP-DIRECT` and
`NO-V2-WRAP-TEAMPRIV` in `vault_member_keys`, `NO-V2-WRAP-NAMEIDX` in `vault_member_index_keys`, registry
entries `0x0200`, `0x0220` and `0x0230` of the row's own kind with no format. A NULL label cannot stand in:
every release takes it for a direct version-2 row written before labels. One label for all three would lose the
row's kind, which only the label tells. A check on each table keeps the two together: the wrap is NULL exactly
when the label is one of these, so a row with no version-2 wrap never carries a version-2 label, and a row
with one never carries these. Every row an earlier release wrote holds its wrap under a version-2 label, so the
start adds the checks where they are missing without touching a row. A release older than these labels takes
such a row as unclassified: it neither deletes it nor counts it as a team private-key row; that matters only
when an operator starts it on newer data anyway (section 13).

**Which rows count.** A row is served as usable only if the first two of these hold, and counts toward
any check (the preconditions and the state of section 16, a temporary credential's key authority, a task's
progress) only if all three hold:

- it is sealed to the recipient's `active` component, for a direct, team private-key, name-index or
  link-token wrap, or to the hybrid `wrap` component of the epoch's own generation, for a team data-key
  wrap (3.2);
- the recipient has an active version-2 table row beside it: a `vault_member_keys` row at the same epoch
  (direct) or generation (team private key), or an active `vault_member_index_keys` row (name index). A
  team data-key wrap counts for a member only beside their active team private-key row at its generation;
- no failure report on it is open (10.1). A row with an open failure report stays served, and only loses
  its count.

A row sealed to a retired component is never served: it is deleted in the transaction that retires the
component (3.1), or kept, below. The active-row condition matters because deactivating an account switches its key rows
off and keeps its membership, and reactivating it does not switch them on again: without it, a
reactivated person, or a member removed and added again before a sweep, would open through version 3 what
version 2 keeps closed to them.

**The kept row of a key given up.** A direct or team private-key row sealed to a component being retired
is kept, not deleted, when its epoch (direct) keeps no version-2 form, or when its generation (team private
key) keeps none or any epoch of that generation keeps none, whoever else holds a row of it: another holder
may leave, or their row may turn out not to open. A newer recovery kit the person finds later still holds the
retired component's private key. Judged in the same transaction, under the vault row lock. A kept row is of
two kinds only: a direct row or a team private-key row (`0x0223`). Every other row sealed to the component is
deleted: a direct or team private-key row whose epoch or generation version 2 still opens, a team data-key row
(`0x0213`), and a name-index row (`0x0232`) or a link-token row, which is never kept: its version is neither an
epoch nor a generation. The kept row:

- has `kept_at` set, and its bytes, ids and reports stay as they were; its reports lapse with the component;
- is never served as usable and never counts toward any check (the preconditions and the state of section
  16, a key authority, a task's progress, a generation's seed reaching someone, 10.1): every rule above
  takes only rows whose `kept_at` is empty;
- is offered to its own recipient alone, while their version-2 table row at its epoch or generation is
  active, on a read of its own that answers only the caller's kept rows and names each one's retired
  component, never among the rows served for use. Their browser opens it only with that component's private key,
  from a newer recovery kit found later. That read is `GET /ecc/keys/kept-rows` (`docs/pq-key-routes-v1.json`).
  It is never verified, reported, closed or written again: each such statement on it is refused
  (`not-reportable`, 10.1);
- in this release goes only with its vault or its person's account. The endings of the next item are the
  design's: none is built in this release, and the version-3 wrap writer is not turned on before they are
  (section 15);
- is deleted when its recipient states that they opened their served row at the same epoch or generation
  (operation `0x08`, `docs/design/vault-zk-key-proof-v1.md`, section 14.3: their own row of the same kind,
  sealed to their component in use, in the transaction that records the report; not when that row is
  written, since a row written badly opens nothing); when a write replaces its generation's components, which
  neither names it nor waits for it, since the seed it opens belongs to components that are gone (3.2); with
  its epoch when a manager retires the old epochs (10.1), opened or not, since no file is left under it by
  then (10.1, "Uploading the files again"); when its recipient's key rows are switched off, as above, a
  removal among them; and when their account is deleted (its components go, and the rows sealed to them).

What the found kit gives back is what the person held, through their own key, and nothing more: the
epoch's data key, or the generation's team private key, which a manager or the person, if they may manage
the vault's keys, re-grants to their new component (10.1, "The re-grant after protection").

**A key given up as stolen.** A kept row stays though its key was given up as stolen. To a thief who has a
copy of the database made just before the giving up it gives nothing more. A thief whose copy is older, or who
has none, gets from a later copy the keys of the epochs its person held at the giving up; no epoch made after
it is ever in it. It may be the only way back for that person. The read that offers it asks for the person's
second step. What shuts a thief out is a rotation, not the deletion of the row (10.1, "A stolen key").

**Reach.** A member opens through version 3 exactly what they open through version 2. A direct vault: the
epochs of their active `vault_member_keys` rows, which start at their addition. A hierarchical vault: the
epochs of the generations at which they hold an active team private-key row (3.2). The boundary is the key
each row is sealed with, and the server's rule above that a row counts only beside an active version-2
table row.

**Foreign keys.** `user_key_components.user_id`, every reference to a vault in these three tables, and
the person's component column of `key_wraps` (alone, with `recipient_id`, and with `recipient_id` and the
status below) are declared `ON DELETE CASCADE`, so an older image that deletes an account or a vault,
knowing nothing of these tables, leaves no row behind. The team's component column is not: deleting a team
component that a row is sealed to is refused (`NO ACTION`), so a replacement deletes the rows first; the
vault's deletion still takes both, since the row goes with its vault in the same statement. Each side has a
stored generated column, `active` where that side's component is set and the row is not kept, and empty
otherwise; a foreign key over (component, `recipient_id`, that column) points at a unique key over (`id`,
owner, `status`) of the component table, the owner being `user_id` or `vault_id`. So the table refuses a row
sealed to a component that is not `active` (waiting, or retired by a reset that committed first), and refuses
the retirement of a component while such a row is sealed to it: a reset that starts while a back-fill's row is
not yet committed waits for it, and is then refused, and run again it deletes the row first. A kept row has
an empty status column and passes that key; the composite key of the person's component and its owner checks
it alone. On the team's side that one key also ties the component to its vault, since a team row is never
kept. `created_by` and `verified_by` are
`ON DELETE SET NULL`: deleting the account that sealed or verified a row leaves the row and its
`verified_at`. A report whose `verified_by` is
NULL no longer counts for the second-holder rule of 10.1, which reads the verifier's standing from the rows
now, at each check.

**What the start deletes: the two floors.** At start the newer release deletes `key_wraps` rows whose
subject or recipient is gone, and rows below a vault's two floors, each on its own kind. `key_wraps.epoch`
counts different things by kind, so one floor for all kinds would delete keys still in use:

- **the data floor:** the lowest data-key epoch still in use by the vault's records (files, folder and
  vault names, the epochs a hold kept), as the retirement of old epochs computes it today, capped at the
  current epoch. It applies to direct and team data-key rows only;
- **the team floor:** the lowest team generation that a surviving `0x0213` row or `vaults.team_key` entry
  belongs to. It applies to team private-key rows, `0x0223` rows and team components. It is never the
  current generation merely because `vaults.team_key` is NULL, as it is after retirement;
- name-index and link-token rows have no floor.

A vault under a legal hold is skipped. Where a floor cannot be computed, nothing is deleted. A manager's
retirement of a vault's old epochs uses the same two floors.

The start's deletion never deletes a kept row (`kept_at` set; "The kept row of a key given up" above) but
in one case. Such a row is sealed to a retired component by design, so a retired component is never a
subject or recipient that is gone, and the start leaves it below either floor too: it is kept for its
person, and the start runs on what an older image may have left, without the records uploaded again that a
manager's retirement of old epochs waits for. A kept row goes only as that paragraph says. The start itself
deletes one only when its recipient has no active key row at its epoch or generation, after the same grace as
the other rows: an older image that removes a member does not know the row and leaves it. This deletion at the
start is not built yet: in this release no start deletes a `key_wraps` row, kept or not, and the only statement
that deletes one is a giving up's, which never deletes a kept row (`app/services/kept_rows.py`).

So in a hierarchical vault whose `vaults.team_key` is NULL, after retirement, the team floor is the lowest
generation of a `0x0213` row at or above the data floor; with neither such a row nor such an entry, no team
private-key row, `0x0223` row or component is deleted. A data floor is never above the current epoch, even
when the records name a higher one, so the current epoch's rows always stay. A manager's retirement of old
epochs also deletes the vault's `vault_key_proofs` rows of epochs below the data floor, and no other: the
row of every epoch at or above the data floor stays, the current epoch's always, because a direct epoch's
key check (rule 2 of 10.1) and the lineage tags members check are read from them, and every key change of
a direct vault proves against its current epoch's proof key (`docs/design/vault-zk-key-proof-v1.md`,
sections 3.5, 3.6 and 5.5). The 0.40.0 route differs from these floors in three ways, which the release
that ships version-3 rows changes: it reads the team floor from `vaults.team_key` entries alone, it takes
the current generation as the team floor when no entry survives, and it knows no `key_wraps` row. What it
does to a vault meanwhile is in section 13.

**The version-3-only epoch.** `vaults` gains one column, `v3_only_epoch`: the data-key epoch made by a
version-3-only rotation, creation or owner reset, written only by those three, in their own transaction
(16.2). Condition (3) of 16.2 holds if, and only if, it equals `vaults.dek_version`. An older image that
rotates the vault moves `dek_version` past it, so the condition then fails by itself; no stored flag has
to be cleared. A second column, `retirement_epoch`, records the epoch that retirement's first transaction
made (16.2); a later rotation leaves it as it is, so `dek_version` equal to it says that no key change has
happened since retirement.

### 3.4 The fingerprint: `dv-fingerprint-sha384` (`0x0723`)

A component's fingerprint is SHA-384 over its key type and its public key bytes:

```text
component fingerprint = SHA-384( 0x15 || "dv-fingerprint-sha384"
                                 || key_suite_id (2, big-endian)
                                 || length of the public key (4, big-endian) || public key )
```

`0x15` is the length of the component label, 21 bytes. The public key is in the encoding its key type
stores: the 1,665 bytes of section 2 for `0x0102`, the 97-byte uncompressed point for `0x0101`. The
column of 3.1 holds the 48 bytes as 96 lowercase hex digits.

A person has one fingerprint for all of their active components, so that one comparison covers the
classical key and the hybrid key together:

```text
person fingerprint = SHA-384( 0x1c || "dv-fingerprint-sha384-person" || count (1)
                              || each component fingerprint, in ascending order of key_suite_id )
```

`0x1c` is the length of the person label, 28 bytes. The two labels differ in length and in bytes, so the
input of a component fingerprint is never the input of a person fingerprint. A person fingerprint takes
exactly one active `0x0101` component and one active `0x0102` component, so the count is 2; a missing type,
a second component of one type or an unknown type is refused, not fingerprinted.

People compare the first 20 bytes of the person fingerprint, shown as 40 lowercase hex digits in groups of
four separated by single spaces.
That is 160 bits, about 80 bits against a quantum search for a second key with the same digits.
The earlier fingerprints (`0x0721`, `0x0722`) show 16 hex digits of SHA-256 over the P-384 point alone;
they stay as they are for people without a hybrid key, and a page shows which one it shows.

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
| `dv-w3-pop` | 9 | 58 | the proof that a submitted hybrid key is held, `0x0705` (section 5.4) |
| `dv-call-half` | 12 | 61 | half of the secret two browsers in a call share, `0x02d1` (`docs/design/calls.md`) |

The proof of possession seals a fresh challenge to the very key the direct, team-private, name-index and
link-token wraps seal to, which is why its label is in this table. Its context is not that of 5.2 but
its own (5.4). Half of a call's secret is sealed to a key a browser made for that call alone, under a context of
its own as well; its label stands here because the construction is the same. A later construction that seals to a hybrid key with this HPKE suite takes a new label and
adds a row to this table.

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
value outside its range is refused, never encoded. The subject types are written `vault`, `note-link`,
`file-link` and `upload-link` in `key_wraps.subject_type`; the three of links are the words a link token's
wrap statement names as its `link_kind` (`docs/design/vault-zk-key-proof-v1.md`, 14.3).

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
| team, `0x02` | the vault | the team (the vault) | the hybrid team key of the epoch's generation | data-key epoch |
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

### 5.4 The proof of possession: `dv-proof-registration-hybrid-v1` (`0x0705`)

A hybrid key cannot sign, so possession is proved by opening. A component is registered as `pending-pop`
(3.1); nothing is sealed to it until it is `active`, and it becomes `active` only through this proof. The
proof is account-scoped: it binds the person and the component, never a vault.

1. **The challenge.** The person's browser asks `POST /ecc/keys/hybrid/challenge` for one of their own
   `pending-pop` components. A temporary credential is refused before the rate budget is charged. A
   component that does not exist, another person's component, and one of the person's own that is not
   `pending-pop` all get one refusal, the same status and the same body, so that nobody can probe for
   component or challenge ids. The server draws a 32-byte challenge `c`, a challenge id (a UUID), an
   expiry 300 seconds ahead, and, for the identity proof that comes with the answer
   (`docs/design/vault-zk-key-proof-v1.md`, section 14.1), a one-time P-384 key and a 32-byte nonce. It
   stores one row in a challenge table keyed by account, not in the key-proof table, which is keyed by
   vault: the person, the component, the expiry, `c` and the one-time private key, both sealed under the
   server's `ENCRYPTION_KEY`, and the nonce in clear, as the other challenge tables keep theirs. It
   answers with the challenge id, the expiry, the one-time public key, the nonce and `enc || ct`, a
   body-A seal of `c` to the component's public key under the `info` below. The answer has no header: it
   is never stored by the browser, and the route says what it is.
2. **The context** is a list of fields, each a two-byte big-endian length and its bytes, as in 5.2:

   | # | Field | Bytes | Encoding |
   |---|---|---|---|
   | 1 | label | 9 | `dv-w3-pop`, ASCII |
   | 2 | proof suite | 2 | `0x0705`, big-endian |
   | 3 | subject type | 1 | `0x05` account |
   | 4 | person id | 36 | the person's UUID |
   | 5 | component id | 36 | the UUID of the component's row |
   | 6 | key suite | 2 | `0x0102`, big-endian |
   | 7 | generation | 4 | the component's generation, big-endian |
   | 8 | key hash | 48 | SHA-384 of the component's 1,665-byte public key |
   | 9 | challenge id | 36 | the challenge's UUID |
   | 10 | expiry | 8 | seconds since 1970-01-01 UTC, big-endian |

   `info = len(label) || label || SHA-384(context)`, 58 bytes. The browser builds the context from what
   it registered (its own key, the component id and generation the registration answered) and from the
   challenge id and expiry; it never takes a context or an `info` from the server. The subject type `0x05`
   is not one of 5.2's, so no wrap context and no proof context are the same list.
3. **The answer.** The browser opens the seal with the seed it holds (both halves are needed) and sends
   `answer = HMAC-SHA384(key = c, message = context)`, 48 bytes, in the same request as the person's
   identity key proof for the new key (operation `0x07` of `docs/design/vault-zk-key-proof-v1.md`) and the
   SHA-256 of the stored private-key envelope that holds the seed (3.1). A temporary credential is
   refused before anything else, as at step 1.
4. **The check.** In this order:
   - under the challenge row's lock: the row exists, is the caller's, names this component, and the
     component is still `pending-pop`; otherwise the request gets the one refusal of step 1 and the row
     is left as it was, so nobody else can spend a person's challenge;
   - the time is before the row's expiry, the stored one, never a value the request carries (a challenge
     is expired at its expiry);
   - the row is consumed: deleted, and the deletion committed in its own transaction before anything
     else is checked, as the key-proof challenges are consumed (`docs/design/vault-zk-key-proof-v1.md`,
     section 6.1). An answer is therefore tried once, whatever follows, and a second answer finds no row.
     The frozen vectors keep the consumed row, marked `used`, so that they can show the second answer: their
     `used` is the server's row that is not there;
   - then, in one transaction under the account row lock: the identity key proof of the same request
     (`docs/design/vault-zk-key-proof-v1.md`, section 14.1); the answer, which the server computes from
     the values it captured from its own row (never from the request's) after opening `c`, and compares in
     constant time; and the envelope hash, which must equal the SHA-256 of the stored envelope. An answer
     whose decoded length is not 48 bytes, a longer one whose first 48 bytes are right included, never gets
     this far: it is malformed (`zk-key-proof-malformed`), refused with the body's other shape checks before
     the challenge row is consumed, so the challenge can still be answered. The vectors call it `malformed`,
     with the row left unused.

   Only then is the component set `active`, with `pop_verified_at`, which the partial unique index of
   3.1 refuses while another component of the person and key type is `active`. Any failure leaves it
   `pending-pop`; the browser may ask for a new challenge. The ids of the context are lowercase, as in
   5.2, and the expiry is unsigned: a value outside 0 to 2^64 - 1 is refused, never encoded.

What it proves: whoever answered could open a seal to both halves of the key, for this person, this
component and this challenge, within its expiry. A replayed answer finds its challenge consumed; an answer
made for another component, another person or another challenge does not match the expected MAC.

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
was imported, 80 bytes, which the reader refuses. So a writer never seals what an exporter gave it: it takes
the scalar out of the export, works the point out from it (2.2) and encodes the record in this form itself.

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
3. seals, and, for its own key, opens what it sealed and compares it before sending anything. A
   disagreement sends nothing. What it seals to another person's key it cannot open. There it relies on the
   checks its library passed against the published vectors before its first use; the page holds no second
   implementation, and the tests open what it writes with one.

A team private-key list is sealed only when its two private keys are the pairs of the public keys listed for
that generation. A holder who gives the list to one more person opens their own wrap, checks it as a reader
does, and seals the two records they know: a record of a key type they do not know is not passed on, because
they cannot check it.

The page's reader and writer copy what they are given (seeds, keys, the context, the listed keys) before they
wait for anything, so a caller that overwrites its seed or goes on with the same context object changes nothing
in a wrap on its way.

A writer that fails says so with a code that is never one about a stored wrap, and never writes a version-2
wrap in its place.

The server, when it stores a version-3 wrap:

- refuses a wrap whose first eight bytes are not the header of the row's `wrap_suite_id` and the kind's
  purpose, or whose length is outside the suite's bounds (section 9);
- refuses a recipient component that is not `active` or is not the recipient's; for a team data-key
  wrap, a component that is not the hybrid `wrap` component of the epoch's own generation; and for a
  team private-key wrap, a recipient who holds no active team private-key row at its generation, or a
  generation whose hybrid `wrap` component is not `active`, stored or written by the same request (3.2);
- refuses a write that does not carry the identity key proof, and, for a wrap of a vault, the current-key
  proof (`docs/design/vault-zk-key-proof-v1.md`, sections 5.4 and 14.4); a temporary credential is
  refused before the rate budget is charged. A link token's wrap is written only by the link's owner,
  sealed to their own `active` component, as an account statement (`link-wrap`, section 14.3 of the same
  design);
- takes the vault row lock and refuses, with 409, an epoch that is not the current value of its kind,
  except a wrap of an earlier epoch under the rules of 10.1. It never stores a wrap under an epoch other
  than the one the writer bound;
- stores a suite only if its own registry lists the suite as one it reads;
- takes each row's id from the request: the page draws it, as it draws every other id it sends, and the
  server checks it, under the vault row lock. An id that a stored row of any vault holds under another unique
  key is refused (`row-id-in-use`); a row whose unique key is stored already names that stored row's own id,
  or the write is refused (`row-id-not-the-stored-rows`); one write names a row once, so two rows with one id,
  or with one unique key, make the request malformed. So the id a page sent is the id of the row once it is
  written, a replacement included, and a page reports on that id (`docs/design/vault-zk-key-proof-v1.md`,
  section 14.3);
- never replaces an active row of another recipient (the same kind, subject, recipient, component,
  epoch and suite): only that recipient replaces their own. Otherwise the recipient could no longer open
  what was there, and what they uploaded next would be readable to whoever chose the key. The server
  keeps the row that is there and changes nothing, as the version-2 store path does for
  `vault_member_keys` today. There are two exceptions, both only while the row keeps a version-2 form
  (10.1): a generation back-fill no row of whose generation counts yet, which another manager who holds
  the generation may replace together with its components (3.2); and a row with an open failure report,
  which a manager settles by writing it again (10.1). For a row that keeps no version-2 form, after
  protection or at an epoch born version-3 only while the vault is `retiring` (16.2), neither applies, and
  one narrower exception does: a manager writes again a member's row that was never verified, not a `0x0213` row, while
  that member's own failure report on it still stands (the re-grant of 10.1). A row that counts is never
  replaced, by anyone, but a `0x0213` row of a generation whose seed reaches nobody, which a write of the
  generation's components names again (3.2);
- never writes a version-3 wrap into a version-2 column, and its version-2 store paths refuse a header
  whose version is not 2, or whose purpose is not the path's, or whose two reserved bytes are not zero.
  That covers all five paths: direct, team data key, team private key, name-index key and link token.
  Bytes with no header at all are left to each path's own rules, as today;
- refuses a version-2 or a legacy write of the four kinds of section 16 to a vault whose current epoch is
  version-3 only: condition (3) of 16.2, `vaults.v3_only_epoch` equal to `vaults.dek_version`. The
  refusal is keyed on that column, never on the state a page shows, so a member who is pending (16.2) or
  an unverified row does not lift it. `CRYPTO_REWRAP` works in both directions: under `off`, a vault that
  is not version-3 only gets no new version-3 wrap, and a vault whose current epoch is version-3 only
  still gets version-3 wraps only (`docs/design/vault-pq-rewrap.md`, section 5).

### 10.1 Wraps of earlier epochs

A vault's earlier data-key epochs still open its older files and names, so retirement (section 16) needs
a version-3 wrap of each, and a hierarchical vault needs a team private-key wrap of each earlier
generation (3.2). This is the back-fill.

**Back-fill.** The server stores a version-3 wrap of an epoch or generation other than the current one
only when all of these hold, checked under the vault row lock:

- the writer may manage the vault's keys (the authority that shares the vault today) and holds that
  epoch or generation: in a direct vault an active row of theirs at that epoch; in a hierarchical vault
  an active team private-key row at that generation, or at the epoch's generation for a team data-key
  wrap; for a name-index wrap, the name-index key (an active name-index row of their own). A generation
  back-fill (3.2) is made by such a holder of the generation;
- the request carries the wrap-write key proof (operation `0x09`): identity and current key, the roles
  of a share, with its body bound (`docs/design/vault-zk-key-proof-v1.md`, section 14.4); a temporary
  credential is refused;
- the vault still keeps a version-2 form of one of the four kinds of section 16 (it may be `retiring`);
  otherwise a write of an earlier generation's components, or of a `0x0213` row of an earlier epoch, is
  refused (`no-version-2-form-left`). Components the writer may not write at all (a generation the vault
  never had, one they do not hold, or components stored already that the write may not replace) are
  refused for that first (`component-refused`), whatever the vault keeps. The
  re-grant after protection (below) is the one write of an earlier
  epoch or generation taken then, and it writes neither. The current generation and epoch stay writable,
  version 3 only: a share's rows, and a team rotation's or an owner reset's new generation with its
  components and rows (16.2);
- the epoch or generation is one the vault had;
- for a team data-key (`0x0213`) wrap, its epoch has not lost its version-2 wrap. An epoch that keeps no
  entry of `vaults.team_key` while its generation still keeps its version-2 value, and that was not born
  version-3 only (it is below the lower of `retirement_epoch` and `v3_only_epoch` that is set, 16.2), takes no
  `0x0213` row (`epoch-lost-its-version-2-wrap`): no version-2 form is left to check such a row against, so a
  failure report on it would only be recorded, and once stored it would be the epoch's only copy and hold
  back every replacement of its generation's components (3.2);
- the recipient actively holds that epoch or generation (an active version-2 table row of theirs at it,
  an active name-index row for a name-index wrap, or for a team data-key wrap, the component is the hybrid
  `wrap` component of the epoch's generation);
- the recipient component is `active`;
- for a team private-key (`0x0223`) wrap, its generation's hybrid `wrap` component is `active`, stored
  already or written by the same request (`generation-components-not-active`, 3.2); a team data-key wrap
  needs it already as the component it is sealed to;
- no row with the same unique key counts as verified now (below), and another recipient's row is
  replaced only under the exceptions of section 10. A row that counts is never replaced, by anyone, but a
  `0x0213` row of a generation whose seed reaches nobody, with its components (3.2); a row with an open
  failure report may be, while it keeps a version-2 form.

The context binds the epoch (5.2, field 10), so a wrap of one epoch never opens as another.

**Verification.** A row that still keeps a version-2 form counts toward retirement only once verified.
Whether it keeps one is judged by its kind: a direct or team data-key (`0x0213`) row by its epoch (for a
team data-key row, an entry of `vaults.team_key` at that epoch), a team private-key (`0x0223`) row by its
generation, a name-index row by its version. Its recipient (for a team data-key wrap, any member with an active team
private-key row at the epoch's generation and an `active` component of their own: the generation's seed
reaches them only through a `0x0223` row sealed to that component, so without an active component they cannot
open the `0x0223` and cannot check a `0x0213`, and their report is `not-reportable`) opens it in their browser
and checks the key it gives by the
first rule that applies:

1. the version-2 form of the same epoch or generation, which the recipient can open, while one exists;
2. for a direct data key, the epoch's key check (`dek_check`,
   `docs/design/vault-zk-key-proof-v1.md`, section 3.5);
3. a record sealed under the epoch (a file's first chunk, a folder's name, the vault's name), whose
   AES-GCM tag authenticates the key;
4. for a team private key at generation T, its P-384 key must give T's classical `wrap` component (3.2),
   and its seed T's hybrid component.

A check counts only on the bytes the reporter read back from the server in a later request, never on what
their browser still holds from writing the row: this matters for a recipient's own `0x0223` and for the
rows a generation's only holder wrote and verifies. The reported `wrap_sha256` is of the fetched bytes,
and the server compares it with the stored row, so a server that stored other bytes than were sent is
caught before retirement.

An epoch that nothing uses needs no wrap. The reporter sends an account statement (operation `0x08`,
identity only), which any member can make, manager or not: for rows sealed to their own component, and
for team data-key rows of a generation they actively hold. The statement binds the vault id, and for each
row its id, its epoch and the SHA-256 of its wrap, so a report made for one row never counts for a row
written in its place. Every row a statement names must be a row of the vault the statement names; any
other row, a row of another vault included, is no such row and refuses the whole statement. The server
compares each row's id and the SHA-256 of its stored wrap with the statement's under the vault row lock,
and answers 409 if one differs. Every report, a manager's included, is made this way and never under a
wrap write (`docs/design/vault-zk-key-proof-v1.md`, sections 14.3 and 14.4). A report writes no key; it
only counts toward verification. The server records `verified_at` and `verified_by`.

A verification report of a row with an open failure report is refused: a manager first writes the row
again, or closes the report (below). On a row that counts, a further verification changes nothing; on a
row whose verification does not count, a later verification is recorded in its place.

**Counts now.** Wherever these rules let a verification stop a failure report or a replacement, the row
must count now: its verification meets the second-holder rule below at that moment, read under the vault
row lock with its holders and verifiers as they are now, and no failure report on it is open. A
verification that does not count locks nothing: a writer's own `0x0213`, verified while another person
holds its generation, still takes a failure report and may still be written again.

**A failure report** is the same statement with `failed` (key-proof design, section 14.3), under the same
row binding and the same rules for who may report:

- it takes effect, setting `failed_at`, only on a row that does not count now, and only while the row
  still keeps a version-2 form, judged by its kind as above. The row stays served, since the version-2 form
  beside it still opens; it only loses its count until it is settled;
- on a row that counts now it is recorded and raises the alert, naming the reporter, and changes nothing,
  as once no version-2 form is left;
- a manager settles it by writing the row again, which clears `verified_at`, `verified_by` and
  `failed_at`; the new row needs its own verification. Retirement is refused while any row of the vault has
  an open failure report (16.1), so a failure never survives into a protected vault and decides nothing
  there;
- for a row every holder opens with the same key, a `0x0213` team data-key row, a manager who holds its
  generation may instead close one reporter's report without writing the row again: only on the manager's
  own passing check of the bytes read back from the server in a later request, as above, made under the
  same identity proof as a report and naming the reporter (`failure-closed`, key-proof design, section
  14.3). A report whose reporter manages the vault's keys is not closed: they settle it themselves by
  writing the row again, and a close would only keep bytes they found bad beyond their reach. Whether the
  reporter manages the vault's keys is judged when the close is asked for, not when the report was made: a
  reporter who no longer manages them is an ordinary reporter again, and is closed like any other. Taking
  that right away is the way out when a person who manages the vault's keys reports every new write of a
  shared row. The audit log records the close with the manager's and the reporter's names. A closed report is
  not open, and the same reporter's report of the same row is refused until the row holds new bytes (another
  `wrap_sha256`), so no holder can report a shared row again after every new write, for ever;
- a team private-key (`0x0223`), direct or name-index row is its recipient's alone: no manager closes a
  report on it, and the report holds back only that row, until a new write or the recipient's removal ends
  it;
- a report records the reporter's holding of the row's key when they make it: the id of their key row at
  the row's epoch or generation (for a name-index row, of their name-index row), that key row's
  `activation_count` at that moment (`reporter_key_row_activation`; none for a name-index row, which keeps
  no count), and the id of the component it reaches them through (for a `0x0213` row, their `active`
  component). It stands only while that same key row is active with the same `activation_count` and the
  same component, and lapses when the holding ends: they are removed from the vault, their key row is
  switched off, or their component is retired. Adding a removed member again switches their key row on
  again, which raises its `activation_count`, or writes a new one; either, or a new component, makes a new
  holding, so an old report of theirs stays lapsed; a new report of theirs takes its place, in the same
  row: a lapsed report keeps its stored state, `open` or `recorded`, since lapsing is read and never
  stored, so the new report writes that row again and never adds a second one; the count, not
  the row's id, tells the new holding from the old. A name-index row keeps no count, so membership tells
  it: a removal deletes the member's `vault_members` row and adding them again inserts a new one with a new
  `added_at`. Every report stands only while its reporter is the vault's owner, or a member whose
  `added_at` is not later than the report's `reported_at` (a membership row with no `added_at`, written
  before that column was filled, is taken as not later). A lapsed report takes no effect, whatever its
  stored state: it holds back nothing and no longer counts
  toward their limits. It is checked when it is read, under the vault row lock, never remembered;
- reports are bounded: one failure report per row and reporter, open or recorded, and a limit of failure
  reports, open or recorded, per person, per vault and overall; lapsed and closed ones are not counted. The
  alert to the vault's managers and administrators names the reporter. One holder who reports every row can
  hold back that vault's retirement, but stops neither its reading nor the move of any other vault;
- once the row keeps no version-2 form, a failure report changes nothing that is served or counted: it is
  recorded, and it raises the alert. This holds for the `0x0213` row of an epoch born version-3 only
  (16.2), whose generation may still keep version-2 team private-key rows.

A writer that sealed another key is caught this way before retirement, and replaces nothing that works,
because the version-2 form stays and the reader uses neither key when the two differ (section 11).

**Team rows need a second holder.** A `0x0213` team data-key wrap opens the same key for every holder of
its generation, and every `0x0223` of a generation is checked against that generation's two components
(rule 4). A false row or component would cost every holder their way in once the version-2 form is gone.
So:

- a `0x0213` row counts as verified only when a holder of its generation other than its writer
  (`created_by`) verified it, or when it was verified by its writer, who is the generation's only holder;
- a generation's two components count as confirmed only when a holder of the generation other than the
  back-fill's writer verified their own `0x0223` of it by rule 4, or when the writer, who is the
  generation's only holder, verified their own;
- a `0x0223` row counts once its recipient verified it, its writer included when the row is their own,
  and only beside its generation's confirmed components.

Holders and verifiers are read from the rows now, under the vault row lock, at each check that asks
whether a row counts (a failure report, a write, retirement, 16.1), never remembered from the time of the
report: if a second holder exists by then, the only-holder exception no longer applies. The verifier must
hold the generation actively both when they report and when the row is counted, that is, hold an active
team private-key row at it and an active hybrid component of their own: a verification by someone
removed since does not count while they are out, and counts again once they are added again and hold the
generation, since the row's bytes are the ones they checked. A vault waiting for this stays `moving`, and its
settings say "waiting for another key holder to check". Nothing is a dead end: its version-2 forms simply
stay.

**Two holders acting together.** The second-holder rule protects against one dishonest holder, not two
who act together. A person who may manage the vault's keys and another holder of the same generation can
make a bad `0x0213` row count: the first writes it, the second verifies it. An honest holder's failure
report on it is then only recorded: it raises the alert, naming the reporter, and holds nothing back, the
row may not be written again, and the manager of the two may run retirement. Once retirement removes the
version-2 form, the files, folder names and vault name of that epoch open through the vault for no holder
of its generation, the honest ones included; only a copy of the data key someone kept outside the vault
still opens them. The two cannot read anything they do not hold, make a row of a generation neither of
them holds count, make an honest holder's own `0x0223`, direct or name-index row count, or confirm bad
components while an honest holder of the generation is present, since that holder's own `0x0223` then
never counts and retirement waits for it; a direct vault has no shared row. Removing the verifier before
retirement runs leaves the row uncounted, so the vault stays on version 2 and every file keeps opening.
No stronger rule, such as every other holder's verification of the row, is required: a manager can
already delete the vault's files, so such a pair gains little, and a table of each row's verifiers can be
added later without changing any stored form.

**A generation left on version 2.** An epoch that lost its version-2 team data-key wrap, after a restore
from an old backup, may still have the `0x0213` row written before. While its generation's components are
bad, or their seed reaches no manager through a good `0x0223` row, nothing settles the generation: a
replacement of the components would leave that row, the epoch's only copy, sealed to components that are
gone (3.2), and the row is never written again (above). The vault then stays on version 2: its version-2
forms stay and every file keeps opening. Its settings say so, with the number of files, folder names and
vault names that hang on that epoch's key, and what to do: open those files and upload them again, or
delete them. The status page (a later step) shows this state too. Once nothing uses the epoch, a manager
retires the old epochs (`POST /ecc/vaults/{id}/retire-version`, 3.3): the epoch's `0x0213` row is below the
data floor and goes, though the components it is sealed to cannot be used, and nothing goes with it but the
rows of epochs below the same floor. The generation, which a later epoch still uses, keeps its components
and its `0x0223` rows, since they are not below the team floor. The data floor is the lowest epoch in use,
so while an older epoch is still in use its files are uploaded again (or deleted) too. The lost epoch is
never the current one, so the data floor's cap at the current epoch never keeps its row: `vaults.dek_version`
and its entry of `vaults.team_key` are in one row and written together by every creation and rotation, and
the retirement of old epochs keeps every entry from the data floor up, so any copy of a vault's row, a
backup's included, holds its current epoch's entry, or a current epoch born version-3 only, which
`v3_only_epoch` in the same row marks. Then a manager who
holds the generation replaces its components with their rows, and the move goes on. No narrower way out is
offered, such as deleting only the lost epoch's row while an older epoch is still in use: each kind of row
is kept from its floor up, which the earlier-files grant and the re-grant read, and the start's deletion
and the retirement of old epochs keep agreeing on what goes, but for a kept row, which the start deletes
only once its recipient no longer holds its epoch or generation (3.3).

**A manager's seed withheld, or a component lost.** When a generation's components were written with no good
`0x0223` row for a manager, so that the seed reaches them through nothing they can open, the way out is that
the manager makes an honest holder of the generation a manager, who then writes the manager's `0x0223` row
again. This works only once the person who withheld the seed no longer manages the vault's keys, removed or
with that right taken away: while they manage them, they write the manager's `0x0223` row again after each
failure report the manager makes, which ends the report that the promoted holder's write needs. When the seed
reaches nobody, because no `0x0223` row of the generation is served without an open failure report on it, any
manager who holds the generation replaces its components with their rows, their writer too, and a `0x0213` row
of it that counts does not stop that (3.2). That covers a person who loses their component, by a restore from
an older recovery kit or a reset of the key: the rows sealed to it go with it (3.1), and with them, in a vault
they alone hold, every way to the seed. Where no version-2 form stands in for them, their direct and team
private-key rows are kept instead, whoever else holds a row (3.3, "The kept row of a key given up"): a kept
row counts toward nothing and is deleted by the replacement, so the way out below is the same, but a newer
kit found later opens it for that person alone, until they state that they opened the row written to their
new component. Where the components still cannot be
replaced, the generation stays on version 2, as above. During `retiring` (16.2) one more thing holds the
replacement back: the epoch the rotation made, born version-3 only, has a `0x0213` row that cannot be written
again, so a loss then is not settled by a replacement. Its way out is the one for a generation left on version
2. The vault's owner resets its key (`docs/design/vault-zk-key-proof-v1.md`, section 4.4): a version-3-only
team rotation that makes a new generation, with components the person reaches through their new component, and
a new epoch, which `v3_only_epoch` marks (3.3). No proven rotation can make it: the current epoch opens only
through the seed that reaches nobody, and a proven rotation's lineage tag needs that epoch's key. The files of
every epoch before the new one are then uploaded again or deleted: those of the epochs that still open through
version 2 can be uploaded again, and those of the epochs born version-3 only, the epoch retirement made among
them, open for nobody: a manager deletes them, by hand, once the vault has told them how many there are.
Nothing deletes a file by itself because nobody can open it today. A manager retires the old epochs, every one
before the new epoch, and the generations before the new one go with them, their components and rows included
(3.3). Retiring only the epochs that still open through version 2 is not enough: the generation of the epoch
retirement made would stay, held through no row by the person who lost their component, and retirement would
remove its version-2 team private key with nothing in its place. Then retirement runs again, by its second
transaction or again from its first.

Verification is required only for rows that still keep a version-2 form, which is what retirement
removes: by epoch (direct or team data-key row) or generation (team private-key row), or by version for a
name-index row. An epoch born version-3 only (16.2) has none and needs none, though its generation may keep
version-2 team private-key rows: its key check or lineage tag is written by the proven rotation, creation or
owner reset that made it, and its `0x0213` row holds back nothing. A name-index row
needs no check after protection: nothing is sealed under the name-index key yet.

**A stolen key.** A condition for turning on the writing of version-3 rows, not something 0.41.0 does: no route
of 0.41.0 stores a version-3 row, so nothing is sealed to a hybrid key there, and no release stores one before
the giving up of a key does what this paragraph says. The page asks whether the key
given up may be in someone else's hands. If so, the write ends the person's other sessions, and every vault
without version-2 wraps that they hold owes a rotation: of the data key in a direct vault, of the team key in
a hierarchical one, since an epoch sealed to the old generation opens with the stolen key. That rotation does
not wait. The page also says that files written before it can still be read by whoever copies them and has the
stolen key, until they are uploaded again.

**Uploading the files again.** With the writing of version-3 rows, not in 0.41.0. The files of the old epochs
are uploaded again only once every holder who has a kept row has opened a row of theirs at the new epoch. The
page names who has not, waits, and goes on only when the manager confirms by typing that those people may lose
the vault; the vault is then marked at risk. The old epochs are retired last, and the kept rows go with them.
A file uploaded again is an upload like any other, so it is the page that waits, not the server. The web app
has no such function: no text may promise a button. In 0.41.0 nothing may promise "stolen" either, and the
page says plainly what giving a key up does and does not do for somebody whose key was taken.

**Rotations and holders without a key in use.** With the writing of version-3 rows, not in 0.41.0; it holds
for every rotation in this section and in 16.2. A rotation seals the new epoch to the holders who have a key
in use. Before it, the page names the holders who have none and offers to wait. A rotation that is owed,
because someone who held the key left or a key was stolen, does not wait: it is made, and the page says whom
it passed over. The server never refuses a rotation for this. Where it passed somebody over, it marks the
vault at risk until somebody besides its maker has opened the new epoch. As soon as a person passed over has a
key in use, the next browser of a holder who may manage the vault's keys writes their row. Its answer carries
`passed_over`, the ids of the holders without a key in use, as the server found them under the vault's lock.
Nothing of the new epoch is sealed to a waiting key, whose holder nobody has shown, or to a retired one, which
a thief may have: the foreign keys refuse both (3.3).

**The re-grant after protection.** Once no version-2 form of the four kinds remains, every back-fill is
refused except one: a key holder who may manage the vault's keys re-grants to a member's new `active`
component what that member already held, and nothing more:

- a direct vault: every epoch of the member's active `vault_member_keys` rows (kept, with their version-2
  values set to NULL), the rows written while they were pending included (16.2);
- a hierarchical vault: a `0x0223` at every generation of the member's active team private-key rows;
- for a member with an active name-index row: a `0x0232`, sealed by a manager who holds the name-index
  key.

The rules above apply, with the wrap-write proof, except the one about version-2 forms. The member
verifies a re-granted row by rules 2 to 4 above. A re-grant replaces a stored row of the member only where
they reported it failed: a row never verified, not a `0x0213` row, on which that member's own failure report,
open or recorded, still stands (its holding is the same); a row once verified, or reported only by someone
else, is kept. A re-grant restores what the member held; it never
widens it. A person added to a direct vault after it is protected opens the earlier epochs only through
the earlier-files grant, a manager's explicit and audited choice made with the share
(`docs/design/vault-pq-rewrap.md`, section 7.2).

### 10.2 Who receives a version-3 wrap: `X-DV-Crypto`

A page built before the amendment of 2026-11-25 calls a version-3 wrap malformed (section 13). So the
server hands a `key_wraps` row, or a private-key envelope of version 2, only to a client that has said it
reads that suite. Hybrid public keys need no entry: the server serves them in a field and a route of
their own, which no older page reads (an older page reads only the `public_key` field of
`GET /ecc/users/{id}/public-key`). The proof of possession's suite is used only on its own route. The
client sends:

```text
X-DV-Crypto: 0x0204 0x0213 0x0223 0x0232 0x0242 0x0503
```

registry ids, each `0x` and four lowercase hex digits, separated by single spaces, at most 64 ids and 512
bytes. A header that breaks this grammar is ignored as a whole, as if absent. An id the server does not
know is skipped. The server serves a suite only if the header lists it. Without it (or without a suite
the answer needs):

- for a vault whose current epoch has a version-2 form, the server answers as for a client that reads
  version 2 only, as it does today;
- for a vault whose current epoch is version-3 only (condition (3) of 16.2, `vaults.v3_only_epoch` equal
  to `vaults.dek_version`), whether it is `retiring` or `protected`, it refuses with 428 and the reason
  `zk-crypto-client-too-old` ("This page is older than the vault's key format. Reload the page. In
  DockVault Desktop, use the web app until the app is updated."), never with an empty key list, which a
  page would read as having no access. The refusal is keyed on that column, not on the state a page shows.
  A page released before this amendment shows a 428 with a reason it does not know as an error with that
  sentence, and starts no set-up and no loop;
- for a person whose stored envelope is version 2, the envelope route refuses with 428 and the reason
  `zk-envelope-client-too-old` ("Your encryption key is saved in a newer format that this app cannot
  read. Reload the page. In DockVault Desktop, use the web app until the app is updated."). A tab opened
  before the upgrade reads version-2 envelopes, so this is stricter than it needs; the server cannot tell
  such a tab from the desktop preview, which cannot read them.

The server also records every fetch of a person's private-key envelope, by any client that can fetch it
(a web session or a token), with whether it carried the header listing `0x0503`. Each record keeps the
kind of client, the name it gives in its requests and its last fetch. That record decides when a person's
first hybrid key and version-2 envelope may be made (`docs/design/vault-private-key-envelope-v2.md`,
section 14). A client that was signed out still counts until 30 days after its last fetch; the person and
the administrators see which client it is, its last fetch and the date the wait ends, with "sign it out".
A fetch refused because the envelope is version 2 is recorded but does not count, and a replacement key
for a person who has had one is outside this wait.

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
   before the rest is decoded, as version 2 does. Text that is not canonical base64 (standard alphabet,
   padded, no whitespace, spare bits zero) is `WRAP_INVALID` too, so one wrap has one spelling.
5. **The KEM output.** The one-time P-384 point is not 97 bytes beginning with `0x04`, is not on the
   curve, or is the point at infinity: `WRAP_INVALID`.
6. **The context.** An id that is not a UUID, a generation or epoch outside its range, a value of the
   wrong shape for this wrap (the table of section 5.2: a vault's subject or a link's, a member or the
   team, the hybrid key type), or a missing value: `WRAP_INVALID`, never encoded. For the team
   private-key wrap, a missing value includes the vault's classical `wrap` component of the wrap's
   generation (section 8), and a listed key of another length than its type's.
7. **Opening.** The seal does not open, whichever half or byte is at fault: `WRAP_FAILED`. Never
   `AUTH_FAILED`: the person typed no secret for this. Only the seal's own refusal is that answer. A step
   before it that fails, in the platform or the library, is `CRYPTO_OPERATION_FAILED` and names the step; a
   reader's key that the page forgot meanwhile is `KEY_UNUSABLE`, as one that was never there. Neither says
   anything of the wrap, and neither is a reason to report it.
8. **The plaintext.** A data key that is not 32 bytes, a token that is not UTF-8, or a key list that
   breaks a rule of section 8: `WRAP_INVALID`. A team seed or classical key that is not the pair of the
   listed component of its generation: `WRAP_FAILED`. The wrap opened, so a holder of the recipient's
   public key wrote it, but what it holds is not this vault's team key of that generation.

A team seed whose expansion gives no key (2.1) is `WRAP_FAILED` too.

Before any of this, a person's own seed that does not give their stored public key, or gives no key at
all, is `KEY_MISMATCH` (section 2).

**The same epoch's version-2 key.** A dual-wrapped vault holds a version-2 wrap of the same data key
beside each version-3 wrap. Where the call site holds both for one kind, subject, recipient and epoch,
the key the version-3 wrap opens to must equal the key the version-2 wrap opens to, and must pass the
vault's key check (registry kind `key-check`, `dv-keycheck-dek-v1`) where the vault has one: whoever
wrote both wraps chose one key twice, and the two agree. The caller says so where a vault has none. A
difference is `WRAP_FAILED`, and the reader prefers neither key: it uses no key of that epoch, and the
page asks an owner to share the vault again. Otherwise a member who replaced another's version-3 row
(section 10 refuses it) would choose the key that member uploads under.

| Answer | When | What the page says |
|---|---|---|
| `WRAP_UNSUPPORTED` | a later version, or a suite this build does not implement | reload or update; the grant is fine |
| `WRAP_INVALID` | not this wrap, or not the expected suite (one this build reads) | ask an owner to share again |
| `WRAP_FAILED` | it does not open, or holds the wrong team key | the vault-key grant is damaged |
| `KEY_MISMATCH` | one's own seed does not give one's public key | this key belongs to a different account |

A row whose header and wire name suites of different kinds is `WRAP_INVALID` only in a build that reads both
suites: while the five are `reserved`, such a row names a suite the build does not implement and is
`WRAP_UNSUPPORTED`. The frozen vectors are of a build that reads all five.

## 12. Registry entries

All six are `allowed`: the web app's library reads and writes them, and no vault is given one yet. The five wraps name
`dv-key-mlkem1024-p384-cg` as their `key_suite` and have the components `kem` MLKEM1024-P384, `kdf` HKDF-SHA384 and
`aead` AES-256-GCM.

| Suite | Name | Kind | Purpose | Label | Epoch |
|---|---|---|---|---|---|
| `0x0102` | `dv-key-mlkem1024-p384-cg` | `key` | none | none | none |
| `0x0204` | `dv-wrap-direct-mlkem1024-p384-v3` | `wrap-direct` | `0x01` | `dv-w3-direct` | data-key epoch |
| `0x0213` | `dv-wrap-team-mlkem1024-p384-v3` | `wrap-team` | `0x02` | `dv-w3-teamdek` | data-key epoch |
| `0x0223` | `dv-wrap-teampriv-mlkem1024-p384-v3` | `wrap-teampriv` | `0x03` | `dv-w3-teampriv` | team generation |
| `0x0232` | `dv-wrap-index-mlkem1024-p384-v3` | `wrap-index` | `0x05` | `dv-w3-index` | name-index key version |
| `0x0242` | `dv-wrap-linktoken-mlkem1024-p384-v3` | `wrap-linktoken` | `0x06` | `dv-w3-link` | 0 |

Version 4 of the family, the wraps of notes, uses this body and this context with labels, a header and a subject type of
its own, with a note's revision in the place of the epoch, one field more, and HPKE's mode for a pre-shared key:
`vault-note-encryption-v1.md`, section 4.2.

The hybrid KEM and the HPKE construction follow two drafts that may still change:
`draft-irtf-cfrg-concrete-hybrid-kems` revision 04 and `draft-ietf-hpke-pq` revision 05, the revisions whose
vectors section 15 pins; the registry's `spec` of the key suite must name them, in the file and the page's
copy alike. A later revision that changes a byte of either construction gets new suite ids, never the old
ones: the ids above stay those of these revisions, and every release keeps reading them as long as any row
names them. If the server's library moves to a revision that changes the bytes, the tests of section 15, which
pin the published vectors of these revisions, fail before it ships: the library is pinned until it offers
these revisions' construction, or a new suite is added beside them.

A suite is `reserved`, with no `label`, `params`, `body` or `source`, until its reader ships. The same change
sets a wrap's `body` to `hpke` and its `params` to the version (3), the purpose, the label as `info_label`, and
the size: `length` for a fixed size, or `min_length` and `max_length`. The key type's `params` are the curve,
the seed's length and the public key's. A version-3 suite has no registry `label`: a `key_wraps` row names its
suite by id, and no `wrapping_algorithm` column holds a version-3 wrap.

The version-2 suites stay `preferred`, one of each kind (section 15), so no version-3 suite is ever chosen by
status alone.

Both registry loaders, the server's (`app/core/crypto_suites.py`) and the browser's
(`static/js/crypto_suites.js`), refuse a registry that breaks these rules, so that no suite leaves
`reserved` without them:

- a `wrap-*` suite in use that names a `key_suite` has a `body`;
- a suite whose `body` is `hpke` is of a kind with a version-3 form (`wrap-direct`, `wrap-team`,
  `wrap-teampriv`, `wrap-index`, `wrap-linktoken`) and has no registry `label`. Its `params` hold
  `version` 3, `purpose` the purpose of its kind (section 4), `info_label`, and either `length` or both
  `min_length` and `max_length`: whole numbers from 1 to 8,192, the least not above the most;
- a suite of kind `proof` whose `body` is `hpke` is a proof of possession (5.4): it has no registry `label`,
  and its `params` hold exactly `info_label` and `challenge_length`, a whole number from 16 to 64;
- a suite of kind `call-half` has the `body` `hpke` and no registry `label`, and its `params` hold exactly
  `info_label` and `half_length`, a whole number from 16 to 64;
- every `info_label`, a wrap's, a proof's or a call half's, keeps section 5.1: lowercase ASCII letters, digits and
  hyphens, 1 to 15 bytes; none is another's or a prefix of another's, and none is a registry name or label.

The proof that a submitted hybrid key is held is `0x0705`, `dv-proof-registration-hybrid-v1`, of kind
`proof` (section 5.4); `0x0702` stays the P-384 proof only. It names the hybrid key as its `key_suite`, the
components `kem` MLKEM1024-P384, `kdf` HKDF-SHA384, `aead` AES-256-GCM and `mac` HMAC-SHA384, and is `reserved`
until its reader ships; it then takes `body` `hpke` with the `info_label` `dv-w3-pop`
and the `challenge_length` 32. The fingerprint of 3.4 is `0x0723`, `dv-fingerprint-sha384`.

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
| the data marker of the first key | none | none | refuses to start |
| the data marker of the first wrap | none | none | refuses to start |
| the data marker of retirement (16.3) | none | none | refuses to start; its text names the vaults it cannot open |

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
  from `key_wraps`, section 3.3) and deletes them after the grace of 3.3;
- a team-key rotation done by the older image leaves the hybrid team component of the earlier generation
  as it was. It stays the component of that generation's epochs, and no epoch of a later generation is
  ever sealed to it (section 3.2). The new generation gets a hybrid component by generation back-fill;
- an account the older image deleted takes its components and the rows sealed to them with it, through
  the foreign keys of 3.3;
- an older image's retirement of old epochs (the route of 0.40.0, `POST /ecc/vaults/{id}/retire-version`)
  deletes no `key_wraps` row: it does not know the table. It prunes the entries of `vaults.team_key`
  below its data floor, which it computes as 3.3 does, capped at the current epoch; deletes the direct
  rows below that floor and the `vault_key_proofs` rows below it; and deletes the version-2 team
  private-key rows below its team floor, which it reads from the surviving `vaults.team_key` entries alone.
  When no entry survives, it takes the current generation as the team floor and deletes the team
  private-key row of every older generation. On a `retiring` vault that happens only once nothing uses an
  epoch below the one born version-3 only, and costs nothing. On a protected vault, where
  `vaults.team_key` is NULL, it happens at every call, whatever epochs are in use: those rows are what
  membership and holding are read from (16.2), so the `0x0223` and `0x0213` rows of older generations whose
  epochs are still in use are no longer served, and their files open for nobody until the newer release
  returns. The newer release makes those rows again from the `0x0223` rows, with no version-2 value, for
  each person whose row is missing (not switched off) and whose active row at the current generation was
  written by the rotation, or the creation, that made that generation, and records it in the audit log.
  That transaction, in either release, writes every row of the new generation with one `granted_at`, the
  earliest of the generation's rows; a row written since, by a share or an addition, carries a later one.
  A person whose current row was written later, such as one the older image removed and added again, held
  in version 2 only the generations from their return on, and an older row would give them more: the newer
  release makes none for them, records that it left them out, and a manager re-grants (10.1) what they
  should hold. A row the older image wrote again for someone who never left is left out the same way, and
  re-granted the same way. Its own start uses the two floors of 3.3, and deletes the `key_wraps` rows below
  them that the older image left.

Added by the amendment of 2026-12-22:

- **The first data marker.** The transaction that writes the first hybrid key or version-2 envelope also
  brings the marker `older-releases-refuse-pq-wraps` up to date (module `app/core/pq_wrap_marker.py`). It is
  a derived row in the shape of `app/core/rollback_markers.py`: it holds while any version-2 envelope or
  hybrid component exists, and ends when none does. Its undo text: "This cannot be undone. Restore a backup
  taken before the first post-quantum key was made. Under ALLOW_START_ON_NEWER_DATA, do not restore anyone
  from a recovery kit."
- **The marker of the wraps** (amendment of 2026-12-23). The transaction that writes the first `key_wraps`
  row, of any kind, brings `older-releases-refuse-version-3-wraps` up to date (module
  `app/core/pq_key_wraps_marker.py`), a row of the same shape that ends by itself when no row is left. Each
  marker asks for a release that reads what it is about: 0.41.0 reads hybrid keys and envelopes, but no
  release up to 0.42 serves a version-3 wrap, so the marker of the wraps, like the one of 16.3, asks for
  0.43.0 and refuses them all, a later 0.42 too. A release without the reader raises it above itself; the
  commit that brings the reader has it ask for the release that ships the reader. A test ties each marker
  to the names of its readers. The reader ships one release before the writer, so that a vault can go back
  from the first release that writes these wraps.
- **A classical epoch after protection.** An older image's owner key reset writes a classical epoch to a
  `protected` vault. `dek_version` then moves past `v3_only_epoch` (3.3), so condition (3) of 16.2 fails
  by itself and the vault shows "not protected: an older release changed its key". It returns to
  `protected` only through a new version-3-only rotation and retirement, whose preconditions run again.
- **A hybrid component whose seed is gone.** An older image's restore from a recovery kit writes an
  envelope of version 1, without the seed record. The component stays `active`: nothing retires a
  component on a report (3.1).
  - At the next unlock the browser finds no seed for the person's `active` component. The page offers
    the restore from the recovery kit of version 2, which writes the seed back through the hash-checked
    envelope write (`docs/design/vault-private-key-envelope-v2.md`, section 9).
  - A person without that kit may retire the component only by their own envelope write that names it,
    with the identity key proof, after the page has named the vaults it would lose in whole or in part
    and they have confirmed by typing (envelope design, section 10). A vault is lost in part where an epoch
    or generation the person holds keeps no version-2 form and no other holder counts. Another holder counts
    only if they may manage the vault and have themselves opened a wrap of that epoch or generation sealed to
    their key in use now, and said so by a verification report (operation `0x08`), or a version-2 wrap of
    it is left. Neither their key row alone nor a wrap nobody has opened counts. A new key is then made.
  - A vault that was `protected` and in which that person was the only key holder cannot be opened by
    them again. This is why the first marker's undo text says not to restore from a kit under the
    escape, and why a vault without version-2 wraps keeps a key holder with an acknowledged kit (16.1).
  - A vault with another key holder is regained by the re-grant of 10.1, once the person has a new
    component.
- **A new member shared by an older image** gets version-2 rows only; the re-wrap task picks them up.

Added 2026-12-23:

- **A member row with no version-2 wrap** (3.3) carries a label no older image knows. Its retirement of old
  epochs picks team private-key rows by their labels, so it leaves such a row, and its count of the team
  private-key rows a removal must rotate away does not include it. Neither opens anything: the row holds no
  version-2 key, and the older image serves no version-3 row.

Retiring a vault's version-2 wraps takes away what an older image reads: section 16.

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
- **A copy of the database files taken before the clean-up of 16.4.** Retirement sets values to NULL; the
  database keeps the old row versions in its table pages and its write-ahead log until they are
  rewritten. A disk or virtual machine snapshot, or an archive of the write-ahead log, taken around the
  time of retirement counts as a copy from before it.
- **A false verification.** Whether a row opened to the right key is reported by its recipient's
  browser; the server cannot check it without the key. The report needs the identity key proof (10.1),
  so a session without the key cannot make one. For a row sealed to a person, a false report harms only
  that person's own access. A team row opens the same key for every holder of its generation, so it
  counts only once a holder other than its writer verified it, or its writer is the only holder (10.1).
  What is left: two holders acting together can still write and vouch for a false team row, and
  retirement would then remove the version-2 form that the other holders could still open. That is no
  more than a manager can do today, by a rotation that leaves others out of every new epoch
  (`docs/design/vault-zk-key-proof-v1.md`, section 2.1).
- **The browser holding the seed as bytes** (section 2).
- **The classical team key** in the team private-key list is a P-384 key; someone who can break P-384
  derives it from its public key anyway, so carrying it adds nothing to what they can reach.
- **The browser's ML-KEM.** The page's ML-KEM-1024 (section 15) has had no independent audit, and makes no
  promise to run in constant time. Decapsulation runs in the person's own browser, on their own seed, so a
  timing difference is seen only by code that already runs on that page.

What it gives: without the recipient's seed, a version-3 wrap opens only for someone who breaks both
ML-KEM-1024 and P-384 (which says nothing of the version-2 wraps of the same key beside it); and a
wrap cannot be moved to another vault, link, recipient, recipient key, epoch or construction without
failing to open.

## 15. What was not settled, and what settled it

Each item below had to be settled before a suite left `reserved`. The amendment of 2026-12-22 records
how each was.

- **The published test vectors.** Fetched and pinned with their sources and SHA-256 sums in
  `tests/fixtures/crypto/published-mlkem1024-p384/` (`scripts/pq_vectors.py`): `draft-ietf-hpke-pq`
  revision 05 (its MLKEM1024-P384 HPKE vector), `draft-irtf-cfrg-concrete-hybrid-kems` revision 04 (its
  MLKEM1024-P384 KEM vectors), NIST's ACVP ML-KEM-1024 sets and Wycheproof's ML-KEM-1024 sets. The server's
  library (pyca/cryptography 50.0.0 and 51.0.1) and the browser's (below) pass every one it can take. Left
  out, and why: pyca loads an ML-KEM private key only from its seed, so the 45 ACVP cases that give the
  expanded private key alone are not run on the server; of Wycheproof's 269 encapsulation cases only the
  taking of the public key is tested, since their randomness cannot be given to either library; the HPKE
  vector's `exporter_secret`, its exports and its `ikmE` are not compared, since nothing here uses the
  exporter and the ephemeral is drawn inside the library; Wycheproof's semi-expanded decapsulation file (9
  cases) and ACVP's `tr1` set are not pinned, since both give private keys in a form neither library loads.
- **The browser's ML-KEM and SHA-3.** `@noble/post-quantum` 0.8.0 and `@noble/hashes` 2.5.0 (MIT), pinned
  by their published integrity values and vendored as one classic-script bundle,
  `static/js/vendor/noble/noble-pq.js` (`scripts/vendor_noble.py`; the record and the licences in
  `docs/third-party/noble/`). The bundle exports ML-KEM-1024, SHAKE256 and SHA3-256 and nothing else; the
  page composes the hybrid KEM itself with WebCrypto's P-384, exactly as 2.1 and section 2 say. It passes
  every published vector, and it and the server's library open each other's seals.
- **The server's handling of a submitted key.** pyca/cryptography 51.0.1 has public API for it:
  `MLKEM1024PublicKey.from_public_bytes` (with the modulus check), `EllipticCurvePublicKey.from_encoded_point`,
  and `hpke.MLKEM1024P384PublicKey` built from the two halves. The earlier text ("no public way") was
  wrong for that version; the tests pin each call.
- **The seed expansion of a team private-key list.** The frozen team private-key vectors are made from a
  real 32-byte team seed, the reference checks that the seed gives the vault's hybrid `wrap` component of
  the wrap's generation, and a refusal vector holds a seed that gives another key.
- **The statuses of a dual-written kind.** The version-2 suites stay `preferred`; the five version-3 suites
  become `allowed` when their reader ships. A `key_wraps` row names its suite by id, so no writer chooses
  between the two by status: each kind is written in both forms until retirement.
- **The store's description of `key_wraps`.** `app/core/crypto_stores.py` gains a third way to tell a
  store's suite, by an id column, beside the registry label and the header.
- **The version-2 store paths' header check** (section 10): the direct, team, team private-key and
  name-index store paths check the header's version as the link-token store does, and every version-3
  field of the API is bounded on its decoded length (8,192 bytes, 10,924 base64 characters).

- **The engines.** The page's reader gives every answer of the frozen vectors, the refusals' steps
  included, in Chromium 151, Firefox 153 and WebKit 26.5 (`tests/test_ui_crypto_engines.py`), and Safari 27.2
  passed the step that works out the public point (2.2).

Still open: the whole-transaction retry of a write that meets a deadlock (16.1, "Lock order") is not built,
because no route writes these rows yet. The helper and its PostgreSQL test, which forces one deadlock through it
and shows one mail or notice sent and not two, come with the first route that writes. Arm64, phones and the
desktop app have not run the vectors. The desktop preview reads neither version-3 wraps nor version-2
envelopes; the request header keeps both from it (10.2), and a person with a client that fetched
the envelope without the header in the last 30 days, signed out since or not, is not moved; they see which client, its
last fetch and the date the wait ends (`docs/design/vault-private-key-envelope-v2.md`, section 14).

The writer of version-3 wraps (`WRAP_V3_WRITER` in `app/core/crypto_policy.py`) stays off in 0.41.0 and 0.42.1, and is
not turned on before six things are built: (1) the "verified" account statement, and with it a person's kept rows
going once they have opened their row to their new key (3.3); (2) a loss read under the locks of a giving up that
costs less than the whole one, which takes about two of the five seconds a giving up of 2,000 vaults of 50 epochs
holds its locks; (3) a giving up that keeps a person's row of an epoch, or of a generation, unless the person's own
active key row of it holds the version-2 form (for a generation, of each of its epochs). Today the read, the write and
the wire reference count any active key row of the epoch with that form, a colleague's too, even one who may not
manage the vault: a person who holds the epoch only in the new form is told nothing is lost and their row is deleted.
No row in the new form only is written while the writer is off; a retiring vault may grant one later (key-proof
design, 16.2, with 10.1); (4) no route that waits for a vault's row on the event loop. Today a rename and eleven other
routes take the vault's row in a coroutine, so while one waits for a row a giving up holds, every request of that
worker waits with it; 0.41.0 accepts that stall, bounded by the hold. Measured with 40 renames beside a giving up on a
loaded test host (`tests/test_giving_up_beside_writers_pg.py`): of 200 vaults of 10 epochs the locks are held about
1.1 seconds, and a sign-in, /health and a rename elsewhere are answered within 1.7 seconds of the end of the hold; of
2,000 vaults of 50 epochs about 10.5 seconds, every rename is answered busy within 6.5 seconds, and the rest within
3.5 seconds of being sent (1.3 to 2.4 without the giving up); (5) the endings of a kept row that 3.3 names besides its
vault and its person's account: with its generation's replacement, with its epoch at a retirement of old epochs, and
when its person's key rows are switched off, a removal among them. In this release a kept row goes only with its vault
or its person's account: the one statement that deletes `key_wraps` rows, the giving up's, leaves the kept ones;
(6) a store of a team data-key wrap (`0x0213`) that takes it only sealed to the hybrid key of its epoch's own team
generation, so for a new epoch to the vault's present team key ("Each epoch stays with its own generation", 3.2).
A member who was removed keeps the team private key they had. A new epoch's data key sealed to that generation's hybrid
key is one they can open, and with it all that is written afterwards, though a new team key was made to shut them out.
Nothing else stops it: the generation before keeps its components, for its older epochs, and the tables take a row
sealed to any active component of the vault. The server can check it without anything secret, under the vault's lock
and before the commit: the row's component is a `wrap` component of this vault whose `team_generation` is the
`team_key_version` of the epoch's entry in `vaults.team_key`, or, for an epoch the same request makes,
`vaults.team_key_version` as the request leaves it; and where the request makes a generation, its hybrid key is
none the vault had before, compared by key as the classical team key is compared by point. What it cannot see is
whether the wrap's bytes were sealed to the key the row names. A holder's browser finds that when it opens the
row, and reports it (10.1).
`tests/test_wrap_writer_conditions.py` asks the build whether each is there, and fails if the writer is on while any
is missing. Until then a kept row counts toward nothing, is served to nobody for use, and stands in the way of nothing
(`tests/test_kept_rows_inert_pg.py`).

Body A is chosen on the evidence above; body B (section 7) stays the fallback, under new suite ids, if a
vector or a library forces it.

## 16. Retirement

A dual-wrapped vault gains nothing against a stored copy (section 1). It does only once its version-2
forms are gone and its current data key was never wrapped classically. Retirement does both, one vault
at a time. It is one-way for that vault: no release from this one on writes a version-2 form to a vault
whose current epoch is version-3 only, and an older release cannot open one.

The four kinds it retires: `wrap-direct`, `wrap-teampriv`, `wrap-team` and `wrap-index`. It does not touch
proof keys (`wrap-proofkey`, sealed under the data key), private-key envelopes, the seals of Standard vaults,
or link tokens, which belong to a link and move with their owner (`docs/design/vault-pq-rewrap.md`).

### 16.1 Preconditions

All of these are checked inside each of the two transactions of 16.2, under the vault row lock:

- the vault is zero-knowledge, is not `protected` already, and has no legal hold. A hold keeps every key
  version; whether deleting version-2 wraps is compatible with it is a later decision, so until then the
  vault shows "moving: on legal hold";
- every member who holds a key that still keeps a version-2 form (an epoch, a generation or a name-index
  version) has an `active` hybrid component: no row can be sealed to them otherwise, and they would lose
  access (after protection, see "pending" in 16.2). A member whose keys keep no version-2 form, such as
  one who holds only an epoch born version-3 only, and a member who was never given a key, do not block;
  the vault lists them;
- a direct vault: for each member and each epoch of their active rows that still has a version-2 form, a
  `0x0204` row sealed to their `active` component and verified (10.1);
- a hierarchical vault:
  - for each team generation T that has an epoch among the version-2 entries of `vaults.team_key` and at least
    one active holder: T's hybrid `wrap` component (3.2);
  - for each member with an active team private-key row at T: a `0x0223` row at T sealed to their
    `active` component, verified as a team row (10.1);
  - for each epoch among those entries whose generation has an active holder: a `0x0213` row sealed to that
    generation's hybrid component, verified as a team row (10.1). This is every epoch
    the second transaction removes: the epochs of files, of folder names, of the vault's name and of every
    other record sealed under a data-key epoch, not only the epochs some file uses;
- for each member who holds a name-index key: a `0x0232` row sealed to their `active` component, verified;
- a team row counts as verified under the second-holder rule of 10.1, read now: its verifier is not its
  writer and holds the generation actively now (an active team private-key row at it and an active hybrid
  component of their own), or its writer is the generation's only holder now;
- no row of the vault has an open failure report (a lapsed, closed or recorded one is not open): such a
  row must be written again and verified first, or for a team data-key row its report closed (10.1);
- **the kit rule:** for every epoch (direct) and every generation (hierarchical) in use, at least one
  active holder of it who may manage the vault has
  `kit_acknowledged_at` set on their `active` hybrid component. For an epoch or generation that no
  manager holds, any holder's acknowledgement counts. In a direct vault the owner holds every epoch, so the
  owner's kit alone satisfies it. After retirement nothing classical is left, and an epoch whose holders
  have all lost their passphrase without such a kit is lost (`docs/design/vault-private-key-envelope-v2.md`,
  section 10). A kit of a member who may not manage the vault does not help the others: only a manager
  may re-grant (10.1).

The kit rule holds for every vault without version-2 wraps, not only at its retirement: a
version-3-only creation is refused without it too. A removal, a demotion, an erasure or the retirement of
a component that breaks it is never refused, because each is a security or a legal action. The vault is
then marked "at risk: no saved recovery kit", which its remaining key holders and the administrators see.
The same rule decides which holders are asked first, at their next unlock, to save a kit.

**A leaving that leaves an epoch unopened.** Before a removal, a member's own leaving, a demotion, a switching
off, the deletion of an account, or the re-encryption of the files that leaves an epoch or generation without
anybody who has opened a wrap of it, the page names the vaults nobody else is known to open and asks for a
confirmation. The server never refuses it. Where nobody is asked (the automatic clean-up, the host's tool, an
older image), the vault is marked. The question is whether anybody who stays has opened a row of theirs at
this epoch or generation, sealed to their key in use: their own served row of it, verified by themselves
(operation `0x08`), with no open failure report ("somebody with a row that counts" would miss a new row that
does not open). For a demotion it is whether anybody who stays and may manage the vault's keys has. The
warning is read before the change: a read of its own for the caller gives the same count, for a member's
removal, a member's leaving, a demotion, a switching off and the deletion of an account, then the person
confirms, then the change is asked for. The change's success answer may carry the same count, worked out again
under the vault row lock, for the paths where nobody is asked, which mark the vault "at risk: an epoch nobody
who stays has opened", seen by its remaining key holders and the administrators. The paths that ask are the
removal of a member, from the vault's permissions and from its key members; a rekey or team rotation that
removes one; the switching off of a person's account, which switches off their key rows in every vault; the
deletion of an account, by an administrator or by the host tool's deletion of a person with their data; a
member who leaves by themselves; and a demotion. The re-encryption of the files waits as 10.1, "Uploading the
files again", says. None of these routes is built in 0.41.0. "After this, nobody who stays has opened the keys
of this vault's files from epoch N (generation N): they open only through a row nobody has checked, or through
a recovery kit" is the page's sentence.

**The order of the answers.** Where more than one precondition fails, the server answers the first in
this order: a row with an open failure report; a row that does not count; a generation's components
missing or not confirmed; then the rows that must be present: a needed holder without an `active` component,
then a direct, a team data-key, a team private-key and a name-index row missing. The kit rule and the
legal hold are checked beside these and answered by the settings page, not by this order.

**Lock order.** Every version-3 write and every account statement takes its locks in one order, and
only then reads what it checks:

1. the rows of the vaults it touches (`vaults`, `FOR UPDATE`), in ascending id order;
2. then the account row of the person it acts for (`users`, `FOR NO KEY UPDATE`), one account per
   transaction: the caller, or for a reset the person whose key is reset;
3. then the key components it reads, in ascending id order: `user_key_components` and
   `vault_team_key_components` rows `FOR SHARE`, or `FOR UPDATE` where it changes them.

This covers the reports and verifications of operation `0x08`, the back-fills of 10.1, a share, a rotation, a
re-grant, both transactions of 16.2, a version-3-only creation, the retirement of a component, an envelope
write that retires one (envelope design, section 9) and a reset. A write that retires a component cannot
know its vaults before it reads them, so it first reads, without a lock, the vaults in which the person has
a key row or a wrap sealed to a component it retires; locks those vault rows in id order; takes the account
row and the component's row `FOR UPDATE`; and reads the set again. If the set names a vault it did not
lock, it rolls back and runs again. So a retirement and a restore from an older kit never each miss the
other: one waits for the other, and reads what it wrote. An acknowledgement of a kit touches no vault: it
takes the account row, then its components `FOR UPDATE`.

The order sits inside the vault's written order of locks (`app/services/sign_in.py`, "The order of the
locks"): the vault rows after the person's turn at their vaults (its item 2b) and before the account's turn
at its sessions (item 3), and the components after the account row (item 4). Only a version-3-only creation
takes the turn at the vaults, before its vault row, as every creation does. None of these writes takes the
turn at the sessions: none of them ends or checks a session. A write that is to end the person's other
sessions afterwards does so after its commit, in a transaction of its own that takes the turn and then the
account row. The turn must never be taken before the vault rows: the deletion and the switching off of an
account take the vault rows, then that turn, then the account row, and a write that took them the other way
round would close a ring with them.

PostgreSQL still takes locks of its own beside these: a foreign key takes the referenced row `FOR KEY
SHARE`, which `FOR NO KEY UPDATE` leaves free, but an implicit lock can still meet another transaction's in
an order neither chose. A deadlock that remains (`40P01`) is answered by running the whole transaction
again from its first read, a few times at most, after a short random wait, and then by the answer for a
busy server. So nothing a write sends may be sent inside its transaction. Mail, in-app notices, pushes and
audit rows written outside the transaction (`AuditLogger.log_action`, which commits its own row) are sent
only after the commit: queued with `app/core/after_commit.py`'s `later`, which drops them on a rollback, or
called once the commit has returned, as `app/services/zk_notices.py` and the routes' audit calls are today.
An audit row written inside the transaction (`AuditLogger.build_row`) rolls back with it. A transaction
that is run again therefore repeats none of them: the attempts that rolled back sent nothing, and the one
that commits sends each once.

### 16.2 The two transactions, and the state

Between the two transactions the vault is `retiring`:

- every data-key rotation, team rotation and owner reset is version-3 only;
- every version-2 write of the four kinds is refused (section 10);
- a share to a recipient without an `active` hybrid key is refused;
- wraps of earlier epochs and generations are still accepted (10.1), since version-2 forms remain.

`retiring` has one exit: the second transaction. There is no way back to `moving`, which would mean a
version-2 wrap of an epoch that was only ever version 3. A legal hold placed between the two transactions
shows the vault as "retiring: on legal hold"; it leaves that state only by finishing the second
transaction after the hold ends.

1. **Rotate forward.** A key holder's browser rotates the data key with `/rekey` in a version-3-only
   mode. The request carries the key proof (`docs/design/vault-zk-key-proof-v1.md`); the mode is refused
   without one, because only a proven rotation writes the new epoch's key check and lineage tag.
   - The new epoch is wrapped only as version-3 rows, to the members with an `active` component. Its
     `vault_member_keys` rows carry no version-2 wrap. A member without an `active` component still gets
     their active row at the new epoch, with no wrap: they are pending (below).
   - A direct vault: the new epoch's key check and proof key are written as today.
   - A hierarchical vault: the data key rotates, and the new epoch is sealed to the hybrid `wrap`
     component of the current generation, made by the generation back-fill (3.2). Its seed was never
     wrapped classically, so the new epoch is protected without a team rotation. The team key rotates
     too only when a rotation is owed: someone who held it was removed or gave up their key as stolen
     (10.1, "A stolen key"). Whom the rotation passes over, it names (10.1, "Rotations and holders without
     a key in use"). The lineage tag binds the
     `0x0213` row of the new epoch at its generation (`docs/design/vault-zk-key-proof-v1.md`,
     section 14.2).
   - The same transaction sets `vaults.v3_only_epoch` and `vaults.retirement_epoch` to the new epoch
     (3.3) and brings the second data marker up to date (16.3). The vault becomes `retiring`.
     `retirement_epoch` records the epoch retirement made; the earlier-files grant reads it
     (`docs/design/vault-pq-rewrap.md`, section 7.2).
2. **Remove.** The browser that asks for it first opens every `0x0213` row again, and names each row's
   id and the SHA-256 of its wrap; the server compares them under the vault row lock and answers 409 if
   one differs. The request carries the key proof of operation `0x01` (rekey, section 5.2 of the key
   proof design) with the identity and current-key roles; `h_body` binds the exact body, the row ids and
   their wraps' SHA-256 included, so no proof made for another request is accepted. When the request also
   makes an owed rotation it carries the new-key role and `h_new` as a rotation does; otherwise `h_new` is
   32 zero bytes and the new-key MAC is `-`. Operation `0x09` is not used. A temporary credential is
   refused. The server, in one transaction:
   - checks the preconditions again, and that `vaults.v3_only_epoch` equals `vaults.dek_version`; an
     older image's classical rotation in between fails this;
   - sets every version-2 value of the four kinds for this vault to NULL, and nothing else: the direct
     rows' and the team private-key rows' wraps of **every** generation, with `retired_at` on each row
     (no row is deleted: membership, and who holds which generation, are read from them);
     `vaults.team_key`; and the version-2 name-index values, with `retired_at`;
   - leaves proof keys, envelopes, the seals of Standard vaults and link tokens as they are;
   - sets `vaults.v2_removed_at` to the time of the transaction, and records the event in the audit log,
     with the epochs and generations whose version-2 forms it removed and the verified version-3 rows
     that stood for each. Condition (2) below is read from `v2_removed_at`, never from the event: audit
     rows move to compressed blocks and may be deleted (`AUDIT_LOG_RETENTION_DAYS`), and the rows of
     the earlier epochs that carried `retired_at` go when those epochs are retired.

The version-2 wrap columns of `vault_member_keys` are nullable from the release that ships retirement,
and an older image's readers are tested on NULL wraps.

The order is rotate, then remove, so there is no moment at which the vault reads as `protected` while
its current key is wrapped classically.

A vault's state is computed from its rows, never trusted from a stored flag; a cached value is recomputed
at every start and after every key write. A vault is `protected` when all of these hold:

1. every member holds their keys through rows sealed to their `active` hybrid component (3.3), or is
   pending (below);
2. the second transaction ran (`vaults.v2_removed_at` is set): it checked that every epoch and
   generation that had a version-2 form had a version-3 form sealed to the right component and
   verified (10.1), and its audit event records which;
3. `vaults.v3_only_epoch` equals `vaults.dek_version`: the current epoch was made by a version-3-only
   rotation, creation or owner reset, so it was never wrapped classically;
4. no version-2 form of the four kinds remains, at any epoch.

The refusals key on condition (3) alone, never on the state a page shows, so a member who is pending, or
a row written since, does not lift them. While it holds:

- a share to a recipient without an `active` hybrid key is refused ("They need to unlock once to get
  their post-quantum key. Share again after that."; `recipient-not-ready`). Such a person may be
  invited, and the invitation is cleared when their version-3 share lands, not when they register a
  classical key. A share to a recipient with an `active` hybrid key writes the version-3 row alone: in
  one transaction, their active `vault_member_keys` row with NULL version-2 columns and the `key_wraps`
  row (`0x0204` at the current epoch, or `0x0223` at the current team generation), with the proof of a
  wrap write (key-proof design, section 14.4). A share that carries version-2 wrap fields is refused
  (`classical-wrap-refused`), whatever the page says it reads; a page that does not list the suites gets
  `zk-crypto-client-too-old` first, before anything is written. After the share no version-2 wrap of the
  current epoch exists in the vault, in any table or log;
- every data-key rotation, team rotation and owner reset writes only version-3 rows;
- a version-2 write of any kind is refused (`classical-wrap-refused`, 409), checked before a challenge is
  consumed and again under the vault lock; until the version-3 forms of the rotations and the owner reset
  exist, those are refused too;
- `CRYPTO_REWRAP=off` or `admin-run` stops none of the version-3 writes the vault needs: uploads' key
  changes, shares, rotations, re-grants, the earlier-files grant, and a member's replacement key and
  envelope (`docs/design/vault-pq-rewrap.md`, section 5).

Once no version-2 form of the four kinds remains (condition (4)), a wrap of an earlier epoch or generation
is refused, except the re-grant of 10.1 and the earlier-files grant (`docs/design/vault-pq-rewrap.md`,
section 7.2).

**Pending members.** A member who has an active key row but no `active` component (one whose component
was retired after a restore from an older kit, for example) is pending: an active `vault_member_keys` row
at the current epoch with no counted wrap. They open nothing of the vault until a re-grant. A
version-3-only rekey, team rotation or owner reset seals the new epoch or generation to the members with
an `active` component, and writes, for each other remaining member, their active row at the new epoch or
generation, with NULL version-2 columns and no wrap. Holding a key always asks for a counted wrap, never
for the row alone, and a share to a pending member is never answered as unchanged. Once they have a new
component, the re-grant (10.1) covers every epoch of their active rows, the ones they missed while pending
included. A rotation that leaves the owner out stays refused, as it is today: the owner's hybrid key is
made at their next unlock first. A rotation made while a holder who stays has given up their key and has none
in use yet passes them over: their kept row is of the earlier generation and cannot stand for the new one, and
nothing of the new one is sealed to them. With the writing of version-3 rows, the page names them first and
offers to wait, an owed rotation does not wait, and their row is written once they have a key in use (10.1,
"Rotations and holders without a key in use").

### 16.3 The second data marker

The first write that leaves a vault's current epoch without a version-2 form (a rotation of 16.2, a new
vault created version-3 only, or a version-3-only owner reset) brings a second marker up to date in the
same transaction: `older-releases-refuse-pq-only-vaults` (module `app/core/pq_retire_marker.py`), a
derived row in the shape of `app/core/rollback_markers.py`. It holds while a zero-knowledge vault has
`v3_only_epoch` equal to its `dek_version`, or still uses a data-key epoch that has no version-2 wrap
left: for a file's content, a folder's name, the vault's own name, or what a legal hold kept of the
vault. An epoch has a version-2 wrap while an active member row of it holds one, or, in a hierarchical
vault, while the vault's `vaults.team_key` entry for it is there and an active team private-key row of
that entry's generation holds a version-2 wrap. Only a vault that took part (a `v3_only_epoch` or
`retirement_epoch` set, or a member row with `retired_at`) is asked. It ends by itself once no vault
holds: once nothing uses such an epoch and no current epoch is version-3 only, an older image can open
everything that is left. The escape of section 13 skips every marker alike, so this row changes what an
older image is told, not whether it starts. Like the marker of the wraps (13), it asks for 0.43.0 while no
release opens such a vault. Its undo text: "This cannot be undone. Restore a backup
taken before the first post-quantum key was made. An owner key reset in an older release would leave these
files and names behind." `dockvault.py update` names it as a reason a rollback is
refused, unless forced.

An older image started under the escape on such data opens none of the vault's files: it shows the vault
as held, and returns no server error, because it passes the NULL wraps through once the columns are
nullable (16.2). Its page refuses an upload ("You do not have a key"): it is served no version-2 wrap of
the current epoch. Its server does not: 0.40.0 takes an upload at the version-3-only epoch from a program
that brings a data key of its own, which no member's wrap opens. Its owner key reset can still write a
classical epoch, which section 13 reconciles.

### 16.4 The clean-up pass

The second transaction only sets values to NULL. The database keeps the old row versions in its table
pages, its statistics and its write-ahead log until they are rewritten, and a backup made by
`dockvault.py` copies the database files. So after the commit, outside that transaction, the server runs
a clean-up pass, at most once an hour for the deployment and one at a time (an advisory lock):

1. It checks the free disk space first.
2. It checks that no client backend (`backend_xid`, `backend_xmin`), prepared transaction or replication
   slot is older than the retirement: `VACUUM FULL` copies row versions that an older transaction could
   still see. The wait is bounded. If one stays open, the pass gives up for that round, the status says
   "not cleaned: a transaction has been open since <time>", and the next pass tries again. The pass never
   ends another session.
3. It runs `ANALYZE` on each cleaned table, and deletes the statistics rows of a table that is now empty:
   sampled column values are kept in `pg_statistic`.
4. It runs `VACUUM FULL` on the cleaned tables, one at a time with a `lock_timeout` of 2 seconds (a table
   that fails is tried at the next pass), and then on `pg_statistic`.
5. It runs `pg_switch_wal()`, then `CHECKPOINT`.
6. It runs rounds of a small write, `pg_switch_wal()` and `CHECKPOINT`. Recycled write-ahead log segments
   keep their old bytes until they are written again, and one round writes one. The number of rounds is
   the number of segments `pg_ls_waldir()` lists after the current one, plus one (where that cannot be
   read: `min_wal_size` divided by the segment size, plus one), until each of those segments is
   overwritten or gone. The rounds are spread out and capped; a pass that reaches the cap carries on at
   the next pass.
7. Where the database role may read the files, it searches the write-ahead log segments and the tables'
   files, `pg_statistic`'s included, each with its TOAST table (sampled wraps of statistics are stored
   there), for the exact bytes of each value set to NULL, which it holds in
   memory only while the pass runs; it says "checked" only if none is found. The values are never stored.
   After a restart between retirement and the pass, or where the files cannot be read, it says "rounds
   only".
8. It records the time last, and only if every step succeeded: "copies of the database files are clean
   from <time>", with "checked" or "rounds only".

The cleaned tables are `vault_member_keys`, `vault_member_index_keys` and `vaults`, with their TOAST
tables. `note_public_links`, `public_links` and `receivers` are cleaned too, once their links' tokens have
moved, with a date of their own.

Until the time is recorded, the vault, the administrators' page and `dockvault.py status` say "protected;
copies not clean yet: <reason>": waiting for open transfers; missing rights, naming the rights, or the
alternative of `.github/SECURITY.md` (a dump and restore onto a fresh volume); disk space; or a failed
`VACUUM FULL`. A warning follows after a day. If `archive_mode` is on, or a replication slot holds
write-ahead log, the status says that old segments live on elsewhere. The page says: "On a database of
your own, the clean-up may need rights that its administrator gives." No setting of the database is
changed.

The claim of section 1 covers a copy of the database files taken after the time recorded. A disk or
virtual machine snapshot, or an archive of the write-ahead log, taken around the time of retirement counts
as a copy from before it.
