# Cryptographic suite registry

Status: **in force**. `docs/crypto-suites.json` is read when the application starts and when the
browser loads its scripts. This document gives the rules both readers apply. Change this document
first, then the file and the readers.

## 1. What it is for

The vault uses several dozen cryptographic constructions: key wraps, content formats, sealed fields,
key derivations, proofs, keyed indexes, password hashes, session tokens. Until the registry existed,
only the key wraps had names, as the `wrapping_algorithm` labels of one module, and nothing listed the
rest in one place.

The registry gives every construction:

- an **id** and a **name** that are never reused and never change meaning;
- its **label**, where the vault writes one into the data the suite produces, so a stored object
  can be traced to the suite that made it;
- a **status**, which says whether this build writes it, only reads it, or neither;
- its **components** (which algorithms, from which standards) and its **params** (the salts, info
  strings, version bytes and work factors it uses, each exactly as the code writes it);
- the **source** files that implement it.

It also **reserves** ids and names for suites that no build implements yet: the hybrid ML-KEM-1024
and P-384 key type and its wraps, pure ML-KEM, HQC, post-quantum and classical signatures, the
next private-key envelope, sealed-secret and fingerprint formats, and the SHA-384 and SHA-512
successors of the zero-knowledge name index, the Standard-vault content format and key seals, the
stored password hash and the audit chain. Their names are fixed before any code depends on them, and
the readers refuse to treat a reserved suite as usable.

It also lists what the vault verifies but never makes: the algorithms a passkey may sign with and
those a single sign-on provider may sign its tokens with, each in a kind of its own, and the PKCE
method that ties the end of a sign-in to its start. A test holds each of those lists in the code to
the registry, whichever side moves (section 10).

And it lists the two that web push fixes for every browser, each in a kind of its own: how a notice is
encrypted to a browser's keys (`push-message`), and the vault's signature on each request to a push
service with the key it derives for it (`push-signature`).

The four of a call between browsers have a kind each too: half of the secret two browsers share, sealed to the
key the other made for that call (`call-half`), the secrets made of the halves (`call-secret`), the frames of
sound and picture (`call-frame`), and the number people compare aloud (`call-check`). The vault runs none of
them; the page does (`docs/design/calls.md`).

The registry is data. A suite of a kind that already exists is added by changing the file, not a
reader (section 9). A suite in use still needs its implementation: the registry describes what the
code does; it does not make the code do it.

What the registry is not:

- **Not configuration.** No setting selects another file, and nothing fetches the file at run time
  to decide what to accept. A registry chosen at run time would let whoever chose it decide what the
  vault reads. The copy shipped with the code is the authority.
- **Not a policy.** A status says what a build may do with a suite. A deployment setting that
  narrows the choice may come later; it can only be stricter than the registry, never looser.
- **Not a description of the transport protocols.** TLS groups and SSH key exchange methods are
  negotiated by their libraries. They get kinds and entries when the vault chooses or checks them.

## 2. Scope: what is a suite

A suite is a construction that protects stored or transmitted data, or proves who holds a key or a
secret, at the granularity at which it could be changed on its own: its own key derivation labels,
its own format, its own label. Two constructions that differ only in where they are called are one
suite; two that derive their keys under different labels are two.

Not suites: random number generation, an unkeyed hash used only to name or cache something (a
schema fingerprint, a response cache tag), and the encodings around a suite (base64, PEM).

## 3. The file

UTF-8, at most 1 MiB, one JSON object:

| Field | Meaning |
|---|---|
| `schema_version` | `1`. A reader refuses any other value. |
| `about` | One paragraph for a person reading the file. |
| `kinds` | The kinds of suite, each declared once. |
| `suites` | The suites, in the order of their ids. |
| `wrap_order` | The wrap levels, lowest first (section 3.3). |

A reader refuses: an unknown field at any level, a missing field, a key given twice in one object
(JSON parsers otherwise keep the last one without a word), `NaN` and `Infinity`, and a file over the
size limit.

### 3.1 Kinds

| Field | Meaning |
|---|---|
| `name` | Lowercase words joined by hyphens. |
| `single_writer` | `true` when a build writes at most one suite of this kind; a reader refuses two `preferred` suites of such a kind. |
| `summary` | What a suite of this kind protects. |

A kind with many writers (for example `field-seal`, where notes, chats and compliance text are each
sealed by a suite of their own) sets `single_writer` to `false`.

### 3.2 Suites

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | `0x` and four lowercase hex digits, `0x0001` to `0xfffe` (section 4). |
| `name` | yes | `dv-` and lowercase words joined by hyphens, at most 64 characters (section 4). |
| `kind` | yes | A declared kind. |
| `status` | yes | See section 5. |
| `summary` | yes | What the suite is, in a sentence or two. |
| `components` | yes | A non-empty list of `{role, alg, spec}`: `role` is a lowercase word (`kem`, `kdf`, `aead`, `key-wrap`, `mac`, `hash`, `password-hash`, `signature`), `alg` names the algorithm, `spec` (optional) the standard. |
| `label` | no | The text the vault writes into the suite's data to name it (section 6). |
| `label_field` | with `label` | Where that text is written. |
| `key_suite` | no | For a wrap or a proof: the name of the `key` suite the recipient or prover holds. |
| `body` | for a wrap in use that names a `key_suite` | How the wrap is sealed to the recipient's key: `hpke` is one HPKE seal (RFC 9180), in base mode, or with a pre-shared key for the wraps a note's owner makes for themselves; `kem-dem` is a key encapsulation followed by the vault's own key derivation and cipher. It picks the code that seals and opens the suite's wraps. Every wrap of the version-1 and version-2 families is `kem-dem`. A body of `hpke` also holds the params of `docs/design/vault-zk-hybrid-wrap-v3.md` section 12, and both readers refuse a registry that leaves one out. The half of a call's secret is sealed the same way and says `hpke` too. |
| `params` | no | Labels and numbers the construction uses (section 7). |
| `source` | not when reserved | Repository paths of the files that implement it (section 7). |

### 3.3 Wrap levels

`wrap_order` ranks the suites that wrap a key to a recipient's key, as levels from the lowest to the
highest. A setting that names a floor or a preferred wrap names a level, and a level ranks above every
level before it in the list; the order is the list's, never the names'.

| Field | Meaning |
|---|---|
| `name` | Lowercase words joined by hyphens, each name once. |
| `post_quantum` | `true` when every wrap of the level holds against a quantum computer. |
| `summary` | What the level is, in a sentence. |
| `suites` | A non-empty list of suite names, each a wrap (a suite of a `wrap-` kind) that names a `key_suite`, each ranked in one level only. |

Every wrap that names a `key_suite`, in use or reserved, is ranked in one level. The shipped levels
are `p384-v1` (version-1 wraps, read and never written), `p384-v2` (the wraps this build writes for a vault),
`note-p384-v4` (those it writes for a note), `note-copy-p384-v4` (a copy of a note for somebody else, read and not yet
written), `mlkem1024-p384-v3` (a vault's hybrid wraps, read and not yet written)
and `note-mlkem1024-p384-v4` (a note's). A new level is added where it ranks. The settings of the crypto policy name
the levels of a vault's keys alone (section 8).

## 4. Ids and names

- **Never reused, never changed.** An id and a name, once shipped, keep their meaning. An entry is
  never removed: a suite no build writes any more stays, with its status changed. A test pins every
  shipped entry's id, name, kind and label, and every suite in use's key type, components and params
  (section 10).
- **Ids** are grouped by kind for reading: `0x01xx` key types, `0x02xx` wraps, `0x03xx` content,
  `0x04xx` names, `0x05xx` envelopes, `0x06xx` password hashes, `0x07xx` proofs, key checks,
  fingerprints and the PKCE method, `0x08xx` server seals, `0x09xx` keyed hashes and digests, `0x0axx`
  session tokens and one-time codes, `0x0bxx` the audit chain and local tags, `0x0cxx` signatures,
  those the vault only verifies included. The suites of a call stand with what they are like: the sealed half
  and the secrets under `0x02dx`, the frames under `0x034x`, the check by voice beside the fingerprints
  (`0x0724`). The grouping carries no meaning and no reader relies on
  it. `0x0000` and `0xffff` are never ids.
- **Names** are ASCII and lowercase. **No name is a prefix or a suffix of another**, so a search for
  one name never finds another. That is why the first-generation team private-key wrap is
  `dv-wrap-teampriv-p384-gcm-v1` and not `dv-wrap-teampriv-p384-gcm`, which would be a prefix of the
  version-2 name.
- A name ending in **`-family`** holds a family whose parameter set is not chosen (HQC, SLH-DSA,
  FN-DSA). A usable member of the family gets an entry of its own that names its parameter set; the
  family entry stays reserved.

## 5. Statuses

| Status | Read | Written |
|---|---|---|
| `preferred` | yes | by default. At most one per single-writer kind. |
| `allowed` | yes | where a setting or a source switch selects it (for example `HS512` session tokens, or the version-1 envelope whose writer is a source constant that is off). |
| `legacy-read-only` | yes | never by this build. |
| `deprecated` | yes | only where a setting still selects it; nothing chooses it by default. |
| `disabled` | yes, for recovery | never. A stored object is never made unreadable by a status (section 9). |
| `experimental` | behind an opt-in | behind an opt-in. The web app offers none, and refuses such a suite. |
| `reserved` | no | no. |

A reserved suite has no label, no params, no body and no source: nothing implements it, and its design
fixes those when it is written. A suite in use names its source. A suite in use cannot name a reserved
`key_suite`: a wrap to a key type nobody can hold is not a wrap.

For a kind the vault only verifies (`passkey-signature`, `oidc-signature`), "written" reads "offered
or accepted": a `preferred` suite is offered and accepted by default, and a setting may narrow the
list (the passkey algorithm setting does); an `allowed` one would be accepted only where a setting
selects it.

## 6. Labels

A label is the text that names a suite in the data it produces, stored or handed to a client and
read back: the `wrapping_algorithm` column of a member key wrap, a prefix such as `zk2:` on a sealed
name, the `alg` of a session token's header, the PHC prefix of a password hash, the `kdf` field of a
version-1 envelope.

- A label is printable ASCII with no surrounding space, at most 50 characters (the narrowest column a
  label is written to is `String(50)`).
- **A label names one suite in the whole registry**, not only within a kind: the two member-key wrap
  kinds share one column, and the name-index wraps use the same vocabulary in another.
- A label a build does not know stays visible. `key_wrap_algorithms.classify()` answers `None` for
  it, and a query over a kind's labels never sweeps it up.
- **A name a protocol gives an algorithm is not a label.** A passkey names its algorithm by a COSE
  number, a provider's token by a JOSE `alg`; the vault reads them and writes neither, and one name
  can mean the same algorithm in two protocols (`ES256` is both). The suite records the name as a
  param (`cose_name`, `jose_alg`), and a test holds the code's lists to those params. The PKCE method
  `S256` is a label: the vault writes it into the authorization request it sends a provider.
- A label may be the only place a suite's name lives. Since the key wrap labels became a view of
  the registry (section 8), the strings `ECDH-P384-AES-GCM-DIRECT-V2` and the others are written
  nowhere else in the source.

## 7. Params and sources

`params` records the labels and numbers a construction uses: HKDF salts and info strings, associated
data prefixes, magic bytes, version and purpose bytes, lengths, iteration counts. Each string is
written exactly as the code writes it, including a trailing NUL where the code has one. Keys are
lowercase words; values are non-empty strings or whole numbers.

`source` lists the files that implement the suite. A test reads the string literals of those files
(comments and docstrings left out) and fails when a string param is not among them, so the registry
cannot go on describing a derivation label the code no longer uses. Whole numbers are not checked
against the code that way. That check alone would also let a string param move to another string
the same file writes, such as one wrap's info string to another wrap's. So every param of a suite in
use, whole numbers included, is also pinned to the value it shipped with (section 9), and a change to
any of them fails a test.

The `DVZ2` magic of the version-2 zero-knowledge family is built from bytes rather than written as a
string, so those entries record its version and purpose bytes and say "DVZ2 header" in the summary;
`docs/design/vault-zk-envelope-v2.md` defines the header.

## 8. Readers and views

**`app/core/crypto_suites.py`** reads the file when it is imported. A file that breaks any rule raises
`RegistryError`, and the import stops: there is no partial registry and no repaired one. JSON that
Python's reader stops on with an error of its own (nesting too deep, a number of more digits than it
converts) is also a `RegistryError`. Its path is
fixed relative to the module (`docs/crypto-suites.json` beside `app/`, in a checkout and in the
image); no setting changes it. It imports only the standard library. It offers exact lookups (`by_id`,
`by_name`, `by_label`), `of_kind`, `preferred`, `labels`, the wrap levels (`wrap_order`,
`wrap_level`, `wrap_position`, `wrap_level_of`) and a `canonical()` form of the whole view.

**`static/js/crypto_suites.js`** is the browser's reader. The browser cannot be trusted to read a file
the server hands it at run time, so the script carries a copy of the file between two marker lines,
byte for byte, and checks it as the script loads; a copy that breaks a rule throws, and `CryptoSuites`
is never defined. Its messages are the Python reader's, word for word, and both quote values as JSON
writes them. JavaScript cannot tell `1.0` from `1`, so a whole number written with a decimal point
is refused only by the Python reader; that reader runs when the application starts and in the tests,
before any copy reaches a browser.

**Views.** `app/core/key_wrap_algorithms.py` is a view of the registry:

- the labels it accepts for direct, team-private and name-index wraps are every label of the kinds
  `wrap-direct`, `wrap-teampriv` and `wrap-index`;
- the label it writes for each is the label of that kind's one `preferred` suite, and the module
  refuses to load if a kind has none or no label;
- the named generation constants (`DIRECT_DEK_ALGO_V1` and the others) are looked up by suite name.

Its behaviour is unchanged by being a view: the same constants, the same sets, the same answers from
`classify()`, pinned by a test that lists them literally.

**Providers.** On the server, a suite's algorithms are implemented by the providers in
`app/core/crypto_providers/`, chosen by the suite's components and, for a wrap, its `body`;
`docs/design/vault-crypto-providers.md` describes them. Apart from the registry, its readers and
views, only the providers write a suite's name.

**Stores.** `app/core/crypto_stores.py` lists, as data, every column that holds a wrapped key or a key
envelope, with the registry kinds it holds and how it tells its suite: by a label beside the value, by
the value's own header (its version and purpose bytes, or its version member), or by a suite id beside the
value (the registry id as an integer, `key_wraps.wrap_suite_id`). Code that must reach
every stored wrap, such as a count by suite, reads that list instead of knowing the tables. Columns
that look like stores and are not, such as sealed secrets and sealed text, are listed beside it with
the kind of what they hold.

**Policy.** `app/core/crypto_policy.py` holds the deployment's crypto policy: ten settings (`CRYPTO_ALLOWED_SUITES`, `CRYPTO_PREFERRED_WRAP_SUITE`, `CRYPTO_MIN_WRAP_SUITE`,
`CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS`, `CRYPTO_REWRAP`, `CRYPTO_REQUIRED_KEY_SUITES`,
`CRYPTO_ENVELOPE_KDF_COST`, `CRYPTO_PQ_EXPERIMENTAL`, `CRYPTO_PQ_VAULT_OPT_IN`, `CRYPTO_PROFILE`),
registered with the settings registry at level advanced. An administrator may raise two of them in the panel
(`CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS` and `CRYPTO_ENVELOPE_KDF_COST`): the `.env` value is their floor, a lock
keeps the panel from them, and a change asks for the fixed step-up `admin.crypto_policy.write` (the password
every time, plus the second factor when one is enrolled). `.env` alone sets the others, whose values the
registry's floor cannot rank. Each rule reads the registry: a suite list
names suites of the registry that this release may write (or `default`, all of them: `preferred` and `allowed`
ones, less those it only reads, such as the hybrid wraps),
a wrap setting names a level of `wrap_order` that is a vault's (the levels of notes are no
answer to it, and none of them counts when the policy asks whether a post-quantum level can be used), and the work factor is at least the `iterations` of the
preferred `envelope-kdf` suite. A value that breaks a rule stops the start, naming the `.env` line, with one
exception while nothing reads the policy: a value that is well formed but only stops matching this build's registry
(a list that leaves out a suite the vault writes or names one it may not write, a wrap level holding such a suite, a
work factor below the floor) is warned about at the start, and refused once the policy takes effect. The
defaults are what the vault writes today, and the values that would change a writer (a re-wrap job,
post-quantum wraps for new vaults, a second key type, the post-quantum switch) are refused until the
code that does it ships. In this release nothing reads the policy to choose what to write: it is
checked and reported only (`crypto_policy.current()`, `crypto_policy.report()`). Calls are the exception. They are
encrypted with the preferred suite of each of the four kinds of a call and the hybrid key type one of them seals to
(`crypto_policy.call_suites()`), and there is nothing weaker to go on with: a list that leaves one of them out turns
calls off. Starting, answering and joining are refused with a sentence, the page offers no call, and the start's
log names what the list leaves out.

**Inventory.** `app/core/crypto_inventory.py` counts the stored keys of every store of
`app/core/crypto_stores.py` by the suite that wrote them: a label store by a GROUP BY on its label, a suite-id
store by a GROUP BY on its id, a header store by a GROUP BY on its value's first characters (its version and
purpose bytes), and a JSON value (a seal's metadata, the team-key object, a private-key envelope) in bounded
batches, every statement under a statement timeout. Each suite of a store's kinds is listed, with 0 when
nothing holds it, so a new suite is counted with no change to the code; a value no suite of the store's kinds
names is counted as `unknown`. It adds the providers in use with their libraries and versions, and any dropped
for a failed self-test. It reads only, and says counts and names, never a value, a label read from a row or an
identifier. The host tool asks for it: `python -m app.core.host_operator crypto-inventory` (JSON, with
`schema_version`), shown by `dockvault.py crypto inventory` (text) and `--json`.

**Profile.** From the counts, the inventory says per kind, and over all of it, whether the crypto profile in force
(`CRYPTO_PROFILE`, read through the settings registry) accepts the suites in use. `default` accepts a suite whose
status still lets it be read or written; `cnsa2` accepts a suite every component of which is a CNSA 2.0 algorithm
(`crypto_inventory.CNSA` says where each component algorithm stands: CNSA 2.0, CNSA 1.0 only, or outside). A
suite the profile does not accept is named with its count; a suite with a component no rule covers, or any value
counted as unknown, makes the verdict "cannot tell", never "meets". It states where each algorithm in use stands,
use by use, judges only the stored keys counted (not transport, the second factor or the browser's code), and
says the software has not been validated or approved for national-security systems. Nothing else in the product
names CNSA but the profile setting's own label and help, and nothing claims the product as a whole meets it; a test
holds both. The profile is added as `profile` (the answer's other members unchanged) and as lines after the
existing text.

## 9. Changing the registry

**Adding a suite** of an existing kind touches: the registry file, the copy inside
`static/js/crypto_suites.js`, the pin lists of the drift test (a suite in use is pinned in `PINNED`
and `IN_USE`, a reserved one in `PINNED` and `RESERVED_ALGS`), and the code that implements the
suite, if it is not reserved. Neither reader changes, and no view changes: a test adds a suite to a copy of
the registry and shows both readers and the key-wrap view take it with no code edit.

**Adding a wrap level** is an entry in `wrap_order`, placed where it ranks, and its line in the drift
test's `WRAP_ORDER`. A shipped level keeps its place and its suites. A suite of a new kind that wraps a vault's key
joins the level of its construction and key type, after those there. Suites that wrap something else have levels of
their own, as those of notes do: a level holds what is written together, so that "every suite of it is written" stays
a question about one thing.

**Adding a kind** is a line in `kinds`. A view that serves the kind is code. A kind that protects a
key, and any new column that stores one, also needs its entry in `app/core/crypto_stores.py`.

**The purposes of the `DVZ2` family.** A payload that begins with `DVZ2` says in its sixth byte what it is for. This is the
one list of those bytes. A number has one meaning in every version and is never given again; a new one takes the next
free line here and comes with a new version of its header (`vault-client-crypto-errors-v1.md`, the amendment of
2026-11-25). The numbers `0x0a` to `0x13` are given out by the second list, in any order, and stay in version 4: a
reader states the kind it expects, so a release without that kind has no place it would read one of them from.
`tests/test_crypto_suites_drift.py` holds the list to the registry. A number of the second list is held: nothing writes
it, no suite has it and there are no vectors for it, so a reader that meets one refuses it.

| Purpose | Kind | Versions |
|---|---|---|
| `0x01` | `wrap-direct` | 2, 3 |
| `0x02` | `wrap-team` | 2, 3 |
| `0x03` | `wrap-teampriv` | 2, 3 |
| `0x04` | `content-zk` | 2 |
| `0x05` | `wrap-index` | 2, 3 |
| `0x06` | `wrap-linktoken` | 2, 3 |
| `0x07` | `wrap-proofkey` | 2 |
| `0x08` | `wrap-note` | 4 |
| `0x09` | `wrap-notelink` | 4 |
| `0x0f` | `wrap-notecopy` | 4 |

| Held | For | Subject, recipient and number | Text it opens |
|---|---|---|---|
| `0x0a` | An event of a calendar. | the event; a person invited to it, or its organiser; the event's revision | `DVC1` |
| `0x0b` | An answer to an invitation. | the event; the organiser, and in a second wrap the person who answered; the count of that person's answers | `DVA1` |
| `0x0c` | A person's own calendar: the names of their kinds of event, and which event has which. | the person; the person; the revision | `DVB1` |
| `0x0d` | A copy of a key for the vault itself. | | |
| `0x0e` | A copy of a key for a key the organisation holds outside the vault. | | |
| `0x10` | A share of a key that is released in a compliance case. | | |
| `0x11` | Who is in an event, and for which key each of them was wrapped, for its organiser alone. | the event; its organiser; the list's own number | `DVR1` |
| `0x12` | The key of a public link to a file of a zero-knowledge vault, for whoever made the link. | the copy the link opens; its maker; 1 | `DVF1` |
| `0x13` | The key of a copy of a file sent to a person. | the copy; that person; the copy's revision | `DVF1` |

What holds for all of them when they are built:

- Each is a wrap of version 4 as `vault-note-encryption-v1.md` section 4 defines it: bound to the text it opens and to
  the sender's key, with the sender's own secret in it. `0x0d` and `0x0e` serve every feature, so their context holds
  the type of the subject too.
- A wrap made later for a text somebody else can also open, such as one for a person added to an event, is made over
  the text its writer has opened, never over a hash the server gives (section 4.4 of that document).
- A wrap says who sealed it only to whoever cannot make it: a holder of the recipient's key can make one in anybody's
  name. The keys of `0x0d`, `0x0e` and `0x10` are held by several, so among those a wrap is no proof of who made it.
- **Only the P-384 form is defined for them.** A hybrid wrap to somebody else has no proof of who sealed it yet, so
  there is none, and no reader accepts one. `0x0c`, `0x12`, and the second wrap of `0x0b`, are a person's wraps for
  themselves: for those three the hybrid form of a note's own wrap would work, and is a suite of its own when it is needed.
- The first four bytes of a text's block are the feature's own, with 28 zero bytes after them, and no reader opens a
  text without them: this is what keeps a text from having two meanings under two keys. The same holds for every later
  layout, and for any feature that is not in this table. The byte after those says
  who holds a copy of the key: 0 means that nobody but the people themselves has a copy. A page that finds anything else
  is too old for this item: it does not write over it, and it says that a newer version wrote it.
- `0x0d` and `0x0e` are never made for a text whose byte says 0. It takes a new text with another byte, under a new
  key.
- A server that keeps a copy can hide it, and cannot make one.

**Changing a status** is a change to the file, held to the same bar as any release change, and it
follows the order that keeps stored data readable: a reader ships one release before any writer can
be switched on, a writer flag is a deployment decision, and no status makes a stored object
unreadable. A suite that must stop being written becomes `deprecated` or `disabled`; it is never
removed.

**Never changed:** an id, a name, a kind, a label once written; the params, the key type, the body and
the role and algorithm of each component of a suite in use; and the algorithms of a reserved suite's
components. A suite that needs any of those to differ is a new suite with a new id and name. A suite
in use never goes back to `reserved`, which would leave its stored objects with no reader. A suite's
summary and its components' specs may still be made more exact.

## 10. Tests

| Test | What it holds |
|---|---|
| `tests/test_crypto_suites.py` | The Python reader loads the shipped file, refuses a file that breaks any one rule, with a message that names the rule, refuses JSON with a repeated key, a non-number, bad bytes or an oversized file, and stops the import of a copy of the module given a broken file. |
| `tests/test_crypto_suites_js.py` | The browser reader refuses the same broken files with the same messages, stops loading when its copy is broken, and hands out a view nothing can change. |
| `tests/test_crypto_suites_drift.py` | The browser's copy is the file byte for byte; the two readers' views are equal and are the file; `key_wrap_algorithms` knows exactly the registry's wrap labels; every string param is in a source the suite names; every shipped entry is pinned and unchanged; every suite in use has its key type, components and params pinned and unchanged, and stays in use; every wrap in use to a key, and nothing else, names a body, pinned and unchanged; every reserved entry's algorithms are pinned and unchanged; both readers rank the wrap levels in the file's order, the shipped levels keep their order and suites, every wrap to a key is ranked once, and the level written holds exactly the preferred wraps. |
| `tests/test_key_wrap_algorithms_registry_view.py` | Every constant and set of `key_wrap_algorithms`, and `classify()` over every label and a set of unknown values, pinned to the values the module had before it became a view. |
| `tests/test_crypto_suites_sign_in.py` | The passkey algorithms of the settings, the service, the routes and the configuration default, the algorithms a provider may sign its tokens with, and the PKCE method the vault sends and checks are each exactly the registry's, whichever side moves; each suite's RSA key floor is the code's; a key of each listed passkey algorithm is registered and signs in. |
| `tests/test_crypto_suites_new_entry.py` | A suite added to a copy of the registry, and a new kind, reach both readers and the key-wrap view with no code edit: a wrap of each of the three kinds the view serves is accepted as that kind and no other, and moving a kind's writer to it moves that kind's written label alone; a second writer for a kind is refused; a new wrap level reaches both readers in its place; the inventory counts a new wrap under its name and an unknown label as unknown. |
| `tests/test_crypto_policy.py` | Each setting of the crypto policy is registered, set only in `.env`, and by default what the vault writes today; each value a rule refuses stops the start naming its line; a suite, a key type and a wrap level added to a copy of the registry are taken with no change to the policy; nothing imports the policy; the settings are in `config.py`, `.env.example` and `dockvault.py`, which writes, keeps and reports them. |
| `tests/test_crypto_policy_panel.py` | A change in the panel asks for `admin.crypto_policy.write` through the route's real guard: refused without a receipt, with one for another action or another session, and from a temporary credential; taken once with the right one, with its audit row; never below the `.env` floor; refused while locked or set only by `.env`; the boot contract refuses an unguarded key. |
| `tests/test_crypto_inventory.py` | Every store seeded in SQLite is counted by suite and kind, the unknown counted and never dropped, in batches that cross their bound; a suite added to the registry is counted under its name; the answer's shape is pinned and holds no stored value, label or identifier; a dropped provider is shown; the statement timeout on PostgreSQL, the time bound, the host action before the web app, and the host tool's text cleaned for the terminal; an image without the action is told to update. The profile: `default` met, `cnsa2` not met by the classical suites in use and each named with its count, each family judged by where its algorithm stands, a new suite judged with no code change, an unknown value making it "cannot tell", the counts and the text before it unchanged, and CNSA named nowhere else in the product. |
| `tests/test_crypto_stores.py` | Every model column a rule marks by its name as one that may hold wrapped material is a store in `crypto_stores`, a store's label column, or named as not a store; every kind named is a registry kind, and every kind that protects a key has a store; every label the code writes into a store is a registry label of one of its kinds; each header store's purpose byte is its kind's, and the server checks that byte where it checks one. |
