# Crypto providers on the server

Status: **in force**. `app/core/crypto_providers/` is loaded when the application starts. This document
gives what a provider offers, how one is chosen for a suite, how it checks itself and how a second one
checks it. The suites themselves are in the registry, whose rules are in
`docs/design/vault-crypto-suite-registry.md`. Section 12 gives the browser's providers.

## 1. What it is for

A registry suite (`docs/crypto-suites.json`) names algorithms; a provider implements them over one
library. Code that uses a suite asks the providers for it and calls what comes back, so:

- the library behind a suite can change without the code that uses the suite changing;
- a provider is checked against published known answers before anything uses it, and one that gives a
  wrong answer is not used;
- a second implementation can run beside the first and compare every answer it can compare.

The providers implement P-384 ECDH, HKDF-SHA256, HMAC-SHA256 and AES-256-GCM over pyca's `cryptography`,
the way the server calls them today. Nothing a provider writes or accepts differs from what the code wrote
and accepted before it went through a provider. Section 9 says which server code goes through them.

## 2. What a provider offers

`interfaces.py` fixes the methods. Keys cross the interface as bytes, in the forms both runtimes export:
a public key in the suite's public encoding (for P-384 the 97-byte uncompressed point, and no other
form: a compressed point is refused as not a key), a secret key as PKCS#8 DER. PEM is what the
protocols carry, and the `*_pem` methods convert it.

- `KemProvider`, for `key` suites: `suites`, `keygen`, `encapsulate` (it returns the KEM output, then
  the shared secret, whatever order a library uses), `decapsulate`, `kem_output_length`,
  `check_public`, `public_from_pem`, `public_to_pem`, `secret_from_pem`, `secret_to_pem`.
- `WrapProvider`, for the wrap suites of one registry `body`: `suites`,
  `seal(suite, recipient_public, info, aad, plaintext)`, `open(suite, recipient_secret, info, aad, body)`.
- `KdfProvider`, for a suite's `kdf` component: `algorithms`, `derive`.
- `MacProvider`, for a suite's `mac` component: `algorithms`, `compute`.
- `AeadProvider`, for a suite's `aead` component: `algorithms`, `seal`, `open`.
- `SignatureProvider` and `PasswordHashProvider`: the interface only. No server code signs, verifies or
  hashes a password through a provider yet.

Every provider also has `name`, `library()` (the library and its version) and `self_test()`.

ECDH is a KEM here: the KEM output is the sender's one-time public point, and the shared secret is the
x-coordinate the exchange yields. A wrap provider seals to a recipient's key whatever the registry
`body` of its suite is:

- `kem-dem` (`kem_dem.py`): a KEM, then HKDF under the suite's `hkdf_salt` and the caller's `info`, then
  an AEAD with the caller's associated data. Its output is the KEM output, the 12-byte nonce, then
  ciphertext and tag. It implements a wrap suite whose components are exactly a KEM, a KDF and an AEAD
  its parts implement and whose params name an `hkdf_salt`; that is every version-2 wrap. The wraps of
  notes (version 4) take a second secret, the owner's own, and no provider here has them: only the
  browser that holds the private key makes or opens one. The first-generation wraps (AES key wrap, or no salt) are not that construction and are refused.
- `hpke`: one HPKE base-mode seal (RFC 9180), where `aad` must be empty and the binding goes into
  `info`. No build has one yet; a test seals and opens through the same interface with a test-only HPKE
  provider, so the interface does not change when one is added.

`seed` (to `keygen`) and `entropy` (to `encapsulate` and to a wrap's `seal`) fix what is otherwise
random. They exist for known-answer tests: they are keyword-only, `None` by default, and section 7 says
who may pass them.

## 3. Errors

Not about the caller's input (`ProviderError`, an `Exception` and not a `ValueError`):

- `UnsupportedSuite`: no provider that passed its self-test implements the suite or algorithm, or the
  suite is reserved. Refused, never done some other way.
- `SelfTestFailed`: a provider gave a wrong answer to one of its known answers.
- `ProviderMismatch`: two providers gave different answers. Neither is used.
- `KeyAlgorithmUnsupported`: the library does not know the key's algorithm or curve at all.
- `OpenFailed`: a ciphertext or a wrap did not authenticate. Nothing of its plaintext is returned.

Refusing the caller's key material (`KeyRefused`, a `ValueError`):

- `NotAKey`: the bytes are not a key in the expected encoding.
- `OtherKeyType`: a key of another type; `elliptic_curve` says whether it is an elliptic-curve key on
  another curve.

Refusals of the caller's key material are `ValueError`s, as the library's own are, so code that
already handles a library's refusal handles a provider's. The others are not: they are about the
providers, not the input.

## 4. Choosing a provider

`provider_set.py` holds, for each family (KEM, wrap, KDF, MAC, AEAD), an ordered list of providers.
For a suite, the first provider left in the list that implements it is the **primary**, and the next
one, if there is one, the **shadow**:

- `kem_for(suite)` takes a `key` suite, or the key type a wrap or proof suite names in `key_suite`;
- `wrap_for(suite)` takes a provider whose `body` is the suite's `body` and that implements the suite;
  a provider of another body is never chosen, even one that claims the suite;
- `kdf_for`, `mac_for` and `aead_for` take the algorithm of the suite's one component of that role.

A reserved suite is refused: nothing implements it. What comes back is bound to the suite or algorithm
and takes the provider method's arguments less that one.

**Direction.** Every operation either writes (makes something new under the suite) or reads. The writes are:
`keygen` and `encapsulate` of a KEM, `seal` of a wrap, and `seal` of an AEAD; everything else reads. A write is
refused with `UnsupportedSuite`, before any provider runs, when the suite asked for, or for a KEM the key suite
it resolves to, has a status under which this build writes nothing: `legacy-read-only` or `disabled` (the
registry's section 5). Reading under those suites goes on as before: a stored object is never made unreadable by
a status. What comes back from `aead_for`, `kdf_for` and `mac_for` keeps the suite it was asked for, so the
same algorithm is written under one suite and only read under another.

`PROVIDERS` in `app/core/crypto_providers/__init__.py` is the set this build uses: one pyca provider in
each family and no shadow.

## 5. Self-tests

Every provider checks itself when the set is built, which is when the package is imported: at
application start. `known_answers.py` holds the values, each with its source:

- P-384 ECDH: NIST CAVP, ECC CDH primitive test vectors, P-384, COUNT = 0 (key derivation from the
  scalar, then the shared secret), plus a fresh pair that must agree with itself and a point off the
  curve that must be refused;
- HKDF-SHA256: RFC 5869, Test Case 1;
- HMAC-SHA256: RFC 4231, Test Case 2;
- AES-256-GCM: Test Cases 14 and 16 of the GCM specification (16 binds associated data), plus a flipped tag
  and changed associated data that must each be refused;
- the kem-dem wrap: the frozen version-2 direct wrap of `tests/fixtures/crypto/direct-wrap-v2/`, opened
  from its stored form, then a fresh seal that must open, and a flipped tag and other `info` that must
  not.

Each published set is also a vector file of `tests/fixtures/crypto/kat/`, named
`<algorithm>-<source>.json`: the registry component it is for, its source and the date it was read,
and the SHA-256 of its canonical case list; the directory's `manifest.json` pins each file's bytes.
The values in `known_answers.py` and the browser's (section 12) must be the files' cases; a test holds
both, and fails on an answer either side adds that no file has.

A provider that gives a wrong answer, or raises, is dropped, and from then on a suite or algorithm only
it implemented is refused with `UnsupportedSuite`: the code that needs it fails closed and never falls
back to something else. The server says at start which libraries passed, and names any provider it
dropped:

```
[OK] Crypto providers passed their known-answer self-tests: pyca/cryptography 51.0.1
```

## 6. A second provider checks the first

With a shadow, the set's `cross_check` says how often the shadow checks the primary: `always` (the
default), `sample` (each operation with a chance of one in `sample_every`, drawn from the operating system's
random source, so a caller who counts operations cannot place one between two checks) or `off`. A check runs
the operation on both and needs the same answer, or the same refusal from both: two refusals of different
kinds (one provider says the ciphertext does not open, the other that the key is not a key) are a
disagreement, not an agreement:

- decapsulating, opening a wrap or a ciphertext, deriving a key, computing a MAC, reading or writing a
  key: both run, and the answers must be equal;
- encapsulating to a public key, or making a key pair: both must accept the public key. The
  encapsulation itself runs on the primary alone, so **an encapsulation to someone else is checked by
  one implementation only**: the randomness is fresh, so the two answers could not be compared;
- sealing a wrap to one's own key (the caller passes `own_secret`): the shadow must open what the
  primary sealed.

A disagreement raises `ProviderMismatch` and counts it, and the set's `on_mismatch` is told the
operation, the suite, the two providers and the count; never a key, a secret, a plaintext or either
answer. By default that is an error line in the log. A report that fails does not hide the mismatch.

No build has a shadow yet. A test adds a second pyca provider in each family and shows every check
above stopping an operation that one of them answers differently.

## 7. The known-answer hooks

`seed` and `entropy` would make a key or a wrap predictable, so:

- no server code outside `app/core/crypto_providers/` passes either;
- inside it, a call passes one only when it hands on its own caller's `seed` or `entropy` (sliced, or
  `None`), or inside a `self_test`;
- every method that takes one takes it by keyword, with no value by default.

`tests/test_crypto_provider_guards.py` reads the source and holds all three.

## 8. The server opens no wrap

The server holds no one's private key and never opens or seals a wrap to a person's key: that happens
in the browser and in the desktop app. The kem-dem provider is a reference implementation of the
version-2 wrap format, which its known answer and the tests check against every frozen wrap, and the
shape a later wrap provider fits. No server module asks for a wrap provider, and a test fails if one
does.

**One seal to a person's key** (amended 2026-12-22, for the release that registers hybrid keys). A hybrid
key cannot sign, so the proof that a person holds one is that they open a seal to it: the server seals a
fresh 32-byte challenge of its own to the submitted public key, and the person's browser answers with a
MAC keyed by what it opened (`docs/design/vault-zk-hybrid-wrap-v3.md`, section 5.4). That is the only seal
the server makes to a person's key. It seals a random challenge it drew itself, never a key, a wrap or
anything a person stored; it opens nothing; and the challenge is kept sealed under the server's own key
until it is answered once. It goes through a provider of its own, named for that use, and the test that
no server module asks for a wrap provider stays as it is.

## 9. What goes through the providers

The three proofs of possession the server checks go through the providers, each for its own suite,
which `app/core/crypto_providers/uses.py` names:

- registering a public key (`app/services/ecc_pop.py`, `dv-proof-registration-v1`);
- replacing the stored private-key envelope (`app/services/ecc_update_pop.py`, `dv-proof-key-update-v1`);
- a change to a zero-knowledge vault's keys (`app/services/zk_key_proof.py`, `dv-proof-key-change-v1`).

Each makes its one-time key pair, reads the public key it is given, runs the key exchange, derives the
MAC key and computes the MAC through the providers, and imports no crypto library itself. Each keeps
its own refusals of a key, with their messages, in the order it made them before. The transcripts
are still SHA-256 from Python's standard library, and the comparison of two MACs is still
`hmac.compare_digest`: neither is a suite component a provider implements.

A sealed secret of the AES-256-GCM format (`dv-sealed-secret-aes256gcm-v1`,
`docs/design/vault-sealed-secret-v1.md`) is opened through the providers' AEAD for that suite, which
`uses.py` names. Its key is still derived with HKDF from the library directly: the suite lists no `kdf`
component, and records the derivation in its params.

The rest of the server's cryptography does not go through a provider yet, although the registry
names most of it: server-side content encryption and upload staging, field seals, Fernet sealed
secrets, the vault-key and configuration seals, keyed hashes, digests, session tokens, password hashing,
one-time codes, and the signatures checked for passkeys and single sign-on. Each of those still calls
its library directly. Moving one is a change of its own, held to frozen outputs of that code the way
`tests/test_server_proof_outputs.py` holds the proofs.

A provider that fails its self-test at start does not stop the server: each proof that needs it
refuses when it runs, with `UnsupportedSuite`, which the proof's check turns into a refusal.

## 10. Adding an algorithm or a suite

A suite of an existing kind whose algorithms a provider already implements needs no provider change:
it is chosen by its components and, for a wrap, its body. A new algorithm is a new provider, or a new
entry in an existing provider's table, with its published known answer in `known_answers.py`, the
same answer as a vector file of `tests/fixtures/crypto/kat/` (section 5), and its self-test. No suite
name is written outside the registry, its readers and views, and this package; a test fails if one is.

A suite in use needs a vector for each thing a provider would run for it: each component's algorithm,
each algorithm a browser use runs for it unlisted, and, for a wrap a provider seals, a frozen wrap. A
component that names no algorithm (section 12) is not one: the suite it names has vectors of its own. The
conformance test (section 11) then runs every provider on it with no change to the test. A suite that
lacks one fails that test until it gets one, or until it is in the test's owed list with what it lacks
and why; a suite on the list that lacks nothing fails until it is taken off.

## 11. Tests

- `tests/test_crypto_providers.py`: every known answer is recomputed without the providers; the
  providers this build uses pass; a provider that answers any of its known answers wrongly fails its
  self-test, is dropped, and what only it implements is refused; the start-up line; the KEM reads,
  writes and refuses keys, each wrong key with its own error; the kem-dem wrap writes and reads every
  frozen version-2 wrap byte for byte and refuses a wrap that should not open; a wrap suite is sealed
  only by a provider of its body; a shadow that disagrees stops each checked operation, always or one
  in N, and the report carries no key material; this build has no shadow.
- `tests/test_crypto_provider_guards.py`: no suite name outside the registry, its readers and views,
  and the providers; the rules of section 7; no server module asks for a wrap provider.
- `tests/test_crypto_provider_uses.py`: each module of section 9 imports no crypto library and asks
  the providers for its own suite and no other; a second provider that disagrees on the key exchange,
  the derivation or the MAC stops its proof; with a provider dropped at start it makes no challenge
  and accepts no proof.
- `tests/test_server_proof_outputs.py`: what the three modules write and accept, refusals and their
  messages included, is what they wrote and accepted before they went through the providers
  (`tests/fixtures/crypto/server-proof-outputs/`).
- `tests/test_crypto_known_answer_files.py`: the vector files of `tests/fixtures/crypto/kat/` are the
  ones their manifest pins, byte for byte; each names its source and the date it was read, its case
  list hashes to its pin, and it is for an algorithm a suite in use names; every published answer the
  server's and the browser's providers embed is a file's case, and every case is embedded; the loader
  (`tests/crypto_kat_vectors.py`) refuses each kind of broken file.
- `tests/test_crypto_provider_conformance.py`: every provider, primary and shadow, against every suite
  in use it would be chosen for, by the rules the set chooses by: a KEM, KDF, MAC or AEAD runs every
  case of the vector files for the component it is bound to, and a wrap provider seals and opens every
  frozen wrap of its suite, byte for byte. The browser's providers run the same cases for every use of
  the table, through the harness of section 12. A second implementation in the tests
  (`tests/crypto_second_lane.py`: HMAC, HKDF and PBKDF2 written out from their RFCs over the standard
  library's SHA-256) checks both sides on random inputs at the lengths where the constructions change
  their path, where one published answer per algorithm says little. The second implementation is
  checked first: it gives the published answers, agrees with the standard library, and tells a changed,
  shortened or lengthened answer, or an answer for other inputs, from the right one. Each suite in use
  that lacks a vector is in the test's owed list with what it lacks and why (section 10). A provider
  changed to answer one case wrongly fails that case and no other; an HMAC that ignores its key past 32
  bytes gives the published answer and fails on the random inputs.

## 12. The browser's providers

`static/js/crypto_providers.js` is the browser's counterpart of `app/core/crypto_providers/`. The page
loads the registry (`static/js/crypto_suites.js`), then the providers, then `static/js/ecc_crypto.js`.

**Uses.** `USES` names, once, the suite of each place the browser uses cryptography: `wrap.direct`, `content`,
`check.lineage` and so on. A use is resolved through the registry: `kem(use)` takes the use's suite if it is a
`key` suite and its `key_suite` otherwise; `kdf`, `mac`, `aead`, `keyWrap` and `hash` take the algorithm of the
suite's one component of that role. A reserved suite, a missing or doubled component, an unknown use and a page
without the registry all fail closed with `CRYPTO_UNAVAILABLE`. Some uses run an algorithm their suite's entry
does not list: a SHA-256 in two (the sealed proof key's point digest and the lineage digest), and in each
version-3 wrap the HMAC-SHA384 of HPKE's key schedule and the SHA-384 of the wrap's context, that SHA-384
again in the proof of possession, and HPKE's HMAC-SHA384 in a call's sealed half. Each says so in `USES` with its reason, a test holds the list, and an unlisted
algorithm is only ever for a role its suite has no component of. Those entries are not changed for it: a suite
in use never changes meaning. One component names no algorithm: the `kdf` of the version-2 private-key envelope
(`dv-envelope-v2`), which each envelope names in its passphrase slot by an `envelope-kdf` suite. No provider
claims it, so `kdf('envelope.v2')` fails closed with `CRYPTO_UNAVAILABLE @ provider.kdf`; the slot key is
derived under `envelope.kdf`, the use of the one envelope-kdf suite the browser implements, and `envelope.v2`
binds only the AES-256-GCM of the slot and the body. A test holds that this is the only such component, and that
the suite it names has a vector for each of its own. The key-update transcript's SHA-256 is a component of its
suite, as the key-change transcript's is: that entry was completed before the registry first shipped. Every
suite the registry gives `static/js/ecc_crypto.js` or `static/js/call_primitives.js` as its source has a use, and no
other suite does; the use
`proof.possession` names `dv-proof-registration-hybrid-v1`, which is allowed, and answers the hybrid key's proof of
possession. The module exports `USES`, so the table, each entry and each list of unlisted algorithms is
frozen: nothing on the page can send a use to another suite.

**Families.** WebCrypto providers, each with `name`, `library()` and `selfTest()`, and one provider that is not
WebCrypto's alone:

- `kem`: `generate`, `encapsulate` (a one-time key pair, the exchange, and its public point as the KEM
  output), `decapsulate` (which takes the KEM output already read in, so a caller can tell a point that
  is not a key from an exchange that later fails), `kemOutputLength`, and the reading and writing of
  keys: raw points, SPKI, PKCS#8, and the public key of a private one;
- `kdf`: `derive` to bytes and `deriveKey` to a key, for HKDF-SHA256 and PBKDF2-HMAC-SHA256;
- `mac`: `importRaw`, `compute`; `aead`: `generate`, `importRaw`, `exportRaw`, `seal`, `open`;
  `key-wrap`: `wrap`, `unwrap`; `hash`: `digest`;
- `kem-hybrid`: the hybrid key type `dv-key-mlkem1024-p384-cg`, next.

HKDF-SHA384, HMAC-SHA384 and SHA-384, which only the version-3 formats and calls use, are three providers of their own
beside the SHA-256 ones of their families. Each has its own self-test, so a page where one fails still opens
everything it opened before.

**The hybrid key type.** `noble-webcrypto-hybrid` takes ML-KEM-1024, SHAKE256 and SHA3-256 from
`static/js/vendor/noble/noble-pq.js` and P-384 from WebCrypto, and composes them as
`docs/design/vault-zk-hybrid-wrap-v3.md`, section 2, says. It offers `generate`, `keyFromSeed`, `seedOf`,
`publicOf` and `forget` of a key, `checkPublic` and `checkKemOutput` of what came from outside, `encapsulate` and
`decapsulate`, two fixed lengths, and the reading and writing of the one PKCS#8 form of a classical private key
stored beside a seed.

- A private key is a handle with nothing on it. Its seed is in the provider and is overwritten by `forget`. An
  opening that had begun by then still ends as it would have: it expanded the seed before it waited for anything.
- The provider draws nothing itself: `generate` and `encapsulate` are given the page's one random source. The
  one-time P-384 key is the platform's own.
- What is secret and made on the way (the expanded seed, both shared secrets, an encoded private key) is
  overwritten after its use, whether the step ended well or not.
- A recipient's public key is checked before anything is sealed to it: its length, every coefficient of the
  ML-KEM half below the modulus, and the P-384 point on the curve.
- The public point of a P-384 scalar is worked out in the page, in steps every engine takes alike, and no engine is
  recognised by its name.
- The library is asked for when the key type is first used (`options.pq`). A library that does not arrive is
  `CRYPTO_NOT_LOADED @ provider.load` for the client, never a statement about the browser, and is asked for again at
  the next use; one that arrives and answers wrongly is dropped like any other provider. The loader's promise must
  settle, because every use waits for it: the app gives the fetch 20 seconds. In the app its tag waits in a
  `<template>` of `static/index.html`, integrity value included, and `static/js/app.js` runs a copy of that tag the
  first time (`pqLoader`): nobody without a hybrid key downloads it. The package `@dockvault/crypto` holds the library, and there it is found
  without being passed.

AES-256-GCM takes a 12-byte nonce, as on the server (`pyca-aesgcm` refuses any other length): `seal` and
`open` refuse a nonce of any other length, for every use, before the platform is asked. WebCrypto itself takes
any non-empty IV and hashes one of another length into the counter, so without this a reader could open a
value under a nonce no format of the vault writes. Every AES-GCM format the vault has written, from the first
public release on, server and browser, legacy formats included, uses 12 bytes, so no stored value is refused.

**Direction.** The rule of section 4, with its two statuses and a third, `deprecated`: such a suite is written
only where a setting selects it, and no setting selects a suite of the browser's. The writes are `generate` and
`encapsulate` of the KEM, `generate` and `seal` of the AEAD, and `wrap` of the key wrap (`WRITES`); everything
else reads. A write through a use whose suite, or the key suite that names, has one of the three fails closed
with `CRYPTO_UNAVAILABLE @ provider.readOnly`, before the family checks itself and before the platform is asked
for anything; reading through the same use goes on. An `experimental` suite is behind a choice, and this build
offers none: a use of one fails closed with `CRYPTO_UNAVAILABLE @ provider.experimental`, for reading too. The
client has no writer of a first-generation format to refuse: the direct and team AES-KW wraps, the team
private-key wrap without a header and the whole-file content are read for good, and no function, switch or
setting writes them. The tests make those inputs with `tests/js/legacy_writers.js`, which nothing serves; the
frozen file of the client's outputs holds its bytes to those the client wrote.

Keys cross this interface as the platform's key handles, never as bytes, and every handle keeps the
extractability and usages its caller asked for. Nothing here is random by choice: the page's one
random source stays the crypto module's own gate, and there is no hook to pass one in.

**Points are checked by the provider.** Engines differ in what they check when a public key is imported:
WebKit on Linux (26.5) imports a P-384 point that is not on the curve, or one whose x is not reduced, and agrees
a key with it. An agreement with such a point can give away the private key used in it. So the provider checks
every public point itself, before the platform is given it, in the two places one comes in: `publicFromRaw` (a
wrap's one-time key) and `publicFromSpki` (a person's, a team's or the server's public key). The public half of a
private key (`publicOfPrivate`) is worked out from its scalar: some engines take a private key whose point is another
key's and hand that point back, which would let one key pass for another. A point is 97 bytes: `04`, then x and y
below the field's prime, on the curve. The point at infinity, a compressed point and any other length are refused, and an SPKI key has the one
encoding every client writes: the named curve and an uncompressed point. The platform is given a copy of the bytes
that were checked. The arithmetic is BigInt, and works on public values only. Tests give a platform that accepts
any point each of these forms and hold that it is asked to import none (`tests/test_crypto_providers_js.py`), and
run the page's files in Chromium, Firefox and WebKit (`tests/test_ui_crypto_engines.py`), before every release and on
every change (`.github/workflows/browser-engines.yml`, which asks Apple's Safari as well).

**Self-tests.** A family checks itself the first time it is used, against published answers:
NIST CAVP P-384 COUNT = 0 (the public point of the scalar, the shared secret, the PKCS#8 and SPKI round
trips, the scalar's own point for a key that came with another's, a point off the curve refused by the
provider's own check, as raw bytes and as SPKI), RFC 5869 Test Case 1 (as bytes and as a key), RFC 7914 section 11's
two PBKDF2-HMAC-SHA256 vectors (the first, c = 1, as bytes and as a key; the second, c = 80,000, as bytes, so a
platform that ignores the iteration count is caught), RFC 4231 Test Case 2, GCM Test Cases 14 and 16 (sealed,
opened, a changed tag refused as an authentication failure; 16 with associated data, and refused when that
data is changed), RFC 3394 section 4.6 (wrapped, unwrapped, a changed wrap refused) and SHA-256 of "abc". The
providers of the version-3 formats have Wycheproof's HKDF-SHA384 (as bytes and as a key), RFC 4231 Test Case 2
with SHA-384, SHA-384 of "abc", and the first MLKEM1024-P384 vector of `draft-irtf-cfrg-concrete-hybrid-kems`: the
seed's expansion, the public key, the KEM output and the shared secret, sent and opened, and another secret from a
changed KEM output, and that one to its bytes; before it, the public point of the CAVP scalar. The hybrid
KEM is then used once as a writer uses it, with a fresh key pair of the platform's: what it sealed must open
with the known seed, since a wrap for somebody else is never opened by the page that wrote it. The
80,000 iterations run once a page, the first time the family is used: tens of milliseconds, where unlocking an
envelope runs 600,000 or more. These are the cases of the vector files of section 5,
and a test holds `KNOWN_ANSWERS` to them. The checks draw nothing from the page's random source, and that one
pair is the only key they generate. A
family that answers any of them wrongly, or throws, is dropped for the life of the page: every use of
it fails with `CRYPTO_UNAVAILABLE @ provider.selfTest`, and nothing falls back to anything. A page with
no crypto at all is not a failed check: the use gets the accessor's own error, `CRYPTO_UNAVAILABLE @
subtle`, and the check runs again when crypto is there.

**The client.** `static/js/ecc_crypto.js` makes its set of providers on first use, hands it its own
accessor to the platform, and calls nothing on the platform itself. Every step names the use it
serves. Where one function reads two formats, it picks the use from the format it read: a legacy team
wrap opens under `wrap.team.legacy` and a direct one under `wrap.direct.legacy`, a version-1 name under
`name.legacy`, a version-1 or legacy envelope under `envelope` or `envelope.legacy`, and a version-2
envelope's slot and body under `envelope.v2`, its slot key derived under `envelope.kdf`, and its account
key read under `kem('key')`. The vault key is at once a wrap's
payload and the key of names and content; it is made, written out and read in through `aead('name')`.
The name-index key goes through `aead('wrap.index')`, and a team private key's PKCS#8 through
`kem('key')`. What the client writes and accepts did not change: `tests/test_client_crypto_outputs.py`
holds it byte for byte against what the client wrote and accepted before
(`tests/fixtures/crypto/client-outputs/`), in both directions. For the writing direction the harness
fixes the randomness inside the test; the client has no such hook.

**Calls.** `static/js/call_primitives.js` gives the scripts of calls the functions that `static/js/call_keys.js`
describes, as `window.CallPrimitives`. It computes nothing itself: it asks the providers under `call.half`,
`call.secret` and `call.check`, and takes HPKE's key schedule and opening from the client. It has a set of providers of
its own, which no other script of the page can reach, so the private key of a call cannot be read off its handle; it is
overwritten when the call ends. Nothing of it is loaded or checked before the first call. `ready()` then fetches the
library with ML-KEM and has every provider of the three uses check itself: a library that did not arrive is asked for
again at the next call, a provider that failed its check never comes back, and in both cases there is no call. The
frames of a call are sealed in a worker with WebCrypto directly (`static/js/call_frames.worker.js`): it can load
nothing, and its known answers are tested beside those of RFC 9605.

**Missing crypto is not a verdict on the input.** A step whose catch turned every failure into one
verdict on its input (a malformed point, a wrap that does not authenticate, a damaged record) now
lets `CRYPTO_UNAVAILABLE` through first. A client that cannot run its crypto has learned nothing
about the input, and calling it malformed or tampered with would send the user to a backup for no
reason. A reader also readies the family it authenticates with before the step that judges, so a
family that failed its self-test is reported as that and not as a bad record. One answer the frozen
file holds changes for this, and the test that compares the outputs names it with its reason: opening
a direct version-2 wrap on a page without crypto used to report `WRAP_INVALID` at the point check and
now reports `CRYPTO_UNAVAILABLE @ subtle`. Likewise, a platform whose AES-GCM decryption fails from
the start now loses that family at its self-test, so opening an envelope there reports
`CRYPTO_UNAVAILABLE @ provider.selfTest` where it used to report a failed operation. Two functions
that answer a question rather than read an input keep their answers when crypto is missing:
`verifyKeyLineageTag` answers false and `compareTeamPrivateKeyToPublic` answers null, as they did before.
`privateKeyMatchesRegisteredPublicKey` raises `CRYPTO_UNAVAILABLE` there: its false tells a person that the
stored key, or a recovery file, is another account's, and somebody would throw a good file away.

**The wraps of version 3.** `openWrapV3` is their one reader, and takes each kind's suite, use and label from one
table, `V3_WRAPS`. HPKE's key schedule runs on the `mac` and `kdf` of the wrap's use. The page is handed a wrap's
kind, the suite its row names and the context it expects, and never takes any of them from the wrap. Each error's
operation ends in the step of the design's section 11 that gave it. `sameVaultKey` is for a vault that holds a
version-2 wrap beside a version-3 one: where the two give different keys it gives neither.

**Tests.** `tests/test_hybrid_wrap_v3_js.py`: the reader and the fingerprints over every frozen vector and refusal,
and over forms the vectors do not hold; the same file runs in the browser engines.
`tests/test_crypto_providers_js.py`, through `tests/js/crypto_providers.js`: every write of every use, let through or
refused as its suites' statuses say, a refused one asking the platform for nothing; every known answer recomputed in
Python, and equal to the server's copy where both hold one; every family passes on Node's WebCrypto, making no key and
drawing nothing; thirty-two wrong platforms, each a Proxy that changes one answer of the real one, each losing its
family and no other; a page without crypto; every use against the registry, and the table of uses that cannot be changed; a
reserved suite, a doubled or missing component and no registry; the keys that come back; the methods each family must
offer; the client reaching the platform only through the providers; every call in the client naming a known use or
passing on the one it was given, every use named somewhere, and no suite name in the client. Given a file of
operations, the same harness runs each through the provider its use binds, and
`tests/test_crypto_provider_conformance.py` compares the answers (section 11): every use, every family it resolves,
every vector file, and random inputs for the algorithms the second implementation computes.

`tests/test_client_crypto_outputs.py`: what the client writes and accepts, refusals included, against
the frozen file, with each intended change named. `tests/test_client_crypto_errors_v1.py`: ten readers
on a page without crypto, on one whose key agreement is broken, and on one that loses its crypto in the
middle of a read, each saying crypto is unavailable and none judging its input; and every catch in the
client that judges its input letting `CRYPTO_UNAVAILABLE` through.
