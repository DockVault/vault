# Sealed secret under AES-256-GCM, version 1

Status: **frozen; read, not written**. This document defines the format of registry suite `0x0812`,
`dv-sealed-secret-aes256gcm-v1`: how the server will seal a short reversible secret at rest under AES-256-GCM.
It was written before any code read or wrote the format, so the text layout, the key derivation, the
associated data, the sizes and the reading order were fixed before anything depended on them. The reader is
`decrypt_secret` and `decrypt_secret_strict` in `app/core/security.py`, beside Fernet; no build writes the
format yet, and `encrypt_secret` still writes Fernet (section 9). The suite is `allowed` in
`docs/crypto-suites.json` (section 12).

Frozen vectors are in `tests/fixtures/crypto/sealed-secret-v1/`, made by the test-only reference in
`tests/sealed_secret_reference.py` and written by `tests/sealed_secret_vectors.py`
(`python tests/sealed_secret_vectors.py --write`); `tests/test_sealed_secret_v1.py` holds this document, the
reference and the vectors to each other. Where a test and this document disagree, the document is the contract:
fix the code, or change the document first and say why.

## 1. What a sealed secret is, and why a second format

The server keeps a few secrets it must be able to read back: a mail relay's password, an authenticator app's
seed, a sign-in provider's client secret, the ID token it keeps to end a person's session at the provider, the
one-time private keys of three challenges, and the key canary that proves the deployment key at start. Today
each is sealed by `encrypt_secret` in `app/core/security.py` (the key canary calls Fernet itself, in
`app/core/key_canary.py`) and read by `decrypt_secret` or `decrypt_secret_strict`. That is registry suite
`0x0811`, `dv-sealed-secret-fernet`.

A Fernet token is AES-128-CBC with HMAC-SHA256: the 32 bytes of `ENCRYPTION_KEY` are split into a 16-byte
signing key and a 16-byte AES-128 key. It has three gaps this format closes:

1. **No associated data.** A Fernet token opens wherever it is put. A sealed value moved from one column to
   another opens there too, and some of those columns are sent away: the client secret goes to a provider's
   token address and the ID token to a provider's logout address, both set by an administrator. A mail relay
   password copied into the client secret column would be sent to the provider. Here every value is bound to
   the purpose of the place it is stored (section 5), so a moved value does not open.
2. **No key version.** A Fernet token does not say which key sealed it, so changing `ENCRYPTION_KEY` means
   opening every value with the old key and sealing it again in one step. Here every value names its key
   version (section 3), so a later key change is a change to the writer and to where keys are kept, and the
   format stays as it is (section 10).
3. **AES-128.** This format uses AES-256-GCM, the cipher the vault already uses for file content and sealed
   names.

## 2. Purposes and callers

Every place that keeps a sealed secret has one purpose. The purpose is bound into the associated data
(section 5). It names a kind of secret, not a row: the same kind of secret in two stores has one purpose,
because a value is carried between them (for the ID token, verbatim). These are all the places and callers in
the code today; `tests/test_sealed_secret_v1.py` fails when a file of `app/` seals or opens a sealed secret and
is not named here, and when a sealed-secret column of `app/core/crypto_stores.py` is not named here.

### 2.1 `mail-relay-password`

A mail profile's SMTP password.

- Stored in `email_profiles.smtp_password`. Also read from the earlier mail settings (the `smtp_password`
  member of the `global` settings row) when they are imported into the first mail profile, and by their test
  send.
- Sealed by `create_profile` and `update_profile` in `app/api/email_studio_router.py`.
- Opened by `opened_relay_password` in `app/core/email_send.py`, for `test_profile` and `_profile_cfg` in
  `app/api/email_studio_router.py`, `_profile_to_cfg` and `_legacy_cfg` in `app/core/email_send.py`, and
  `send_test_email` in `app/api/api_server.py`.

### 2.2 `second-factor-seed`

An authenticator app's seed.

- Stored in `second_factor_enrollments.secret_enc`.
- Sealed by `enroll_totp` in `app/api/api_server.py`.
- Opened by `confirm_totp` in `app/api/api_server.py` and by `_verify_totp` in `app/core/second_factor.py`.

### 2.3 `key-canary`

A fixed text that proves at start that `ENCRYPTION_KEY` is the key that sealed the stored data.

- Stored in the `ct` member of the `encryption_key_canary` settings row.
- Sealed and opened by `verify_or_seed_key_canary` in `app/core/key_canary.py`.

### 2.4 `sso-client-secret`

A sign-in provider's client secret.

- Stored in `sso_providers.client_secret_enc`.
- Sealed by `apply` in `app/services/sso_providers.py`.
- Opened by `provider_config` in `app/services/sso_sign_in.py`.

### 2.5 `sso-id-token`

The ID token a sign-in provider gave, kept to end the person's session at the provider.

- Stored in three places, one after the other: in the sign-in state store while the sign-in is under way, in
  the record that hands the finished sign-in over, and in `sso_sessions.id_token_enc` for the session's life.
  When a session is renewed, the value moves verbatim to the new session's row
  (`carry_renewed_provider_session` in `app/services/sign_in.py`).
- Sealed by `begin_pending` and `_record_provider_session` in `app/services/sign_in.py`, and by `_encrypted` in
  `app/core/sign_in_codes.py`.
- Opened by `provider_session_of` in `app/services/sign_in.py`, by `_decrypted` in `app/core/sign_in_codes.py`
  and by `provider_logout_url` in `app/services/sso_sign_in.py`.

### 2.6 `registration-challenge-key`

The server's one-time private key of a key registration challenge.

- Stored in `ecc_registration_challenges.server_private_key`; the row is deleted when it is used or expires.
- Sealed by `register_challenge` in `app/api/ecc_router.py`.
- Opened by `_unseal_pop_challenge_key`, from `_verify_registration_pop`, in `app/api/ecc_router.py`.

### 2.7 `key-update-challenge-key`

The server's one-time private key of a private-key update challenge.

- Stored in `ecc_key_update_challenges.server_private_key`; the row is deleted when it is used or expires.
- Sealed by `key_update_challenge` in `app/api/ecc_router.py`.
- Opened by `_unseal_pop_challenge_key`, from `update_private_key`, in `app/api/ecc_router.py`.

### 2.8 `key-proof-challenge-key`

The server's one-time private key of a zero-knowledge key proof challenge.

- Stored in `zk_key_proof_challenges.server_private_key_sealed`; the row is deleted when it is used or expires.
- Sealed by `key_proof_challenge` in `app/api/ecc_router.py`.
- Opened by `_unseal_challenge_key`, from `_consume_key_proof_challenge`, in `app/api/ecc_router.py`.

Two challenge keys are opened by one helper today. With this format the helper is told which of the two
purposes it opens, so a registration challenge's key does not open as a key-update challenge's.

A new place that keeps a sealed secret adds a section here and a purpose to the table of the reader, in the
same change. The table is `SecretPurpose` in `app/core/security.py`; `decrypt_secret` and
`decrypt_secret_strict` take one of its members and refuse anything else. A purpose is lowercase ASCII letters
and digits in words joined by single hyphens, at most 64 characters, and is never reused for another kind of
secret.

Out of scope: `encrypt_string` and `decrypt_string` in `app/core/security.py` (Fernet, called by nothing),
the Standard vault key seals (`0x0821`, `0x0822`), the encrypted environment file (`0x0831`) and the sealed
text fields (`0x0801` to `0x0805`). Each is its own suite.

## 3. The text layout

A sealed secret is ASCII text, stored in the same columns and stores as a Fernet token:

```text
sealed-secret  = label key-version body
label          = "dvss1:"                     ; the family "dvss", format version 1, a colon
key-version    = "k" number ":"               ; the key version, then a colon
number         = %x31-39 0*4digit             ; 1 to 65535, with no zero in front
body           = 1*b64url-char                ; base64url of nonce || ciphertext || tag, no padding
b64url-char    = ALPHA / DIGIT / "-" / "_"    ; RFC 4648 section 5
digit          = %x30-39                      ; ASCII digits only
```

- The body is base64url without padding (RFC 4648 section 5) of the 12-byte nonce, then the ciphertext, then
  the 16-byte tag, and it is written in its one canonical form: decoding it and encoding the bytes again gives
  the same text, so the unused low bits of its last character are zero.
- Nothing else is part of a value: no space, no line break, no padding character.
- The header is the text before the body: the label, the key-version field and its colon, for example
  `dvss1:k1:`. It is 9 to 13 characters.

**Why this cannot be taken for a Fernet token.** A Fernet token is written in the URL-safe base64 alphabet,
which has no colon, and its first character is `g` (its first byte is the version 0x80, and the high bits of
the time after it are zero, so every token written today begins `gAAAAA`). A value of this format begins with
`d` and has a colon after its family name and format version. So no Fernet token is of this family, and no
value of this family opens as a Fernet token.

**Legacy plaintext.** A value written before at-rest sealing is stored as the secret itself, so it can be any
text. The reader takes every value that begins with the family (section 8) as this format, so a legacy
plaintext value that happens to begin with `dvss`, ASCII digits and a colon is refused instead of being used
(section 11).

## 4. The key

Each key version has its own 32-byte AES-256-GCM key, derived with HKDF-SHA256 (RFC 5869):

```text
IKM     the deployment key of that key version, as text, encoded as UTF-8 bytes
salt    "dockvault-sealed-secret-v1"
info    "dockvault-sealed-secret-key:" followed by the key version in decimal, e.g. "dockvault-sealed-secret-key:1"
length  32 bytes
```

- **Key version 1 is `ENCRYPTION_KEY`**, the text exactly as configured, not the 32 bytes it decodes to: the
  same input the other HKDF keys of `app/core/security.py` take from it (file content, names, notes). It is the
  only key version of a deployment that has never changed its key.
- The info names the key version, so one deployment key under two key versions gives two different keys.
- The salt and info are used by nothing else, so this key is separate from the Fernet keys and from every other
  key derived from `ENCRYPTION_KEY`.
- One key per key version serves every purpose; the purpose is bound by the associated data (section 5).

## 5. Associated data

```text
associated data = header || purpose      (ASCII; the header exactly as written in the value)
```

For example `dvss1:k1:mail-relay-password`. The purpose is the one of the place being read or written
(section 2); the header ends with a colon and a purpose has none, so the two parts cannot be confused.

What this binds:

- **The purpose.** A value moved into a place of another purpose does not open (the client secret and ID token
  examples of section 1).
- **The header.** The format version and the key version are authenticated. Changing the key version digits
  also changes the key, and changing either changes the associated data.

What it does not bind, the same as Fernet today:

- **The row, the account or the time.** A value can be moved between two rows of one purpose, an older value
  of the same purpose can be put back, and a value can be deleted. The ID token moves verbatim between session
  rows (section 2.5), so binding the row would break that move; a format that binds the row is a new suite.
- Anyone who holds `ENCRYPTION_KEY`, or reads the server's memory, can open every value.

## 6. The nonce

A writer draws a fresh 12-byte (96-bit) nonce for every seal from the operating system's random source
(`secrets.token_bytes`). It is never a counter, never derived and never reused. The nonce travels as the first
12 bytes of the body.

With random nonces, NIST SP 800-38D (section 8.3) allows at most 2^32 seals under one key. At 100,000 seals a
day a deployment reaches that after more than a hundred years; a new key version starts a new count.

## 7. Sizes

| Item | Size |
|---|---|
| Plaintext | 1 to 65,536 bytes of UTF-8 text |
| Body | 29 to 65,564 bytes: 12 of nonce, the ciphertext, 16 of tag |
| Body as written | 39 to 87,419 characters |
| Header | 9 to 13 characters |
| A whole value | at most 87,432 characters |
| Key version | 1 to 65,535 |

The largest secret kept today is the ID token, which a sign-in refuses above 16 KiB; a client secret is at most
2,048 characters. A writer refuses a plaintext above 65,536 bytes and never cuts one. An empty secret is not
sealed: it is stored as an empty value, as `encrypt_secret` does today. A reader refuses a value longer than
87,432 characters before it decodes anything.

## 8. Reading

A reader is given a stored value and the purpose of the place it reads, and holds the deployment key of each
key version it knows (in a release with one key: key version 1, `ENCRYPTION_KEY`). It reads in this order.

1. **An empty value** answers as today: `decrypt_secret` answers an empty text, `decrypt_secret_strict`
   refuses.
2. **This format.** A value is of this family when it begins with the four characters `dvss`, then one or more
   ASCII digits, then a colon: case as written, nothing before it. Such a value is read as this format to the
   end and never falls through to the steps below. Its steps, in order, each with the name the refusal vectors
   give it:
   1. `format-version`: the digits are exactly `1`. Otherwise **unsupported**.
   2. `too-long`: the value is at most 87,432 characters. Otherwise **invalid**, before anything is decoded.
   3. `key-version-field`: after the label come `k`, a number from 1 to 65,535 with no zero in front, and a
      colon. Otherwise **invalid**.
   4. `key-version`: the reader holds the key of that version. Otherwise **unsupported**.
   5. `body-encoding`: the rest is base64url without padding, in its canonical form. Otherwise **invalid**.
   6. `body-length`: the body is 29 to 65,564 bytes. Otherwise **invalid**.
   7. `authentication`: AES-256-GCM opens the body with the key of that version (section 4), the first 12
      bytes as the nonce, the rest as ciphertext and tag, and the associated data of section 5 for the
      reader's purpose. Otherwise **invalid**.
   8. `text`: the plaintext is UTF-8. Otherwise **invalid**. The answer is that text.
3. **A Fernet token**, as today.
4. **Anything else** as today: `decrypt_secret` answers the value itself as legacy plaintext, and
   `decrypt_secret_strict` refuses.

The two refusals of step 2 are distinct answers, and neither is ever the stored text:

- **Unsupported**: the value was sealed in a format version this build does not know, or under a key version
  it does not hold. It was made by a newer release, or the key it names is missing. The answer to give is to
  update DockVault, or to restore the key.
- **Invalid**: the value is of format version 1 under a key the reader holds and does not open. It is
  malformed, longer than the format allows, changed, sealed for another purpose, or sealed under another key
  with the same version.

Both must be refusals that a caller of `decrypt_secret_strict` already treats as a refusal (today a
`ValueError`), and the unsupported one must be told apart from the other by its type. What each lenient
caller does with a refusal is the reader's change to make; none may use the stored text as the secret. The
key canary in particular must answer an unsupported value with "update", not with "wrong key".

In `app/core/security.py` the two refusals are `SealedSecretUnsupported` and `SealedSecretInvalid`, both
subclasses of `SealedSecretRefused`, a `ValueError`; each carries the name of its step. Both readers raise
them, `decrypt_secret` included. What each caller does with one:

- **Mail relay password.** The send configuration carries no password and says why; a send through it is
  refused as a configuration error before anything connects, with "update DockVault, or enter the password
  again" for unsupported and "enter the password again" for invalid. A test send with a newly typed password
  uses that one. Earlier mail settings whose password does not open are not imported into a first profile.
  A value of the format that this server cannot open because its AES-256-GCM provider failed its self-test is
  treated the same way, with a reason that says the encryption is not available.
- **Second-factor seed.** Confirming the enrolment answers that it is corrupt; a code checked against it does
  not match.
- **Key canary.** Unsupported stops the start with `EncryptionKeyCanaryUnsupported`, which says to update
  DockVault or restore the key and does not say the key is wrong. Invalid stops it with
  `EncryptionKeyMismatch`, as a Fernet token that does not open does.
- **Sign-in provider's client secret.** The provider's configuration is refused, as for any secret that does
  not open.
- **ID token.** It is treated as absent: no hint is carried on, and signing out does not send the browser to
  the provider's logout.
- **Challenge keys.** The challenge cannot be answered, as for a key this deployment did not seal.

## 9. Writing

No build writes this format. When a writer comes, it:

- seals under the newest key version the deployment holds (1, until the key changes);
- binds the purpose of the place it writes; a place with no purpose in section 2 cannot be sealed;
- draws the nonce as section 6 says, and keeps the sizes of section 7;
- writes the header and the body and nothing else.

Until every release a deployment may roll back to carries the reader, the writer stays off (section 11).

## 10. Key versions

The key-version field is what makes a later change of `ENCRYPTION_KEY` a change to the writer only:

- a deployment keeps the deployment key of each version still named by a stored value;
- the writer seals under the newest version; the reader opens any version it holds;
- each value is sealed again under the newest version when it is next saved, or by a job that walks the
  places of section 2;
- a version is dropped once no stored value names it.

How a release keeps more than one key, and how an operator adds one, is that release's design. Whichever way,
the text of each version's key goes through section 4 unchanged, and version 1 stays the key that was in
`ENCRYPTION_KEY`. A reader that meets a version it does not hold answers unsupported, never invalid and never
plaintext, so rolling back past a key change says what is wrong.

## 11. Compatibility

- **An older reader.** A release without this reader answers a value of this format from `decrypt_secret` as
  if it were legacy plaintext: a sealed mail relay password would be sent to the mail server as the password.
  `decrypt_secret_strict` refuses it. So no value may be written in this format while a release without the
  reader is a release a deployment may roll back to: the writer stays off until then, and a data marker is
  stamped before the first value is sealed, so an image older than the reader refuses to start on that data.
- **The reader changes nothing stored.** Fernet tokens and legacy plaintext answer exactly as before. The one
  difference: a legacy plaintext value that begins with `dvss`, ASCII digits and a colon is refused instead of
  used. Legacy plaintext is a mail relay password saved by a release before at-rest sealing, or copied as it
  is when the earlier mail settings are imported into the first mail profile; saving the password again seals
  it.
- **Fernet stays readable.** Suite `0x0811` keeps its reader for as long as any stored value may be a Fernet
  token.

## 12. Registry entry

The entry was `reserved`, with its one `aead` component, AES-256-GCM, until a build carried the reader. The
change that added the reader moved it to `allowed` (read by every build from then on, written only where a
switch selects it), with its label, params and source filled in:

```json
{
  "id": "0x0812",
  "name": "dv-sealed-secret-aes256gcm-v1",
  "kind": "sealed-secret",
  "status": "allowed",
  "label": "dvss1:",
  "label_field": "the sealed-secret columns and stores, as a prefix of the value",
  "components": [{"role": "aead", "alg": "AES-256-GCM", "spec": "NIST SP 800-38D"}],
  "params": {
    "kdf": "HKDF-SHA256",
    "hkdf_salt": "dockvault-sealed-secret-v1",
    "hkdf_info_prefix": "dockvault-sealed-secret-key:",
    "max_plaintext_bytes": 65536
  },
  "source": ["app/core/security.py"]
}
```

- The label `dvss1:` names no other suite and is the start of no other label.
- **Open question: a `kdf` component.** The key derivation could be a second component, `kdf` HKDF-SHA256 (RFC
  5869), as the field seals list theirs. The registry's rules fix the component algorithms of a reserved suite,
  so adding one is a decision of its own. Until it is decided, the derivation is recorded in `params` as above,
  and the reader derives the key with HKDF from the library directly; AES-256-GCM goes through the providers'
  AEAD for this suite.
- Every string param must be a string the reader's source writes, as the registry's rules require.

## 13. Example

The first vector of `tests/fixtures/crypto/sealed-secret-v1/sealed-secret-v1.json`. Public test material: this
deployment key is not a secret and must never be used by a deployment.

```text
deployment key                   AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
key version                      1
purpose                          mail-relay-password
nonce (hex)                      000102030405060708090a0b
plaintext                        DOCKVAULT-TEST-ONLY-SMTP
HKDF salt                        dockvault-sealed-secret-v1
HKDF info                        dockvault-sealed-secret-key:1
key (hex)                        0648ad0f7c14d7db2ce49cfcfcf22dc64a24d93ce8757c810d8843b62d1a1e03
associated data                  dvss1:k1:mail-relay-password
sealed                           dvss1:k1:AAECAwQFBgcICQoL56ICC-6JAxXw0F11DdusAdKgKYUMANS_N9PtuXlGfcagh8byrOsyjg
```

## 14. Vectors

`tests/fixtures/crypto/sealed-secret-v1/` holds two files, pinned by `manifest.json`:

- `sealed-secret-v1.json`: values that open. One per purpose, text beyond ASCII, the shortest and the longest
  secret, key version 2 under another key and under the same key text, and the highest key version. Each gives
  the deployment key, the key version, the purpose, the nonce, the plaintext, the derived key, the associated
  data and the sealed text (the longest by its length and SHA-256).
- `sealed-secret-v1-refusals.json`: values a reader holding key version 1 refuses or leaves to the older steps,
  each with its answer (`unsupported`, `invalid`, or `other` for a value that is not of this family) and, for a
  refusal, the step of section 8 that refuses it. Among them: every step's refusal, each part of the body
  changed, another purpose, a body relabelled to another key version, a seal of nothing, a Fernet token under
  the same deployment key, and legacy plaintext.

A reader in the server must answer every vector as given.
