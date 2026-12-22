# Sealed secret under AES-256-GCM, version 1

Status: **frozen; read, not written**. This document defines the format of registry suite `0x0812`,
`dv-sealed-secret-aes256gcm-v1`: how the server will seal a short reversible secret at rest under AES-256-GCM.
It was written before any code read or wrote the format, so the text layout, the key derivation, the
associated data, the sizes and the reading order were fixed before anything depended on them. The reader is
`decrypt_secret` and `decrypt_secret_strict` in `app/core/security.py`, beside Fernet; no build writes the
format yet, and `encrypt_secret` still writes Fernet (section 9). The suite is `allowed` in
`docs/crypto-suites.json` (section 12).

Frozen vectors are in `tests/fixtures/crypto/sealed-secret-v1/`, made by the test-only reference in
`tests/sealed_secret_reference.py` and written by `tests/fixtures/crypto/tools/gen_sealed_secret.py`
(`python tests/fixtures/crypto/tools/gen_sealed_secret.py`); `tests/test_sealed_secret_v1.py` holds this document, the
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
   the purpose of the place it is stored (section 5), so a moved value of this format does not open. That
   binding has no effect while a reader still takes a Fernet token, or legacy plaintext, for the purpose of the
   place it reads: a Fernet token moved into that place opens there as before, from a copy of the column, an
   old backup or a place never sealed again. It takes effect for a purpose only once that purpose's older
   readings are retired (section 11.1).
2. **No key version.** A Fernet token does not say which key sealed it, so changing `ENCRYPTION_KEY` means
   opening every value with the old key and sealing it again in one step. Here every value names its key
   version (section 3), so a later key change is a change to the writer and to where keys are kept, and the
   format stays as it is (section 10).
3. **AES-128.** This format uses AES-256-GCM, the cipher the vault already uses for file content and sealed
   names.

## 2. Purposes and callers

Every place that keeps a sealed secret has one purpose. The purpose is bound into the associated data
(section 5). It names a kind of secret, not a row: the same kind of secret in two stores has one purpose,
because a value is carried between them (for the ID token, verbatim). Every purpose but `sso-id-token` also
binds the row of its place: each section below names the row identifier that goes into the associated data.
These are all the places and callers in the code today; `tests/test_sealed_secret_v1.py` fails when a file of
`app/` seals or opens a sealed secret and is not named here, and when a sealed-secret column of
`app/core/crypto_stores.py` is not named here.

### 2.1 `mail-relay-password`

A mail profile's SMTP password.

- Stored in `email_profiles.smtp_password`. Also read from the earlier mail settings (the `smtp_password`
  member of the `global` settings row) when they are imported into the first mail profile, and by their test
  send.
- Row: the profile's `email_profiles.id`; for the earlier mail settings, `global`, the key of their settings
  row.
- Sealed by `create_profile` and `update_profile` in `app/api/email_studio_router.py`, by `set_server` (the mail server
  set from the host) in `app/core/host_mail.py`, and by `seal_relay_password` in `app/core/email_send.py`: for a save
  of the earlier mail settings, for their import into the first mail profile, and, as the server starts, for a password
  that an earlier release stored as it was typed.
- Opened by `opened_relay_password` in `app/core/email_send.py`, for `test_profile` and `_profile_cfg` in
  `app/api/email_studio_router.py`, `_profile_to_cfg` and `_legacy_cfg` in `app/core/email_send.py`, and
  `send_test_email` in `app/api/api_server.py`.

### 2.2 `second-factor-seed`

An authenticator app's seed.

- Stored in `second_factor_enrollments.secret_enc`.
- Row: the enrolment's `second_factor_enrollments.id`, which stays the same from enrolment to confirmation.
- While the app is changed for another, the new seed is in no store: the browser holds it, sealed with what the
  change is bound to (the account, its session, the app replaced and the end), until a code of the new app is
  confirmed. The account is named inside it, and checked when it comes back.
- Sealed by `enroll_totp`, `_sealed_authenticator_change` and `confirm_authenticator_change` in
  `app/api/api_server.py`.
- Opened by `confirm_totp` and `_open_authenticator_change` in `app/api/api_server.py` and by `_verify_totp` in
  `app/core/second_factor.py`.

### 2.3 `key-canary`

A fixed text that proves at start that `ENCRYPTION_KEY` is the key that sealed the stored data.

- Stored in the `ct` member of the `encryption_key_canary` settings row.
- Row: `encryption_key_canary`, the key of that settings row.
- Sealed and opened by `verify_or_seed_key_canary` in `app/core/key_canary.py`.

### 2.4 `sso-client-secret`

A sign-in provider's client secret.

- Stored in `sso_providers.client_secret_enc`.
- Row: the provider's `sso_providers.id`.
- Sealed by `apply` in `app/services/sso_providers.py`.
- Opened by `provider_config` in `app/services/sso_sign_in.py`.

### 2.5 `sso-id-token`

The ID token a sign-in provider gave, kept to end the person's session at the provider.

- Stored in three places, one after the other: in the sign-in state store while the sign-in is under way, in
  the record that hands the finished sign-in over, and in `sso_sessions.id_token_enc` for the session's life.
  When a session is renewed, the value moves verbatim to the new session's row
  (`carry_renewed_provider_session` in `app/services/sign_in.py`).
- Row: none. The value moves verbatim between the three stores and between session rows, so it binds only the
  purpose.
- In a vault that keeps no addresses (`KEEP_NO_ADDRESSES`), `-` is sealed in the place of an ID token that names one:
  the provider's sign-out then goes without it.
- Sealed by `begin_pending` and `_record_provider_session` in `app/services/sign_in.py`, by `_encrypted` in
  `app/core/sign_in_codes.py`, and by `_provider_tokens` in `app/core/address_removal.py`.
- Opened by `provider_session_of` in `app/services/sign_in.py`, by `_decrypted` in `app/core/sign_in_codes.py`,
  by `provider_logout_url` in `app/services/sso_sign_in.py` and by `_token` in `app/core/address_removal.py`.

### 2.6 `registration-challenge-key`

The server's one-time private key of a key registration challenge.

- Stored in `ecc_registration_challenges.server_private_key`; the row is deleted when it is used or expires.
- Row: the challenge's `ecc_registration_challenges.id`.
- Sealed by `register_challenge` in `app/api/ecc_router.py`.
- Opened by `_unseal_pop_challenge_key`, from `_verify_registration_pop`, in `app/api/ecc_router.py`.

### 2.7 `key-update-challenge-key`

The server's one-time private key of a private-key update challenge.

- Stored in `ecc_key_update_challenges.server_private_key`; the row is deleted when it is used or expires.
- Row: the challenge's `ecc_key_update_challenges.id`.
- Sealed by `key_update_challenge` in `app/api/ecc_router.py`.
- Opened by `_unseal_pop_challenge_key`, from `update_private_key`, in `app/api/ecc_router.py`.

### 2.8 `key-proof-challenge-key`

The server's one-time private key of a zero-knowledge key proof challenge.

- Stored in `zk_key_proof_challenges.server_private_key_sealed`; the row is deleted when it is used or expires.
- Row: the challenge's `zk_key_proof_challenges.id`.
- Sealed by `key_proof_challenge` in `app/api/ecc_router.py`.
- Opened by `_unseal_challenge_key`, from `_consume_key_proof_challenge`, in `app/api/ecc_router.py`.

Two challenge keys are opened by one helper today. With this format the helper is told which of the two
purposes it opens, so a registration challenge's key does not open as a key-update challenge's.

### 2.9 `account-challenge-key`

The server's one-time private key of an account challenge: a proof that a person holds a post-quantum key, or a
proof with the account's own identity key (an account statement, an envelope's retirement).

- Stored in `zk_account_challenges.server_private_key_sealed`; the row is deleted when it is used or expires.
- Row: the challenge's `zk_account_challenges.id`.
- Sealed by `issue_challenge` and `issue_account_challenge` in `app/services/hybrid_keys.py`.
- Opened by `consume_challenge` and `consume_account_challenge` in `app/services/hybrid_keys.py`.

### 2.10 `account-challenge`

The random challenge of an account challenge, in base64, which the server sends sealed to the person's key and
compares the answer against.

- Stored in `zk_account_challenges.challenge_sealed`; the row is deleted when it is used or expires.
- Row: the challenge's `zk_account_challenges.id`.
- Sealed by `issue_challenge` in `app/services/hybrid_keys.py`.
- Opened by `consume_challenge` in `app/services/hybrid_keys.py`.

The two values of one challenge are kept under two purposes, so the challenge does not open as the key or the
key as the challenge.

### 2.9 `call-media-secret`

The API secret of a media server for group calls that runs elsewhere, entered on the settings page.

- Stored in `system_settings`, in the row `call_media_server`, as `secret_enc`.
- Row: `call_media_server`, the key of that settings row.
- Sealed by `checked` in `app/core/media_elsewhere.py`.
- Opened by `_opened`, from `refresh`, in `app/core/media_elsewhere.py`.

A new place that keeps a sealed secret adds a section here and a purpose to the table of the reader, in the
same change. The table is `SecretPurpose` in `app/core/security.py`; `decrypt_secret` and
`decrypt_secret_strict` take one of its members and refuse anything else. A purpose is lowercase ASCII letters
and digits in words joined by single hyphens, at most 64 characters, and is never reused for another kind of
secret.

Out of scope: `encrypt_string` and `decrypt_string` in `app/core/security.py` (Fernet, called by nothing),
the Standard vault key seals (`0x0821`, `0x0822`), the encrypted environment file (`0x0831`) and the sealed
text fields (`0x0801` to `0x0806`). Each is its own suite.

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
associated data = header || purpose || ":" || row    (every purpose but sso-id-token)
associated data = header || purpose                  (sso-id-token)
                                                     (ASCII; the header exactly as written in the value)
row             = 1*64( %x61-7A / DIGIT / "-" / "_" )   ; lowercase letters, digits, hyphen, underscore
```

For example `dvss1:k1:mail-relay-password:00000000-0000-4000-8000-000000000001`, and for the ID token
`dvss1:k1:sso-id-token`. The purpose is the one of the place being read or written, and the row is the row
identifier section 2 names for that place. A row whose identifier is a UUID is written in its canonical text:
36 characters, lowercase hexadecimal digits and four hyphens. The header ends with a colon, a purpose has
none, and a row has none, so the parts cannot be confused; and a purpose either always takes a row or never
does, so one associated data cannot be read two ways.

What this binds:

- **The purpose.** A value of this format moved into a place of another purpose does not open (the client
  secret and ID token examples of section 1). This binds only values of this format. Until a purpose's older
  readings are retired (section 11.1), a reader of that purpose still opens a Fernet token, which carries no
  purpose, so a Fernet token moved from a place of another purpose opens there. Purpose binding has no effect
  against that move while Fernet is accepted.
- **The row**, for every purpose but `sso-id-token`. A value moved to another row of the same purpose does not
  open: an authenticator seed copied into another person's enrolment, profile A's relay password copied into
  profile B (whose server may point elsewhere), one provider's client secret copied into another's row, or one
  challenge's key copied into another challenge.
- **The header.** The format version and the key version are authenticated. Changing the key version digits
  also changes the key, and changing either changes the associated data.

What it does not bind, the same as Fernet today:

- **The ID token's row.** It moves verbatim between the sign-in stores and between session rows (section 2.5),
  so it binds only its purpose: an ID token can be moved between two places of that purpose.
- **The account or the time.** An older value of the same row and purpose can be put back, and a value can be
  deleted.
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

A reader is given a stored value, the purpose of the place it reads and, for every purpose but `sso-id-token`,
the row identifier of that place (section 2), and holds the deployment key of each key version it knows (in a
release with one key: key version 1, `ENCRYPTION_KEY`). In `app/core/security.py` both readers take the row as
`row=`: a bound purpose read without a row, an ID token read with one, or a row that is not written as section
5 says, is a `TypeError` raised before the value is read, as for a purpose not in the table. It reads in this
order.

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
      reader's purpose and row. Otherwise **invalid**.
   8. `text`: the plaintext is UTF-8. Otherwise **invalid**. The answer is that text.
3. **Retired older readings.** When the older readings of the reader's purpose are retired (section 11.1), a
   value that is not of this family is **invalid**, with the step `retired`, and the steps below are not
   reached. A build that carries no retirement marker skips this step.
4. **A Fernet token**, as today.
5. **Anything else** as today: `decrypt_secret` answers the value itself as legacy plaintext, and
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

**Which reader each purpose uses.** Only the mail relay password is read with `decrypt_secret`, because it is
the only purpose with legacy plaintext (section 11). Every other purpose is read with `decrypt_secret_strict`:
no released version ever stored a second-factor seed, a client secret, an ID token or a challenge key as
plaintext (every writer of each has sealed it since the place was added), so a value of those purposes that is
neither of this format nor a Fernet token was written by someone who can write the database without the key,
and is refused, never used as the secret. A planted plaintext seed would otherwise pass the second factor.

In `app/core/security.py` the two refusals are `SealedSecretUnsupported` and `SealedSecretInvalid`, both
subclasses of `SealedSecretRefused`, a `ValueError`; each carries the name of its step. Both readers raise
them, `decrypt_secret` included. What each caller does with one:

- **Mail relay password.** The send configuration carries no password and says why; a send through it is
  refused as a configuration error before anything connects, with "update DockVault, or enter the password
  again" for unsupported and "enter the password again" for invalid. A test send with a newly typed password
  uses that one. Earlier mail settings whose password does not open are not imported into a first profile.
  A value of the format that this server cannot open because its AES-256-GCM provider failed its self-test is
  treated the same way, with the reason "The stored SMTP password cannot be opened: the encryption it was saved
  with is not available on this server (see the server log). Enter the password again." A failed self-test is
  for the operator to see: the server log says at start which provider failed and is not used, by name, and
  never anything of a key or a secret.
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
- binds the row of the place it writes, for every purpose but `sso-id-token`: the row's identifier is set
  before the value is sealed (a new row takes its identifier from the writer, not from a default the database
  fills in after the insert);
- draws the nonce as section 6 says, and keeps the sizes of section 7;
- writes the header and the body and nothing else.

Until every release a deployment may roll back to carries the reader, the writer stays off (section 11).

## 10. Key versions

The key-version field is what makes a later change of `ENCRYPTION_KEY` a change to the writer only:

- a deployment keeps the deployment key of each version still named by a stored value;
- the writer seals under the newest version; the reader opens any version it holds;
- each value is sealed again under the newest version when it is next saved, or by a job that walks the
  places of section 2 (the same job, once it has sealed every value of a purpose in this format, retires that
  purpose's older readings: section 11.1);
- a version is dropped once no stored value names it.

How a release keeps more than one key, and how an operator adds one, is that release's design. Whichever way,
the text of each version's key goes through section 4 unchanged, and version 1 stays the key that was in
`ENCRYPTION_KEY`. A reader that meets a version it does not hold answers unsupported, never invalid and never
plaintext, so rolling back past a key change says what is wrong.

**What this build does, and why it is not the rule.** This build takes key version 1 to be the `ENCRYPTION_KEY`
configured now, read on every read (`_sealed_secret_keys` in `app/core/security.py`). That is right only while
the key has never changed, and the key canary (section 2.3) holds that at start: a changed key stops the start
before any value is read. It is not what this section asks once the key can change. If a release let an operator
change `ENCRYPTION_KEY` and still took version 1 to be the configured key, every value sealed under the earlier
key would answer **invalid** (changed, or under another key) where it should answer **unsupported** (the key it
names is missing), which is the confusion this section exists to prevent. So the release that lets the key
change:

- keeps a table of each key version and its key, apart from `ENCRYPTION_KEY`, and keeps version 1 in it as the
  key that sealed under version 1;
- makes the configured key the newest version in that table, never version 1 by default;
- carries a test that a value of key version 1, read after `ENCRYPTION_KEY` changed and with no table that holds
  version 1, answers unsupported, not invalid.

## 11. Compatibility

- **An older reader.** A release without this reader answers a value of this format from `decrypt_secret` as
  if it were legacy plaintext: a sealed mail relay password would be sent to the mail server as the password.
  `decrypt_secret_strict` refuses it. So no value may be written in this format while a release without the
  reader is a release a deployment may roll back to: the writer stays off until then, and a data marker is
  stamped before the first value is sealed, so an image older than the reader refuses to start on that data.
- **The reader changes nothing stored.** Fernet tokens and legacy plaintext answer exactly as before. The one
  difference: a legacy plaintext value that begins with `dvss`, ASCII digits and a colon is refused instead of
  used. Legacy plaintext is a mail relay password as an earlier release stored it: up to 0.40.0 a save of the
  earlier mail settings kept it as typed, and their import into the first mail profile copied it as it was. The
  server seals what it finds of it as it starts, so it is met only in a backup or a database from before that.
  It is the only purpose whose reader takes legacy plaintext (section 8); a value of any other purpose that
  is neither of this format nor a Fernet token is refused. A stored mail relay password with the shape of a
  Fernet token that does not open under `ENCRYPTION_KEY` is no password either: `opened_relay_password` refuses
  it, though `decrypt_secret` answers it as it stands.
- **Fernet stays readable.** Suite `0x0811` keeps its reader for a purpose until that purpose's older readings
  are retired (section 11.1). Until then purpose binding does not stop a Fernet token moved between places
  (sections 1 and 5): the reader cannot tell a token sealed for its place from one copied there.

### 11.1 Retiring the older readings of a purpose

The older readings of a purpose are steps 4 and 5 of section 8: a Fernet token, and legacy plaintext. Purpose
binding protects a place only once its reader refuses both. Retiring them is a per-purpose marker of the
deployment:

- **What it is.** `sealed_secret_retired`, with one entry per purpose whose older readings are retired: a
  sorted list of purpose names with no repeat.
- **Where it is kept.** With the key material, never only in the database: a file on the keys volume
  (`/app/keys`, where the audit chain's head record is kept too), written by the re-seal job and read by the
  server at start. Purpose binding guards against someone who can write to the database without the key; such
  a person could delete a database row and bring back the Fernet reading, but cannot reach the keys volume.
  The marker must sit where someone who can write to the database but has no access to the host cannot reach
  it: the keys volume, beside the audit chain's head record.
- **The database copy.** The database may hold a copy of the list, for display only. If the two disagree, the
  reader takes the retired side: a purpose that either one lists is retired, so a copy that lists less, or is
  missing, retires nothing less.
- **Restoring a backup.** A backup holds the keys volume and the database of the same moment, and a restore
  puts both back, so the marker that was true for those values comes back with them. A database restored from
  before a purpose was stamped, beside a keys volume that lists it, holds older values that the reader refuses
  for that purpose: restore the keys volume of the same backup, or enter those values again.
- **A missing marker.** A marker file that is missing after one was written (the keys volume restored from an
  older backup, for example) is reported at start, and never read as "nothing retired". How the server knows
  that one was written, from a record of it in the audit chain or from the database copy for example, is for
  the re-seal job to settle; the rule is that a missing file is never taken for an empty list.
- **Who stamps it.** Only the job that walks the places of section 2 (section 10), and only after it has sealed
  again in this format every stored value of that purpose, in every place the purpose names (for the mail
  relay password: the earlier mail settings too, or it clears them). A purpose with a store that it cannot
  walk, such as a short-lived sign-in state store, is stamped only once every value written there before the
  writer was on has expired.
- **What it changes.** Both readers, for a retired purpose, refuse every non-empty value that is not of this
  family as **invalid** with the step `retired` (section 8, step 3), and never open it as a Fernet token or use
  it as legacy plaintext. A value of this format opens as before; an empty value answers as before.
- **It only grows.** A purpose is never taken off the list. Moving a value back to Fernet is not supported.
- **Older images.** An image older than the marker ignores it and would still take a Fernet token. The data
  marker of section 11 (its first point) keeps such an image from starting on data with values of this format,
  and the retirement marker is never stamped before that data marker.

**Status.** No build carries the marker yet: it ships with the job that seals the stored values again, after
the writer is on. Until then every purpose's older readings are open, and the limit of sections 1 and 5 holds
for every purpose. The refusal vectors already hold what a reader that carries the marker answers (section 14).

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
row                              00000000-0000-4000-8000-000000000001
nonce (hex)                      000102030405060708090a0b
plaintext                        DOCKVAULT-TEST-ONLY-SMTP
HKDF salt                        dockvault-sealed-secret-v1
HKDF info                        dockvault-sealed-secret-key:1
key (hex)                        0648ad0f7c14d7db2ce49cfcfcf22dc64a24d93ce8757c810d8843b62d1a1e03
associated data                  dvss1:k1:mail-relay-password:00000000-0000-4000-8000-000000000001
sealed                           dvss1:k1:AAECAwQFBgcICQoL56ICC-6JAxXw0F11DdusAdKgKYUMANS_iRhQtIgMwL9ROwHVwzewsg
```

## 14. Vectors

`tests/fixtures/crypto/sealed-secret-v1/` holds two files, pinned by `manifest.json`:

- `sealed-secret-v1.json`: values that open. One per purpose, text beyond ASCII, the shortest and the longest
  secret, key version 2 under another key and under the same key text, the highest key version, and the
  earlier mail settings' row. Each gives the deployment key, the key version, the purpose, the row (none for
  the ID token), the nonce, the plaintext, the derived key, the associated data and the sealed text (the
  longest by its length and SHA-256).
- `sealed-secret-v1-refusals.json`: values a reader holding key version 1 refuses or leaves to the older steps,
  each with its answer (`unsupported`, `invalid`, or `other` for a value that is not of this family) and, for a
  refusal, the step of section 8 that refuses it. Among them: every step's refusal, each part of the body
  changed, another purpose, another row of the same purpose, a value sealed without its row, a body
  relabelled to another key version, a seal of nothing, a Fernet token under the same deployment key, and
  legacy plaintext. A vector with a `retired` list is read by a reader whose retirement marker (section 11.1:
  the file on the keys volume, with any purpose its database copy adds) holds those purposes: a Fernet token
  or legacy plaintext for a retired purpose answers `invalid` at the step `retired`, and the same token where
  only another purpose is retired answers `other`.

A reader in the server must answer every vector as given. The one exception until the marker ships: a build
that carries no retirement marker answers a vector with a `retired` list as `other`, as if no purpose were
retired.
