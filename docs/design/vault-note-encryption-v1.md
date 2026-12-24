# Notes encrypted in the browser: the format

**Status: format fixed, not written yet.** The browser's library (`static/js/ecc_crypto.js`) reads and writes it and the
vectors in `tests/fixtures/crypto/note-v1/` pin it. No route stores it and no page offers it so far.

A note's title and text are encrypted together in the browser, under a new key at every save. That key is wrapped for the
note's owner. The server keeps both and can open neither. A public link to a note holds a copy, encrypted under a key that
stands in the link's address after the `#`, which a browser does not send.

The key words MUST and MUST NOT are used as in RFC 2119.

## 1. What it protects, and what it does not

A server, or whoever reads its database or a backup, does not learn a title or a text encrypted this way. Bytes moved
within the database do not open: not in another note's place, not for another owner, not under another revision number, not
as a link.

It does not say who wrote a note. A wrap is made with the owner's public key, which is no secret, so a dishonest server can
make a note of its own and put it in the list. It can leave a note out, and it can send an older revision whole, with that
revision's own number: a browser that saw a newer one can tell, one that never did cannot. And the server delivers the page
that does all this. The same is true of a zero-knowledge vault, except that a vault's key is chosen once and shared.

Nor does it say who made a link. A dishonest server can put a key of its own in the place of the owner's copy of a link's
key, and an owner who copies the address again then passes on one that opens the server's text. The address shown when
the link is made comes from the browser that made it.

Nothing here protects against a quantum computer until a wrap of section 4.2 is written. No text of the product may say
otherwise.

## 2. The parts

| Part | Stored | What it is |
|---|---|---|
| `K` | nowhere | 32 random bytes, made for one save of one note, or for one link |
| sealed text | server | the block of section 3, sealed under `K` with content format version 2 (section 5) |
| sealed key | server | `K` wrapped for the note's owner, purpose `0x08` (section 4) |
| a link's key | in the link's address | `K` of a link (section 6) |
| the owner's copy | server | `K` of a link wrapped for its owner, purpose `0x09` (section 4) |

A writer MUST make a new `K` for every save. It never writes under a key it was given: a server could hand a browser a
wrap of a key the server knows, and everything written under it afterwards would be readable.

## 3. The block

What is encrypted, before encryption:

```
"DVN1"                       4 bytes: 44 56 4e 31
saved at                     u64, big-endian: milliseconds since 1970-01-01T00:00Z, at most 8,640,000,000,000,000
title                        u32, big-endian: length in bytes; then that many bytes, UTF-8
text                         the same
message                      the same
zeros                        up to the block's size
```

The block's size is one of 512, 1,024, 2,048 and 4,096 bytes or a larger multiple of 4,096, and at most 8,388,608. A writer
takes the smallest that holds the fields. A reader accepts any of these sizes that holds them, so that a later writer may
hide more of the length without a new format.

The largest block has room for every note the server takes. An administrator can allow a text of up to 1,000,000
characters; with a title of 255 and a link's message of 500, at most four bytes each, and the fixed bytes, that is less than
half of it. A text of up to 2,000,000 characters of any kind would fit, and a limit above that needs another version of this
format.

`message` is what a link's owner writes to whoever opens the link. In a note it is empty.

A writer MUST refuse text that is not well-formed Unicode (half of a surrogate pair): it would come back changed. A reader
MUST refuse, as damaged, a block

- of another size, or that does not begin with `DVN1`,
- whose time is above the bound,
- with a length that reaches past its end,
- with a field that is not valid UTF-8 (a byte order mark is an ordinary character and is kept),
- with a byte other than zero after the last field,
- of a note, with a message.

The server sees the size of the block, so a short note's length is not to be seen and a longer one's to 4 KiB.

## 4. The wraps: version 4 of the `DVZ2` family

Version 2 gave the wraps their purposes, and a new purpose is a new version
(`vault-client-crypto-errors-v1.md`, the amendment of 2026-11-25). A page from before version 4 therefore calls these wraps
newer, not damaged. The purposes go on from version 2's: no number has two meanings.

| Kind | Purpose | P-384 suite | Hybrid suite |
|---|---|---|---|
| `wrap-note`: a note's key for its owner | `0x08` | `0x0261` `dv-wrap-note-p384-gcm-v4` | `0x0262` `dv-wrap-note-mlkem1024-p384-v4` |
| `wrap-notelink`: a link's key for its owner | `0x09` | `0x0271` `dv-wrap-notelink-p384-gcm-v4` | `0x0272` `dv-wrap-notelink-mlkem1024-p384-v4` |

Header, eight bytes: `44 56 5a 32 | 04 | purpose | suite (u16, big-endian)`.

What a wrap is bound to:

| | subject id | recipient id | revision |
|---|---|---|---|
| `wrap-note` | the note | the note's owner | the note's revision, 1 to 2,147,483,647 |
| `wrap-notelink` | the link | the link's owner | 1, always: a link never changes |

The caller states kind, suite and all three from what it asked for, and for a hybrid wrap the generation and the public
key of the reader's own key. A reader MUST compare the header with them and MUST NOT take any of them from the wrap. To
choose which of a person's keys to use, a page may read the suite from the header; the suite is then what it states.

Both are stored as base64 in one spelling: the standard alphabet, padded, no whitespace, and the bits the last character
has to spare are zero.

### 4.1 P-384

```
wrap      header (8) | E (97) | nonce (12) | sealed (48)                                    165 bytes
E         one-time P-384 public key, uncompressed (first byte 04), made for this wrap
context   subject id 00 recipient id 00 revision                      ids: 36 characters, ASCII, put in lowercase
                                                                      revision: u32, big-endian
Z         ECDH(one-time private key, recipient's P-384 public key)    48 bytes, the x coordinate
key       HKDF-SHA256(ikm Z, salt "dockvault-zk-envelope-v2-salt-01", info, 32 bytes)
info      "dockvault-zk-note-key-v4" 00 context                       purpose 08
          "dockvault-zk-note-link-key-v4" 00 context                  purpose 09
sealed    AES-256-GCM(key, nonce, K, AAD = header | context)          32 + 16 bytes
```

The recipient's key is the P-384 key of their account, the one their vaults' keys are wrapped to. This is the construction of
the version-2 link token (`wrapLinkTokenV2` in `static/js/ecc_crypto.js`) with a suite in the header, a revision in the
context and names of its own. As there, `E` is not in the AAD: the point with the other y coordinate gives the same `Z` and opens to the same `K`.
That changes nothing a server could not do by keeping the wrap as it is.

### 4.2 Hybrid (ML-KEM-1024 with P-384)

The body, the key schedule and the context of version 3 (`vault-zk-hybrid-wrap-v3.md`, sections 4 to 6), with these values:

```
wrap      header (8) | KEM output (1,665) | sealed (48)                                     1,721 bytes
label     "dv-w4-note"        purpose 08
          "dv-w4-link"        purpose 09
```

The ten context fields, in version 3's order and each after its u16 length: label; header (with version `04`); subject type,
`06` for a note and `02` for a link to a note; subject id; recipient type `01`; recipient id; recipient's key suite `01 02`;
generation of that key (u32); SHA-384 of the public key; revision (u32), where version 3 has the epoch.

**This release reads it and has no writer for it in any page.** A writer waits until vaults are written to a hybrid key, and
until what a person is told at the loss of that key counts notes.

## 5. The sealed text

Content format version 2 without a change (`vault-zk-envelope-v2.md`, section 7), purpose `0x04`, chunk size 1,048,576,
with `K` in the place of the vault's key:

| Slot of the format | A note | A link |
|---|---|---|
| vault id | the owner's account id | the link's id |
| object id | the note's id | the link's id |
| epoch | the revision | 1 |

Every `K` seals one text, so an attempt token that came twice would not matter; one is still drawn each time. The sealed text
is 56 bytes longer than a block of up to 1 MiB, and 28 more for each further MiB begun. It is raw bytes; where it is sent as
text, it is base64.

A reader MUST refuse a sealed text of more than 8,389,000 bytes, as damaged, before it decrypts it. It takes the chunk
size from the header, as the format does, and does not insist on the writer's.

## 6. A link's address

```
https://<vault>/l/<token>#<K, base64url without padding>
```

43 characters. The last one has two bits to spare, which are zero, so a key has one spelling. A reader MUST refuse
anything else before it asks the server for the text: opening a link may use up one of its views.

The part after the `#` is not sent in a request. A page MUST NOT put it into one, nor into a message, a log or a stored
record. Whoever has the whole address and passes the link's PIN or password, which the server checks, can read the text.

## 7. The order of a reader

For a wrap: the magic and the version; the purpose; the suite; the length and the spelling; the one-time point or the KEM
output; the context; the seal. For a note: the wrap, then the sealed text, then the block.

The version is read from the first eight bytes alone, decoded by themselves: a later version is *unsupported* whatever
follows them, no valid base64 included, and fewer than eight bytes are of no version. A suite the stated kind does not have
is refused by the rule of version 3 (its section 11, step 3).

| What is wrong | Answer |
|---|---|
| a version above 4; a suite, stated and in the header, that this build does not have at all | `WRAP_UNSUPPORTED` |
| magic, an earlier version, purpose, any other wrong suite, length, spelling, point | `WRAP_INVALID` |
| a stated id that is no UUID, a stated revision or generation outside its range | `WRAP_INVALID` |
| the wrap's seal does not open | `WRAP_FAILED` |
| a sealed text of a later version of the content format | `CONTENT_UNSUPPORTED` |
| a sealed text above the bound, or of a wrong framing | `CONTENT_INVALID` |
| the sealed text's seal does not open | `CONTENT_AUTH_FAILED` |
| the block breaks a rule of section 3 | `CONTENT_INVALID` |
| a link's key is not 43 characters in the one spelling | `INVALID_INPUT` |
| anything a writer refuses: text, time, size, id, revision | `INVALID_INPUT` |

A page never shows part of a note: title and text come out together or not at all.

## 8. Vectors

`tests/fixtures/crypto/note-v1/`, made by `tests/fixtures/crypto/tools/gen_note.py` from `tests/note_reference.py`, which was
written from this document and not from the browser's code. They hold whole notes and links with every intermediate value, both
suites, the sizes at each edge, and refusals, each with the answer it must get.
