# Notes encrypted in the browser: the format

**Status: format fixed, in use from 0.43.0 on** where a deployment offers it (`NOTES_ENCRYPTION`) and a person chooses
it. The browser's library (`static/js/ecc_crypto.js`) reads and writes it and the vectors in
`tests/fixtures/crypto/note-v1/` pin it.

A note's title and text are encrypted together in the browser, under a new key at every save. That key is wrapped by
the note's owner for themselves. The server keeps both and can open neither. A public link to a note holds a copy,
encrypted under a key that stands in the link's address after the `#`, which a browser does not send.

The key words MUST and MUST NOT are used as in RFC 2119.

## 1. What it protects, and what it does not

A server, or whoever reads its database or a backup, does not learn a title or a text encrypted this way, and cannot
make one that opens as the owner's. Bytes moved within the database do not open: not in another note's place, not for
another owner, not under another revision number, not as a link. A text changed or exchanged under the same key does
not open either, whoever did it: the owner's wrap names the one text it was made for, and so does a link's address.

A copy for somebody else (section 4.4) is encrypted to the key the server states as theirs. A server that states a key of
its own instead can read that copy, until people compare each other's keys. The note it was made from stays closed.

What stays open:

- **The page.** The server delivers the code that does all this. A page that was changed can read every note opened
  with it, and can write in its owner's name. The same is true of a zero-knowledge vault. Whoever opens a link has no
  way to check the page at all. A server can also send a visitor on to the same address with something else after the
  `#`, and then show words of its own there as a link that is not encrypted, or ask for a PIN that the link does not
  have. What is typed for a PIN or a password goes to the server.
- **The visitor's browser.** Its history, and what it keeps to bring tabs back, hold the whole address on the disk, also
  after the page took the key out of the address bar. No page can prevent that. A PIN, an end date or a number of views
  limits what the next person at that computer can do with it.
- **Old states.** A server can leave a note out, bring back one that was deleted, and send an older revision whole, with
  that revision's own number. A browser that saw a newer one can tell; one that never did cannot, and none can for a
  note that was deleted in it (section 8.2).
- **Who has the private key.** Whoever has a person's private key can read their notes and write new ones that pass as
  theirs.
- **What rests on the passphrase.** The server keeps the private key encrypted under the person's passphrase. Whoever
  has its database can try passphrases on a computer of their own, as many as they can pay for. And a server can hand
  out a pair the person had before, which opens where the passphrase stayed the same: new notes are then encrypted for
  a key somebody may have. Both are true of a zero-knowledge vault too.
- **What the server still learns:** how many notes and links a person has, which notes have links, the size class of
  each (section 3), when each was saved and how often, who opened a link and when. Backups made before a note was
  encrypted still hold its words.
- **What the server says beside a note** is its word and no more: which key a note is for, which of them it calls
  encrypted, and who sent a copy that its receiver has encrypted again as their own.
- **A public link** is a text on the organisation's own address that its operator cannot read. To judge or take down
  one, the operator needs the whole address, the part after the `#` included, from whoever has it. When it says it was
  saved is the writer's claim. A page shows its text as plain text and never as markup.

Nothing here protects against a quantum computer until a wrap of section 4.2 is written, and a copy for somebody else is
not protected then either: it has no such form (section 4.4). No text of the product may say otherwise.

## 2. The parts

| Part | Stored | What it is |
|---|---|---|
| `K` | nowhere | 32 random bytes, made for one save of one note, or for one link |
| sealed text | server | the block of section 3, sealed under `K` with content format version 2 (section 5) |
| sealed key | server | `K` wrapped by the note's owner for themselves, purpose `0x08` (section 4) |
| a link's key | in the link's address | `K` of a link (section 6) |
| the owner's copy | server | `K` of a link wrapped by its owner for themselves, purpose `0x09` (section 4) |

A writer MUST make a new `K` for every save. It never writes under a key it was given: a server could hand a browser a
wrap of a key the server knows, and everything written under it afterwards would be readable.

A writer makes the sealed text first and then its wrap, which is bound to it. Before it hands anything over it MUST read
back what it made, in the way of a reader, and compare title, text, message and time with what it was given. Where that
fails, nothing is sent, and the words stay where the person typed them. A wrap for somebody else opens for nobody but
them: there a writer reads back the sealed text, under the `K` it wrapped.

## 3. The block

What is encrypted, before encryption:

```
"DVN1" and 28 zero bytes     32 bytes: 44 56 4e 31 00 00 ... 00
copies                       1 byte: 00 in this version
saved at                     u64, big-endian: milliseconds since 1970-01-01T00:00Z, at most 8,640,000,000,000,000
title                        u32, big-endian: length in bytes; then that many bytes, UTF-8
text                         the same
message                      the same
zeros                        up to the block's size
```

Without its three texts a block has 53 bytes. Its size is one of 512, 1,024, 2,048 and 4,096 bytes or a larger
multiple of 4,096, and at most 8,388,608. A writer takes the smallest that holds the fields. A reader accepts any of
these sizes that holds them, so that a later writer may hide more of the length without a new format.

**The 32 fixed bytes** make the key part of what is checked. AES-GCM does not: whoever draws two keys can make one
sealed text that both open, and two people who were given the two addresses of one link would read two texts. With the
first 32 bytes fixed, whoever wants that has to search some 2^128 keys for two that fit. The owner of a note or a link
is protected by the wrap, which names its text; whoever opens a link never sees a wrap, and has these bytes alone.

**Copies** says who can open the text beside the person it was written for. `00` means that nobody but the people
themselves has a copy. A page that finds anything else is too old for this item: it does not write over it, and it
says that a newer version wrote it. The byte is encrypted with the text, so a server cannot change what it says.

The largest block has room for every note the server takes. An administrator can allow a text of up to 1,000,000
characters; with a title of 255 and a link's message of 500, at most four bytes each, and the fixed bytes, that is
less than half of it. A text of up to 2,000,000 characters of any kind would fit, and a limit above that needs another
version of this format.

`message` is what a link's owner writes to whoever opens the link. In a note it is empty, and a writer that is given
one for a note MUST refuse it rather than drop it.

A writer MUST refuse text that is not well-formed Unicode (half of a surrogate pair): it would come back changed. A
reader goes in this order:

1. `DVN` and another fourth byte: a later layout. *Unsupported*, whatever follows, its size included, and never opened.
2. A size that is none of the above, or 32 first bytes that are not the fixed ones: damaged.
3. Copies other than `00`: *unsupported*, before anything after it is looked at.
4. A time above the bound; a length that reaches past the end; a field that is not valid UTF-8 (a byte order mark is an
   ordinary character and is kept); a byte other than zero after the last field; in a note, a message: damaged.

**Every later layout of this block, and every block of another feature that is encrypted under a key of its own, MUST
begin with its four bytes and 28 zero bytes, and no reader opens one without them.** AES-GCM does not tie a text to one
key: somebody who chooses both keys can make a text whose seal is right under each. What stops a second meaning is
that both would have to begin with the same 32 bytes.

The server sees the size of the block, so a short note's length is not to be seen and a longer one's to 4 KiB. A
writer with finer or coarser steps needs no new format as long as its sizes are among those above.

## 4. The wraps: version 4 of the `DVZ2` family

Version 2 gave the wraps their purposes, and a new purpose is a new version (`vault-client-crypto-errors-v1.md`, the
amendment of 2026-11-25). A page from before version 4 therefore calls these wraps newer, not damaged. The purposes go
on from version 2's: no number has two meanings (`vault-crypto-suite-registry.md`, section 9, has the list and those
held for later).

| Kind | Purpose | P-384 suite | Hybrid suite |
|---|---|---|---|
| `wrap-note`: a note's key for its owner | `0x08` | `0x0261` `dv-wrap-note-p384-gcm-v4` | `0x0262` `dv-wrap-note-mlkem1024-p384-v4` |
| `wrap-notelink`: a link's key for its owner | `0x09` | `0x0271` `dv-wrap-notelink-p384-gcm-v4` | `0x0272` `dv-wrap-notelink-mlkem1024-p384-v4` |
| `wrap-notecopy`: the key of a copy sent to a person | `0x0f` | `0x02c1` `dv-wrap-notecopy-p384-gcm-v4` | none (section 4.4) |

Header, eight bytes: `44 56 5a 32 | 04 | purpose | suite (u16, big-endian)`.

What a wrap is bound to:

| | subject id | recipient id | revision | text |
|---|---|---|---|---|
| `wrap-note` | the note | the note's owner | the note's revision, 1 to 2,147,483,647 | the SHA-384 of the whole sealed text |
| `wrap-notelink` | the link | the link's owner | 1, always: a link never changes | the same |
| `wrap-notecopy` | the copy, a note of its own | the person it was sent to, who owns the copy | the copy's revision | the same |

The caller states kind, suite, both ids and the revision from what it asked for, and for a hybrid wrap the generation
and the public key of the reader's own key. A reader MUST compare the header with them and MUST NOT take any of them
from the wrap. To choose which of a person's keys to use, a page may read the suite from the header; the suite is then
what it states. The SHA-384 is of the exact bytes the reader received and goes on to decrypt.

Both are stored as base64 in one spelling: the standard alphabet, padded, no whitespace, and the bits the last character
has to spare are zero.

Every wrap of version 4 is made by somebody, its **sender**, and is bound to the sender's key. For the first two kinds
the sender is the recipient: the owner wraps for themselves. The third is for somebody else (section 4.4).

### 4.1 P-384

```
wrap      header (8) | E (97) | nonce (12) | sealed (48)                                    165 bytes
E         one-time P-384 public key, uncompressed (first byte 04), made for this wrap
context   subject id 00 recipient id 00 revision                      78 bytes
                                                                      ids: 36 characters, ASCII, put in lowercase
                                                                      revision: u32, big-endian
Z         ECDH(one-time private key, recipient's P-384 public key)    48 bytes, the x coordinate
S         ECDH(sender's private key, recipient's P-384 public key)    48 bytes, the x coordinate
info      "dockvault-zk-note-key-v4" 00 context E R P H               purpose 08
          "dockvault-zk-note-link-key-v4" 00 context E R P H          purpose 09
          "dockvault-zk-note-copy-key-v4" 00 context E R P H          purpose 0f
          R: the recipient's public key, P: the sender's              97 bytes each, uncompressed
          H: SHA-384 of the sealed text                               48 bytes
key       HKDF-SHA384(ikm Z | S, salt "dockvault-zk-envelope-v2-salt-01", info, 32 bytes)
sealed    AES-256-GCM(key, nonce, K, AAD = header | context)          32 + 16 bytes
```

A reader works out `Z` from its private key and `E`, and `S` from its private key and the sender's public key. For a
wrap to oneself `R` and `P` are both the owner's public key, and `S` is the ECDH of the owner's key pair with itself: a
value nobody without the private key can work out, so nobody else can make the wrap.

The recipient's key is the P-384 key of their account, the one their vaults' keys are wrapped to. Every part of `info`
after the label has one length, so no two sets of values give the same bytes. The point with the other y coordinate
gives the same `Z`, and another `info`: it does not open.

`E` MUST be a point of the curve; one that is not is refused before anything is worked out with it.

A page's private key does not leave the browser and shows no public half. The public half MUST be the one worked out
from the private key when that key was opened or made, or be compared there with both of its coordinates. It MUST NOT
be taken from the server at any other time. With a point of its own choosing a server can work out `S`; with the owner's
point and the other y coordinate, a note passes its read-back and does not open later. The browser's library works it
out where it imports the key, and refuses any other, in every reader and every writer.

`S` MUST NOT leave the browser, and MUST NOT be used but as input to a derivation with a label of
its own. An operation that hands out what a private key agrees on with a public key the caller names would hand out
`S`; no page and no route has one.

### 4.2 Hybrid (ML-KEM-1024 with P-384)

The body and the context of version 3 (`vault-zk-hybrid-wrap-v3.md`, sections 4 to 6), sealed by the owner for
themselves with HPKE's mode for a pre-shared key (RFC 9180, section 5.1.2):

```
wrap      header (8) | KEM output (1,665) | sealed (48)                                     1,721 bytes
label     "dv-w4-note"        purpose 08
          "dv-w4-link"        purpose 09
mode      01
psk       HKDF-SHA384(ikm Q, no salt, info "dockvault-zk-self-psk-v4", 48 bytes)
          Q: the 32-byte seed of the owner's hybrid key
psk_id = "dv-w4-self"
```

The context has eleven fields, each after its u16 length. Ten are in version 3's order: label; header (with version
`04`); subject type, `06` for a note and `02` for a link to a note; subject id; recipient type `01`; recipient id;
recipient's key suite `01 02`; generation of that key (u32); SHA-384 of the public key; revision (u32), where version
3 has the epoch. The eleventh is the SHA-384 of the sealed text.

**This release reads it and has no writer for it in any page.** A writer waits until vaults are written to a hybrid
key, and until what a person is told at the loss of that key counts notes.

**Who wrote it, against a quantum computer.** The hybrid wrap stands on the seed, which no public key gives away, so a
quantum computer does not make one. It does make P-384 wraps in anybody's name. That a note was written by its owner
may therefore be claimed against one only when a page refuses `0x0261` and `0x0271` for a person of whom it has seen
hybrid wraps, and it remembers that itself, as in section 8.2, and not from the server's word. No page does so yet.

**Two uses of the seed.** The seed is what ML-KEM's key pair comes from, by SHAKE-256, and RFC 9180 (section 9.2.3) says
that such an input is used nowhere else. The pre-shared key is a second use. It stands because the two go through
different functions, SHAKE-256 and HKDF with SHA-384, the second under a label that serves nothing else: knowing either
result says nothing of the other. No further derivation may take the seed.

A pre-shared key made from one person's seed proves something to that person alone. **For a wrap to somebody else no
hybrid form is defined**, and a reader MUST NOT accept one.

### 4.3 Which key a wrap is for

The server keeps beside each wrap which key of the person it was made for, and tells the reader. Of a copy it keeps who
sent it: an account's key is set up once and never replaced, so that says which key the sender's was. A reader checks its own key against what it is told. A wrong key of the
sender is not told apart from a changed text: both are `WRAP_FAILED`. For a hybrid wrap the caller may leave out the
stored public key: the reader works out its own, and the wrap is bound to it.

Wrapping `K` again for a new key of the same person is allowed, and is the one case in which `K` lives longer than a
save: the page opens the old wrap and the text, checks the new public key as it checks any key of its own, and writes
a wrap and never a new text. It takes nothing back from whoever had the old key and a copy of the old wrap.

### 4.4 A wrap for somebody else

The construction is section 4.1's, with two people in it: `P` is the sender's public key, `R` the recipient's, and `S`
what their pairs agree on. The browser's library makes and opens one (`wrapKeyFor`, `unwrapKeyFrom`). `wrap-notecopy`
is the first kind that has it, for a copy of a note sent to a person: the sender makes the copy's id and a new `K`,
seals the text as the recipient's note (section 5, with the recipient as its owner), and wraps `K` for the recipient
(`sealNoteCopy`, `openNoteCopy`; section 8.6 has what the pages and the server do with one). Other features have kinds
of their own (`vault-crypto-suite-registry.md`, section 9). These hold for all of them:

- **Both keys are always stated.** The recipient's to a writer and the sender's to a reader are arguments nobody may
  leave out, for oneself too: a key that was not found would else become one's own, and the wrap open for nobody.
- **A recipient's id and key come from one look at that person.** Both are in the wrap, and nothing in it says that they
  belong together. With another's key the wrap opens for that other person, whatever id it names.
- **The sender's id is not in the wrap, only their key.** A reader's page MUST take the sender's key from its own look at
  the person it shows as the sender, never from what stands beside the wrap: a server that calls the item Carol's and
  hands out Bob's key would else have Bob's words shown as Carol's. Where the item itself does not say who made it (an
  answer to an invitation), the sealed text names them, and the page compares.
- The sender's private key and the recipient's public key give `S`, and both keys stand in `info`.
- **A wrap made later MUST be over the text its writer has opened.** Everybody who was given `K` can seal another text
  under it. A writer that took the hash of a text from the server would vouch for whatever text that is. So it opens
  its own wrap, which names the true text, opens that text, and hashes those bytes. A function that makes a wrap takes
  the sealed text and no hash.
- `S` is the same for both of two people, so each can make a wrap that looks as if the other had sent it to them. That
  a person sent a copy is therefore believable to whoever received it, and is no proof to a third person. Until people
  compare each other's keys, whose key it is remains the server's word.
- Whoever has the recipient's private key can make a wrap that passes, to that recipient, as sent by anybody. Where
  several people hold the recipient's key (a vault's, an organisation's), a wrap says that one of them or the sender
  made it, and not which.
- The recipient's browser seals the text again as their own when they keep it. From then on "sent by" is the server's
  word: the new wrap names its owner alone.
- **A copy for a vault or an organisation is never made of a text whose *copies* byte is `00`.** The byte says that
  nobody else has the key, and it cannot be changed in a sealed text. Such a copy takes a new text with another byte,
  under a new `K`.
- A server that keeps a copy of a key can read the text, hide it, or bring back an older state of it. It cannot make a
  text that opens as its owner's.

## 5. The sealed text

Content format version 2 without a change (`vault-zk-envelope-v2.md`, section 7), purpose `0x04`, with `K` in the
place of the vault's key. A writer's chunk size is 1,048,576, and no writer may take a smaller one: the bound below
counts on it.

| Slot of the format | A note | A link |
|---|---|---|
| vault id | the owner's account id | the link's id |
| object id | the note's id | the link's id |
| epoch | the revision | 1 |

Ids are UUIDs of 36 characters, put in lowercase. The writer's browser draws the id of a note and of a link; a writer
does not take one from the server for a new note, since the server could name a place it holds other bytes for.

Every `K` seals one text, so an attempt token that came twice would not matter; one is still drawn each time. The
sealed text is 56 bytes longer than a block of up to 1 MiB, and 28 more for each further MiB begun; the largest block
gives 8,388,860 bytes. It is raw bytes; where it is sent as text, it is standard base64, padded, and the reader is
given the bytes.

A reader looks at the version first: a later one is *unsupported* at any size. It MUST then refuse a sealed text of
more than 8,389,000 bytes, as damaged, before it decrypts or hashes it. This holds for whoever hashes a text it was
sent, too. It takes the chunk size from the header, as
the format does, and does not insist on the writer's.

## 6. A link's address

```
https://<vault>/l/<token>#<K (32 bytes) | the first 16 bytes of the SHA-384 of the sealed text, base64url>
```

48 bytes are 64 characters with no bit to spare and no padding, so an address has one spelling. A reader MUST refuse
anything else before it asks the server for the text: opening a link may use up one of its views. An address with the
key alone (43 characters) is none.

**The page that opens a link MUST compare the 16 bytes with the text it was sent before it decrypts it.** Everybody who
has the address has `K`, the operator who was given it to judge the link among them, and could seal another text under
it. With the comparison that text opens under no address that was given out before. A link never changes, so its
address never has to.

So an address proves that nobody but the person who made the link chose the text. It does not prove more: that person
could prepare two texts for it before giving it out.

The part after the `#` is not sent in a request. A page MUST NOT put it into one, nor into a message, a log or a
stored record, and the page that opens a link takes it out of the address bar and of the tab's history once it has
read it. A log line that holds a link's address, pasted or in a report, is served without that part. Some mail filters
and chats write `%23` for the `#`. The browser then asks for the page with the key in the path, which no page can
prevent, and a proxy's log may keep it. The page MUST still not send it on: it takes what follows the first `%23` (or
`%2523`, and so on) as the key, and looks for it before it decodes anything. What follows 64 characters of a key and
cannot be of one (a full stop, a bracket, `&utm_...`) MAY be cut off by the page; what remains is held to the one
spelling. Whoever has the whole address and passes the link's PIN or password, which the server checks, can read the
text.

The owner's page builds the address from its own origin and the token alone, and MUST refuse a token that is not 6 to 64
letters and digits: with other characters in it, or with an address the server names, the key could go to another server.

The owner's browser shows the address again from the owner's copy of the key. For that it needs the SHA-384 of the
link's sealed text, which the server may give: with any other the copy does not open, so the address it makes is the
one that was given out.

## 7. The order of a reader

For a note:

1. the *input*: the sealed text is bytes;
2. the reader's *own key*;
3. the wrap's header: the *version*, the *purpose*, the *suite*; then its *length and spelling*;
4. the sealed text's version (*text version*) and size (*text size*);
5. the SHA-384 of the sealed text exactly as it was received;
6. the wrap: its one-time *point* or KEM output, the *context*, the *seal*;
7. the sealed text: its framing (*text framing*) and seal (*text seal*);
8. the *block*, in the order of section 3.

For a wrap for somebody else (section 4.4) 1 to 6, with the *sender*'s key between the context and the seal. For the
owner's copy of a link's key the same as for a note without 4, 7 and 8. For a link: the input, the *address*, the link's id,
then 4, the *text hash* (the 16 bytes of the address), 7 and 8.

The version of a wrap is read from the first 11 characters alone, which hold the header's eight bytes: each of them
MUST be of the standard alphabet, and none is passed over. A later version is *unsupported* whatever follows them, no
valid base64 included, and fewer than 11 are of no version. A suite the stated kind does not have is refused by the
rule of version 3 (its section 11, step 3): a suite this build has for another kind is a wrong one, not a newer one.

A stated suite the kind does not have asks for no type of key: the step of the suite answers it. The same holds for the
kind's hybrid suite where the reader has a P-384 key. That is a wrap of a later page, for a key this one does not
have, and the answer is *unsupported*. So a page states the suite the header names, and tells the person to load the
page again, not that their note is damaged. The reader of section 4.4 looks at the header itself where the caller
states none: the first hybrid wrap to somebody else is then *unsupported* for every page from before it, whatever its
length. A suite the reader has, in another length than its own, is damaged.

| Step | What is wrong | Answer |
|---|---|---|
| input | what should be bytes is not; a stated hash is not of 48 bytes; a link's stated id is no UUID | `INVALID_INPUT` |
| address | what stands after the `#` is not text of 64 characters in the one spelling | `INVALID_INPUT` |
| own key | none, or not of the suite's type: a page after a lock; a public half that is not its own | `KEY_UNUSABLE` |
| own key | not the hybrid key the server names for the person | `KEY_MISMATCH` |
| version | above 4 | `WRAP_UNSUPPORTED` |
| suite | stated and in the header, one this build does not have at all, or the hybrid one for a P-384 key | `WRAP_UNSUPPORTED` |
| version | a wrap that is no text | `WRAP_INVALID` |
| version, purpose, suite, length and spelling, point | anything else wrong with it | `WRAP_INVALID` |
| context | a stated id that is no UUID, a stated revision or generation outside 1 to 2,147,483,647 | `WRAP_INVALID` |
| sender | the sender's key, as the server states it, is no point of P-384 in its one spelling | `WRAP_INVALID` |
| seal | the wrap does not open | `WRAP_FAILED` |
| text version | a later version of the content format | `CONTENT_UNSUPPORTED` |
| text hash | a link's text is not the one its address names | `CONTENT_AUTH_FAILED` |
| text size, text framing | above the bound; not the content format | `CONTENT_INVALID` |
| text seal | the text does not open under the key its own wrap holds | `CONTENT_AUTH_FAILED` |
| block | a later layout, or copies this version does not know | `CONTENT_UNSUPPORTED` |
| block | any other rule of section 3 | `CONTENT_INVALID` |
| | anything a writer refuses: its key, a text, a note's message, a time, a size, an id, a revision | `INVALID_INPUT` |
| | *saved at* or a link's message left out: no error, a writer takes the present time and no message | |
| | what a writer made does not read as what it was given | `CRYPTO_OPERATION_FAILED` |
| | the browser or its library cannot do it, or failed | `CRYPTO_UNAVAILABLE`, `CRYPTO_OPERATION_FAILED` |

**What `WRAP_FAILED` means.** Another key, another place, or a text or a wrap that was changed: one bit changed in a
sealed text now shows here, before the text is touched. A page MUST NOT say of it that the note cannot be opened with
the person's key. Where the server names the key a wrap is for and it is the reader's own, what a page can say is that
the note is damaged or was changed. Where it names another key, that is the server's word, and where it names none, a
page says that the note does not open and that either may be the reason. `CONTENT_AUTH_FAILED` in a note is a writer's
mistake, since the wrap that opened names this very text; in a link it is damage, or a text or an address that belongs
to another link.

A page never shows part of a note: title and text come out together or not at all.

## 8. What the page and the server add

### 8.1 Saving

- The server keeps a note's revision and takes a save only if the revision it was based on is the one it has. Two
  saves can carry one number, from two devices or from a restored backup, so a page names **number and text**: it
  keeps the first 16 bytes of the SHA-256 of the sealed text beside each number.
- A save whose answer was lost may have been stored. A page that says "not saved" asks what the server has, number and
  text, before it saves again.
- A route that takes a sealed note refuses a field it does not know. A later page that sends a copy of the key would
  otherwise believe it was kept.
- Saving needs the private key. Where it was locked away while a person was writing, the page asks for it at the save,
  and what was typed stays. Everything else goes from the page with the key: opened titles and texts, an editor in
  which nothing was changed, a question that names a note, and the address of a link, also of one still being made.
- A readable note that becomes encrypted loses its words wherever they still stand: in a list that was on its way, and
  in another tab of the same browser, which hears of it by what the first one remembers (8.2). It looks once more at a
  lock.

### 8.2 Older states

A page remembers for each note the last revision it saw, and which text. A lower number, or the same number with
another text, is shown to the person as an older or another version and is not taken for the note in silence. Once the
person says that this is right (a restored backup), the page remembers the lower number. The number is the one the
page sealed the note for, never the one an answer names.

A note the page remembers and that comes **without encryption** is shown as such: the server can have written it. It
stays marked until the person says that this is right (they made it readable on another device, or the server was put
back to an older backup), and is asked about before it is edited. They can also have it encrypted again, as it is now,
once they looked at it. A page that made the note readable itself forgets the number, as it does with a deleted note.

An answer says what was so when the server wrote it. A page MUST NOT raise that alarm for a readable note in an answer
to a request it sent **before** the browser knew the note as encrypted: a slow list would otherwise accuse a server that
did nothing, each time notes are taken over. Everything that decides whether a note may be encrypted or made readable
goes by the memory alone.

The page remembers the last 5,000 notes it saw, and of a list longer than that its beginning. What is forgotten is as
if this browser saw it for the first time.

A browser that sees a note for the first time has nothing to compare it with. This protects a person on the devices
they use, not on a new one.

### 8.3 Taking over a note that is not encrypted

The page encrypts it with the note's own time as *saved at*, and with a limit of 1,000,000 characters, whatever the
server's setting now says: characters are Unicode code points, as the server counts them. The words are cleaned as the
server cleans them on saving. **The plain text goes only after the page has read back what it sealed, and after the
server has said which bytes it stored and they are those.** With the encrypted text the page names the words it was
made of, by the SHA-256 of the JSON array of title and text, and the server keeps it only if the note has those words
under that number: a restored backup can bring one number with two texts.

"Goes" means out of the note. Until the database reuses the space, and in its write-ahead log and in every backup made
before, the old text is still there. Encrypting a note protects it from whoever reads the database later, not from
somebody who has an earlier copy.

The work takes its turn: it uses at most about 60 percent of the requests the account may make in a minute, waits when
the server says that it is busy, and goes on after a reload or a lock.

An encrypted note counts as written by its owner (section 4.1). Whatever a page takes over on its own gets that
standing, so what it may take is bound to a person's yes:

- **A note that this browser remembers as encrypted is never taken over**, whatever the server now says of it. It is
  shown as section 8.2 says.
- **Only what was there at the yes is taken over**, with the very words it had then. The question says how many notes
  that is, names the first of them and on request all, says which copies stay readable (those sent to somebody
  before, links made before, backups), and lets the person look at the notes before they answer. A readable note found
  later, or one whose words have changed, waits for a yes of its own, asked in the same way.

The page keeps the yes in the browser: the id of each readable note there was, and the SHA-256 of its title and text.
It is **not** kept on the server, not even sealed: a server that holds the list can leave it out or send an older one,
and the page could not tell that from a person who was never asked. The price is that another device asks once more.
Where the browser keeps nothing, the yes holds for the open page. The hash of a note goes when a list shows the note
encrypted or gone, and all of them at sign-out and whenever the sign-in screen is shown, since a short text can be
guessed from its hash and a session can end while no page is open.

What this does not do: a note that the server put among the readable ones **before** the yes is taken over with them.
Until then every word in them was the server's to change, and no page can tell afterwards. The person may: that is why
the question names them.

A person who chose encryption in this browser is asked before a note goes out readable, also where the server says that
they changed their mind or that it no longer offers it.

The page says all this by who can read a note: only its owner, people who have the whole link, or administrators too.
That is short for whoever runs the server or reads its database, whom this format is meant to keep out.

### 8.4 Links

- A link to an encrypted note is always made encrypted. One to a readable note is, where the person chose to have their
  notes encrypted. Links made before stay as they are, and the owner's list says that administrators can read them.
- The copy is of the note as it is when the link is made: the page reads the note again and opens it first. An older or
  another version of it (8.2) is shared only after the person was told.
- The page that opens a link says so when the address is not whole or the browser cannot decrypt, before it asks for a
  PIN and before a view is spent.
- **An address with a key shows nothing but an encrypted copy.** Where the server says that the link is not encrypted,
  or sends readable words, the page refuses: whoever got such an address was sent an encrypted note, and would take the
  server's words for the sender's. A message that comes beside an encrypted copy is not shown either, since the
  owner's is in it.
- The owner's list shows titles once the encryption key is open, and nothing of a copy that does not open.
- An address with a key is never put into a message on the page, only into the clipboard, the form's own field or,
  where the browser does not copy it, a window for it; a lock empties both.
- Deleting a note leaves its links open: each shows a copy of its own, and the server does not keep of which note. The
  question before says so.

### 8.5 In memory

The library overwrites `K`, `Z`, `S`, the pre-shared key, what goes into a derivation, and the block, when a call
ends, well or not. `unwrapKeyFrom` hands `K` to its caller, who overwrites it. The words themselves, and copies the browser makes of its own, no page can overwrite.

### 8.6 A copy sent to somebody

A readable note is sent as before. An encrypted one goes only as a copy its owner's page makes for one person:

- **One look at that person.** `POST /notes/public-keys` answers for the people the sender may send to, and for
  whoever sent the reader an encrypted note they still have, the name and the public key together. Of anybody else it
  says nothing, for every reason alike. Its answers are counted, since they say who has a key.
- **What the server checks:** the form (section 4's header of a copy, and the sizes), that the copy is of the note's
  present revision, that it names the key the recipient's account has and the sender's own, that the setting is on, and
  who may send to whom. It takes no readable copy of an encrypted note, whoever asks. It cannot check that the wrap
  opens: a sender who writes nonsense sends a note that shows as damaged.
- **The recipient needs an encryption key** and nothing more: they need not keep their own notes to themselves.
- **Until it is added, it stays a copy.** The page opens it with the key of the person it shows as the sender. Where it
  does not open, or the sender's account is gone and their key with it, the page says that the note could not be checked
  and shows nothing of it, not even whom it is from by the server's word.
- **Added, it is a note of its new owner,** written anew by their browser: under a new `K` for themselves, or readable
  where administrators can read the notes they write, after the page has asked. `POST /notes/{id}/adopt` takes one of
  the two, with the revision and the hash of the text that was opened, and refuses to move the copy as it is.
- An older release can move it all the same. At its next start this one puts such a copy back among the received.

## 9. Vectors

`tests/fixtures/crypto/note-v1/`, made by `tests/fixtures/crypto/tools/gen_note.py` from `tests/note_reference.py`,
which was written from this document and not from the browser's code. They hold whole notes and links with every
intermediate value, both suites, the sizes at each edge, and refusals, each with the answer it must get. Among them:
another text under the same `K`, place and revision; another byte for *copies*; a wrap from the public key alone, from
somebody else's key and in the owner's name; and one sealed text that authenticates under two keys.

`tests/fixtures/crypto/note-copy-v1/`, made by `gen_note_copy.py` from the same reference, holds the wraps for somebody
else: from one person to another, to oneself, and refusals, among them the sender and the recipient in each other's
place, and a wrap that names a sender who did not make it.
