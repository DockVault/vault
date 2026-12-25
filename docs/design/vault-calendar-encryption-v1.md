# The calendar's texts, encrypted in the browser: the format

**Status: not stored yet.** The server checks and, where the vault may read an event too, opens these texts
(`app/core/calendar_format.py`); the page makes and reads the blocks (`static/js/calendar_text.js`). Every write is
refused until the wraps of section 4 are in the browser's library and in the registry.

What people write in an event, in a note to their answer and in their own calendar is encrypted in their browser,
under a new key at every save. The key words MUST and MUST NOT are used as in RFC 2119. Everything
`vault-note-encryption-v1.md` says of a page that was changed, of old states and of quantum computers holds here too.

## 1. What the server knows beside the text

When each time of an event begins and ends, who is invited, what they answered and how long before they are reminded:
it shows who is busy and sends reminders with it. The repeat rule, the time zone, the title, the text, the place and
the notes stand in the encrypted text alone.

**What the server is told stands in the text as well**, so a page compares the two. A server that moves a meeting, or
leaves somebody out of the list the organiser saved, is found out by every page that opens the event. The list is not in
the text of an event whose organiser hides who is invited, so there nobody finds out.

## 2. The three texts

| Text | First four bytes | The people it is for | Slots of the content format: vault id, object id, epoch |
|---|---|---|---|
| an event | `DVC1` | its organiser and everybody invited | the organiser's account, the event, its revision |
| a note to an answer | `DVA1` | the organiser, and the person who answers | the account of the person who answers, the event, the number of that person's answer |
| a person's own calendar | `DVB1` | that person | the person's account, the same, its revision |

Each is sealed with content format version 2 without a change (`vault-zk-envelope-v2.md`, section 7.4), with the text's
own key in the place of the vault's. The chunk size MUST be 1,048,576, so every text is one chunk, and a sealed text is
56 bytes longer than its block. Ids are UUIDs of 36 characters, put in lowercase. Where a text is sent as text it is
standard base64, padded, in its one spelling.

## 3. The block

```
the text's four bytes and 28 zero bytes     32 bytes
copies                                      1 byte
saved at                                    u64, big-endian: milliseconds since 1970-01-01T00:00Z,
                                            at most 8,640,000,000,000,000
length                                      u32, big-endian: of the words in bytes
words                                       JSON, UTF-8
zeros                                       up to the block's size
```

The size is one of 512, 1,024, 2,048 and 4,096 bytes or a larger multiple of 4,096: at most 40,960 for an event, 4,096
for a note and 262,144 for a person's own calendar. A writer takes the smallest that holds the words.

**Copies**: `00`, nobody but the people the text is for has a copy of its key; `01`, the server has one ("Vault"). A
page MUST compare it with what the server says of the item, and MUST NOT write over an item where the two differ. In a
person's own calendar it is always `00`. A copy for the server is never made of a text that says `00`: whoever lets the
server read an event saves it anew, with a new key, and whoever keeps it from the server again does so too.

**The words** have one spelling: a JSON object with exactly the fields below in that order, as `JSON.stringify` writes
it, with no space between, whole numbers only (at most 2^53 - 1 either way) and well-formed Unicode. A reader writes
what it read again and compares the bytes. So two readers never see two things in one text.

An event:

| Field | |
|---|---|
| `title`, `text`, `place` | text |
| `when` | a list of what the organiser entered, each with its day, time, length, time zone and repeat rule as `static/js/calendar_time.js` describes them: one, or in a vote one for each choice |
| `times` | every time it takes place, `[start, end, left out]`, in seconds since 1970-01-01T00:00Z; the same list the server gets |
| `months` | `null`, or, where the server gets no times, the first and the last month as year times 100 plus month |
| `all_day`, `people_visible`, `may_propose` | `true` or `false`: whole days; everybody sees who is invited; the invited may propose another time |
| `state` | `"planned"` or `"vote"` |
| `people` | the ids of everybody in it at this revision, the organiser too, in ascending order. `null` where `people_visible` is `false`, and only there: whoever is invited opens this text, and would read who else is |
| `series`, `replaces` | `null`, or the series and which of its times this event stands for |

A note: `answer` (`"yes"`, `"no"` or `"maybe"`), `time` (which choice of a vote, else -1), `revision` (of the event the
answer is to), `text`, `proposes` (`null`, or `[start, end]`).

A person's own calendar: `kinds`, a list of `{"id", "name", "colour"}`, and `of`, an object from an event's id to a
kind's.

A reader goes in this order: another fourth byte than `1` after the text's three letters is a later layout,
*unsupported* whatever follows; a size there is not, or other first bytes: damaged; copies it does not know, or an own
calendar with copies: *unsupported*; a time or a length out of bounds, a byte other than zero after the words, words
that are not JSON in the one spelling: damaged; all the fields above and one more: *unsupported*; any other
difference: damaged.

Somebody who is invited later gets the key of the revision there is. Their wrap MUST be made over the sealed text the
organiser's page has itself opened, never over a hash the server names. The list in the text does not name them yet, and
the page says that they were added after the organiser last saved.

## 4. The keys

Each text's key is wrapped for each of its people by whoever made the text: version 4 of the `DVZ2` family, as
`vault-note-encryption-v1.md` section 4 defines it, in its P-384 form alone, 165 bytes. The purposes are `0x0a` for an
event, `0x0b` for a note and `0x0c` for a person's own calendar (`vault-crypto-suite-registry.md`, section 9). What each
wrap is bound to: the text's object id, the person it is for, the text's epoch, the hash of the whole sealed text, and
both public keys.

The server names the organiser's public key with an event, and that of the person who answers with a note: the one the
text was sealed with, which may be older than the one they have now. So an invited person can believe who sent an event
and cannot prove it to somebody else, and whose key it is stays the server's word.

Where the vault may read an event too, the server holds a copy of its key sealed under its own
(`app/core/readers.py`), not a wrap. It opens the text with that copy as it is saved and refuses it where the text says
something else than what was sent beside it.
