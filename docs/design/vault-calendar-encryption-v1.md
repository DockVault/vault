# The calendar's texts, encrypted in the browser: the format

**Status: frozen since 26 December 2026.** No field, no order and no bound changes any more; what comes later is added
as 3.5 says. The server checks and, where the vault may read an event too, opens these
texts (`app/core/calendar_format.py`); the page makes and reads the blocks (`static/js/calendar_text.js`) and wraps
their keys (`static/js/calendar_keys.js`).

What people write in an event, in a note to their answer and in their own calendar is encrypted in their browser,
under a new key at every save. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. What
`vault-note-encryption-v1.md` says of a page that was changed (section 1), of quantum computers (section 1), of saving
(8.1), of older states (8.2) and of memory (8.5) holds here too; section 6 says how.

## 1. What the server knows beside the texts

- **Of an event:** who made it; when each of its times begins and ends, which of them are left out and which have an
  event of their own; when it began before it was given another time; whether it is of whole days, and whether it is a
  vote and until when; that it is cancelled; whether everybody sees who is invited; who can read it; every save and its
  moment.
- **Of the people in it:** who they are, since when, and who left; what they answered, to which time and when, whether
  their note suggests another time (not which one), and whether the organiser took it; whether they are busy or free
  meanwhile, and how long before they are reminded; which of their keys the event is wrapped for.
- **Of a person's own calendar:** their working days and hours, their time zone, how much earlier their events end,
  their reminders, and whether others see when they are busy.
- **Which events a person has given a kind of their own**, not which kind: before their own calendar is saved, the page
  asks which of those events are still there. A server that says one is gone makes the page forget its kind.
- **Of every text:** its size in the steps of section 3. The server knows the times and the people, so from many saves
  it can work out about how long the words are, not what they are.

It shows who is busy with this, and sends reminders. The title, the icon, the text, the place, the notes, the names of
kinds, the event's time zone and its repeat rule stand in the encrypted texts alone. The rule can be guessed from the
times.

**What the server is told of an event stands in the event's text as well**, but for who can read it (a byte beside the
words, section 3) and the moments of the saves. So a page compares the two. A server that moves a meeting or cancels it
is found out by every page that opens the event with a key of its own. So is one that lets an answer to an earlier time
count for the new one, by every page that can open the note the answer came with: the organiser's, and that of the
person who answered; but for what 3.2 says two moments cannot tell apart. One that leaves somebody out of those the
organiser saved is found out by the organiser's page, and by the others only where everybody sees who is invited. What a
page cannot find out:

- **An older state.** A server can hand out a whole earlier revision. A page that saw a later one says so (section 6);
  one that sees the event for the first time cannot.
- **Two people shown two states.** Nothing tells them unless they talk.
- **What is the server's word alone:** that somebody left or came back, an answer without a note, that an answer to one
  of the revisions of a series that go along did so and was the last one by then (3.2), that a suggestion was taken
  where the event is at that very time, and that the organiser kept the time (3.2), what the others answered as an
  invited person sees it, a cancellation the organiser did not seal, and until when a cancelled event of a deleted
  account took place. A page does not say so each time, because it would say it of what people do every day; the
  hardening guide has the list. It names whoever cancelled only where the organiser sealed it. It does say that an
  answer is not certain where the event is one that only its people can open, the organiser's list has a key for whoever
  answered, and no note came with it. In an event that administrators can read, people without a key read and answer
  every day, and an answer from before they had one would be doubted for nothing.
- **Whose key is whose.** The server names the public keys. A server that names one of its own for an invited person
  reads the event, and one that names its own for the organiser can write as them. Section 4 has what a page does
  against it. It makes such a thing harder and easier to see, and does not rule it out.

## 2. The four texts

| Text | First four bytes | The people it is for | Slots of the content format: vault id, object id, epoch |
|---|---|---|---|
| an event | `DVC1` | its organiser and everybody invited | the organiser's account, the event, its revision |
| a note to an answer | `DVA1` | the organiser, and the person who answers | the account of the person who answers, the event, the number of that person's answer |
| a person's own calendar | `DVB1` | that person | the person's account, the same, its revision |
| the organiser's list | `DVR1` | the organiser | the organiser's account, the event, the list's own number |

Each is sealed with content format version 2 without a change (`vault-zk-envelope-v2.md`, section 7.4), with the text's
own key in the place of the vault's. The chunk size MUST be 1,048,576, so every text is one chunk, and a sealed text is
56 bytes longer than its block. Ids are UUIDs of 36 characters, put in lowercase. Where a text is sent as text it is
standard base64, padded, in its one spelling.

A list stands beside every event. Its number begins at 1 and goes up by one whenever the list changes: with every
revision of the event, and also when somebody is added without one.

The number of a person's answer to an event goes up by one with every answer and never back, also when they were taken
out of the event, or left it, and are in it again. The id of a deleted event is never an event's again.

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

The size is one of 512, 1,024, 2,048 and 4,096 bytes or a larger multiple of 4,096. A writer takes the smallest that
holds the words, and at most 40,960 for an event, 4,096 for a note, 524,288 for a person's own calendar and 40,960 for a
list. A reader takes a block larger than its words need.

**The numbers** of a sealed text (a revision, the number of an answer, of a list) go from 1 to 2,147,483,647, which is
as far as a wrap can say. A field that names one is looked at for its least value alone.

**Copies**: `00`, nobody but the people the text is for has a copy of its key; `01`, the server has one ("Vault"). A
page MUST compare it with what the server says of the item, and MUST NOT write over an item where the two differ. In a
person's own calendar and in a list it is always `00`. A copy for the server is never made of a text that says `00`:
whoever lets the server read an event saves it anew, with a new key, and whoever keeps it from the server again does so
too.

*Saved at* is what the writer's clock said.

**The words** have one spelling: a JSON object with exactly the fields below in that order, as `JSON.stringify` writes
it, with no space between, whole numbers only (at most 2^53 - 1 either way) and well-formed Unicode, without a byte
order mark. Every name in an object, at any depth, begins with a letter `A` to `Z` or `a` to `z`; only the names in an
own calendar's `of` are ids. At most eight lists and objects stand within each other, the object itself the first. A
reader writes what it read again and compares the bytes. So two readers never see two things in one text.

**What a writer keeps to** is less than what a reader takes, so that everything allowed fits; it is in the last column.
Where a row below names several fields, they stand in the text in that order too.

**A reader compares fields with one another only where the tables say so.** It opens an event whose `months` are not
those of its `times`, whose `when` begins on another day, or whose `people` do not name the organiser. No honest page
writes one.

### 3.1 An event

| Field | | A writer |
|---|---|---|
| `title`, `text`, `place` | text | at most 12,000 bytes together, as JSON spells them with their quotes |
| `icon` | text: empty for none, else 1 to 20 letters `a` to `z` and `-` (below) | |
| `when` | a list of what the organiser entered (below), at least one; exactly one where `state` is `"planned"`, and in a vote one for each of `times` and without `rule` | |
| `times` | every time of the event, at least one: `[start, end, what]`, in ascending order of `start` and no two with the same. `start` and `end` are moments (below), `end` not before `start` (the two may be one: a time without a length); for whole days midnight UTC of the first day and of the day after the last: multiples of 86,400, `end` after `start`. `what`: `0` it takes place, `1` it is left out, `2` it has an event of its own. In a vote always `0` | at most 400, in a vote 10 |
| `months` | `null`, or a list of two where the server is told no times: the first and the last month, each as year times 100 plus month, 190001 to 219912, the first not after the last. A writer takes the month of the first `start` and that of the latest `end`, both in UTC. `null` in a vote. Where it is not `null`, no time has an event of its own | |
| `all_day`, `people_visible`, `may_propose` | `true` or `false`: whole days (then every entry of `when` is of whole days, else none is); everybody sees who is invited; the invited may propose another time | |
| `state` | `"planned"`, `"vote"` or `"cancelled"` | |
| `vote_ends` | `null`, also in a vote that has no end yet, or in a vote the moment at which it ends | |
| `people` | the ids of everybody in it at this revision, at least one, the organiser too, in ascending order, none twice. `null` where `people_visible` is `false`, and only there: whoever is invited opens this text, and would read who else is | at most 200 |
| `series`, `replaces` | `null` both, or the id of the series and the `start` of the one of its times this event stands for | |
| `asked` | the revision, from 1, since which an answer counts (below) | |
| `along` | `null` where no answer to the series went along with this event, always so where `series` is `null`; else `[first, last]`, two revisions of the series, from 1, the first not above the second: an answer to one from `first` to `last` went along (below) | |
| `beside` | what else stands beside the event, `[word, sha384]` each, in ascending order of the words, none twice. `word`: 1 to 20 letters `a` to `z`. `sha384`: of the sealed text that stands there, 96 lowercase hex digits | none; of a text it saves anew, those it had, at most 20 |

**A moment** is a whole number of seconds since 1970-01-01T00:00Z, from 0 to 7,258,118,400, the first second of the year
2200. Every moment in these texts keeps to it.

**`times` counts for everybody**: it is what is shown, reminded of and compared. `when` is for the organiser's form and
for the words about how an event repeats. Two browsers can work out other moments from one `when`, because their time
zone data differ. A form that works out other times than `times` says so before it saves.

**`icon`** is the name of a small picture the page draws before the title (`static/js/calendar_icons.js`). A page that
does not know the name shows none, opens the event all the same, and keeps the name when it saves the event anew.

**A time is named by its start**, never by its place in the list. An event that stands for one time of a series is made,
or deleted, in one request with the series saved anew, whose `times` say `2` there from then on, or no longer. A change
that takes away a time something stands for is refused.

An entry of `when` is an object with these names in this order; what is in brackets is left out where there is none:
`day`, then `clock`, `minutes`, `zone` or `days`, `allDay`, then [`rule`], [`without`].

| | |
|---|---|
| `day` | the first day, `YYYY-MM-DD` |
| `clock`, `minutes`, `zone` | `HH:MM` from `00:00` to `23:59`; how long, from 0; the zone's IANA name |
| `days`, `allDay` | how many days, from 1; `true` |
| `rule` | how it repeats (below) |
| `without` | the days, at least one, on which a time of the rule does not take place |

A `rule` has `every` (`"day"`, `"week"`, `"month"` or `"year"`) and `step` (from 1) first. Then, for a week, `days`
(at least one of 1, Monday, to 7) and [`weekStart`] (1 to 7, else 1); for a month `on` (1 to 31, or the last day of a
shorter month) or `nth` (1 to 4, or -1 for the last) and `weekday` (1 to 7); for a year `month` (1 to 12) and then the
same as for a month. Last comes exactly one of `until` (a day), which [`goesOn`], `true`, may follow, and `count`
(from 1).
`static/js/calendar_time.js` works with them.

**What an entry means**, so that two pages work out the same `times` from it (the vectors have 25 examples, and four
that have no times):

- *The first time* is on `day` where the rule means that day, else on the next day it means. `day` itself says where the
  steps begin: `step` counts from the day, the week, the month or the year that `day` is in.
- *A week* begins on `weekStart`. "Every second week" leaves out whole weeks counted that way, so `weekStart` can decide
  which Sunday is meant.
- *A clock that never comes*, because the clocks go forward that day, is as many minutes later as they jump: 02:30 is
  03:30 on the new clock.
- *A clock that comes twice* is the first of the two.
- *`minutes`* are counted on the wall: a night from 22:00 with 480 minutes ends at 06:00 also where it lasts seven
  hours or nine. Both rules above hold for the end too. Where the end would then not be after the start, which moved,
  the time lasts `minutes` from its start.
- *`count`* counts every day the rule means, those in `without` too. They stand in `times`, with a `1`.
- *The last day* there is here is 31 December 2199. An entry whose `day` or `until` is after it, or whose `count` would
  need a day after it, has no times: no page saves one, and none makes do with those up to that day. A time that begins
  by then and ends after the last moment there is (above) is one that the entry means, and no writer can save it.

**A series that goes on** has `goesOn`, and its `until` is the last day its times have been planned for so far: `times`
holds them up to there, as always, and whoever plans further saves the series anew with a later `until`. A page shows
"Every Wednesday, goes on" and the last time it knows. No page sets it yet. One that saves such an event for another
reason keeps it, and it goes only where the organiser chooses another end or that the event does not repeat. The server
is told the times alone, and not that there are more to come. It holds no other value than `true`: one that a page does
not know is of a later page, and the whole text is not opened (3.5, step 7).

A reader looks at the form of a day, of `zone` and of `without` only. A day is four digits, two and two, each `0` to
`9`, with `-` between and nothing after; a zone is any text. So it opens the 30th of February, a zone it does not
know, an empty one, and days left out where there is no rule. The days of a week's rule and those of `without` stand in
any order, also twice. A page that cannot work with an entry shows the event from `times`, and does not let anybody
change when it is.

**`asked`** is 1 in an event's first revision. A save that gives the event a time it did not have, whole days in the
place of hours or the other way round, sets it to its own revision; any other save keeps it. A time it did not have is
also one that was left out, or had an event of its own, and takes place again. The page works it out from the text it
replaces, also where the server is told the months alone and cannot see that a day moved, and sends it beside the new
text. Where it cannot open the text it replaces, it does not know what people answered to, and asks everybody anew. The
server takes the new revision or the number it has, and the latter only where the times it is told are not new. A page
counts the answers to this revision and later ones, whatever the server says, and says so where the server's number is
another. The server's 0 stands for 1: an answer that went along has the revision 0 where it must not be shown to the
others (3.2).

**A yes is to *when*, not to *what*.** A new title, another place, other words, other people: every yes stays. A page
that changes them tells nobody that their answer is to something else now.

**`along`** says which answers to the series count for this one event (3.2, "An answer that went along"). `first` is the
series' own `asked`, and `last` the revision of the series whose sealed text the organiser's page had opened when it
made this event; it reads both there. The save that makes the event gives the series its next revision, so every answer
somebody gives to the series afterwards, by a page that is shown that revision, is to a later one than `last`. A page
writes the two only for an event that is planned, tells its times and has exactly one, with the start and the end that
this time has in the text of the series, where that time takes place there, and both are whole days or both are hours.
Else it writes `null`. Later saves keep what is there, whatever becomes of the series. Where the organiser's page cannot
open the text it replaces, it writes `null`, and `asked` is new then. It is not sent beside the text: the server, where
it may read the event, refuses only a text that has it without a series.

**`beside`** is empty: nothing stands beside an event yet but its list. It is there for what comes later (3.5). A page
that finds a word it does not know opens the event, says that there is more than it can show, and keeps the entry when
it saves the event anew. What stands there is therefore bound to the event and a number of its own, never to one of the
event's revisions.

### 3.2 A note to an answer

| Field | | A writer |
|---|---|---|
| `answer` | `"yes"`, `"no"` or `"maybe"` | |
| `time` | the `start` of the event's time the answer is to, a moment; -1 for all of the event | |
| `revision` | of the event the answer is to, from 1 | |
| `to` | `[start, end]`, two moments, `end` not before `start`, as they stood in the text the person had opened: where `time` names one time, the start and the end of that one; where it is -1, the first `start` and the latest `end` of the event's `times` | |
| `text` | text, also empty | at most 3,600 bytes as JSON spells it with its quotes |
| `proposes` | `null`, or `[start, end]`, two moments, `end` not before `start` | |

Whoever has a key writes a note with every answer, also one without words, so that the answer is their own and not only
the server's word.

**A note is held against the answer that is shown and counted**: the one the server gives with the event, of that person
and that `time`. A page refuses an event in which one person stands twice, or has two answers to one `time`: it could
show one and hold the note against the other. Its number is the note's, and what it says, to which revision, and whether
another time is suggested are what the note says. Where the number is another, one of the two is newer than the other:
the note says nothing of that answer, and the page reads the event again.

**`to` says what they answered to.** Two sealed texts of one revision are possible: the organiser's page sends a save
again where the server said that the first had failed, and the server can show each to somebody else. As long as the
answer counts, a page compares `to` with the event's own text:

- An answer to one time: `to` is the start and the end that this time has in the text, whatever became of it there. It
  may be gone where the event was saved again since, as when a series was cut before it; where `revision` is the event's
  own it is there.
- An answer to all of it whose `revision` is the event's own: `to` is the first `start` and the latest `end`.
- An answer to all of it, and the event was saved again since: a save that asks nobody anew only takes times away, so
  every time that takes place is within `to`. So it is where the event goes on (`goesOn`) as well: whoever plans it
  further gives it times it did not have, and that asks everybody anew (3.1, `asked`).

A `revision` above that of the text a page shows is of a later one it has not seen: the note is held against the text it
shows as one from before is. *As long as the answer counts* is said of the revision the server gives for that answer,
its 0 as 1, held against the event's own `asked` in the text; of an answer that stayed as it was given, the note's
`revision` is the same one.

**`to` and `time` are not a reader's to compare.** A note to one time whose `to` does not begin at its `time` opens like
any other: a page that wrote that is no honest one, and whoever holds the note against the event finds it in the first
of the three.

Where one of these is not so, the page says that the note says something else. Not every difference can be seen in two
moments: for an answer to all of it, a series every week and one every second week with the same first start and the
same last end look alike, and once the event was saved again so does every other time that lies within.

The page that sends a note says beside it whether `proposes` is `null`, so that the server can tell the organiser that
another time is suggested. Where the server may read the note, it refuses one that says something else; a page that
opens the note compares the two like the rest.

**A suggestion that was taken.** The organiser gives the event the suggested time and names, with that save, the person
and the number of their answer. From then on that answer is a yes to the event as it was saved, and the person is not
asked again. There is no note that says yes, so as long as the answer counts a page looks for this in its place: the
note the answer came with is of an earlier revision than the server gives for that answer, and its `proposes` is the one
time the event has now. Of a suggestion that went along with an event of a series (below) the `revision` is one of the
series, and may be the higher number: the event's `along` is not `null`, and the `revision` is not above its second
number. It can be below the first, where the suggestion was taken in the series itself, which asked everybody anew with
that. `to` is not compared: it is the time that was not wanted. Where that is not so, the page says that the note says
something else. That it was the organiser who took it is the server's word: it can say so of any suggestion of the very
time the event has. Of an answer that does not count any more nothing is looked for, and nothing is said.

**A suggestion the organiser put aside.** The organiser keeps the time as it is and tells the server so, with the person
and the number of their answer; the server refuses it where that is not the answer it has by now. The answer and its
note stay as they are: the note still names a time, as with a suggestion nobody has decided about, and the organiser
can still take it. That the time was kept is the server's word alone, and nothing in the note says it: a page shows it
as what the organiser did, beside the time of the event as the event's own text gives it, and reads no other answer
from it. Whoever then suggests a time again gives a new answer with a new number, which is a new suggestion.

**An answer that went along.** One time of a series can get an event of its own. Only a time that takes place in the
series can. Where the event has the very start and end that the time it stands for has there, and both are whole days or
both are hours, the answers that counted for that time go along, and nobody is asked again: the server copies the
answer, its number and its note as they are. The note is still bound to the series and wrapped for it, so a page that
cannot open a note as one of the event tries it as one of the event's series. It takes such a note only for the time it
was given to: its `time` is -1 or the start the event stands for. As long as the answer counts, more has to be so, but
for a suggestion that was taken (above):

- the event's `asked` is 1. Answers go along when the event is made and never later, so none counts once everybody was
  asked anew;
- the event has that one time, and it begins at `replaces`;
- the event's `along` is not `null`, and the note's `revision`, which is one of the series, is from its first number to
  its second. An answer from before the series last asked everybody is none to this event, nor is one that somebody gave
  to the series after this event was made, by a page that is shown that revision of the series;
- `to` is compared as above, but that it is never of the event's own revision: the event's one time is within it, or the
  very one where the note is to that time alone.

Where that is not so, the page says that the note says something else. That the answer went along, and was the last one
the person gave to the series, is the server's word. At another time the answers stay behind, and everybody is asked.

Where the vault may open both the series and the event, it keeps its copy of such a note's key for the event too. It
opens the copy it has and seals it again inside the server; nobody is given the key. Where only the people may open the
event, no copy is made. An answer the others in the series could not see is not shown to them in the event either: it
has the revision 0 here, and the server gives the event's `asked` as 0 too until everybody is asked anew. A page that
is given such an answer beside a 1 says that the two do not agree, and counts it.

### 3.3 A person's own calendar

| Field | | A writer |
|---|---|---|
| `kinds` | a list of `{"id", "name", "colour"}` in that order, all text; no `id` twice | at most 30; an id of 1 to 4 letters `a` to `z`, a name of at most 40 characters, a colour's name of 1 to 20 letters `a` to `z` |
| `of` | an object from an event's id to a kind's, in ascending order of the ids. Every kind it names is in `kinds` | at most 10,000 |

An entry of an event that is gone goes with the next save.

### 3.4 The organiser's list

| Field | | A writer |
|---|---|---|
| `revision` | of the event, from 1 | |
| `text` | the SHA-384 of the event's sealed text, 96 lowercase hex digits | |
| `people` | `[id, key]` for everybody in the event, at least one, the organiser too, in ascending order of the ids, none twice. `key`: the SHA-384, in 96 lowercase hex digits, of the bytes of the public key the event's key was wrapped for, as the page used it (97 bytes for a P-384 key); `null` for somebody who has none | at most 200 |

It is there for every event. With it the organiser's page finds out whom the server added or left out where the list is
hidden from the invited, and whose key was exchanged.

### 3.5 The order of a reader

1. Another fourth byte than the text's after its first three: a later layout, *unsupported* whatever follows.
2. A size there is not, or other first 32 bytes: *damaged*. A size there is, larger than a writer may take:
   *unsupported*.
3. *Copies* it does not know, or `01` in a person's own calendar or a list: *unsupported*.
4. A time or a length out of bounds, or a byte other than zero after the words: *damaged*.
5. Lists and objects too deep, then words that are not JSON in the one spelling: *damaged*. A name in `of` that is no
   id is one of these, also one that begins with a letter, whatever fields the text has.
6. All the fields of the text and at least one more, in any order and whatever stands in them: *unsupported*. Any other
   difference in the fields or their order: *damaged*.
7. A text in `state`, in `answer`, or in the `every` of a rule that is none of the words above; a name in an entry of
   `when` that no entry has, or in its rule that no rule has (a name of the one in the other is such a name); anything
   but `true` in `goesOn`: *unsupported*.
8. Anything that is not as the tables above say, but for the writer's column: *damaged*. That is also a moment after
   the last one, so that no page is handed a time that its language has no day for.

The server, where it may read an event or a note, looks at what stands beside the text and at nothing else: it keeps one
with a title that is a number, which no page opens. A page reads back what it wrote, so an honest one stores none.

*Unsupported* is `CONTENT_UNSUPPORTED` and *damaged* is `CONTENT_INVALID`. A page says of the second that the text "is
damaged or was changed", since one byte changed on the way makes either.

**For whoever writes a later version:** a change of anything below the top (a name in `when`, a third thing a time can
be, a field of a kind) also adds a field at the top, or takes a new fourth byte. Else an older page reads it without
seeing that something is missing.

A new field keeps to today's spelling as well: names begin with a letter, so ids stand in lists of pairs and not as
names; whole numbers only; at most eight deep. What cannot, takes a new fourth byte.

An older page opens nothing of a text with a field it does not know, not even the title. So what comes later for calls,
rooms and files goes into sealed texts of its own beside the event, which the event names in `beside`, never into a new
field of the event.

**A writer** refuses what would come back as something else, and reads back what it made before it hands it over. A save
takes the place of what was there.

**What a page could not open it does not write over**, whichever word it uses, unless the person says so and was told
that what was there is lost.

## 4. The keys

Each text's key is wrapped for each of its people by whoever made the text: version 4 of the `DVZ2` family, as
`vault-note-encryption-v1.md` defines it in sections 4, 4.1, 4.3 and 4.4, in its P-384 form alone, 165 bytes. The
purposes are in `vault-crypto-suite-registry.md`, section 9.

| Kind | Purpose | Suite | Label of `info` | Subject | Recipient | Revision |
|---|---|---|---|---|---|---|
| `wrap-event` | `0x0a` | `0x0281` `dv-wrap-event-p384-gcm-v4` | `dockvault-zk-event-key-v4` | the event | one of its people | the event's |
| `wrap-answer` | `0x0b` | `0x0291` `dv-wrap-answer-p384-gcm-v4` | `dockvault-zk-answer-key-v4` | the event | the organiser; in a second wrap the person who answers | the number of that person's answer |
| `wrap-book` | `0x0c` | `0x02a1` `dv-wrap-book-p384-gcm-v4` | `dockvault-zk-book-key-v4` | the person | the same | the own calendar's |
| `wrap-roster` | `0x11` | `0x02b1` `dv-wrap-roster-p384-gcm-v4` | `dockvault-zk-roster-key-v4` | the event | its organiser | the list's number |

So the eight bytes of a wrap's header are one constant for each kind, and the server refuses any other. A wrap is also
bound to the SHA-384 of the whole sealed text and to both public keys. The two wraps of an answer have one label; the
recipient tells them apart. What the wraps of a person for themselves say of the sender (the organiser's own of an
event, the second of an answer, of an own calendar, of a list) is what section 4.1 there says of a note.

**The order of whoever opens one.** First the wrap, then the text, then its block (3.5). The first that is wrong gives
the answer.

1. The wrap's first eight bytes, read from its first eleven characters as section 7 of the notes' document says. What
   follows is not looked at before step 3, not even whether it is base64. A wrap of fewer than eleven characters is of
   no version: *damaged*. A version above 4: *unsupported*, whatever its length. Another purpose, or a version below 4:
   *damaged*.
2. A suite that the kind does not have: *unsupported* at any length where nothing has it today, since a later page
   wrote it, and the person is told to load the page again. A suite of another kind: *damaged*. Another kind is any
   other of the registry whose suite this build has in use, also one that is no wrap; a number that is only reserved
   there is of a later page. The four suites of this table count as in use here.
3. Any other length, a wrap that is not base64 in its one spelling, or one that does not open: *damaged*.
4. The text's first twelve bytes are `DVZ2`, `02`, `04`, two zeros and the chunk size. A version above 2: *unsupported*.
   Anything else, another chunk size included: *damaged*. So is a text that does not open. A reader opens a text of
   several chunks as section 7.4 there says; its block is then larger than a writer may take (3.5, step 2).

**The sender.** The server keeps with each wrap which public key it was made with, and names it to whoever opens it. It
can be older than the one the sender has now. An invited person can believe who sent an event, and cannot prove it to
somebody else: whoever has an invited person's private key can make a wrap for that person from anybody.

**Somebody invited later** gets the key of the revision there is. Their wrap MUST be made over the sealed text the
organiser's page has itself opened, never over a hash the server names. The list in the event's text does not name them
yet, and a page says that they were added after the organiser last saved.

**Whose key it is stays the server's word, in both directions**: that of the organiser for whoever opens an event or
writes a note, and that of an invited person for the organiser, whose page gives them the event's key.

- *The organiser's page, "Nobody else".* It never wraps by itself for somebody whose key this person has not said yes
  to, for this event or for another one in this browser, nor for somebody whom the server names and the organiser's list
  does not. It asks, with the key's fingerprint and the warning the vault gives where an administrator changed the
  person's sign-in shortly before the key was made. A key that went out cannot be called back.
- *The organiser's page, "Vault".* It wraps for whom the server names and asks nothing: a false key opens nothing there
  that the server cannot open itself.
- *The page of somebody invited.* It opens an event with the key beside it only where that is a key the organiser's
  events came with before in this browser, one this person said yes to, or, where nothing is known of the organiser yet,
  the one the server gives when it is asked for that person's key. Else, where nothing is known yet, the event stays
  closed until the person says that they want to see it; where another key is known, it is opened and the page says that
  it came with another one. Before the page writes a note for a key other than the one the event came with, it asks. It
  does not ask where this person said yes to that key before and the vault gives no warning about it; nor with "Vault",
  where the server can open the note anyway; nor for an answer without words to an event beside which the server names
  no key. A server that names the same false key everywhere, from the first event on, is not found out by this: only two
  people who compare fingerprints find it out.

**Where the vault may read an event too**, the server holds a copy of its key sealed under its own
(`app/core/readers.py`), not a wrap. It opens the text with that copy as it is saved and refuses it where the text says
something else than what was sent beside it. Somebody who has no key that fits can get the event's key from that copy.
Nothing then says who made the text, and the server could have written it. The page says of such an event that
administrators can read it, and the hardening guide says what follows from that.

That copy is the text `ikey1:` and the base64 of a nonce (12 bytes), the sealed key (32) and the tag (16):

```
root     HKDF-SHA256(the deployment key's text, salt "dockvault-item-key-enc-key-v1", info "item-key", 32 bytes)
key      HKDF-SHA256(root, salt "dockvault-item-key-obj-v1", info: the item's id, 16 bytes; 32 bytes)
sealed   AES-256-GCM under `key`; bound to "dockvault-item-key:", the kind, ":server:", the item's id (16 bytes),
         the text's number (u64, big-endian) and the SHA-384 of the whole sealed text
```

The kind is `event`, with the event's id and its revision, or `answer`, with the id of the answer's own row with the
server and the answer's number. It is suite `0x0807` `dv-seal-item-key-v1` of the registry, and serves every feature
where the vault may read what a browser sealed. No page ever sees it: only the server reads it, so it can seal its
copies in another way without a change of any text.

**A note takes its *copies* from the event's text**, never from what the server says of the event. Where the two
differ, no note is written.

## 5. How long a text can be opened

| What happens | Who can still open what |
|---|---|
| Somebody is taken out, or leaves | the server gives them nothing more. A copy they kept opens for good; their key opens no later revision |
| Somebody who left comes back | they do so by themselves, and only while the organiser may still reach them and has not closed the way back. If the event was saved since, they have no key for it until the organiser's page gives them one, or, with "Vault", until they get it from the server's copy. The organiser sees who left and who can come back, on the server's word |
| The organiser loses their key and has no recovery sheet | their events with "Nobody else" are lost for them for good, while the invited still open them. Events with "Vault" the server opens for them. Their lists and their own calendar, with the names of their kinds, are lost in both cases: the server never has a copy of those |
| Somebody invited loses their key | the same for their own calendar. Events with "Vault" the server opens for them. One with "Nobody else" opens again when the organiser's page has wrapped its key for a new key of theirs; the server gives an account no second key yet |
| The organiser deletes the event | it is gone from the server. Backups have it, and whoever kept text and key |
| The organiser's account is deleted | what is to come is cancelled, what has passed stays; the invited still open both. The server's copy of an event with "Vault" stays with it, since somebody without a key has no other. The organiser's list goes |
| The account of somebody invited is deleted | their answers and notes go with it |
| "Vault" becomes "Nobody else" | the event has a new key, and the server's copies of it and of all its notes are deleted, unless a legal hold covers the event: then they are kept for the case (below). The text of a note still says that there was one. Backups made before open what was there then |
| "Nobody else" becomes "Vault" | the event has a new key and the server a copy of it. Notes from before stay as they were |
| A legal hold covers the event | every revision saved over or deleted is kept as it was: its text, times and people with the wraps of that revision, the answers and notes, and the server's copies of the keys. A copy deleted because "Vault" became "Nobody else" is kept with them, so what the event said until then still opens for the case; what is written after it does not. Each save keeps the revision before it whole, without a limit, and it counts for nobody's storage (`chat-holds-and-export.md`, section 3.1). The person whose calendar the hold covers is told of each step of the hold (`calendars-in-cases.md`, section 4); nobody else in the event is told |

## 6. What the page and the server add

- **Every save names number and text**: the revision it began from and the SHA-384 of the sealed text the page has
  opened. So does an answer (of the event) and a change of the list. The server takes it only when both are what it has.
  Two saves can carry one number, from two devices or from a restored backup.
- **What a page asks with** (the *tag*) carries the first bytes of that hash, beside a value the server draws anew at
  every other change. A page therefore reads an event again after a backup was restored, also when the numbers are the
  same.
- **A page remembers** for each event, by organiser and event together, for its own calendar and for each list the last
  number it saw and which text, and shows a lower number, or the same with another text, as such. For an event it also
  remembers whether the server had a copy of its key, and says so when a later revision has one and none before it had.
  For each organiser it remembers the hashes of the last eight keys their events came with, and of each person's key
  whether this person said yes or no to it. Of somebody who had no key it remembers what they had answered by the time
  the event was wrapped for one, as the first 32 hex digits of a hash of event, person, time, number and answer. It
  keeps all of this in the browser, also over a sign-out, by the id; an id that is not in the one spelling it has here
  is refused. For each answer it remembers the last number and which note as well, for as long as the page is open.
- **A save whose answer was lost** may have been stored: a page asks what the server has, number and text, before it
  saves again.
- **An event that stands for a time of a series** begins with the series' setting of who can open it.
- **Cancelling** is a revision whose text says `"cancelled"`. Where the organiser's page cannot seal one, because no
  key is open, the server says it alone, as it does when the organiser's account is deleted: the page then says
  "Cancelled" and names nobody who did it.
- **The end of a vote** is shown, and those who have not answered are reminded. Nothing is decided by itself. The votes
  are counted from what the server says. When the organiser takes a time, their page first holds
  the notes against the votes for it, and asks where one says something else, is missing or cannot be read. Of somebody
  who has no key by the organiser's own list there may be no note: where there is none, their vote is counted as the
  server says it, and the page does not ask about it. The same holds for what they answered before the event was wrapped
  for a key of theirs, where this browser saw it wrapped: no note of it ever comes. Another answer than that one is
  asked about. A note under a key they set up after the organiser saved the event last says no more than none would, so
  it is no reason to ask.

## 7. Vectors

`tests/fixtures/crypto/calendar-v1/` has blocks, sealed texts, wraps and the server's copies, what each reader answers
to those that are none, and what an entry of `when` means. The reference in
`tests/calendar_reference.py` was written from this document and imports nothing of the application.
