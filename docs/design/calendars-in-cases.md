# Calendars in investigations: reading and export

A compliance case can cover a person's calendar as it covers vaults and chats: the case's auditor reads the events they
are in, and the case's export carries them. This page says what is covered, what is shown, who is told, and what this
does not do. The rules of a case (who asks, who approves, the window, the records) are the Compliance page's own;
nothing here weakens one. For chats: `chat-holds-and-export.md`. For what the vault itself knows of an event and what
only its people do: `vault-calendar-encryption-v1.md`.

## 1. What a case names

One scope beside the others: **a person's calendar** (`person_events`), the events that person organises and those they
are invited to. It is covered only when asked for, never because their vaults or their chats are: the approver reads
whose calendars they are beside the purpose. A case may name calendars alone. Widening a case to a calendar needs a new
case, as any widening does; narrowing can leave one out.

A legal hold covers the calendars its case names, while it stands: what is changed or deleted in the events they record
is kept, as the event was until then (`chat-holds-and-export.md`, section 3.1). A hold placed on its own may name a
calendar too; it reads nothing, and only keeps. It keeps the person's account too, and leaves the secure rooms they
are in as they are, since a calendar has nothing in a room: those are kept with a case that asks for all their vaults
or for their chats.

The case's dates ("files from", "files to") choose events by when they take place, never by when they were written or
changed: an event counts when one of its times falls inside, and is then shown whole. The dates are days in UTC, as
all dates of a case are.

The approval writes down which events the person is in, and from when to when (`compliance_case_events`: ids, dates
and version numbers, never what an event says). The database keeps the record true from then on: an event they are
invited to later is added, one they leave is ended. Somebody who left an event is recorded with the last version that
stood while they were in it.

An event that was deleted before the approval is written down too, where a legal hold kept it and still stands, or was
released and waits for its purge. A hold is placed first so that the case asked for after it finds what was deleted
meanwhile, and it is as often another case's as the case's own. Whose it was is read from every version kept, not the
last alone: each time somebody was in it, from when until when and from which version to which, also of whoever was
taken out before it was deleted; and who had left before the hold, with what they last saw. It is written down only
where a version of theirs took place within the case's dates, as an event that is gone never moves into them, or where
it is not known which they saw: then the case counts it. The purge waits while the approval holds the event's records;
once what the hold kept is purged, the case counts the event as deleted. Of an event that is there, each time somebody
was in it before the approval is written down in the same way, where a hold kept a version of it.

An event can be moved after the case began, and then no longer takes place within its dates. So that this cannot pass
unseen, the database keeps when a version took place at the moment that version goes, because the event is saved again
or deleted: its times as far as they fall within the dates of a case that covers it (`compliance_case_event_times`:
when, never what it says). It is written then and not at the approval, so that it also covers what came later, and
nothing is copied of an event that nobody touches. Beside it stands when an event was closed to administrators.

## 2. Reading

The case's auditor, inside its window, opens **Calendars** beside the case's files, and reads one person's calendar a
month at a time. An event is shown as that person sees it, not more:

- Its title, text and place come from the vault's own copy of the event's key. An event made for "Nobody else" has no
  such copy: only the organiser and the people invited can read what it says. The auditor sees that it exists, when it
  is, who organised it and who is in it, and that it cannot be opened by administrators. Nobody can be made to open it
  from the vault's side.
- An event or a note whose text opens and is not one that a page writes stands there as one that "could not be read"
  (`cannot_read`), by its id, with what the vault itself knows of it. Everything else of the case comes.
- Where the organiser does not show who is invited, the case does not either, unless the calendar is the organiser's.
- What was written with an answer is shown to the organiser's calendar for everybody, and to anybody else's for that
  person alone. It is asked for event by event.
- Of an event the person has left, the text only while it is the one that stood when they went, and nobody else in it.
  One that was changed since is counted, not shown: its text is not one they saw. One deleted since is counted too.
  Both counts are of events that took place within the case's dates. Where that is not known, because the change came
  before the database kept such times, they are counted by themselves.
- **An event that was moved out of the case's dates stays in the list**, in the month it was in, without its text: when
  it took place, when it was moved and when it is now. What it says now belongs to a time the case does not cover. The
  same for a series that lost its one time within the dates.
- An event changed after the case began, or sealed again for its people only, says so with the date.
- Where the vault was told only the months of an event, its text says when it is. One that turns out to take place
  outside the case's dates is counted and not shown, unless a legal hold kept earlier versions of it (below).

Under a legal hold (section 3.1 of `chat-holds-and-export.md`) the case shows what the hold kept, by the same rules:

- An event deleted is shown as it was when it went, with who was in it and their answers then, and when it was deleted
  (`removed_at`, `removed_why`). Who had left it by then is not among them; the organiser's calendar, and no other,
  says who they were and when they left or were taken out (`had_left`), as the event tells it to its organiser alone.
- One changed after the person had left it is shown as the version they saw, with one mark that it was changed since,
  and when (`changed_after`): on the page, in the `.txt`, and in the `.ics` beside that they had left it.
- **Of an event that was deleted or moved, what is shown is the last the hold kept, and the page says so**: "Deleted
  <when>. Shown as the legal hold last kept it.", or "Moved out of the case's dates <when>, to <where it is now>. Shown
  as the legal hold last kept it within them.", or both, and for somebody who had left it that this is the last version
  they saw. It need not be the last there was: after a hold is released an event can be saved again and deleted before
  what the hold kept is purged, and the version in between was kept by nobody.
- Of each event the month says how many earlier versions the hold kept (`earlier_count`) and how many notes written over
  or deleted (`kept_notes`); they are read by a request of their own, event by event, as the notes are, a page at a time
  (the versions, then the notes on pages of their own), and recorded as a month is (`earlier`). Each version shows its
  own times, place and people, and whether it showed them. A hold may keep thousands of versions of one event, each with
  hundreds of times and a long text: the database says which of them are the person's and lie within the dates, and
  times and texts are read only of the versions a page shows.
- **An event that turns out to take place outside the dates stays in the list where the hold kept earlier versions of
  it.** The vault was told only its months, so nobody knows before they are open whether one of them lies within the
  dates: counted alone, an event given another time under a hold would be out of the case unseen. The entry has no words
  and no people (`outside`, with `organiser`, `state`, `people` and `answers` empty) and says it: "It now
  takes place outside the case's dates, so what it says, who is in it and what was written with the answers are not
  shown. A legal hold kept 2 earlier versions of it that may lie within the dates: open them to see." The months beside
  it are those it takes place in now, or last did, also where it was moved to another month since. Of one that was
  deleted, or that the person had left, it says so of the last version kept. The earlier versions are asked for as those
  of any other event. One within the dates shows its words and people, and who organised it; one outside them stands
  there without, since the list was counted before it was open. Where the hold kept nothing earlier, the event is only
  counted.
- **A note written over or deleted is told when the version it was written to is.** An answer carries the revision it
  was given to, so nothing is guessed. Not told, and not counted, is one written to a version outside the dates: to the
  event after it was moved out of them, also where it came back, and to the present version of one that was found
  outside. Such an event tells the notes to its earlier versions (`kept_notes`). Where the vault was told only the
  months of a version, its text is opened before the notes to it: if it lies outside the dates, the note stands there
  as the version does, without its words, who wrote it and what they answered, and its key is not opened. A note to a
  version that nobody kept, one of before the hold, goes with the version shown, unless that lies outside the dates.
- **Whoever leaves an event, or is taken out of it, takes no note out of the case.** What they wrote with their answers
  goes from the event with them; what a legal hold kept of it stays, on the page and in the export, and says when they
  left (`left_at`; "was in it until"). Their own calendar has the notes they wrote themselves until then; the
  organiser's has everybody's, and says of each writer who is in the event no more when they went. The people of the
  event are told nothing of it, as of all that a hold keeps. Without a hold a note is gone with the person who leaves,
  and the case has none.
- **A note keeps opening for the case after its event became one for "Nobody else".** The vault gives up its copies of
  the keys to the notes written until then. Where a legal hold kept them, the notes open by those, while they stand as
  once they are gone. What the event says from then on, and the notes written since, only its people can read.
- Which versions are the person's goes by each time they were in the event: one that stood while they were away was
  never theirs, nor one that went before they came in. Where the record does not know their last version, none is shown.
- An event counts within the case's dates when any version kept from the person's time in it took place within them.
  Where its present times do not, the case shows the latest version that did, whole, and of the event as it is now only
  where it went and whether it was changed since (`moved`): not its present text, place or answers, whose key is not
  opened. The record of the read names such events (`kept_version_ids`), and the person's page says how many.
- A kept version's key is the copy the hold kept (`readers.open_kept_copies`), opened for the case alone and recorded
  first as a live one is.
- **It need not be a hold of the case itself.** A case shows the versions kept of its people within its dates also where
  another case's hold kept them, and a case without a hold does too, as files and chats do: the approver allowed the
  calendars of these people between these dates, and what was kept of them is part of that, whoever asked for it to be
  kept. Left out, the case would show an event as if nothing had been changed, or count as deleted what the vault still
  has. The auditor sees by it that a legal hold covers or covered the event. Neither the page nor a file of the export
  nor the record says which: no case, no number and nobody's name.

Each reading is recorded before a key is opened (`case_calendar_viewed`: whose calendar, which events, how many), and
counts in the hourly limit on views. After the record, whether an event may be shown is looked at again, and its text
and key are read as of that same moment: what was deleted, moved or left in between is judged as it is then, and what is
gone is counted (`gone`). A text the person never had is not shown even for an instant. The opening of the vault's
copies is recorded by itself (`item_copies_opened`), under the case. The list of calendars is recorded too
(`case_calendars_listed`, once in ten minutes).

## 3. Export

A case that covers calendars and allows exports can put them in the archive, one or all, with files and chats or
without. Under `calendars/` each has three files, made from one reading of its events:

- `.json`: everything section 2 shows of each event, with what was written with its answers, for a machine.
- `.txt`: the same, for a person. What somebody wrote is indented, and a title stands on one line, so it cannot pass for
  another event, in quotation marks; marks that turn the direction of writing are taken out. Of an event with many times
  it lists the first 20 and says how many more there are.
- `.ics`: the events that have words, as a calendar program reads them. Each time stands in it by itself, in UTC. What
  an event says is written with its first time alone, and where the person had left it, that they had and when. Who is
  in it and what they answered is in the other two.

A long calendar goes on in further files ("part 2"), so the export's memory stays bounded and each key is opened once.
What a hold kept of one event may be longer than a part: it is read 50 versions or notes at a time, each put into the
files before the next are opened, and a part may end between two of them. The next part then begins with the event's id,
marked in the `.json` as `goes_on`, and the rest of its versions or notes; the event counts once. Most events have only
one or two: those of several events are read together, up to 50 in all, checked at once and recorded once, with the ids
of these events.

**An event only its people can read is never copied out**, not even as it is encrypted, and neither is a key of
anybody. A copy outside the vault would open for whoever has a key of one of its people one day, long after the event
is deleted, and nobody who chose "Nobody else" was told of that. The `.json` names the text instead: `text_sha384`,
the SHA-384 of the text as the vault holds it, `text_bytes`, its size, and `text_revision`, which version it is. That
is what matters to a case: which text it was. Whoever is in the event can open it at the vault, and the digest shows
whether a text handed over is the one that was there. The same holds for a note written with an answer, and for a text
the vault's copy of the key does not open.

Under a legal hold each event carries its earlier versions in itself (`earlier`), and the notes the hold kept among its
notes, marked with when and why they went. Of an event that was deleted, or moved out of the case's dates, there is one
rule: the `.json` and the `.txt` carry it as the hold last kept it, the `.txt` in the words of section 2, and **the
`.ics` leaves it out**. A deleted event would stand in a calendar as if it took place, one that was moved where it no
longer is, and `STATUS:CANCELLED` would say something else: that its organiser called it off.

The manifest lists each calendar with whose it is, the SHA-256 of its files, and in numbers what a reader of it has to
know: how many events it has (`events`) and could not open (`not_opened`), how many of them were moved out of the case's
dates (`moved_out`), changed (`changed_after_approval`) or closed to administrators (`closed_after_approval`) after the
case began; and how many are not in it: deleted (`deleted_since`), changed after the person had left (`changed_since`),
either without it being known whether they took place within the dates (`unknown_since`), gone while the export ran
(`gone_meanwhile`), and found outside the dates once open (`outside_dates`). One found outside them of which a legal
hold kept earlier versions is in the `.json` and the `.txt` as section 2 says, with those versions, and not in the
`.ics`: it counts among `events` and by itself (`outside_with_earlier`), and in none of the other numbers. The archive's
README says each in a line.
Under a legal hold an event deleted while the export runs is not gone but kept, and comes out as deleted; one shown by
a kept version within the dates while it is now outside them counts in `moved_out`.

The case, and whose calendars it covers, are checked before every page of events: an export stops when the access ends
or the calendar leaves the case, and is recorded as stopped. Each page is recorded before a key is opened
(`case_calendar_exported`: the export, whose calendar, which events).

## 4. Who is told

- The person whose calendar it is, at each step, as a vault's owner is: when the case is approved, when an export is
  fetched (how many of their events), when the access ends. On **Access to my vaults** they see that the case covers
  their calendar, and each time some of it was read or exported: when, and how many events.
- Under a legal hold they are told too, of each step of the hold (placed, confirmed, released), also of a hold placed on
  its own; their page then says that a legal hold keeps what is deleted or changed in their calendar.
- Nobody else in an event is told, for the reason section 6 of `chat-holds-and-export.md` gives.

## 5. Limits

- A person's own calendar (the names they gave their kinds of event, and which event has which) is not covered, by a
  case or by a hold. It is encrypted for that person alone and the vault never has a key of it, so what was read or kept
  would be a text that nobody but that person can open; and it is about how they see their events, not about what was
  planned with others. Their working hours and time zone, which the vault does know, are settings and no event.
- What was deleted before the case was approved is not recorded, and what is deleted after is counted alone, unless a
  legal hold keeps it: then it is shown as it was kept. What was moved out of the dates before the approval is outside
  the case, and nothing says that it was moved, unless a legal hold kept the version within them.
- What a legal hold keeps of a calendar has no limit and counts for nobody's storage: every save keeps the version
  before it whole. How much that can be, and where it is shown, is in section 3.1 of `chat-holds-and-export.md`.
- The calendars of cases are read one after the other, in a line of their own: an auditor waits for no one who looks at
  their own calendar, and they for no auditor. Whoever may not read the case is refused before they come into that line.
  The memory is the one the calendar's own long answers share. When it is taken, the page waits its turn.
- The digest of a text says nothing about what is in it. It proves that a text is the same one, not who wrote it.
- Where a deployment has no compliance cases, none of this is reachable.

## 6. Meant so

What can look like an omission and is none:

- **No text and no key of an event only its people can read, anywhere in an export** (section 3). The digest stands in
  its place on purpose.
- **Own calendars are neither read nor kept** (section 5).
- **An event is left out and counted** rather than shown without its words, where it was changed after the person had
  left it: a case that showed the later text would say they saw it.
  Under a legal hold it is shown as they saw it.
- **An event moved out of the dates is listed without what it says now.** The approver allowed the case's dates and
  nothing else. Where a hold keeps the version that stood within them, that version is what is shown, whole, and the
  record says that the event counts by it: otherwise moving a meeting would be a way out of a hold.
- **An event outside the dates may be listed though none of its earlier versions lies within them** (section 2). Nobody
  knows before they are open, and the entry does not say that one does.
- **A hidden list of the invited stays hidden from the auditor** in an invited person's calendar. The organiser's own
  calendar shows it.
- **The others in an event are not told** that a calendar they appear in was read.
- **An export has no line about events that came since it began.** Those of the case when it began are what it carries;
  the ones that went meanwhile are counted.
- **A case shown as suspended still follows the person** into events and out of them. Nobody reads meanwhile, and when
  access is on again nothing is missing.
- **The times in the `.ics` have no time zone and no rule of repetition.** The vault works out no rule and no
  zone: it lists the moments of a series, which is what a case asks for, and a calendar program shows each one right.
