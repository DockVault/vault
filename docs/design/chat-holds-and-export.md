# Chats in investigations: legal hold, reading and export

A compliance case can cover chats as it covers vaults: what is deleted or changed in them is kept while a hold stands,
the case's auditor reads them, and the case's export carries them. This page says what is covered, what is kept, who is
told, and what this does not do. The rules of a case (who asks, who approves, the window, the records) are the
Compliance page's own; nothing here weakens one.

## 1. What a case names

Three scopes were added to the vaults, folders and people a case could name:

- **A person's chats** (`person_chats`): the conversations the person is in (between two people, groups, and the channels
  of secure rooms), from the moment they joined each until they left it.
- **A room's channels** (`room_chats`): every channel of the room, whoever is in it.
- **A room's vaults** (`room`). Its channels are asked for apart.

Chats are covered only when asked for, never because the person or the room's vaults are: the approver reads whose chats
they are beside the purpose, and a case asked for without them never reads a message. A case may name chats and no
vault. The case's dates ("files from", "files to") apply to messages too, by when they were written. A message written
in the range and edited after it is read with its text as it is now: the dates choose the messages, not their texts.
Under a hold, the texts it had before are kept, and the case shows each with when it was replaced (section 4). Widening
a case to chats needs a new case, as any widening does; narrowing can leave them out.

**A hold names at least one vault**, and the case's chats follow it. Chats on their own can be read, not held: for a hold,
add one of the person's or the room's vaults. A hold placed without a case can cover chats in the same way.

**Finding them.** The auditor (or an administrator placing a hold) looks a person up by name and sees how many
conversations they are in and which secure rooms, each with its number of people, channels and vaults. A room's name shows
only to someone who is in it. The look is recorded, as a look at a person's vaults is.

## 2. What is recorded: one table

`compliance_case_chats`: a row per case, conversation and reason it is covered (`through`: the custodian's or the
room's id), with `from_seq` (what the person could first see; 0 for a room) and `to_seq` (the last message before they
left; NULL while they are in it). Approval writes the rows. While the case's access is open or its hold stands, the
database adds the conversation a covered person joins later, and closes the range when they leave (section 3); back where
they joined before, the same range goes on. A release that is undone adds what they joined in between.

A group the person had already left when the case is approved is covered for each time they were in it, read from the
lines the server writes in the group: from the line that added them (or from the group's start, for someone in it from
when it was made) to the line saying they left or were removed. A group they are back in is covered for each earlier
time as well as from their return. Someone who only read is covered as one who wrote. A room's channel they are taken
out of because they left the room, were removed from it, or lost the role that put them in it gets such a line too
(General gets its own). A channel whose seat went with no line (before this release wrote them) is covered from their
first message in it to their last, and one they never wrote in through the room's channels only.

A conversation that was deleted before the case is approved is covered where a legal hold kept it, another case's or the
case's own, while that hold stands or waits for its purge (from 0.43.0): a hold is placed first so that the case asked
for after it finds what was deleted meanwhile. Who was in it, and until when, is read from the places and the lines
kept, and only a part with a message within the case's dates is written down. The purge leaves such a conversation while
an approval holds its records.

Joining and leaving, and the step that writes the rows, take turns (an advisory lock, shared for a join or a leave): one
that began first is waited for and read, one that comes after finds the case approved. The step gives way to other work
on the same conversations and asks again for some seconds; if they stay busy it is refused for now, with nothing written.

A conversation is **under a hold** while a case that covers it has a standing hold: a row of `legal_hold_vaults` of that
case with no `released_at`. There is no second hold to confirm, review, lapse, release or undo: each of those steps acts
on the case's hold, and the chats follow.

## 3. What a hold keeps, and how

As for files, the people using the chat see no difference: a message can be edited, deleted for everyone, and removed by
the retention setting. The database keeps what would be lost, whatever code or cascade removes it, by triggers on the
tables themselves, enabled always, which the start installs and checks:

| Lost from | Kept in |
|---|---|
| a deleted message (retention, an account deleted, a group whose last member left, an erased room) | `held_chat_messages` |
| the text an edit replaces, or a deletion for everyone wipes | `held_chat_texts` |
| the list of files sent with a message | `held_chat_attachments` |
| a deleted conversation and its title | `held_chat_conversations` |
| a person's place in a conversation (who was in it, from when until when) | `held_chat_members` |

Every copy records why the row went: a message the retention setting removed is kept as expired, by the system, and one a
person deleted as deleted, so the record tells a policy's expiry from a person's deletion.

Every copy is made in the deleting transaction, before the row goes, so a cascade cannot empty a child first. The texts
stay sealed exactly as they were: the key is derived from the message's own id, which the copy keeps. A hold being placed
and a message being deleted at the same moment are put in order by the conversation's row: the approval locks it, and
the trigger waits for it before it asks whether a hold stands, so nothing falls between the two. The tables refuse
TRUNCATE while a hold stands or kept rows wait.

After the release the copies wait for the same delay as kept files (a release can be undone until then), and the same
job purges them, recorded.

**Files sent in a chat are vault files** and are held where they lie. In a chat between people, each recipient gets a
copy in their main vault, and the sender's file stays where it was: a covered person's own copies are in their vaults,
which the case covers with them. A file someone sent from a vault the case does not cover, and that its owner then
deletes, is not kept: the case shows its name, size, sender and date, and says the file is not in a vault of the case.

**In a room's channel, a message points at the file** where it is, in one of the room's vaults: nobody gets a copy, so
that file is the only one. While a channel is under a hold, every file a message of the channel points at is kept when
it is deleted, by whatever path (deleted in its vault, its channel deleted, the room erased), as the files of a held
vault are. A vault that holds such a file, or a kept file such a message points at, cannot be deleted. Deleting it or
its channel is refused. The vault's administrators are told that messages under a legal hold point at files in it; a
room's admin is told only that it cannot be deleted yet (section 6). It names no case and no date, since whoever
deletes the vault was never told of a case, and the vault is kept as long as the messages are.
Erasing the room is refused as erasing any room a hold keeps. Each refusal an administrator meets is recorded once under
every case that keeps the room: a case keeping one of its vaults with that vault, a case about someone in the room (its
custodian) with that person. The daily erasure of rooms past their retention, which asks again the next day, is not
recorded. Someone whose chats, or all of whose vaults, are held keeps every room they are in, and the rooms they leave
while held, for their case, even when the case names none of the room: preservation comes first, and what the room holds
may bear on the matter. A hold on their calendar alone keeps no room, neither when it is placed nor when they join or
leave one. The room is tied to the case when the hold is placed or the person joins (`compliance_case_rooms`), and the
tie lasts as long as the case, whatever a narrowing leaves of its scope; while it stands the room's vaults, those made
later too, are held with the case's other vaults, so a file deleted from one, one by one, is kept with its bytes. The
refusal does not say so to the room's admins: they are told only that the room cannot be deleted yet and that the
vault's administrators can tell them why (section 6). The vault's administrators are told it is a hold, and see the case
in their own views and in the refusal's record. Its older key versions are not retired meanwhile, so the file can still
be opened. A file is known by the id it had when it was sent, which a message keeps even after the file goes. This keeps
the file; it does not widen what the case reads (section 4). A file kept this way is purged as the conversation's kept
messages are: not while a case that covers the conversation has a hold that stands, nor while a released one waits for
its purge. A file moved within its vault keeps its id and stays reachable; one moved to another vault is a new file, and
the message no longer reaches it (the original is kept if a hold covers it).

Calls leave one line in the conversation (who called, when, for how long). A group call leaves one when it ends: who
started it, when it began, how long it went on and how many people took part. The record of the group call itself, and
of who joined and left it, is deleted with the chat's retention and no hold keeps it; the line is a message, so a hold
on the conversation keeps it, and the case reader and the export show it. A group call still going on when its
conversation is deleted (a group whose last member leaves, say) leaves no line: the conversation's messages a hold
keeps are kept as they were, without one for that call. What was said is never recorded.

**The order of the locks.** A file deleted in a room's vault waits, in the database's rule, for the rows of the vaults
first and then for the rows of the conversations whose messages point at it (both FOR KEY SHARE, in id order), and only
then asks whether a hold keeps it. The deletion of a whole vault takes the vault's row before it deletes the files, as
every other path that deletes one does; the rule takes the row itself all the same. An undo of a release takes the turn
of holds and deletions, then the case's row, then the vaults' rows (FOR UPDATE, in id order), the turn of who is in
which conversation, and the rows of the conversations the case covers (FOR UPDATE, in id order). A confirmation takes
the turn of holds and deletions and then the case's row. An approval takes the case's row and never the turn of holds
and deletions; for a case that asks for a hold it then takes the vaults' rows and the conversations as an undo does, and
for one that asks only for chats, the turn of who is in which conversation. Placing a hold takes the turn of holds and
deletions, the vaults' rows, then the turn of who is in which conversation; its case is new, so nothing waits for its
row. The steps lock the case's row FOR NO KEY UPDATE: they wait for each other, and a row that names the case does not
wait for them. One step changes a key of the row: an approval writes the pending case's number, which is unique, so a
row that names that case waits until the approval commits. No rule records anything under a case before it is approved,
so none waits there. So the rules that record a conversation under the cases following someone (someone joins or leaves,
a channel is made), which take the turn of who is in which conversation and then check the case's row, never wait for a
step that holds the row and wants the turn. An undo also takes the conversations the case recorded that a person it
follows has left since, and then the case's own records of what it covers (`compliance_case_chats`, FOR UPDATE), which
stand for a conversation deleted since, which has no row to lock. It does so for a case narrowed to its vaults alone
too: the narrowing leaves its records, and the hold it restores keeps what they cover. Only then does an undo read the
time it judges by. The records come after the conversations and before the kept rows: the rules that write records take
the turn first, so none of them waits on a record while holding what the undo wants. The purges of kept files and of
kept messages take each vault, conversation and record with SKIP LOCKED and leave what they cannot have for their next
pass. So they never wait on an approval or an undo, and an undo that has its locks finds that a purge which took one
first has finished with it, and is refused as too late. The forced PostgreSQL tests in
`tests/test_a_hold_keeps_the_files_its_messages_point_at_pg.py` put each pair in both orders: a deletion against an
approval, a vault's deletion against an approval, a purge against an undo, and a deletion against an undo, including a
channel deleted since and one the person the case follows has left.

### 3.1 The calendar (from 0.43.0)

A case that covers a person's calendar records the events they are or were in (`compliance_case_events`, written by the
approval and by triggers on `calendar_people`, as for the chats). An event is under a hold while a case that records it
has a hold that stands. An event is one sealed text, written over at every save under a new key, so what is kept is the
event as it was at one revision: its row (`held_calendar_events`), its times and its people with the keys wrapped to
them then (`held_calendar_times`, `held_calendar_people`, each with that revision), and, when it is deleted, who had
left it, its answers and the server's copies of its keys. Without the wraps of that very revision a text sealed for its
people alone could never be opened again. Separate triggers keep what goes at another moment: a person who leaves or is
taken out, an answer written over in place (`held_calendar_answers`), a past person who comes back, and a key copy
(`held_item_key_copies`), also the copies deleted when "Vault" becomes "Nobody else". A save changes the revision before
it writes the new times, people and wraps, so the trigger on the event's row sees the whole of what stood. A key copy
goes after its answer, so its trigger looks for the answer among those kept too. A cascade from a deleted event finds no
event and keeps nothing more: the event's own trigger copied it all.

Every calendar write holds the event's row FOR UPDATE first (a series before the events for its times), and each
trigger takes it FOR KEY SHARE before it asks whether a hold stands, so it waits for an approval that holds the row and
then sees the hold. An approval takes the turn of who is in which event alone, then the events, giving way and trying
again where a save holds an event and waits for the turn. The purge takes each event and its records with SKIP LOCKED,
as the chats' purge does, and leaves what an approval or an undo holds for its next pass. App code:
`app/core/kept_calendar.py`.

**What it takes on the disk.** Each save under a hold keeps the version before it whole, not what differs: its text
(up to 40 KiB), the organiser's list (up to 40 KiB), about 1 KiB for each person and 128 bytes for each time. A meeting
of ten people is about 15 KB a save. Two things keep that small, for everybody alike and with a hold or without one. A
save that changes nothing is not sent: the page has the event open and finds the same words for the same people under
the same keys (`standsSo` in `static/js/calendar_desk.js`). The vault could not tell that itself, because every save is
sealed under a new key and looks different. And what writes over something that stood there (a save, more people, an
answer) has a limit for the hour beside the one for the minute (`AGAIN_LIMIT` in `app/api/calendar_router.py`): whoever
is past it is asked to wait and nothing of theirs is written, so nothing is there that a hold did not keep. Cancelling
and deleting are not counted in it.

There is no limit on what is kept. What a hold must keep is always kept, and it counts for nobody's storage, neither the
organiser's calendar nor the deployment's limit, because a limit could only drop a version or be felt by whoever saves
the event, who may be somebody the hold is not about and is not told of it. So it is for the people who hold to watch:
the hold's card says about how much is kept of the calendars (`kept.event_bytes`: the versions with their people and
times, and the notes of answers), Settings -> Storage says it for all holds together (`kept_for_cases`), and it goes
with the purge.

What a case shows of what was kept, and its export: `calendars-in-cases.md`, sections 2 and 3.

The person whose calendar a hold covers is told as an owner is, at each step of the hold, also when the hold was placed
on its own and reads nothing; the case is on their page, which says that a legal hold keeps what is deleted or changed
in their calendar. Nobody else in their events is told. The hold's card names whose calendars it covers and counts the
events kept. A release before 0.43.0 has no calendar: while a case that is not closed asks for one it does not start
(`cases-asking-for-calendars`). Once the case is closed, what its hold kept waits for its purge, which an earlier
release never does, so it would keep those rows past the date the release set: it does not start until the last of them
is purged either (`calendars-kept-by-legal-holds`, written by the close and removed by that purge).

## 4. Reading

The case's auditor, inside its window, opens **Chats** beside the case's files: the conversations covered, the people in
each, how many messages fall in the case. A conversation is read a page at a time, from its start or from its latest
message. A file sent in it opens in the case's viewer when the case covers a vault that holds it (or a copy of it), also
after it was deleted under a hold: it is found by the id it had when it was sent. Each file is judged by its own dates
(when it was uploaded and last changed), not the message's: a file uploaded before the case's dates is not opened even
when the message falls inside them. A file not opened says why: "Not opened: outside the case's dates", "outside the
folders the case covers" or "not in a vault the case covers"; in an export, the conversation's `.json` and `.txt` say the
same, beside the message (the manifest lists the conversation, not the files sent in it). Choosing a room's channels for
a case does not open their files: the case opens them only with the room's vaults, and the case's picker says so when
the channels are chosen without them. A message shows its sender, time and text; one that was edited
shows each earlier text with when it was replaced, and one that was deleted shows what it said and when it went, marked
as such. An earlier text can be shown only from the moment a hold kept it.

Each page read is recorded before it is answered (`case_chat_viewed`: the conversation, the first and last message, how
many), and counts in the hourly limit on views; the list of conversations is recorded too (`case_chats_listed`, once in
ten minutes). Hiding a message or clearing a chat "for me" changes only that person's
view, and hides nothing from a case.

## 5. Export

A case that covers chats and allows exports can put conversations in the archive, one or all, with files or without: under
`chats/`, a `.json` file with everything section 4 shows, for a machine, and a `.txt` of the same conversation, for a
person. The `.txt` is written after the `.json` and stops at the last message the `.json` carries, so a message written
while the export runs is never in the text alone: the manifest and the record count what both carry. Both are listed in
the manifest with their SHA-256, as each file is. In the text a message's own lines are indented, so what someone wrote
cannot pass for another message. A file sent in a chat is not added by its conversation: it is exported with the files
of the vault it is in, and both name it by the same id. A file the case does not open is listed in the conversation's two
files with its name, size and the reason it was not opened.

Every page written is checked against the case as reading it is: an export stops when the access ends or the conversation
leaves the case, and is recorded as stopped. Each conversation written, whole or not, is recorded (`case_chat_exported`,
with how many messages).

## 6. Who is told

- A covered person, and the admins of a covered room, are told at each step as a vault's owner is; the notice says that
  their chats are included. They may object, and they decide nothing about the case. On **Access to my vaults** they see
  that the case covers their chats, and each time the auditor read or exported some: when, how many messages and, while
  they are still in that conversation, with whom. A count they are given is of their own conversations, never of anyone
  else's.
- The other people in the conversations are not told, by the app or by email: telling them would tell people who are not
  part of the matter that the person is being investigated. An organisation that must tell them does so itself; the
  auditor's list of conversations names them. For the same reason a room kept for someone held in it (section 3) tells
  its admins only that it cannot be deleted yet and to ask the vault's administrators, never that a hold keeps it.

## 7. Limits

- What was deleted before the hold is gone, as with files.
- A folder is kept only under a hold on its vault. A file that a channel's message keeps is kept without the folders
  it lay in, so a case limited to some of a vault's folders cannot tell whether such a file, whose folder was deleted
  since, lay inside them, and does not open it. A case over the whole vault opens it.
- End-to-end encrypted conversations, if they come, cannot be read or exported by the server (section 7 of
  `messaging-and-default-vault.md`).
- Where a deployment has no compliance cases, none of this is reachable.
