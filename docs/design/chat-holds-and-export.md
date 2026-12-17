# Chats in investigations: legal hold, reading and export

A compliance case can cover chats as it covers vaults: what is deleted or changed in them is kept while a hold stands,
the case's auditor reads them, and the case's export carries them. This page says what is covered, what is kept, who is
told, and what this does not do. The rules of a case (who asks, who approves, the window, the records) are the
Compliance page's own; nothing here weakens one.

## 1. What a case names

- **A person's chats**, when the case names the person (a custodian) and asks for chats. They are the conversations the
  person is in: between two people, groups, and the channels of secure rooms, from the moment the person joined each
  until they left it.
- **A secure room**, a scope of its own (`room`). It stands for the room's vaults, and with chats for every channel of
  the room, whoever is in it.

Chats are asked for by themselves ("Include chats"), never by default: the approver sees the word beside the purpose,
and a case asked for without it never reads a message. A case that names only vaults or folders cannot ask for chats:
it names nobody whose chats they would be. The case's dates ("files from", "files to") apply to messages too, by when
they were written. Widening a case to chats needs a new case, as any widening does.

A room with no vault cannot be held by itself, as a person with none cannot: a hold stands on vaults, and the chats
follow it. Name the people in the room instead.

## 2. What is recorded: one table

`compliance_case_chats`: a row per case, conversation and reason it is covered (`through`: the custodian's or the
room's id), with `from_seq` (what the person could first see; 0 for a room) and `to_seq` (the last message before they
left; NULL while they are in it). Approval writes the rows. While the case's access is open or its hold stands, the
database adds the conversation a covered person joins later, and closes the range when they leave (section 3).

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

Every copy is made in the deleting transaction, before the row goes, so a cascade cannot empty a child first. The texts
stay sealed exactly as they were: the key is derived from the message's own id, which the copy keeps. A hold being placed
and a message being deleted at the same moment are put in order by the conversation's row: the approval locks it, and
the trigger waits for it before it asks whether a hold stands, so nothing falls between the two. The tables refuse
TRUNCATE while a hold stands or kept rows wait.

After the release the copies wait for the same delay as kept files (a release can be undone until then), and the same
job purges them, recorded.

**Files sent in a chat are vault files** and are held where they lie. A covered person's own copies are in their vaults,
which the case covers with them; a room's files are in the room's vaults. A file someone sent from a vault the case does
not cover, and that its owner then deletes, is not kept: the case shows its name, size, sender and date, and says the
file is not in a vault of the case.

Calls leave one line in the conversation (who called, when, for how long). What was said is never recorded.

## 4. Reading

The case's auditor, inside its window, opens **Chats** beside the case's vaults: the conversations covered, the people in
each, how many messages fall in the case. A conversation is read a page at a time, oldest to newest. A message shows its
sender, time and text; one that was edited shows each earlier text with when it was replaced, and one that was deleted
shows what it said and when it went, marked as such. An earlier text can be shown only from the moment a hold kept it.

Each page read is recorded before it is answered (`case_chat_viewed`: the conversation, the first and last message, how
many), and counts in the hourly limit on views. Hiding a message or clearing a chat "for me" changes only that person's
view, and hides nothing from a case.

## 5. Export

A case that covers chats and allows exports puts each conversation in the archive under `chats/`: a `.json` file with
everything section 4 shows, for a machine, and a `.txt` of the same conversation, for a person. Both are listed in the
manifest with their SHA-256, as each file is. Files sent in a chat are exported with the vault they are in, and the
conversation names their path when they are.

## 6. Who is told

- A covered person, and the admins of a covered room, are told at each step as a vault's owner is; the notice says that
  their chats are included. They may object, and they decide nothing about the case.
- The other people in the conversations are not told, by the app or by email: telling them would tell people who are not
  part of the matter that the person is being investigated. An organisation that must tell them does so itself; the
  auditor's list of conversations names them.

## 7. Limits

- What was deleted before the hold is gone, as with files.
- End-to-end encrypted conversations, if they come, cannot be read or exported by the server (section 7 of
  `messaging-and-default-vault.md`).
- Where a deployment has no compliance cases, none of this is reachable.
