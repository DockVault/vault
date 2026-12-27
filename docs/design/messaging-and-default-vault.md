# Messaging and the default vault

Status: new in 0.40.0. This document says how chats and each person's main vault work, and gives each decision with
its reason.

## 1. What people get

**Chats.** A new "Chats" item in the side menu. The page has the conversations on the left (people and groups, with
the last message, its time and an unread count, and a search box that also finds people to start a chat with) and
the open conversation in the middle: message bubbles grouped by sender and day, a typing indicator, "edited" marks,
read state, replies, and a composer that sends with Enter (Shift+Enter for a new line), grows with what is written,
has an emoji panel, and says why when nothing can be written (the other person's account is no longer active). Each
message has a small toolbar on hover or keyboard focus (reply, edit one's own, delete, more) and the same actions,
with "Copy text", "Download" and "Show in Shared", on a right click or the keyboard's menu key; delete asks "for me"
or "for everyone" (Cancel has the focus, so Enter deletes nothing). A message that failed to send says so and offers
to try again. The list shows, per conversation, the last message's time, an unread count, who is typing, whether a
direct contact is online, and for a group two of its people stacked; it folds to its pictures. The head of an open
conversation has the call buttons, a search within the conversation, the details panel and a menu (open in a
floating window, copy a link to it, mute, rename, add people, delete the chat for me, leave). A group's owner renames
it in place by clicking its name. A conversation can be **detached** into
a small floating window that stays on screen while the person moves to any other page (Vaults, Activity, Settings),
and survives a reload of the page in the same tab.

**Keyboard.** Every list is reachable without a mouse: arrows, Home and End move through conversations and through
messages (Escape returns to the message box), Enter opens, the menu key or Shift+F10 opens a message's actions, and
menus and the emoji panel take arrows and Escape. Motion stops under the system's reduced-motion setting.

**A link to a conversation.** "Copy link" gives `…/#chat=<conversation id>`. Opened by a member, it signs in as usual
and opens that conversation; opened by anyone else, it says the conversation is not theirs. The id is a random UUID
and grants nothing: every route still checks membership.

**Who is online.** A direct contact and the people of a group show whether they are online (the web app is open
and signed in). See section 3, "Presence".

**Attachments.** The paperclip beside the message box offers "From your vaults" and "Upload from this computer".
Upload puts the files in the person's default vault: in its root, under a name no file there has (an upload never
replaces one of the person's files), through the vault page's own uploader (in parts, resumable, shown in the upload
tray, with all the upload checks and limits). Each file is attached once its upload is committed; until then its
chip says "Uploading" and the message cannot be sent, and a failed or cancelled upload takes its chip away with a
toast saying why. "From your vaults" opens an overlay over the page: the person's vaults, then the folders and files of the
one they open. A password-protected Standard vault asks for its password first (and remembers it as the vault page
does). Files can be picked across folders and vaults, up to the administrator's maximum, and are sent with the
message. Zero-knowledge vaults are listed but cannot be opened from the picker yet: the server cannot read their
files, so it cannot hand a copy to someone else (see section 6).

Files can also be dropped from the computer anywhere on the conversation, which does the same as "Upload from this
computer". The **Vault** button opens the person's vaults in a panel beside the conversation: docked on a wide screen,
over the right side on a medium one, a sheet on a phone. Each file there has an Add button, and its row can be dragged
into the message. A dragged row carries only a random token that means something in this page alone, never a name or an
id. The panel opens no previews: each one is recorded as an access of the file.

**In a secure room's channel** a file is not copied: the message points at it in the room's vault
(`secure-rooms.md`, section 6). The panel lists the channel's files and the room's vaults instead of the person's own.
Files from the computer go up only at Send, into the channel's files, after the server has said that the channel takes
them.

**The default vault.** Every person has one main vault, named "*First name*'s Vault", made at their first sign-in
after this release (the web app asks for it once signed in) or when somebody sends them a file, whichever comes
first. It holds one fixed folder, **Shared**,
which cannot be renamed, moved or deleted, from the web or over SFTP. The default vault itself
cannot be deleted (it can be renamed). On the Vaults page a switch says what the Vaults item opens: **All vaults**
(the list, as before) or **My vault** (straight into the default vault's files).

**Received files land in Shared.** A file sent in a chat is copied into each recipient's Shared folder. The Shared
folder shows, for each such file, who sent it, when and from which conversation. From there it is an ordinary file:
preview, download, select one or many and move them anywhere with the existing move (within the vault or to another
Standard vault). In the chat, an attachment opens a preview, downloads, or "Show in Shared", which opens the default
vault at Shared, scrolls to the file and highlights it twice with a pulse between. "Move to a folder…" on a received
file's card moves the copy within the main vault; the card goes on opening it, and says where it is. A file that was
deleted, or is in a vault the reader can no longer open, keeps its card with its name and size and offers nothing.

## 2. Decisions, and why

| Question | Decision | Why |
|---|---|---|
| Is chat on by default? | On (`chat_enabled`). | Helpful features are on unless they are an edge case or one-way. Turning it off hides the page and refuses every chat route; messages are kept. |
| Who may be found and messaged? | `chat_reach`: `directory` (default) follows the deployment's discovery settings and each person's own "who can find me" / "who may share with me or invite me" (0.37.0). `contacts`: only accepted contacts. `everyone`: a company directory: every active internal account may find and message every other, whatever they chose (the administrator overrides people's choices for chat only); each person's privacy page says so (`GET /account/privacy`'s `chat_finds_you`), and files, which give the recipient a copy, still go only to a contact or to someone whose "who may share with me" in force is anyone (contacts while `share_with_contacts_only` holds), within the department scope; who may find them and the discovery mode do not count there, since the chat finds everyone. | People choose whether they are discoverable, and the administrator may respect or override that. The 0.37.0 choices are exactly "discoverable"; a second per-person switch for chat would be a second answer to the same question. |
| Who may put me into a group? | Each person says (`users.group_addable_by`, on the "Who can find me" page): anyone who may message them, their contacts, or nobody. Whoever else adds them invites them instead (`chat_group_invites`, `app/core/group_invites.py`), administrators among them. Until they accept, the person is told the group's name and who asks, and nothing of who is in it or what is said; the group's owner sees whom they invited themselves and may withdraw it; its other members see nothing, nor does a later owner of what an earlier one sent. The bell tells of an invitation once for a group, however often it is sent. Chose nothing: anyone, as groups always worked; under `DEPLOYMENT_PROFILE=personal`, nobody. What a person picks is kept as they picked it, also when it is the default today, so it stays theirs when the default changes. | Being put into a group shows a person's name to everyone in it, people they may never have met. Where people know each other, asking each time would only be in the way. |
| Whom does an administrator reach? | Everyone, on an ordinary deployment, as everywhere people are looked up. Under `DEPLOYMENT_PROFILE=personal`, where the people may be strangers to each other, administrator power does not pass the reach rule: an administrator messages their contacts, as everyone does, and a refusal tells them so. `chat_reach` is held at `directory` there. Wherever an administrator starts a conversation or adds people, the audit row names those people by account id (`user_ids`); nobody else's row does. | Administering a deployment of strangers gives no reason to write to them unasked; and where the power does bring people together, it leaves a record of whom. |
| Search: partial or exact names? | Follows `directory_discovery` (prefix, exact username, off) under `directory`; `everyone` searches by the start of a username or email. `directory_search_scope = same_department` narrows every mode. | Same rules as every other place a person is found. |
| Replying to someone you could not reach | Allowed: once a conversation exists, its members may write in it. Starting one, adding someone to a group, and sending them files ask the reach rule. | Being messaged and unable to answer would be absurd; files give the recipient a copy, so they ask more (see Attachments). |
| Groups | On (`chat_groups_enabled`; off, nobody makes one or is added to one there is, and those in one go on writing in it), up to `chat_max_group_members` (default 50). A group has a name any member can change (a line in the chat says who did); its owner (its creator, or the next member when the owner leaves) adds and removes people; anyone can leave. | Enterprise expectation; renaming a group chat is open to its members in the common chat tools. |
| Edit and delete | Edit own messages (`chat_allow_edit`, within `chat_edit_window_minutes`, default 0 = always); the message shows "edited". Delete for me (always). Delete for everyone (`chat_allow_delete_for_everyone`, within `chat_delete_window_minutes`, default 0 = always) leaves "This message was deleted" and wipes the text from the database. | What people expect of a chat; an organisation that must keep what was written turns them off. |
| Delete a chat for oneself | Hides what was said so far from that person alone; the chat comes back to their list when someone writes in it again. The page sends the number of the last message it had shown as it asked, and the server hides up to that one: a message that came while the question was open stays, unread. Without a number, everything up to now. | Nobody deletes what they have not seen. |
| Message auto-delete | `chat_retention_days` (default 0 = keep). A shorter value deletes sooner, so it waits the deployment's reduction delay and is sealed in the audit chain, like every other retention setting. Files already delivered to someone's Shared folder are theirs and are not deleted with the message. | Reuses the settings registry's safety for deleting sooner. |
| Typing and read state | `chat_typing_indicators` and `chat_read_receipts`, both on. | The administrator may turn either off. They follow the rule of who is online: a person's typing and read marks go only to members they may message now and who may message them, without administrator power, and to nobody while they hide when they are online (`chat_presence.activity_shown`, `activity_told`). Their own read mark stays theirs, on every device of theirs. In a secure room's channel only the hiding counts: the room, not the reach rule, is what brought its people together, people from outside among them. |
| Message length | `chat_max_message_length` (default 4000 characters, at most 20000). | Bounded input. |
| Attachments | `chat_attachments_enabled` (on), `chat_max_files_per_message` (default 10, at most 50). Also refused when the deployment turned sharing off, to an account without the file-download permission (a copy kept by someone else is a download), and to an account no share type's allowlist admits (whoever may not make a share may not hand out a copy either). A message with files asks the second factor the sharing policy asks for a share (`share.create`), when it asks one. Files of a password-protected Standard vault may be sent once its password is given (unlike a share, which the vault's password could not protect after it was made: here the recipient gets a copy, not access). One message makes at most 500 copies (files × recipients) and 10 GiB of them; at most 20 messages with files per 10 minutes per person; each process makes two messages' copies at a time, in threads of their own. | The administrator decides the maximum; a protected vault's file leaves it only for someone who knows its password; the bounds keep one person from tying up the server or filling a large group's storage. |
| What does "Shared" hold? | The recipient's copies of files sent to them, under their original names (a clash gets " (2)", " (3)"…), with the sender, time and conversation beside each. | It is a folder of received files that shows who sent each; uuid names would make the folder unusable in the file browser and over SFTP. The sender's own file stays where it was. |
| Opening a file from a chat | Clicking a file opens it over the chat in the vault's own viewer, read through the vault's preview route (the same gates, limits and audit record as a preview from the vault), with "Show in Shared" (the sender: "Show in its vault") beside Download. A file of a password-protected vault asks the password once; it is kept in the page until sign-out. A file card shows the name, the kind and size, where it went, Download, and for an image a thumbnail. A thumbnail is read through the same preview route, so it is recorded as a preview like any other: it is fetched only for a file in a vault the person owns with no password (a recipient's copy in their main vault, a sender's own file; never a file reached through someone else's vault or a share, which counts its previews), only when the card scrolls into view, once per page, two at a time (so pictures never take every transfer the page may run), and never above 8 MB. "Show in Shared" opens the folder, scrolls to the file and tints its row twice before it fades. | A file is seen without leaving the conversation, and found at once in its folder; the bounds keep a long image-heavy chat from recording a preview of every image the moment it opens. |
| A "Downloads" folder? | None. A download is the browser's download; a received file stays in Shared until its owner moves it like any other file. | It would serve no purpose a browser download or an ordinary move does not. |
| Default vault name | "*First name*'s Vault": the first word of the person's name at their identity provider when they sign in through one, otherwise the part of the username before `.`, `_`, `-`, `@` or a space, capitalised ("alice.smith" → "Alice's Vault"). | Accounts have no first-name field. |
| Default vault and limits | It is a Standard vault with no password, made through the normal create path. Its size comes out of the owner's storage budget: half of what is left, at most the default vault size (10 GB) and at least 256 MB, so a vault or an upload link still fits beside it; with less than 256 MB left, none is made. A vault refused for lack of budget names the main vault when it holds most of what the person set aside, since nothing else tells them where the room went or that they may make it smaller. It is not counted against the person's vault limit (it is the one vault the system gives everybody). Where the storage limit counts what is stored (`storage_counts_stored_bytes`; the personal profile pins it on) it sets nothing aside from the person's storage: its size is their storage limit, set again when the limit changes and, should it differ (the profile's own limit moved, or its owner resized it on an earlier release), whenever it is read; its owner does not resize it. Turned off after it was on, every grant counts again, a person past their storage limit among them: when their main vault is read, the vaults of their ended upload links are set to what they hold and what their resumable uploads still open will add, and a main vault still at the size of their limit is set to half of what is left beside the rest, never below what it holds (`default_vault.fit_storage`, under the person's turn at their vaults and each vault's row lock), and each vault made smaller is recorded in the audit log under the person whose read set it off, as made automatically (`vault_size_fitted`, with its reason), so an erase of their name finds it; a live link keeps its whole total until it ends, and a main vault of another size is its owner's and stays. Where the deployment requires zero-knowledge vaults for the person, no default vault is made: the Vaults switch is not offered and files cannot be sent to them (the sender is told). | A system-provided vault should never fail because the person already made their allowed vaults; it must never bypass a zero-knowledge requirement. |
| Who is online | On (`chat_presence`). Shown only to people who share a conversation and may still message the person under the reach rule in force now (a conversation that stays after the rule narrows, or a group with someone one may not message, shows nothing), and only between people who both show it: whoever hides it ("Hide when I am online" in the Chats menu, `users.chat_show_online`) sees nobody's. Accounts no longer active are never shown. | People expect it of a work chat. Reciprocity keeps it from being a way to watch others unseen. |
| Search in a conversation | In the browser, over the messages already loaded ("Search older messages" loads more). | Message text is sealed per row at rest; a server-side search would need an index of the text, a store of plaintext the design avoids. |
| Temporary credentials | Refused on every chat route; the Chats item is hidden for them. | A credential is not a person. |
| Who gets a main vault | Internal, active accounts that may create vaults (`VAULT_CREATE`). An external account, or one whose administrator took vault creation away, has none; files sent to it fail with that reason. | A system-given vault must not hand a vault to an account the administrator kept from having one. |
| Deleting an account | The main vault goes with the account, in the same transaction. The administrators' delete refuses while the person owns other vaults, and while any open compliance case covers the main vault (whoever else the case is about); the host's delete-person runs its own legal-hold and case checks first. A file the person received from others in Shared goes with it: it was their copy. | The main vault cannot be deleted on its own, so it must not keep a leaver's account from being deleted; a case must never lose a vault it covers. |

## 3. Security

- **Authorization** on every route: membership of the conversation, authorship of the message (edit, delete for
  everyone), the reach rule to start conversations and send files, and the vault's own permissions and password to
  read a file being sent (the same read path a download uses: `open_download_stream`, after `get_vault` with
  `require_password`). Ids are random UUIDs; a conversation or message one is not a member of answers 404, the same as
  one that does not exist.
- **At rest**: message text and group names are sealed with AES-256-GCM under a key derived from `ENCRYPTION_KEY`
  for chat only (HKDF, per row), the field and row bound in the AAD (the construction notes use). Attachment names
  are sealed the same way. Delivered files are re-encrypted into the recipient's vault under its own AAD, as a
  cross-vault copy is.
- **In transit and in the page**: text is only ever placed with `textContent`; links are not made clickable. No HTML
  from a message reaches the DOM. Control characters and the invisible formatting characters that reorder text (a
  file name shown as "exe.pdf" for "fdp.exe") are removed from messages and group names; the joiners emoji and some
  scripts need, and the marks that set a line's direction, are kept.
- **Real time without content on the socket**: the app-wide socket carries a chat nudge (conversation id, a sequence
  number, the kind: message, read, typing) to each member's own session only; the page fetches the messages over
  HTTPS with its own authorization. A temporary credential's socket receives none, and a session without a second
  factor receives none about the channels of a secure room that asks for one. Frames are allow-listed in
  `app/core/socket_frames.py`.
- **Limits**: per-account rate limits on sending (60 a minute), messages with files (20 per 10 minutes), typing
  signals (30 a minute), changes (renaming, removing, leaving, clearing, editing, deleting: 60 a minute), read marks
  (240 a minute), searches (60 a minute, and a name typed is also charged to the caller's address and answered no
  sooner than the people lookup's least time, as `GET /users/search` is) and conversation creation (20 a minute),
  failing closed (503) when the limiter cannot be reached; bounded bodies; bounded pages of history.
- **Copies**: a recipient's copy is made in a delivery worker, after the answer. Before it starts and again as its row
  is written (what decides locked, then read again), the copy goes only if the message still stands, the recipient is
  still in the conversation, and the sender is still active and allowed to send files; otherwise nothing of it stays.
  The copy's row, the attachment's and the audit row are one transaction, which takes its locks in one order (the main
  vault, the two people, the conversation, the attachment), so the deletion of the vault or of an account comes wholly
  before the copy or wholly after it. A try that fails is made twice more, within a few seconds; nothing arrives twice.
  What a stopped server left unmade the next one takes up with its cleanup pass (a minute after the start, then by its
  interval) and gives up an hour after the message. A copy that was given up says so on both sides: the recipient reads
  why, and the sender reads who did not get the file, and whether sending it again may help. Why it could not be kept
  (no room, no main vault) is about the recipient's account, so the sender is not told that.
- **Races**: an edit is written only if the message is not deleted by then (a conditional update; a delete for
  everyone that lands first wins, and the edit answers 409); a group always has an owner (when none is left, the
  longest-standing member becomes it as soon as someone needs one, and is shown as it meanwhile); copies are made
  per sender in turn, in batches of ten, so one person's large send does not hold up everyone else's.
- **Text**: besides control and reordering characters, tag characters are removed except inside a flag emoji, and a
  message or group name made only of characters that look blank (Hangul fillers, the braille blank) counts as empty.
- **Reach in a direct chat**: typing signals and edits ask that the other person can still be reached, as sending
  does; a read mark tells the others only when it moves. A page tells the first read at once, and what is read after it
  together: 2 to 8 seconds later, the more people the longer, or as the chat is left, the page hidden or the session
  ended.
- **Search**: under the company-directory reach, an address is matched only where it would be shown (an
  administrator, a contact, or someone findable by anyone), so a prefix of an email cannot be guessed letter by letter.
- **Presence**: whether someone is online is never stored in the database. The web app sends a heartbeat every 55
  seconds; the server keeps a mark in the cache that expires 75 seconds later and is removed at sign-out. The answer to
  a heartbeat names only people who share a conversation with the caller, whom the caller may message now, who are
  active, and who show their presence, and only when the caller shows theirs; at most 2000 are looked up. Heartbeats are
  rate-limited (30 a minute: a page sends one as it opens and one about every minute, so many open tabs and reloads stay
  within it). A cache failure answers "nobody online" rather than an error. Changing the choice is recorded
  (`privacy_changed`, old and new value only).
- **Names by id**: starting a conversation or adding to a group answers with the people's usernames. Under the
  directory's rules an account id therefore counts only for someone whose name the caller could find anyway (as a
  vault's member list shows names: under exact_username a contact, under the department scope someone of their
  departments); anyone else given by id is nobody, alone or among many. People are named by their exact username
  instead (`usernames`), as the search finds them, and the web app always names them so. The names are read in the
  reach rule's own statement, so a name that names nobody and one the rule leaves out run the same statements, and a
  request that names usernames is answered no sooner than the lookup's least time, refused or not: how long it takes
  does not tell whether a hidden name exists.
- **Links and menus**: a conversation link carries only its id (checked to be a UUID before use); the page never
  opens a conversation the person is not a member of. Menus, the emoji panel and thumbnails are built with DOM calls
  and `textContent`; a thumbnail is an object URL of the preview's bytes, revoked at sign-out (one still on its way then is revoked as it
  arrives). The upload tray sends the open vault's password only with an upload into that vault.
- **Idempotency**: each send carries a client id; a retry after a lost answer returns the same message rather than a
  second one.
- **Audit**: starting a conversation, adding and removing people, deleting for everyone, files sent (how many, to
  how many people, the source vaults and files by id, never names or text), each copy delivered (`chat_file_delivered`:
  the source file and vault, the recipient, the vault and new file it landed in), room files a channel's message points
  at (`chat_files_referenced`: the message, the vaults and the files, by id) and the chat settings' changes are
  recorded, so a copy can be traced from the file it came from to the file it became. Message text is never written to
  the audit log or the server log.
- **Erase and retention**: chat rows are deleted with the account (a person's messages in other people's
  conversations are deleted with their account, as their notes are); the retention job deletes old messages, and
  stops while the legal-hold switch is on. The lines the server writes ("ada added bob") hold account ids only; the
  names are looked up when the line is read, so an erased person's name is not kept in other people's chats.

## 4. Data

New tables, and one nullable column on `users`, `chat_show_online` (null or true: shown; false: hidden). An older
release ignores the column. Rooms and calls have tables of their own (`secure-rooms.md`, `calls.md`).

- `chat_conversations`, `chat_members`, `chat_messages`, `chat_message_hides`, `chat_attachments`;
- `default_vaults` (person → their default vault), `system_folders` (folder → its fixed role), `shared_items`
  (a received file → who sent it, when, from which conversation).

Leaving `files`, `folders` and `vaults` untouched keeps the legal-hold triggers, the upgrade path and older releases
unaffected. An older release ignores the new tables, so while one runs there are no chats, the fixed folders are not
protected and the presence choice does nothing; the rows wait for 0.40.0 or later.

## 5. Routes

Chat (`app/api/chat_router.py`): `GET /chat/config`, `GET /chat/people`, `GET|POST /chat/conversations`,
`GET|PATCH /chat/conversations/{id}`, `POST /chat/conversations/{id}/members`,
`DELETE /chat/conversations/{id}/members/{user_id}`, `POST /chat/conversations/{id}/leave`,
`POST /chat/conversations/{id}/clear` (`seq`, the last message to hide; left out, all of them),
`GET|POST /chat/conversations/{id}/messages` (each page of messages brings how the conversation stands; with
`people`, the mark an earlier answer gave of who is in it, they are left out while nothing of what the caller is shown
of them changed but how far they have read, which `read` tells in the order of their ids),
`POST /chat/conversations/{id}/files/check` (a room's channel only: whether a message may carry these files, asked
before anything is uploaded; it writes nothing),
`POST /chat/conversations/{id}/read`, `POST /chat/conversations/{id}/typing`, `PATCH /chat/messages/{id}`,
`POST /chat/messages/{id}/delete`, `GET /chat/attachments/{id}`,
`GET /chat/unread`, `PUT /chat/me` (the person's own chat choices: whether they show when online),
`POST|DELETE /chat/presence` (the web app's heartbeat, answering which of the person's contacts are online). Calls add routes of their own (`docs/design/calls.md`).

Search box (`app/api/search_router.py`, `app/core/search.py`): `GET /search?q=`, behind the field at the top of the
web app (`static/js/search.js`). It answers `{"people", "channels", "people_limited"}` and finds nothing its sources
would not show. People are the chat's own people search (`chat.search_people`: its reach rule, discovery mode,
findability, contacts and department scope), for someone the chat serves only; an account from outside the vault never
searches people and is never found. Channels are the titles of the channels of the caller's own secure rooms: a member
of the room and seated in the channel, a closed room only for the vault's own people, an internal-only channel never
for someone from outside, and a room that asks for a second factor only to a sign-in that used one. These are
conditions of the query, so a seat the caller may not open now is never read. Titles are sealed at rest and there is
no index: the caller's own seats are read newest first, a page at a time, and their titles opened for that answer
only, until 20 match or every seat the caller can hold has been read (their rooms times the 200 channels a room holds
at most), and no more than 2,000 titles in one search: past that the answer says so (`channels_limited`) and the
box asks for more of the name. A temporary credential and a temporary administrator are refused (403), and so is anyone neither the chat
nor the rooms serve. Each search is charged on the chat's search limit (the same count as `GET /chat/people`): past
it 429, and while the limiter cannot be reached 503. A name typed for people is charged on the lookup's limits too,
per account and per address, when the chat's search would look anyone up for it (not for one character where it
needs two) and may find a stranger (not under the contacts reach, nor under the directory's rules with discovery off
or sharing bound to contacts, where only contacts are found: a whole office behind one address would otherwise spend
that address's lookups typing); past those the answer leaves people out (`people_limited`, and the box says so) and
still names the channels. `GET /chat/people` reads off the event loop as the box does; it and people named by username are charged by the
same rule
(`search.charges_lookup`, `search.strangers_looked_up`), and the Chats page says when the limits left people out
instead of "Nobody found". Every answer of the route itself comes no sooner than the lookup's least time; the reading and the opening
of titles run off the event loop. Nothing is written to the audit log, and the access log drops the query's value. A
person found opens a small card (their name, whether the chat shows them online, Message, and Call where calls are
on); a channel opens its room on it.

Default vault: `GET /vaults/default` (makes it when missing; answers its id and the two folders, or why there is
none). The vault listing marks the default vault (`is_default`), the folder listing marks fixed folders
(`system_role`) and received files (`shared_from`).

Settings: the chat settings are managed settings (`GET /settings/managed`, `PUT /settings/managed/{key}`), on a
new Settings tab, Chat.

## 6. Not built, and why

- **Zero-knowledge attachments.** The server cannot read a zero-knowledge file, so it cannot copy it to a recipient.
  It needs the browser to re-wrap the file key to the recipient's public key (the key-member machinery), which is a
  design of its own.
- **End-to-end encrypted messages.** Not built, by decision: see section 7.
- **Message search across conversations, reactions, push to a phone.** Out of scope for a first release. (Calls:
  `docs/design/calls.md`.)

## 7. Encryption: what is decided, what is built for later, what is left to decide

**Decided.** Messages, group names and attachment names stay readable by the deployment, sealed at rest under the
deployment key (AES-256-GCM, a key per row derived with HKDF, the field and row bound in the AAD), as a Standard vault's
files are. The deployment can therefore keep them for audit, apply retention, and hold, read and export them for a
compliance case (`chat-holds-and-export.md`). They are protected in transit by TLS and at rest by the seal, not end to end: whoever runs the
server with its `ENCRYPTION_KEY` can read them. Calls are encrypted by the browsers of the people in them, frame by
frame, with the limit `docs/design/calls.md` section 4 states.

**Built so that end-to-end conversations can be added beside these without converting anything:**

- *Every sealed value says how it is sealed.* A message body starts with the marker `chenc1:`, and the reading code
  refuses a value without a marker it knows. A conversation sealed in the browsers would store values under a marker
  of its own, which the server stores and returns without reading; old and new rows can sit in one table unambiguously.
- *No content on the live socket.* The socket carries only a nudge (conversation, sequence number, kind); the page
  fetches messages over HTTPS. Ciphertext from the browsers would travel the same way.
- *People already have key pairs the server cannot use.* Everyone who uses zero-knowledge vaults has a P-384 key pair
  (`UserKeyPair`); the server holds the public key, the private key is wrapped in the browser. A conversation key can be
  wrapped to each member's public key, as a zero-knowledge vault's key is wrapped to its members today.
- *Membership changes are single, recorded events.* Joining, leaving and removal are each one server-written line, by
  account id: the points where a group key would be renewed already exist.
- *Attachments are copies, made per recipient.* For an end-to-end conversation they would be re-wrapped in the browser
  instead, the same work zero-knowledge attachments need (section 6).

**Left to decide** (each changes what the deployment can audit):

1. *Where the choice sits*: an administrator's policy for the whole deployment, a per-conversation choice, or a kind
   of conversation chosen like a vault's type (Standard or zero-knowledge).
2. *Audit against secrecy*: an end-to-end conversation cannot be retained by the server for audit, held, exported or
   searched by the server. Either that is accepted for such conversations, or a compliance key is wrapped in as an
   extra member (escrow), which the members must be told about.
3. *The group key scheme*: one conversation key wrapped to each member and renewed when someone leaves (simple, no
   forward secrecy within a period), or Messaging Layer Security (RFC 9420: forward secrecy and recovery after a
   compromise, built for large groups).
4. *Devices*: keys per account (as zero-knowledge vaults today) or per device (a lost device can be cut off alone).
5. *Post-quantum*: wrapping conversation keys with a hybrid of ML-KEM and the current curve, as the vault keys will be.
6. *Calls*: first, the browsers sign their DTLS fingerprints with the people's identity keys, which closes the
   server-in-the-middle limit for every connection between two browsers, in a group call too. Larger calls through a
   media server, if they come, need frame encryption (SFrame, RFC 9605), keyed by the same group scheme.

Whatever is chosen, the server still sees who talks to whom, when, and how much: end-to-end encryption hides content,
not that metadata.
