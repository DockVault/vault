# Secure rooms

Status: new in 0.40.0. This document says how secure rooms work, and why they are built so.

## 1. What a secure room is

A closed space where the vault's own people work with people from outside it: a client, a partner, the other side of
a deal. A room has its own members, roles, channels (chats) and files. Nobody from outside joins unless the room lets
them in, and nobody sees a room they are not in: a room, a channel or a file one is not in answers "not found", never
"forbidden".

An account from outside is the vault's existing **external** account. With the rules in section 8 on, it reaches the
vault only through its rooms: its side menu shows Rooms alone, and it lands there. While rooms are turned off, as
always on a personal vault, it has nothing here: Rooms stays in the menu and its page says that rooms are turned off
and to ask the person who invited them. The page asks again when they come back to it, press Rooms, or a minute has
passed, and shows the rooms once they are on. An administrator who turns rooms off is told first how many people that
leaves with nothing (`GET /admin/rooms/from-outside`, for whoever may list the accounts), and one who makes somebody
External meanwhile is told the same.

## 2. Roles

| | Admin | Manager | Member |
|---|---|---|---|
| Who | The vault's own people only. The maker is the first. | Anyone in the room | Anyone in the room |
| The list of who may come in, the guest maximum, the second-factor rule, closing, keeping, deleting | yes | no | no |
| Invite | anyone the list lets in | the vault's own: anyone the list lets in; from outside: only addresses at their own side's domain that the list lets in | no |
| Add and remove people in the room | yes | yes (a manager from outside: only their own side's guests) | no |
| Make channels, add and remove people in them | yes | yes (one from outside: not internal-only channels) | no |
| Read every channel | yes | their channels | their channels |
| Files: add | yes | yes | yes, while the room is open |
| Files: delete | yes | yes | no |

Adding one of the vault's own people to a room shows everyone in it that person's name, so an admin or manager adds
only someone they may reach and would find, as a vault's access is given and as the search finds people: under the
deployment's discovery rules, `share_with_contacts_only`, the department scope and the person's own choices. By an
account id that is someone whose name a vault's member list would show them (under `exact_username`, a contact). By
the exact username (byte for byte), as the room's People page adds them, it is anyone that name finds for them, or a
contact of theirs. The page's "Add someone from this vault" asks the room's own lookup (`GET /rooms/{id}/people`), not
the chat's, so it works with the chat off; it lists only people the caller may add and words its question by the
discovery rule: under `prefix` the start of a username or address, under `exact_username` the exact username (or the
start of a contact's), under `off` a contact; nothing typed lists the caller's contacts. A typed name, and an add by
username, is a lookup of a person, charged on the lookup's limits per account and per address as the users lookup is,
but only once the caller is known to be an admin or manager of the room from the vault's own (a guest or a plain member
spends nothing of an address's lookups, and a manager from outside adding by username is answered as for nobody), and
only where it may find a stranger: not under discovery `off`, nor while sharing is bound to contacts (for someone
without administrator power), nor for text too short to look up. Every account that may not
be added gets one answer, whoever asks: nobody by that id, one switched off, someone out of reach, someone from
outside the list does not let in. The room's admins and managers of the vault's own read the guests' addresses, and an
address of the vault's own only as a vault's member list would show it to them.

An **overseer** is a manager marked to read every channel except the internal-only ones (for example the senior
person of a client's side), from its start, by their role. An overseer from outside reads a channel by their role only
where everyone else from outside in it is of their own side: not a channel someone from outside of another side is in
(added by hand; adding such a person takes the overseer's seat away, and their leaving gives it back), and, while the
room also has an overseer from outside of another side, not a channel nobody from outside is in by hand (each would
read the other there). A side that is not known matches none. An overseer from outside never reads what was said or
shared in a channel while someone of another side was in it, so they read a channel from its start only when it was
made while their role put them in it. Seated in any other channel (back after another side left it, or marked an
overseer once the channel was made), they read it from its newest message on, and its files stay closed to them
(they get no channel vault, and the vault's access check answers nothing). An overseer added to a channel by hand
stays as anyone added by hand does, and the channel's files, earlier ones included, are open to them as to anyone added
by hand: adding one who came late by their role writes the line in the channel that adding anyone writes. When an admin marks someone from outside as an overseer in a room whose list holds more than one
domain, the page says first what that person will and will not read.

Who may make a room is the administrators' choice (`rooms_creators`, Settings, Chats and rooms), since a room is a place
to bring people from outside into:

- **granted** (the default): administrators, and the people an administrator gives the permission "Make Secure
  Rooms" (Users, the person's permissions). No role holds it by default, so on a new deployment and after an
  upgrade only administrators make rooms until an administrator gives it to someone.
- **people**: every account of the vault that may create vaults.
- **admins**: administrators only.

An account from outside never makes a room, and is never given the permission. A setting that cannot be read is
taken as administrators only. An administrator's account where the vault does not serve its administration (its
own address, or outside its network rule) acts as a user there and makes rooms where the administration is served;
a refusal for want of the permission is written in the audit log. The setting decides who makes rooms, not who
invites: inside a room its admins and managers invite (section 2), and taking the permission away leaves the rooms
a person already runs as they are.

Rules that hold whatever the table says:

- A room always has an admin from the vault's own people. The last one cannot leave or be demoted, and an account
  that is the only admin of a room cannot be made an account from outside (the administrator is told which room).
- An account made external loses its admin role and overseer mark in every room at once, and leaves every
  internal-only channel.
- The vault's administrators see every room's name, state, dates, admins, how many are in it, how many of them are
  from outside and what its files take, never what is written or kept in it. A temporary administrator reads that
  list as the record of the rooms, but makes, enters and is handed none, and reads no chat. An administrator may
  **hand an open room over** to recover one whose admins are gone: they choose one of the vault's own active people
  (not someone from outside, not a temporary administrator; a temporary credential is no account), who becomes its
  admin and reads all of it. The administrator must not be able to sign in as that
  person, so it is not an administrator or someone holding or proposed for the auditor right (they reach other
  people's data already), not an account an administrator locked, not an account made in the last 14 days by anyone
  (an administrator, a sign-up or a provider's first sign-in), not one whose password someone else set (unless the
  account signs in only through its provider; a password nobody can type is not enough, as one taken back at a
  promotion leaves the account none to sign in with) or did until less than 14 days ago (the person set one of their
  own, or it was taken back when they were made an administrator; a first password of the person's own in place of one
  nobody knew, as an account a provider made has, counts the same; kept on the account, not read from the audit log,
  which retention may delete sooner), not one for which a password reset link someone else made is still open, and not
  one whose sign-in someone else changed in the last 14 days (its password, a reset link, its second factor, its
  address, an SSH key or a passkey), and not one to which an identity at a provider was linked in the last 14 days
  other than by the person themselves (by a verified address at a provider's sign-in, through an invitation, at a
  first sign-in, by an administrator), and not one with a change to its sign-in waiting for approval (a change someone
  else asked for, held until a second administrator decides it). Who made the account is not asked: its maker can be
  deleted or demoted, and in a vault whose one administrator made everyone no room could ever be handed over. The
  people the page offers are only those, and it says why when it leaves people out. A person who changes a password an
  administrator set (at their first sign-in, say) waits 14 days from that change before a room can be handed to them:
  the administrator could have signed in as them and made it. What these rules do not stop: an account prepared 14
  days ahead, new or existing (an administrator who moved its address to a mailbox they hold and then used the
  forgot-password form, which sends to the new address once 14 days have passed); an administrator who resets the
  person's password or changes their address after the hand-over (recorded as a change to their sign-in, and the
  person is told); an administrator who runs a provider the person signs in through, who reaches them there. That is
  wider than it sounds: a provider an administrator adds, or runs, and that links accounts by a verified address
  reaches every account with a confirmed address and no second factor of its own: a link made after the hand-over, or
  more than 14 days before it, is not refused, and the person and the administrators are told of each such link. These
  rules also miss a password someone else set that the person replaced while an earlier release ran: that release
  records no end (only the host's operator can go back to one, and while the vault holds rooms an earlier release
  starts only once they set ALLOW_START_ON_NEWER_DATA; with none, nothing asks). Nor, at the upgrade to 0.40.0, the
  end of such a password that the audit log should show and does not: the rows of the person's own change are written
  after it is committed, and not at all when that write fails (a take-back's row is written with the take-back), and
  the upgrade's fallback (when rows of the 14 days before it may have been deleted, every account whose password is
  its own and can be typed waits 14 days from the upgrade, or from its own change the rows show in those days) covers
  rows deleted, not a row never written. The control for those is the hand-over's own record: the room's General
  channel names the new admin, the audit row names the administrator, and the vault's other active administrators are
  told in the app who handed a room over and to whom (not the room's name, which is sealed at rest). The administrator
  does not join the room and reads nothing of it; one who chooses themselves is refused and told that reading a room
  needs an approved compliance case that names it (section 7). A hand-over is confirmed as a step of compliance access
  is: the administrator's password and a TOTP code, a recovery code or a passkey, every time, never an email code (an
  administrator with none of them sets one up first); it is written in the audit log (`room_handed_over`, a warning
  among the administration rows, which the size cap never deletes and retention keeps at least a year by default) and
  said in the room's General channel, naming the new admin. A closed room is not handed over: what it holds is read
  through a compliance case that names it, and it is erased when its keeping time ends. A hand-over shows the
  administrators one fact of the room's people: whether the person it went to was in it, as the count of people in it
  grows by one when they were not. Builds before the first release that had rooms let an administrator make themselves
  a room's admin instead (`room_taken_over`); such audit rows and channel lines still read.

## 3. Who may come in

Deny by default. An admin lets in a **domain** (anyone with a confirmed address at it) or an **address** (that one
person). A domain of a public mail service (gmail.com and the like) asks to be confirmed, since it lets in anyone.
Taking an entry off the list says who in the room it no longer covers; they stay until removed.

A room's admin sets its **guest maximum**, within the deployment's ceiling. A managing operator sets three ceilings
in `.env`: `PLAN_MAX_ROOMS`, `PLAN_MAX_GUESTS_PER_ROOM`, `PLAN_MAX_GUESTS_TOTAL` (-1: no limit). Guests take no user
place (`PLAN_MAX_USERS`): an account an invitation made takes a guest place while it is active, in a room or not,
and a user place once it is made one of the vault's own: by an administrator, by a single sign-on provider's groups
at a sign-in, or by an administrator approving its request for the administrator role. Each of these is refused when
no user place is left (the sign-in too: it does not go on under the guest's role). A sign-in refused so is recorded
as that account's failed sign-in, and the vault's administrators are told, at most once a day for a provider and an
account, that the provider's groups need a user place for that person; the person is not told that their address was
used, since they signed in themselves. An approval of a guest's request for the administrator role is judged
before the approver's confirmation is asked for, so a refusal spends none, and again at its commit; a refused one is
recorded (`sso_admin_approved`, failure, reason `user_cap`).

## 4. Invitations

An admin or manager invites an address with a role. The invitation is a link, valid 7 days, that the inviter copies
or the vault emails. Opening it shows a page of its own, before any stored session is read: the token leaves the
address bar at once and is never stored. The invited person asks for a code, which the vault emails to the invited
address, and then either makes an account (a username and a password) or, already signed in on that browser with the
same address, joins with that account. The address is therefore always proven. Without mail set up, a new guest
cannot prove an address by a code; the invitations page says so, and names the way in that remains: an administrator
of the vault makes the guest an account from outside (Users, Create User, role External) with an address the room's list
lets in (an address an administrator writes is confirmed), and the guest opens the link signed in to it. Unlike an
account a room's invitation makes, an account an administrator makes takes one of the vault's user places
(PLAN_MAX_USERS).

Only someone from outside joins through an invitation. An account of the vault's own that holds the invited address
(one made with the wrong role, or a colleague whose address was invited) is refused before its code is looked at. The
refusal names both ways on, since which one is right depends on who the person is: someone from outside asks an
administrator of the vault to give the account the role External, and one of the vault's own people asks a manager of
the room to add them (from the room's People). The invitation and its code are left as they were, so the same link
lets the account in once it has the role External, and the refusal is kept in the audit log
(`room_invitation_refused`). The rule holds for both ways in: an account the invitation makes is always one from
outside, and the join itself takes no other. The invitation page asks only an account from outside to sign in.

Someone may have signed up with the address and never confirmed it. A sign-up is an account of the vault's own, so the
page does not offer to join with it: if the sign-up is theirs, the same two ways on apply (an administrator gives it
the role External, after which they sign in with it and open the link again, or a manager adds one of the vault's own
people). If it is not theirs, the new account takes the address, and the sign-up keeps everything else and is told in
the app. The sign-up itself is never handed over, since whoever made it knows its password. Any other account keeps
its address: a confirmed one, one an administrator, an invitation or a provider made, an administrator's, and one that
is deactivated or locked. Where an account holds the address, the page says so in the same words whoever holds it: an
account from outside signs in and opens the link again, and the two ways on for any other.

Limits: 200 open invitations in a room, 50 made in a room an hour, 5 to one address in a room a day by one inviter,
5 wrong codes per code, a code every 60 seconds at most. An invitation to an address that has one open already replaces
it only when its maker may withdraw the old one (an admin, or whoever made it). Tokens and codes are kept as digests.

An invitation goes with its maker's place. When its maker leaves the room or is taken out of it, or is given a role
that no longer gives the invitation's role (a manager made a member, an admin made a manager or member, an admin made
an account from outside), the open invitations they made that the new place does not give are withdrawn in the same
change, and the audit row of that change says how many. Joining checks it again: an invitation whose maker is no longer
in the room with a role that gives its role, or whose maker's account is deleted or deactivated, is answered as a
withdrawn one.

**Sign-in for guests is a username and a password**. A room's admin may require that only a sign-in that used a
**second factor** reaches the room; turning it on needs the admin's own sign-in to have used one. A member shut out by
the rule may still leave the room. Such a member's live sessions also get none of the room's chat or group-call
frames, not even its conversation or call ids, but for the one, by ids only, that says the room asks for a second factor
now, so that their open pages let it go: each frame about a room's channel says whether the room asks for a
second factor (for a deleted channel, read as it is deleted), and the socket passes it only to a session whose token
shows one. A frame that does not say, or about a channel that cannot be read, is held; a session whose state is not
known counts as one without.

A seat in a private channel that goes with a change elsewhere (a role, a removal from the room, an account made
external, someone of another side added beside an overseer from outside) is told to that channel once the change
commits, to the person who lost it and to its people: a page with the channel open asks for it, is answered that
there is none, and lets it go.

## 5. Channels

Every room has a **General** channel everyone in it is in. Other channels are private: their people, plus the room's
admins and overseers (an overseer from outside only where everyone else from outside is of their side, section 2). A
channel may be **internal-only**: nobody from outside is ever in it, whatever added them. A channel becomes
internal-only while nobody from outside is in it, and never stops being so: what was said and kept in it was for
the vault's own people only. The page asks first, saying so. Someone from outside added to the channel is removed
first; an overseer from outside whom their role puts in it is in it by their role, whatever seated them there first
(added by hand and made an overseer later included), so their role in the room changes first. The vault's own overseers who are in it only by
their role leave it too; its admins stay. The vault's own managers and admins may also make a channel internal-only
from the start. An internal-only channel's files are not copied or moved to a vault people from outside open, except
by the room's admins and managers who are not people from outside (section 6).
A channel is the chat's own conversation view, with everything the chat has, except:

- a file sent in a message stays in the room's vault it is in, and the message points at it (section 6);
- group calls as a group conversation has them (a preview, off unless an administrator turns them on). People from
  outside take no part in them: they cannot start or join one and are not told of one;
- its name and people are changed in the room, not with a group's controls.

Deleting a channel (the room's admins) deletes what was written in it, its vault and a group call going on in it. What
the deletion tells is read under the room's turn and the channel's lock, as it is made: the call's people are told it
ended, as when a call ends, even for a call started while the deletion waited, and someone added meanwhile is told the
channel is gone.

A channel never appears in the Chats list, and someone from outside sees no people search, presence or contacts:
only the members of the room they are looking at.

**What is new, while the page is open.** The app holds one connection for what happens meanwhile. A frame about a room
says only that something changed, in which conversation and (to the vault's own people, and to someone from outside for
a room they are in) in which room; the page then asks for what it may read, so a frame never carries a name or what was
written.

- **The number on Secure rooms** in the menu counts the messages the person has not read in the channels they are in
  and have not muted, on any page of the app (`GET /rooms/unread`: a number for each room and channel, by id). Their
  own messages and muted channels count nothing, and a room that asks for a second factor this sign-in did not use is
  left out. A channel is read when it is in view with the vault's page in front, not when it is only open behind
  another window.
- **A line on the page** names the room and the channel of a message that is not in view, and opens it. Being added to
  a room or a channel, and becoming one of its admins or managers, is told; what the person did themselves is not.
- **The open list, room and channel follow** what others change: people, roles, channels, names, the closing date and
  the room's end. What is being typed stays. A room or a channel the person is no longer in closes with a sentence, and
  a closed room's channel shows "This room was closed." where the message was written.
- After the connection was lost, the page asks once for everything that may have changed.

## 6. Files

A room keeps its files in vaults of its own, which nobody owns (`vaults.room_id`, owner NULL): **room-wide vaults**
(everyone in the room) and **one vault per channel** (that channel's people), made the first time someone opens the
channel's files. A channel has a vault, not a folder in one vault of the room, because the vault's whole access check
is per vault, so a channel's files can never reach someone outside the channel through a folder rule missed somewhere.
Each opens in the normal Files view.

What each person may do comes from the room, asked in the vault access check: read for everyone the vault reaches, add
while the room is open, delete for admins and managers. Nobody manages a room vault's access, members, groups, shares,
links or password: the room decides. A room vault's files stay in the room: they are not copied, moved or shared out
of it. Inside the room, the server's own copy or move keeps two marks: an internal-only channel's files go to no vault
people from outside open, and the files of a vault read-only for them go to none where people from outside may
download. Nothing else is a boundary for a copy: a private channel that is not internal-only is not one for its
members, who may copy its files into a room-wide vault. The room's admins and managers who are not people from
outside, who decide both marks, may copy past them; the refusal says so in the same words. The check stops the
server's copy, not a person who downloads a file and uploads it again where they may.

A room vault may be marked **read-only for guests**: people from outside view its files in the browser, but cannot
download, copy or add any. (Unmarked, a guest may download.) A preview sends the file to their browser, so it cannot
stop them keeping what they see; the room's page says so to the vault's own people.

**Files in a channel's messages.** A message in a channel carries files of the room, not copies: the files of the
channel's vault and of the room-wide vaults, dragged or added from a panel beside the conversation. A file dropped from
the computer is added to the channel's vault when the message is sent (under a free name when the name is taken, never
replacing a file), and only after the server has said the channel takes it. Everyone in the channel sees the file's
card; what they may do with it is what the room lets them do in its vault (someone from outside in a vault read-only
for guests views it and is offered no download). A message never carries a file of anyone's own vaults, nor of another
channel's vault: a person's own files go into a channel through its vault. A file deleted or moved out of its vault is
shown as no longer there. The message keeps the id of the file it pointed at, so a legal hold keeps the files a held
channel's messages point at, and a case reads them (chat-holds-and-export.md, sections 3 and 4).

A room's files count toward nobody's own storage. All its vaults together may take `rooms_storage_gb` (Settings, Chats and rooms:
10 GB unless the administrator sets another amount or no limit, never more than `PLAN_ROOM_STORAGE_GB`), and they count
toward the deployment's storage limit as every file does. The room's total is read under a turn of the room's own as
each file is stored. Lowering the limit deletes nothing. Only the room's admins are told how much it holds, because the
total counts channels a member may not be in.

Standard vaults only; zero-knowledge room vaults are later work. So nobody makes a room where the deployment allows zero-knowledge vaults alone, nor does a person the
organization requires to make only those; nor does such a person make a room vault or a channel's vault in a room a
colleague made. A vault made by someone it allows they use as everyone there does, so far as the room lets them: the
requirement is about the vaults a person makes.

## 7. A room's life

`open` -> `closed` -> `erased`.

- **Closing**: an admin closes the room, or it closes by itself at the date its admins set. A closed room is read
  only; its open invitations are withdrawn; nobody from outside reaches it any more (not its channels, not its
  files), nor are they told of what goes on in it (a read receipt, someone leaving, a line in General). The vault's
  own people in it still read it. It cannot be opened again.
- **Keeping**: its admins choose how many days a closed room is kept, within the deployment's longest
  (`rooms_retention_max_days`, no limit by default; a limit set later also shortens what rooms chose before). A room
  that chose nothing is kept the deployment's longest, or until deleted while that has no limit.
- **Erasing**: the pruner erases a closed room past its keeping time (`rooms_erasure`, which the pruner's hold switch
  stops); an admin may erase a closed room at once. Its channels and messages, vaults and files, invitations, list
  and everyone but its admins are deleted. The room's row stays with its name, dates and admins. The accounts its
  invitations made stay, holding a guest place, until an administrator deactivates them: the same person may be a
  guest in another room, so erasing one room does not end their account.
- **Legal holds**: a hold on any of the room's vaults, on anyone in the room, or of a case that asked for the room's
  vaults, keeps the whole room: it is neither erased by the pruner nor deleted by its admin, and while it is kept none
  of its room-wide vaults or channels is deleted either, whenever it was made (the same answer, recorded under the
  case). The room is tied to the case when the hold is placed, and when someone held joins it
  (`compliance_case_rooms`); the tie lasts as long as the case, whatever a narrowing leaves of the case's scope, and
  after the person leaves or is removed. Preservation comes first: while the tie stands the room's vaults are held
  with the case's other vaults, those made later too, so a file deleted from one, one by one, is kept with its bytes as
  a held vault's files are, and the hold's confirmation, lapse and release act on them as on the case's others. The
  room's admins are told only that the room, or the vault or channel, cannot be deleted yet and that the vault's
  administrators can tell them why: a hold on someone in the room must not tell the others that the person is being
  investigated. Only a hold a case placed on that vault by name is told to them as a hold, as to a vault's owner. The
  vault's administrators are told it is a hold, by which case only when they may read that case, and the refusal's
  record names the case.
- **Compliance cases**: a case or a hold over one of the room's vaults goes through the same recorded steps as for any
  vault: an auditor asks, an independent administrator approves, every file opened is recorded. The vault has no owner,
  so the room's admins stand where one does: none of them investigates, approves, places or confirms, each is told of
  every step, and they see it on "Access to my vaults" and may object. Who came to run the room after the last step
  sees it there without the case's number. The room's own rules do not limit what an approved case reads. A case can
  name a room as a whole, for its vaults, its channels or both (`chat-holds-and-export.md`).

## 8. People from outside, outside rooms

Three settings (Settings, Chats and rooms):

| Setting | In code (an upgrade) | Written at a new deployment's first start |
|---|---|---|
| `externals_only_through_rooms` | off | on |
| `external_temp_credentials` | on | off |
| `external_sftp` | on | off |

With `externals_only_through_rooms` on, an account from outside is given nothing outside a room: nobody (an
administrator neither) can reach it to grant a vault, a key or a note; it joins no group, by hand or through single
sign-on (the department a sign-in would add is decided by the role that sign-in ends with); a department with
someone from outside in it is granted no vault; it claims no share; it makes no public or upload link, and a
link or share it made before is not extended (by it or by an administrator) and its address not replaced; an
administrator grants it no permission that reaches outside a room (making vaults, temporary credentials, the vault's
people or record). What it held before stays until someone removes it. The defaults keep what such accounts could do
before an upgrade, because existing deployments may rely on it; a new deployment starts closed.

An account a room's invitation made is held to all three rules whatever the settings say: it is new, so it has no
earlier behaviour to keep. It is never given anything outside its rooms, makes no temporary credential (nor is one
made for it), and has SFTP off. It sees only the Rooms page; an account from outside that came before rooms sees
only the Rooms page while `externals_only_through_rooms` is on.

A room's only admin made an account from outside by an administrator is refused while the room is open (name another
admin first). Single sign-on decides the role itself: the person follows the provider, and the vault's administrators
are told how many rooms were left without an admin (not their names, which are sealed), to hand each over on the
Rooms page to one of the vault's own people they could not sign in as (section 2).

## 9. The record

Every change to a room writes an audit row naming the room by id, never by name, and never what was written: rooms
made, renamed, closed, erased, handed over; people added, removed, leaving, their roles; the list; the guest maximum
and second-factor rule; channels and room vaults; invitations made, withdrawn (by hand, or with their maker's place),
sent a code and used; the closing date
and keeping time. A room's name is sealed at rest, as a chat's title is. `docs/data-inventory.md` lists every table
and column.

## 10. Not built yet

- The room report (who was in the room when, who opened what), exportable and sealed.
- Read-only access for guests after closing, until a date.
- Zero-knowledge room vaults; upload requests; branding per room; watermarked previews.
- Showing an administrator, before turning `externals_only_through_rooms` on, what accounts from outside hold
  outside rooms.
- A guest changing their address.
