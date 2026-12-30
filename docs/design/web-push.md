# Notices on phones and computers (web push)

Status: built for 0.40.0 (not released). This document records what was built and every decision taken while
building it, so a reviewer can disagree with a decision rather than discover it.

## 1. Why

A phone that keeps the vault's page in the background suspends it: the page gets no frame from the server, so a call
rings nobody and a new message shows nowhere until the person opens the page again. The only thing that reaches a
suspended or closed page is a notice through the browser's own push service (the Push API, a service worker, and the
browser's push service: Google's for Chrome and most Android browsers, Mozilla's for Firefox, Apple's for Safari,
Microsoft's for Edge on Windows).

## 2. What people get

- **Account menu, "Notices and sounds".** A switch, "Notices on this device": turning it on asks the browser's
  permission, then subscribes this browser. Off unsubscribes it. A second switch, "Hide names in notices" (off by
  default), leaves the names out of the person's notices on all their devices: the person's choice, kept with their
  preferences (`push_hide_names` in `user_preferences`), open before the first device and kept after the last. On an
  iPhone or iPad that has not added the vault to its Home Screen, the dialog says to do that first (iOS 16.4 or later
  shows notices only for a web app on the Home Screen); the vault has a web app manifest (`/manifest.webmanifest`, the
  brand's name and logo) for that.
- **Notices.**
  - An incoming call, to the person rung (two-person calls) and to a group conversation's members who have not muted
    it when a group call starts: "<name> · Incoming call" / "Incoming video call" / "Group call started". Urgent, and
    kept by the push service only while the call rings (45 seconds; 2 minutes for a group call). A group's start is
    told to each member at most once in 5 minutes for each conversation, so starting and leaving calls in a loop
    cannot ring the group's phones again and again.
  - A missed call: a two-person call the person did not answer (nobody answered, or the caller hung up first), and a
    group call that ended, to the members who never joined it and have not muted the group: "<name> · Missed call" /
    "Missed group call". It replaces the incoming call's notice (same tag). The server looks at each ring again once
    its 45 seconds are up and ends it missed if it still rings, so the missed call is told even when no page of
    either person looks at the call again (the caller's tabs closed, the person rung away).
  - A ring answered or declined on one of the person's devices: on their other devices that showed the incoming
    call, its notice is replaced without a sound (same tag) by "Answered on another device" or "Declined on another
    device", as urgent as the ring and kept by the push service no longer. The device that answered or declined
    (its sign-in) is told nothing; a person whose devices the ring never reached gets nothing. A ring the caller
    cancelled is replaced by the missed call, as above. From 0.41.0 a group call joined on one device replaces the
    notice of its start on the others the same way ("Joined on another device"), and somebody already in the call is
    not told that it started.
  - Mute: a muted conversation gets no notice of its messages, of its group calls starting, or of a group call
    missed. A two-person call rings the person called whatever the mute, as their page does, and its missed call is
    told the same way.
  - A new message, to the conversation's members who have not muted it: "<name> · New message" (or "New message in a
    group"; a group's name is sealed at rest and never sent). At most one a minute for each conversation and person;
    each replaces the one before it (one tag per conversation). The minute (and a group call's five minutes) counts
    only once a notice was sent to one of the person's devices: when every push service failed, the next is told.
  - A secure room: "New message in a secure room" / "Missed call in a secure room", titled with the vault's name; no
    room, channel or person is named, and it opens the vault's Secure rooms page. A room's incoming calls are not pushed.
  - An event: "You have an event in 10 minutes", titled with the vault's name; "Invitation to an event", "New time for
    an event", "Event cancelled", "A vote ends soon", "Took the time you suggested" and "Keeps the time", titled with
    who organises it, who shows themselves to those they invite; "Suggests another time", titled with who suggests it,
    or "Somebody" where a member list would not name them to the organiser. Never which event; each kind has one tag,
    so several are one line, and each but the first comes at most once a minute.
  - "Hide names": the title is the vault's name instead of the person's.
  - Clicking a notice focuses a tab of the vault (or opens one) on the conversation; see "A tapped notice" below.
- **"In front of the person."** Messages and incoming calls are not pushed while a page of the vault is visible and
  has the focus on any of the person's devices, and (from 0.41.0) somebody used that page in the last three minutes,
  with a key, a press, a click, the wheel or the pointer (what the person did, never what a script does); a page in a
  call counts for as long as it shows, also beside the window the person works in. That page says so every 30 seconds
  (`POST /push/here`), and when it stops. Before, a vault left open on an empty desk kept the phone silent for as long
  as the screen stayed on. When the page was last used stays in the page (static/js/live.js): the server is told "here"
  or "no longer", never why, and the online status does not hang on it. A conversation counts as read only on a page
  that is in front in this sense. A two-person call that rang on the page and that nobody answered says that nobody is
  there: the page counts as unused at once, until the next key or pointer, so the line "Missed call" does not become
  read on an empty desk, and a message that follows it is pushed. A missed call is pushed whatever the pages, as the
  person did not answer.
- **Read on one device, gone from the others** (from 0.41.0). A page of the vault that is open in a browser closes the
  notice of a message once that message was read there or elsewhere; a newer message's notice stays. A missed call's
  notice stays until the person opens the conversation on that device. Where no page is open, a push has to say what was
  read, and a browser demands that a push shows something:

  | Browser (push service) | With no page of the vault open |
  |---|---|
  | Chrome, Edge and other Chromium browsers that use these services (Google, Microsoft) | The notice of a message goes within about half a minute, once a day on each device. These browsers let a site be told something without showing it only as often as the person uses the site there; on a device where the vault is hardly ever opened, the browser may show a notice of its own instead ("This site has been updated in the background"). |
  | Firefox (Mozilla) | It stays until the vault is opened: after some pushes that show nothing Firefox ends the subscription. |
  | Safari, and every browser on an iPhone or iPad (Apple) | It stays until the vault is opened: the permission is taken back after a few. |

  A device whose sign-in has ended is not told either: its notices name nothing, so there is nothing to match.
- **Administrators** (Settings, Chats and rooms): "Notices through browser push services", on by default, at the
  essential level, changed under the chat page's step-up. Off: nobody can turn notices on, every device's permission is
  deleted at once (and by the pruner on every pass while it stays off), and the server contacts no push service. The
  personal profile leaves it as it is: rooms and calls are off there, so only chat notices are sent.

## 3. How it works

**The subscription** (`push_subscriptions`, app/core/models.py). The browser's push address (`endpoint`), its public key
(`p256dh`, a P-256 point) and the 16-byte secret it shares only with this server (`auth`) are kept for the person, tied
to the sign-in they were given in (`session_id`, a foreign key with ON DELETE CASCADE, as is `user_id`), with its
times, and whether the sign-in had a second factor. `until` is the end of that sign-in's token: each renewal ("Stay signed in",
the session warning's button) moves it to the new token's end. `kept_until` is the sign-in's renewal limit: when the
person signed in plus the **Stay signed in for at most** limit (24 hours by default, up to 30 days), which a renewal
keeps (counted from the same sign-in, it changes only if the administrator changed the limit). Until `until` the
device's notices follow the person's choice of names. After it the sign-in has ended (it cannot be resumed without
signing in again) and, until `kept_until`, every notice to the device names nobody: the vault's name as its title and
the fewest words, "New message", "Incoming call", "Missed call", "Missed group call", "Group call started" (no group, no
room, no kind of call), and it opens the vault's front page, which asks to sign in. The words are chosen on the server;
the worker shows what arrives. After `kept_until` nothing is sent and the pruner deletes the row, but for reminders of
events where there is a calendar: they go to the device until `reminders_until`, 30 days after the sign-in (or
`kept_until`, where that is later), and the row stays as long. Such a notice says "You have an event in 10 minutes" and
nothing of the event, so it tells no more to whoever finds the phone than that it is somebody's. A sign-out the page
makes without being asked (its session ran out, or a request was refused) ends the session as any sign-out does, and
says so in its body (`{"notices": "keep"}`): the device's `until` is cut to that moment and it is marked
`ended_unasked`, so it keeps getting those notices until `kept_until`. Only that body does: anything else sent there
within the body limit (64 KiB, app/core/body_limit.py: none, another word, a body that is not JSON or not an object) is
a sign-out the person asked for, never a refusal that ends nothing. A larger body is refused (413) before the sign-out
runs, and so is a call over its rate limit (429): neither ends the session, and the page sends neither (it sends that
body or none, and sends again after a 429). At most 10 per person (the oldest goes). An address held by another account
is refused (409): one person cannot take another's notices away, nor receive them. The page subscribes again at each
sign-in, which moves the row to the session in force; a renewal of a session carries its rows to the new session row.

**The send** (app/core/push_notices.py). Each event (a message posted, a call rung, a call ended, a group call started
or ended) hands a small job to one of three lanes, each a bounded queue served by two threads of the process: one for an
incoming call's notice and the answer or decline that replaces it (200 jobs; one person each, urgent), one for missed
calls and group calls' notices (200; a group's fan-out can be long), one for messages (1000). The route returns at once.
An incoming call's notice never waits behind a fan-out, a call's notice never waits behind a message's, and a full lane
drops its own new job only, so a burst of messages never costs a call's notice (a notice is a hint: the page shows
everything when opened). Reminders of events have a fourth lane (200 jobs, four threads), because at nine o'clock there
are many at once, and what people are told of an event otherwise has a fifth (200, two), so that neither takes room
from the other. A reminder that finds no room is not lost: it stays written down as still to be told, and the next look,
a minute later, offers it again (below). A job reads, in one short database session:
the conversation, the recipients (the people the event's live frames go to, minus the actor, minus those who muted the
conversation for a message), the devices of each (account active, `kept_until` not passed, session not revoked or ended
by a sign-out nobody asked for; for a room that asks for a second factor, only devices whose sign-in had one, as the
room's frames), which of them still have a sign-in (session standing, `until` more than a second away: a token that ends
before the next read counts as ended), each person's choice of names, and then for each person the "in front" mark and
the once-a-minute and once-a-call marks in the cache. That session is closed before the first send: no database
transaction is held while a push service is called. Before each send the administrator's switch is read again, and an
incoming call's notice (or a group call's start) goes only while it is younger than its time to live and its call still
rings (or still goes on). A long fan-out reads its devices again once a second has passed since the last read (or 20
sends): a device signed out or revoked meanwhile is not sent to, and one whose sign-in ended meanwhile gets the notice
without names. A push service that answers 429 for a device is left alone for that device for the wait it asks for
(Retry-After), or else for a wait that doubles from 30 seconds; either way for at most 10 minutes, so a service that
asks for more cannot hold a call for longer. The service's other devices are still sent to: one device's limit holds
back no one else's ring. Only when the same service answers 429 for three different devices within a minute is it left
alone for every device, for the longest of those waits (again at most 10 minutes). Notices meanwhile are not sent,
except that reminders of events wait (below). A device whose service answers 404 or 410 is deleted afterwards, in a
second short session, and so is one whose address the rule refuses at send time.

**Reminders of events are tried again** (app/core/calendar_reminders.py). Every other notice is sent once or not at all.
A reminder that no page in front of the person has shown and no device has got is offered again by the look of each
minute, for an hour after its moment and no later than five minutes after the event has begun. While a page is in front
of the person it is left to that page, which says so once it has shown it (`POST /calendar/events/{id}/reminded`).
Where that word is missing at two looks, the devices are held back no longer: they are told at the next. A page with
nobody at it shows the reminder once and says nothing of it, or shows nothing where its browser gets the notice itself.
Once somebody is back it shows it, and says so then.

The notices go out device by device, and like any long fan-out they read their devices again on the way (above), and
with them who is still to be told. Right before a device is asked, the reminder is put out of the looks' sight and
counts as told. Where its push service then answers 429 or an error of its own, or cannot be reached, or where another
device of the person has still to be asked, it comes back in sight, unless a page has said meanwhile that it showed it.
The next look asks only the devices that have not got it: the cache keeps for two hours which have got which reminder
(`push:soon:` in docs/data-inventory.md). Where the notice went out and only the answer did not come, the device may
have it: it is not asked again, but a page may still show the reminder.

Whose turn it is: a push service that cannot be reached, and a device it does not answer for, hold a thread for as long
as a send may take (8 seconds), while many people wait. So this lane is no plain queue. Whenever one of its four threads
is free, it is chosen anew whom it asks next (`push_notices._Lines`):

- Next is whoever's event begins soonest. Those who have more time can wait, and at one look some are reminded of an
  event in ten minutes and others of one that begins now.
- Where a device did not take its last reminder, in the last quarter of an hour, its event counts as one that begins
  almost five minutes later. So it comes after everybody else whose event is as soon, wherever they are, but before
  those who have five minutes more: it may work again, and its owner has little time. Any notice it takes, that of a
  message or of a call too, ends that at once. One of the four threads is kept for everybody else while any of them
  waits, as many devices that do not answer would hold all four until their events are over.
- Of those who are alike in this, next is somebody at the push service (its host) with the fewest requests on their way.
  So one that is away holds up nobody at another. Then the device that failed the longest ago; the others in an order
  that is mixed anew at each look. Nobody is passed over for what somebody else's device did, and no push service is
  left alone because some devices there do not work.
- Of one person's devices one is asked at a time.
- Whoever has had no turn by the next look is offered the reminder anew by that one, in the words that are right by
  then, and comes before those whose event is as soon and who had theirs. The log says how many there were and how many
  devices did not take theirs, and names nobody.

One push service may have several requests on their way while no other waits. One at a time would not do for a service
that delivers but answers too late: each person there costs it the whole 8 seconds, and the last of many would hear only
after the event had begun.

All of this is for reminders alone. A message or a call goes to a device that did not take a reminder as to any other,
and by lanes of their own. The other way round, a push service that limits three devices within a minute (429) is left
alone for every other notice, but reminders wait only for the device it said so of.

When the server stops, the threads go on for the few seconds it has for that: whose event begins soonest might be told
too late after the start. Then nobody gets a turn any more, and whoever waits is told after the start. A device that is
still being asked by then may have the notice and is not asked again; the person's other devices and their pages are.

When a reminder is lost all the same is in docs/resource-budgets.md, "Reminders of events".

**Read elsewhere** (from 0.41.0, `after_read`). Reading a conversation hands a `read` job to the messages' lane. It is
put aside for 20 seconds for each person and sign-in, so that what is read in a row goes in one push, and a second
reading meanwhile adds nothing. It waits outside the lane, so many people reading a busy group take no message's place
there. Clearing a conversation, and answering in it, count as reading it. Then, for each other device of the person: the
conversations it was sent a message's notice of (`push:told:<device>` in the cache, kept a day: the id and the number of
the last message when the notice was sent) are compared with how far the person has read. A conversation is read for a
device when the person has read the message the device was told of and nothing of others in it is left unread, so a
notice never goes while there is still something new. Those go in one push of the kind `read`, with the tags of their
notices (`chat-<id>`; `room-message` for the channels of secure rooms, once every channel the device was told of is
read, since they share one notice). The worker closes the notices with those tags that are no newer than the push (`at`,
the server's clock, which every notice carries), and shows nothing; a missed call has another tag and stays. A
conversation leaves the device's list only if its number is still the one this push was made of, in one step in the
cache, so the notice of a message that came meanwhile stays known. Such a push goes only to Google's and Microsoft's
services, only while the device's sign-in lives, once a day for each device (`push:read:<device>`; one that failed is not counted), and
only when the page said at the subscribe that its worker closes notices (`closes`, kept as `push:closes:<device>`): a
worker of an earlier release would show "New notice". A reading gives the once-a-minute mark back at once, whether or
not a push follows: the open page of a device may have closed the notice already, and the next message is news. Without
the cache nothing of this happens, and the notices go when the vault is opened there. The marks of a device go with it.

**Read, on an open page** (from 0.41.0, static/js/push.js). A chat's notice carries the number of the message it is of
(`seq`; not where the notice names no conversation). A page closes it when the person has read that far, whichever
device they read on, and leaves it when the page has not yet heard of that message. A missed call's notice it closes
only when the person looks at the conversation on that page, never because it was read elsewhere.

**The message** (app/core/web_push.py): RFC 8291 (aes128gcm: ECDH on P-256 with a new key for each message, HKDF with
SHA-256, AES-128-GCM, one record) and RFC 8292 (VAPID: an ES256 JWT whose `aud` is the push service's origin, which
ends within 12 hours, `sub` the vault's https address, the first entry of `ALLOWED_HOSTS`, as emailed links use; left
out on a deployment without one). The notice is compact JSON (`v`, `kind`, `title`, `body`, `tag`, `url`, `ring`, and
from 0.41.0 `at`, when it was made, and `seq`, the number of the message a chat's notice is of),
padded to the same 1024 bytes every time, so its size says nothing. Headers: `TTL`, `Urgency`, `Content-Encoding`,
`Authorization`; no `Topic` (the service could otherwise group a person's notices by conversation). The suites are
fixed by the standards (P-256, AES-128). What the notice protects, against whoever records it and later breaks
P-256: a name (or the vault's name, where the person hides names or the device's sign-in has ended), a few fixed
words, and, in every notice but a secure room's and one to a device whose sign-in has ended, the ids of the
conversation and of the call (its tag and the address it opens), which link the notices of one conversation or one
call across the browsers that got them; never what was written. A notice to a device whose sign-in has ended carries
the format's version (`v`, the same in every notice), its kind (`kind`, `ring`), the vault's name, the fewest words,
the address `/` and a tag that names nothing:
one for every message's (`ended-chat`: they collapse into one "New message"), and for a call's `ended-call-` and 16
hex characters of HMAC-SHA256 of the call's id under a key of that device (HMAC-SHA256 of the device's id under the
tag key, below; the suite `dv-mac-push-call-tag-v1`). On that device a call's missed call, or an answer or a decline
elsewhere, still replaces its ring, and another call's notices replace neither; the same call's tag differs on every
device, so nothing in them links one device to another, and it tells the device nothing its screen does not show.
The page of that device's own sign-in is given the device's key (`call_tag_key`, in GET /push/config and POST
/push/subscriptions, kept in the page's memory only) and makes the same tag, so the page that takes a call closes
that call's nameless ring as it closes its own (static/js/push.js closeCall). At the next sign-in on a device whose
sign-in had ended, only the answer to the subscribe gives the key (the device's row still points at the sign-in that
ended): a call taken before that answer came closes its own ring at once and the nameless one once the answer is
there. The push service itself already knows which vault sends to which browser (the VAPID key and the endpoints).

**The sending key.** Derived from `ENCRYPTION_KEY` with HKDF-SHA256 under a label of its own ("dockvault web push vapid
v1"): no new setting and nothing new to back up. It is in every backup of `.env` (`dockvault.py backup` keeps `.env`,
restore puts it back), so a restore keeps every device's subscription working. A deployment that changed
`ENCRYPTION_KEY` (never supported on data) stops every device's notices: at the person's next sign-in the page sees a
subscription made for another key and only turns it off, and each person turns notices on again. The private key is
never written anywhere or logged. The tag key of a call's notices to a device whose sign-in has ended is derived the
same way, 32 bytes under its own label ("dockvault web push call tag v1"), and nothing else is made with it.

**Where a notice may go** (the rule, before storing and again at every send):

- `https`, port 443, no user name or password in the address, no fragment, no IP address, a lowercase DNS name;
- the host one of `fcm.googleapis.com`, `updates.push.services.mozilla.com`, `push.services.mozilla.com`,
  `web.push.apple.com`, a subdomain of `push.apple.com`, a subdomain of `notify.windows.com`;
- at send time the name must resolve to public addresses only, checked again as the connection is made (so a name
  that changes its answer between the check and the connection is refused), the connection follows no redirect (a 3xx
  deletes the device), the whole send ends within 8 seconds, the lookups of the name included (they run on a thread
  of their own, so one that hangs costs no more; nothing is posted once the time is up; while eight of a lane's sends
  still wait on a lookup or the network, that lane starts no new one, and each lane counts its own, so a hanging
  service for a big group never stops an incoming call's send), and at most 4 KB of the answer is read. This is the same connection the single sign-on client uses (app/services/oidc_client.py).
- behind an HTTPS proxy named in the environment (`HTTPS_PROXY`), the connection is to the proxy, which looks the
  service's name up itself; the server still looks it up first and refuses a private answer, so it must be able to
  resolve those names.

**What ends a subscription.** A sign-out the person asked for on the device (`/auth/sign-out` without the body above,
`/api/logout`); any revocation of the account's sessions (`_revoke_sessions`: sign-out everywhere by the person or an
administrator, an administrator's lock, a deactivation, a password change or reset by the person or anyone else, a
provider's logout), also of a session that had already ended; a second factor of the person's own changed (an
authenticator app set up, replaced or turned off, a passkey added, confirmed or removed, the recovery codes made
again: `push_notices.forget_ended`, in the
change's transaction) ends the devices of the person's sign-ins that had ended (signed out, asked or not, or past
their token's end) and keeps those of the sign-ins that still live; the account's deletion (the database cascade,
which an earlier release also runs); the person turning notices off on the device; a 404 or 410; the sign-in's renewal limit
(the send skips such a row, and the pruner's `push_devices` job deletes it, every 15 minutes by default); the session
pruner (cascade, never before the limit: it keeps a session's row 30 days, and the limit is at most 30 days); the
administrator's switch off. An automatic lock after wrong passwords does not end them: it ends no session (otherwise anyone could silence a
person's notices by typing wrong passwords). In the browser, a sign-out the person asked for unsubscribes when the
subscription was given for the person signing out (`dockvault.push.owner` in local storage) and closes the notices it
shows, and a sign-in that finds one given for another account unsubscribes it and closes them first: after a
sign-out the person asked for, or once another account signs in, a shared computer shows none of the last person's
notices. A sign-in with a temporary credential counts as another account's, although it carries the id of the account
it is of (the page reads `is_temporary` in the session's claims); being of that account, it may tell the server to
delete that device, and does. A session that ran out (the warning unanswered) or that the server
refused keeps the browser's subscription and its owner: the server keeps the device, its notices naming nobody, until
the renewal limit, and the same person's next sign-in on that browser gives it again (moving it to the new sign-in,
with names), so notices resume without asking the browser again. A sign-out the person asked for whose call never reaches the server
(offline, or a server error until the page is replaced) leaves the session standing until its token ends; the
browser's own unsubscribe still runs, so the next send to that device gets 404 or 410 and deletes it. Only where the
unsubscribe failed too does the device go on getting notices, with names until the token's end, then without them
until the renewal limit. The page does not keep the ended session's token in the browser's storage to send the
sign-out again from the next page: that would leave a credential of a live session in a tab the person signed out
of.

**One service worker.** The handlers (`push`, `notificationclick`) are in `/download-sw.js`, scope `/`, the worker the
streamed downloads use: one worker for one scope. The worker shows every push (a browser requires it) but one that says
what was read elsewhere, which closes notices and shows nothing; it reads only the
fields above, keeps a title to 80 characters and words to 120 without control or direction characters, accepts a
tag and an address only of the shapes the server sends (an address of this origin), and otherwise shows "New notice".

**A tapped notice** (`openNotice`, from 0.41.0). The worker brings the vault's window first in the browser's order
forward at once (Chromium allows a tap one such step, Firefox only within about a second of it), then posts
`dv-notice-open` with a port and waits 2.5 seconds for `dv-notice-taken`. The page (static/js/push.js) answers from the
message itself, before anything else, also on its sign-in screen, where it keeps the conversation for the sign-in as a
link the page was loaded with (`keepNoticeForSignIn`, `_hashForSignIn`); a page already on its way to the sign-in page
answers and keeps nothing, as the page that replaces it opens no link it did not bring. A window that stays silent (a
page a phone put away, or one half gone on its way to the sign-in page) is loaded anew with `client.navigate()`, which
needs no tap of its own, at `/?notice=<a value of its own>#chat=<id>`: an address that differed only after the `#`
would load nothing. The page takes `notice` out of the address at its start and treats the conversation as a link
that load brought. A window the worker may not load (not controlled by it, or gone) makes the next window asked in its
turn; the last way is `openWindow`, which a browser may refuse by then. Only a window of the vault itself (path `/`)
is taken: the origin's other pages (a public link `/p/`, an upload link `/u/`, a note's page `/l/`, `/recording`) have
no notices and never answer, so they are passed over, never brought forward or loaded anew. Only a window that was asked
and stayed silent is loaded anew, so what is typed in a page that lives stays; a page whose every moment is taken for
longer than 2.5 seconds after it is brought forward is the one that loses it. A page of a release before 0.41.0 does not
answer and is loaded anew after the wait. A page whose kept session turns out to have ended when it is loaded so goes to
the sign-in page without the conversation, as any link does then.

**One at a time at the notices** (from 0.41.0). Chromium keeps the notices it shows in a list of its own. Asked for
them (`getNotifications`), it strikes off the list each one it does not see on the screen, and a notice it is just
putting up is on the list a moment before it is on the screen. A notice struck off so stays on the screen and belongs to
nobody: a click on it opens nothing, and the vault can close it neither once it is read nor at a sign-out. So the worker
and every open page take turns, with a lock of the browser's (`dockvault.notices`): the worker for each notice it shows
and for what was read elsewhere, a page for each closing. Whoever waits a second goes on without the turn, so a page
that hangs holds up no notice.

## 4. What the push service learns

That this server (its address) sent a notice to that browser, when, its urgency (high for an incoming call) and its
time to live (short for an incoming call), and its size (always the same). Not who it is for (the address is the
browser's), nor what it says. The browser's push service is a recipient of data outside the deployment's network: the
data inventory and the README name it, and an administrator can turn it off for everyone.

## 5. Decisions and limits

- A notice that replaces an incoming call's under the same tag (an answer or a decline elsewhere, a missed call)
  waits for that ring's notice while it is still on its way to the push service, at most 10 seconds, so it never
  reaches a device before the ring (where the ring would stand again). The push services do not promise to deliver
  in order; this keeps the order in which the vault hands them over. The wait holds no lane's thread: the notice is
  put aside and goes back on its lane when the ring has been sent or the 10 seconds are up (one thread of the
  process watches those ends), so the lane's other notices go meanwhile.
- A ring answered or declined elsewhere is not closed (a push that shows nothing works in some browsers only, and about
  once a day: Safari ends a subscription that receives one); its notice is replaced, under the same tag and without a
  sound, by "Answered on another device" or "Declined on another device" (section 2). That notice asks nothing of
  anybody, so it stays until the vault is opened there and does not use up the device's one silent push of the day.
- Kept as built: a guest of a secure room may turn notices on like anyone; the room's notices name nothing. An
  automatic lock after wrong passwords ends no session, so it ends no notices (otherwise anyone could silence a
  person's notices by typing wrong passwords).
- After a sign-in ends without a sign-out the person asked for, its devices get notices without names until the
  sign-in's renewal limit (24 hours by default), so a phone left alone still hears of a missed call; a shared
  computer left signed in shows the next person only that something happened, never who or what, and a sign-in of
  another person on that browser turns the subscription off. Signing out stops them at once.
- A notice is a hint: a full queue, a service that does not answer, or a server without the internet loses it, and
  nothing else changes. A server that is stopped sends what its lanes hold first, for at most four seconds of the ten
  it has, and says in its log how many notices it leaves (from 0.41.0; before, they went with the process without a
  word). A call that rings while the server restarts is "missed" on the phone once the caller's page ends it: the look
  that ends a ring nobody ends is a timer of the process, and is not made again after a start.
- The "in front" mark counts a page that is visible, has the focus and was used in the last three minutes, or is in a
  call; a page that goes to the background says so at once (and the mark ends 70 seconds after its last word if that
  is lost). A preview (a PDF, a document) is a sealed frame, and the page does not see it scrolled: while the keyboard
  is in one, the page counts for five minutes after the last sign of life instead of three. After that, or after three
  minutes in front of a video, with no key and the pointer still, the phone gets its notices too.
- One silent push a day is what a browser of Google's or Microsoft's grants a site its owner uses a little: each push
  that shows nothing costs a share of a budget that grows with the use of the site there. Three a day, as first built,
  would have shown the browser's own notice on a phone where the vault is seldom opened, which is exactly the phone
  this is for.
- What is read while a device's sign-in is being renewed in those 20 seconds may be told to that device itself: its
  own page has closed the notice already, and the push closes nothing more.
- An iPhone, an iPad, Safari and Firefox keep the notice of a conversation read elsewhere until the vault is opened on
  them. A notice that shows something else instead ("Read on another device") was not built: it would tell the person of
  their own reading.
- No audit row for each notice; a device turned on or off is recorded (`push_device_added`, `push_device_removed`)
  without its address.
- Extra push hosts (another browser's service) would need a release; there is no setting for them.
